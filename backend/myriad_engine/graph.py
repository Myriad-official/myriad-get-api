"""Investigation graph (Phase 3).

Nodes: investigation, endpoints, hosts, tools, servers, providers, routes,
handlers, files, dependencies, config keys, pages.
Edges: every edge MUST carry an evidence label (Observed|Inferred|...)
and refs. Edges derived from patterns (e.g. route-handler in same file uses
DB) are explicitly Inferred — nothing is silently asserted.
"""
from __future__ import annotations

from .engine import uid


def _node(nid, kind, label):
    return {"id": nid, "kind": kind, "label": label}


def build_graph(result: dict) -> dict:
    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def add(kind, label, nid=None):
        nid = nid or f"{kind}:{label}"
        if nid not in nodes:
            nodes[nid] = _node(nid, kind, label)
        return nid

    def edge(src, dst, rel, evidence, refs=None):
        edges.append({"id": uid(), "from": src, "to": dst, "relation": rel,
                      "evidence": evidence, "refs": refs or []})

    root = add("investigation", result.get("title", "?"))
    tt = result.get("target_type", "")
    target = result.get("target") or ""
    if target:
        tnode = add("target", target)
        edge(root, tnode, "investigates", "Observed", [target])

    artifacts = result.get("artifacts") or {}

    # Endpoints / tools
    for e in result.get("endpoints") or []:
        en = add("endpoint", f"{e.get('method', '?')} {e.get('path', '?')}")
        edge(root, en, "discovered", e.get("evidence", "Observed"), [e.get("source", "")])
        if e.get("host"):
            hn = add("host", e["host"])
            edge(en, hn, "served_by", "Observed", [e.get("url", "")])
        if e.get("status"):
            sn = add("status", str(e["status"]))
            edge(en, sn, "returned", "Observed", [e.get("source", "")])

    # Pages (website)
    for p in artifacts.get("pages") or []:
        pn = add("page", p["url"])
        edge(root, pn, "visited", "Observed", [p["url"]])
        for link in (p.get("links") or [])[:20]:
            ln = add("page", link)
            edge(pn, ln, "links_to", "Observed", [p["url"]])

    # Agent artifacts
    report = artifacts.get("agent_report") or result.get("agent_report") or {}
    for t in report.get("tools") or []:
        tn = add("tool", t["name"])
        edge(root, tn, "exposes_tool", "Observed", [t.get("source", "")])
    for s in report.get("servers") or []:
        sn = add("mcp-server", s["name"])
        edge(root, sn, "connects_to", "Observed", [s.get("transport", "")])
        for t in report.get("tools") or []:
            if t.get("source") == f"MCP server {s['name']}":
                edge(sn, add("tool", t["name"]), "provides", "Observed", [t["name"]])
    for prov in report.get("providers") or []:
        edge(root, add("provider", prov), "signals_provider", "Inferred", ["config text signals"])

    # Repo / codebase artifacts
    code = artifacts.get("codebase") or {}
    for r in code.get("routes") or []:
        rn = add("route", f"{r['method']} {r['path']}")
        edge(root, rn, "defines_route", "Observed", [f"{r.get('file')}:{r.get('line')}"])
        hn = add("handler", r.get("handler", "?"))
        edge(rn, hn, "handled_by", "Observed", [f"{r.get('file')}:{r.get('line')}"])
        fn = add("file", r.get("file", "?"))
        edge(hn, fn, "defined_in", "Observed", [f"{r.get('file')}:{r.get('line')}"])
    for rel in code.get("route_relations") or []:
        rn = f"route:{rel['route']}"
        if rel.get("uses_db"):
            edge(rn, add("database", "database (inferred from DB calls in file)"), "depends_on", "Inferred",
                 [rel["file"]])
        if rel.get("uses_auth"):
            edge(rn, add("auth", "authentication (in handler file)"), "protected_by", "Inferred", [rel["file"]])
    for e in (code.get("call_graph") or {}).get("edges") or []:
        a, b = add("function", e["from"]), add("function", e["to"])
        edge(a, b, "calls", "Observed", [f"{e.get('file')}:{e.get('line')}"])
    for e in (code.get("dependency_graph") or {}).get("edges") or []:
        a, b = add("file", e["from"]), add("dependency", e["to"])
        edge(a, b, "imports", "Observed", [e["from"]])
    for ck in code.get("config_keys") or []:
        edge(root, add("config", ck), "reads_config", "Observed", ["env/config references in source"])
    for sec in code.get("security_signals") or []:
        edge(root, add("security-signal", sec["finding"]), "flagged_for_review", "Inferred",
             [f"{sec['file']}:{sec['line']}"])

    # Browser extension manifest
    man = artifacts.get("manifest") or {}
    for perm in (man.get("permissions") or []):
        edge(root, add("permission", perm), "requests_permission", "Observed", ["manifest.json"])
    for hp in (man.get("host_permissions") or []):
        edge(root, add("host-access", str(hp)), "host_access", "Observed", ["manifest.json"])

    for ev in result.get("evidence") or []:
        if ev.get("label") in ("Hypothesized", "Unverified"):
            pass  # evidenced in evidence list; graph only shows supported relations

    return {"nodes": list(nodes.values()), "edges": edges,
            "counts": {"nodes": len(nodes), "edges": len(edges),
                       "observed_edges": sum(1 for e in edges if e["evidence"] == "Observed"),
                       "inferred_edges": sum(1 for e in edges if e["evidence"] == "Inferred")}}
