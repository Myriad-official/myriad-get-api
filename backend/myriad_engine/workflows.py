"""Workflow Reconstruction (Phase 5).

Reconstructs request sequences, dependency chains, resource lifecycles,
pagination flows, auth-dependent flows and agent tool workflows from an
investigation's captured evidence only. Every step is evidence-labelled:

- Observed   — the endpoint/request appears in the evidence.
- Inferred   — a sequence/relation deduced from patterns (e.g. an id returned
               by one response reappearing in a later request).
- Unverified — a step that was NOT observed (e.g. a missing DELETE) and is
               listed as a gap for an authorized experiment, never assumed.

Each workflow carries a Mermaid diagram and an executable offline test plan
(request steps with expectations, checkable against a generated
implementation via ``difftest.replay_fixtures_offline``).
"""
from __future__ import annotations

import hashlib
import json
import re

from . import behavior as _beh
from .difftest import concrete_path, query_params
from .engine import redact_text

PAGINATION_PARAMS = {"page", "limit", "per_page", "page_size", "offset", "skip",
                     "cursor", "after", "next", "take"}
WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")


def _fp(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _key(ep: dict) -> str:
    return f"{ep.get('method', '')} {ep.get('path', '')}".strip()


def _safe_id(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_").lower()[:48] or "step"


def _endpoint_ref(ep: dict) -> str:
    return ep.get("url") or ep.get("path") or ""


def _mermaid_label(text: str) -> str:
    return re.sub(r'["\[\]{}()]', "", str(text))[:80]


def _diagram(nodes: list[dict], edges: list[tuple[str, str, str]]) -> str:
    lines = ["flowchart LR"]
    for n in nodes:
        lines.append(f'  {n["id"]}["{_mermaid_label(n["label"])}"]')
    for src, dst, label in edges:
        lines.append(f'  {src} -->|"{_mermaid_label(label)}"| {dst}')
    if not edges:
        lines.append("  %% no transitions observed")
    return "\n".join(lines)


def _req_from_ep(ep: dict, *, note: str = "", label: str | None = None) -> dict:
    body = _beh.body_obj(ep, "reqBody")
    qp = query_params(ep)
    return {
        "endpoint": _key(ep),
        "method": str(ep.get("method") or "GET").upper(),
        "path": concrete_path(ep),
        "path_template": ep.get("path") or "/",
        "query": qp,
        "body": body if body is not None else (ep.get("reqBody") or None),
        "expect": {"status": ep.get("status"), "schema_keys": _beh.schema_keys(ep.get("resSchema"))},
        "evidence_refs": [_endpoint_ref(ep)],
        "label": label or ep.get("evidence") or "Observed",
        "note": note,
        "auth": ep.get("auth") or [],
        "pagination": ep.get("pagination") or [],
    }


def _step(order: int, kind: str, label: str, note: str, ep: dict | None = None,
          *, request: dict | None = None) -> dict:
    s = {"order": order, "kind": kind, "label": label, "note": note,
         "endpoint": _key(ep) if ep else None,
         "evidence_refs": [_endpoint_ref(ep)] if ep else [],
         "observed": ep is not None}
    if ep:
        s.update({"method": str(ep.get("method") or "GET").upper(), "path": concrete_path(ep),
                  "path_template": ep.get("path") or "/", "status": ep.get("status"),
                  "evidence": ep.get("evidence") or "Observed", "auth": ep.get("auth") or []})
        s["request"] = request or _req_from_ep(ep)
    return s


def _test_plan(wf_id: str, steps: list[dict]) -> list[dict]:
    """Executable offline test plan: one case per observed step, plus gap markers."""
    plan = []
    for i, s in enumerate(steps):
        if not s.get("observed") or not s.get("request"):
            plan.append({"id": f"{wf_id}-t{i + 1}", "name": f"{wf_id} step {s['order']}: {s['note'][:80]}",
                         "executable": False, "label": s.get("label", "Unverified"),
                         "gap": True, "note": "Not observed in evidence — requires an authorized experiment before it can be tested."})
            continue
        r = s["request"]
        plan.append({
            "id": f"{wf_id}-t{i + 1}",
            "name": f"{s['order']}. {r['method']} {r['path_template']}",
            "executable": True, "label": s.get("label", "Observed"),
            "request": {"method": r["method"], "path": r["path"], "query": r["query"],
                        "body": r["body"], "headers": {}},
            "expect": {"status": r["expect"].get("status"), "schema_keys": r["expect"].get("schema_keys")},
            "depends_on": [f"{wf_id}-t{i}"] if i > 0 and steps[i - 1].get("observed") else [],
            "note": "Replayable offline against a generated implementation; live execution requires authorization.",
            "evidence_refs": r["evidence_refs"],
        })
    return plan


# ------------------------------------------------------------------ workflow kinds
def _response_chain_workflows(inv: dict, by_key: dict[str, dict], findings: dict) -> list[dict]:
    out = []
    for i, ch in enumerate(findings.get("response_to_request_chains") or []):
        src, dst = by_key.get(ch.get("from")), by_key.get(ch.get("to"))
        steps, nodes, edges = [], [], []
        if src:
            steps.append(_step(len(steps) + 1, "request", "Inferred",
                               f"Call {ch['from']} and capture the returned identifier(s).", src))
            nodes.append({"id": "s0", "label": _key(src)})
        if dst:
            sid = f"s{len(steps)}"
            steps.append(_step(len(steps) + 1, "request", "Inferred",
                               f"Use the value(s) from the previous response in {ch['to']}.", dst))
            nodes.append({"id": sid, "label": _key(dst)})
            if len(nodes) > 1:
                edges.append(("s0", sid, "response value -> request"))
        if not steps:
            continue
        wf_id = f"wf-chain-{i + 1}"
        detail = ch.get("detail") or ""
        out.append({
            "id": wf_id, "kind": "request-sequence", "name": f"Chained sequence: {ch.get('from')} -> {ch.get('to')}",
            "label": ch.get("label", "Inferred"), "confidence": "Inferred from value reuse in captured evidence",
            "detail": detail, "state_dependencies": [{"from": ch.get("from"), "to": ch.get("to"),
                                                      "type": "response-value-reuse", "label": "Inferred"}],
            "steps": steps, "diagram": _diagram(nodes, edges), "test_plan": _test_plan(wf_id, steps),
            "evidence_refs": ch.get("refs") or [], "gaps": [],
            "note": "The values were observed being reused across captured requests. Whether the server enforces this order is Inferred, not proven.",
        })
    return out


def _resource_lifecycles(inv: dict, by_key: dict[str, dict]) -> list[dict]:
    """Collections with an item path (``/x`` + ``/x/{id}``) -> CRUD lifecycle."""
    endpoints = [e for e in inv.get("endpoints") or [] if e.get("method") not in ("TOOL", "WS")]
    items: dict[str, dict] = {}
    collections: dict[str, dict] = {}
    for e in endpoints:
        path = e.get("path") or ""
        if re.search(r"/\{[^/}]+\}$", path):
            base = path[:path.rfind("/")]
            items.setdefault(base, {})[_short_op(e)] = e
        else:
            collections.setdefault(path, {})[_short_op(e)] = e
    out = []
    for base in sorted(items):
        item_eps = items[base]
        coll_eps = collections.get(base, {})
        ops = []
        # ordering: create (POST collection), list (GET collection), read (GET item),
        # update (PUT/PATCH item), delete (DELETE item)
        if "POST" in coll_eps:
            ops.append(("create", coll_eps["POST"], "Observed", "Create a resource via the collection."))
        if "GET" in coll_eps:
            ops.append(("list", coll_eps["GET"], "Observed", "List resources in the collection."))
        if "GET" in item_eps:
            ops.append(("read", item_eps["GET"], "Observed", "Read a single resource by identifier."))
        for verb in ("PUT", "PATCH"):
            if verb in item_eps:
                ops.append(("update", item_eps[verb], "Observed", f"Update the resource via {verb}."))
        if "DELETE" in item_eps:
            ops.append(("delete", item_eps["DELETE"], "Observed", "Delete the resource."))
        # observed status-changing variant (e.g. 404 on missing id) is still an item endpoint
        if len(ops) < 2 and not (coll_eps or item_eps):
            continue
        if not ops:
            continue
        steps, nodes, edges, gaps = [], [], [], []
        expected = [("create", "POST", base), ("read", "GET", base + "/{id}"), ("update", "PATCH/PUT", base + "/{id}"), ("delete", "DELETE", base + "/{id}")]
        present = {o[0] for o in ops}
        order_names = [o[0] for o in ops]
        for idx, (name, ep, label, note) in enumerate(ops):
            nid = f"s{idx}"
            steps.append(_step(idx + 1, name, label, note, ep))
            nodes.append({"id": nid, "label": f"{name}: {_key(ep)}"})
            if idx > 0:
                edges.append((f"s{idx - 1}", nid, "next"))
        for want, verb, path in expected:
            if want not in present:
                gaps.append({"step": want, "expected": f"{verb} {path}", "label": "Unverified",
                             "note": f"No {want} operation was observed for {base}; it may exist but is not in the evidence."})
        wf_id = f"wf-lifecycle-{_safe_id(base)}"
        out.append({
            "id": wf_id, "kind": "resource-lifecycle", "name": f"Resource lifecycle: {base or '/'}",
            "label": "Inferred" if len(ops) > 1 else "Observed",
            "confidence": "Inferred from collection/item path structure",
            "detail": f"{len(ops)} observed operation(s) on {base}: {', '.join(order_names)}.",
            "state_dependencies": [{"type": "resource-identifier", "path": base + "/{id}", "label": "Inferred"},
                                   {"type": "lifecycle-order", "operations": order_names, "label": "Hypothesized"}],
            "steps": steps, "diagram": _diagram(nodes, edges), "test_plan": _test_plan(wf_id, steps),
            "evidence_refs": [_endpoint_ref(e) for _, e, _, _ in ops], "gaps": gaps,
            "note": "The ordering is a Hypothesized lifecycle pattern; only the listed operations were observed. Missing operations are gaps, not assumed behaviour.",
        })
    return out


def _short_op(ep: dict) -> str:
    return str(ep.get("method") or "GET").upper()


def _pagination_workflows(inv: dict, findings: dict) -> list[dict]:
    out = []
    eps = [e for e in inv.get("endpoints") or [] if e.get("pagination") and e.get("method") not in ("TOOL", "WS")]
    for i, ep in enumerate(eps):
        qp = query_params(ep)
        pag_keys = sorted(k for k in qp if k.lower() in PAGINATION_PARAMS)
        steps, nodes, edges, gaps = [], [], [], []
        nid = 0
        steps.append(_step(1, "request", "Observed", "Fetch the first captured page.", ep))
        nodes.append({"id": f"s{nid}", "label": f"page 1: {_key(ep)}"})
        nid += 1
        if pag_keys:
            # Build an inferred next-page variant by bumping numeric page-like params.
            q_next = dict(qp)
            bumped = None
            for k in pag_keys:
                if k.lower() in ("page", "offset", "skip") and str(qp[k]).isdigit():
                    q_next[k] = str(int(qp[k]) + 1)
                    bumped = k
                elif k.lower() in ("cursor", "after", "next") and qp[k]:
                    q_next[k] = "<next-cursor-from-response>"
                    bumped = k
            req = _req_from_ep(ep, note="Next page variant (not directly captured).", label="Hypothesized")
            req["query"] = q_next
            req["expect"] = {"status": None, "schema_keys": req["expect"].get("schema_keys")}
            steps.append({"order": 2, "kind": "request", "label": "Hypothesized", "endpoint": _key(ep),
                          "observed": False, "note": f"Request the next page by advancing '{bumped}' (unverified until captured).",
                          "evidence_refs": [_endpoint_ref(ep)], "request": req})
            nodes.append({"id": f"s{nid}", "label": f"page 2: {_key(ep)}"})
            edges.append((f"s{nid - 1}", f"s{nid}", f"advance {bumped}"))
            gaps.append({"step": "next-page", "expected": f"second-page request via {bumped}", "label": "Hypothesized",
                         "note": "No second page was captured; the next-page request and termination signal are Hypothesized."})
        else:
            gaps.append({"step": "pagination-control", "expected": "page/cursor parameter", "label": "Unverified",
                         "note": f"Pagination signals were found ({ep.get('pagination')}) but no explicit page/cursor parameter was captured."})
        gaps.append({"step": "termination", "expected": "last-page / has_more=false response", "label": "Hypothesized",
                     "note": "Page termination behaviour is not observable from a single captured page."})
        wf_id = f"wf-pagination-{i + 1}"
        out.append({
            "id": wf_id, "kind": "pagination", "name": f"Pagination: {_key(ep)}",
            "label": "Inferred", "confidence": "Inferred from observed pagination signals",
            "detail": f"Pagination signals: {', '.join(ep.get('pagination') or [])}.",
            "state_dependencies": [{"type": "page-parameter", "params": pag_keys or [], "label": "Observed"},
                                   {"type": "next-page", "label": "Hypothesized"}],
            "steps": steps, "diagram": _diagram(nodes, edges), "test_plan": _test_plan(wf_id, steps),
            "evidence_refs": [_endpoint_ref(ep)], "gaps": gaps,
            "note": "Only the captured page was observed. Next-page and termination behaviour are Hypothesized and must be confirmed by an authorized experiment.",
        })
    return out


def _auth_workflows(inv: dict, findings: dict) -> list[dict]:
    out = []
    by_path: dict[str, list[dict]] = {}
    for e in inv.get("endpoints") or []:
        by_path.setdefault(e.get("path") or "", []).append(e)
    for i, diff in enumerate(findings.get("auth_differences") or []):
        path = diff.get("endpoint_path")
        eps = by_path.get(path) or []
        steps, nodes, edges = [], [], []
        variants = sorted(eps, key=lambda e: (not (e.get("auth") or []), e.get("status") or 0))
        for idx, ep in enumerate(variants):
            authed = bool(ep.get("auth") or [])
            nid = f"s{idx}"
            steps.append(_step(idx + 1, "request", "Observed",
                               ("Authenticated request" if authed else "Unauthenticated request") +
                               f" using {ep.get('auth') or ['no auth']} -> status {ep.get('status')}.", ep))
            nodes.append({"id": nid, "label": f"{'auth' if authed else 'no-auth'} -> {ep.get('status')}"})
            if idx > 0:
                edges.append((f"s{idx - 1}", nid, "add/remove credentials"))
            if not authed and isinstance(ep.get("status"), int) and ep["status"] >= 400:
                for n in nodes:
                    if n["id"] == nid:
                        n["label"] = f"unauthenticated -> {ep.get('status')}"
        wf_id = f"wf-auth-{i + 1}"
        out.append({
            "id": wf_id, "kind": "auth-dependent", "name": f"Auth-dependent access: {path}",
            "label": "Observed", "confidence": "Observed differing auth between captured requests",
            "detail": f"Authentication differs between captured requests: {diff.get('variants')}.",
            "state_dependencies": [{"type": "credential", "variants": diff.get("variants"), "label": "Observed"}],
            "steps": steps, "diagram": _diagram(nodes, edges), "test_plan": _test_plan(wf_id, steps),
            "evidence_refs": diff.get("refs") or [], "gaps": [],
            "note": "Credentials are never stored in the plan; only the mechanism names are referenced.",
        })
    # Endpoints requiring auth with no observed unauthenticated variant -> single-step flow + gap.
    flagged = {d.get("endpoint_path") for d in findings.get("auth_differences") or []}
    seen = set()
    for e in inv.get("endpoints") or []:
        if e.get("auth") and (e.get("path") not in flagged) and e.get("path") not in seen and e.get("method") not in ("TOOL", "WS"):
            seen.add(e.get("path"))
            wf_id = f"wf-auth-req-{_safe_id(e.get('path') or 'root')}"
            steps = [_step(1, "request", "Observed", f"Request carrying {e.get('auth')} succeeded with status {e.get('status')}.", e)]
            gaps = [{"step": "unauthenticated", "expected": f"{e.get('method')} {e.get('path')} without credentials", "label": "Unverified",
                     "note": "No unauthenticated request was captured, so the failure mode (401 vs 403 vs public) is unknown."}]
            out.append({
                "id": wf_id, "kind": "auth-dependent", "name": f"Credentialed access: {_key(e)}",
                "label": "Observed", "confidence": "Observed credential mechanism; failure mode unverified",
                "detail": f"Mechanism(s) {e.get('auth')} observed on {_key(e)}.",
                "state_dependencies": [{"type": "credential", "mechanisms": e.get("auth"), "label": "Observed"}],
                "steps": steps, "diagram": _diagram([{"id": "s0", "label": f"{_key(e)} ({','.join(e.get('auth') or [])})"}], []),
                "test_plan": _test_plan(wf_id, steps), "evidence_refs": [_endpoint_ref(e)], "gaps": gaps,
                "note": "Only authenticated access was captured. The unauthenticated response is unknown and listed as a gap.",
            })
    return out


def _agent_tool_workflows(inv: dict) -> list[dict]:
    out = []
    tools = []
    art = inv.get("artifacts") or {}
    rep = art.get("agent_report") or inv.get("agent_report") or {}
    for t in (rep.get("tools") or []):
        if isinstance(t, dict) and t.get("name"):
            tools.append({"name": t["name"], "description": t.get("description", ""),
                          "input_schema": t.get("inputSchema") or {"type": "object"},
                          "source": t.get("source", "agent config"), "label": "Observed"})
    for e in inv.get("endpoints") or []:
        if e.get("method") == "TOOL" and not any(t["name"] == e.get("path") for t in tools):
            tools.append({"name": e.get("path"), "description": "", "input_schema": e.get("reqSchema") or {"type": "object"},
                          "source": e.get("source", ""), "label": e.get("evidence") or "Observed"})
    if tools:
        steps, nodes, edges = [], [], []
        for idx, t in enumerate(tools[:24]):
            req_schema = t.get("input_schema") or {}
            props = sorted((req_schema.get("properties") or {}).keys()) if isinstance(req_schema, dict) else []
            req_required = (req_schema.get("required") or []) if isinstance(req_schema, dict) else []
            nid = f"s{idx}"
            steps.append({
                "order": idx + 1, "kind": "tool-call", "label": t["label"], "observed": True,
                "endpoint": t["name"], "method": "TOOL", "path": t["name"], "path_template": t["name"],
                "status": None, "evidence": t["label"], "auth": [], "evidence_refs": [t["name"]],
                "note": f"Invoke declared tool '{t['name']}' with arguments matching its declared input schema.",
                "request": {"endpoint": t["name"], "method": "TOOL", "path": t["name"], "path_template": t["name"],
                            "query": {}, "body": {k: f"<{k}>" for k in req_required},
                            "expect": {"status": None, "schema_keys": props},
                            "evidence_refs": [t["name"]], "label": t["label"],
                            "note": "Argument names come from the declared input schema; the tool's output is not declared in the evidence unless captured.", "auth": [], "pagination": []},
            })
            nodes.append({"id": nid, "label": f"tool: {t['name']}"})
            if idx > 0:
                edges.append((f"s{idx - 1}", nid, "possible sequence"))
        wf_id = "wf-agent-tools"
        sources = sorted({t["source"] for t in tools if t.get("source")})
        out.append({
            "id": wf_id, "kind": "agent-tool-workflow", "name": f"Agent tool workflow ({len(tools)} declared tool(s))",
            "label": "Observed", "confidence": "Observed declared tools; invocation order is Hypothesized",
            "detail": f"Declared tools from {', '.join(sources) or 'agent config'}: {', '.join(t['name'] for t in tools)}.",
            "state_dependencies": [{"type": "agent-tool-registry", "tools": [t["name"] for t in tools], "label": "Observed"}],
            "steps": steps, "diagram": _diagram(nodes, edges), "test_plan": _test_plan(wf_id, steps),
            "evidence_refs": [t["name"] for t in tools],
            "gaps": [{"step": "tool-order", "expected": "observed tool-call transcript", "label": "Hypothesized",
                      "note": "No tool-call transcript was supplied, so any ordering between tools is Hypothesized; only the tool declarations are Observed."}],
            "tool_outcomes": rep.get("workflows") or [],
            "note": "Tool declarations are Observed from configuration. How the agent chooses or orders tools (and what each tool returns) is not in the evidence.",
        })
    return out


def reconstruct_workflows(inv: dict) -> dict:
    """Reconstruct all workflow families for an investigation with a Mermaid diagram + test plan."""
    endpoints = inv.get("endpoints") or []
    by_key = {_key(e): e for e in endpoints}
    findings = _beh.analyze_behavior(inv)
    workflows: list[dict] = []
    workflows += _response_chain_workflows(inv, by_key, findings)
    workflows += _resource_lifecycles(inv, by_key)
    workflows += _pagination_workflows(inv, findings)
    workflows += _auth_workflows(inv, findings)
    workflows += _agent_tool_workflows(inv)

    kind_counts: dict[str, int] = {}
    for w in workflows:
        kind_counts[w["kind"]] = kind_counts.get(w["kind"], 0) + 1

    # Combined overview diagram
    lines = ["flowchart TB"]
    for wi, w in enumerate(workflows):
        lines.append(f'  subgraph wf{wi}["{_mermaid_label(w["name"])}"]')
        for si, s in enumerate(w["steps"]):
            label = s.get("endpoint") or s.get("note", "")[:40]
            order = s.get("order")
            step_label = _mermaid_label(f"{order}. {label}")
            lines.append(f'    w{wi}s{si}["{step_label}"]')
            if si > 0:
                rel = "observed" if s.get("observed") else "hypothesized"
                lines.append(f"    w{wi}s{si - 1} -.->|{rel}| w{wi}s{si}")
        lines.append("  end")
    if not workflows:
        lines.append('  none["No workflows reconstructed from the supplied evidence"]')

    plan = []
    for w in workflows:
        plan += w["test_plan"]
    gaps = [{"workflow": w["id"], **g} for w in workflows for g in w.get("gaps") or []]
    labels: dict[str, int] = {}
    for p in plan:
        labels[p.get("label", "Unverified")] = labels.get(p.get("label", "Unverified"), 0) + 1

    result = {
        "investigation_id": inv.get("id"),
        "investigation": inv.get("title"),
        "count": len(workflows),
        "kind_counts": kind_counts,
        "workflows": workflows,
        "diagram": "\n".join(lines),
        "test_plan": plan,
        "test_plan_counts": {"total": len(plan), "executable": sum(1 for p in plan if p.get("executable")),
                             "gaps": sum(1 for p in plan if p.get("gap")), "by_label": labels},
        "gaps": gaps,
        "note": "Workflows are reconstructed from supplied evidence only. Observed = present in evidence; Inferred = deduced pattern; Hypothesized = needs an authorized experiment. Gaps are listed, never filled in.",
    }
    result["fingerprint"] = _fp({"workflows": [(w["id"], [s.get("endpoint") for s in w["steps"]], w["label"]) for w in workflows],
                                 "gaps": [(g["workflow"], g["step"]) for g in gaps]})
    return result
