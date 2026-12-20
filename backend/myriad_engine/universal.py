"""Universal Investigation Engine (Phase 3).

One coordinator over every target type, with ONE consistent result envelope:

  {
    "id", "title", "target_type", "target", "status", "created",
    "endpoints": [...],          # observed traffic / tools (Phase 1 format)
    "evidence": [...],           # every finding, labelled, with refs
    "graph": {...},              # nodes/edges (all edges evidence-labelled)
    "artifacts": {...},          # typed sub-results (repo, agent, pages, ...)
    "notes": [...], "permissions_used": [...]
  }

Evidence item: {"id", "kind", "label", "summary", "refs": [...], "source"}
label ∈ Observed | Inferred | Hypothesized | Unverified.

Target modules are real where a real input exists (HAR/OpenAPI/agent config/
repo/Playwright/mitm). For targets whose evidence you supply as files
(browser extensions, mobile/desktop traffic dumps, protocol captures) the
module parses the actual supplied artifacts — it never invents findings, and
reports "needs-evidence" honestly when the supplied data doesn't contain any.
"""
from __future__ import annotations

import datetime
import json
import re

from . import __version__
from .agents import analyze_agent_config
from .engine import parse_import, repo_analysis_text, uid
from .github import analyze_github_url, analyze_local_path
from .repolyze import analyze_codebase

EVIDENCE_LABELS = ("Observed", "Inferred", "Hypothesized", "Unverified")

# Registry: target_type -> {title, inputs, permissions, description}
TARGETS = {
    "api": {"title": "API (traffic/spec import)", "inputs": ["har", "openapi", "urls"],
            "permissions": ["read:supplied-evidence"], "description": "HAR, OpenAPI, URL/route lists."},
    "website": {"title": "Website (Playwright)", "inputs": ["url"],
                "permissions": ["network:target-host", "browser:chromium"], "description": "Authorized crawl + network capture."},
    "repository": {"title": "Repository / SDK / library", "inputs": ["git-url", "local-path"],
                   "permissions": ["filesystem:read-target", "network:git-clone"], "description": "AST analysis, call/dep graphs, route→handler, auth, DB relations."},
    "agent": {"title": "AI agent configuration", "inputs": ["agent-config-json"],
              "permissions": ["read:supplied-evidence"], "description": "Hermes/Claude/OpenAI/MCP agent configs, skills, tool registries."},
    "mcp-server": {"title": "MCP server", "inputs": ["mcp-config-json", "mcp-tools-list"],
                   "permissions": ["read:supplied-evidence"], "description": "MCP server configs and tools/list responses."},
    "protocol": {"title": "Protocol capture (WS/gRPC/JSON-RPC)", "inputs": ["har", "text-log"],
                 "permissions": ["read:supplied-evidence"], "description": "WebSocket frames, JSON-RPC, gRPC-ish text logs → operations/events."},
    "browser-extension": {"title": "Browser extension (unpacked source)", "inputs": ["local-path"],
                          "permissions": ["filesystem:read-target"], "description": "manifest.json permissions/host_permissions, background/content scripts, fetched endpoints."},
    "mobile-traffic": {"title": "Mobile app traffic", "inputs": ["har", "mitm-flows"],
                       "permissions": ["read:supplied-evidence"], "description": "HAR/flows captured from your own device via mitmproxy."},
    "desktop-traffic": {"title": "Desktop app traffic", "inputs": ["har", "mitm-flows"],
                        "permissions": ["read:supplied-evidence"], "description": "HAR/flows captured from your own desktop app via mitmproxy."},
}


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _ev(kind, label, summary, refs=None, source=""):
    return {"id": uid(), "kind": kind, "label": label, "summary": summary,
            "refs": refs or [], "source": source}


def _envelope(target_type, title, target, endpoints, evidence, artifacts, notes, permissions):
    return {
        "id": uid(), "title": title, "target_type": target_type, "target": target,
        # Phase 1/2 compatibility fields (frontend + old API consumers):
        "kind": TARGETS.get(target_type, {}).get("title", target_type),
        "status": "Complete" if (endpoints or evidence or artifacts) else "Needs evidence",
        "created": _now(), "engine_version": __version__,
        "endpoints": endpoints, "evidence": evidence, "artifacts": artifacts,
        "notes": notes, "permissions_used": permissions,
        "repo": artifacts.get("repo_text"),  # Phase 1 field name
    }


def _graph_from(result: dict) -> dict:
    """Build the investigation graph; every edge carries evidence refs or an Inferred label."""
    from .graph import build_graph
    return build_graph(result)


# ---------------- target modules ----------------

def run_api(title, data, target="", authorized=True):
    parsed = parse_import(data)
    ev = [_ev("endpoint", e["evidence"], f"{e['method']} {e['path']} ({e.get('status')})",
              refs=[e["url"] or e["path"]], source=e.get("source", "")) for e in parsed["endpoints"]]
    for n in parsed["notes"]:
        ev.append(_ev("note", "Observed", n))
    return _envelope("api", title, target, parsed["endpoints"], ev, {}, parsed["notes"], ["read:supplied-evidence"])


def run_website(title, url, authorized=False, max_pages=3):
    from .website import investigate_website
    if not authorized:
        raise PermissionError("authorized=true is required for active website investigation (you must own the site or be authorized to inspect it).")
    r = investigate_website(url, authorized=True, max_pages=max(1, min(int(max_pages), 10)))
    if r.get("error"):
        raise RuntimeError(r["error"])
    ev = [_ev("page", "Observed", f"Page {p['url']} → {p.get('status')} ({p.get('title')})", refs=[p["url"]], source="Playwright capture")
          for p in r["pages"]]
    ev += [_ev("endpoint", e["evidence"], f"{e['method']} {e['path']} ({e.get('status')})", refs=[e["url"] or e["path"]], source="Playwright capture")
           for e in r["endpoints"]]
    intel = r.get("site_intel") or {}
    sitemap = r.get("sitemap") or {}
    for fm in intel.get("forms") or []:
        names = [x["name"] for x in fm.get("fields") or [] if x.get("name")]
        ev.append(_ev("form", "Observed",
                      f"Form on {fm.get('page')} → {(fm.get('method') or 'get').upper()} {fm.get('action_url') or '(self)'} with {len(names)} field(s)" +
                      ("; state-changing (never auto-submitted)" if fm.get("state_changing") else ""),
                      refs=[fm.get("page", "")], source="page HTML (Playwright)"))
    for rel in (intel.get("page_endpoint_relations") or [])[:60]:
        ev.append(_ev("page-endpoint", rel["label"], f"Page {rel['page']} → {rel['endpoint']} ({rel['relation'].replace('_', ' ')})",
                      refs=rel.get("refs") or [], source="page/endpoint association"))
    for sm in sitemap.get("sitemap_urls") or []:
        ev.append(_ev("sitemap", "Observed", f"Sitemap entry: {sm}", refs=[sm], source="sitemap.xml"))
    if not sitemap.get("sitemap_urls"):
        ev.append(_ev("sitemap", "Unverified", "No sitemap URLs discovered (robots.txt / sitemap.xml absent or empty)."))
    artifacts = {"pages": r["pages"], "site_intel": intel, "sitemap": sitemap}
    return _envelope("website", title, url, r["endpoints"], ev, artifacts, r["notes"],
                     ["network:target-host", "browser:chromium"])


def run_repository(title, target="", path="", authorized=True):
    if path:
        analysis = analyze_local_path(path)
        code = analyze_codebase(path)
        tgt = path
    elif target:
        analysis = analyze_github_url(target.split("#")[0]) if False else None
        # git URL: clone once, analyze both layers
        import tempfile
        import subprocess
        import os
        with tempfile.TemporaryDirectory(prefix="myriad-repo-") as td:
            dest = os.path.join(td, "repo")
            url = target if re.match(r"https?://|git@", target) else f"https://github.com/{target.strip('/')}"
            proc = subprocess.run(["git", "clone", "--depth", "1", "--quiet", url, dest],
                                  capture_output=True, text=True, timeout=300)
            if proc.returncode != 0:
                raise RuntimeError(f"git clone failed: {(proc.stderr or '')[:400]}")
            analysis = analyze_local_path(dest)
            code = analyze_codebase(dest)
        analysis["source"] = target
        tgt = target
    else:
        raise ValueError("Provide a git URL (target) or a local path.")
    ev = []
    for lang, n in (analysis.get("languages") or {}).items():
        ev.append(_ev("language", "Observed", f"{lang}: {n} files", source="repository scan"))
    for fw in code.get("frameworks", []):
        ev.append(_ev("framework", "Inferred", f"Framework detected: {fw}", refs=analysis.get("routes_sample", [])[:3], source="AST/import analysis"))
    for r in code.get("routes", []):
        ev.append(_ev("route", "Observed", f"{r['method']} {r['path']} → {r['handler']} ({r['file']}:{r['line']})",
                      refs=[f"{r['file']}:{r['line']}"], source="AST route decorator/call"))
    for sig, on in (code.get("signals") or {}).items():
        if on:
            ev.append(_ev("signal", "Inferred", f"{sig} present in codebase", source="AST/text signals"))
    artifacts = {"repo": analysis, "codebase": code}
    endpoints = [{"id": uid(), "method": r["method"], "url": r["path"], "host": "", "path": r["path"], "query": "",
                  "status": None, "evidence": "Observed", "source": f"AST handler {r['handler']} ({r['file']}:{r['line']})",
                  "reqHeaders": {}, "resHeaders": {}, "reqBody": "", "resBody": "",
                  "resSchema": None, "reqSchema": None, "auth": [], "pagination": [], "graphql": "graphql" in r["path"], "errorSample": "", "count": 1}
                 for r in code.get("routes", [])]
    return _envelope("repository", title, tgt, endpoints, ev, artifacts,
                     [analysis.get("evidence", ""), f"Call graph: {len(code.get('call_graph', {}).get('nodes', []))} functions, {len(code.get('call_graph', {}).get('edges', []))} call edges (AST)."],
                     ["filesystem:read-target"] + (["network:git-clone"] if target else []))


def run_agent(title, data, target="", kind="agent"):
    report = analyze_agent_config(data)
    ev = []
    for t in report["tools"]:
        ev.append(_ev("tool", "Observed", f"Tool {t['name']} ({t['source']})", refs=[t["name"]], source="agent config"))
    for s in report["servers"]:
        ev.append(_ev("mcp-server", "Observed", f"MCP server {s['name']} via {s.get('transport')}", refs=[s["name"]], source="agent config"))
    for prov in report["providers"]:
        ev.append(_ev("provider", "Inferred", f"Model provider signal: {prov}", source="config text"))
    endpoints = [{"id": uid(), "method": "TOOL", "url": "", "host": "", "path": t["name"], "query": "", "status": None,
                  "evidence": "Observed", "source": f"Agent config ({t['source']})", "reqHeaders": {}, "resHeaders": {},
                  "reqBody": "", "resBody": "", "resSchema": t.get("inferredInputTypes"), "reqSchema": t.get("inputSchema"),
                  "auth": [], "pagination": [], "graphql": False, "errorSample": "", "count": 1} for t in report["tools"]]
    env = _envelope(kind, title, target, endpoints, ev, {"agent_report": report}, report["notes"], ["read:supplied-evidence"])
    # Back-compat: Phase 2 stored the report under agent_report at top level too.
    env["agent_report"] = report
    return env


def run_protocol(title, data, target=""):
    """Parse WS/JSON-RPC/gRPC-ish text logs and HAR websocket entries into operations/events."""
    ops, ev, notes = [], [], []
    # JSON-RPC / JSON lines
    for ln in (data or "").splitlines():
        ln = ln.strip()
        if not ln.startswith("{"):
            continue
        try:
            obj = json.loads(ln)
        except Exception:
            continue
        if isinstance(obj, dict) and "method" in obj and ("jsonrpc" in obj or "id" in obj):
            m = str(obj["method"])
            ops.append({"id": uid(), "kind": "json-rpc-method", "name": m, "evidence": "Observed",
                        "detail": ln[:300]})
            ev.append(_ev("rpc-method", "Observed", f"JSON-RPC method {m}", refs=[m], source="protocol log"))
        elif isinstance(obj, dict) and ("event" in obj or "type" in obj):
            name = str(obj.get("event") or obj.get("type"))
            ops.append({"id": uid(), "kind": "event", "name": name, "evidence": "Observed", "detail": ln[:300]})
            ev.append(_ev("event", "Observed", f"Event {name}", refs=[name], source="protocol log"))
    for m in re.finditer(r"\bws://|wss://([^\s\"']+)", data or ""):
        ops.append({"id": uid(), "kind": "websocket-endpoint", "name": m.group(0)[:200], "evidence": "Observed", "detail": ""})
        ev.append(_ev("websocket", "Observed", f"WebSocket endpoint {m.group(0)[:120]}", refs=[m.group(0)[:200]], source="protocol log"))
    for m in re.finditer(r"(?:rpc|grpc)\s+([A-Za-z0-9_./-]+)", data or "", re.I):
        name = m.group(1)
        if not any(o["name"] == name for o in ops):
            ops.append({"id": uid(), "kind": "rpc-service-method", "name": name, "evidence": "Observed", "detail": ""})
            ev.append(_ev("rpc-method", "Observed", f"RPC method {name}", refs=[name], source="protocol log"))
    if not ops:
        notes.append("No JSON-RPC methods, events, WebSocket URLs or RPC names found in the supplied protocol data. Capture a WS frame log, JSON-RPC transcript, or HAR with websocket entries.")
        ev.append(_ev("note", "Unverified", "No protocol operations could be extracted from the supplied data."))
    else:
        notes.append(f"Extracted {len(ops)} protocol operation(s)/event(s) from supplied data.")
    endpoints = [{"id": o["id"], "method": "WS" if o["kind"] == "websocket-endpoint" else "TOOL", "url": "", "host": "",
                  "path": o["name"], "query": "", "status": None, "evidence": "Observed", "source": "protocol log",
                  "reqHeaders": {}, "resHeaders": {}, "reqBody": o.get("detail", ""), "resBody": "",
                  "resSchema": None, "reqSchema": None, "auth": [], "pagination": [], "graphql": False, "errorSample": "", "count": 1}
                 for o in ops]
    return _envelope("protocol", title, target, endpoints, ev, {"operations": ops}, notes, ["read:supplied-evidence"])


def run_browser_extension(title, path, authorized=True):
    import os
    manifest_path = os.path.join(path, "manifest.json")
    if not os.path.isfile(manifest_path):
        raise ValueError(f"No manifest.json in {path} — point this module at an unpacked extension directory you own/are authorized to inspect.")
    manifest = json.loads(open(manifest_path, encoding="utf-8", errors="replace").read())
    ev, notes = [], []
    name = manifest.get("name", "?")
    ev.append(_ev("extension", "Observed", f"Extension '{name}' MV{manifest.get('manifest_version')} v{manifest.get('version')}", refs=["manifest.json"], source="manifest.json"))
    perms = (manifest.get("permissions") or []) + (manifest.get("optional_permissions") or [])
    for p in perms:
        ev.append(_ev("permission", "Observed", f"Permission: {p}", refs=["manifest.json"], source="manifest.json"))
    hosts = manifest.get("host_permissions") or manifest.get("matches") or []
    for h in hosts:
        ev.append(_ev("host-permission", "Observed", f"Host access: {h}", refs=["manifest.json"], source="manifest.json"))
    scripts = []
    for key in ("background", "content_scripts", "action", "side_panel"):
        if key in manifest:
            scripts.append(key)
    code = analyze_codebase(path)
    endpoints = []
    for r in code.get("routes", []):
        endpoints.append({"id": uid(), "method": r["method"], "url": r["path"], "host": "", "path": r["path"], "query": "",
                          "status": None, "evidence": "Observed", "source": f"{r['file']}:{r['line']}",
                          "reqHeaders": {}, "resHeaders": {}, "reqBody": "", "resBody": "", "resSchema": None,
                          "reqSchema": None, "auth": [], "pagination": [], "graphql": False, "errorSample": "", "count": 1})
        ev.append(_ev("fetched-url", "Observed", f"{r['method']} {r['path']} ({r['file']}:{r['line']})", refs=[f"{r['file']}:{r['line']}"], source="source scan"))
    notes.append(f"Extension surface: {len(perms)} permission(s), {len(hosts)} host-pattern(s), components: {', '.join(scripts) or 'none in manifest'}.")
    notes.append("Traffic endpoints are from source URLs the code fetches (Observed in source); runtime behavior needs a captured HAR.")
    return _envelope("browser-extension", title, path, endpoints, ev,
                     {"manifest": manifest, "codebase": code}, notes, ["filesystem:read-target"])


def run_traffic(title, data, target_type, target=""):
    """Mobile/desktop traffic: identical engine to API import, labelled by capture origin."""
    parsed = parse_import(data)
    ev = [_ev("endpoint", e["evidence"], f"{e['method']} {e['path']} ({e.get('status')})",
              refs=[e["url"] or e["path"]], source=e.get("source", "")) for e in parsed["endpoints"]]
    src = "mobile app traffic (via your mitmproxy capture)" if target_type == "mobile-traffic" else "desktop app traffic (via your mitmproxy capture)"
    notes = [f"Source: {src}. Import HAR exported from mitmproxy/browser tools of YOUR device.", *parsed["notes"]]
    env = _envelope(target_type, title, target, parsed["endpoints"], ev, {}, notes, ["read:supplied-evidence"])
    return env


def investigate(target_type: str, *, title="Investigation", data="", target="", path="",
                authorized=False, max_pages=3) -> dict:
    """Central dispatch — every target type returns the same envelope (+ graph)."""
    tt = (target_type or "api").lower()
    if tt == "api":
        if not authorized:
            raise PermissionError("authorized=true is required. Only investigate systems you own or are authorized to assess.")
        result = run_api(title, data, target)
    elif tt == "website":
        result = run_website(title, target or data, authorized=authorized, max_pages=max_pages)
    elif tt == "repository":
        result = run_repository(title, target=target, path=path, authorized=authorized)
    elif tt == "agent":
        result = run_agent(title, data, target, kind="agent")
    elif tt == "mcp-server":
        result = run_agent(title, data, target, kind="mcp-server")
    elif tt == "protocol":
        result = run_protocol(title, data, target)
    elif tt == "browser-extension":
        result = run_browser_extension(title, path or target)
    elif tt in ("mobile-traffic", "desktop-traffic"):
        result = run_traffic(title, data, tt, target)
    else:
        raise ValueError(f"Unknown target_type '{target_type}'. Known: {sorted(TARGETS)}")
    result["graph"] = _graph_from(result)
    # Back-compat: Phase 2 repo_text summary
    if result["target_type"] == "repository" and result["artifacts"].get("codebase"):
        result.setdefault("repo", repo_analysis_text("\n".join(
            [result["target"]] + [r["path"] for r in result["artifacts"]["codebase"].get("routes", [])])))
    return result
