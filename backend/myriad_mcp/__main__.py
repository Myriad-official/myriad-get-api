"""MYRIAD MCP server — persistent, stdio JSON-RPC MCP implementation (stdlib only).

Run:  MYRIAD_DB=data/myriad.db python -m myriad_mcp
Register with any MCP client, e.g. Claude/Cursor config:

  { "mcpServers": { "myriad": {
      "command": "python", "args": ["-m", "myriad_mcp"],
      "cwd": "/path/to/project/backend", "env": {"MYRIAD_DB": "data/myriad.db"} } } }

Implements the MCP lifecycle: initialize, notifications/initialized, ping,
tools/list, tools/call. All tools share the investigation engine + SQLite
store with the FastAPI backend, so MCP-created investigations appear in the
web UI and vice versa. Active tools (website crawl, request send) require
authorized=true in their arguments — MYRIAD never acts without consent.
"""
from __future__ import annotations

import datetime
import json
import sys

from myriad_engine import __version__
from myriad_engine.agents import analyze_agent_config
from myriad_engine.ai import ai_enabled, explain_investigation
from myriad_engine.codegen import LANGUAGES, generate
from myriad_engine.engine import parse_import, to_openapi, uid
from myriad_engine.exports import har_of, to_markdown, to_postman
from myriad_engine.github import analyze_github_url, analyze_local_path
from myriad_engine.mitm import MitmCapture, flows_file_to_har, mitmproxy_available
from myriad_engine.store import Store
from myriad_engine.website import investigate_website, playwright_available

store = Store()
mitm = MitmCapture()


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


TOOLS = [
    {"name": "myriad_health", "description": "MYRIAD backend health + capability detection (Playwright/mitmproxy/AI).",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "myriad_list_investigations", "description": "List all persisted investigations (id, title, kind, status, endpoint count).",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "myriad_get_investigation", "description": "Fetch one investigation by id with full endpoints and evidence.",
     "inputSchema": {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}},
    {"name": "myriad_import_data", "description": "Import evidence text (HAR JSON, OpenAPI JSON, agent/MCP config JSON, URL/route list) and create a persisted investigation. Secrets are redacted.",
     "inputSchema": {"type": "object", "required": ["data", "authorized"],
                     "properties": {"title": {"type": "string"}, "kind": {"type": "string"},
                                    "target": {"type": "string"}, "data": {"type": "string"},
                                    "authorized": {"type": "boolean"}}}},
    {"name": "myriad_investigate_website", "description": "Playwright-crawl an authorized website: capture network traffic, map links, discover frontend->backend API calls. Requires authorized=true.",
     "inputSchema": {"type": "object", "required": ["url", "authorized"],
                     "properties": {"url": {"type": "string"}, "title": {"type": "string"},
                                    "max_pages": {"type": "integer"}, "authorized": {"type": "boolean"}}}},
    {"name": "myriad_analyze_repository", "description": "Analyze a GitHub/git URL (public clone) or local path: languages, manifests, dependencies, routes, auth/OpenAPI/GraphQL/WS/MCP signals.",
     "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}, "path": {"type": "string"},
                                                      "title": {"type": "string"}}}},
    {"name": "myriad_analyze_agent", "description": "Analyze an AI agent / MCP server config JSON: tools + input schemas, MCP servers/transports, provider hints, compatibility verdict.",
     "inputSchema": {"type": "object", "required": ["config_text"],
                     "properties": {"config_text": {"type": "string"}}}},
    {"name": "myriad_export", "description": "Export an investigation as openapi | postman | markdown | har.",
     "inputSchema": {"type": "object", "required": ["id", "format"],
                     "properties": {"id": {"type": "string"},
                                    "format": {"type": "string", "enum": ["openapi", "postman", "markdown", "har"]}}}},
    {"name": "myriad_generate_code", "description": "Generate a client/adapter (TypeScript, JavaScript, Python, Go, Rust, Java, PHP, C#, MCP Server JSON) for an endpoint of an investigation.",
     "inputSchema": {"type": "object", "required": ["id", "language"],
                     "properties": {"id": {"type": "string"}, "language": {"type": "string"},
                                    "endpoint_path": {"type": "string"}, "base_url": {"type": "string"}}}},
    {"name": "myriad_send_request", "description": "Send one HTTP request (server-side replay, no CORS limits) to a system you own/are authorized to test. Requires authorized=true. Recorded in history.",
     "inputSchema": {"type": "object", "required": ["url", "authorized"],
                     "properties": {"method": {"type": "string"}, "url": {"type": "string"},
                                    "headers": {"type": "object"}, "body": {"type": "string"},
                                    "authorized": {"type": "boolean"}}}},
    {"name": "myriad_mitm_status", "description": "mitmproxy availability + capture subprocess status.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "myriad_mitm_start", "description": "Start local mitmdump capture on a port (traffic from your OWN devices only).",
     "inputSchema": {"type": "object", "properties": {"port": {"type": "integer"}}}},
    {"name": "myriad_mitm_stop", "description": "Stop the MYRIAD-owned mitmdump capture.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "myriad_mitm_import", "description": "Convert a mitmproxy flows file to HAR and import it as an investigation.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "title": {"type": "string"}}}},
    {"name": "myriad_ask_ai", "description": "Ask the optionally-configured OpenAI-compatible AI provider about an investigation (evidence-only, labelled). Returns enabled=false instructions if unconfigured.",
     "inputSchema": {"type": "object", "required": ["id"],
                     "properties": {"id": {"type": "string"}, "question": {"type": "string"}}}},
    # ---- Phase 3 tools ----
    {"name": "myriad_universal_investigate", "description": "Universal engine: investigate api|website|repository|agent|mcp-server|protocol|browser-extension|mobile-traffic|desktop-traffic with one consistent evidence/graph envelope. Active targets require authorized=true.",
     "inputSchema": {"type": "object", "required": ["target_type"],
                     "properties": {"target_type": {"type": "string"}, "title": {"type": "string"},
                                    "data": {"type": "string"}, "target": {"type": "string"},
                                    "path": {"type": "string"}, "authorized": {"type": "boolean"},
                                    "max_pages": {"type": "integer"}}}},
    {"name": "myriad_get_graph", "description": "Investigation graph (nodes/edges; every edge evidence-labelled Observed or Inferred with refs).",
     "inputSchema": {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}},
    {"name": "myriad_search_evidence", "description": "Search evidence across all investigations.",
     "inputSchema": {"type": "object", "required": ["query"], "properties": {"query": {"type": "string"}}}},
    {"name": "myriad_ask_assistant", "description": "Evidence-grounded assistant: answer questions with citations; suggest experiments via myriad_suggest_experiments.",
     "inputSchema": {"type": "object", "required": ["question"],
                     "properties": {"question": {"type": "string"}, "id": {"type": "string"}}}},
    {"name": "myriad_suggest_experiments", "description": "Gap-driven authorized next experiments for an investigation (labelled Hypothesized).",
     "inputSchema": {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}},
    {"name": "myriad_compare_investigations", "description": "Compare two investigations: endpoint/tool diffs + schema differences.",
     "inputSchema": {"type": "object", "required": ["a", "b"],
                     "properties": {"a": {"type": "string"}, "b": {"type": "string"}}}},
    {"name": "myriad_analyze_agent_v2", "description": "Framework-aware agent analysis (Hermes/Claude/OpenAI/MCP): formats, providers, tool registry, workflows, generated adapters (MCP/OpenAI/Claude).",
     "inputSchema": {"type": "object", "required": ["config_text"],
                     "properties": {"config_text": {"type": "string"}}}},
    {"name": "myriad_run_plugin", "description": "Run a MYRIAD plugin (isolated subprocess) with explicit permission grants.",
     "inputSchema": {"type": "object", "required": ["plugin_dir"],
                     "properties": {"plugin_dir": {"type": "string"}, "investigation_id": {"type": "string"},
                                    "allow_permissions": {"type": "array", "items": {"type": "string"}}}}},
    {"name": "myriad_schema_drift", "description": "Schema drift + endpoint changes between two investigations.",
     "inputSchema": {"type": "object", "required": ["a", "b"],
                     "properties": {"a": {"type": "string"}, "b": {"type": "string"}}}},
    {"name": "myriad_reproducibility", "description": "Reproducibility manifest (fingerprints) for an investigation.",
     "inputSchema": {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}},
    # ---- Phase 4 tools ----
    {"name": "myriad_autonomous_plan", "description": "Create an autonomous investigation plan (task DAG with specialist investigators, approval gates, retries/limits). Does not execute anything yet.",
     "inputSchema": {"type": "object", "required": ["target_type"],
                     "properties": {"target_type": {"type": "string"}, "title": {"type": "string"},
                                    "target": {"type": "string"}, "data": {"type": "string"},
                                    "path": {"type": "string"}, "authorized": {"type": "boolean"},
                                    "existing_investigation_id": {"type": "string"}}}},
    {"name": "myriad_autonomous_execute", "description": "Execute a planned autonomous run. Tasks complete only with real output; active/state-changing tasks stop at approval gates (status awaiting_approval).",
     "inputSchema": {"type": "object", "required": ["run_id"], "properties": {"run_id": {"type": "string"}}}},
    {"name": "myriad_autonomous_resume", "description": "Resume an autonomous run from its checkpoint; completed tasks are not re-executed.",
     "inputSchema": {"type": "object", "required": ["run_id"], "properties": {"run_id": {"type": "string"}}}},
    {"name": "myriad_autonomous_cancel", "description": "Cancel an autonomous run (recorded; pending tasks are cancelled, completed work is kept).",
     "inputSchema": {"type": "object", "required": ["run_id"], "properties": {"run_id": {"type": "string"}}}},
    {"name": "myriad_autonomous_approve", "description": "Explicitly approve or reject an approval-gated task (active probe / form submit / request send / website interact) in a run.",
     "inputSchema": {"type": "object", "required": ["run_id", "task_id"],
                     "properties": {"run_id": {"type": "string"}, "task_id": {"type": "string"},
                                    "approve": {"type": "boolean"}}}},
    {"name": "myriad_list_runs", "description": "List autonomous runs with status and task completion counts.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "myriad_get_behavior", "description": "Deep behavioral analysis of an investigation (parameter variants, state/auth/pagination differences, response->request chains).",
     "inputSchema": {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}},
    {"name": "myriad_get_relationships", "description": "API relationship graph (shared params, resource refs, pagination chains, auth deps, common schemas, version variants). Every edge is evidence-labelled.",
     "inputSchema": {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}},
    {"name": "myriad_get_report", "description": "Professional evidence-linked report (markdown + structured) for an investigation.",
     "inputSchema": {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}},
    {"name": "myriad_reconstruct_sdk", "description": "SDK Reconstruction Engine: typed multi-language client package (Python/TypeScript/Go) from verified endpoints only, with Python fixture validation.",
     "inputSchema": {"type": "object", "required": ["id"],
                     "properties": {"id": {"type": "string"}, "languages": {"type": "array", "items": {"type": "string"}},
                                    "base_url": {"type": "string"}, "include_unverified": {"type": "boolean"}}}},
    {"name": "myriad_agent_reconstruction_lab", "description": "Agent Reconstruction Lab: MCP/OpenAI/Claude adapters strictly from declared (Observed) tools. No proprietary-internals claims.",
     "inputSchema": {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}},
    {"name": "myriad_memory_remember", "description": "Store a project-scoped investigation-memory fact (labelled).",
     "inputSchema": {"type": "object", "required": ["project", "key"],
                     "properties": {"project": {"type": "string"}, "key": {"type": "string"},
                                    "kind": {"type": "string"}, "value": {}, "label": {"type": "string"}}}},
    {"name": "myriad_memory_recall", "description": "Recall project memory: facts, recorded failures, open questions.",
     "inputSchema": {"type": "object", "required": ["project"], "properties": {"project": {"type": "string"}}}},
    {"name": "myriad_memory_absorb", "description": "Fold an investigation's verified facts into project memory (invalidates stale facts when schema fingerprints change).",
     "inputSchema": {"type": "object", "required": ["project", "id"],
                     "properties": {"project": {"type": "string"}, "id": {"type": "string"}}}},
    {"name": "myriad_monitoring_compare", "description": "Opt-in change monitoring: reproducible diff between two investigation snapshots (endpoints, schemas, auth, tools, architecture).",
     "inputSchema": {"type": "object", "required": ["a", "b"],
                     "properties": {"a": {"type": "string"}, "b": {"type": "string"}}}},
    # ---- Phase 5 tools ----
    {"name": "myriad_get_contracts", "description": "Retrieve verified request/response contracts, state dependencies, and explicit unsupported/unknown lists for an investigation (Phase 5).",
     "inputSchema": {"type": "object", "required": ["id"],
                     "properties": {"id": {"type": "string"}, "include_unverified": {"type": "boolean"}}}},
    {"name": "myriad_generate_compat_implementation", "description": "Generate a standalone fixture-backed compatible implementation (compat_impl.py + tests + README). Reproduces recorded responses; unknown operations return 501. Not a complete reimplementation.",
     "inputSchema": {"type": "object", "required": ["id"],
                     "properties": {"id": {"type": "string"}, "include_unverified": {"type": "boolean"}}}},
    {"name": "myriad_validate_compat_implementation", "description": "Replay an investigation's fixtures offline against the generated (or a supplied) compatible implementation, run its tests in an isolated subprocess, and return separate dimension scores.",
     "inputSchema": {"type": "object", "required": ["id"],
                     "properties": {"id": {"type": "string"}, "include_unverified": {"type": "boolean"},
                                    "source": {"type": "string", "description": "optional compat_impl.py source to validate instead of generating one"}}}},
    {"name": "myriad_compat_score", "description": "Separate compatibility scores (endpoint coverage, schema, response, error, workflow, auth config) with verified/inferred/unsupported/unknown counts. Never combined into an overall score.",
     "inputSchema": {"type": "object", "required": ["id"],
                     "properties": {"id": {"type": "string"}, "include_unverified": {"type": "boolean"}}}},
    {"name": "myriad_detect_interfaces", "description": "Detect interface kinds present in the evidence: rest, graphql, jsonrpc, websocket, mcp-server, agent-tools, sdk, webhook.",
     "inputSchema": {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}},
    {"name": "myriad_generate_adapter", "description": "Universal Adapter Generator: generate an adapter for a kind (rest, graphql, jsonrpc, websocket, mcp-server, agent-tools, sdk, webhook) in a language (python, typescript, javascript, go, rust). Python adapters are validated offline.",
     "inputSchema": {"type": "object", "required": ["id", "kind", "language"],
                     "properties": {"id": {"type": "string"}, "kind": {"type": "string"}, "language": {"type": "string"},
                                    "include_unverified": {"type": "boolean"}}}},
    {"name": "myriad_export_adapter", "description": "Export a generated adapter bundle: file map + manifest (kind, language, operations, validation, limitations).",
     "inputSchema": {"type": "object", "required": ["id", "kind", "language"],
                     "properties": {"id": {"type": "string"}, "kind": {"type": "string"}, "language": {"type": "string"},
                                    "include_unverified": {"type": "boolean"}}}},
    {"name": "myriad_reconstruct_workflows", "description": "Workflow Reconstruction: request sequences, resource lifecycles, pagination, auth-dependent flows and agent tool workflows with a Mermaid diagram and executable offline test plan; unobserved steps listed as gaps.",
     "inputSchema": {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}},
    {"name": "myriad_fixture_replay", "description": "Replay offline fixtures (default, no network) against the generated compatible implementation, or against an authorised live target (requires authorized=true and base_url; captured credentials are never replayed).",
     "inputSchema": {"type": "object", "required": ["id"],
                     "properties": {"id": {"type": "string"}, "mode": {"type": "string", "enum": ["offline", "live"]},
                                    "base_url": {"type": "string"}, "authorized": {"type": "boolean"},
                                    "include_unverified": {"type": "boolean"}}}},
    {"name": "myriad_compat_compare", "description": "Differential comparison of two investigations across request, response, schema, error, header-name and auth-config dimensions, with a reproducible fingerprint.",
     "inputSchema": {"type": "object", "required": ["a", "b"],
                     "properties": {"a": {"type": "string"}, "b": {"type": "string"}}}},
    {"name": "myriad_build_integration", "description": "Universal Integration Builder: complete package with Python/TypeScript SDK, MCP server, agent tool adapters, CLI, webhook client, docs, examples, license and independently executed tests.",
     "inputSchema": {"type": "object", "required": ["id"],
                     "properties": {"id": {"type": "string"}, "languages": {"type": "array", "items": {"type": "string"}},
                                    "include_unverified": {"type": "boolean"}, "token_env": {"type": "string"}}}},
    {"name": "myriad_marketplace_search", "description": "Search the local plugin marketplace catalog by keyword, target type or permission.",
     "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "target": {"type": "string"},
                                                      "permission": {"type": "string"}, "compatible_only": {"type": "boolean"}}}},
    {"name": "myriad_marketplace_validate", "description": "Validate a plugin directory (manifest, entrypoint, permissions, file safety, checksum) without executing it.",
     "inputSchema": {"type": "object", "required": ["plugin_dir"], "properties": {"plugin_dir": {"type": "string"}}}},
    {"name": "myriad_marketplace_publish", "description": "Publish a validated plugin into the local marketplace catalog (copies files only; never executes plugin code).",
     "inputSchema": {"type": "object", "required": ["plugin_dir"],
                     "properties": {"plugin_dir": {"type": "string"}, "author": {"type": "string"}, "license": {"type": "string"},
                                    "tags": {"type": "array", "items": {"type": "string"}}, "myriad_compat": {"type": "string"}}}},
    {"name": "myriad_marketplace_install", "description": "Install a plugin from the local catalog after verifying checksum, version compatibility and explicit permission grants. Never executes the plugin.",
     "inputSchema": {"type": "object", "required": ["name"],
                     "properties": {"name": {"type": "string"}, "version": {"type": "string"},
                                    "allow_permissions": {"type": "array", "items": {"type": "string"}}, "force": {"type": "boolean"}}}},
    {"name": "myriad_marketplace_uninstall", "description": "Remove an installed plugin from the local marketplace install directory.",
     "inputSchema": {"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}}},
    {"name": "myriad_marketplace_list_installed", "description": "List installed marketplace plugins with checksum integrity status and validation results.",
     "inputSchema": {"type": "object", "properties": {}}},
]


def _must(inv_id: str) -> dict:
    inv = store.get_investigation(inv_id)
    if not inv:
        raise ValueError(f"Investigation not found: {inv_id}")
    return inv


def call_tool(name: str, args: dict) -> dict:
    args = args or {}
    if name == "myriad_health":
        return {"name": "MYRIAD — GET API", "version": __version__, "time": _now(),
                "playwright": playwright_available(), "mitmproxy": mitmproxy_available(),
                "ai_provider_configured": ai_enabled(), "storage": store.path,
                "languages": LANGUAGES}
    if name == "myriad_list_investigations":
        return {"investigations": [{"id": i["id"], "title": i.get("title"), "kind": i.get("kind"),
                                     "status": i.get("status"), "target": i.get("target"),
                                     "endpoints": len(i.get("endpoints", []))}
                                    for i in store.list_investigations()]}
    if name == "myriad_get_investigation":
        return _must(args["id"])
    if name == "myriad_import_data":
        if not args.get("authorized"):
            raise ValueError("authorized=true is required (only inspect systems you own or are authorized to assess).")
        parsed = parse_import(args.get("data", ""))
        inv = {"id": uid(), "title": args.get("title", "Imported investigation"),
               "kind": args.get("kind", "REST API"),
               "status": "Complete" if parsed["endpoints"] else "Needs evidence",
               "target": args.get("target", ""), "created": _now(),
               "endpoints": parsed["endpoints"], "notes": parsed["notes"],
               "repo": None, "source": "mcp-import"}
        return store.save_investigation(inv)
    if name == "myriad_investigate_website":
        if not args.get("authorized"):
            raise ValueError("authorized=true is required for active website investigation.")
        result = investigate_website(args["url"], authorized=True,
                                       max_pages=max(1, min(int(args.get("max_pages", 3)), 10)))
        if result.get("error"):
            return {"error": result["error"]}
        inv = {"id": uid(), "title": args.get("title", "Website investigation"), "kind": "Website",
               "status": "Complete", "target": args["url"], "created": _now(),
               "endpoints": result["endpoints"], "notes": result["notes"],
               "pages": result["pages"], "source": "playwright-mcp"}
        return store.save_investigation(inv)
    if name == "myriad_analyze_repository":
        if args.get("path"):
            analysis = analyze_local_path(args["path"]); target = args["path"]
        elif args.get("url"):
            analysis = analyze_github_url(args["url"]); target = args["url"]
            if analysis.get("error"):
                return analysis
        else:
            raise ValueError("Provide url or path.")
        inv = {"id": uid(), "title": args.get("title", "Repository analysis"), "kind": "Repository",
               "status": "Complete", "target": target, "created": _now(), "endpoints": [],
               "notes": [analysis.get("evidence", "")], "repo_analysis": analysis, "source": "repository-mcp"}
        return store.save_investigation(inv)
    if name == "myriad_analyze_agent":
        return analyze_agent_config(args.get("config_text", ""))
    if name == "myriad_export":
        inv = _must(args["id"]); fmt = args.get("format", "openapi")
        return {"openapi": to_openapi(inv), "postman": to_postman(inv),
                "markdown": to_markdown(inv), "har": har_of(inv)}[fmt]
    if name == "myriad_generate_code":
        inv = _must(args["id"])
        ep = next((e for e in inv.get("endpoints", []) if e["path"] == args.get("endpoint_path")), None) \
            or (inv.get("endpoints") or [None])[0]
        if not ep:
            raise ValueError("No endpoints in this investigation.")
        return {"language": args["language"], "endpoint": f"{ep['method']} {ep['path']}",
                "code": generate(args["language"], ep, args.get("base_url", ""))}
    if name == "myriad_send_request":
        if not args.get("authorized"):
            raise ValueError("authorized=true is required to send requests.")
        import time
        import httpx
        method = str(args.get("method", "GET")).upper()
        body = None if method in ("GET", "HEAD") else (args.get("body") or None)
        t0 = time.perf_counter()
        try:
            with httpx.Client(timeout=30, follow_redirects=True) as client:
                r = client.request(method, args["url"], headers=args.get("headers") or {}, content=body)
            entry = {"id": uid(), "at": _now(), "method": method, "url": args["url"],
                     "status": r.status_code, "ms": round((time.perf_counter() - t0) * 1000),
                     "headers": dict(r.headers), "body": r.text[:6000]}
        except Exception as exc:
            entry = {"id": uid(), "at": _now(), "method": method, "url": args["url"], "status": "error",
                     "ms": round((time.perf_counter() - t0) * 1000), "headers": {},
                     "body": f"{type(exc).__name__}: {exc}"}
        store.add_history(entry)
        return entry
    if name == "myriad_mitm_status":
        return {"package_available": mitmproxy_available(), **mitm.status()}
    if name == "myriad_mitm_start":
        return mitm.start(port=int(args.get("port", 8080)))
    if name == "myriad_mitm_stop":
        return mitm.stop()
    if name == "myriad_mitm_import":
        har = flows_file_to_har(args.get("path", "data/capture.mitm"))
        if har.get("error"):
            return har
        parsed = parse_import(json.dumps(har))
        inv = {"id": uid(), "title": args.get("title", "mitmproxy capture"), "kind": "HAR / Traffic",
               "status": "Complete" if parsed["endpoints"] else "Needs evidence",
               "target": args.get("path", "data/capture.mitm"), "created": _now(),
               "endpoints": parsed["endpoints"], "notes": parsed["notes"], "repo": None, "source": "mitmproxy-mcp"}
        return store.save_investigation(inv)
    if name == "myriad_ask_ai":
        return explain_investigation(_must(args["id"]), question=args.get("question"))
    # ---- Phase 3 tools ----
    if name == "myriad_universal_investigate":
        from myriad_engine.universal import investigate as _univ
        result = _univ(args.get("target_type", "api"), title=args.get("title", "Investigation"),
                       data=args.get("data", ""), target=args.get("target", ""), path=args.get("path", ""),
                       authorized=bool(args.get("authorized")), max_pages=int(args.get("max_pages", 3)))
        return store.save_investigation(result)
    if name == "myriad_get_graph":
        from myriad_engine.graph import build_graph
        inv = _must(args["id"])
        return inv.get("graph") or build_graph(inv)
    if name == "myriad_search_evidence":
        from myriad_engine.assistant import search_evidence
        return search_evidence(store.list_investigations(), args.get("query", ""))
    if name == "myriad_ask_assistant":
        from myriad_engine.assistant import ask as _ask
        return _ask(store.list_investigations(), args.get("question", ""), investigation_id=args.get("id"))
    if name == "myriad_suggest_experiments":
        from myriad_engine.assistant import suggest_experiments
        return suggest_experiments(_must(args["id"]))
    if name == "myriad_compare_investigations":
        from myriad_engine.assistant import compare as _cmp
        return _cmp(store.list_investigations(), args["a"], args["b"])
    if name == "myriad_analyze_agent_v2":
        from myriad_engine.agents2 import analyze_agent_v2
        return analyze_agent_v2(args.get("config_text", ""))
    if name == "myriad_run_plugin":
        from myriad_engine.plugins import run_plugin
        context = {}
        if args.get("investigation_id"):
            inv = _must(args["investigation_id"])
            context = {"title": inv.get("title"), "endpoints": inv.get("endpoints") or [], "evidence": inv.get("evidence") or []}
        return run_plugin(args["plugin_dir"], context, allow_permissions=args.get("allow_permissions") or [])
    if name == "myriad_schema_drift":
        from myriad_engine.testing import schema_drift
        return schema_drift(_must(args["a"]), _must(args["b"]))
    if name == "myriad_reproducibility":
        from myriad_engine.testing import reproducibility_manifest
        return reproducibility_manifest(_must(args["id"]))
    # ---- Phase 4 tools ----
    if name in ("myriad_autonomous_plan", "myriad_autonomous_execute", "myriad_autonomous_resume",
                "myriad_autonomous_cancel", "myriad_autonomous_approve", "myriad_list_runs"):
        from myriad_engine.orchestrator import Orchestrator
        orch = Orchestrator()
        if name == "myriad_autonomous_plan":
            return orch.plan(args.get("target_type", "api"), title=args.get("title", ""),
                             target=args.get("target", ""), data=args.get("data", ""),
                             path=args.get("path", ""), authorized=bool(args.get("authorized")),
                             existing_investigation_id=args.get("existing_investigation_id"))
        if name == "myriad_autonomous_execute":
            return orch.execute(args["run_id"], store=store)
        if name == "myriad_autonomous_resume":
            return orch.resume(args["run_id"], store=store)
        if name == "myriad_autonomous_cancel":
            return orch.cancel(args["run_id"])
        if name == "myriad_autonomous_approve":
            return orch.approve(args["run_id"], args["task_id"], approve=bool(args.get("approve", True)))
        return {"runs": orch.list_runs()}
    if name == "myriad_get_behavior":
        from myriad_engine.behavior import analyze_behavior
        return analyze_behavior(_must(args["id"]))
    if name == "myriad_get_relationships":
        from myriad_engine.behavior import relationship_graph
        return relationship_graph(_must(args["id"]))
    if name == "myriad_get_report":
        from myriad_engine.reports import build_report
        inv = _must(args["id"])
        report = build_report(inv)
        inv["report"] = report
        store.save_investigation(inv)
        return report
    if name == "myriad_reconstruct_sdk":
        from myriad_engine.sdk_recon import reconstruct_sdk
        return reconstruct_sdk(_must(args["id"]),
                               languages=tuple(args.get("languages") or ["python", "typescript", "go"]),
                               base_url=args.get("base_url", ""),
                               include_unverified=bool(args.get("include_unverified")))
    if name == "myriad_agent_reconstruction_lab":
        from myriad_engine.sdk_recon import build_agent_lab
        return build_agent_lab(_must(args["id"]))
    if name in ("myriad_memory_remember", "myriad_memory_recall", "myriad_memory_absorb"):
        from myriad_engine.memory import Memory
        mem = Memory(store.path if store.path != ":memory:" else "data/myriad.db")
        if name == "myriad_memory_remember":
            return mem.remember(args["project"], args["key"], args.get("kind", "fact"), args.get("value"),
                                label=args.get("label", "Observed"))
        if name == "myriad_memory_recall":
            return {"project": args["project"], "facts": mem.recall(args["project"]),
                    "failures": mem.failures(args["project"]), "open_questions": mem.open_questions(args["project"])}
        return mem.absorb_investigation(args["project"], _must(args["id"]))
    if name == "myriad_monitoring_compare":
        from myriad_engine.memory import compare_snapshot
        return compare_snapshot(_must(args["a"]), _must(args["b"]))
    # ---- Phase 5 tools ----
    if name == "myriad_get_contracts":
        from myriad_engine.compat import build_contracts
        return build_contracts(_must(args["id"]), include_unverified=bool(args.get("include_unverified")))
    if name == "myriad_generate_compat_implementation":
        from myriad_engine.compat import generate_compatible_implementation
        return generate_compatible_implementation(_must(args["id"]), include_unverified=bool(args.get("include_unverified")))
    if name in ("myriad_validate_compat_implementation", "myriad_compat_score"):
        from myriad_engine.compat import (generate_compatible_implementation, score_compatibility,
                                          validate_implementation_against_fixtures)
        inv = _must(args["id"])
        inc = bool(args.get("include_unverified"))
        if name == "myriad_compat_score":
            return score_compatibility(inv, include_unverified=inc)
        source = args.get("source")
        if source:
            validation = validate_implementation_against_fixtures(source, inv, include_unverified=inc, run_tests=False)
        else:
            impl = generate_compatible_implementation(inv, include_unverified=inc)
            validation = validate_implementation_against_fixtures(impl["files"], inv, include_unverified=inc)
        return {"validation": validation, "scores": score_compatibility(inv, validation=validation, include_unverified=inc),
                "disclosure": "Fixture replay proves snapshot-shape compatibility for captured operations only; scores are separate and never combined."}
    if name == "myriad_detect_interfaces":
        from myriad_engine.adapters import adapter_matrix
        return adapter_matrix(_must(args["id"]))
    if name in ("myriad_generate_adapter", "myriad_export_adapter"):
        from myriad_engine.adapters import generate_adapter
        result = generate_adapter(_must(args["id"]), args["kind"], args["language"],
                                   include_unverified=bool(args.get("include_unverified")))
        if name == "myriad_generate_adapter":
            return result
        return {"exported": True, "kind": result["kind"], "language": result["language"], "files": result["files"],
                "operation_count": result["operation_count"], "validation": result["validation"],
                "limitations": result["limitations"], "disclosure": result["disclosure"],
                "fingerprint": result["fingerprint"]}
    if name == "myriad_reconstruct_workflows":
        from myriad_engine.workflows import reconstruct_workflows
        return reconstruct_workflows(_must(args["id"]))
    if name == "myriad_fixture_replay":
        from myriad_engine.compat import generate_compatible_implementation
        from myriad_engine.difftest import build_fixtures, replay_fixtures_live, replay_fixtures_offline
        inv = _must(args["id"])
        fixtures = build_fixtures(inv, include_unverified=bool(args.get("include_unverified")))["fixtures"]
        if args.get("mode") == "live":
            # raises PermissionError unless authorized=true; captured credentials are never replayed
            return replay_fixtures_live(fixtures, args.get("base_url", ""), authorized=bool(args.get("authorized")))
        impl = generate_compatible_implementation(inv, include_unverified=bool(args.get("include_unverified")))
        ns: dict = {}
        exec(compile(impl["files"]["compat_impl.py"], "<myriad-compat-impl>", "exec"), ns)
        return replay_fixtures_offline(fixtures, ns["CompatImplementation"]().handle)
    if name == "myriad_compat_compare":
        from myriad_engine.difftest import differential_compare
        return differential_compare(_must(args["a"]), _must(args["b"]))
    if name == "myriad_build_integration":
        from myriad_engine.integration import build_integration
        return build_integration(_must(args["id"]), languages=tuple(args.get("languages") or ["python", "typescript"]),
                                 include_unverified=bool(args.get("include_unverified")),
                                 token_env=args.get("token_env", "MYRIAD_ACCESS_TOKEN"))
    if name == "myriad_marketplace_search":
        from myriad_engine.marketplace import search_plugins
        return search_plugins(args.get("query", ""), target=args.get("target", ""),
                              permission=args.get("permission", ""), compatible_only=bool(args.get("compatible_only")))
    if name == "myriad_marketplace_validate":
        from myriad_engine.marketplace import validate_plugin_dir
        return validate_plugin_dir(args["plugin_dir"])
    if name == "myriad_marketplace_publish":
        from myriad_engine.marketplace import publish_plugin
        return publish_plugin(args["plugin_dir"], author=args.get("author", ""), license=args.get("license", "MIT"),
                              tags=args.get("tags") or [], myriad_compat=args.get("myriad_compat", ">=2.0.0,<4.0.0"))
    if name == "myriad_marketplace_install":
        from myriad_engine.marketplace import install_plugin
        return install_plugin(args["name"], args.get("version"), allow_permissions=args.get("allow_permissions") or [],
                              force=bool(args.get("force")))
    if name == "myriad_marketplace_uninstall":
        from myriad_engine.marketplace import uninstall_plugin
        return uninstall_plugin(args["name"])
    if name == "myriad_marketplace_list_installed":
        from myriad_engine.marketplace import list_installed
        return list_installed()
    raise ValueError(f"Unknown tool: {name}")


def _send(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def _result(req_id, result):
    _send({"jsonrpc": "2.0", "id": req_id, "result": result})


def _error(req_id, code, message):
    _send({"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}})


def serve() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        method = msg.get("method", "")
        req_id = msg.get("id")
        params = msg.get("params") or {}
        if method.startswith("notifications/"):
            continue
        try:
            if method == "initialize":
                _result(req_id, {
                    "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "myriad-get-api", "version": __version__}})
            elif method == "ping":
                _result(req_id, {})
            elif method == "tools/list":
                _result(req_id, {"tools": TOOLS})
            elif method == "tools/call":
                result = call_tool(params.get("name", ""), params.get("arguments") or {})
                _result(req_id, {"content": [{"type": "text", "text": json.dumps(result, indent=2)}],
                                 "structuredContent": result if isinstance(result, dict) else {"result": result}})
            elif method == "":
                continue
            else:
                _error(req_id, -32601, f"Method not found: {method}")
        except Exception as exc:
            if method == "tools/call":
                _result(req_id, {"content": [{"type": "text", "text": f"Error: {exc}"}], "isError": True})
            else:
                _error(req_id, -32000, str(exc))


if __name__ == "__main__":
    serve()
