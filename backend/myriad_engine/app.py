"""MYRIAD FastAPI backend — the shared engine over HTTP.

Run:  uvicorn myriad_engine.app:app --host 127.0.0.1 --port 8731
Frontend: set the backend URL in the MYRIAD “Backend” tab (stored locally),
or open this server and use /docs (Swagger UI).
"""
from __future__ import annotations

import datetime
import os
import time

import httpx
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from . import __version__
from .agents import analyze_agent_config
from .ai import ai_enabled, explain_investigation
from .codegen import LANGUAGES, generate
from .engine import endpoint_from_request, parse_import, repo_analysis_text, to_openapi, uid
from .exports import har_of, to_markdown, to_postman
from .github import analyze_github_url, analyze_local_path
from .mitm import MitmCapture, flows_file_to_har, mitmproxy_available
from .store import Store
from .website import investigate_website, playwright_available

# ---- Phase 3 wiring (additive; Phase 1/2 routes unchanged) ----
from .agents2 import analyze_agent_v2
from .assistant import ask as assistant_ask, compare as assistant_compare, implementation_plan, incomplete_findings, search_evidence, suggest_experiments
from .graph import build_graph
from .plugins import discover_plugins, run_plugin
from .testing import build_regression_suite, reproducibility_manifest, run_regression_suite, schema_drift
from .universal import TARGETS, investigate as universal_investigate

app = FastAPI(title="MYRIAD — GET API", version=__version__,
              description="Universal reverse engineering & software intelligence engine. "
                          "Evidence-first: Observed · Inferred · Hypothesized · Unverified.")

# Local dev tool: allow the browser frontend (any localhost origin) to call us.
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

store = Store()
mitm = MitmCapture()


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


# ---------------- models ----------------

class ImportRequest(BaseModel):
    title: str = "Imported investigation"
    kind: str = "REST API"
    target: str = ""
    data: str = ""
    authorized: bool = False


class WebsiteRequest(BaseModel):
    title: str = "Website investigation"
    url: str
    authorized: bool = False
    max_pages: int = 3


class RepoRequest(BaseModel):
    title: str = "Repository analysis"
    url: str = ""          # github URL, git URL, ...
    path: str = ""         # local path (server-side)
    authorized: bool = True


class AgentRequest(BaseModel):
    config_text: str


class AskRequest(BaseModel):
    question: str | None = None
    provider: dict | None = None


class SendRequest(BaseModel):
    method: str = "GET"
    url: str
    headers: dict = Field(default_factory=dict)
    body: str = ""
    authorized: bool = False


class CodeRequest(BaseModel):
    language: str = "TypeScript"
    endpoint_id: str | None = None
    base_url: str = ""


# ---------------- core routes ----------------

@app.get("/health")
def health():
    return {"ok": True, "name": "MYRIAD — GET API", "version": __version__, "time": _now(),
            "capabilities": {"playwright": playwright_available(), "mitmproxy": mitmproxy_available(),
                             "ai_provider_configured": ai_enabled()},
            "storage": store.path}


@app.get("/investigations")
def list_investigations():
    return store.list_investigations()


@app.post("/investigations/import")
def import_investigation(req: ImportRequest):
    if not req.authorized:
        raise HTTPException(403, detail="Tick authorization: only investigate systems you own or are authorized to assess.")
    parsed = parse_import(req.data)
    repo = repo_analysis_text(req.data + "\n" + req.target) if req.kind == "Repository" or "github.com" in (req.target or "") else None
    inv = {"id": uid(), "title": req.title, "kind": req.kind,
           "status": "Complete" if parsed["endpoints"] else "Needs evidence",
           "target": req.target, "created": _now(), "endpoints": parsed["endpoints"],
           "notes": parsed["notes"], "repo": repo, "source": "import"}
    return store.save_investigation(inv)


@app.post("/investigations/upload")
async def upload_investigation(title: str = "Uploaded file", kind: str = "REST API",
                               target: str = "", authorized: bool = False,
                               file: UploadFile = File(...)):
    if not authorized:
        raise HTTPException(403, detail="Tick authorization required for uploads.")
    raw = (await file.read()).decode("utf-8", "replace")
    parsed = parse_import(raw)
    inv = {"id": uid(), "title": title, "kind": kind,
           "status": "Complete" if parsed["endpoints"] else "Needs evidence",
           "target": target, "created": _now(), "endpoints": parsed["endpoints"],
           "notes": parsed["notes"] + [f"File: {file.filename}"], "repo": None, "source": "upload"}
    return store.save_investigation(inv)


@app.get("/investigations/{inv_id}")
def get_investigation(inv_id: str):
    inv = store.get_investigation(inv_id)
    if not inv:
        raise HTTPException(404, detail="Investigation not found.")
    return inv


@app.delete("/investigations/{inv_id}")
def delete_investigation(inv_id: str):
    if not store.delete_investigation(inv_id):
        raise HTTPException(404, detail="Investigation not found.")
    return {"deleted": inv_id}


@app.get("/investigations/{inv_id}/export/openapi")
def export_openapi(inv_id: str):
    inv = _must(inv_id)
    return to_openapi(inv)


@app.get("/investigations/{inv_id}/export/postman")
def export_postman(inv_id: str):
    return to_postman(_must(inv_id))


@app.get("/investigations/{inv_id}/export/har")
def export_har(inv_id: str):
    return har_of(_must(inv_id))


@app.get("/investigations/{inv_id}/export/markdown", response_class=__import__("fastapi").responses.PlainTextResponse)
def export_markdown(inv_id: str):
    return to_markdown(_must(inv_id))


@app.post("/investigations/{inv_id}/ai/ask")
def ask_ai(inv_id: str, req: AskRequest):
    return explain_investigation(_must(inv_id), provider=req.provider, question=req.question)


def _must(inv_id: str) -> dict:
    inv = store.get_investigation(inv_id)
    if not inv:
        raise HTTPException(404, detail="Investigation not found.")
    return inv


# ---------------- investigations by kind ----------------

@app.post("/investigations/website")
def website_investigation(req: WebsiteRequest):
    if not req.authorized:
        raise HTTPException(403, detail="Authorization required for active website investigation.")
    result = investigate_website(req.url, authorized=req.authorized, max_pages=max(1, min(req.max_pages, 10)))
    if result.get("error"):
        raise HTTPException(503, detail=result["error"])
    inv = {"id": uid(), "title": req.title, "kind": "Website", "status": "Complete",
           "target": req.url, "created": _now(), "endpoints": result["endpoints"],
           "notes": result["notes"], "pages": result["pages"], "source": "playwright"}
    return store.save_investigation(inv)


@app.post("/investigations/repository")
def repository_investigation(req: RepoRequest):
    if req.path:
        analysis = analyze_local_path(req.path)
        target = req.path
    elif req.url:
        analysis = analyze_github_url(req.url)
        target = req.url
        if analysis.get("error"):
            raise HTTPException(502, detail=analysis["error"] + " " + analysis.get("hint", ""))
    else:
        raise HTTPException(400, detail="Provide either url (GitHub/git) or path (local directory).")
    inv = {"id": uid(), "title": req.title, "kind": "Repository", "status": "Complete",
           "target": target, "created": _now(), "endpoints": [], "notes": [analysis.get("evidence", "")],
           "repo_analysis": analysis, "source": "repository"}
    return store.save_investigation(inv)


@app.post("/agent/analyze")
def agent_analyze(req: AgentRequest):
    return analyze_agent_config(req.config_text)


@app.post("/investigations/agent")
def agent_investigation(req: ImportRequest):
    if not req.authorized:
        raise HTTPException(403, detail="Tick authorization: only analyze agent configs you own or are authorized to inspect.")
    report = analyze_agent_config(req.data)
    endpoints = [{"id": uid(), "method": "TOOL", "url": "", "host": "", "path": t["name"], "query": "",
                  "status": None, "evidence": "Observed", "source": f"Agent config ({t['source']})",
                  "reqHeaders": {}, "resHeaders": {}, "reqBody": "",
                  "resBody": req.data[:2000], "resSchema": t.get("inferredInputTypes"), "reqSchema": t.get("inputSchema"),
                  "auth": [], "pagination": [], "graphql": False, "errorSample": "", "count": 1}
                 for t in report["tools"]]
    inv = {"id": uid(), "title": req.title, "kind": "AI Agent / MCP", "status": "Complete" if endpoints else "Needs evidence",
           "target": req.target, "created": _now(), "endpoints": endpoints, "notes": report["notes"],
           "agent_report": report, "source": "agent-config"}
    return store.save_investigation(inv)


# ---------------- request lab (server-side replay; no CORS limits) ----------------

@app.post("/request/send")
def send_request(req: SendRequest):
    if not req.authorized:
        raise HTTPException(403, detail="Explicit authorization required to send requests.")
    if req.method.upper() in ("GET", "HEAD"):
        body = None
    else:
        body = req.body or None
    t0 = time.perf_counter()
    try:
        with httpx.Client(timeout=30, follow_redirects=True) as client:
            r = client.request(req.method.upper(), req.url, headers=req.headers, content=body)
        ms = round((time.perf_counter() - t0) * 1000)
        entry = {"id": uid(), "at": _now(), "method": req.method.upper(), "url": req.url,
                 "status": r.status_code, "ms": ms, "headers": dict(r.headers),
                 "body": r.text[:6000]}
        # also record as an observed endpoint in a synthetic way? No — history only, by design.
        store.add_history(entry)
        return entry
    except Exception as exc:  # network errors are reported, not hidden
        ms = round((time.perf_counter() - t0) * 1000)
        entry = {"id": uid(), "at": _now(), "method": req.method.upper(), "url": req.url,
                 "status": "error", "ms": ms, "headers": {}, "body": f"{type(exc).__name__}: {exc}"}
        store.add_history(entry)
        return entry


@app.get("/history")
def history(limit: int = 100):
    return store.list_history(limit=max(1, min(limit, 500)))


# ---------------- code generation ----------------

@app.get("/code/languages")
def languages():
    return LANGUAGES


@app.post("/investigations/{inv_id}/code")
def gen_code(inv_id: str, req: CodeRequest):
    inv = _must(inv_id)
    ep = next((e for e in inv.get("endpoints", []) if e["id"] == req.endpoint_id), None) \
        or (inv.get("endpoints") or [None])[0]
    if not ep:
        raise HTTPException(404, detail="No endpoints in this investigation to generate code for.")
    return {"language": req.language, "endpoint": f"{ep['method']} {ep['path']}",
            "code": generate(req.language, ep, req.base_url)}


# ---------------- mitmproxy ----------------

@app.get("/mitm/status")
def mitm_status():
    return {"package_available": mitmproxy_available(), **mitm.status()}


@app.post("/mitm/start")
def mitm_start(port: int = 8080):
    return mitm.start(port=port)


@app.post("/mitm/stop")
def mitm_stop():
    return mitm.stop()


@app.post("/mitm/import-flows")
def mitm_import(path: str = "data/capture.mitm", title: str = "mitmproxy capture"):
    har = flows_file_to_har(path)
    if har.get("error"):
        raise HTTPException(503, detail=har["error"])
    import json as _json
    parsed = parse_import(_json.dumps(har))
    inv = {"id": uid(), "title": title, "kind": "HAR / Traffic",
           "status": "Complete" if parsed["endpoints"] else "Needs evidence",
           "target": path, "created": _now(), "endpoints": parsed["endpoints"],
           "notes": parsed["notes"], "repo": None, "source": "mitmproxy"}
    return store.save_investigation(inv)


@app.get("/")
def root():
    return {"name": "MYRIAD — GET API", "version": __version__,
            "docs": "/docs", "health": "/health",
            "note": "Local backend. The browser frontend (public/) works standalone too; point its Backend tab at this server for persistence, Playwright, mitmproxy, GitHub and AI features."}


# ================= Phase 3 routes =================

class UniversalRequest(BaseModel):
    target_type: str = "api"
    title: str = "Investigation"
    data: str = ""
    target: str = ""
    path: str = ""
    authorized: bool = False
    max_pages: int = 3


class AskV2Request(BaseModel):
    question: str = ""
    investigation_id: str | None = None
    provider: dict | None = None


class CompareRequest(BaseModel):
    a: str
    b: str


class PluginRunRequest(BaseModel):
    plugin_dir: str
    investigation_id: str | None = None
    allow_permissions: list[str] = Field(default_factory=list)


class SuiteRunRequest(BaseModel):
    suite: dict
    authorized: bool = False


@app.get("/targets")
def targets():
    return TARGETS


@app.post("/investigations/universal")
def universal(req: UniversalRequest):
    try:
        result = universal_investigate(req.target_type, title=req.title, data=req.data,
                                       target=req.target, path=req.path,
                                       authorized=req.authorized, max_pages=req.max_pages)
    except PermissionError as exc:
        raise HTTPException(403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(400, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(502, detail=str(exc))
    # Persist (store tolerates the extra Phase-3 fields)
    return store.save_investigation(result)


@app.get("/investigations/{inv_id}/graph")
def investigation_graph(inv_id: str):
    inv = _must(inv_id)
    return inv.get("graph") or build_graph(inv)


@app.get("/investigations/{inv_id}/evidence")
def investigation_evidence(inv_id: str):
    inv = _must(inv_id)
    return {"investigation": inv.get("title"), "evidence": inv.get("evidence") or [],
            "count": len(inv.get("evidence") or [])}


@app.post("/assistant/ask")
def assistant(req: AskV2Request):
    return assistant_ask(store.list_investigations(), req.question,
                         investigation_id=req.investigation_id, provider=req.provider)


@app.post("/assistant/search")
def assistant_search(body: dict):
    return search_evidence(store.list_investigations(), body.get("query", ""))


@app.post("/assistant/compare")
def assistant_cmp(req: CompareRequest):
    try:
        return assistant_compare(store.list_investigations(), req.a, req.b)
    except ValueError as exc:
        raise HTTPException(404, detail=str(exc))


@app.get("/investigations/{inv_id}/assistant/experiments")
def experiments(inv_id: str):
    return suggest_experiments(_must(inv_id))


@app.get("/investigations/{inv_id}/assistant/incomplete")
def incomplete(inv_id: str):
    return incomplete_findings(_must(inv_id))


@app.get("/investigations/{inv_id}/assistant/plan")
def plan(inv_id: str):
    return implementation_plan(_must(inv_id))


@app.post("/agent/analyze-v2")
def agent_v2(req: AgentRequest):
    return analyze_agent_v2(req.config_text)


@app.get("/plugins")
def plugins_list():
    import os
    root = os.environ.get("MYRIAD_PLUGINS_DIR", os.path.join(os.path.dirname(__file__), "..", "plugins"))
    return discover_plugins(root)


@app.post("/plugins/run")
def plugins_run(req: PluginRunRequest):
    context: dict = {}
    if req.investigation_id:
        inv = _must(req.investigation_id)
        context = {"title": inv.get("title"), "endpoints": inv.get("endpoints") or [],
                   "evidence": inv.get("evidence") or []}
    return run_plugin(req.plugin_dir, context, allow_permissions=req.allow_permissions)


@app.get("/investigations/{inv_id}/testing/suite")
def testing_suite(inv_id: str, base_url: str = ""):
    return build_regression_suite(_must(inv_id), base_url=base_url)


@app.post("/testing/run")
def testing_run(req: SuiteRunRequest):
    try:
        return run_regression_suite(req.suite, authorized=req.authorized)
    except PermissionError as exc:
        raise HTTPException(403, detail=str(exc))


@app.post("/testing/drift")
def testing_drift(req: CompareRequest):
    a, b = _must(req.a), _must(req.b)
    return schema_drift(a, b)


@app.get("/investigations/{inv_id}/reproducibility")
def reproducibility(inv_id: str):
    return reproducibility_manifest(_must(inv_id))


# ================= Phase 4 routes =================

from .behavior import analyze_behavior, relationship_graph
from .memory import Memory, compare_snapshot
from .multiagent import SPECIALISTS
from .orchestrator import Orchestrator
from .reports import build_report
from .sdk_recon import build_agent_lab, reconstruct_sdk

orchestrator = Orchestrator()
try:
    memory = Memory(store.path if store.path != ":memory:" else "data/myriad.db")
except Exception:
    memory = Memory("data/myriad.db")


class PlanRequest(BaseModel):
    target_type: str = "api"
    title: str = ""
    target: str = ""
    data: str = ""
    path: str = ""
    authorized: bool = False
    existing_investigation_id: str | None = None
    max_pages: int = 3


class ApproveRequest(BaseModel):
    task_id: str
    approve: bool = True


class MemoryRememberRequest(BaseModel):
    project: str
    key: str
    kind: str = "fact"
    value: object = None
    label: str = "Observed"
    source: str = ""


class SDKRequest(BaseModel):
    languages: list[str] = Field(default_factory=lambda: ["python", "typescript", "go"])
    base_url: str = ""
    include_unverified: bool = False
    validate_fixtures: bool = Field(True, alias="validate")


@app.get("/autonomous/specialists")
def autonomous_specialists():
    return {"specialists": SPECIALISTS,
            "note": "Deterministic specialist investigators; AI providers are optional enrichment only."}


@app.post("/autonomous/plan")
def autonomous_plan(req: PlanRequest):
    try:
        return orchestrator.plan(req.target_type, title=req.title, target=req.target, data=req.data,
                                 path=req.path, authorized=req.authorized,
                                 existing_investigation_id=req.existing_investigation_id,
                                 max_pages=req.max_pages)
    except ValueError as exc:
        raise HTTPException(400, detail=str(exc))


@app.get("/autonomous/runs")
def autonomous_runs():
    return orchestrator.list_runs()


@app.get("/autonomous/runs/{run_id}")
def autonomous_run(run_id: str):
    run = orchestrator.load(run_id)
    if not run:
        raise HTTPException(404, detail=f"Run not found: {run_id}")
    return run


@app.post("/autonomous/runs/{run_id}/execute")
def autonomous_execute(run_id: str):
    try:
        return orchestrator.execute(run_id, store=store)
    except ValueError as exc:
        raise HTTPException(404, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(403, detail=str(exc))


@app.post("/autonomous/runs/{run_id}/resume")
def autonomous_resume(run_id: str):
    try:
        return orchestrator.resume(run_id, store=store)
    except ValueError as exc:
        raise HTTPException(404, detail=str(exc))


@app.post("/autonomous/runs/{run_id}/cancel")
def autonomous_cancel(run_id: str):
    try:
        return orchestrator.cancel(run_id)
    except ValueError as exc:
        raise HTTPException(404, detail=str(exc))


@app.post("/autonomous/runs/{run_id}/approve")
def autonomous_approve(run_id: str, req: ApproveRequest):
    try:
        return orchestrator.approve(run_id, req.task_id, approve=req.approve)
    except ValueError as exc:
        raise HTTPException(400, detail=str(exc))


@app.get("/investigations/{inv_id}/behavior")
def investigation_behavior(inv_id: str):
    return analyze_behavior(_must(inv_id))


@app.get("/investigations/{inv_id}/relationships")
def investigation_relationships(inv_id: str):
    return relationship_graph(_must(inv_id))


@app.get("/investigations/{inv_id}/report")
def investigation_report(inv_id: str):
    inv = _must(inv_id)
    report = build_report(inv)
    inv["report"] = report
    store.save_investigation(inv)
    return report


@app.get("/investigations/{inv_id}/report/markdown", response_class=__import__("fastapi").responses.PlainTextResponse)
def investigation_report_md(inv_id: str):
    return build_report(_must(inv_id))["markdown"]


@app.post("/investigations/{inv_id}/sdk/reconstruct")
def sdk_reconstruct(inv_id: str, req: SDKRequest):
    try:
        return reconstruct_sdk(_must(inv_id), languages=tuple(req.languages), base_url=req.base_url,
                               include_unverified=req.include_unverified, validate=req.validate_fixtures)
    except ValueError as exc:
        raise HTTPException(400, detail=str(exc))


@app.get("/investigations/{inv_id}/agent-lab")
def agent_lab(inv_id: str):
    return build_agent_lab(_must(inv_id))


@app.post("/memory/remember")
def memory_remember(req: MemoryRememberRequest):
    return memory.remember(req.project, req.key, req.kind, req.value, label=req.label, source=req.source)


@app.get("/memory/{project}")
def memory_recall(project: str, kind: str | None = None):
    return {"project": project, "facts": memory.recall(project, kind),
            "failures": memory.failures(project), "open_questions": memory.open_questions(project)}


@app.delete("/memory/{project}/{key:path}")
def memory_forget(project: str, key: str):
    return {"deleted": memory.forget(project, key)}


@app.post("/memory/{project}/absorb/{inv_id}")
def memory_absorb(project: str, inv_id: str):
    return memory.absorb_investigation(project, _must(inv_id))


@app.post("/memory/{project}/question")
def memory_question(project: str, body: dict):
    memory.ask_question(project, body.get("question", ""))
    return {"project": project, "open_questions": memory.open_questions(project)}


@app.post("/memory/{project}/resolve-question")
def memory_resolve(project: str, body: dict):
    return {"resolved": memory.resolve_question(project, body.get("question", ""))}


@app.post("/monitoring/compare")
def monitoring_compare(req: CompareRequest):
    return compare_snapshot(_must(req.a), _must(req.b))


# ================= Phase 5 routes =================

class CompatRequest(BaseModel):
    include_unverified: bool = False
    validate: bool = True


class AdapterRequest(BaseModel):
    kind: str = "rest"
    language: str = "python"
    include_unverified: bool = False


class DifferentialRequest(BaseModel):
    a: str
    b: str


class FixtureReplayRequest(BaseModel):
    mode: str = "offline"            # "offline" (default) or "live"
    base_url: str = ""
    authorized: bool = False
    include_unverified: bool = False


class IntegrationRequest(BaseModel):
    languages: list[str] = Field(default_factory=lambda: ["python", "typescript"])
    include_unverified: bool = False
    token_env: str = "MYRIAD_ACCESS_TOKEN"
    validate: bool = True


class MarketplacePublishRequest(BaseModel):
    plugin_dir: str
    author: str = ""
    license: str = "MIT"
    tags: list[str] = Field(default_factory=list)
    myriad_compat: str = ">=2.0.0,<4.0.0"


class MarketplaceInstallRequest(BaseModel):
    name: str
    version: str | None = None
    allow_permissions: list[str] = Field(default_factory=list)
    force: bool = False


class MarketplaceValidateRequest(BaseModel):
    plugin_dir: str


class MarketplaceRunRequest(BaseModel):
    name: str
    investigation_id: str
    allow_permissions: list[str] = Field(default_factory=list)
    version: str | None = None


@app.get("/investigations/{inv_id}/contracts")
def compat_contracts(inv_id: str, include_unverified: bool = False):
    from .compat import build_contracts
    return build_contracts(_must(inv_id), include_unverified=include_unverified)


@app.post("/investigations/{inv_id}/compat/implementation")
def compat_implementation(inv_id: str, req: CompatRequest):
    from .compat import (generate_compatible_implementation, score_compatibility,
                         validate_implementation_against_fixtures)
    inv = _must(inv_id)
    impl = generate_compatible_implementation(inv, include_unverified=req.include_unverified)
    validation = validate_implementation_against_fixtures(impl["files"], inv, include_unverified=req.include_unverified) if req.validate else None
    scores = score_compatibility(inv, validation=validation, include_unverified=req.include_unverified)
    return {"implementation": impl, "validation": validation, "scores": scores}


@app.get("/investigations/{inv_id}/workflows")
def compat_workflows(inv_id: str):
    from .workflows import reconstruct_workflows
    return reconstruct_workflows(_must(inv_id))


@app.get("/investigations/{inv_id}/fixtures")
def compat_fixtures(inv_id: str, include_unverified: bool = False):
    from .difftest import build_fixtures
    return build_fixtures(_must(inv_id), include_unverified=include_unverified)


@app.post("/investigations/{inv_id}/fixtures/replay")
def compat_fixture_replay(inv_id: str, req: FixtureReplayRequest):
    from .compat import generate_compatible_implementation
    from .difftest import build_fixtures, replay_fixtures_live, replay_fixtures_offline
    inv = _must(inv_id)
    fixtures = build_fixtures(inv, include_unverified=req.include_unverified)["fixtures"]
    if req.mode == "live":
        if not req.authorized:
            raise HTTPException(403, detail="authorized=true is required to replay fixtures against a live target. Only use systems you are authorized to assess.")
        try:
            return replay_fixtures_live(fixtures, req.base_url, authorized=True)
        except (PermissionError, ValueError) as exc:
            raise HTTPException(403 if isinstance(exc, PermissionError) else 400, detail=str(exc))
    impl = generate_compatible_implementation(inv, include_unverified=req.include_unverified)
    ns: dict = {}
    try:
        exec(compile(impl["files"]["compat_impl.py"], "<myriad-compat-impl>", "exec"), ns)
        handler = ns["CompatImplementation"]().handle
    except Exception as exc:
        raise HTTPException(500, detail=f"generated implementation failed to load: {exc}")
    return replay_fixtures_offline(fixtures, handler)


@app.post("/differential/compare")
def differential(req: DifferentialRequest):
    from .difftest import differential_compare
    return differential_compare(_must(req.a), _must(req.b))


@app.get("/investigations/{inv_id}/interfaces")
def adapter_interfaces(inv_id: str):
    from .adapters import adapter_matrix
    return adapter_matrix(_must(inv_id))


@app.post("/investigations/{inv_id}/adapter")
def adapter_generate(inv_id: str, req: AdapterRequest):
    from .adapters import generate_adapter
    try:
        return generate_adapter(_must(inv_id), req.kind, req.language, include_unverified=req.include_unverified)
    except ValueError as exc:
        raise HTTPException(400, detail=str(exc))


@app.post("/investigations/{inv_id}/integration")
def integration_build(inv_id: str, req: IntegrationRequest):
    from .integration import build_integration
    try:
        return build_integration(_must(inv_id), languages=req.languages, include_unverified=req.include_unverified,
                                 token_env=req.token_env, validate=req.validate)
    except ValueError as exc:
        raise HTTPException(400, detail=str(exc))


@app.get("/marketplace")
def marketplace_list():
    from .marketplace import list_catalog
    return list_catalog()


@app.get("/marketplace/search")
def marketplace_search(query: str = "", target: str = "", permission: str = "", compatible_only: bool = False):
    from .marketplace import search_plugins
    return search_plugins(query, target=target, permission=permission, compatible_only=compatible_only)


@app.get("/marketplace/installed")
def marketplace_installed():
    from .marketplace import list_installed
    return list_installed()


@app.post("/marketplace/publish")
def marketplace_publish(req: MarketplacePublishRequest):
    from .marketplace import publish_plugin
    if not os.path.isdir(req.plugin_dir):
        raise HTTPException(400, detail=f"plugin directory not found: {req.plugin_dir}")
    return publish_plugin(req.plugin_dir, author=req.author, license=req.license, tags=req.tags,
                          myriad_compat=req.myriad_compat)


@app.post("/marketplace/install")
def marketplace_install(req: MarketplaceInstallRequest):
    from .marketplace import install_plugin
    return install_plugin(req.name, req.version, allow_permissions=req.allow_permissions, force=req.force)


@app.post("/marketplace/validate")
def marketplace_validate(req: MarketplaceValidateRequest):
    from .marketplace import validate_plugin_dir
    if not os.path.isdir(req.plugin_dir):
        raise HTTPException(400, detail=f"plugin directory not found: {req.plugin_dir}")
    return validate_plugin_dir(req.plugin_dir)


@app.post("/marketplace/run")
def marketplace_run(req: MarketplaceRunRequest):
    from .marketplace import run_installed_plugin
    inv = _must(req.investigation_id)
    context = {"title": inv.get("title"), "endpoints": inv.get("endpoints") or [],
               "evidence": inv.get("evidence") or []}
    return run_installed_plugin(req.name, context, allow_permissions=req.allow_permissions, version=req.version)


@app.delete("/marketplace/{name}")
def marketplace_remove(name: str):
    from .marketplace import uninstall_plugin
    return uninstall_plugin(name)
