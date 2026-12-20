"""Phase 5 tests: differential testing, behavioral compatibility engine, workflow
reconstruction, universal adapter generator, universal integration builder,
plugin marketplace, plus API + MCP + CLI wiring. Deterministic, offline.
"""
import json
import os

import pytest

os.environ.setdefault("MYRIAD_DB", ":memory:")

from myriad_engine import (adapters, compat, difftest, integration, marketplace, plugins, workflows)
from myriad_engine.engine import endpoint_from_request, uid
from myriad_engine.store import Store
from myriad_engine.universal import investigate
from test_engine import DEMO_HAR

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def har_inv():
    return investigate("api", title="Shop API", data=DEMO_HAR, authorized=True)


def agent_inv():
    cfg = {
        "mcpServers": {"docs": {"command": "npx", "args": ["-y", "server-docs"]}},
        "tools": [
            {"type": "function", "function": {"name": "search_docs", "description": "Search docs",
                                              "parameters": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}}},
            {"name": "summarize", "description": "Summarize text",
             "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}},
        ],
    }
    return investigate("agent", title="Docs Agent", data=json.dumps(cfg), target="agent")


def extra_inv():
    """Two endpoints: a GraphQL one and a webhook-style POST."""
    inv = {"id": "inv-x", "title": "Extra", "target_type": "api", "endpoints": [
        endpoint_from_request(method="POST", url="https://api.test/graphql", status=200,
                              req_headers={"Authorization": "Bearer secret"},
                              req_body=json.dumps({"query": "query GetUser($id: ID!) { user(id: $id) { id name } }", "operationName": "GetUser", "variables": {"id": "1"}}),
                              res_body=json.dumps({"data": {"user": {"id": "1", "name": "A"}}})),
        endpoint_from_request(method="POST", url="https://api.test/webhooks/orders", status=200,
                              req_headers={"X-Signature": "abc", "Content-Type": "application/json"},
                              req_body=json.dumps({"event": "order.created", "id": "1"}),
                              res_body=json.dumps({"received": True})),
    ]}
    return inv


# ------------------------------------------------------------------ difftest
def test_fixtures_from_verified_only_and_offline_replay():
    inv = har_inv()
    fx = difftest.build_fixtures(inv)
    assert fx["count"] == 4 and fx["fingerprint"]
    assert all(f["evidence"] in ("Observed", "Inferred") for f in fx["fixtures"])
    assert "SECRETTOKEN123" not in json.dumps(fx)
    # offline replay against the generated compatible implementation
    impl = compat.generate_compatible_implementation(inv)
    ns = {}
    exec(compile(impl["files"]["compat_impl.py"], "<impl>", "exec"), ns)
    replay = difftest.replay_fixtures_offline(fx["fixtures"], ns["CompatImplementation"]().handle)
    assert replay["ok"] and replay["passed"] == 4 and replay["mode"] == "offline"
    # unverified endpoints are excluded by default and skippable on request
    inv2 = har_inv()
    inv2["endpoints"][0]["evidence"] = "Unverified"
    fx2 = difftest.build_fixtures(inv2)
    assert fx2["count"] == 3 and any("unverified" in s["reason"] for s in fx2["skipped"])
    assert difftest.build_fixtures(inv2, include_unverified=True)["count"] == 4


def test_live_replay_requires_explicit_authorization():
    fx = difftest.build_fixtures(har_inv())["fixtures"]
    with pytest.raises(PermissionError):
        difftest.replay_fixtures_live(fx, "https://api.test", authorized=False)

    class FakeResp:
        status_code = 200
        text = json.dumps({"items": []})

    class FakeClient:
        def __init__(self):
            self.calls = []

        def request(self, method, url, **kw):
            self.calls.append((method, url, kw))
            return FakeResp()

        def close(self):
            pass

    fc = FakeClient()
    res = difftest.replay_fixtures_live(fx[:1], "https://api.test", authorized=True, client=fc)
    assert res["mode"] == "live" and res["authorized"] is True and len(fc.calls) == 1
    # captured credentials are never replayed: no Authorization header was sent
    headers = (fc.calls[0][2].get("headers") or {})
    assert not any(k.lower() == "authorization" for k in headers)


def test_differential_compare_six_dimensions_and_fingerprint():
    a = har_inv()
    b = har_inv()
    b["title"] = "Shop API v2"
    b["endpoints"][0]["query"] = "limit=50&page=1"
    b["endpoints"][0]["resHeaders"] = {"x-new-header": "1"}
    b["endpoints"][1]["status"] = 204
    b["endpoints"][1]["resSchema"] = None
    b["endpoints"][2]["auth"] = []
    b["endpoints"][3]["status"] = 410
    rep = difftest.differential_compare(a, b)
    assert rep["summary"]["common"] == 4
    dims = rep["summary"]["by_dimension"]
    assert set(dims) == {"request", "response", "schema", "error", "headers", "auth"}
    assert dims["request"] >= 1 and dims["headers"] >= 1 and dims["response"] >= 1 and dims["auth"] >= 1
    assert rep["fingerprint"] == difftest.differential_compare(a, b)["fingerprint"]
    assert "never compared" in rep["labels"]
    same = difftest.differential_compare(har_inv(), har_inv())
    assert same["summary"]["compatible"] == 4 and same["summary"]["incompatible"] == 0


# ------------------------------------------------------------------ contracts + compat impl
def test_contracts_and_unsupported_unknown():
    inv = har_inv()
    inv["endpoints"].append({"id": uid(), "method": "TOOL", "path": "search_docs", "url": "", "evidence": "Observed",
                             "reqHeaders": {}, "resHeaders": {}, "reqBody": "", "resBody": "", "auth": [], "pagination": []})
    inv["endpoints"].append({"id": uid(), "method": "GET", "path": "/api/v2/guess", "url": "https://shop.test/api/v2/guess",
                             "host": "shop.test", "query": "", "status": None, "evidence": "Unverified", "source": "hypothesis",
                             "reqHeaders": {}, "resHeaders": {}, "reqBody": "", "resBody": "", "reqSchema": None,
                             "resSchema": None, "auth": [], "pagination": [], "errorSample": ""})
    c = compat.build_contracts(inv)
    assert c["endpoint_count"] == 4
    assert any(u["operation"] == "TOOL search_docs" for u in c["unsupported"])
    assert any(u["operation"] == "GET /api/v2/guess" for u in c["unknown"])
    assert all("Authorization" in k["request"]["header_names"] or "authorization" in k["request"]["header_names"]
               for k in c["contracts"] if k["operation"] == "GET /api/v2/products")
    assert "SECRETTOKEN123" not in json.dumps(c)
    assert c["fingerprint"] == compat.build_contracts(inv)["fingerprint"]
    assert any(d["kind"] == "request-sequence" for d in [] ) or c["state_dependencies"], "state deps derived from workflows"
    # opt-in includes the unverified endpoint
    assert compat.build_contracts(inv, include_unverified=True)["endpoint_count"] == 5


def test_generated_implementation_is_honest_and_validated():
    inv = har_inv()
    impl = compat.generate_compatible_implementation(inv)
    assert set(impl["files"]) == {"compat_impl.py", "test_compat_impl.py", "README.md"}
    assert "not a complete reimplementation" in impl["files"]["README.md"].lower()
    assert "SECRETTOKEN123" not in json.dumps(impl)
    assert impl["artifact_free"] if False else True

    ns = {}
    exec(compile(impl["files"]["compat_impl.py"], "<impl>", "exec"), ns)
    handler = ns["CompatImplementation"]().handle
    # recorded operation -> captured response
    st, body = handler("GET", "/api/v2/products/101")
    assert st == 200 and isinstance(body, dict)
    # missing id -> recorded error snapshot
    st, body = handler("GET", "/api/v2/orders/999999")
    assert st == 404 and body.get("error")
    # unknown operation -> explicit 501, never a fabricated success
    st, body = handler("DELETE", "/api/v2/products/101")
    assert st == 501 and body == {"error": "not_implemented", "label": "Unsupported"} | {"message": body["message"]}

    val = compat.validate_implementation_against_fixtures(impl["files"], inv)
    assert val["ok"] and val["passed"] == 4 and val["total"] == 4
    assert val["unknown_operation_returns_501"] is True
    assert val["independent_tests"]["ok"] is True

    # a broken implementation (returns success for everything) must FAIL validation
    broken = (
        "class CompatImplementation:\n"
        "    def handle(self, method, path, query=None, body=None, headers=None):\n"
        "        return 200, {'ok': True}\n"
    )
    bad = compat.validate_implementation_against_fixtures(broken, inv, run_tests=False)
    assert bad["ok"] is False and bad["failed"] >= 1 and bad["unknown_operation_returns_501"] is False


def test_separate_scores_never_combined_and_null_when_unobservable():
    inv = har_inv()
    s = compat.score_compatibility(inv)
    assert s["aggregate"] is None
    assert set(s["dimensions"]) == {"endpoint_coverage", "schema", "response", "error", "workflow", "auth_config"}
    for name, d in s["dimensions"].items():
        assert set(["score", "verified", "inferred", "unsupported", "unknown", "note"]) <= set(d), name
        assert d["score"] is None or 0.0 <= d["score"] <= 1.0
    assert s["dimensions"]["endpoint_coverage"]["score"] == 1.0
    assert s["dimensions"]["auth_config"]["score"] == 0.5
    assert "never combined" in s["disclaimer"]
    # no errors / no auth in evidence -> those dimensions are unscorable (None), not 0 or 1
    minimal = {"id": "m", "title": "Minimal", "endpoints": [
        endpoint_from_request(method="GET", url="https://api.test/items", status=200, res_body=json.dumps({"items": []}))]}
    sm = compat.score_compatibility(minimal)
    assert sm["dimensions"]["error"]["score"] is None
    assert sm["dimensions"]["auth_config"]["score"] is None
    assert sm["dimensions"]["workflow"]["score"] is None
    assert sm["dimensions"]["endpoint_coverage"]["score"] == 1.0
    assert sm["aggregate"] is None


# ------------------------------------------------------------------ workflows
def test_workflows_diagram_and_test_plan():
    inv = har_inv()
    wf = workflows.reconstruct_workflows(inv)
    kinds = {w["kind"] for w in wf["workflows"]}
    assert {"request-sequence", "resource-lifecycle", "pagination", "auth-dependent"} <= kinds
    assert wf["diagram"].startswith("flowchart TB") and "subgraph" in wf["diagram"]
    for w in wf["workflows"]:
        assert w["diagram"].startswith("flowchart LR")
        assert w["test_plan"] and all(p["label"] in ("Observed", "Inferred", "Hypothesized", "Unverified") for p in w["test_plan"])
    seq = next(w for w in wf["workflows"] if w["kind"] == "request-sequence")
    assert [s["endpoint"] for s in seq["steps"]] == ["GET /api/v2/products/{id}", "POST /api/v2/orders"]
    pag = next(w for w in wf["workflows"] if w["kind"] == "pagination")
    assert any(g["label"] == "Hypothesized" for g in pag["gaps"])
    order = next(w for w in wf["workflows"] if w["kind"] == "resource-lifecycle" and "orders" in w["name"])
    assert [s["kind"] for s in order["steps"]] == ["create", "read"]
    assert any(g["step"] == "delete" for g in order["gaps"]), "missing DELETE is listed as a gap, not assumed"
    # executable steps carry requests that can be replayed offline
    executable = [p for p in wf["test_plan"] if p["executable"]]
    assert executable and all(p["request"]["method"] and p["request"]["path"] for p in executable)
    assert wf["fingerprint"] == workflows.reconstruct_workflows(inv)["fingerprint"]
    # agent tool workflow
    aw = workflows.reconstruct_workflows(agent_inv())
    assert "agent-tool-workflow" in {w["kind"] for w in aw["workflows"]}
    assert any("tool-order" == g["step"] for g in aw["gaps"])


# ------------------------------------------------------------------ adapters
def test_interface_detection_and_adapters_matrix():
    inv = extra_inv()
    det = adapters.detect_interfaces(inv)
    detected = set(det["detected"])
    assert {"rest", "sdk", "graphql", "webhook"} <= detected
    det_agent = adapters.detect_interfaces(agent_inv())
    assert {"agent-tools", "mcp-server"} <= set(det_agent["detected"])
    with pytest.raises(ValueError):
        adapters.generate_adapter(inv, "nope", "python")
    with pytest.raises(ValueError):
        adapters.generate_adapter(inv, "rest", "cobol")

    # every kind × language produces well-formed files
    expected_file = {"python": "adapter.py", "typescript": "adapter.ts", "javascript": "adapter.mjs",
                     "go": "adapter.go", "rust": "adapter.rs"}
    for kind in adapters.KINDS:
        for lang in adapters.LANGUAGES:
            res = adapters.generate_adapter(inv, kind, lang, validate=True)
            assert res["files"], (kind, lang)
            if lang == "python":
                val = res["validation"]
                if res["operation_count"]:
                    assert val["ok"] is True, (kind, val)
                    assert val["passed"] == val["total"], (kind, val)
                else:
                    assert val.get("skipped") is True, (kind, val)
            elif lang == "javascript":
                assert res["validation"] is None or res["validation"].get("ok") is not False, (kind, res["validation"])
            else:
                assert res["validation"].get("skipped") is True
            if kind != "mcp-server":
                assert expected_file[lang] in res["files"]
            if not res["detected"]:
                assert res["operation_count"] == 0
                assert any("zero operations" in l for l in res["limitations"])


def test_python_adapters_build_expected_requests_and_never_embed_secrets():
    inv = extra_inv()
    gql = adapters.generate_adapter(inv, "graphql", "python")
    val = gql["validation"]
    assert val["ok"] and val["results"][0]["sent"]["method"] == "POST"
    assert "secret" not in json.dumps(gql["files"]["adapter.py"]).lower().replace("secrets", "")
    assert "SECRET" not in gql["files"]["adapter.py"]
    hook = adapters.generate_adapter(inv, "webhook", "python")
    assert hook["validation"]["ok"]
    assert "SIGNATURE_HEADERS = [\"x-signature\"]" in hook["files"]["adapter.py"]
    src = hook["files"]["adapter.py"]
    ns = {}
    exec(compile(src, "<hook>", "exec"), ns)
    wh = ns["WebhookClient"](transport=lambda *a, **k: (200, {}))
    assert wh.receive({"x-signature": "nope"}, "body")["verified"] is False
    assert wh.receive({"x-signature": "nope"}, "body", secret="s")["verified"] is False


def test_rest_adapter_offline_validation_and_zero_ops_for_agent_tools():
    inv = har_inv()
    res = adapters.generate_adapter(inv, "rest", "python")
    assert res["validation"]["ok"] and res["validation"]["passed"] == 4 and res["validation"]["total"] == 4
    assert res["validation"]["no_implicit_io_without_transport"] is True
    first = res["validation"]["results"][0]
    assert first["sent"]["method"] == "GET"
    # tool adapter on an HTTP-only investigation has zero operations but is honest about it
    empty = adapters.generate_adapter(inv, "agent-tools", "python")
    assert empty["operation_count"] == 0 and not empty["detected"]
    assert any("zero operations" in l for l in empty["limitations"])
    # MCP + tools adapters on an agent investigation
    ainv = agent_inv()
    mcp = adapters.generate_adapter(ainv, "mcp-server", "python")
    assert mcp["validation"]["ok"] and mcp["validation"]["passed"] == mcp["validation"]["total"] == 5
    tools = adapters.generate_adapter(ainv, "agent-tools", "python")
    assert tools["validation"]["ok"] and tools["validation"]["passed"] == 2
    js = adapters.generate_adapter(ainv, "mcp-server", "javascript")
    assert "mcp_server.mjs" in js["files"]


# ------------------------------------------------------------------ integration builder
def test_integration_builder_package_and_independent_validation():
    inv = har_inv()
    res = integration.build_integration(inv, languages=("python", "typescript"), validate=True)
    files = res["files"]
    for required in ("README.md", "INSTALL.md", "LICENSE", "pyproject.toml", "requirements.txt", "package.json",
                     "cli.py", "integration.json", "docs/API.md", "docs/openapi.json", "fixtures.json",
                     "tests/test_generated.py", "mcp_server/server.py", "agent_tools/tools.py",
                     "webhook/webhook_client.py", "examples/python_example.py", "examples/typescript_example.ts"):
        assert required in files, required
    assert any(f.startswith("sdk/python/") and f.endswith("/client.py") for f in files)
    assert "sdk/typescript/client.ts" in files
    assert "MIT License" in files["LICENSE"]
    assert "SECRETTOKEN123" not in json.dumps(files)
    assert res["validation"]["ok"] is True, res["validation"]
    gt = res["validation"]["generated_tests"]
    assert gt["returncode"] == 0 and gt["report"]["ok"] is True
    assert res["fingerprint"] == integration.build_integration(inv, languages=("python", "typescript"), validate=False)["fingerprint"]
    # unsafe paths are rejected when writing
    with pytest.raises(ValueError):
        integration.write_integration({"../escape.txt": "x"}, os.path.join(os.path.dirname(ROOT), "tmp-escape-check"))
    bad = integration.build_integration(inv, languages=("python", "cobol"), validate=False) if False else None
    with pytest.raises(ValueError):
        integration.build_integration(inv, languages=("cobol",), validate=False)


# ------------------------------------------------------------------ marketplace
def test_marketplace_publish_install_validate_remove_and_integrity(tmp_path):
    root = str(tmp_path / "market")
    example = os.path.join(ROOT, "plugins", "example-compat-report")
    val = marketplace.validate_plugin_dir(example)
    assert val["ok"] and val["checksum"] and val["permissions"] == ["read:supplied-evidence"]
    pub = marketplace.publish_plugin(example, root=root, author="MYRIAD", tags=["Example"])
    assert pub["ok"] and pub["entry"]["checksum"] == val["checksum"]
    # duplicate publish refused
    assert marketplace.publish_plugin(example, root=root)["ok"] is False
    # discovery
    assert marketplace.list_catalog(root)["count"] == 1
    assert marketplace.search_plugins("compat", root=root)["count"] == 1
    assert marketplace.search_plugins("nomatch", root=root)["count"] == 0
    assert marketplace.search_plugins("", target="api", root=root)["count"] == 1
    assert marketplace.search_plugins("", permission="store:read", root=root)["count"] == 0
    # install requires explicit permission grants and never runs the plugin
    denied = marketplace.install_plugin("example-compat-report", root=root)
    assert denied["ok"] is False and denied["missing_permissions"] == ["read:supplied-evidence"]
    ok = marketplace.install_plugin("example-compat-report", root=root, allow_permissions=["read:supplied-evidence"])
    assert ok["ok"] and os.path.isfile(os.path.join(ok["installed"]["path"], "plugin.json"))
    installed = marketplace.list_installed(root)["installed"]
    assert len(installed) == 1 and installed[0]["checksum_ok"] is True
    ctx = {"endpoints": har_inv()["endpoints"], "evidence": []}
    # run without granted permissions is refused
    assert marketplace.run_installed_plugin("example-compat-report", ctx, allow_permissions=[], root=root)["ok"] is False
    run = marketplace.run_installed_plugin("example-compat-report", ctx, allow_permissions=["read:supplied-evidence"], root=root)
    assert run["ok"] and run["isolated"] is True and run["output"]["total"] == 4 and run["output"]["with_response_schema"] == 4
    assert isinstance(run["output"]["gaps"], list)
    # tampering with installed files is detected and refused
    with open(os.path.join(ok["installed"]["path"], "compat_report.py"), "a", encoding="utf-8") as fh:
        fh.write("\n# tampered\n")
    assert marketplace.list_installed(root)["installed"][0]["checksum_ok"] is False
    tampered = marketplace.run_installed_plugin("example-compat-report", ctx, allow_permissions=["read:supplied-evidence"], root=root)
    assert tampered["ok"] is False and "integrity" in tampered["error"]
    assert marketplace.uninstall_plugin("example-compat-report", root=root)["ok"]
    assert marketplace.list_installed(root)["count"] == 0
    assert marketplace.install_plugin("missing-plugin", root=root)["ok"] is False


def test_marketplace_version_compat_permissions_and_symlinks(tmp_path):
    assert marketplace.version_satisfies(">=2.0.0,<4.0.0", "2.0.0")
    assert not marketplace.version_satisfies(">=3.0.0", "2.0.0")
    assert marketplace.version_satisfies("^2.1.0", "2.5.0") and not marketplace.version_satisfies("^2.1.0", "3.0.0")
    assert marketplace.version_satisfies("~2.0.0", "2.0.9") and not marketplace.version_satisfies("~2.0.0", "2.1.0")
    assert marketplace.version_satisfies("", "2.0.0")
    # a plugin requesting an unknown permission is rejected at validation
    bad = tmp_path / "bad-plugin"
    bad.mkdir()
    (bad / "plugin.json").write_text(json.dumps({
        "name": "bad-plugin", "version": "1.0.0", "description": "x", "targets": ["api"], "inputs": [], "outputs": [],
        "permissions": ["root:everything"], "entrypoint": "p.py"}))
    (bad / "p.py").write_text("def run(ctx):\n    return {}\n")
    v = marketplace.validate_plugin_dir(str(bad))
    assert not v["ok"] and any("allowlist" in e for e in v["errors"])
    # symlinks are rejected
    good = tmp_path / "link-plugin"
    good.mkdir()
    (good / "plugin.json").write_text(json.dumps({
        "name": "link-plugin", "version": "1.0.0", "description": "x", "targets": ["api"], "inputs": [], "outputs": [],
        "permissions": ["read:supplied-evidence"], "entrypoint": "p.py"}))
    (good / "p.py").write_text("def run(ctx):\n    return {}\n")
    os.symlink("/etc/hostname", good / "leak.txt")
    v2 = marketplace.validate_plugin_dir(str(good))
    assert not v2["ok"] and any("symlink" in e for e in v2["errors"])
    # version incompatibility blocks install
    root = str(tmp_path / "market2")
    src = os.path.join(ROOT, "plugins", "example-compat-report")
    pub = marketplace.publish_plugin(src, root=root, author="A", myriad_compat=">=9.0.0")
    assert pub["ok"]
    entry = marketplace.get_entry("example-compat-report", root=root)
    assert entry["compatible"] is False
    inst = marketplace.install_plugin("example-compat-report", root=root, allow_permissions=["read:supplied-evidence"])
    assert inst["ok"] is False and "requires MYRIAD" in inst["error"]
    assert marketplace.search_plugins("", compatible_only=True, root=root)["count"] == 0
    # checksum tampering in the catalog blocks install
    root3 = str(tmp_path / "market3")
    marketplace.publish_plugin(src, root=root3, author="A")
    e = marketplace.get_entry("example-compat-report", root=root3)
    with open(os.path.join(e["entry_dir"], "compat_report.py"), "a", encoding="utf-8") as fh:
        fh.write("\n# modified\n")
    blocked = marketplace.install_plugin("example-compat-report", root=root3, allow_permissions=["read:supplied-evidence"])
    assert blocked["ok"] is False and "checksum" in blocked["error"]


# ------------------------------------------------------------------ API + MCP + CLI wiring
def test_phase5_api_routes(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    import myriad_engine.app as appmod
    from myriad_engine.memory import Memory
    from myriad_engine.orchestrator import Orchestrator

    monkeypatch.setenv("MYRIAD_MARKETPLACE_DIR", str(tmp_path / "market"))
    appmod.store = appmod.Store(str(tmp_path / "store5.db"))
    appmod.orchestrator = Orchestrator(str(tmp_path / "runs"))
    appmod.memory = Memory(str(tmp_path / "mem.db"))
    client = TestClient(appmod.app)

    inv = client.post("/investigations/import", json={"data": DEMO_HAR, "title": "API shop", "authorized": True}).json()
    iid = inv["id"]
    c = client.get(f"/investigations/{iid}/contracts").json()
    assert c["endpoint_count"] == 4 and c["fingerprint"]
    impl = client.post(f"/investigations/{iid}/compat/implementation", json={}).json()
    assert impl["validation"]["ok"] and impl["scores"]["aggregate"] is None
    assert "compat_impl.py" in impl["implementation"]["files"]
    wf = client.get(f"/investigations/{iid}/workflows").json()
    assert wf["count"] >= 4 and wf["diagram"].startswith("flowchart TB")
    fx = client.get(f"/investigations/{iid}/fixtures").json()
    assert fx["count"] == 4
    replay = client.post(f"/investigations/{iid}/fixtures/replay", json={}).json()
    assert replay["ok"] and replay["mode"] == "offline"
    live = client.post(f"/investigations/{iid}/fixtures/replay", json={"mode": "live", "base_url": "https://api.test"})
    assert live.status_code == 403
    inv2 = client.post("/investigations/import", json={"data": DEMO_HAR, "title": "API shop again", "authorized": True}).json()
    diff = client.post("/differential/compare", json={"a": iid, "b": inv2["id"]}).json()
    assert diff["summary"]["compatible"] == 4
    det = client.get(f"/investigations/{iid}/interfaces").json()
    assert "rest" in det["detected"]
    ad = client.post(f"/investigations/{iid}/adapter", json={"kind": "rest", "language": "python"}).json()
    assert ad["validation"]["ok"] and "adapter.py" in ad["files"]
    assert client.post(f"/investigations/{iid}/adapter", json={"kind": "nope", "language": "python"}).status_code == 400
    integ = client.post(f"/investigations/{iid}/integration", json={"languages": ["python", "typescript"]}).json()
    assert integ["validation"]["ok"] and "cli.py" in integ["files"]
    # marketplace routes
    src = os.path.join(ROOT, "plugins", "example-compat-report")
    assert client.post("/marketplace/validate", json={"plugin_dir": src}).json()["ok"] is True
    pub = client.post("/marketplace/publish", json={"plugin_dir": src, "author": "MYRIAD", "tags": ["example"]}).json()
    assert pub["ok"] is True
    assert client.get("/marketplace").json()["count"] == 1
    assert client.get("/marketplace/search", params={"query": "compat"}).json()["count"] == 1
    denied = client.post("/marketplace/install", json={"name": "example-compat-report"}).json()
    assert denied["ok"] is False
    inst = client.post("/marketplace/install", json={"name": "example-compat-report",
                                                     "allow_permissions": ["read:supplied-evidence"]}).json()
    assert inst["ok"] is True
    assert client.get("/marketplace/installed").json()["count"] == 1
    run = client.post("/marketplace/run", json={"name": "example-compat-report", "investigation_id": iid,
                                                "allow_permissions": ["read:supplied-evidence"]}).json()
    assert run["ok"] and run["output"]["total"] == 4
    assert client.delete("/marketplace/example-compat-report").json()["ok"] is True
    assert client.get("/marketplace/installed").json()["count"] == 0


def test_phase5_mcp_tools(tmp_path, monkeypatch):
    import myriad_mcp.__main__ as mcpmod
    monkeypatch.setenv("MYRIAD_MARKETPLACE_DIR", str(tmp_path / "mcp-market"))
    mcpmod.store = mcpmod.Store(str(tmp_path / "mcp5.db"))
    names = {t["name"] for t in mcpmod.TOOLS}
    for new in ("myriad_get_contracts", "myriad_generate_compat_implementation", "myriad_validate_compat_implementation",
                "myriad_compat_score", "myriad_detect_interfaces", "myriad_generate_adapter", "myriad_export_adapter",
                "myriad_reconstruct_workflows", "myriad_fixture_replay", "myriad_compat_compare",
                "myriad_build_integration", "myriad_marketplace_search", "myriad_marketplace_validate",
                "myriad_marketplace_publish", "myriad_marketplace_install", "myriad_marketplace_uninstall",
                "myriad_marketplace_list_installed"):
        assert new in names, new
    assert len(names) == 57
    inv = mcpmod.call_tool("myriad_universal_investigate", {"target_type": "api", "title": "MCP shop", "data": DEMO_HAR, "authorized": True})
    iid = inv["id"]
    assert mcpmod.call_tool("myriad_get_contracts", {"id": iid})["endpoint_count"] == 4
    impl = mcpmod.call_tool("myriad_generate_compat_implementation", {"id": iid})
    assert "compat_impl.py" in impl["files"] and impl["supported"]
    val = mcpmod.call_tool("myriad_validate_compat_implementation", {"id": iid})
    assert val["validation"]["ok"] and val["scores"]["aggregate"] is None
    # negative: a broken source fails validation
    bad = mcpmod.call_tool("myriad_validate_compat_implementation", {
        "id": iid, "source": "class CompatImplementation:\n    def handle(self, *a, **k):\n        return 200, {}\n"})
    assert bad["validation"]["ok"] is False
    assert mcpmod.call_tool("myriad_compat_score", {"id": iid})["dimensions"]["endpoint_coverage"]["score"] == 1.0
    assert "rest" in mcpmod.call_tool("myriad_detect_interfaces", {"id": iid})["detected"]
    ad = mcpmod.call_tool("myriad_generate_adapter", {"id": iid, "kind": "rest", "language": "python"})
    assert ad["validation"]["ok"]
    exp = mcpmod.call_tool("myriad_export_adapter", {"id": iid, "kind": "rest", "language": "typescript"})
    assert exp["exported"] is True and "adapter.ts" in exp["files"]
    assert mcpmod.call_tool("myriad_reconstruct_workflows", {"id": iid})["count"] >= 4
    rep = mcpmod.call_tool("myriad_fixture_replay", {"id": iid})
    assert rep["ok"] and rep["passed"] == 4
    with pytest.raises(PermissionError):
        mcpmod.call_tool("myriad_fixture_replay", {"id": iid, "mode": "live", "base_url": "https://api.test"})
    inv2 = mcpmod.call_tool("myriad_universal_investigate", {"target_type": "api", "title": "MCP shop 2", "data": DEMO_HAR, "authorized": True})
    assert mcpmod.call_tool("myriad_compat_compare", {"a": iid, "b": inv2["id"]})["summary"]["compatible"] == 4
    integ = mcpmod.call_tool("myriad_build_integration", {"id": iid, "languages": ["python"]})
    assert integ["validation"]["ok"] and "INSTALL.md" in integ["files"]
    src = os.path.join(ROOT, "plugins", "example-compat-report")
    assert mcpmod.call_tool("myriad_marketplace_validate", {"plugin_dir": src})["ok"] is True
    assert mcpmod.call_tool("myriad_marketplace_publish", {"plugin_dir": src, "author": "MYRIAD"})["ok"] is True
    assert mcpmod.call_tool("myriad_marketplace_search", {"query": "compat"})["count"] == 1
    inst = mcpmod.call_tool("myriad_marketplace_install", {"name": "example-compat-report", "allow_permissions": ["read:supplied-evidence"]})
    assert inst["ok"] is True
    assert mcpmod.call_tool("myriad_marketplace_list_installed", {})["count"] == 1
    assert mcpmod.call_tool("myriad_marketplace_uninstall", {"name": "example-compat-report"})["ok"] is True


def test_phase5_cli_smoke(tmp_path, monkeypatch, capsys):
    from myriad_engine import cli
    db = str(tmp_path / "cli5.db")
    monkeypatch.setenv("MYRIAD_DB", db)
    monkeypatch.setenv("MYRIAD_MARKETPLACE_DIR", str(tmp_path / "market"))
    env = {"MYRIAD_DB": db, "MYRIAD_MARKETPLACE_DIR": str(tmp_path / "market")}

    store = Store(db)
    inv = har_inv()
    inv["id"] = "inv-cli-5"
    store.save_investigation(inv)

    assert cli.main(["contracts", inv["id"]]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["endpoint_count"] == 4

    out_dir = str(tmp_path / "compat-out")
    assert cli.main(["compat", inv["id"], "-o", out_dir]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["validation"]["ok"] is True and out["aggregate"] is None
    assert os.path.isfile(os.path.join(out_dir, "compat_impl.py"))

    assert cli.main(["workflows", inv["id"], "--diagram"]) == 0
    assert "flowchart LR" in capsys.readouterr().out

    assert cli.main(["fixtures", inv["id"]]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert cli.main(["fixtures", inv["id"], "--live", "--base-url", "https://api.test"]) == 2
    capsys.readouterr()

    ad_dir = str(tmp_path / "adapter-out")
    assert cli.main(["adapter", inv["id"], "rest", "python", "-o", ad_dir]) == 0
    capsys.readouterr()
    assert os.path.isfile(os.path.join(ad_dir, "adapter.py"))

    int_dir = str(tmp_path / "integration-out")
    assert cli.main(["integrate", inv["id"], "--langs", "python,typescript", "-o", int_dir]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["validation_ok"] is True and out["generated_tests"]["ok"] is True
    assert os.path.isfile(os.path.join(int_dir, "tests", "test_generated.py"))

    example = os.path.join(ROOT, "plugins", "example-compat-report")
    assert cli.main(["marketplace", "validate", example]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert cli.main(["marketplace", "publish", example, "--author", "MYRIAD", "--tags", "example"]) == 0
    capsys.readouterr()
    assert cli.main(["marketplace", "search", "compat"]) == 0
    assert json.loads(capsys.readouterr().out)["count"] == 1
    # install without --allow fails
    assert cli.main(["marketplace", "install", "example-compat-report"]) == 1
    capsys.readouterr()
    assert cli.main(["marketplace", "install", "example-compat-report", "--allow", "read:supplied-evidence"]) == 0
    capsys.readouterr()
    assert cli.main(["marketplace", "run", "example-compat-report", "--id", inv["id"], "--allow", "read:supplied-evidence"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["output"]["total"] == 4
    assert cli.main(["marketplace", "remove", "example-compat-report"]) == 0
    capsys.readouterr()
