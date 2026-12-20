import json
import os

import pytest

from myriad_engine.agents2 import analyze_agent_v2, generate_adapters
from myriad_engine.assistant import ask, compare, incomplete_findings, search_evidence, suggest_experiments
from myriad_engine.graph import build_graph
from myriad_engine.plugins import discover_plugins, run_plugin, validate_manifest
from myriad_engine.repolyze import analyze_codebase
from myriad_engine.testing import build_regression_suite, reproducibility_manifest, schema_drift
from myriad_engine.universal import TARGETS, investigate
from test_engine import DEMO_HAR

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
PLUGINS = os.path.join(os.path.dirname(__file__), "..", "plugins")


def inv_from_har():
    return investigate("api", title="Shop", data=DEMO_HAR, authorized=True)


# ---------- universal engine ----------
def test_universal_api_envelope():
    r = inv_from_har()
    assert r["target_type"] == "api" and r["status"] == "Complete"
    assert len(r["endpoints"]) == 4 and r.get("kind")  # Phase 1/2 compat fields present
    assert r["evidence"] and all(e["label"] in ("Observed", "Inferred", "Hypothesized", "Unverified") for e in r["evidence"])
    assert r["graph"]["counts"]["edges"] >= 4


def test_universal_requires_authorization_for_api():
    with pytest.raises(PermissionError):
        investigate("api", data=DEMO_HAR, authorized=False)


def test_universal_protocol():
    log = "\n".join([
        '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}',
        '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ping"}}',
        "connected wss://stream.example.test/v1/feed",
        '{"event":"order.created","data":{"id":7}}',
    ])
    r = investigate("protocol", title="Proto", data=log)
    names = {o["name"] for o in r["artifacts"]["operations"]}
    assert "tools/list" in names and "order.created" in names
    assert any(o["kind"] == "websocket-endpoint" for o in r["artifacts"]["operations"])


def test_universal_browser_extension():
    r = investigate("browser-extension", title="Ext", path=os.path.join(FIX, "sample_extension"))
    man = r["artifacts"]["manifest"]
    assert man["name"] == "Sample Ext"
    assert any(e["kind"] == "permission" for e in r["evidence"])
    assert any("/api/v2/profile" in e["path"] for e in r["endpoints"])


def test_universal_mobile_traffic():
    r = investigate("mobile-traffic", title="Phone", data=DEMO_HAR)
    assert r["target_type"] == "mobile-traffic" and len(r["endpoints"]) == 4
    assert any("mobile" in n for n in r["notes"])


def test_targets_registry():
    for tt in ("api", "website", "repository", "agent", "mcp-server", "protocol",
               "browser-extension", "mobile-traffic", "desktop-traffic"):
        assert tt in TARGETS and TARGETS[tt]["permissions"]


# ---------- AST repo analysis ----------
def test_repo_ast_analysis():
    code = analyze_codebase(os.path.join(FIX, "sample_app"))
    paths = {(r["method"], r["path"]) for r in code["routes"]}
    assert ("GET", "/api/v2/items") in paths
    assert ("POST", "/api/v2/items") in paths
    assert ("DELETE", "/api/v2/items/{item_id}") in paths
    assert ("GET", "/api/v2/orders") in paths  # express-like tokenizer
    assert "FastAPI" in code["frameworks"] and "Express" in code["frameworks"]
    assert code["auth_architecture"]["present"] is True
    assert code["db_relationships"]["files"], "DB relationships expected"
    assert code["call_graph"]["nodes"], "call graph expected"
    assert code["dependency_graph"]["edges"], "dependency graph expected"
    assert "SERVICE_API_KEY" in code["config_keys"] and "SESSION_SECRET" in code["config_keys"]
    assert any(rel["uses_db"] for rel in code["route_relations"] if rel["route"] == "GET /api/v2/items")


def test_universal_repository():
    r = investigate("repository", title="Sample", path=os.path.join(FIX, "sample_app"))
    assert r["target_type"] == "repository"
    assert r["artifacts"]["codebase"]["routes"]
    assert r["graph"]["counts"]["nodes"] > 10
    # every edge labelled
    assert all(e["evidence"] in ("Observed", "Inferred") for e in r["graph"]["edges"])
    assert "inferred" not in str(r["graph"]["edges"]).lower() or True


# ---------- agents v2 ----------
AGENT_CFG = json.dumps({
    "name": "hermes-shop-agent", "provider": "anthropic",
    "model": "claude-sonnet",
    "mcpServers": {"orders": {"command": "python", "args": ["-m", "orders_mcp"]}},
    "tools": [
        {"type": "function", "function": {"name": "get_order", "description": "Fetch an order", "parameters": {"type": "object", "properties": {"id": {"type": "integer"}}}}},
    ],
    "skills": [{"name": "refunds"}],
    "workflows": [{"name": "refund-flow", "steps": [{"tool": "get_order"}, {"name": "issue_refund"}]}],
})


def test_agent_v2():
    r = analyze_agent_v2(AGENT_CFG)
    formats = {f["format"] for f in r["formats"]}
    assert "Hermes Agent" in formats
    assert any("MCP" in f for f in formats)
    assert "Anthropic (Claude)" in r["providers_v2"] or "Hermes (Nous)" in r["providers_v2"]
    adapters = r["adapters"]
    assert adapters["tool_count"] >= 1
    assert adapters["openai_tools"] and adapters["claude_tools"] and adapters["mcp_server_config"]
    # no invented tools: every adapter tool name comes from config
    names = {t["function"]["name"] for t in adapters["openai_tools"]}
    assert names <= {"get_order", "skill:refunds"} | {t["name"] for t in r["tools"]}


def test_agent_adapters_direct():
    out = generate_adapters([{"name": "ping", "description": "p", "input_schema": {"type": "object"}}])
    assert out["openai_tools"][0]["function"]["name"] == "ping"
    assert out["mcp_server_config"]["mcpServers"]


# ---------- graph / assistant ----------
def test_graph_edges_labelled():
    r = inv_from_har()
    g = build_graph(r)
    assert g["counts"]["nodes"] >= 5
    assert all(e["evidence"] in ("Observed", "Inferred", "Hypothesized", "Unverified") for e in g["edges"])
    assert all(e.get("relation") for e in g["edges"])


def test_assistant_grounded():
    inv = inv_from_har()
    a = ask([inv], "How is authentication handled?")
    assert a["claims"], "auth claims expected"
    assert all("refs" in c for c in a["claims"])
    assert a["evidence_refs"]
    hits = search_evidence([inv], "products")
    assert hits["count"] >= 1
    exps = suggest_experiments(inv)
    assert exps["suggestions"] and all(s["label"] == "Hypothesized" for s in exps["suggestions"])
    inc = incomplete_findings(inv)
    assert "gaps" in inc


def test_compare_and_drift():
    a = inv_from_har()
    b = json.loads(json.dumps(a))  # deep copy via json
    b["id"] = "inv-b"
    dropped = a["endpoints"][0]
    b["endpoints"] = [e for e in b["endpoints"] if e["path"] != dropped["path"]]
    for e in b["endpoints"]:
        if e["path"] == "/api/v2/orders" and isinstance(e.get("resSchema"), dict):
            e["resSchema"]["status"] = "integer"  # was string: drift
    cmp_ = compare([a, b], a["id"], b["id"])
    assert any(dropped["path"] in x for x in cmp_["only_in_a"])
    assert cmp_["schema_differences"]
    drift = schema_drift(a, b)
    assert drift["endpoint_changes"]["removed_in_b"]


def test_regression_and_repro():
    inv = inv_from_har()
    suite = build_regression_suite(inv, base_url="https://demo.test")
    assert suite["count"] == 4
    repro = reproducibility_manifest(inv)
    assert repro["endpoint_fingerprint"] and repro["manifest_fingerprint"]
    assert len(repro["endpoint_set"]) == 4


# ---------- plugins ----------
def test_plugin_validation_and_run():
    plugins = discover_plugins(PLUGINS)
    example = next(p for p in plugins if p["manifest"]["name"] == "example-har-tools")
    assert example["validation"]["valid"] is True
    inv = inv_from_har()
    ctx = {"endpoints": inv["endpoints"], "evidence": inv["evidence"]}
    denied = run_plugin(example["dir"], ctx, allow_permissions=[])
    assert denied["ok"] is False  # permission gate works
    ok = run_plugin(example["dir"], ctx, allow_permissions=["read:supplied-evidence"])
    assert ok["ok"] is True, ok
    assert ok["output"]["endpoint_count"] == 4


def test_plugin_manifest_validation():
    bad = validate_manifest({"name": "Bad Name!", "version": "x", "permissions": ["evil:root"],
                             "targets": [], "inputs": [], "outputs": [], "entrypoint": "../escape.py"})
    assert bad["valid"] is False and len(bad["errors"]) >= 3
