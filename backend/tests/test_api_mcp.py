import io
import json
import os
import sys

import pytest

# Isolate DB before importing the app / MCP server modules.
os.environ.setdefault("MYRIAD_DB", ":memory:")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient  # noqa: E402

from myriad_engine.app import app  # noqa: E402
from test_engine import DEMO_HAR  # noqa: E402

client = TestClient(app)


@pytest.fixture(scope="module")
def inv():
    r = client.post("/investigations/import", json={
        "title": "DEMO via API", "kind": "REST API", "target": "https://demo.test",
        "data": DEMO_HAR, "authorized": True})
    assert r.status_code == 200, r.text
    return r.json()


def test_health():
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["ok"] is True


def test_import_requires_authorization():
    r = client.post("/investigations/import", json={"data": DEMO_HAR, "authorized": False})
    assert r.status_code == 403


def test_import_and_exports(inv):
    assert len(inv["endpoints"]) == 4
    oa = client.get(f"/investigations/{inv['id']}/export/openapi").json()
    assert "/api/v2/products" in oa["paths"]
    pm = client.get(f"/investigations/{inv['id']}/export/postman").json()
    assert pm["info"]["name"] == "DEMO via API"
    md = client.get(f"/investigations/{inv['id']}/export/markdown").text
    assert "# DEMO via API" in md and "Observed" in md
    har = client.get(f"/investigations/{inv['id']}/export/har").json()
    # HAR round-trip through the engine
    from myriad_engine.engine import parse_import
    assert len(parse_import(json.dumps(har))["endpoints"]) == 4


def test_codegen_endpoint(inv):
    r = client.post(f"/investigations/{inv['id']}/code", json={"language": "Python"})
    assert r.status_code == 200 and "httpx" in r.json()["code"]


def test_agent_analyze_endpoint():
    cfg = json.dumps({"tools": [{"name": "ping", "inputSchema": {"type": "object"}}]})
    r = client.post("/agent/analyze", json={"config_text": cfg})
    assert r.status_code == 200
    assert r.json()["tools"][0]["name"] == "ping"


def test_ai_disabled_by_default(inv):
    r = client.post(f"/investigations/{inv['id']}/ai/ask", json={})
    assert r.status_code == 200 and r.json()["enabled"] is False


def test_send_requires_authorization():
    r = client.post("/request/send", json={"url": "https://example.com", "authorized": False})
    assert r.status_code == 403


def _rpc(monkeypatch_input: str) -> list[dict]:
    """Drive the MCP stdio server with canned stdin; capture stdout JSON-RPC lines."""
    import myriad_mcp.__main__ as mcpmod

    old_in, old_out = sys.stdin, sys.stdout
    out = io.StringIO()
    try:
        sys.stdin = io.StringIO(monkeypatch_input)
        sys.stdout = out
        mcpmod.serve()
    finally:
        sys.stdin, sys.stdout = old_in, old_out
    return [json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip()]


def test_mcp_protocol_and_tools(inv, tmp_path):
    # Point the MCP module at the same in-memory store the API tests used by
    # creating both investigations through the MCP tool itself (isolated DB).
    import myriad_mcp.__main__ as mcpmod
    mcpmod.store = mcpmod.Store(str(tmp_path / "mcp.db"))
    # Create through MCP first (isolated store), then drive the wire protocol.
    inv_mcp = mcpmod.call_tool("myriad_import_data", {"data": DEMO_HAR, "authorized": True, "title": "DEMO via API"})
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "myriad_list_investigations", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "myriad_export", "arguments": {"id": inv_mcp["id"], "format": "openapi"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "myriad_import_data", "arguments": {"data": DEMO_HAR, "authorized": True, "title": "via MCP"}}},
    ]
    replies = _rpc("\n".join(json.dumps(m) for m in msgs) + "\n")
    by_id = {r.get("id"): r for r in replies}
    assert by_id[1]["result"]["serverInfo"]["name"] == "myriad-get-api"
    tool_names = {t["name"] for t in by_id[2]["result"]["tools"]}
    assert {"myriad_import_data", "myriad_investigate_website", "myriad_analyze_repository",
            "myriad_generate_code", "myriad_send_request"} <= tool_names
    listed = json.loads(by_id[3]["result"]["content"][0]["text"])
    assert any(i["title"] == "DEMO via API" for i in listed["investigations"])
    exported = json.loads(by_id[4]["result"]["content"][0]["text"])
    assert "/api/v2/products" in exported["paths"]
    created = json.loads(by_id[5]["result"]["content"][0]["text"])
    assert created["title"] == "via MCP" and len(created["endpoints"]) == 4
