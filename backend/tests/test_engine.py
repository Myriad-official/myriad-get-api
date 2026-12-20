import json

from myriad_engine.agents import analyze_agent_config
from myriad_engine.codegen import generate
from myriad_engine.engine import infer_schema, normalize_path, parse_import, redact_text, to_openapi
from myriad_engine.github import analyze_local_path
from myriad_engine.store import Store

DEMO_HAR = json.dumps({"log": {"version": "1.2", "entries": [
    {"request": {"method": "GET", "url": "https://demo.test/api/v2/products?limit=20&page=1",
                 "headers": [{"name": "Accept", "value": "application/json"},
                             {"name": "Authorization", "value": "Bearer SECRETTOKEN123"}]},
     "response": {"status": 200, "headers": [{"name": "x-ratelimit-remaining", "value": "59"}],
                  "content": {"text": json.dumps({"items": [{"id": 1, "price": 9.5}], "total": 42, "next": "https://demo.test/x?page=2"})}}},
    {"request": {"method": "GET", "url": "https://demo.test/api/v2/products/101", "headers": []},
     "response": {"status": 200, "headers": [], "content": {"text": json.dumps({"id": 101, "name": "Widget"})}}},
    {"request": {"method": "POST", "url": "https://demo.test/api/v2/orders", "headers": [{"name": "Cookie", "value": "session=abc"}],
                 "postData": {"text": json.dumps({"product_id": 101, "qty": 2})}},
     "response": {"status": 201, "headers": [], "content": {"text": json.dumps({"order_id": 7})}}},
    {"request": {"method": "GET", "url": "https://demo.test/api/v2/orders/999", "headers": []},
     "response": {"status": 404, "headers": [], "content": {"text": json.dumps({"error": "not_found"})}}},
]}})


def test_redaction():
    assert "SECRETTOKEN123" not in redact_text("Authorization: Bearer SECRETTOKEN123")
    assert "abc" not in redact_text("cookie=abc")
    import re
    assert "[REDACTED_JWT]" in redact_text("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart")


def test_schema_and_normalize():
    assert infer_schema({"a": [1, 2], "b": True, "c": 1.5}) == {"a": ["integer"], "b": "boolean", "c": "number"}
    assert normalize_path("/users/123/posts") == "/users/{id}/posts"


def test_har_import():
    out = parse_import(DEMO_HAR)
    eps = out["endpoints"]
    assert len(eps) == 4, eps
    by_path = {e["path"]: e for e in eps}
    assert by_path["/api/v2/products/{id}"]["status"] == 200
    assert "SECRETTOKEN123" not in json.dumps(eps)
    assert by_path["/api/v2/products"]["auth"]
    assert by_path["/api/v2/products"]["pagination"]
    assert by_path["/api/v2/orders"]["reqSchema"] == {"product_id": "integer", "qty": "integer"}
    assert by_path["/api/v2/orders/{id}"]["status"] == 404
    assert by_path["/api/v2/orders/{id}"]["errorSample"]


def test_openapi_import_and_export_roundtrip():
    spec = {"openapi": "3.1.0", "info": {"title": "T", "version": "1"},
            "servers": [{"url": "https://api.test"}], "paths": {"/things": {"post": {"summary": "make"}}}}
    out = parse_import(json.dumps(spec))
    assert out["endpoints"][0]["method"] == "POST"
    exported = to_openapi({"title": "T", "endpoints": out["endpoints"]})
    assert "/things" in exported["paths"]


def test_agent_config():
    cfg = json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"]}},
                      "tools": [{"name": "get_weather", "description": "wx", "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}}}}],
                      "servers": [{"name": "search", "url": "https://mcp.test/sse", "tools": [{"name": "web_search", "parameters": {"q": "x"}}]}]})
    report = analyze_agent_config(cfg)
    names = {t["name"] for t in report["tools"]}
    assert {"get_weather", "web_search"} <= names
    assert report["compatibility"]["mcp"] is True
    assert report["servers"]


def test_codegen_all_languages():
    ep = parse_import(DEMO_HAR)["endpoints"][0]
    for lang in ["TypeScript", "JavaScript", "Python", "Go", "Rust", "Java", "PHP", "C#", "MCP Server (JSON)"]:
        code = generate(lang, ep)
        assert code and (lang == "MCP Server (JSON)" or ep["method"] in code or ep["method"].capitalize() in code)


def test_store_roundtrip(tmp_path):
    s = Store(str(tmp_path / "t.db"))
    s.save_investigation({"id": "x1", "title": "T", "kind": "REST API", "status": "Complete",
                            "target": "", "created": "2026-01-01", "endpoints": [], "notes": []})
    assert s.get_investigation("x1")["title"] == "T"
    assert len(s.list_investigations()) == 1
    s.add_history({"id": "h1", "at": "2026-01-01", "method": "GET", "url": "https://x.test",
                   "status": 200, "ms": 5, "headers": {}, "body": "ok"})
    assert s.list_history()[0]["status"] == 200


def test_repo_local_analysis(tmp_path):
    (tmp_path / "app.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n@app.get('/api/v2/items')\ndef f(): ...\n")
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = ["fastapi>=0.1", "httpx"]\n')
    out = analyze_local_path(str(tmp_path))
    assert out["languages"].get("Python") == 1
    assert "FastAPI" in out["frameworks"]
    assert out["signals"]["auth"] is False
