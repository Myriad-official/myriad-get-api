"""MYRIAD shared investigation engine — Python port of the browser MVP logic.

Same semantics as public/custom.js: redaction, schema inference, {id} path
normalisation, auth/pagination/error detection, HAR/OpenAPI/agent parsing.
Evidence is always one of: Observed, Inferred, Hypothesized, Unverified.
"""
from __future__ import annotations

import json
import re
import uuid
from urllib.parse import urlparse


def uid() -> str:
    return uuid.uuid4().hex[:13]


# ---------------- redaction (mirrors JS redactText / redactHeaders) ----------------

def redact_text(t) -> str:
    if t is None:
        return ""
    s = str(t)
    s = re.sub(r"(Authorization\s*[:=]\s*)(Bearer|Basic)?\s*[^\s,;\"]+", r"\1[REDACTED]", s, flags=re.I)
    s = re.sub(r"((?:api[_-]?key|access[_-]?token|refresh[_-]?token|password|secret|cookie)\b\s*[:=]\s*)[^\s,;\"]+", r"\1[REDACTED]", s, flags=re.I)
    s = re.sub(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+", "[REDACTED_JWT]", s)
    return s


def redact_headers(headers: dict | None) -> dict:
    out = {}
    for k, v in (headers or {}).items():
        out[k] = "[REDACTED]" if re.search(r"authorization|cookie|api-key|x-api-key|token", k, re.I) else redact_text(str(v))[:300]
    return out


# ---------------- schema inference ----------------

def infer_schema(v, depth: int = 0):
    if depth > 5:
        return "…"
    if v is None:
        return "null"
    if isinstance(v, list):
        return [infer_schema(v[0], depth + 1)] if v else []
    if isinstance(v, dict):
        return {k: infer_schema(val, depth + 1) for k, val in list(v.items())[:40]}
    if isinstance(v, str):
        return "string (url)" if re.match(r"https?://", v) else "string"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, int):
        return "integer"
    if isinstance(v, float):
        return "number"
    return type(v).__name__


def try_json(t):
    try:
        return json.loads(t)
    except Exception:
        return None


def normalize_path(p: str) -> str:
    return re.sub(r"/(\d+|[0-9a-f]{8}-[0-9a-f-]{27,}|[A-Za-z0-9_-]{20,})(?=/|$)", "/{id}", p, flags=re.I)


def detect_auth(headers: dict | None, body: str = "") -> list[str]:
    ks = [k.lower() for k in (headers or {})]
    found = []
    if "authorization" in ks:
        found.append("Authorization header (value redacted)")
    if "cookie" in ks:
        found.append("Cookie / session (value redacted)")
    if any(re.search(r"api-key|x-api-key", k) for k in ks):
        found.append("API key header (value redacted)")
    if re.search(r"bearer\s+", body or "", re.I):
        found.append("Bearer token in body (redacted)")
    return found


def detect_pagination(url: str = "", body=None) -> list[str]:
    u = (url or "").lower()
    hits = []
    if re.search(r"[?&](limit|per_page|page_size|take)=", u):
        hits.append("limit / page-size parameter")
    if re.search(r"[?&](offset|skip)=", u):
        hits.append("offset parameter")
    if re.search(r"[?&]page=\d", u):
        hits.append("page parameter")
    if re.search(r"[?&](cursor|next|after)=", u):
        hits.append("cursor parameter")
    s = json.dumps(body) if body is not None else ""
    if re.search(r'"next"\s*:', s, re.I) or re.search(r'"has_more"\s*:', s, re.I) or re.search(r'"total"\s*:', s, re.I):
        hits.append("response links / totals present in body")
    return hits


def detect_graphql(body) -> bool:
    if isinstance(body, dict):
        return "query" in body and ("operationName" in body or isinstance(body.get("query"), str))
    return False


def endpoint_from_request(*, method="GET", url="", req_headers=None, res_headers=None,
                          status=None, req_body="", res_body="", source="Imported") -> dict:
    parsed = urlparse(url or "")
    host, path, query = parsed.netloc, parsed.path or (url or ""), parsed.query or ""
    res_json, req_json = try_json(str(res_body or "")), try_json(str(req_body or ""))
    ep = {
        "id": uid(),
        "method": str(method or "GET").upper(),
        "url": url, "host": host, "path": normalize_path(path), "query": query,
        "status": status,
        "evidence": "Observed",
        "source": source,
        "reqHeaders": redact_headers(req_headers or {}),
        "resHeaders": redact_headers(res_headers or {}),
        "reqBody": redact_text(req_body)[:4000],
        "resBody": redact_text(res_body)[:6000],
        "resSchema": infer_schema(res_json) if res_json is not None else None,
        "reqSchema": infer_schema(req_json) if req_json is not None else None,
        "auth": detect_auth(req_headers or {}, str(req_body or "")),
        "pagination": detect_pagination(url, res_json),
        "graphql": detect_graphql(req_json),
        "errorSample": redact_text(res_body)[:600] if (status and int(status) >= 400) else "",
        "count": 1,
    }
    return ep


def merge_endpoints(items: list[dict]) -> list[dict]:
    by_key: dict[str, dict] = {}
    for e in items:
        key = f"{e['method']} {e['host']}{e['path']}"
        if key in by_key:
            m = by_key[key]
            m["count"] += 1
            if not m.get("resBody") and e.get("resBody"):
                keep_id, keep_count = m["id"], m["count"]
                m.update(e); m["id"], m["count"] = keep_id, keep_count
            if e.get("status") and not m.get("status"):
                m["status"] = e["status"]
        else:
            by_key[key] = dict(e)
    return list(by_key.values())


# ---------------- import parsers ----------------

def parse_import(text: str) -> dict:
    endpoints: list[dict] = []
    notes: list[str] = []
    trimmed = (text or "").strip()
    if not trimmed:
        return {"endpoints": [], "notes": ["No import data supplied."]}
    data = try_json(trimmed)

    # HAR
    if isinstance(data, dict) and isinstance(data.get("log", {}).get("entries"), list):
        for en in data["log"]["entries"]:
            r, resp = en.get("request") or {}, en.get("response") or {}
            rh = {h.get("name"): h.get("value") for h in (r.get("headers") or []) if h.get("name")}
            sh = {h.get("name"): h.get("value") for h in (resp.get("headers") or []) if h.get("name")}
            endpoints.append(endpoint_from_request(
                method=r.get("method"), url=r.get("url"), req_headers=rh, res_headers=sh,
                status=resp.get("status"),
                req_body=(r.get("postData") or {}).get("text", ""),
                res_body=(resp.get("content") or {}).get("text", ""),
                source="HAR import"))
        notes.append(f"HAR: {len(data['log']['entries'])} entries parsed.")
        return {"endpoints": merge_endpoints(endpoints), "notes": notes}

    # OpenAPI (JSON)
    if isinstance(data, dict) and isinstance(data.get("paths"), dict):
        servers = data.get("servers") or []
        base = servers[0].get("url", "") if servers else ""
        for p, ops in data["paths"].items():
            for m, op in (ops or {}).items():
                if m.lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                    continue
                ep = endpoint_from_request(method=m, url=base + p,
                                           res_body=json.dumps(op)[:2000], source="OpenAPI import")
                ep["path"] = normalize_path(p)
                endpoints.append(ep)
        info = data.get("info") or {}
        notes.append(f"OpenAPI: {len(data['paths'])} paths. Title: {info.get('title', '—')} v{info.get('version', '—')}")
        return {"endpoints": merge_endpoints(endpoints), "notes": notes}

    # Agent / MCP config JSON
    tools: list[dict] = []

    def walk(v, depth=0):
        if depth > 6 or not isinstance(v, (dict, list)):
            return
        if isinstance(v, list):
            for item in v[:60]:
                walk(item, depth + 1)
            return
        if isinstance(v.get("tools"), list):
            for t in v["tools"]:
                if isinstance(t, dict) and t.get("name"):
                    tools.append(t)
        if isinstance(v.get("servers"), list):
            for s in v["servers"]:
                if isinstance(s, dict) and s.get("name"):
                    tools.append({"name": s["name"], "description": s.get("description", "MCP server")})
        for val in list(v.values())[:30]:
            walk(val, depth + 1)

    if isinstance(data, (dict, list)):
        walk(data)
    if tools:
        for t in tools[:60]:
            schema = t.get("inputSchema") or t.get("parameters")
            endpoints.append({
                "id": uid(), "method": "TOOL", "url": "", "host": "", "path": t["name"], "query": "",
                "status": None, "evidence": "Observed", "source": "Agent config import",
                "reqHeaders": {}, "resHeaders": {}, "reqBody": "",
                "resBody": redact_text(json.dumps(schema or t.get("description", "")))[:3000],
                "resSchema": infer_schema(schema) if schema is not None else None,
                "reqSchema": None, "auth": [], "pagination": [], "graphql": False,
                "errorSample": "", "count": 1,
            })
        notes.append(f"Agent config: {len(tools)} tool/server entr{'y' if len(tools) == 1 else 'ies'} found.")
        return {"endpoints": endpoints, "notes": notes}

    # Plain text: URLs, curl-ish lines, routes, file lists
    urls = re.findall(r"https?://[^\s\"'<>]+", trimmed)
    for u in urls[:200]:
        endpoints.append(endpoint_from_request(method="GET", url=u.rstrip("),.;"), source="URL list"))
    for m in re.finditer(r"\b(GET|POST|PUT|PATCH|DELETE|WS|WSS)\s+(/[A-Za-z0-9_/\-{}:.]+)", trimmed):
        if len(endpoints) >= 300:
            break
        endpoints.append(endpoint_from_request(method=m.group(1), url=m.group(2), source="Route list"))
    if not urls and not endpoints:
        lines = [ln.strip() for ln in trimmed.splitlines() if ln.strip()]
        exts: dict[str, int] = {}
        for ln in lines:
            ext = ln.rsplit(".", 1)[-1][:10] if "." in ln else "(no ext)"
            exts[ext] = exts.get(ext, 0) + 1
        top = ", ".join(f".{k} ×{v}" for k, v in sorted(exts.items(), key=lambda kv: -kv[1])[:12]) or "—"
        notes.append(f"Parsed as a file / notes list: {len(lines)} lines.")
        notes.append(f"Extensions: {top}")
        if re.search(r"package\.json|requirements\.txt|pyproject\.toml|go\.mod|cargo\.toml|composer\.json", trimmed, re.I):
            notes.append("Manifest file detected — dependency analysis applies (see Repository notes).")
    else:
        notes.append(f"Found {len(urls)} URL(s) and route line(s). Bodies/schemas need HAR or OpenAPI import for full inference.")
    return {"endpoints": merge_endpoints(endpoints), "notes": notes}


def repo_analysis_text(text: str) -> dict:
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    frameworks = []
    hints = [("fastapi", "FastAPI"), ("flask", "Flask"), ("django", "Django"), ("express", "Express"),
             ("react", "React"), ("typescript", "TypeScript"), (r"\.py$", "Python files"),
             (r"\.ts$|\.tsx$", "TypeScript/TSX files"), (r"\.go$", "Go files"), (r"\.rs$", "Rust files"),
             (r"\.java$", "Java files"), ("prisma", "Prisma"), ("graphql", "GraphQL"),
             (r"websocket|socket\.io", "Realtime / WebSocket"), ("openapi|swagger", "OpenAPI"),
             ("mcp", "MCP"), ("playwright", "Playwright"), ("mitmproxy", "mitmproxy")]
    hay = "\n".join(lines).lower()
    for pat, label in hints:
        if re.search(pat, hay, re.I):
            frameworks.append(label)
    api_lines = [ln for ln in lines if re.search(r"/(api|v\d+|graphql|rpc|ws)\b", ln, re.I)][:25]
    return {"lines": len(lines), "frameworks": frameworks, "apiLines": api_lines}


# ---------------- exports (mirror JS toOpenAPI / toPostman / toMarkdown) ----------------

def to_openapi(inv: dict) -> dict:
    paths: dict = {}
    for e in inv.get("endpoints", []):
        if e.get("method") in ("TOOL", "WS"):
            continue
        p = e["path"] if e["path"].startswith("/") else "/" + e["path"].lstrip()
        op = {
            "summary": f"{e['method']} {p}",
            "operationId": "op_" + str(abs(sum(ord(c) for c in p))),
            "parameters": ([{"name": q.split("=")[0], "in": "query", "required": False, "schema": {"type": "string"}}
                            for q in (e.get("query") or "").split("&") if q] if e.get("query") else []),
            "responses": {str(e.get("status") or 200): {
                "description": "Observed / inferred from captured evidence",
                "content": ({"application/json": {"schema": e["resSchema"]}} if e.get("resSchema") is not None else {})}},
            "description": (f"Evidence: {e.get('evidence')}. Source: {e.get('source')}. "
                            f"Auth: {'; '.join(e.get('auth') or []) or 'none observed'}. "
                            f"Pagination: {'; '.join(e.get('pagination') or []) or 'none observed'}."),
        }
        if e.get("reqSchema") is not None:
            op["requestBody"] = {"content": {"application/json": {"schema": e["reqSchema"]}}}
        paths.setdefault(p, {})[e["method"].lower()] = op
    if not paths:
        paths = {"/": {"get": {"summary": "No endpoints yet", "responses": {"200": {"description": "ok"}}}}}
    return {"openapi": "3.1.0",
            "info": {"title": inv.get("title", "Investigation"), "version": "1.0.0",
                     "description": "Generated by MYRIAD from observed evidence."},
            "paths": paths}
