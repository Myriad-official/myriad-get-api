"""Universal Adapter Generator (Phase 5).

Detects interface kinds in an investigation and generates an adapter per
(kind, language):

Kinds: rest, graphql, jsonrpc, websocket, mcp-server, agent-tools, sdk, webhook
Languages: python, typescript, javascript, go, rust

Honesty rules:
- Operations come only from Observed/Inferred evidence (unverified endpoints
  are excluded unless ``include_unverified=True`` and then marked).
- An adapter with zero detected operations is still well-formed but carries an
  explicit warning that it has no operations; nothing is invented.
- Generated adapters never embed credentials and never perform network I/O on
  their own: they call a caller-supplied transport.
- Python adapters are *executed offline* against a recording transport and the
  requests they build are compared with the captured evidence (``validation``).
  JavaScript output is syntax-checked with ``node --check`` when node exists.
  TypeScript / Go / Rust output is structurally generated but NOT compiled or
  executed in this environment, and the validation block says so.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from urllib.parse import urlparse

from . import behavior as _beh
from .difftest import VERIFIED_LABELS, concrete_path, query_params
from .engine import try_json
from .sdk_recon import _ident, _method_name, _path_params

KINDS = ("rest", "graphql", "jsonrpc", "websocket", "mcp-server", "agent-tools", "sdk", "webhook")
LANGUAGES = ("python", "typescript", "javascript", "go", "rust")
KIND_ALIASES = {"json-rpc": "jsonrpc", "rpc": "jsonrpc", "ws": "websocket", "mcp": "mcp-server",
                "mcp_server": "mcp-server", "agent": "agent-tools", "tools": "agent-tools",
                "agent_tools": "agent-tools", "sdk-library": "sdk", "library": "sdk", "lib": "sdk",
                "webhooks": "webhook", "gql": "graphql"}
LANG_ALIASES = {"py": "python", "ts": "typescript", "js": "javascript", "golang": "go", "rs": "rust"}
MAX_OPS = 80

KIND_NOTES = {
    "rest": "REST/HTTP request builder adapter.",
    "graphql": "GraphQL operation adapter (POSTs {query, variables} to the observed endpoint).",
    "jsonrpc": "JSON-RPC 2.0 adapter (POSTs {jsonrpc, id, method, params}).",
    "websocket": "WebSocket message adapter: frames are sent through the caller-supplied transport (method 'WS').",
    "mcp-server": "MCP server exposing the declared tools. Tool invocations are delegated to a supplied transport; without one the server returns an error and never fakes a result.",
    "agent-tools": "AI agent tool adapter exposing the declared tools and invoking them via a supplied transport.",
    "sdk": "SDK-style client adapter for the observed HTTP operations.",
    "webhook": "Webhook integration: delivery through a transport and best-effort signature verification using observed header names only (secret values are never embedded).",
}


def _fp(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _norm_kind(kind: str) -> str:
    k = str(kind or "").strip().lower()
    k = KIND_ALIASES.get(k, k)
    if k not in KINDS:
        raise ValueError(f"Unknown adapter kind '{kind}'. Known: {', '.join(KINDS)}")
    return k


def _norm_lang(language: str) -> str:
    lg = str(language or "").strip().lower()
    lg = LANG_ALIASES.get(lg, lg)
    if lg not in LANGUAGES:
        raise ValueError(f"Unknown language '{language}'. Known: {', '.join(LANGUAGES)}")
    return lg


def _key(e: dict) -> str:
    return f"{e.get('method', '')} {e.get('path', '')}".strip()


def _body_obj(e: dict, which="reqBody"):
    raw = e.get(which) or ""
    if isinstance(raw, (dict, list)):
        return raw
    return try_json(str(raw))


def _ops_from_artifacts(inv: dict) -> list[dict]:
    art = inv.get("artifacts") or {}
    ops = art.get("operations") or []
    return [o for o in ops if isinstance(o, dict)]


def _agent_tools(inv: dict) -> list[dict]:
    out, seen = [], set()
    art = inv.get("artifacts") or {}
    rep = art.get("agent_report") or inv.get("agent_report") or {}
    for t in rep.get("tools") or []:
        if isinstance(t, dict) and t.get("name") and t["name"] not in seen:
            seen.add(t["name"])
            out.append({"name": t["name"], "description": t.get("description", ""),
                        "input_schema": t.get("inputSchema") or t.get("input_schema") or {"type": "object"},
                        "source": t.get("source", "agent config")})
    for e in inv.get("endpoints") or []:
        if str(e.get("method") or "").upper() == "TOOL" and e.get("path") and e["path"] not in seen:
            seen.add(e["path"])
            out.append({"name": e["path"], "description": "",
                        "input_schema": e.get("reqSchema") or {"type": "object"},
                        "source": e.get("source", "")})
    return out


def _evidence_text(inv: dict) -> str:
    bits = [inv.get("title") or "", inv.get("target") or "", " ".join(inv.get("notes") or [])]
    for ev in inv.get("evidence") or []:
        if isinstance(ev, dict):
            bits.append(str(ev.get("summary") or ""))
            bits.append(str(ev.get("kind") or ""))
    for e in inv.get("endpoints") or []:
        bits.append(f"{e.get('path') or ''} {e.get('url') or ''}")
    return "\n".join(bits)


# ------------------------------------------------------------------ detection
def detect_interfaces(inv: dict) -> dict:
    """Which interface kinds are present in the evidence (with the operation count backing each)."""
    eps = inv.get("endpoints") or []
    http = [e for e in eps if str(e.get("method") or "").upper() not in ("TOOL", "WS")]
    graphql = [e for e in http if e.get("graphql") or "graphql" in (e.get("path") or "").lower()]
    art_ops = _ops_from_artifacts(inv)
    jsonrpc = [e for e in http if isinstance(_body_obj(e), dict) and ("jsonrpc" in (_body_obj(e) or {}) or "method" in (_body_obj(e) or {}))
               and "jsonrpc" in str(e.get("reqBody") or "").lower()] + \
              [e for e in eps if e.get("method") == "TOOL" and e.get("source") == "protocol log" and
               not (e.get("url") or "").startswith(("ws://", "wss://"))][:0]
    rpc_names = [o for o in art_ops if o.get("kind") == "json-rpc-method"]
    ws_ops = [o for o in art_ops if o.get("kind") == "websocket-endpoint"]
    ws_eps = [e for e in eps if str(e.get("method") or "").upper() == "WS" or
              str(e.get("url") or "").lower().startswith(("ws://", "wss://"))]
    tools = _agent_tools(inv)
    text = _evidence_text(inv).lower()
    webhook_eps = [e for e in http if re.search(r"webhook|/hooks?(/|$)|callback", (e.get("path") or "").lower())]
    webhook_signal = bool(webhook_eps) or "webhook" in text or any(
        "webhook" in str(k).lower() for e in http for k in (e.get("reqHeaders") or {}))
    tt = (inv.get("target_type") or "").lower()
    servers = ((inv.get("artifacts") or {}).get("agent_report") or {}).get("servers") or []

    counts = {
        "rest": len(http), "sdk": len(http), "graphql": len(graphql),
        "jsonrpc": max(len(jsonrpc), len(rpc_names)), "websocket": max(len(ws_ops), len(ws_eps)),
        "mcp-server": len(tools), "agent-tools": len(tools), "webhook": len(webhook_eps),
    }
    out = {}
    for kind in KINDS:
        detected = counts[kind] > 0 or (kind == "webhook" and webhook_signal)
        refs = []
        if kind in ("rest", "sdk"):
            refs = [_key(e) for e in http][:12]
        elif kind == "graphql":
            refs = [_key(e) for e in graphql][:12]
        elif kind == "jsonrpc":
            refs = ([o.get("name") for o in rpc_names] + [_key(e) for e in jsonrpc])[:12]
        elif kind == "websocket":
            refs = ([o.get("name") for o in ws_ops] + [e.get("url") or _key(e) for e in ws_eps])[:12]
        elif kind in ("mcp-server", "agent-tools"):
            refs = [t["name"] for t in tools][:12]
            if servers:
                refs += [f"server:{s.get('name')}" for s in servers if isinstance(s, dict)][:4]
        elif kind == "webhook":
            refs = [_key(e) for e in webhook_eps][:12] or (["text:webhook mentioned in evidence"] if webhook_signal else [])
        out[kind] = {"kind": kind, "detected": detected, "operation_count": counts[kind],
                     "evidence_refs": refs,
                     "label": "Observed" if detected else "Unverified",
                     "note": KIND_NOTES[kind] + ("" if detected else " No matching operations were found in the evidence; a generated adapter will have zero operations.")}
    return {"interfaces": [out[k] for k in KINDS], "detected": [k for k in KINDS if out[k]["detected"]],
            "target_type": tt, "has_agent_servers": bool(servers),
            "note": "Detection is based on supplied evidence only (paths, bodies, declared tools, protocol operations)."}


# ------------------------------------------------------------------ normalised ops
def _normalise_operations(inv: dict, kind: str, include_unverified: bool = False) -> tuple[list[dict], list[dict]]:
    eps = inv.get("endpoints") or []
    excluded: list[dict] = []

    def allowed(e: dict) -> bool:
        if e.get("evidence") in VERIFIED_LABELS or include_unverified:
            return True
        excluded.append({"operation": _key(e), "reason": "evidence is not Observed/Inferred (excluded; pass include_unverified=true to include explicitly)"})
        return False

    def tag(op: dict, e: dict) -> dict:
        op["evidence"] = e.get("evidence") or "Observed"
        op["label"] = "Observed" if op["evidence"] == "Observed" else ("Inferred" if op["evidence"] == "Inferred" else "Unverified")
        op["auth"] = e.get("auth") or []
        op["source"] = e.get("source", "")
        return op

    ops: list[dict] = []
    if kind in ("rest", "sdk", "webhook", "graphql"):
        for e in eps:
            method = str(e.get("method") or "").upper()
            if method in ("TOOL", "WS"):
                continue
            path_l = (e.get("path") or "").lower()
            is_gql = bool(e.get("graphql")) or "graphql" in path_l
            is_hook = bool(re.search(r"webhook|/hooks?(/|$)|callback", path_l)) or any(
                "webhook" in str(k).lower() for k in (e.get("reqHeaders") or {}))
            if kind == "graphql" and not is_gql:
                continue
            if kind == "webhook" and not is_hook:
                continue
            if kind in ("rest", "sdk") and is_gql:
                continue
            if not allowed(e):
                continue
            body = _body_obj(e)
            op = tag({
                "kind": "graphql" if kind == "graphql" else ("webhook" if kind == "webhook" else "http"),
                "name": "", "method": method, "path": e.get("path") or "/",
                "concrete_path": concrete_path(e), "query_params": sorted(query_params(e).keys()),
                "path_params": _path_params(e.get("path") or ""),
                "body_schema": e.get("reqSchema"), "response_schema": e.get("resSchema"),
                "status": e.get("status"), "operation": _key(e),
            }, e)
            if kind == "graphql":
                opname = "graphql_operation"
                document = None
                if isinstance(body, dict):
                    opname = str(body.get("operationName") or "").strip() or opname
                    if isinstance(body.get("query"), str):
                        document = body["query"][:4000]
                op["name"] = opname
                op["document"] = document or "query { __typename }"
                op["document_observed"] = document is not None
                op["variables"] = sorted((body.get("variables") or {}).keys()) if isinstance(body, dict) and isinstance(body.get("variables"), dict) else []
            elif kind == "webhook":
                headers = {str(k).lower(): str(v) for k, v in (e.get("reqHeaders") or {}).items()}
                sig = sorted(h for h in headers if "signature" in h or "hmac" in h or "sha256" in h)
                op["signature_headers"] = sig
                op["name"] = _method_name(e)
            else:
                op["name"] = _method_name(e)
            ops.append(op)
    elif kind == "jsonrpc":
        art_ops = _ops_from_artifacts(inv)
        for o in art_ops:
            if o.get("kind") != "json-rpc-method":
                continue
            ops.append({"kind": "jsonrpc", "name": "rpc_" + _ident(str(o.get("name") or "method")),
                        "rpc_method": str(o.get("name") or ""), "method": "POST",
                        "path": "/", "params": [], "evidence": o.get("evidence") or "Observed",
                        "label": "Observed", "auth": [], "source": "protocol log", "operation": f"JSON-RPC {o.get('name')}"})
        for e in eps:
            if str(e.get("method") or "").upper() in ("TOOL", "WS"):
                continue
            body = _body_obj(e)
            if not (isinstance(body, dict) and ("jsonrpc" in body or "jsonrpc" in str(e.get("reqBody") or "").lower())):
                continue
            if not allowed(e):
                continue
            rm = str(body.get("method") or "method")
            if any(o["rpc_method"] == rm for o in ops):
                continue
            params = body.get("params")
            ops.append(tag({"kind": "jsonrpc", "name": "rpc_" + _ident(rm), "rpc_method": rm,
                            "method": "POST", "path": e.get("path") or "/", "concrete_path": concrete_path(e),
                            "params": sorted(params.keys()) if isinstance(params, dict) else [],
                            "evidence": e.get("evidence") or "Observed", "operation": _key(e)}, e))
    elif kind == "websocket":
        for o in _ops_from_artifacts(inv):
            if o.get("kind") != "websocket-endpoint":
                continue
            url = str(o.get("name") or "")
            ops.append({"kind": "websocket", "name": "ws_" + _ident(urlparse(url).path or "socket"),
                        "url": url, "event": "", "method": "WS", "path": urlparse(url).path or "/",
                        "evidence": o.get("evidence") or "Observed", "label": "Observed", "auth": [],
                        "source": "protocol log", "operation": f"WS {url}"})
        for e in eps:
            url = str(e.get("url") or "")
            if not (str(e.get("method") or "").upper() == "WS" or url.lower().startswith(("ws://", "wss://"))):
                continue
            if not allowed(e):
                continue
            if any(o["url"] == url and url for o in ops):
                continue
            ops.append(tag({"kind": "websocket", "name": "ws_" + _ident(urlparse(url).path or e.get("path") or "socket"),
                            "url": url or e.get("path") or "/", "event": e.get("path") if str(e.get("method")).upper() != "WS" else "",
                            "method": "WS", "operation": _key(e)}, e))
    elif kind in ("agent-tools", "mcp-server"):
        for t in _agent_tools(inv):
            ops.append({"kind": "tool", "name": _ident(t["name"], "tool"), "tool_name": t["name"],
                        "description": t.get("description", ""),
                        "input_schema": t.get("input_schema") or {"type": "object"},
                        "method": "TOOL", "path": t["name"], "evidence": "Observed", "label": "Observed",
                        "auth": [], "source": t.get("source", ""), "operation": f"TOOL {t['name']}"})

    # dedupe names
    used: dict[str, int] = {}
    for op in ops:
        base = op["name"] or "operation"
        if base in used:
            used[base] += 1
            op["name"] = f"{base}_{used[base]}"
        else:
            used[base] = 1
    return ops[:MAX_OPS], excluded


# ------------------------------------------------------------------ Python source builders
def _py(q: str) -> str:
    return json.dumps(q)


def _json_block(obj) -> str:
    return json.dumps(obj, default=str).replace('"""', '\\"\\"\\"')


def _py_prelude(title: str, kind: str, ops: list[dict], extra: str = "") -> str:
    return (
        f'"""MYRIAD-generated {kind} adapter (Python) for {title[:120]}.\n\n'
        f'{KIND_NOTES[kind]}\n{extra}\n'
        f'Operations come from Observed/Inferred evidence only. This adapter performs no network I/O on its own:\n'
        f'pass a transport callable `transport(method, url, *, params=None, json=None, headers=None)`.\n'
        f'Credentials are never embedded; pass token_env="ENV_VAR_NAME" to add a Bearer header from the environment.\n"""\n'
        'import json\nimport os\nfrom urllib.parse import quote\n\n'
        f'OPS = json.loads(r"""{_json_block(ops)}""")\n\n\n'
        'class AdapterError(Exception):\n    pass\n\n'
    )


def _py_send() -> str:
    return (
        'class _BaseAdapter:\n'
        '    def __init__(self, transport=None, base_url="", token_env=""):\n'
        '        self._transport = transport\n'
        '        self._base_url = (base_url or "").rstrip("/")\n'
        '        self._token_env = token_env or ""\n\n'
        '    def _send(self, method, url, params=None, json_body=None, headers=None):\n'
        '        if self._transport is None:\n'
        '            raise AdapterError("No transport configured. Pass transport=<callable>; this adapter never performs network calls by itself.")\n'
        '        hdrs = dict(headers or {})\n'
        '        if self._token_env:\n'
        '            token = os.environ.get(self._token_env)\n'
        '            if token:\n'
        '                hdrs.setdefault("Authorization", "Bearer " + token)\n'
        '        full = url if str(url).startswith(("http://", "https://", "ws://", "wss://")) else self._base_url + str(url)\n'
        '        return self._transport(method, full, params=params, json=json_body, headers=hdrs)\n\n'
    )


def _py_http_method(op: dict) -> str:
    lines = []
    sig_args = [f"{_ident(p)}=None" for p in op.get("path_params") or []]
    sig_args += [f"{_ident(p)}=None" for p in op.get("query_params") or []]
    sig_args += ["body=None", "headers=None"]
    lines.append(f"    def {op['name']}(self, *, {', '.join(sig_args)}):" if not op.get("path_params")
                 else f"    def {op['name']}(self, {', '.join(sig_args)}):")
    if op.get("path_params"):
        lines.append(f"        path = {_py(op['path'])}")
        for p in op.get("path_params") or []:
            lines.append(f'        path = path.replace("{{{p}}}", quote(str({_ident(p)}), safe=""))')
    else:
        lines.append(f"        path = {_py(op['path'])}")
    if op.get("query_params"):
        qp = ", ".join(f"{_py(p)}: {_ident(p)}" for p in op["query_params"])
        lines.append(f"        params = {{k: v for k, v in {{{qp}}}.items() if v is not None}}")
    else:
        lines.append("        params = None")
    lines.append(f'        return self._send({_py(op["method"])}, path, params=params, json_body=body, headers=headers)')
    return "\n".join(lines)


def _py_graphql_method(op: dict) -> str:
    doc = op.get("document") or "query { __typename }"
    return (
        f"    DOC_{op['name'].upper()} = {_py(doc)}\n\n"
        f"    def {op['name']}(self, variables=None, *, headers=None):\n"
        f"        return self._send(\"POST\", {_py(op['path'] or '/graphql')},\n"
        f"                          json_body={{\"query\": self.DOC_{op['name'].upper()}, \"variables\": variables or {{}}}}, headers=headers)"
    )


def _py_jsonrpc_method(op: dict) -> str:
    return (
        f"    def {op['name']}(self, *args, **kwargs):\n"
        f"        params = list(args) if args else dict(kwargs)\n"
        f"        return self._send(\"POST\", {_py(op.get('path') or '/')},\n"
        f"                          json_body={{\"jsonrpc\": \"2.0\", \"id\": 1, \"method\": {_py(op['rpc_method'])}, \"params\": params}})"
    )


def _py_ws_method(op: dict) -> str:
    return (
        f"    def {op['name']}(self, payload=None, *, headers=None):\n"
        f"        return self._send(\"WS\", {_py(op.get('url') or op.get('path') or '/')},\n"
        f"                          json_body={{\"event\": {_py(op.get('event') or '')}, \"payload\": payload or {{}}}}, headers=headers)"
    )


def _gen_python(kind: str, language: str, title: str, ops: list[dict], inv: dict) -> dict[str, str]:
    warn = "" if ops else "\nWARNING: no operations of this kind were found in the evidence; this adapter exposes zero operations."
    prelude = _py_prelude(title, kind, ops, warn)
    files: dict[str, str] = {}

    if kind in ("rest", "sdk"):
        body = [_py_send(), "class Adapter(_BaseAdapter):\n", '    """Method-per-operation adapter generated from evidence."""\n\n']
        body += [_py_http_method(op) + "\n\n" for op in ops]
        if not ops:
            body.append("    pass\n")
        body.append("\n\ndef build(transport=None, base_url=\"\", token_env=\"\"):\n    return Adapter(transport=transport, base_url=base_url, token_env=token_env)\n")
        files["adapter.py"] = prelude + "".join(body)
        files["README.md"] = _python_readme(title, kind, ops, "adapter.py", "Adapter")
    elif kind == "graphql":
        body = [_py_send(), "class Adapter(_BaseAdapter):\n", '    """GraphQL operation adapter. Document text is the captured query when observed."""\n\n']
        body += [_py_graphql_method(op) + "\n\n" for op in ops]
        if not ops:
            body.append("    pass\n")
        files["adapter.py"] = prelude + "".join(body)
        files["README.md"] = _python_readme(title, kind, ops, "adapter.py", "Adapter")
    elif kind == "jsonrpc":
        body = [_py_send(), "class Adapter(_BaseAdapter):\n", '    """JSON-RPC 2.0 adapter."""\n\n']
        body += [_py_jsonrpc_method(op) + "\n\n" for op in ops]
        if not ops:
            body.append("    pass\n")
        files["adapter.py"] = prelude + "".join(body)
        files["README.md"] = _python_readme(title, kind, ops, "adapter.py", "Adapter")
    elif kind == "websocket":
        body = [_py_send(), "class Adapter(_BaseAdapter):\n", '    """WebSocket message adapter; transport receives method "WS" with the endpoint URL and a JSON frame."""\n\n']
        body += [_py_ws_method(op) + "\n\n" for op in ops]
        if not ops:
            body.append("    pass\n")
        files["adapter.py"] = prelude + "".join(body)
        files["README.md"] = _python_readme(title, kind, ops, "adapter.py", "Adapter")
    elif kind == "agent-tools":
        body = [_py_send(),
                "class ToolAdapter(_BaseAdapter):\n",
                f"    TOOLS = json.loads(r\"\"\"{_json_block(ops)}\"\"\")\n\n",
                "    def list_tools(self):\n        return [{\"name\": t[\"tool_name\"], \"description\": t.get(\"description\", \"\"), \"inputSchema\": t.get(\"input_schema\", {\"type\": \"object\"})} for t in self.TOOLS]\n\n",
                "    def call_tool(self, name, arguments=None, *, headers=None):\n",
                "        tool = next((t for t in self.TOOLS if t[\"tool_name\"] == name), None)\n",
                "        if tool is None:\n            raise AdapterError(f\"Unknown tool: {name}. Declared tools: {[t['tool_name'] for t in self.TOOLS]}\")\n",
                "        # The invocation protocol of the original runtime was not observed: this sends a generic\n",
                "        # {\"tool\", \"arguments\"} envelope to the supplied transport. Adapt it to the real runtime.\n",
                "        return self._send(\"TOOL\", \"/\" + tool[\"tool_name\"], json_body={\"tool\": name, \"arguments\": arguments or {}}, headers=headers)\n",
                "\n\nclass Adapter(ToolAdapter):\n    pass\n"]
        files["adapter.py"] = prelude + "".join(body)
        files["README.md"] = _python_readme(title, kind, ops, "adapter.py", "ToolAdapter")
    elif kind == "mcp-server":
        tools = [{"name": t["tool_name"], "description": t.get("description", ""),
                  "inputSchema": t.get("input_schema") or {"type": "object"}} for t in ops]
        files["mcp_server.py"] = _python_mcp_server(title, tools)
        files["mcp_server.json"] = json.dumps({
            "mcpServers": {"myriad-generated": {"command": "python", "args": ["mcp_server.py"],
                                                "description": f"Generated MCP adapter for {title}; exposes {len(tools)} declared tool(s)."}}}, indent=2) + "\n"
        files["README.md"] = _python_readme(title, kind, ops, "mcp_server.py", "handle_request(request, transport=None)")
    elif kind == "webhook":
        sig_headers = sorted({h for op in ops for h in (op.get("signature_headers") or [])})
        body = [
            'import hashlib\nimport hmac\n\n',
            _py_send(),
            f"SIGNATURE_HEADERS = {_py(sig_headers)}\n\n",
            "class WebhookClient(_BaseAdapter):\n",
            '    """Webhook delivery + best-effort receiver verification.\n\n',
            '    Signature verification uses an observed signature header name (if any) with HMAC-SHA256\n',
            '    over the raw body. If no signature header was observed, or no secret is supplied,\n',
            '    verification returns verified=False — it never claims a payload is authentic.\n    """\n\n',
        ]
        for op in ops:
            body.append(
                f"    def send_{op['name']}(self, payload=None, *, headers=None):\n"
                f"        return self._send({_py(op['method'])}, {_py(op['path'])}, json_body=payload if payload is not None else {{}}, headers=headers)\n\n"
            )
        if not ops:
            body.append("    def send(self, payload=None, *, headers=None):\n        raise AdapterError(\"No webhook endpoint was observed in the evidence; nothing to deliver to.\")\n\n")
        body += [
            "    def receive(self, headers, raw_body, secret=None):\n",
            "        hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}\n",
            "        if not SIGNATURE_HEADERS:\n",
            "            return {\"verified\": False, \"label\": \"Unverified\", \"reason\": \"No signature header was observed in the evidence; authenticity cannot be verified.\"}\n",
            "        if not secret:\n",
            "            return {\"verified\": False, \"label\": \"Unverified\", \"reason\": \"No secret supplied (secrets are never embedded); cannot verify signature.\"}\n",
            "        raw = raw_body.encode() if isinstance(raw_body, str) else bytes(raw_body or b\"\")\n",
            "        expected = hmac.new(str(secret).encode(), raw, hashlib.sha256).hexdigest()\n",
            "        for name in SIGNATURE_HEADERS:\n",
            "            got = hdrs.get(name, \"\").strip()\n",
            "            for prefix in (\"sha256=\", \"\"):\n",
            "                if got.startswith(prefix) and hmac.compare_digest(got[len(prefix):], expected):\n",
            "                    return {\"verified\": True, \"label\": \"Observed\", \"header\": name}\n",
            "        return {\"verified\": False, \"label\": \"Observed\", \"reason\": \"Signature did not match (HMAC-SHA256 assumption; confirm the scheme with the provider).\"}\n",
            "\n\nclass Adapter(WebhookClient):\n    pass\n",
        ]
        files["adapter.py"] = prelude + "".join(body)
        files["README.md"] = _python_readme(title, kind, ops, "adapter.py", "WebhookClient")
    return files


def _python_readme(title: str, kind: str, ops: list[dict], entry: str, cls: str) -> str:
    rows = "\n".join(f"| `{op['name']}` | `{op.get('operation') or op.get('tool_name') or op.get('url') or op['name']}` | {op.get('label', 'Observed')} |" for op in ops) \
        or "| — | _No operations detected in the evidence_ | — |"
    return (
        f"# {kind} adapter — {title}\n\n"
        f"Generated by MYRIAD. {KIND_NOTES[kind]}\n\n"
        f"## Install\n\nPython 3.11+, standard library only. Copy `{entry}` into your project. No pip install needed.\n\n"
        f"## Usage\n\n```python\nfrom {entry[:-3]} import {cls.split('(')[0]}\n\n"
        f"def transport(method, url, *, params=None, json=None, headers=None):\n"
        f"    # Plug in your HTTP client here, e.g. httpx: return status, decoded_body\n"
        f"    raise RuntimeError('connect a real transport')\n\n"
        f"adapter = {cls.split('(')[0]}(transport=transport, base_url='https://api.example.com', token_env='MY_API_TOKEN')\n"
        f"```\n\n"
        f"No transport is configured by default and no network call is ever made implicitly. "
        f"Credentials are read from the environment variable named by `token_env` and are never embedded.\n\n"
        f"## Operations ({len(ops)})\n\n| Method | Operation | Evidence |\n|---|---|---|\n{rows}\n\n"
        f"## Limits\n\nGenerated only from Observed/Inferred evidence. Behaviour not captured in the evidence is not implemented. "
        f"See the adapter validation report for what was executed offline.\n\nLicense: MIT.\n"
    )


def _python_mcp_server(title: str, tools: list[dict]) -> str:
    return (
        f'"""MYRIAD-generated MCP server (stdio, newline-delimited JSON-RPC 2.0) for {title[:120]}.\n\n'
        f'Exposes {len(tools)} declared tool(s). Tool calls are delegated to a caller-supplied transport;\n'
        f'without one, tools/call returns an error (no fabricated results). No network I/O is performed here.\n"""\n'
        'import json\nimport sys\n\n'
        f'TOOLS = json.loads(r"""{_json_block(tools)}""")\n'
        'SERVER_INFO = {"name": "myriad-generated-adapter", "version": "1.0.0"}\n\n\n'
        'def handle_request(request, transport=None):\n'
        '    if not isinstance(request, dict):\n'
        '        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}\n'
        '    method = request.get("method")\n'
        '    rid = request.get("id")\n'
        '    if method == "initialize":\n'
        '        result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": SERVER_INFO}\n'
        '    elif method == "notifications/initialized":\n'
        '        return None\n'
        '    elif method == "tools/list":\n'
        '        result = {"tools": TOOLS}\n'
        '    elif method == "tools/call":\n'
        '        params = request.get("params") or {}\n'
        '        name, arguments = params.get("name"), params.get("arguments") or {}\n'
        '        tool = next((t for t in TOOLS if t["name"] == name), None)\n'
        '        if tool is None:\n'
        '            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": f"Unknown tool: {name}"}}\n'
        '        if transport is None:\n'
        '            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": "No transport configured: tool invocation was not executed."}}\n'
        '        out = transport("TOOL", "/" + str(name), params={"arguments": arguments})\n'
        '        result = {"content": [{"type": "text", "text": json.dumps({"tool": name, "result": out}, default=str)}], "isError": False}\n'
        '    else:\n'
        '        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}\n'
        '    return {"jsonrpc": "2.0", "id": rid, "result": result}\n\n\n'
        'def serve(instream=None, outstream=None):\n'
        '    instream = instream or sys.stdin\n'
        '    outstream = outstream or sys.stdout\n'
        '    for line in instream:\n'
        '        line = line.strip()\n'
        '        if not line:\n'
        '            continue\n'
        '        try:\n'
        '            req = json.loads(line)\n'
        '        except Exception:\n'
        '            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}\n'
        '        else:\n'
        '            resp = handle_request(req)\n'
        '        if resp is not None:\n'
        '            outstream.write(json.dumps(resp, default=str) + "\\n")\n'
        '            outstream.flush()\n\n\n'
        'if __name__ == "__main__":\n'
        '    serve()\n'
    )


# ------------------------------------------------------------------ other languages
def _js_literal(obj) -> str:
    return json.dumps(obj, default=str)


def _method_args_ts(op: dict) -> tuple[list[str], str, str]:
    """Return (arg names, request expression body lines, signature args)."""
    return _generic_args(op)


def _generic_args(op: dict) -> tuple[list[str], str, str]:
    path_params = [_ident(p) for p in op.get("path_params") or []]
    query_params = [_ident(p) for p in op.get("query_params") or []]
    return path_params, query_params, ""


def _ts_method(op: dict, kind: str) -> str:
    pp, qp = [_ident(p) for p in op.get("path_params") or []], [_ident(p) for p in op.get("query_params") or []]
    args, arg_obj = [], []
    for p in pp:
        args.append(f"{p}: string | number")
        arg_obj.append(p)
    for p in qp:
        args.append(f"{p}?: unknown")
    sig = ", ".join(args)
    if kind == "graphql":
        return (f"  async {op['name']}(variables: Record<string, unknown> = {{}}): Promise<AdapterResult> {{\n"
                f"    return this.send(\"POST\", {_js_literal(op['path'] or '/graphql')}, {{ body: {{ query: {_js_literal(op.get('document') or 'query { __typename }')}, variables }} }});\n  }}")
    if kind == "jsonrpc":
        return (f"  async {op['name']}(...params: unknown[]): Promise<AdapterResult> {{\n"
                f"    return this.send(\"POST\", {_js_literal(op.get('path') or '/')}, {{ body: {{ jsonrpc: \"2.0\", id: 1, method: {_js_literal(op['rpc_method'])}, params }} }});\n  }}")
    if kind == "websocket":
        return (f"  async {op['name']}(payload: unknown = {{}}): Promise<AdapterResult> {{\n"
                f"    return this.send(\"WS\", {_js_literal(op.get('url') or op.get('path') or '/')}, {{ body: {{ event: {_js_literal(op.get('event') or '')}, payload }} }});\n  }}")
    if kind == "webhook":
        return (f"  async {op['name']}(payload: unknown = {{}}, headers: Record<string, string> = {{}}): Promise<AdapterResult> {{\n"
                f"    return this.send({_js_literal(op['method'])}, {_js_literal(op['path'])}, {{ body: payload, headers }});\n  }}")
    body_lines = [f"    let path = {_js_literal(op['path'])};"]
    for p in pp:
        body_lines.append(f"    path = path.replace(\"{{{p}}}\", encodeURIComponent(String({p})));")
    if qp:
        qobj = ", ".join(f"{p}: {p}" for p in qp)
        body_lines.append(f"    const params = {{ {qobj} }};")
    else:
        body_lines.append("    const params = undefined;")
    body_lines.append(f"    return this.send({_js_literal(op['method'])}, path, {{ params, body, headers }});")
    extra = ", body: unknown = undefined, headers: Record<string, string> = {}" if not sig else f", {sig}, body: unknown = undefined, headers: Record<string, string> = {{}}"
    return f"  async {op['name']}({sig}{extra}): Promise<AdapterResult> {{\n" + "\n".join(body_lines) + "\n  }"


def _js_method(op: dict, kind: str) -> str:
    pp, qp = [_ident(p) for p in op.get("path_params") or []], [_ident(p) for p in op.get("query_params") or []]
    args = [p for p in pp] + [f"{p} = undefined" for p in qp] + ["body = undefined", "headers = {}"]
    if kind == "graphql":
        return (f"  async {op['name']}(variables = {{}}) {{\n"
                f"    return this.send(\"POST\", {_js_literal(op['path'] or '/graphql')}, {{ body: {{ query: {_js_literal(op.get('document') or 'query { __typename }')}, variables }} }});\n  }}")
    if kind == "jsonrpc":
        return (f"  async {op['name']}(...params) {{\n"
                f"    return this.send(\"POST\", {_js_literal(op.get('path') or '/')}, {{ body: {{ jsonrpc: \"2.0\", id: 1, method: {_js_literal(op['rpc_method'])}, params }} }});\n  }}")
    if kind == "websocket":
        return (f"  async {op['name']}(payload = {{}}) {{\n"
                f"    return this.send(\"WS\", {_js_literal(op.get('url') or op.get('path') or '/')}, {{ body: {{ event: {_js_literal(op.get('event') or '')}, payload }} }});\n  }}")
    if kind == "webhook":
        return (f"  async {op['name']}(payload = {{}}, headers = {{}}) {{\n"
                f"    return this.send({_js_literal(op['method'])}, {_js_literal(op['path'])}, {{ body: payload, headers }});\n  }}")
    lines = [f"    let path = {_js_literal(op['path'])};"]
    for p in pp:
        lines.append(f"    path = path.replace(\"{{{p}}}\", encodeURIComponent(String({p})));")
    if qp:
        lines.append("    const params = { " + ", ".join(f"{p}: {p}" for p in qp) + " };")
    else:
        lines.append("    const params = undefined;")
    lines.append(f"    return this.send({_js_literal(op['method'])}, path, {{ params, body, headers }});")
    return f"  async {op['name']}({', '.join(args)}) {{\n" + "\n".join(lines) + "\n  }"


def _ts_source(title: str, kind: str, ops: list[dict]) -> str:
    head = (
        f"// MYRIAD-generated {kind} adapter (TypeScript) for {title[:120]}.\n"
        f"// {KIND_NOTES[kind]}\n"
        "// No credentials are embedded. No network I/O happens unless you pass fetchFn (defaults to global fetch)\n"
        "// and call a method. Not compiled in the generating environment.\n\n"
        "export interface AdapterResult { status: number; body: unknown; }\n"
        "export interface SendOptions { params?: Record<string, unknown>; body?: unknown; headers?: Record<string, string>; }\n\n"
        f"export const OPS = {_js_literal(ops)} as const;\n\n"
        "export class Adapter {\n"
        "  constructor(private baseUrl = '', private fetchFn: typeof fetch | undefined = (typeof fetch !== 'undefined' ? fetch : undefined), private tokenEnv = '') {}\n\n"
        "  private async send(method: string, path: string, opts: SendOptions = {}): Promise<AdapterResult> {\n"
        "    if (!this.fetchFn) throw new Error('No fetch implementation available. Pass fetchFn to the constructor.');\n"
        "    const isAbs = /^(https?|wss?):\\/\\//.test(path);\n"
        "    const url = new URL(isAbs ? path : this.baseUrl.replace(/\\/$/, '') + path);\n"
        "    if (opts.params) for (const [k, v] of Object.entries(opts.params)) if (v !== undefined && v !== null) url.searchParams.set(k, String(v));\n"
        "    const headers: Record<string, string> = { ...(opts.headers ?? {}) };\n"
        "    if (this.tokenEnv && typeof process !== 'undefined' && process.env[this.tokenEnv]) headers['Authorization'] = 'Bearer ' + process.env[this.tokenEnv];\n"
        "    if (opts.body !== undefined) headers['Content-Type'] ??= 'application/json';\n"
        "    if (method === 'WS') throw new Error('WebSocket transport is not built into fetch; inject a custom fetchFn/transport for WS frames.');\n"
        "    const res = await this.fetchFn(url.toString(), { method, headers, body: opts.body === undefined ? undefined : JSON.stringify(opts.body) });\n"
        "    const text = await res.text();\n"
        "    let body: unknown = text;\n"
        "    try { body = JSON.parse(text); } catch { /* keep text */ }\n"
        "    return { status: res.status, body };\n"
        "  }\n\n"
    )
    tools_note = ""
    body_ops = "\n\n".join(_ts_method(op, kind) for op in ops) or "  // No operations detected in the evidence."
    if kind in ("agent-tools", "mcp-server"):
        tool_list = [{"name": t["tool_name"], "description": t.get("description", ""), "inputSchema": t.get("input_schema")} for t in ops]
        tools_note = (
            f"\nexport const TOOLS = {_js_literal(tool_list)} as const;\n\n"
            "export function listTools() { return TOOLS.map((t) => ({ name: t.name, description: t.description, inputSchema: t.inputSchema })); }\n\n"
            "export async function callTool(adapter: Adapter, name: string, args: Record<string, unknown> = {}): Promise<AdapterResult> {\n"
            "  if (!TOOLS.some((t) => t.name === name)) throw new Error(`Unknown tool: ${name}`);\n"
            "  // Invocation protocol was not observed; generic envelope sent through the adapter's transport.\n"
            "  return (adapter as unknown as { send: (m: string, p: string, o: SendOptions) => Promise<AdapterResult> }).send('TOOL', '/' + name, { body: { tool: name, arguments: args } });\n"
            "}\n"
        )
    return head + body_ops + "\n}\n" + tools_note


def _js_source(title: str, kind: str, ops: list[dict]) -> str:
    head = (
        f"// MYRIAD-generated {kind} adapter (JavaScript, ESM) for {title[:120]}.\n"
        f"// {KIND_NOTES[kind]}\n"
        "// No credentials are embedded. No network I/O happens unless you pass fetchFn and call a method.\n\n"
        f"export const OPS = {_js_literal(ops)};\n\n"
        "export class Adapter {\n"
        "  constructor({ baseUrl = '', fetchFn = (typeof fetch !== 'undefined' ? fetch : undefined), tokenEnv = '' } = {}) {\n"
        "    this.baseUrl = baseUrl; this.fetchFn = fetchFn; this.tokenEnv = tokenEnv;\n"
        "  }\n\n"
        "  async send(method, path, { params, body, headers } = {}) {\n"
        "    if (!this.fetchFn) throw new Error('No fetch implementation available. Pass fetchFn to the constructor.');\n"
        "    if (method === 'WS') throw new Error('WebSocket transport is not built into fetch; inject a custom fetchFn/transport for WS frames.');\n"
        "    const isAbs = /^(https?|wss?):\\/\\//.test(path);\n"
        "    const url = new URL(isAbs ? path : this.baseUrl.replace(/\\/$/, '') + path);\n"
        "    if (params) for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null) url.searchParams.set(k, String(v));\n"
        "    const hdrs = { ...(headers ?? {}) };\n"
        "    if (this.tokenEnv && typeof process !== 'undefined' && process.env[this.tokenEnv]) hdrs['Authorization'] = 'Bearer ' + process.env[this.tokenEnv];\n"
        "    if (body !== undefined) hdrs['Content-Type'] ??= 'application/json';\n"
        "    const res = await this.fetchFn(url.toString(), { method, headers: hdrs, body: body === undefined ? undefined : JSON.stringify(body) });\n"
        "    const text = await res.text();\n"
        "    let out = text;\n"
        "    try { out = JSON.parse(text); } catch { /* keep text */ }\n"
        "    return { status: res.status, body: out };\n"
        "  }\n\n"
    )
    body_ops = "\n\n".join(_js_method(op, kind) for op in ops) or "  // No operations detected in the evidence."
    tools_note = ""
    if kind in ("agent-tools", "mcp-server"):
        tool_list = [{"name": t["tool_name"], "description": t.get("description", ""), "inputSchema": t.get("input_schema")} for t in ops]
        tools_note = (
            f"\nexport const TOOLS = {_js_literal(tool_list)};\n\n"
            "export function listTools() { return TOOLS.map((t) => ({ name: t.name, description: t.description, inputSchema: t.inputSchema })); }\n\n"
            "export async function callTool(adapter, name, args = {}) {\n"
            "  if (!TOOLS.some((t) => t.name === name)) throw new Error(`Unknown tool: ${name}`);\n"
            "  return adapter.send('TOOL', '/' + name, { body: { tool: name, arguments: args } });\n"
            "}\n"
        )
    return head + body_ops + "\n}\n" + tools_note


def _go_method(op: dict, kind: str) -> str:
    go_name = "".join(p.capitalize() for p in op["name"].split("_") if p) or "Operation"
    pp = [_ident(p) for p in op.get("path_params") or []]
    qp = [_ident(p) for p in op.get("query_params") or []]
    args = ", ".join([f"{p} string" for p in pp] + [f"{p} string" for p in qp])
    lines = [f"// {go_name} — {op.get('operation') or op.get('tool_name') or op['name']} ({op.get('label', 'Observed')})",
             f"func (a *Adapter) {go_name}({args}) (int, []byte, error) {{" if args else f"func (a *Adapter) {go_name}() (int, []byte, error) {{"]
    if kind == "graphql":
        lines.append(f"\tpayload, _ := json.Marshal(map[string]any{{\"query\": {json.dumps(op.get('document') or 'query { __typename }')}, \"variables\": map[string]any{{}}}})")
        lines.append(f"\treturn a.Send(\"POST\", {json.dumps(op.get('path') or '/graphql')}, payload, nil)")
    elif kind == "jsonrpc":
        lines.append(f"\tpayload, _ := json.Marshal(map[string]any{{\"jsonrpc\": \"2.0\", \"id\": 1, \"method\": {json.dumps(op['rpc_method'])}, \"params\": []any{{}}}})")
        lines.append(f"\treturn a.Send(\"POST\", {json.dumps(op.get('path') or '/')}, payload, nil)")
    elif kind == "websocket":
        lines.append(f"\tpayload, _ := json.Marshal(map[string]any{{\"event\": {json.dumps(op.get('event') or '')}, \"payload\": map[string]any{{}}}})")
        lines.append(f"\treturn a.Send(\"WS\", {json.dumps(op.get('url') or op.get('path') or '/')}, payload, nil)")
    elif kind == "webhook":
        lines.append("\tpayload, _ := json.Marshal(map[string]any{})")
        lines.append(f"\treturn a.Send({json.dumps(op['method'])}, {json.dumps(op['path'])}, payload, nil)")
    else:
        if pp:
            lines.append(f"\tpath := {json.dumps(op['path'])}")
            for p in pp:
                lines.append(f"\tpath = strings.ReplaceAll(path, \"{{{p}}}\", url.PathEscape({p}))")
        if qp:
            qparts = ", ".join(f"{json.dumps(p)}: {p}" for p in qp)
            lines.append(f"\tquery := map[string]string{{{qparts}}}")
            lines.append("\treturn a.Send(\"GET\", path, nil, query)" if op["method"] == "GET" else f"\treturn a.Send({json.dumps(op['method'])}, path, nil, query)")
        else:
            lines.append(f"\treturn a.Send({json.dumps(op['method'])}, {json.dumps(op['path'])}, nil, nil)")
    lines.append("}\n")
    return "\n".join(lines)


def _go_source(title: str, kind: str, ops: list[dict]) -> str:
    methods = "\n".join(_go_method(op, kind) for op in ops) or "// No operations detected in the evidence.\n"
    tool_block = ""
    if kind in ("agent-tools", "mcp-server"):
        tool_list = [{"name": t["tool_name"], "description": t.get("description", ""), "inputSchema": t.get("input_schema")} for t in ops]
        tool_block = (
            f"\n// TOOLS holds the declared tools (Observed in config).\nvar TOOLS = json.RawMessage(`{json.dumps(tool_list)}`)\n\n"
            "// CallTool invokes a declared tool through the supplied transport; the invocation protocol was not observed.\n"
            "func (a *Adapter) CallTool(name string, args map[string]any) (int, []byte, error) {\n"
            "\tfor _, t := range KnownTools() {\n\t\tif t == name {\n"
            "\t\t\tpayload, _ := json.Marshal(map[string]any{\"tool\": name, \"arguments\": args})\n"
            "\t\t\treturn a.Send(\"TOOL\", \"/\"+name, payload, nil)\n\t\t}\n\t}\n"
            "\treturn 0, nil, fmt.Errorf(\"unknown tool: %s\", name)\n}\n\n"
            "// KnownTools lists declared tool names.\nfunc KnownTools() []string {\n"
            "\tvar raw []struct{ Name string `json:\"name\"` }\n\t_ = json.Unmarshal(TOOLS, &raw)\n"
            "\tnames := make([]string, 0, len(raw))\n\tfor _, t := range raw {\n\t\tnames = append(names, t.Name)\n\t}\n\treturn names\n}\n"
        )
    return (
        f"// MYRIAD-generated {kind} adapter (Go) for {title[:120]}.\n"
        f"// {KIND_NOTES[kind]}\n"
        "// No credentials are embedded; no network I/O happens unless Transport is set.\n"
        "// Structurally generated — not compiled in the generating environment.\n\n"
        "package adapter\n\n"
        "import (\n\t\"encoding/json\"\n\t\"errors\"\n\t\"fmt\"\n\t\"net/url\"\n\t\"os\"\n\t\"strings\"\n)\n\n"
        "// Adapter delegates all I/O to Transport. Return (status, body, error).\n"
        "type Adapter struct {\n\tBaseURL  string\n\tTokenEnv string\n\tTransport func(method, target string, body []byte, query map[string]string, headers map[string]string) (int, []byte, error)\n}\n\n"
        "// Send builds the target URL and delegates to Transport.\n"
        "func (a *Adapter) Send(method, path string, body []byte, query map[string]string) (int, []byte, error) {\n"
        "\tif a.Transport == nil {\n\t\treturn 0, nil, errors.New(\"no transport configured; this adapter never performs network calls by itself\")\n\t}\n"
        "\ttarget := path\n"
        "\tif !strings.HasPrefix(path, \"http://\") && !strings.HasPrefix(path, \"https://\") && !strings.HasPrefix(path, \"ws://\") && !strings.HasPrefix(path, \"wss://\") {\n"
        "\t\ttarget = strings.TrimRight(a.BaseURL, \"/\") + path\n\t}\n"
        "\theaders := map[string]string{}\n"
        "\tif a.TokenEnv != \"\" {\n\t\tif token := os.Getenv(a.TokenEnv); token != \"\" {\n\t\t\theaders[\"Authorization\"] = \"Bearer \" + token\n\t\t}\n\t}\n"
        "\treturn a.Transport(method, target, body, query, headers)\n}\n\n"
        f"{methods}{tool_block}"
    )


def _rust_method(op: dict, kind: str) -> str:
    pp = [_ident(p) for p in op.get("path_params") or []]
    qp = [_ident(p) for p in op.get("query_params") or []]
    sig_args = "".join(f", {p}: &str" for p in pp + qp)
    has_args = kind in ("rest", "sdk")
    label = op.get("operation") or op.get("tool_name") or op["name"]
    lines = [f"    /// {label} ({op.get('label', 'Observed')})",
             f"    pub fn {op['name']}(&self{sig_args if has_args else ''}) -> Result<(u16, String), String> {{"]
    if kind == "graphql":
        doc = json.dumps(op.get("document") or "query { __typename }")
        lines.append('        let body = format!("{{{{\\"query\\": {{:?}}, \\"variables\\": {{}}}}}}", ' + doc + ');')
        lines.append('        self.send("POST", ' + json.dumps(op.get("path") or "/graphql") + ', Some(&body))')
    elif kind == "jsonrpc":
        lines.append('        let body = format!("{{\\"jsonrpc\\": \\"2.0\\", \\"id\\": 1, \\"method\\": \\"{}\\", \\"params\\": []}}", '
                     + json.dumps(op["rpc_method"]) + ');')
        lines.append('        self.send("POST", ' + json.dumps(op.get("path") or "/") + ', Some(&body))')
    elif kind == "websocket":
        lines.append('        let body = format!("{{\\"event\\": \\"{}\\", \\"payload\\": {{}}}}", '
                     + json.dumps(op.get("event") or "") + ');')
        lines.append('        self.send("WS", ' + json.dumps(op.get("url") or op.get("path") or "/") + ', Some(&body))')
    elif kind == "webhook":
        lines.append('        self.send(' + json.dumps(op["method"]) + ", " + json.dumps(op["path"]) + ', Some("{}"))')
    else:
        if pp:
            lines.append("        let mut path = " + json.dumps(op["path"]) + ".to_string();")
            for p in pp:
                lines.append('        path = path.replace("{' + p + '}", ' + p + ");")
            pathvar = "&path"
        else:
            pathvar = json.dumps(op["path"])
        if qp:
            lines.append("        let query: Vec<(&str, &str)> = vec![" + ", ".join(
                "(" + json.dumps(p) + ", " + p + ")" for p in qp) + "];")
            lines.append("        self.send_with_query(" + json.dumps(op["method"]) + ", " + pathvar + ", None, &query)")
        else:
            lines.append("        self.send(" + json.dumps(op["method"]) + ", " + pathvar + ", None)")
    lines.append("    }\n")
    return "\n".join(lines)


def _rust_source(title: str, kind: str, ops: list[dict]) -> str:
    methods = "\n".join(_rust_method(op, kind) for op in ops) or "    // No operations detected in the evidence.\n"
    tool_block = ""
    if kind in ("agent-tools", "mcp-server"):
        tool_list = [{"name": t["tool_name"], "description": t.get("description", ""), "inputSchema": t.get("input_schema")} for t in ops]
        tool_block = (
            f"\n/// Declared tools (Observed in config).\npub const TOOLS_JSON: &str = r#\"{json.dumps(tool_list)}`#;\n".replace("`#", "\"#")
        )
    return (
        f"// MYRIAD-generated {kind} adapter (Rust, std only) for {title[:120]}.\n"
        f"// {KIND_NOTES[kind]}\n"
        "// No credentials are embedded; no network I/O happens unless a transport is supplied.\n"
        "// Structurally generated — not compiled in the generating environment.\n\n"
        "pub struct Adapter {\n"
        "    pub base_url: String,\n"
        "    pub token_env: Option<String>,\n"
        "    /// transport(method, url, body) -> Result<(status, body), error>\n"
        "    pub transport: Option<Box<dyn Fn(&str, &str, Option<&str>) -> Result<(u16, String), String>>>,\n"
        "}\n\n"
        "impl Adapter {\n"
        "    pub fn new(base_url: &str) -> Self {\n"
        "        Self { base_url: base_url.trim_end_matches('/').to_string(), token_env: None, transport: None }\n"
        "    }\n\n"
        "    /// Delegates to the supplied transport. Without one, returns an error (never performs I/O itself).\n"
        "    pub fn send(&self, method: &str, path: &str, body: Option<&str>) -> Result<(u16, String), String> {\n"
        "        let transport = self.transport.as_ref().ok_or_else(|| \"no transport configured; this adapter never performs network calls by itself\".to_string())?;\n"
        "        let url = if path.starts_with(\"http://\") || path.starts_with(\"https://\") || path.starts_with(\"ws://\") || path.starts_with(\"wss://\") {\n"
        "            path.to_string()\n"
        "        } else {\n"
        "            format!(\"{}{}\", self.base_url, path)\n"
        "        };\n"
        "        transport(method, &url, body)\n"
        "    }\n\n"
        "    /// Query parameters are appended to the path by the caller-supplied transport adapter.\n"
        "    pub fn send_with_query(&self, method: &str, path: &str, body: Option<&str>, query: &[(&str, &str)]) -> Result<(u16, String), String> {\n"
        "        let qs: Vec<String> = query.iter().map(|(k, v)| format!(\"{}={}\", k, v)).collect();\n"
        "        let full = if qs.is_empty() { path.to_string() } else { format!(\"{}?{}\", path, qs.join(\"&\")) };\n"
        "        self.send(method, &full, body)\n"
        "    }\n\n"
        f"{methods}}}{tool_block}"
    )


def _mcp_server_other(language: str, title: str, tools: list[dict]) -> str:
    tools_json = json.dumps(tools, default=str)
    if language == "javascript":
        return (
            f"#!/usr/bin/env node\n// MYRIAD-generated MCP server (JavaScript, stdio newline-delimited JSON-RPC 2.0) for {title[:100]}.\n"
            "// Exposes declared tools only. tools/call without a wired transport returns an error (never a fabricated result).\n"
            "import readline from 'node:readline';\n\n"
            f"export const TOOLS = {tools_json};\n\n"
            "export function handleRequest(req) {\n"
            "  if (!req || typeof req !== 'object') return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };\n"
            "  const { id, method, params = {} } = req;\n"
            "  if (method === 'initialize') return { jsonrpc: '2.0', id, result: { protocolVersion: '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'myriad-generated-adapter', version: '1.0.0' } } };\n"
            "  if (method === 'notifications/initialized') return null;\n"
            "  if (method === 'tools/list') return { jsonrpc: '2.0', id, result: { tools: TOOLS } };\n"
            "  if (method === 'tools/call') {\n"
            "    const tool = TOOLS.find((t) => t.name === params.name);\n"
            "    if (!tool) return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown tool: ${params.name}` } };\n"
            "    return { jsonrpc: '2.0', id, error: { code: -32000, message: 'No transport configured: tool invocation was not executed.' } };\n"
            "  }\n"
            "  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };\n"
            "}\n\n"
            "if (import.meta.url === `file://${process.argv[1]}`) {\n"
            "  const rl = readline.createInterface({ input: process.stdin });\n"
            "  rl.on('line', (line) => { if (!line.trim()) return; let resp; try { resp = handleRequest(JSON.parse(line)); } catch { resp = { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }; } if (resp) process.stdout.write(JSON.stringify(resp) + '\\n'); });\n"
            "}\n"
        )
    if language == "typescript":
        return (
            f"// MYRIAD-generated MCP server (TypeScript, stdio newline-delimited JSON-RPC 2.0) for {title[:100]}.\n"
            "// Exposes declared tools only. tools/call without a wired transport returns an error.\n"
            "import * as readline from 'node:readline';\n\n"
            f"export const TOOLS = {tools_json} as const;\n\n"
            "export interface JsonRpcRequest { jsonrpc?: string; id?: string | number | null; method?: string; params?: { name?: string; arguments?: Record<string, unknown> }; }\n"
            "export function handleRequest(req: JsonRpcRequest, transport?: (tool: string, args: Record<string, unknown>) => unknown) {\n"
            "  const id = req?.id ?? null;\n"
            "  if (!req || typeof req !== 'object') return { jsonrpc: '2.0', id, error: { code: -32600, message: 'Invalid Request' } };\n"
            "  if (req.method === 'initialize') return { jsonrpc: '2.0', id, result: { protocolVersion: '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'myriad-generated-adapter', version: '1.0.0' } } };\n"
            "  if (req.method === 'notifications/initialized') return null;\n"
            "  if (req.method === 'tools/list') return { jsonrpc: '2.0', id, result: { tools: TOOLS } };\n"
            "  if (req.method === 'tools/call') {\n"
            "    const name = req.params?.name ?? '';\n"
            "    if (!TOOLS.some((t) => t.name === name)) return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown tool: ${name}` } };\n"
            "    if (!transport) return { jsonrpc: '2.0', id, error: { code: -32000, message: 'No transport configured: tool invocation was not executed.' } };\n"
            "    return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(transport(name, req.params?.arguments ?? {})) }], isError: false } };\n"
            "  }\n"
            "  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${req.method}` } };\n"
            "}\n\n"
            "if (require.main === module) {\n"
            "  const rl = readline.createInterface({ input: process.stdin });\n"
            "  rl.on('line', (line: string) => { if (!line.trim()) return; let resp: unknown; try { resp = handleRequest(JSON.parse(line)); } catch { resp = { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }; } if (resp) process.stdout.write(JSON.stringify(resp) + '\\n'); });\n"
            "}\n"
        )
    if language == "go":
        return (
            f"// MYRIAD-generated MCP server (Go, stdio newline-delimited JSON-RPC 2.0) for {title[:100]}.\n"
            "// Exposes declared tools only. tools/call without a wired transport returns an error.\n"
            "// Structurally generated — not compiled in the generating environment.\n\n"
            "package main\n\n"
            "import (\n\t\"bufio\"\n\t\"encoding/json\"\n\t\"fmt\"\n\t\"os\"\n)\n\n"
            f"const toolsJSON = `{tools_json}`\n\n"
            "type Request struct {\n\tID     any            `json:\"id\"`\n\tMethod string         `json:\"method\"`\n\tParams map[string]any `json:\"params\"`\n}\n\n"
            "// Transport invokes a declared tool; nil means tools/call returns an error.\nvar Transport func(name string, args map[string]any) (any, error)\n\n"
            "func handle(req Request) map[string]any {\n"
            "\tswitch req.Method {\n"
            "\tcase \"initialize\":\n"
            "\t\treturn map[string]any{\"jsonrpc\": \"2.0\", \"id\": req.ID, \"result\": map[string]any{\"protocolVersion\": \"2024-11-05\", \"capabilities\": map[string]any{\"tools\": map[string]any{}}, \"serverInfo\": map[string]any{\"name\": \"myriad-generated-adapter\", \"version\": \"1.0.0\"}}}\n"
            "\tcase \"notifications/initialized\":\n"
            "\t\treturn nil\n"
            "\tcase \"tools/list\":\n"
            "\t\tvar tools any\n\t\t_ = json.Unmarshal([]byte(toolsJSON), &tools)\n"
            "\t\treturn map[string]any{\"jsonrpc\": \"2.0\", \"id\": req.ID, \"result\": map[string]any{\"tools\": tools}}\n"
            "\tcase \"tools/call\":\n"
            "\t\tname, _ := req.Params[\"name\"].(string)\n"
            "\t\tvar list []struct{ Name string `json:\"name\"` }\n\t\t_ = json.Unmarshal([]byte(toolsJSON), &list)\n"
            "\t\tknown := false\n\t\tfor _, t := range list {\n\t\t\tif t.Name == name {\n\t\t\t\tknown = true\n\t\t\t}\n\t\t}\n"
            "\t\tif !known {\n\t\t\treturn map[string]any{\"jsonrpc\": \"2.0\", \"id\": req.ID, \"error\": map[string]any{\"code\": -32602, \"message\": \"Unknown tool: \" + name}}\n\t\t}\n"
            "\t\tif Transport == nil {\n\t\t\treturn map[string]any{\"jsonrpc\": \"2.0\", \"id\": req.ID, \"error\": map[string]any{\"code\": -32000, \"message\": \"No transport configured: tool invocation was not executed.\"}}\n\t\t}\n"
            "\t\targs, _ := req.Params[\"arguments\"].(map[string]any)\n\t\tout, err := Transport(name, args)\n\t\tif err != nil {\n\t\t\treturn map[string]any{\"jsonrpc\": \"2.0\", \"id\": req.ID, \"error\": map[string]any{\"code\": -32000, \"message\": err.Error()}}\n\t\t}\n"
            "\t\ttext, _ := json.Marshal(out)\n\t\treturn map[string]any{\"jsonrpc\": \"2.0\", \"id\": req.ID, \"result\": map[string]any{\"content\": []any{map[string]any{\"type\": \"text\", \"text\": string(text)}}, \"isError\": false}}\n"
            "\tdefault:\n"
            "\t\treturn map[string]any{\"jsonrpc\": \"2.0\", \"id\": req.ID, \"error\": map[string]any{\"code\": -32601, \"message\": \"Method not found: \" + req.Method}}\n\t}\n}\n\n"
            "func main() {\n\tscanner := bufio.NewScanner(os.Stdin)\n\tscanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)\n"
            "\tfor scanner.Scan() {\n\t\tline := scanner.Bytes()\n\t\tif len(line) == 0 {\n\t\t\tcontinue\n\t\t}\n\t\tvar req Request\n\t\tif err := json.Unmarshal(line, &req); err != nil {\n\t\t\tfmt.Println(`{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}`)\n\t\t\tcontinue\n\t\t}\n"
            "\t\tresp := handle(req)\n\t\tif resp == nil {\n\t\t\tcontinue\n\t\t}\n\t\tenc, _ := json.Marshal(resp)\n\t\tfmt.Println(string(enc))\n\t}\n}\n"
        )
    # rust
    return (
        f"// MYRIAD-generated MCP server (Rust, std only, stdio newline-delimited JSON-RPC 2.0) for {title[:100]}.\n"
        "// Exposes declared tools only. tools/call without a wired transport returns an error.\n"
        "// Structurally generated — not compiled in the generating environment.\n\n"
        "use std::io::{self, BufRead, Write};\n\n"
        f"pub const TOOLS_JSON: &str = r#\"{tools_json}\"#;\n\n"
        "/// Handle one JSON-RPC request line. `transport` invokes a declared tool; None returns an error.\n"
        "pub fn handle_request(line: &str, transport: Option<&dyn Fn(&str, &str) -> Result<String, String>>) -> Option<String> {\n"
        "    let trimmed = line.trim();\n    if trimmed.is_empty() { return None; }\n"
        "    if !trimmed.contains(\"\\\"method\\\"\") {\n        return Some(\"{\\\"jsonrpc\\\":\\\"2.0\\\",\\\"id\\\":null,\\\"error\\\":{\\\"code\\\":-32700,\\\"message\\\":\\\"Parse error\\\"}}\".to_string());\n    }\n"
        "    if trimmed.contains(\"\\\"initialize\\\"\") && !trimmed.contains(\"\\\"notifications/initialized\\\"\") {\n"
        "        return Some(\"{\\\"jsonrpc\\\":\\\"2.0\\\",\\\"id\\\":1,\\\"result\\\":{\\\"protocolVersion\\\":\\\"2024-11-05\\\",\\\"capabilities\\\":{\\\"tools\\\":{}},\\\"serverInfo\\\":{\\\"name\\\":\\\"myriad-generated-adapter\\\",\\\"version\\\":\\\"1.0.0\\\"}}}\".to_string());\n    }\n"
        "    if trimmed.contains(\"\\\"notifications/initialized\\\"\") { return None; }\n"
        "    if trimmed.contains(\"\\\"tools/list\\\"\") {\n"
        "        return Some(format!(\"{{\\\"jsonrpc\\\":\\\"2.0\\\",\\\"id\\\":1,\\\"result\\\":{{\\\"tools\\\":{}}}}}\", TOOLS_JSON));\n    }\n"
        "    if trimmed.contains(\"\\\"tools/call\\\"\") {\n"
        "        return match transport {\n"
        "            None => Some(\"{\\\"jsonrpc\\\":\\\"2.0\\\",\\\"id\\\":1,\\\"error\\\":{\\\"code\\\":-32000,\\\"message\\\":\\\"No transport configured: tool invocation was not executed.\\\"}}\".to_string()),\n"
        "            Some(f) => match f(\"tool\", trimmed) {\n"
        "                Ok(out) => Some(format!(\"{{\\\"jsonrpc\\\":\\\"2.0\\\",\\\"id\\\":1,\\\"result\\\":{{\\\"content\\\":[{{\\\"type\\\":\\\"text\\\",\\\"text\\\":{{}}}}],\\\"isError\\\":false}}}}\", out.replace('\"', \"\\\\\\\"\"))),\n"
        "                Err(e) => Some(format!(\"{{\\\"jsonrpc\\\":\\\"2.0\\\",\\\"id\\\":1,\\\"error\\\":{{\\\"code\\\":-32000,\\\"message\\\":\\\"{}\\\"}}}}\", e.replace('\"', \"\\\\\\\"\"))),\n"
        "            },\n        };\n    }\n"
        "    Some(\"{\\\"jsonrpc\\\":\\\"2.0\\\",\\\"id\\\":1,\\\"error\\\":{\\\"code\\\":-32601,\\\"message\\\":\\\"Method not found\\\"}}\".to_string())\n}\n\n"
        "pub fn serve() {\n    let stdin = io::stdin();\n    let mut stdout = io::stdout();\n"
        "    for line in stdin.lock().lines().filter_map(Result::ok) {\n        if let Some(resp) = handle_request(&line, None) {\n            let _ = writeln!(stdout, \"{}\", resp);\n            let _ = stdout.flush();\n        }\n    }\n}\n"
    )


def _other_readme(title: str, kind: str, language: str, filename: str, ops: list[dict]) -> str:
    rows = "\n".join(f"| `{op['name']}` | `{op.get('operation') or op.get('tool_name') or op.get('url') or op['name']}` | {op.get('label', 'Observed')} |" for op in ops) \
        or "| — | _No operations detected in the evidence_ | — |"
    return (
        f"# {kind} adapter — {title} ({language})\n\n"
        f"Generated by MYRIAD. {KIND_NOTES[kind]}\n\n"
        f"## Install\n\nCopy `{filename}` into your {language} project. No third-party dependencies are required beyond the standard library/runtime.\n\n"
        f"## Limits\n\nNo credentials are embedded and no network I/O happens unless you supply a transport/fetch implementation. "
        f"This file was structurally generated; it was not compiled or executed in the generating environment "
        f"(Python adapters are the ones validated offline). Install notes: {'run with node (ESM)' if language == 'javascript' else ('compile with tsc' if language == 'typescript' else ('run go build ./...' if language == 'go' else 'cargo build (no external crates)'))}.\n\n"
        f"## Operations ({len(ops)})\n\n| Method | Operation | Evidence |\n|---|---|---|\n{rows}\n\nLicense: MIT.\n"
    )


def _gen_other(kind: str, language: str, title: str, ops: list[dict]) -> dict[str, str]:
    files: dict[str, str] = {}
    if kind == "mcp-server":
        if language == "typescript":
            files["mcp_server.ts"] = _mcp_server_other(language, title, ops)
            filename = "mcp_server.ts"
        elif language == "javascript":
            files["mcp_server.mjs"] = _mcp_server_other(language, title, ops)
            filename = "mcp_server.mjs"
        elif language == "go":
            files["main.go"] = _mcp_server_other(language, title, ops)
            filename = "main.go"
        else:
            files["mcp_server.rs"] = _mcp_server_other(language, title, ops)
            filename = "mcp_server.rs"
        files["mcp_server.json"] = json.dumps({"mcpServers": {"myriad-generated": {
            "command": {"typescript": "node", "javascript": "node", "go": "./mcp-server", "rust": "./mcp-server"}[language],
            "args": ["mcp_server.js"] if language in ("typescript", "javascript") else [],
            "description": f"Generated MCP adapter for {title}; exposes {len(ops)} declared tool(s)."}}}, indent=2) + "\n"
        files["README.md"] = _other_readme(title, kind, language, filename, ops)
        return files
    if language == "typescript":
        files["adapter.ts"] = _ts_source(title, kind, ops)
        filename = "adapter.ts"
    elif language == "javascript":
        files["adapter.mjs"] = _js_source(title, kind, ops)
        filename = "adapter.mjs"
    elif language == "go":
        files["adapter.go"] = _go_source(title, kind, ops)
        filename = "adapter.go"
    else:
        files["adapter.rs"] = _rust_source(title, kind, ops)
        filename = "adapter.rs"
    files["README.md"] = _other_readme(title, kind, language, filename, ops)
    return files


# ------------------------------------------------------------------ validation
def _py_validation(kind: str, files: dict[str, str], ops: list[dict]) -> dict:
    """Execute the generated Python adapter offline with a recording transport."""
    src = files.get("adapter.py") or files.get("mcp_server.py") or ""
    if not src:
        return {"ok": False, "error": "no python source generated", "results": []}
    if not ops:
        return {"ok": None, "skipped": True, "total": 0, "passed": 0, "results": [],
                "reason": "No operations of this kind were detected in the evidence; nothing to validate. The adapter is generated with zero operations."}
    ns: dict = {}
    try:
        exec(compile(src, f"<myriad-generated-{kind}-adapter>", "exec"), ns)
    except Exception as exc:
        return {"ok": False, "error": f"generated adapter failed to load: {type(exc).__name__}: {exc}", "results": []}

    if kind == "mcp-server":
        handle = ns.get("handle_request")
        tools = ns.get("TOOLS") or []
        checks = []
        init = handle({"jsonrpc": "2.0", "id": 1, "method": "initialize"}) or {}
        checks.append({"check": "initialize returns serverInfo", "ok": "serverInfo" in (init.get("result") or {}), "label": "Observed"})
        listed = handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) or {}
        names = [t.get("name") for t in (listed.get("result") or {}).get("tools") or []]
        checks.append({"check": "tools/list exposes declared tools", "ok": names == [t["tool_name"] for t in ops], "tools": names, "label": "Observed"})
        unknown = handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "__nope__", "arguments": {}}}) or {}
        checks.append({"check": "unknown tool returns error", "ok": "error" in unknown and unknown["error"].get("code") == -32602, "label": "Observed"})
        if ops:
            no_tr = handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": ops[0]["tool_name"], "arguments": {}}}) or {}
            checks.append({"check": "tools/call without transport returns error (never fakes output)", "ok": "error" in no_tr, "label": "Observed"})
            calls = []
            def transport(method, url, *, params=None, json=None, headers=None):
                calls.append((method, url, params)); return 200, {"ok": True}
            with_tr = handle({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": ops[0]["tool_name"], "arguments": {"x": 1}}}, transport=transport) or {}
            checks.append({"check": "tools/call with transport delegates to transport", "ok": "result" in with_tr and len(calls) == 1, "label": "Observed"})
        return {"ok": all(c["ok"] for c in checks), "checks": checks, "total": len(checks),
                "passed": sum(1 for c in checks if c["ok"]),
                "note": "Generated MCP server was executed offline (handle_request); no network or stdio I/O was used."}

    calls: list[dict] = []

    def transport(method, url, *, params=None, json=None, headers=None):
        calls.append({"method": method, "url": url, "params": params, "json": json, "headers": headers or {}})
        return 200, {"ok": True}

    cls_name = "ToolAdapter" if kind == "agent-tools" else ("WebhookClient" if kind == "webhook" else "Adapter")
    cls = ns.get(cls_name)
    if cls is None:
        return {"ok": False, "error": f"generated adapter missing class {cls_name}", "results": []}
    adapter = cls(transport=transport, base_url="https://fixture.invalid")
    results = []
    if kind == "agent-tools":
        for op in ops[:MAX_OPS]:
            calls.clear()
            try:
                adapter.call_tool(op["tool_name"], {"probe": True})
                rec = calls[-1] if calls else {}
                ok = bool(rec) and rec.get("json", {}).get("tool") == op["tool_name"]
                results.append({"operation": op["tool_name"], "ok": ok, "sent": rec.get("json"), "label": "Observed"})
            except Exception as exc:
                results.append({"operation": op["tool_name"], "ok": False, "error": f"{type(exc).__name__}: {exc}"})
        checks = []
        try:
            adapter.call_tool("__unknown_tool__", {})
            checks.append({"check": "unknown tool rejected", "ok": False})
        except Exception:
            checks.append({"check": "unknown tool rejected", "ok": True})
        if ops:
            try:
                bare = cls(transport=None)
                bare.call_tool(ops[0]["tool_name"], {})
                checks.append({"check": "no implicit I/O without transport", "ok": False})
            except Exception:
                checks.append({"check": "no implicit I/O without transport", "ok": True})
        ok = all(r["ok"] for r in results) and all(c["ok"] for c in checks)
        return {"ok": ok, "passed": sum(1 for r in results if r["ok"]), "total": len(results) + len(checks),
                "checks": checks, "results": results, "mode": "offline-recording-transport",
                "note": "Generated tool adapter executed offline with a recording transport; no network was used."}

    if kind == "webhook":
        checks = []
        for op in ops:
            fn = getattr(adapter, "send_" + op["name"], None)
            if fn is None:
                results.append({"operation": op["name"], "ok": False, "error": "send method missing"}); continue
            calls.clear()
            fn({"event": "probe"})
            rec = calls[-1] if calls else {}
            ok = bool(rec) and rec["method"] == op["method"] and rec["url"].endswith(op["concrete_path"])
            results.append({"operation": op["operation"], "ok": ok, "sent_method": rec.get("method"), "sent_url": rec.get("url"), "label": "Observed"})
        rv = adapter.receive({"x-signature": "deadbeef"}, "payload", secret="test-secret")
        checks.append({"check": "receive() does not claim verification on a bad/missing observed scheme",
                       "ok": (rv.get("verified") is False), "result": rv})
        import hmac as _hmac, hashlib as _hashlib
        sig = _hmac.new(b"secret", b"{}", _hashlib.sha256).hexdigest()
        hdrs = {h: "sha256=" + sig for h in (ns.get("SIGNATURE_HEADERS") or [])}
        rv2 = adapter.receive(hdrs, "{}", secret="secret")
        checks.append({"check": "receive() verifies HMAC-SHA256 when a signature header was observed",
                       "ok": (rv2.get("verified") is True) if ns.get("SIGNATURE_HEADERS") else (rv2.get("verified") is False), "result": rv2})
        ok = all(r["ok"] for r in results) and all(c["ok"] for c in checks)
        return {"ok": ok, "passed": sum(1 for r in results if r["ok"]) + sum(1 for c in checks if c["ok"]),
                "total": len(results) + len(checks), "checks": checks, "results": results,
                "mode": "offline-recording-transport",
                "note": "Generated webhook adapter executed offline with a recording transport; no network was used."}

    for op in ops:
        fn = getattr(adapter, op["name"], None)
        rec_out = {"operation": op.get("operation"), "method": op["name"]}
        if fn is None:
            rec_out.update({"ok": False, "error": "method missing in generated adapter"}); results.append(rec_out); continue
        calls.clear()
        try:
            if kind == "graphql":
                fn({"probe": True})
            elif kind == "jsonrpc":
                fn()
            elif kind == "websocket":
                fn({"probe": True})
            else:
                kwargs = {}
                for p in op.get("path_params") or []:
                    kwargs[_ident(p)] = "101"
                for p in op.get("query_params") or []:
                    kwargs[_ident(p)] = "probe"
                fn(**kwargs)
        except Exception as exc:
            rec_out.update({"ok": False, "error": f"{type(exc).__name__}: {exc}"}); results.append(rec_out); continue
        rec = calls[-1] if calls else {}
        ok = False; detail = ""
        if kind == "graphql":
            body = rec.get("json") or {}
            ok = rec.get("method") == "POST" and rec.get("url", "").endswith(op["path"]) and isinstance(body.get("query"), str)
            detail = "POST with {query, variables} to observed endpoint"
        elif kind == "jsonrpc":
            body = rec.get("json") or {}
            ok = body.get("jsonrpc") == "2.0" and body.get("method") == op["rpc_method"]
            detail = f"JSON-RPC envelope for method {op['rpc_method']}"
        elif kind == "websocket":
            ok = rec.get("method") == "WS" and (op.get("url") or "") in (rec.get("url") or "")
            detail = "WS frame via transport(method='WS', url, json=...)"
        else:
            expected_path = re.sub(r"\{[^}]+\}", "101", op["path"])
            ok_path = (rec.get("url") or "").endswith(expected_path)
            ok_method = rec.get("method") == op["method"]
            ok_q = True
            if op.get("query_params"):
                ok_q = sorted((rec.get("params") or {}).keys()) == sorted(op["query_params"])
            ok = bool(ok_method and ok_path and ok_q)
            detail = f"{op['method']} {expected_path}"
        rec_out.update({"ok": ok, "sent": {"method": rec.get("method"), "url": rec.get("url"), "params": rec.get("params")},
                        "expected": detail, "label": "Observed" if ok else "Inferred"})
        if not ok:
            rec_out["error"] = "generated request does not match captured evidence"
        results.append(rec_out)
    no_transport_ok = True
    try:
        bare = cls(transport=None)
        if ops and kind in ("rest", "sdk"):
            kwargs = {}
            for p in ops[0].get("path_params") or []:
                kwargs[_ident(p)] = "101"
            getattr(bare, ops[0]["name"])(**kwargs)
            no_transport_ok = False
    except Exception:
        no_transport_ok = True
    ok = bool(results) and all(r["ok"] for r in results) and no_transport_ok
    return {"ok": ok, "passed": sum(1 for r in results if r["ok"]), "total": len(results),
            "results": results, "no_implicit_io_without_transport": no_transport_ok,
            "mode": "offline-recording-transport",
            "note": "Generated adapter executed offline with a recording transport; built requests were compared to captured evidence. No network was used."}


def _node_check(files: dict[str, str]) -> dict | None:
    node = shutil.which("node")
    if not node:
        return None
    checks = []
    tmp = tempfile.mkdtemp(prefix="myriad-node-check-")
    for name, content in files.items():
        if not name.endswith((".js", ".mjs", ".cjs")):
            continue
        path = os.path.join(tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        try:
            proc = subprocess.run([node, "--check", path], capture_output=True, text=True, timeout=20)
            checks.append({"file": name, "ok": proc.returncode == 0, "stderr": proc.stderr[-400:] if proc.returncode else ""})
        except Exception as exc:
            checks.append({"file": name, "ok": False, "stderr": str(exc)})
    if not checks:
        return None
    return {"ok": all(c["ok"] for c in checks), "checks": checks, "tool": "node --check",
            "label": "Observed (syntax check)"}


def validate_adapter(files: dict[str, str], kind: str, language: str, ops: list[dict]) -> dict:
    """Validate generated adapter files offline (as far as this environment allows)."""
    if language == "python":
        return _py_validation(kind, files, ops)
    if language == "javascript":
        node = _node_check(files)
        if node is None:
            return {"ok": None, "skipped": True, "reason": "node is not available in this environment; syntax check skipped."}
        return {**node, "note": "JavaScript syntax checked with node --check; runtime behaviour was not executed."}
    return {"ok": None, "skipped": True,
            "reason": f"{language} output is structurally generated but not compiled or executed in this environment. No compatibility claim is made for it."}


# ------------------------------------------------------------------ main API
def generate_adapter(inv: dict, kind: str, language: str, *, include_unverified: bool = False,
                     validate: bool = True) -> dict:
    """Generate an adapter of ``kind`` in ``language`` from an investigation's evidence."""
    k, lg = _norm_kind(kind), _norm_lang(language)
    title = inv.get("title") or "Investigation"
    ops, excluded = _normalise_operations(inv, k, include_unverified)
    if lg == "python":
        files = _gen_python(k, lg, title, ops, inv)
    else:
        files = _gen_other(k, lg, title, ops)
    detection = next(i for i in detect_interfaces(inv)["interfaces"] if i["kind"] == k)
    validation = validate_adapter(files, k, lg, ops) if validate else None
    limitations = [
        "Generated from supplied evidence only; behaviour not captured is not implemented.",
        "No credentials are embedded; transport/fetch is supplied by the caller.",
    ]
    if not ops:
        limitations.append("No operations of this kind were detected — the adapter exposes zero operations.")
    if k in ("agent-tools", "mcp-server"):
        limitations.append("The tool invocation protocol of the original runtime was not observed; tool calls use a generic envelope delegated to your transport.")
    if lg not in ("python", "javascript"):
        limitations.append(f"{lg} output was not compiled or executed in this environment.")
    if validation and validation.get("ok") is False:
        limitations.append("Offline validation reported failures — see validation.results.")
    result = {
        "investigation_id": inv.get("id"), "title": title, "kind": k, "language": lg,
        "detected": detection["detected"], "operation_count": len(ops),
        "operations": [{"name": o["name"], "operation": o.get("operation") or o.get("tool_name") or o.get("name"),
                        "evidence": o.get("label"), "auth": o.get("auth") or []} for o in ops],
        "excluded": excluded, "files": files, "validation": validation,
        "limitations": limitations, "install": _other_readme(title, k, lg, next((f for f in files if f != "README.md"), "README.md"), ops).split("## Limits")[1].split("## Operations")[0].strip() if lg != "python" else "Python 3.11+, standard library only; copy adapter.py.",
        "license": "MIT",
        "disclosure": "Operations are derived only from Observed/Inferred evidence. Validation proves offline request shape for Python (and JS syntax when node is available) — not live compatibility.",
    }
    result["fingerprint"] = _fp({"kind": k, "language": lg, "ops": [(o["name"], o.get("operation") or o.get("tool_name")) for o in ops]})
    return result


def adapter_matrix(inv: dict) -> dict:
    """Detection summary for all kinds + languages (used by UI/CLI)."""
    det = detect_interfaces(inv)
    return {"kinds": list(KINDS), "languages": list(LANGUAGES), **det}
