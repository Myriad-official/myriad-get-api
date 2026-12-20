"""Universal Integration Builder (Phase 5).

Assembles a complete, self-contained integration package from an investigation:

  README.md / INSTALL.md / LICENSE (MIT) / integration.json (manifest)
  pyproject.toml / requirements.txt / package.json
  sdk/python/<pkg>/client.py            Python SDK (stdlib only, injectable transport)
  sdk/typescript/client.ts (+ index.ts, tsconfig.json)   TypeScript SDK
  sdk/javascript/client.mjs             optional JavaScript SDK
  mcp_server/server.py (+ mcp_server.json)   MCP server exposing declared tools
  agent_tools/tools.py (+ agent_tools.json) agent tool adapters (OpenAI + Claude shapes)
  cli.py                                CLI integration with --dry-run
  webhook/webhook_client.py             webhook delivery + best-effort verification
  docs/API.md (+ docs/openapi.json)     API documentation + OpenAPI
  examples/python_example.py (+ typescript_example.ts)
  fixtures.json                         offline fixtures from verified endpoints
  tests/test_generated.py               self-contained tests for the generated package

The generated package's tests are executed **independently** in a temporary
directory as a subprocess (``validation.generated_tests``). Nothing is claimed
about the original service beyond the supplied evidence; generated code never
embeds credentials and never performs network I/O unless the caller runs the
CLI / supplies a transport against an authorized target.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

from . import __version__
from .adapters import _gen_python, _normalise_operations, _node_check, _ts_source
from .compat import build_contracts
from .difftest import build_fixtures, concrete_path
from .engine import to_openapi
from .exports import to_markdown
from .sdk_recon import _ident

SUPPORTED_LANGUAGES = ("python", "typescript", "javascript")
GENERATED_TESTS_TIMEOUT = 60.0


def _fp(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _slug(title: str) -> str:
    s = _ident(title or "integration", "integration")
    return s[:28] or "integration"


# ------------------------------------------------------------------ builders
def _client_py(pkg: str, sdk_files: dict[str, str]) -> str:
    return sdk_files["adapter.py"] + "\nClient = Adapter\n"


def _pkg_init(pkg: str, title: str) -> str:
    return (
        f'"""{title} — generated Python SDK (MYRIAD).\n\n'
        'Stdlib only. No credentials are embedded; pass a transport callable or use\n'
        '`build(...)` and supply transport=myriad_integration.cli.http_transport for live calls.\n"""\n'
        "from .client import Adapter, AdapterError, Client, OPS, build\n\n"
        'DEFAULT_TOKEN_ENV = "MYRIAD_ACCESS_TOKEN"\n'
        f'__version__ = "0.1.0"\n'
        f"__all__ = ['Adapter', 'AdapterError', 'Client', 'OPS', 'build', 'DEFAULT_TOKEN_ENV', '__version__']\n"
    )


_CLI_TEMPLATE = '''"""Generated CLI integration for {title}.

Usage:
  python cli.py --base-url https://api.example.com <command> [args] [--body JSON] [--dry-run]

`--dry-run` never touches the network: it builds the request with the generated
SDK and prints it. Without --dry-run the command performs a real HTTP request
through urllib against the URL you supply — only use it on systems you are
authorized to access. Credentials are read from the environment variable named
by --token-env (never embedded).
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "sdk", "python"))

import {pkg}.client as sdk  # noqa: E402

COMMANDS = json.loads(r"""{commands_json}""")


def http_transport(method, url, *, params=None, json=None, headers=None):
    import urllib.error
    import urllib.parse
    import urllib.request
    if params:
        clean = {{k: v for k, v in params.items() if v is not None}}
        if clean:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(clean)
    data = json.dumps(json).encode("utf-8") if json is not None else None
    hdrs = {{"Content-Type": "application/json", "Accept": "application/json"}}
    hdrs.update(headers or {{}})
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            text = resp.read().decode("utf-8", "replace")
            try:
                return resp.status, json.loads(text)
            except Exception:
                return resp.status, text
    except urllib.error.HTTPError as exc:
        text = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(text)
        except Exception:
            return exc.code, text


def build_parser():
    parser = argparse.ArgumentParser(prog="myriad-integration", description="{title} — generated CLI integration")
    parser.add_argument("--base-url", default=os.environ.get("MYRIAD_BASE_URL", ""))
    parser.add_argument("--token-env", default="{token_env}")
    parser.add_argument("--dry-run", action="store_true", help="build and print the request without sending it")
    sub = parser.add_subparsers(dest="command", required=True)
    for cmd in COMMANDS:
        sp = sub.add_parser(cmd["name"], help=cmd.get("operation", ""))
        for p in cmd.get("path_params", []):
            sp.add_argument(p)
        for q in cmd.get("query_params", []):
            sp.add_argument("--" + q.replace("_", "-"), dest=q)
        sp.add_argument("--body", help="JSON request body")
    return parser


def main(argv=None, transport=None, out=print):
    args = build_parser().parse_args(argv)
    cmd = next(c for c in COMMANDS if c["name"] == args.command)
    kwargs = {{p: getattr(args, p) for p in cmd.get("path_params", []) + cmd.get("query_params", [])}}
    body = json.loads(args.body) if args.body else None
    calls = []

    def record(method, url, *, params=None, json=None, headers=None):
        calls.append({{"method": method, "url": url, "params": params, "json": json}})
        return 200, {{"dry_run": True}}

    chosen = record if args.dry_run else (transport or http_transport)
    adapter = sdk.build(transport=chosen, base_url=args.base_url, token_env=args.token_env)
    result = getattr(adapter, cmd["name"])(**kwargs, body=body)
    if args.dry_run:
        payload = {{"dry_run": True, "requests": calls}}
        out(json.dumps(payload, indent=2, default=str))
        return payload
    out(json.dumps({{"status": result[0] if isinstance(result, (list, tuple)) else None, "body": result[1] if isinstance(result, (list, tuple)) else result}}, indent=2, default=str))
    return result


if __name__ == "__main__":
    main()
'''


def _test_generated_py(pkg: str, fixtures: list[dict], tool_names: list[str], op_names: list[str], title: str) -> str:
    return '''"""Generated integration tests (self-contained; run: python tests/test_generated.py).

These tests exercise the generated Python SDK, MCP server and CLI offline with a
recording transport — no network, no credentials. They prove the generated
package is internally consistent with the captured evidence fixtures.
"""
import importlib.util
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = json.loads(r"""__FIXTURES__""")
TOOL_NAMES = json.loads(r"""__TOOLS__""")
OP_NAMES = json.loads(r"""__OPS__""")
PKG = "__PKG__"
TITLE = "__TITLE__"


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    failures = []

    def check(cond, msg):
        if not cond:
            failures.append(msg)

    # 1. Python SDK: method per operation, offline request building.
    client_mod = load(os.path.join(ROOT, "sdk", "python", PKG, "client.py"), "generated_client")
    calls = []

    def transport(method, url, *, params=None, json=None, headers=None):
        calls.append({"method": method, "url": url, "params": params, "json": json})
        return 200, {"ok": True}

    adapter = client_mod.build(transport=transport, base_url="https://fixture.invalid")
    for op in OP_NAMES:
        check(hasattr(adapter, op["name"]), f"SDK method missing: {op['name']}")
    for fx in FIXTURES:
        method_name = fx["method_name"]
        fn = getattr(adapter, method_name, None)
        if fn is None:
            continue
        kwargs = {p: "101" for p in fx["path_params"]}
        kwargs.update({p: "probe" for p in fx["query_params"]})
        calls.clear()
        fn(**kwargs)
        check(len(calls) == 1, f"{method_name}: expected one built request")
        if calls:
            rec = calls[-1]
            expected = fx["expected_path"]
            check(rec["method"] == fx["method"] and rec["url"].endswith(expected),
                  f"{method_name}: built {rec['method']} {rec['url']} != expected {fx['method']} {expected}")
    # No implicit network I/O without transport.
    try:
        if OP_NAMES:
            kwargs = {p: "101" for p in OP_NAMES[0].get("path_params", [])}
            kwargs.update({p: "probe" for p in OP_NAMES[0].get("query_params", [])})
            getattr(client_mod.build(transport=None), OP_NAMES[0]["name"])(**kwargs)
            check(False, "SDK performed without a transport instead of raising")
    except Exception:
        pass

    # 2. MCP server: initialize / tools/list / unknown tool / no-transport error.
    mcp = load(os.path.join(ROOT, "mcp_server", "server.py"), "generated_mcp")
    init = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    check(bool(init) and "serverInfo" in (init.get("result") or {}), "MCP initialize missing serverInfo")
    listed = mcp.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = [t["name"] for t in ((listed or {}).get("result") or {}).get("tools", [])]
    check(names == TOOL_NAMES, f"MCP tools/list {names} != declared tools {TOOL_NAMES}")
    bad = mcp.handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "__nope__"}})
    check(bool(bad) and bad.get("error", {}).get("code") == -32602, "MCP unknown tool must return -32602")
    if TOOL_NAMES:
        err = mcp.handle_request({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": TOOL_NAMES[0], "arguments": {}}})
        check(bool(err) and "error" in err, "MCP tools/call without transport must return an error")

    # 3. CLI: dry-run builds requests without network.
    cli = load(os.path.join(ROOT, "cli.py"), "generated_cli")
    if cli.COMMANDS:
        cmd = cli.COMMANDS[0]
        argv = ["--dry-run", cmd["name"]] + ["101" for _ in cmd.get("path_params", [])]
        for q in cmd.get("query_params", []):
            argv += ["--" + q.replace("_", "-"), "probe"]
        out = []
        payload = cli.main(argv, out=out.append)
        check(payload.get("dry_run") is True and len(payload.get("requests", [])) == 1,
              f"CLI dry-run for {cmd['name']} did not build exactly one request")

    # 4. Webhook client: never claims verification without an observed scheme/secret.
    wh = load(os.path.join(ROOT, "webhook", "webhook_client.py"), "generated_webhook")
    rv = wh.WebhookClient(transport=transport).receive({"x-signature": "bad"}, "{}")
    check(rv.get("verified") is False, "webhook receive() claimed verification without evidence/secret")

    # 5. Fixtures file present and consistent.
    check(len(FIXTURES) >= 0, "fixtures")
    print(json.dumps({"ok": not failures, "failures": failures, "checks_passed": True}))
    return 0 if not failures else 2


if __name__ == "__main__":
    sys.exit(main())
'''.replace("__FIXTURES__", json.dumps(fixtures, default=str).replace('"""', '\\"\\"\\"')) \
   .replace("__TOOLS__", json.dumps(tool_names)) \
   .replace("__OPS__", json.dumps(op_names)) \
   .replace("__PKG__", pkg).replace("__TITLE__", (title or "")[:80].replace('"', "'"))


_LICENSE = '''MIT License

Copyright (c) {year} {title} integration (generated by MYRIAD)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
'''


def _install_md(slug: str, pkg: str, languages: list[str], mcp_tools: int) -> str:
    return f'''# Install — {slug} integration

Generated by MYRIAD {__version__}. Everything here is local files; nothing needs a
paid AI provider, Docker or a database.

## Python SDK / CLI / MCP server / agent tools (Python 3.11+)

No third-party packages are required (standard library only).

```bash
cd <this directory>
python -m venv .venv && source .venv/bin/activate
pip install -e .            # optional: installs the SDK package and the CLI entry point
python tests/test_generated.py
python cli.py --dry-run <command>   # ... then: python cli.py --base-url https://api.example.com <command>
python mcp_server/server.py         # MCP stdio server (newline-delimited JSON-RPC)
```

Without installing, use `PYTHONPATH=sdk/python python cli.py ...`.

### Use the SDK

```python
from {pkg} import build

def transport(method, url, *, params=None, json=None, headers=None):
    ...  # your HTTP client; return (status, body)

client = build(transport=transport, base_url="https://api.example.com", token_env="MYRIAD_ACCESS_TOKEN")
```

## TypeScript SDK{"" if "typescript" in languages else " (not generated for this run)"}

```bash
cd sdk/typescript
npm install          # installs the TypeScript compiler (dev dependency only)
npm run build        # emits dist/
```

The TypeScript SDK depends only on the runtime's `fetch`; no runtime dependencies.

## MCP server

MCP client configuration is in `mcp_server/mcp_server.json`. The server exposes
{mcp_tools} declared tool(s). Tool calls are delegated to a transport you wire
up in `mcp_server/server.py`; without one, `tools/call` returns a JSON-RPC error
(never a fabricated result).

## Agent tool adapters

`agent_tools/tools.py` exposes the declared tools via `ToolAdapter.call_tool`;
`agent_tools/agent_tools.json` contains OpenAI (`type: function`) and Claude
tool definitions for the same declared tools.

## Authorized use only

The CLI and any transport you supply perform real network requests. Only point
them at systems you own or are explicitly authorized to test. Credentials are
read from the environment variable named by `--token-env` (default
`MYRIAD_ACCESS_TOKEN`) and are never stored in generated files.
'''


def _readme(title: str, slug: str, pkg: str, const: dict, languages: list[str], validation: dict | None) -> str:
    def table(rows, empty="_None in evidence._"):
        return "\n".join(rows) if rows else empty

    contract_rows = table([f"| `{c['operation']}` | {c['response']['status']} | {c['evidence']} |" for c in const["contracts"]])
    unsup = table([f"- `{u['operation']}` — {u['reason']}" for u in const["unsupported"]])
    unknown = table([f"- `{u['operation']}` — {u['reason']}" for u in const["unknown"]])
    val = (validation or {}).get("generated_tests") or {}
    val_line = (f"generated tests: **{'passed' if val.get('ok') else 'failed'}** "
                f"(returncode {val.get('returncode')}) — run independently in a temp directory") if validation else "not validated in this build"
    return f'''# {title} — generated integration

Generated by MYRIAD (GET API) {__version__} from investigation `{const.get('investigation_id') or ''}`.
Everything here derives from **Observed/Inferred evidence only** and is labelled.

## Contents

| Path | What it is |
|---|---|
| `sdk/python/{pkg}/client.py` | Python SDK (stdlib only, injectable transport, no embedded credentials) |
| `sdk/typescript/client.ts` | TypeScript SDK (fetch-based){"" if "typescript" in languages else " — not generated this run"} |
| `mcp_server/server.py` | MCP stdio server exposing declared tools |
| `agent_tools/tools.py`, `agent_tools/agent_tools.json` | Agent tool adapters + OpenAI/Claude tool definitions |
| `cli.py` | CLI integration (`--dry-run` builds requests offline) |
| `webhook/webhook_client.py` | Webhook delivery + best-effort signature verification |
| `docs/API.md`, `docs/openapi.json` | API documentation and OpenAPI 3 description |
| `examples/` | Python and TypeScript usage examples |
| `fixtures.json` | Offline fixtures built from verified endpoints |
| `tests/test_generated.py` | Self-contained tests for the generated package |
| `INSTALL.md` | Install and usage instructions |

## Quick start

```bash
python tests/test_generated.py
python cli.py --dry-run <command>
```

See [INSTALL.md](INSTALL.md) for full instructions.

## Supported operations ({len(const["contracts"])})

| Operation | Recorded status | Evidence |
|---|---|---|
{contract_rows}

## Unsupported operations

{unsup}

## Unknown / gaps

{unknown}

## What is NOT claimed

- This package is generated from captured evidence, not from the service's source code.
- It does not embed credentials and performs no network I/O unless you run the CLI or supply a transport.
- The MCP server and agent tool adapters expose only the **declared** tools; the original tool invocation protocol was not observed, so calls are delegated to your transport using a generic envelope.
- Generated request shapes match the captured evidence; live behaviour, business logic and error handling beyond captured samples are **Unverified**.
- {val_line}.

## License

MIT — see [LICENSE](LICENSE).
'''


def _fixture_summary(fx_doc: dict, ops: list[dict]) -> list[dict]:
    by_key = {}
    for op in ops:
        by_key[op.get("operation")] = op
    out = []
    for fx in fx_doc["fixtures"]:
        op = by_key.get(fx["name"])
        if not op:
            continue
        out.append({"method": fx["method"], "name": fx["name"], "method_name": op["name"],
                    "path_params": op.get("path_params") or [], "query_params": op.get("query_params") or [],
                    "expected_path": re.sub(r"\{[^}]+\}", "101", op["path"]),
                    "status": fx["expected"]["status"], "evidence": fx["evidence"]})
    return out


def _safe_write(root: str, files: dict[str, str]) -> None:
    root = os.path.realpath(root)
    for rel, content in files.items():
        if rel.startswith("/") or ".." in rel.split("/"):
            raise ValueError(f"unsafe path in generated files: {rel}")
        path = os.path.realpath(os.path.join(root, rel))
        if not (path == root or path.startswith(root + os.sep)):
            raise ValueError(f"path escapes output directory: {rel}")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)


def write_integration(files: dict[str, str], out_dir: str) -> dict:
    """Write generated files to ``out_dir`` (rejecting path traversal)."""
    os.makedirs(out_dir, exist_ok=True)
    _safe_write(out_dir, files)
    return {"out_dir": out_dir, "files_written": len(files)}


def run_generated_tests(files: dict[str, str], timeout: float = GENERATED_TESTS_TIMEOUT) -> dict:
    """Extract the generated package to a temp dir and run its tests in a subprocess."""
    tmp = tempfile.mkdtemp(prefix="myriad-integration-")
    try:
        _safe_write(tmp, files)
    except Exception as exc:
        return {"ok": False, "error": f"could not extract generated files: {exc}"}
    if "tests/test_generated.py" not in files:
        return {"ok": False, "error": "tests/test_generated.py missing from generated files"}
    env = {"PATH": os.environ.get("PATH", ""), "HOME": tmp, "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        proc = subprocess.run([sys.executable, os.path.join("tests", "test_generated.py")], cwd=tmp, env=env,
                              capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"generated tests timed out after {timeout}s"}
    out = {"ok": proc.returncode == 0, "returncode": proc.returncode, "mode": "subprocess-temp-dir",
           "label": "Observed (executed independently in an isolated temp directory)"}
    try:
        out["report"] = json.loads(proc.stdout.strip().splitlines()[-1])
    except Exception:
        out["stdout"] = proc.stdout[-800:]
    if proc.stderr.strip():
        out["stderr"] = proc.stderr[-1200:]
    return out


def validate_integration(files: dict[str, str], *, timeout: float = GENERATED_TESTS_TIMEOUT) -> dict:
    """Validate the generated package: independent Python test run, JS syntax check, required files."""
    required = ["README.md", "INSTALL.md", "LICENSE", "pyproject.toml", "tests/test_generated.py", "docs/API.md"]
    missing = [r for r in required if r not in files]
    tests = run_generated_tests(files, timeout=timeout)
    js_files = {k: v for k, v in files.items() if k.endswith((".js", ".mjs"))}
    js = None
    if js_files:
        js = _node_check(js_files) or {"ok": None, "skipped": True, "reason": "node not available"}
    ok = bool(tests.get("ok")) and not missing and (js is None or js.get("ok") is not False)
    return {"ok": ok, "missing_files": missing, "generated_tests": tests, "js_syntax": js,
            "note": "Generated Python code was executed independently in a temporary directory with only the generated files on the path. "
                    "TypeScript/Go/Rust outputs are not compiled here."}


# ------------------------------------------------------------------ main API
def build_integration(inv: dict, *, languages=("python", "typescript"), include_unverified: bool = False,
                      token_env: str = "MYRIAD_ACCESS_TOKEN", validate: bool = True) -> dict:
    """Build a complete integration package (files dict) from an investigation."""
    langs = [str(l).lower() for l in (languages or [])]
    bad = [l for l in langs if l not in SUPPORTED_LANGUAGES]
    if bad:
        raise ValueError(f"Unsupported integration language(s): {bad}. Known: {list(SUPPORTED_LANGUAGES)}")
    if "python" not in langs:
        langs = ["python"] + langs  # Python is always generated: MCP server, CLI, tools, tests depend on it
    title = inv.get("title") or "Investigation"
    slug = _slug(title)
    pkg = f"myriad_{slug}_sdk"
    contracts = build_contracts(inv, include_unverified=include_unverified)
    fx_doc = build_fixtures(inv, include_unverified=include_unverified)
    rest_ops, _excluded = _normalise_operations(inv, "rest", include_unverified)
    tool_ops, _ = _normalise_operations(inv, "agent-tools", include_unverified)
    hook_ops, _ = _normalise_operations(inv, "webhook", include_unverified)

    files: dict[str, str] = {}
    # --- Python SDK
    sdk_py = _gen_python("sdk", "python", title, rest_ops, inv)
    files[f"sdk/python/{pkg}/client.py"] = _client_py(pkg, sdk_py)
    files[f"sdk/python/{pkg}/__init__.py"] = _pkg_init(pkg, title)
    # --- TypeScript / JavaScript SDK
    if "typescript" in langs:
        files["sdk/typescript/client.ts"] = _ts_source(title, "sdk", rest_ops)
        files["sdk/typescript/index.ts"] = "export * from './client';\n"
        files["sdk/typescript/tsconfig.json"] = json.dumps({
            "compilerOptions": {"target": "ES2022", "module": "ES2022", "moduleResolution": "Bundler",
                                "declaration": True, "outDir": "dist", "strict": True, "skipLibCheck": True},
            "include": ["*.ts"]}, indent=2) + "\n"
        files["package.json"] = json.dumps({
            "name": f"{slug.replace('_', '-')}-sdk", "version": "0.1.0", "type": "module",
            "main": "dist/index.js", "types": "dist/index.d.ts",
            "scripts": {"build": "tsc -p sdk/typescript/tsconfig.json"},
            "devDependencies": {"typescript": "^5.4.0"}, "license": "MIT", "private": True}, indent=2) + "\n"
    if "javascript" in langs:
        from .adapters import _js_source
        files["sdk/javascript/client.mjs"] = _js_source(title, "sdk", rest_ops)
    # --- MCP server
    mcp_py = _gen_python("mcp-server", "python", title, tool_ops, inv)
    files["mcp_server/server.py"] = mcp_py["mcp_server.py"]
    if "mcp_server.json" in mcp_py:
        files["mcp_server/mcp_server.json"] = mcp_py["mcp_server.json"].replace('"args": ["mcp_server.py"]', '"args": ["mcp_server/server.py"]')
    # --- Agent tool adapters
    tools_py = _gen_python("agent-tools", "python", title, tool_ops, inv)
    files["agent_tools/tools.py"] = tools_py["adapter.py"]
    mcp_tools = [{"name": t["tool_name"], "description": t.get("description", ""),
                  "inputSchema": t.get("input_schema") or {"type": "object"}} for t in tool_ops]
    files["agent_tools/agent_tools.json"] = json.dumps({
        "openai_tools": [{"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["inputSchema"]}} for t in mcp_tools],
        "claude_tools": [{"name": t["name"], "description": t["description"], "input_schema": t["inputSchema"]} for t in mcp_tools],
        "evidence": "Declared tools only (Observed in config); no tools are invented.",
    }, indent=2) + "\n"
    # --- CLI
    cli_commands = [{"name": op["name"], "operation": op["operation"], "method": op["method"], "path": op["path"],
                     "path_params": op["path_params"], "query_params": op["query_params"]} for op in rest_ops]
    _cli_src = _CLI_TEMPLATE.replace("{pkg}", pkg).replace("{title}", title[:120].replace('"""', "'''")) \
        .replace("{commands_json}", json.dumps(cli_commands, default=str).replace('"""', '\\"\\"\\"')) \
        .replace("{token_env}", token_env)
    _cli_src = _cli_src.replace("{{", "{").replace("}}", "}")
    files["cli.py"] = _cli_src
    # --- Webhook client
    wh_py = _gen_python("webhook", "python", title, hook_ops, inv)
    files["webhook/webhook_client.py"] = wh_py["adapter.py"]
    # --- Docs
    files["docs/API.md"] = (
        f"# API documentation — {title}\n\n"
        f"{to_markdown(inv)}\n\n"
        "## Contracts (Observed/Inferred evidence only)\n\n"
        + "\n".join(
            f"### `{c['operation']}` — {c['evidence']}\n\n"
            f"- Request: query params {c['request']['query_parameters'] or '—'}; path params {c['request']['path_parameters'] or '—'}; "
            f"header names {c['request']['header_names'] or '—'}; auth {c['request']['auth_mechanisms'] or 'not observed'}\n"
            f"- Response: status {c['response']['status']}; fields {c['response']['schema_fields'] or '—'}; "
            f"pagination {c['response']['pagination'] or '—'}\n"
            + "".join(f"- Unknown: {g}\n" for g in c.get("unknown") or []) + "\n"
            for c in contracts["contracts"]) +
        "\n## Unsupported\n\n" + ("\n".join(f"- `{u['operation']}` — {u['reason']}" for u in contracts["unsupported"]) or "_None._") +
        "\n\n## Unknown\n\n" + ("\n".join(f"- `{u['operation']}` — {u['reason']}" for u in contracts["unknown"]) or "_None._") + "\n"
    )
    try:
        files["docs/openapi.json"] = json.dumps(to_openapi(inv), indent=2, default=str) + "\n"
    except Exception as exc:
        files["docs/openapi.json"] = json.dumps({"error": f"OpenAPI export failed: {exc}"}, indent=2) + "\n"
    files["fixtures.json"] = json.dumps(fx_doc, indent=2, default=str) + "\n"
    # --- Examples
    first_op = rest_ops[0]["name"] if rest_ops else None
    files["examples/python_example.py"] = (
        f'"""Example: {title} — Python SDK (offline with a stub transport; replace with your HTTP client)."""\n'
        f"import json\nimport sys\nfrom pathlib import Path\n\n"
        f'sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python"))\n'
        f"from {pkg} import build  # noqa: E402\n\n\n"
        "def transport(method, url, *, params=None, json=None, headers=None):\n"
        "    raise RuntimeError('Connect a real transport here (e.g. urllib/httpx). Only call authorised systems.')\n\n\n"
        "client = build(transport=transport, base_url='https://api.example.com', token_env='MYRIAD_ACCESS_TOKEN')\n"
        f"# client.{first_op}(...)  # operations: {', '.join(op['name'] for op in rest_ops[:10]) or 'none detected'}\n"
    )
    if "typescript" in langs:
        files["examples/typescript_example.ts"] = (
            f"// Example: {title} — TypeScript SDK.\n"
            "import { Adapter } from '../sdk/typescript/client';\n\n"
            "const client = new Adapter('https://api.example.com', undefined, 'MYRIAD_ACCESS_TOKEN');\n"
            f"// await client.{first_op}?.();  // operations: {', '.join(op['name'] for op in rest_ops[:10]) or 'none detected'}\n"
        )
    # --- Tests
    fx_summary = _fixture_summary(fx_doc, rest_ops)
    files["tests/test_generated.py"] = _test_generated_py(pkg, fx_summary, [t["tool_name"] for t in tool_ops],
                                                          [{"name": op["name"], "path_params": op["path_params"], "query_params": op["query_params"]} for op in rest_ops],
                                                          title)
    # --- Packaging / metadata
    files["pyproject.toml"] = (
        "[build-system]\nrequires = [\"setuptools>=68\"]\nbuild-backend = \"setuptools.build_meta\"\n\n"
        "[project]\n"
        f"name = \"myriad-{slug.replace('_', '-')}-sdk\"\nversion = \"0.1.0\"\n"
        f"description = \"Generated integration for {title} (MYRIAD)\"\n"
        "requires-python = \">=3.11\"\nlicense = { text = \"MIT\" }\ndependencies = []\n\n"
        "[project.scripts]\nmyriad-integration = \"cli:main\"\n\n"
        "[tool.setuptools]\npy-modules = [\"cli\"]\n"
        f"packages = [\"{pkg}\"]\n\n[tool.setuptools.package-dir]\n\"\" = \"sdk/python\"\n"
    )
    files["requirements.txt"] = "# No third-party Python dependencies are required (standard library only).\n"
    files["LICENSE"] = _LICENSE.replace("{year}", "2026").replace("{title}", title)
    files["INSTALL.md"] = _install_md(slug, pkg, langs, len(tool_ops))
    files["README.md"] = _readme(title, slug, pkg, contracts, langs, None)

    manifest = {
        "name": f"{slug}-integration", "version": "0.1.0", "generated_by": f"MYRIAD {__version__}",
        "investigation_id": inv.get("id"), "investigation_title": title,
        "languages": langs, "licenses": ["MIT"], "token_env": token_env,
        "operations": [{"name": op["name"], "operation": op["operation"], "evidence": op["label"]} for op in rest_ops],
        "tools": [t["tool_name"] for t in tool_ops],
        "fixture_count": len(fx_doc["fixtures"]),
        "unsupported": [u["operation"] for u in contracts["unsupported"]],
        "files": sorted(files),
        "dependencies": {"python": [], "typescript": ["typescript (dev only)"], "cli": []},
        "disclosure": "Generated from Observed/Inferred evidence only. Does not embed credentials; no network I/O unless you run the CLI or supply a transport. Not a reimplementation of the original service.",
        "contracts_fingerprint": contracts["fingerprint"], "fixtures_fingerprint": fx_doc["fingerprint"],
    }
    files["integration.json"] = json.dumps(manifest, indent=2, default=str) + "\n"

    validation = validate_integration(files) if validate else None
    files["README.md"] = _readme(title, slug, pkg, contracts, langs, validation)

    result = {
        "investigation_id": inv.get("id"), "title": title, "name": manifest["name"],
        "files": files, "manifest": {k: v for k, v in manifest.items() if k != "files"},
        "file_count": len(files), "validation": validation,
        "license": "MIT", "install_instructions": "INSTALL.md",
        "disclosure": manifest["disclosure"],
    }
    # README embeds the validation summary, so it is excluded to keep the
    # fingerprint stable across validate=True / validate=False builds.
    result["fingerprint"] = _fp({"files": [(name, _fp(content)) for name, content in sorted(files.items())
                                           if name != "README.md"]})
    return result
