"""Deep repository analysis (Phase 3): AST-first, with a JS/TS tokenizer fallback.

Python: real `ast` module — imports, function/class defs, call graph, route
decorators (FastAPI/Flask/Django-ish), DB calls (SQLAlchemy/prisma/raw SQL),
auth decorators/calls, config loading.
JavaScript/TypeScript (and other text languages): a lightweight tokenizer that
extracts imports, function defs, fetch/axios/XHR calls, Express-style routes,
and config/env usage. Labelled Inferred where token-based.

Output is one JSON-able dict; every item carries file:line refs so the graph,
evidence explorer and assistant can cite it.
"""
from __future__ import annotations

import ast
import os
import re

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".tox", "target"}
PY_EXT = {".py"}
JS_EXT = {".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs"}
MAX_FILE_BYTES = 400_000
MAX_FILES = 1500

ROUTE_DECORATORS = {"get", "post", "put", "patch", "delete", "route", "api_route", "head", "options"}
DB_NAMES = {"session", "db", "conn", "cursor", "engine", "prisma", "execute", "query", "commit", "flush"}
AUTH_NAMES = {"Depends", "require_auth", "login_required", "permission_required", "authenticate", "get_current_user", "jwt", "oauth2"}


def _walk_files(root: str):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            try:
                if os.path.getsize(p) > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            out.append(p)
            if len(out) >= MAX_FILES:
                return out
    return out


def _rel(root, p):
    return os.path.relpath(p, root)


# ---------------- Python AST ----------------

def _py_analyze(text: str, rel: str) -> dict:
    routes, calls, defs, imports, dbs, auths, configs = [], [], [], [], [], [], []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return {"routes": routes, "calls": calls, "defs": defs, "imports": imports,
                "db_calls": dbs, "auth_calls": auths, "config_keys": configs, "parse_error": True}

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defs.append({"name": node.name, "line": node.lineno, "kind": "function"})
            for dec in node.decorator_list:
                # @app.get("/x"), @router.post("/y"), @app.route("/z"), @api_view...
                fn_attr = None
                path_arg = None
                d = dec
                if isinstance(d, ast.Call):
                    if isinstance(d.func, ast.Attribute):
                        fn_attr = d.func.attr
                    elif isinstance(d.func, ast.Name):
                        fn_attr = d.func.id
                    for a in d.args:
                        if isinstance(a, ast.Constant) and isinstance(a.value, str) and a.value.startswith("/"):
                            path_arg = a.value
                            break
                elif isinstance(d, ast.Attribute):
                    fn_attr = d.attr
                if fn_attr and (fn_attr.lower() in ROUTE_DECORATORS or (path_arg and fn_attr.lower() not in ("getattr",))):
                    if path_arg:
                        method = fn_attr.upper() if fn_attr.lower() in ROUTE_DECORATORS and fn_attr.lower() != "route" else "ANY"
                        routes.append({"method": method, "path": path_arg, "handler": node.name,
                                       "file": rel, "line": node.lineno, "framework": "python-decorator"})
        elif isinstance(node, ast.ClassDef):
            defs.append({"name": node.name, "line": node.lineno, "kind": "class"})
        elif isinstance(node, ast.Import):
            for a in node.names:
                imports.append({"module": a.name, "line": node.lineno})
        elif isinstance(node, ast.ImportFrom):
            imports.append({"module": node.module or "", "line": node.lineno})
        elif isinstance(node, ast.Call):
            fname = None
            if isinstance(node.func, ast.Attribute):
                fname = node.func.attr
            elif isinstance(node.func, ast.Name):
                fname = node.func.id
            if fname:
                if fname in DB_NAMES or fname in ("execute", "executemany", "fetchall", "fetchone"):
                    dbs.append({"call": fname, "line": node.lineno})
                if fname in AUTH_NAMES:
                    auths.append({"call": fname, "line": node.lineno})
                calls.append({"callee": fname, "line": node.lineno})
            for kw in node.keywords:
                if kw.arg and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    if kw.arg in ("url", "path", "endpoint") and kw.value.value.startswith("/"):
                        routes.append({"method": "ANY", "path": kw.value.value, "handler": fname or "?",
                                       "file": rel, "line": node.lineno, "framework": "python-call"})
        elif isinstance(node, ast.Subscript):
            try:
                seg = ast.get_source_segment(text, node.value) or ""
            except Exception:
                seg = ""
            if seg in ("os.environ", "environ"):
                try:
                    sl = ast.get_source_segment(text, node.slice)
                    if sl:
                        configs.append({"key": sl.strip("'\""), "line": node.lineno})
                except Exception:
                    pass
        elif isinstance(node, ast.Call):
            pass
    # environ.get("KEY") / os.getenv("KEY")
    for m in re.finditer(r"(?:environ\.get|os\.getenv|getenv)\(\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']", text):
        configs.append({"key": m.group(1), "line": text[:m.start()].count("\n") + 1})
    return {"routes": routes, "calls": calls, "defs": defs, "imports": imports,
            "db_calls": dbs, "auth_calls": auths, "config_keys": configs}


# ---------------- JS/TS tokenizer fallback ----------------

IMPORT_RE = re.compile(r"""(?:import\s+(?:[^'"]+\s+from\s+)?|require\()\s*['"]([^'"]+)['"]""")
ROUTE_RE = re.compile(r"""\b(app|router|server|api)\.(get|post|put|patch|delete|all|use)\s*\(\s*['"`]([^'"`]+)['"`]""")
FETCH_RE = re.compile(r"""\b(fetch|axios(?:\.\w+)?|XMLHttpRequest)\s*\(?\s*['"`]([^'"`]+)['"`]""")
# Full URLs used with fetch-family calls (extension/background contexts etc.)
FETCH_URL_RE = re.compile(r"""\b(?:fetch|axios(?:\.\w+)?)\s*\(\s*['"`](https?://[^'"`]+)['"`]""")
FUNC_RE = re.compile(r"\b(?:async\s+)?function\s+([A-Za-z_$][\w$]*)|\bconst\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>|\bexport\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)")
ENV_RE = re.compile(r"process\.env\.([A-Za-z_][A-Za-z0-9_]*)")
DB_JS_RE = re.compile(r"\b(prisma|sequelize|mongoose|knex|typeorm|drizzle)\b", re.I)
AUTH_JS_RE = re.compile(r"\b(jwt|passport|oauth|auth|session)\b", re.I)


def _js_analyze(text: str, rel: str) -> dict:
    routes, calls, defs, imports, dbs, auths, configs = [], [], [], [], [], [], []
    for m in IMPORT_RE.finditer(text):
        imports.append({"module": m.group(1), "line": text[:m.start()].count("\n") + 1})
    for m in ROUTE_RE.finditer(text):
        method = m.group(2).upper()
        routes.append({"method": "ANY" if method == "ALL" else method, "path": m.group(3),
                       "handler": f"{m.group(1)}.{m.group(2)}", "file": rel,
                       "line": text[:m.start()].count("\n") + 1, "framework": "express-like (tokenizer)"})
    for m in FETCH_RE.finditer(text):
        if m.group(2).startswith("/"):
            routes.append({"method": "ANY", "path": m.group(2), "handler": m.group(1), "file": rel,
                           "line": text[:m.start()].count("\n") + 1, "framework": "client-fetch (tokenizer)"})
    for m in FETCH_URL_RE.finditer(text):
        from urllib.parse import urlparse as _up
        p = _up(m.group(1)).path or m.group(1)
        routes.append({"method": "ANY", "path": p, "handler": "fetch", "file": rel,
                       "line": text[:m.start()].count("\n") + 1, "framework": "client-fetch-url (tokenizer)",
                       "url": m.group(1)})
    for m in FUNC_RE.finditer(text):
        name = next(g for g in m.groups() if g)
        defs.append({"name": name, "line": text[:m.start()].count("\n") + 1, "kind": "function"})
        calls.append({"callee": name, "line": text[:m.start()].count("\n") + 1})
    for m in ENV_RE.finditer(text):
        configs.append({"key": m.group(1), "line": text[:m.start()].count("\n") + 1})
    for m in DB_JS_RE.finditer(text):
        dbs.append({"call": m.group(1), "line": text[:m.start()].count("\n") + 1})
    for m in AUTH_JS_RE.finditer(text):
        auths.append({"call": m.group(1), "line": text[:m.start()].count("\n") + 1})
    return {"routes": routes, "calls": calls, "defs": defs, "imports": imports,
            "db_calls": dbs, "auth_calls": auths, "config_keys": configs, "parse_mode": "tokenizer"}


# ---------------- aggregate ----------------

FRAMEWORK_BY_IMPORT = [
    ("fastapi", "FastAPI"), ("flask", "Flask"), ("django", "Django"), ("express", "Express"),
    ("prisma", "Prisma"), ("sqlalchemy", "SQLAlchemy"), ("pydantic", "Pydantic"),
    ("react", "React"), ("next", "Next.js"), ("vue", "Vue"), ("@angular", "Angular"),
    ("graphql", "GraphQL (client/server)"), ("socket.io", "Socket.IO"), ("ws", "ws (WebSocket)"),
    ("playwright", "Playwright"), ("mitmproxy", "mitmproxy"), ("mcp", "MCP SDK"),
]


def analyze_codebase(root: str) -> dict:
    files = _walk_files(root)
    routes, defs_all, imports_all, db_all, auth_all, config_all = [], [], [], [], [], []
    call_edges, dep_edges = [], []
    frameworks = set()
    parse_errors = 0
    text_files = 0
    def_names: dict[str, list[str]] = {}

    for p in files:
        rel = _rel(root, p)
        ext = os.path.splitext(p)[1].lower()
        if ext not in PY_EXT and ext not in JS_EXT:
            continue
        try:
            text = open(p, encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        text_files += 1
        r = _py_analyze(text, rel) if ext in PY_EXT else _js_analyze(text, rel)
        if r.get("parse_error"):
            parse_errors += 1
        routes += r["routes"]
        defs_all += [{**d, "file": rel} for d in r["defs"]]
        for d in r["defs"]:
            def_names.setdefault(d["name"], []).append(rel)
        for imp in r["imports"]:
            imports_all.append({**imp, "file": rel})
            mod = imp["module"].lower()
            for key, label in FRAMEWORK_BY_IMPORT:
                if key in mod:
                    frameworks.add(label)
            dep_edges.append({"from": rel, "to": imp["module"], "kind": "import", "evidence": "Observed (AST/tokenizer)"})
        db_all += [{**d, "file": rel} for d in r["db_calls"]]
        auth_all += [{**d, "file": rel} for d in r["auth_calls"]]
        config_all += [{**c, "file": rel} for c in r["config_keys"]]
        # call graph edges: caller def -> callee, when callee matches a known def in-repo
        current = None
        for ln in text.splitlines():
            m = re.search(r"(?:def|async def|function)\s+([A-Za-z_][\w$]*)", ln)
            if m:
                current = m.group(1)
        for c in r["calls"]:
            if current and c["callee"] in def_names and c["callee"] != current:
                call_edges.append({"from": current, "to": c["callee"], "file": rel, "line": c.get("line")})

    # route -> handler -> (db/auth) relationships per file
    files_with_db = sorted({d["file"] for d in db_all})
    files_with_auth = sorted({a["file"] for a in auth_all})
    relations = []
    for r in routes:
        rel = {"route": f"{r['method']} {r['path']}", "handler": r["handler"], "file": r["file"],
               "uses_db": r["file"] in files_with_db, "uses_auth": r["file"] in files_with_auth}
        relations.append(rel)

    sensitive = []
    SENS_PATTERNS = [
        (r"\bexec\s*\(|eval\s*\(|pickle\.loads|yaml\.load\(", "dynamic execution / unsafe deserialization"),
        (r"shell\s*=\s*True|os\.system\s*\(", "shell command execution"),
        (r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false", "TLS verification disabled"),
        (r"DEBUG\s*=\s*True|debug\s*[:=]\s*true", "debug mode enabled"),
        (r"(password|secret|api[_-]?key|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]", "possible hard-coded secret (review!)"),
        (r"cors.*allow_origins.*\*|Access-Control-Allow-Origin.*\*", "permissive CORS wildcard"),
    ]
    for p in files:
        if os.path.splitext(p)[1].lower() not in PY_EXT | JS_EXT | {".json", ".yml", ".yaml", ".toml", ".env", ".ini"}:
            continue
        try:
            t = open(p, encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        for pat, label in SENS_PATTERNS:
            for m in re.finditer(pat, t, re.I):
                sensitive.append({"file": _rel(root, p), "line": t[:m.start()].count("\n") + 1,
                                  "finding": label, "label": "Inferred (pattern) — human review required"})
                break

    config_keys = sorted({c["key"] for c in config_all})
    return {
        "root": root, "files_scanned": text_files, "parse_errors": parse_errors,
        "languages_evidence": "Python via ast module; JS/TS via tokenizer (Inferred).",
        "frameworks": sorted(frameworks),
        "functions": len(defs_all),
        "routes": routes[:300],
        "route_relations": relations[:300],
        "call_graph": {"nodes": sorted({d["name"] for d in defs_all})[:300],
                       "edges": call_edges[:400]},
        "dependency_graph": {"nodes": sorted({e["from"] for e in dep_edges} | {e["to"] for e in dep_edges})[:300],
                             "edges": dep_edges[:400]},
        "db_relationships": {"files": files_with_db, "calls_sample": db_all[:60]},
        "auth_architecture": {"files": files_with_auth, "calls_sample": sorted({a["call"] for a in auth_all})[:40],
                              "present": bool(auth_all)},
        "config_keys": config_keys[:120],
        "security_signals": sensitive[:60],
        "signals": {"auth": bool(auth_all), "db": bool(db_all), "routes": bool(routes),
                    "config": bool(config_keys), "security_review_needed": bool(sensitive)},
    }
