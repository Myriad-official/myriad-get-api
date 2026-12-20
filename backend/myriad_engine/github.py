"""GitHub / git repository analysis.

Uses the GitHub REST API for public repos (no token needed for public data;
MYRIAD_GITHUB_TOKEN optional for rate limits) and `git clone` for any git URL.
Analysis is structural: languages, manifests/dependencies, routes, auth,
schemas, and config systems — evidence is labelled like everywhere else.
Never touches private repos without credentials the user provides.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from urllib.parse import urlparse

MANIFESTS = {
    "package.json": "Node/npm", "requirements.txt": "Python/pip", "pyproject.toml": "Python (PEP 621)",
    "Pipfile": "Python/pipenv", "go.mod": "Go modules", "Cargo.toml": "Rust/Cargo",
    "composer.json": "PHP/Composer", "pom.xml": "Java/Maven", "build.gradle": "Java/Gradle",
    "Gemfile": "Ruby/Bundler", "pubspec.yaml": "Dart/Flutter",
}
EXT_LANG = {".py": "Python", ".js": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript",
            ".go": "Go", ".rs": "Rust", ".java": "Java", ".php": "PHP", ".rb": "Ruby",
            ".cs": "C#", ".swift": "Swift", ".kt": "Kotlin", ".sh": "Shell"}
ROUTE_RE = re.compile(r"""['"`](/(?:api|v\d+|graphql|rpc|ws|auth|users?|items?|orders?)[A-Za-z0-9_/\-{}:.]*)['"`]""")
FRAMEWORK_HINTS = [
    (r"fastapi", "FastAPI"), (r"\bflask\b", "Flask"), (r"django", "Django"),
    (r"\bexpress\b", "Express"), (r"\"react\"", "React"), (r"next", "Next.js"),
    (r"\"vue\"", "Vue"), (r"spring-boot", "Spring Boot"), (r"actix|axum", "Rust web framework"),
    (r"fiber|gin-gonic", "Go web framework"), (r"laravel", "Laravel"), (r"\brails\b", "Rails"),
    (r"prisma", "Prisma"), (r"sqlalchemy", "SQLAlchemy"), (r"graphql", "GraphQL"),
    (r"websocket|socket\.io", "Realtime/WebSocket"), (r"openai|anthropic|ollama", "AI SDK"),
    (r"\bmcp\b|modelcontextprotocol", "MCP"), (r"playwright", "Playwright"), (r"mitmproxy", "mitmproxy"),
]


def _parse_github_url(url: str) -> tuple[str, str] | None:
    m = re.search(r"github\.com[/:]([^/]+)/([^/]+?)(?:\.git)?(?:/|$)", url or "")
    return (m.group(1), m.group(2)) if m else None


def analyze_local_path(path: str, max_files: int = 4000) -> dict:
    root = path
    files: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build") and not d.startswith(".")]
        for fn in filenames:
            files.append(os.path.relpath(os.path.join(dirpath, fn), root))
            if len(files) >= max_files:
                break
        if len(files) >= max_files:
            break

    langs: dict[str, int] = {}
    manifests: list[str] = []
    for f in files:
        ext = os.path.splitext(f)[1].lower()
        if ext in EXT_LANG:
            langs[EXT_LANG[ext]] = langs.get(EXT_LANG[ext], 0) + 1
        if os.path.basename(f) in MANIFESTS:
            manifests.append(f)

    deps: list[str] = []
    for rel in manifests:
        full = os.path.join(root, rel)
        base = os.path.basename(rel)
        try:
            text = open(full, encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        if base == "package.json":
            try:
                pkg = json.loads(text)
                deps += list((pkg.get("dependencies") or {}).keys())[:60]
                deps += list((pkg.get("devDependencies") or {}).keys())[:60]
            except Exception:
                pass
        elif base in ("requirements.txt", "Pipfile"):
            deps += [ln.split("==")[0].split(">=")[0].strip() for ln in text.splitlines()
                     if ln.strip() and not ln.startswith("#")][:60]
        elif base == "pyproject.toml":
            deps += re.findall(r'^\s*"?([A-Za-z0-9_.\-]+)\s*(?:[<>=!~"]|$)', text, re.M)[:60]

    frameworks: list[str] = []
    routes: list[str] = []
    hay_parts: list[str] = []
    for rel in files[:600]:
        if os.path.splitext(rel)[1].lower() not in EXT_LANG and os.path.basename(rel) not in MANIFESTS:
            continue
        try:
            txt = open(os.path.join(root, rel), encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        hay_parts.append(txt[:20000])
        for m in ROUTE_RE.finditer(txt):
            routes.append(m.group(1))
        if len(routes) > 200:
            break
    hay = ("\n".join(hay_parts) + "\n" + " ".join(files)).lower()
    for pat, label in FRAMEWORK_HINTS:
        if re.search(pat, hay):
            frameworks.append(label)

    has_auth = bool(re.search(r"authorization|bearer|jwt|oauth|session|api[_-]?key", hay))
    has_openapi = bool(re.search(r"openapi|swagger", hay))
    has_graphql = bool(re.search(r"graphql", hay))
    has_ws = bool(re.search(r"websocket|socket\.io|\bws://", hay))
    has_mcp = bool(re.search(r"\bmcp\b|modelcontextprotocol", hay))

    return {
        "source": path,
        "file_count": len(files),
        "languages": dict(sorted(langs.items(), key=lambda kv: -kv[1])),
        "manifests": [{"file": m, "ecosystem": MANIFESTS[os.path.basename(m)]} for m in manifests],
        "dependencies_sample": sorted(set(deps))[:80],
        "frameworks": frameworks,
        "routes_sample": sorted(set(routes))[:80],
        "signals": {"auth": has_auth, "openapi": has_openapi, "graphql": has_graphql,
                    "websocket": has_ws, "mcp": has_mcp},
        "evidence": "Observed from repository files you supplied/cloned; framework and signal detection is Inferred from text patterns.",
    }


def analyze_github_url(url: str) -> dict:
    """Clone a (public) git/GitHub URL into a temp dir and analyze it."""
    target = url if re.match(r"https?://|git@", url or "") else f"https://github.com/{url.strip('/')}"
    with tempfile.TemporaryDirectory(prefix="myriad-repo-") as td:
        dest = os.path.join(td, "repo")
        proc = subprocess.run(["git", "clone", "--depth", "1", "--quiet", target, dest],
                              capture_output=True, text=True, timeout=180)
        if proc.returncode != 0:
            return {"error": f"git clone failed: {(proc.stderr or '')[:500]}",
                    "hint": "Private repos need credentials you provide yourself (e.g. a credential helper); MYRIAD never asks for or stores GitHub tokens in the database."}
        result = analyze_local_path(dest)
        result["source"] = target
        gh = _parse_github_url(target)
        if gh:
            result["github"] = {"owner": gh[0], "repo": gh[1],
                                 "via": "git clone (depth 1, temporary directory, deleted after analysis)"}
        return result
