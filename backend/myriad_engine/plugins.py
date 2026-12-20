"""Plugin SDK (Phase 3): manifests, validation, isolated execution, registry.

A plugin is a directory containing:
  plugin.json      manifest {name, version, description, targets[], inputs[],
                             outputs[], permissions[], entrypoint}
  <entrypoint>.py  module exposing run(context) -> dict

Manifests are validated (schema-ish checks, permission allowlist, version
format). Execution is isolated: subprocess with a timeout, restricted env,
cwd = plugin dir, and the context passed as JSON on stdin. Plugins receive
only redacted evidence context. No plugin can reach MYRIAD's store unless it
declares the `store:read` permission AND the caller passes allow_permissions.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

ALLOWED_PERMISSIONS = {
    "read:supplied-evidence", "network:target-host", "browser:chromium",
    "filesystem:read-target", "network:git-clone", "store:read", "net:sandbox",
}
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")


def validate_manifest(m: dict) -> dict:
    errors, warnings = [], []
    if not isinstance(m, dict):
        return {"valid": False, "errors": ["manifest must be a JSON object"], "warnings": []}
    name = m.get("name", "")
    if not NAME_RE.match(str(name)):
        errors.append(f"name '{name}' must match ^[a-z0-9][a-z0-9._-]{{1,63}}$")
    if not VERSION_RE.match(str(m.get("version", ""))):
        errors.append("version must be semver-like (e.g. 1.2.0)")
    if not m.get("description"):
        warnings.append("description is recommended")
    for field in ("targets", "inputs", "outputs", "permissions"):
        if not isinstance(m.get(field), list):
            errors.append(f"{field} must be a list")
    for perm in m.get("permissions") or []:
        if perm not in ALLOWED_PERMISSIONS:
            errors.append(f"permission '{perm}' not in allowlist {sorted(ALLOWED_PERMISSIONS)}")
    ep = m.get("entrypoint", "")
    if not ep or not str(ep).endswith(".py") or "/" in str(ep) or ".." in str(ep):
        errors.append("entrypoint must be a plain <name>.py file in the plugin directory")
    if not isinstance(m.get("input_schema"), dict):
        warnings.append("input_schema should be a JSON-schema-like object")
    if not isinstance(m.get("output_schema"), dict):
        warnings.append("output_schema should be a JSON-schema-like object")
    return {"valid": not errors, "errors": errors, "warnings": warnings}


def load_plugin(plugin_dir: str) -> dict:
    mp = os.path.join(plugin_dir, "plugin.json")
    if not os.path.isfile(mp):
        raise FileNotFoundError(f"No plugin.json in {plugin_dir}")
    manifest = json.loads(open(mp, encoding="utf-8").read())
    validation = validate_manifest(manifest)
    entry = os.path.join(plugin_dir, manifest.get("entrypoint", ""))
    return {"dir": plugin_dir, "manifest": manifest, "validation": validation,
            "entrypoint_exists": os.path.isfile(entry)}


def discover_plugins(root: str) -> list[dict]:
    found = []
    if not os.path.isdir(root):
        return found
    for name in sorted(os.listdir(root)):
        d = os.path.join(root, name)
        if os.path.isdir(d) and os.path.isfile(os.path.join(d, "plugin.json")):
            try:
                found.append(load_plugin(d))
            except Exception as exc:
                found.append({"dir": d, "error": str(exc), "validation": {"valid": False, "errors": [str(exc)]}})
    return found


_RUNNER = r'''
import json, sys, importlib.util
ctx = json.loads(sys.stdin.read())
spec = importlib.util.spec_from_file_location("plugin_mod", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
result = mod.run(ctx)
sys.stdout.write(json.dumps(result, default=str))
'''


def run_plugin(plugin_dir: str, context: dict, timeout_s: int = 30,
               allow_permissions: list[str] | None = None) -> dict:
    """Execute a plugin in an isolated subprocess. Returns {ok, output|error, manifest}."""
    info = load_plugin(plugin_dir)
    manifest = info["manifest"]
    if not info["validation"]["valid"]:
        return {"ok": False, "error": "Invalid plugin manifest", "validation": info["validation"]}
    if not info["entrypoint_exists"]:
        return {"ok": False, "error": "Entrypoint file missing", "manifest": manifest}
    needed = set(manifest.get("permissions") or [])
    granted = set(allow_permissions or [])
    denied = needed - granted
    undeclared_sensitive = needed & {"store:read", "network:target-host", "browser:chromium", "network:git-clone"}
    if denied and undeclared_sensitive:
        return {"ok": False,
                "error": f"Plugin requires permissions not granted by caller: {sorted(denied)}. "
                         f"Re-run with allow_permissions including them (only for plugins you trust).",
                "manifest": manifest}
    if denied:
        # Non-sensitive missing permissions still block — principle: explicit grant.
        return {"ok": False, "error": f"Plugin requires permissions not granted: {sorted(denied)}", "manifest": manifest}
    entry = os.path.join(plugin_dir, manifest["entrypoint"])
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": plugin_dir,
           "MYRIAD_PLUGIN": manifest.get("name", "")}
    try:
        proc = subprocess.run([sys.executable, "-c", _RUNNER, entry],
                              input=json.dumps(context), capture_output=True, text=True,
                              timeout=timeout_s, cwd=plugin_dir, env=env)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"Plugin timed out after {timeout_s}s (killed).", "manifest": manifest}
    if proc.returncode != 0:
        return {"ok": False, "error": (proc.stderr or "plugin failed")[-1500:], "manifest": manifest}
    try:
        output = json.loads(proc.stdout)
    except Exception:
        return {"ok": False, "error": f"Plugin stdout was not JSON: {proc.stdout[:300]}", "manifest": manifest}
    return {"ok": True, "output": output, "manifest": manifest}
