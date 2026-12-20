"""Plugin Marketplace (Phase 5) — local-first, no execution on publish/install.

Layout (root = ``MYRIAD_MARKETPLACE_DIR`` or ``data/marketplace``):

  catalog/<name>/<version>/plugin.json + entrypoint + ... + marketplace.json
  installed/<name>-<version>/plugin.json + entrypoint + ... + installation.json

Guarantees:
- **Publishing copies files only** — nothing from the plugin is imported or run.
- **Installation verifies** manifest validity, entrypoint presence, a SHA-256
  checksum of the catalog files, version compatibility with this MYRIAD build
  (``__version__``), and explicit permission grants. No untrusted code runs.
- **No symlinks / path traversal**: every file must be a regular file that
  resolves inside the plugin directory; names must match the plugin manifest
  rules. Checksums are re-verified before an installed plugin is executed.
- **Execution is only through** ``plugins.run_plugin`` (subprocess isolation,
  timeout, restricted env, redacted context), after integrity + permission
  checks. Without explicit permission grants nothing runs.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import shutil

from . import __version__
from .plugins import ALLOWED_PERMISSIONS, load_plugin, run_plugin, validate_manifest

DEFAULT_ROOT = "data/marketplace"
ALLOWED_SUFFIXES = {".py", ".json", ".md", ".txt", ".toml", ".yaml", ".yml", ".cfg"}
MAX_PLUGIN_BYTES = 2 * 1024 * 1024
MAX_FILES = 200


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def marketplace_root(root: str | None = None) -> str:
    return os.path.abspath(root or os.environ.get("MYRIAD_MARKETPLACE_DIR") or DEFAULT_ROOT)


def _catalog_dir(root: str) -> str:
    return os.path.join(marketplace_root(root), "catalog")


def _installed_dir(root: str) -> str:
    return os.path.join(marketplace_root(root), "installed")


# ------------------------------------------------------------------ versions
def _vt(v: str) -> tuple[int, int, int]:
    m = re.match(r"^\s*(\d+)\.(\d+)\.(\d+)", str(v or ""))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else (0, 0, 0)


def version_satisfies(constraint: str | None, current: str = __version__) -> bool:
    """Evaluate a simple constraint: comma-separated ``>=x.y.z``, ``>``, ``<=``, ``<``, ``==``,
    ``^x.y.z`` (same major), ``~x.y.z`` (same minor) or a bare exact version. Empty = any."""
    if not constraint or not str(constraint).strip():
        return True
    cur = _vt(current)
    for part in str(constraint).split(","):
        part = part.strip()
        if not part:
            continue
        if part.startswith("^"):
            base = _vt(part[1:])
            if not (cur >= base and cur[0] == base[0]):
                return False
        elif part.startswith("~"):
            base = _vt(part[1:])
            if not (cur >= base and cur[:2] == base[:2]):
                return False
        elif part.startswith(">="):
            if not cur >= _vt(part[2:]):
                return False
        elif part.startswith("<="):
            if not cur <= _vt(part[2:]):
                return False
        elif part.startswith(">"):
            if not cur > _vt(part[1:]):
                return False
        elif part.startswith("<"):
            if not cur < _vt(part[1:]):
                return False
        elif part.startswith("=="):
            if not cur == _vt(part[2:]):
                return False
        else:
            if not cur == _vt(part):
                return False
    return True


# ------------------------------------------------------------------ file safety
def _regular_files(plugin_dir: str) -> tuple[list[str], list[str]]:
    """List regular files (relative paths) and any rejected entries (symlinks/unsafe)."""
    plugin_dir = os.path.realpath(plugin_dir)
    files, rejected = [], []
    if not os.path.isdir(plugin_dir):
        return files, ["plugin directory does not exist"]
    total = 0
    for dirpath, dirnames, filenames in os.walk(plugin_dir, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in ("__pycache__", ".git")]
        for d in list(dirnames):
            if os.path.islink(os.path.join(dirpath, d)):
                rejected.append(f"symlink directory rejected: {os.path.relpath(os.path.join(dirpath, d), plugin_dir)}")
                dirnames.remove(d)
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, plugin_dir).replace(os.sep, "/")
            # marketplace metadata files are not part of the plugin content / checksum
            if dirpath == plugin_dir and fn in ("marketplace.json", "installation.json"):
                continue
            if os.path.islink(full):
                rejected.append(f"symlink rejected: {rel}")
                continue
            real = os.path.realpath(full)
            if not (real == plugin_dir or real.startswith(plugin_dir + os.sep)):
                rejected.append(f"path escapes plugin directory: {rel}")
                continue
            if not os.path.isfile(full):
                rejected.append(f"not a regular file: {rel}")
                continue
            ext = os.path.splitext(fn)[1].lower()
            if ext not in ALLOWED_SUFFIXES:
                rejected.append(f"file type not allowed in plugins: {rel}")
                continue
            total += os.path.getsize(full)
            if len(files) >= MAX_FILES:
                rejected.append("too many files")
                break
            files.append(rel)
    if total > MAX_PLUGIN_BYTES:
        rejected.append(f"plugin exceeds size limit ({total} > {MAX_PLUGIN_BYTES} bytes)")
    return sorted(files), rejected


def plugin_checksum(plugin_dir: str) -> str:
    """Deterministic SHA-256 over relative path + content of all (regular, allowed) files."""
    files, _rejected = _regular_files(plugin_dir)
    h = hashlib.sha256()
    base = os.path.realpath(plugin_dir)
    for rel in files:
        full = os.path.join(base, rel)
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        with open(full, "rb") as fh:
            h.update(fh.read())
        h.update(b"\x00")
    return h.hexdigest()


def _copy_plugin_files(src: str, dst: str, files: list[str]) -> None:
    src_real, dst_real = os.path.realpath(src), os.path.realpath(dst)
    os.makedirs(dst_real, exist_ok=True)
    for rel in files:
        s = os.path.realpath(os.path.join(src_real, rel))
        if not (s == src_real or s.startswith(src_real + os.sep)):
            raise ValueError(f"refusing to copy path outside source: {rel}")
        d = os.path.realpath(os.path.join(dst_real, rel))
        if not (d == dst_real or d.startswith(dst_real + os.sep)):
            raise ValueError(f"refusing to write outside destination: {rel}")
        os.makedirs(os.path.dirname(d), exist_ok=True)
        shutil.copyfile(s, d)


# ------------------------------------------------------------------ validation
def validate_plugin_dir(plugin_dir: str) -> dict:
    """Full plugin validation (manifest + entrypoint + file safety + checksum)."""
    errors, warnings, files, rejected = [], [], [], []
    info = None
    try:
        info = load_plugin(plugin_dir)
    except Exception as exc:
        errors.append(f"manifest could not be loaded: {exc}")
    manifest = (info or {}).get("manifest") or {}
    if info is not None:
        v = info.get("validation") or {}
        errors += v.get("errors") or []
        warnings += v.get("warnings") or []
        if not info.get("entrypoint_exists"):
            errors.append("entrypoint file is missing")
    files, rejected = _regular_files(plugin_dir)
    if "plugin.json" not in files:
        errors.append("plugin.json missing or not a regular file")
    errors += rejected
    entry = manifest.get("entrypoint")
    if entry and entry not in files and not info.get("entrypoint_exists"):
        errors.append(f"entrypoint '{entry}' is not an allowed regular file in the plugin directory")
    if not manifest.get("license"):
        warnings.append("license is recommended for marketplace plugins")
    if not manifest.get("author"):
        warnings.append("author is recommended for marketplace plugins")
    return {"ok": not errors, "errors": errors, "warnings": warnings, "manifest": manifest,
            "files": files, "checksum": plugin_checksum(plugin_dir) if files else None,
            "permissions": manifest.get("permissions") or [],
            "allowed_permissions": sorted(ALLOWED_PERMISSIONS),
            "label": "Observed (validated locally; plugin code was NOT executed)"}


# ------------------------------------------------------------------ publish / catalog
def _entry_meta(entry_dir: str) -> dict | None:
    mp = os.path.join(entry_dir, "marketplace.json")
    if not os.path.isfile(mp):
        return None
    try:
        return json.loads(open(mp, encoding="utf-8").read())
    except Exception:
        return None


def publish_plugin(src_dir: str, *, root: str | None = None, author: str = "", license: str = "MIT",
                   tags: list[str] | None = None, myriad_compat: str = ">=2.0.0,<4.0.0") -> dict:
    """Validate a plugin directory and publish a copy into the local catalog (no execution)."""
    v = validate_plugin_dir(src_dir)
    if not v["ok"]:
        return {"ok": False, "error": "plugin validation failed", "validation": v}
    manifest = v["manifest"]
    name, version = manifest["name"], manifest["version"]
    entry_dir = os.path.join(_catalog_dir(root), name, version)
    if os.path.isdir(entry_dir):
        return {"ok": False, "error": f"{name} {version} is already published in the catalog",
                "entry_dir": entry_dir}
    files = [f for f in v["files"] if f != "marketplace.json"]
    meta = {
        "name": name, "version": version, "description": manifest.get("description", ""),
        "author": author or manifest.get("author", ""), "license": license or manifest.get("license", ""),
        "tags": sorted({str(t).lower() for t in (tags or manifest.get("tags") or [])}),
        "targets": manifest.get("targets") or [], "permissions": manifest.get("permissions") or [],
        "inputs": manifest.get("inputs") or [], "outputs": manifest.get("outputs") or [],
        "entrypoint": manifest.get("entrypoint"), "myriad_compat": myriad_compat,
        "checksum": v["checksum"], "files": sorted(files), "size_bytes": sum(
            os.path.getsize(os.path.join(src_dir, f)) for f in files),
        "published_at": _now(), "source": "local-catalog",
        "note": "Published by copying validated files; plugin code is not executed at publish or install time.",
    }
    os.makedirs(entry_dir, exist_ok=True)
    _copy_plugin_files(src_dir, entry_dir, files)
    with open(os.path.join(entry_dir, "marketplace.json"), "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2)
    return {"ok": True, "entry": meta, "entry_dir": entry_dir, "label": "Observed (files copied; nothing executed)"}


def _catalog_entries(root: str | None = None) -> list[dict]:
    cat = _catalog_dir(root)
    out = []
    if not os.path.isdir(cat):
        return out
    for name in sorted(os.listdir(cat)):
        nd = os.path.join(cat, name)
        if not os.path.isdir(nd) or os.path.islink(nd):
            continue
        for ver in sorted(os.listdir(nd), key=_vt, reverse=True):
            vd = os.path.join(nd, ver)
            if not os.path.isdir(vd) or os.path.islink(vd):
                continue
            meta = _entry_meta(vd)
            if not meta:
                continue
            integrity = plugin_checksum(vd) == meta.get("checksum")
            compat = check_compatibility(meta)
            out.append({**meta, "entry_dir": vd, "integrity_ok": integrity,
                        "compatible": compat["compatible"], "compatibility": compat,
                        "valid": bool(meta.get("checksum")) and integrity})
    return out


def check_compatibility(entry: dict, current: str = __version__) -> dict:
    constraint = entry.get("myriad_compat") or (">=" + str(entry.get("min_myriad_version")) if entry.get("min_myriad_version") else "")
    ok = version_satisfies(constraint, current)
    return {"compatible": ok, "constraint": constraint or "any", "current_myriad_version": current,
            "reason": (f"compatible with MYRIAD {current}" if ok else f"requires MYRIAD {constraint}, this build is {current}"),
            "label": "Observed"}


def list_catalog(root: str | None = None) -> dict:
    entries = _catalog_entries(root)
    return {"root": marketplace_root(root), "count": len(entries), "plugins": entries,
            "note": "Local catalog only. Entries with integrity_ok=false were modified after publishing and are refused at install."}


def search_plugins(query: str = "", *, target: str = "", permission: str = "", root: str | None = None,
                   compatible_only: bool = False) -> dict:
    q = (query or "").strip().lower()
    hits = []
    for e in _catalog_entries(root):
        hay = " ".join([e.get("name", ""), e.get("description", ""), " ".join(e.get("tags") or []),
                        e.get("author", "")]).lower()
        if q and q not in hay:
            continue
        if target and target not in (e.get("targets") or []):
            continue
        if permission and permission not in (e.get("permissions") or []):
            continue
        if compatible_only and not e.get("compatible"):
            continue
        hits.append(e)
    return {"query": query, "count": len(hits), "plugins": hits, "note": "Discovery searches the local catalog only."}


def get_entry(name: str, version: str | None = None, root: str | None = None) -> dict | None:
    cat = _catalog_dir(root)
    if version:
        vd = os.path.join(cat, name, version)
        meta = _entry_meta(vd) if os.path.isdir(vd) and not os.path.islink(vd) else None
        if not meta:
            return None
        compat = check_compatibility(meta)
        return {**meta, "entry_dir": vd, "integrity_ok": plugin_checksum(vd) == meta.get("checksum"),
                "compatible": compat["compatible"], "compatibility": compat}
    entries = [e for e in _catalog_entries(root) if e.get("name") == name]
    return entries[0] if entries else None  # already sorted newest version first


# ------------------------------------------------------------------ install / uninstall
def install_plugin(name: str, version: str | None = None, *, allow_permissions: list[str] | None = None,
                   root: str | None = None, force: bool = False) -> dict:
    """Install from the local catalog after verification. Never executes plugin code."""
    entry = get_entry(name, version, root)
    if not entry:
        return {"ok": False, "error": f"plugin '{name}'{(' ' + version) if version else ''} not found in the local catalog"}
    if not entry.get("integrity_ok"):
        return {"ok": False, "error": "checksum mismatch: catalog files were modified after publishing; refusing to install.", "entry": _public(entry)}
    compat = entry.get("compatibility") or check_compatibility(entry)
    if not compat["compatible"]:
        return {"ok": False, "error": compat["reason"], "compatibility": compat, "entry": _public(entry)}
    required = set(entry.get("permissions") or [])
    granted = set(allow_permissions or [])
    missing = sorted(required - granted)
    if missing:
        return {"ok": False, "error": f"plugin requires permissions that were not granted: {missing}. "
                                      f"Re-run install with allow_permissions={sorted(required)} only if you trust this plugin.",
                "missing_permissions": missing, "required_permissions": sorted(required), "entry": _public(entry)}
    unknown = sorted(required - ALLOWED_PERMISSIONS)
    if unknown:
        return {"ok": False, "error": f"plugin requests permissions outside the allowlist: {unknown}"}
    dest = os.path.join(_installed_dir(root), f"{entry['name']}-{entry['version']}")
    if os.path.isdir(dest) and not force:
        return {"ok": False, "error": f"{entry['name']} {entry['version']} is already installed (use force=true to reinstall)",
                "installed_path": dest}
    if os.path.isdir(dest) and force:
        shutil.rmtree(dest)
    files = entry.get("files") or []
    src = entry["entry_dir"]
    try:
        _copy_plugin_files(src, dest, files)
    except Exception as exc:
        return {"ok": False, "error": f"install failed: {exc}"}
    installed_checksum = plugin_checksum(dest)
    if installed_checksum != entry["checksum"]:
        shutil.rmtree(dest, ignore_errors=True)
        return {"ok": False, "error": "checksum mismatch after copy; installation rolled back."}
    record = {"name": entry["name"], "version": entry["version"], "installed_at": _now(),
              "path": dest, "checksum": entry["checksum"], "granted_permissions": sorted(required),
              "source": "local-catalog", "label": "Observed (checksum verified at install)"}
    with open(os.path.join(dest, "installation.json"), "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2)
    return {"ok": True, "installed": record, "entry": _public(entry),
            "note": "Installed but NOT executed. Execution requires explicit permission grants and runs isolated (subprocess)."}


def _public(entry: dict) -> dict:
    return {k: v for k, v in entry.items() if k != "entry_dir"}


def list_installed(root: str | None = None) -> dict:
    inst = _installed_dir(root)
    out = []
    if os.path.isdir(inst):
        for d in sorted(os.listdir(inst)):
            full = os.path.join(inst, d)
            if not os.path.isdir(full) or os.path.islink(full):
                continue
            rec_path = os.path.join(full, "installation.json")
            if not os.path.isfile(rec_path):
                continue
            try:
                rec = json.loads(open(rec_path, encoding="utf-8").read())
            except Exception:
                continue
            chk = plugin_checksum(full)
            man = None
            mp = os.path.join(full, "plugin.json")
            if os.path.isfile(mp):
                try:
                    man = json.loads(open(mp, encoding="utf-8").read())
                except Exception:
                    man = None
            out.append({**rec, "checksum_ok": chk == rec.get("checksum"),
                        "manifest": man,
                        "validation": validate_manifest(man) if isinstance(man, dict) else {"valid": False, "errors": ["missing manifest"], "warnings": []}})
    return {"installed": out, "count": len(out), "note": "checksum_ok=false means files changed after install; execution is refused."}


def uninstall_plugin(name: str, root: str | None = None) -> dict:
    if not re.match(r"^[a-z0-9][a-z0-9._-]{1,63}$", str(name or "")):
        return {"ok": False, "error": "invalid plugin name"}
    inst = os.path.realpath(_installed_dir(root))
    removed = []
    if os.path.isdir(inst):
        for d in sorted(os.listdir(inst)):
            if d == name or d.startswith(name + "-"):
                full = os.path.realpath(os.path.join(inst, d))
                if not full.startswith(inst + os.sep):
                    continue
                if os.path.isdir(full) and not os.path.islink(full):
                    shutil.rmtree(full)
                    removed.append(d)
    return {"ok": bool(removed), "removed": removed,
            **({} if removed else {"error": f"plugin '{name}' is not installed"})}


def plugin_dir_installed(name: str, version: str | None = None, root: str | None = None) -> dict | None:
    inst = _installed_dir(root)
    if not os.path.isdir(inst):
        return None
    for d in sorted(os.listdir(inst), reverse=True):
        if d == name or d.startswith(name + "-"):
            if version and d != f"{name}-{version}":
                continue
            full = os.path.join(inst, d)
            rec_path = os.path.join(full, "installation.json")
            if os.path.isfile(rec_path):
                try:
                    return {"dir": full, "record": json.loads(open(rec_path, encoding="utf-8").read())}
                except Exception:
                    continue
    return None


def run_installed_plugin(name: str, context: dict, *, allow_permissions: list[str] | None = None,
                         version: str | None = None, root: str | None = None, timeout_s: int = 30) -> dict:
    """Run an installed plugin in isolation after re-verifying its checksum and permissions."""
    found = plugin_dir_installed(name, version, root)
    if not found:
        return {"ok": False, "error": f"plugin '{name}' is not installed"}
    d, rec = found["dir"], found["record"]
    if plugin_checksum(d) != rec.get("checksum"):
        return {"ok": False, "error": "integrity check failed: installed files changed since install; refusing to execute."}
    required = set(rec.get("granted_permissions") or [])
    remaining = sorted(required - set(allow_permissions or []))
    if remaining:
        return {"ok": False, "error": f"permissions not granted for this run: {remaining}. Execution refused."}
    out = run_plugin(d, context, timeout_s=timeout_s, allow_permissions=sorted(required))
    out["isolated"] = True
    out["label"] = "Observed (subprocess isolation, timeout, restricted environment)"
    return out
