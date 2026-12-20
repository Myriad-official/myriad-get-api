"""Testing Lab (Phase 3): regression suites, schema drift, reproducibility.

- Regression suite: a list of request/response expectations generated from an
  investigation's observed endpoints; executed against a target base URL via
  httpx (authorized only) or serialised for offline runners.
- Schema drift: compare inferred schemas between two investigations (or the
  endpoint diff) — field added/removed/type-changed, labelled Inferred.
- Compatibility comparison: contract diff between two investigations.
- Reproducibility manifest: hashes of endpoint set + schemas so an
  investigation can be re-run and verified identical.
"""
from __future__ import annotations

import hashlib
import json

from .engine import uid


def _fingerprint(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def build_regression_suite(inv: dict, base_url: str = "") -> dict:
    cases = []
    for e in inv.get("endpoints") or []:
        if e.get("method") == "TOOL":
            continue
        cases.append({
            "id": uid(),
            "name": f"{e['method']} {e['path']}",
            "method": e["method"],
            "url": e.get("url") or ((base_url or "").rstrip("/") + e["path"]),
            "expected_status": e.get("status"),
            "expected_schema": e.get("resSchema"),
            "evidence": e.get("evidence", "Observed"),
            "source": e.get("source", ""),
        })
    return {
        "investigation_id": inv.get("id"), "investigation": inv.get("title"),
        "suite_version": "1.0", "cases": cases, "count": len(cases),
        "run_note": "Execute with POST /testing/run (authorized=true) or export this JSON to your CI.",
    }


def run_regression_suite(suite: dict, authorized: bool = False) -> dict:
    if not authorized:
        raise PermissionError("authorized=true is required to execute regression requests against a target.")
    import httpx
    from .engine import infer_schema, try_json

    results = []
    passed = failed = 0
    with httpx.Client(timeout=20, follow_redirects=True) as client:
        for case in suite.get("cases", []):
            try:
                r = client.request(case["method"], case["url"])
                body_json = try_json(r.text)
                schema_now = infer_schema(body_json) if body_json is not None else None
                status_ok = case.get("expected_status") is None or r.status_code == case["expected_status"]
                schema_ok = case.get("expected_schema") is None or schema_now == case["expected_schema"]
                ok = status_ok and schema_ok
                results.append({"name": case["name"], "ok": ok,
                                "expected_status": case.get("expected_status"), "actual_status": r.status_code,
                                "schema_match": schema_ok, "drift": (not schema_ok)})
                passed += 1 if ok else 0
                failed += 0 if ok else 1
            except Exception as exc:
                results.append({"name": case["name"], "ok": False, "error": f"{type(exc).__name__}: {exc}"})
                failed += 1
    return {"passed": passed, "failed": failed, "total": len(results), "results": results,
            "suite_fingerprint": _fingerprint(suite.get("cases", []))}


def _flatten_schema(schema, prefix="") -> dict:
    """Flatten nested schema dict into {path: type} for diffing."""
    out = {}
    if isinstance(schema, dict):
        for k, v in schema.items():
            p = f"{prefix}.{k}" if prefix else k
            if isinstance(v, (dict, list)):
                out.update(_flatten_schema(v, p))
            else:
                out[p] = v
    elif isinstance(schema, list) and schema:
        out.update(_flatten_schema(schema[0], prefix + "[]"))
    elif schema is not None:
        out[prefix or "$"] = schema
    return out


def schema_drift(inv_a: dict, inv_b: dict) -> dict:
    def by_key(inv):
        return {(e.get("method"), e.get("path")): e for e in inv.get("endpoints") or []}

    a, b = by_key(inv_a), by_key(inv_b)
    drifts = []
    for key in sorted(a.keys() & b.keys()):
        fa = _flatten_schema(a[key].get("resSchema"))
        fb = _flatten_schema(b[key].get("resSchema"))
        added = {k: fb[k] for k in fb.keys() - fa.keys()}
        removed = {k: fa[k] for k in fa.keys() - fb.keys()}
        changed = {k: {"was": fa[k], "now": fb[k]} for k in fa.keys() & fb.keys() if fa[k] != fb[k]}
        if added or removed or changed:
            drifts.append({"endpoint": f"{key[0]} {key[1]}", "added": added, "removed": removed,
                           "type_changed": changed, "label": "Inferred (schemas inferred from captured bodies)"})
    return {"a": inv_a.get("title"), "b": inv_b.get("title"), "drift_count": len(drifts),
            "drifts": drifts,
            "endpoint_changes": {
                "added_in_b": sorted(f"{m} {p}" for m, p in b.keys() - a.keys()),
                "removed_in_b": sorted(f"{m} {p}" for m, p in a.keys() - b.keys())}}


def reproducibility_manifest(inv: dict) -> dict:
    body = {
        "investigation_id": inv.get("id"), "title": inv.get("title"),
        "target_type": inv.get("target_type"), "kind": inv.get("kind"),
        "endpoint_set": sorted(f"{e.get('method')} {e.get('path')}" for e in inv.get("endpoints") or []),
        "schemas": {f"{e.get('method')} {e.get('path')}": e.get("resSchema") for e in inv.get("endpoints") or []},
        "evidence_count": len(inv.get("evidence") or []),
        "engine_version_note": "Fingerprints let you verify a re-run produced the same contract.",
    }
    body["endpoint_fingerprint"] = _fingerprint(body["endpoint_set"])
    body["schema_fingerprint"] = _fingerprint(body["schemas"])
    body["manifest_fingerprint"] = _fingerprint({k: v for k, v in body.items() if not k.endswith("fingerprint")})
    return body
