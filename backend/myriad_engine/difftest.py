"""Differential Testing Engine (Phase 5).

Deterministic, offline-first comparison of contracts, fixtures and generated
behaviour:

- Fixtures: concrete request/response expectations captured from an
  investigation's verified endpoints (redacted; credentials are never replayed).
- Replay: ``replay_fixtures_offline`` runs a fixture set against any callable
  handler (e.g. a generated compatible implementation) with zero network;
  ``replay_fixtures_live`` sends the request shapes to an authorized target.
- Comparison: request, response, schema, error-behaviour, header and auth
  configuration comparisons. Headers are compared by *name* only (values were
  redacted at capture time and are never compared or replayed).
- ``differential_compare`` produces a reproducible per-endpoint report between
  two investigations (or snapshots).

Every result is labelled. "No difference" means "no difference in the supplied
evidence", never a guarantee about live behaviour.
"""
from __future__ import annotations

import hashlib
import json
from urllib.parse import parse_qsl, urlparse

from .engine import infer_schema, try_json
from .testing import _flatten_schema

VERIFIED_LABELS = ("Observed", "Inferred")
HTTP_VERBS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


def _fp(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _ep_key(e: dict) -> str:
    return f"{e.get('method', '')} {e.get('path', '')}".strip()


def _body_obj(value):
    if isinstance(value, (dict, list)):
        return value
    parsed = try_json(str(value or ""))
    return parsed


def concrete_path(ep: dict) -> str:
    """A concrete path for fixture requests: captured URL path if shape matches, else params filled."""
    tmpl = ep.get("path") or "/"
    url = ep.get("url") or ""
    url_path = urlparse(url).path if url.startswith("http") else (url if url.startswith("/") else "")
    t_segs = [s for s in tmpl.split("/") if s]
    u_segs = [s for s in url_path.split("/") if s]
    if u_segs and len(u_segs) == len(t_segs):
        return "/" + "/".join(u_segs)
    out = tmpl
    n = 0
    while "{" in out and "}" in out:
        a, b = out.index("{"), out.index("}")
        n += 1
        out = out[:a] + str(100 + n) + out[b + 1:]
    return out or "/"


def query_params(ep: dict) -> dict[str, str]:
    q = ep.get("query") or ""
    if not q and ep.get("url"):
        q = urlparse(ep["url"]).query or ""
    return dict(parse_qsl(q, keep_blank_values=True))


# ------------------------------------------------------------------ fixtures
def build_fixtures(inv: dict, *, include_unverified: bool = False) -> dict:
    """Build reproducible request/response fixtures from an investigation's endpoints."""
    fixtures, skipped = [], []
    for idx, e in enumerate(inv.get("endpoints") or []):
        method = str(e.get("method") or "GET").upper()
        ev = e.get("evidence", "Unverified")
        if method in ("TOOL", "WS"):
            skipped.append({"operation": _ep_key(e), "reason": "not an HTTP request/response (tool/protocol operation)"})
            continue
        if ev not in VERIFIED_LABELS and not include_unverified:
            skipped.append({"operation": _ep_key(e), "reason": "evidence is not Observed/Inferred (unverified)"})
            continue
        res_body = _body_obj(e.get("resBody"))
        req_body = _body_obj(e.get("reqBody"))
        req_headers = {str(k).lower(): str(v) for k, v in (e.get("reqHeaders") or {}).items()}
        res_headers = {str(k).lower(): str(v) for k, v in (e.get("resHeaders") or {}).items()}
        status = e.get("status")
        fixtures.append({
            "id": f"fx-{idx + 1}",
            "name": _ep_key(e),
            "method": method,
            "path_template": e.get("path") or "/",
            "path": concrete_path(e),
            "query": e.get("query") or "",
            "query_params": query_params(e),
            "request_body": req_body if req_body is not None else (e.get("reqBody") or None),
            "request_body_schema": e.get("reqSchema"),
            "request_header_names": sorted(req_headers.keys()),
            "expected": {
                "status": status,
                "schema": e.get("resSchema"),
                "body": res_body if res_body is not None else (e.get("resBody") or None),
                "body_keys": sorted(res_body.keys()) if isinstance(res_body, dict) else None,
                "header_names": sorted(res_headers.keys()),
            },
            "error": bool(isinstance(status, int) and status >= 400),
            "evidence": ev,
            "label": "Observed" if ev == "Observed" else "Inferred",
            "source": e.get("source", ""),
            "auth": e.get("auth") or [],
            "note": "One observed response snapshot. Replaying a fixture proves contract shape against this snapshot, not full server behaviour.",
        })
    body = {"investigation_id": inv.get("id"), "investigation": inv.get("title"),
            "count": len(fixtures), "fixtures": fixtures, "skipped": skipped}
    body["fingerprint"] = _fp({"fixtures": [(f["method"], f["path_template"], f["expected"]["status"]) for f in fixtures],
                               "skipped": [s["operation"] for s in skipped]})
    body["labels"] = "Fixtures come from Observed/Inferred evidence only (unless include_unverified=true)."
    return body


def _as_status_body(out) -> tuple:
    if isinstance(out, tuple) and len(out) == 2:
        return out[0], out[1]
    if isinstance(out, dict) and "status" in out:
        return out.get("status"), out.get("body")
    raise TypeError("handler must return (status, body) or {'status': ..., 'body': ...}")


def _check_fixture(fx: dict, status, body) -> dict:
    exp = fx.get("expected") or {}
    body_obj = body
    if isinstance(body, str):
        parsed = try_json(body)
        body_obj = parsed if parsed is not None else body
    schema_now = infer_schema(body_obj) if body_obj is not None else None
    exp_schema = exp.get("schema")
    status_match = exp.get("status") is None or status == exp.get("status")
    if exp_schema is None:
        schema_match, schema_checked = None, False
    else:
        schema_match, schema_checked = (schema_now == exp_schema), True
    keys_now = sorted(body_obj.keys()) if isinstance(body_obj, dict) else None
    body_keys_match = exp.get("body_keys") is None or keys_now == exp.get("body_keys")
    ok = bool(status_match and (schema_match is not False) and body_keys_match)
    return {"status_match": bool(status_match), "expected_status": exp.get("status"), "actual_status": status,
            "schema_match": schema_match, "schema_checked": schema_checked,
            "body_keys_match": bool(body_keys_match), "expected_body_keys": exp.get("body_keys"),
            "actual_body_keys": keys_now, "ok": ok}


def replay_fixtures_offline(fixtures: list[dict], handler) -> dict:
    """Replay fixtures against a local handler callable — no network, fully reproducible.

    ``handler(method, path, query=None, body=None, headers=None)`` returns
    ``(status, body)`` or ``{"status": ..., "body": ...}``.
    """
    results = []
    for fx in fixtures:
        rec = {"id": fx.get("id"), "name": fx.get("name"), "evidence": fx.get("evidence")}
        try:
            out = handler(fx["method"], fx["path"], query=fx.get("query") or None,
                          body=fx.get("request_body"), headers={})
            status, body = _as_status_body(out)
            rec.update(_check_fixture(fx, status, body))
        except Exception as exc:
            rec.update({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
        results.append(rec)
    passed = sum(1 for r in results if r.get("ok"))
    return {"mode": "offline", "total": len(results), "passed": passed, "failed": len(results) - passed,
            "ok": passed == len(results) and bool(results), "results": results,
            "fixture_fingerprint": _fp([(f.get("method"), f.get("path_template"), (f.get("expected") or {}).get("status")) for f in fixtures]),
            "note": "Offline fixture replay: no network was used and no credentials were replayed."}


def replay_fixtures_live(fixtures: list[dict], base_url: str, *, authorized: bool = False,
                         client=None, timeout: float = 20.0) -> dict:
    """Replay request shapes against an authorized live target.

    Requires ``authorized=True``. Captured credentials are NEVER replayed (they
    were redacted at capture), so credential-protected fixtures may fail; such
    failures are reported as-is with the auth hint.
    """
    if not authorized:
        raise PermissionError("authorized=true is required to replay fixtures against a live target.")
    if not base_url:
        raise ValueError("base_url is required for live replay.")
    owns_client = client is None
    if owns_client:
        import httpx
        client = httpx.Client(timeout=timeout, follow_redirects=True)
    results = []
    try:
        for fx in fixtures:
            rec = {"id": fx.get("id"), "name": fx.get("name"), "evidence": fx.get("evidence"),
                   "auth_observed": fx.get("auth") or []}
            try:
                url = base_url.rstrip("/") + fx["path"]
                params = fx.get("query_params") or None
                rb = fx.get("request_body")
                kw = {"params": params}
                if isinstance(rb, (dict, list)):
                    kw["json"] = rb
                elif isinstance(rb, str) and rb.strip() and fx["method"] not in ("GET", "HEAD"):
                    kw["content"] = rb
                r = client.request(fx["method"], url, **kw)
                body = r.text
                rec.update(_check_fixture(fx, r.status_code, body))
            except Exception as exc:
                rec.update({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
            results.append(rec)
    finally:
        if owns_client and hasattr(client, "close"):
            client.close()
    passed = sum(1 for r in results if r.get("ok"))
    return {"mode": "live", "authorized": True, "total": len(results), "passed": passed,
            "failed": len(results) - passed, "ok": passed == len(results) and bool(results),
            "results": results,
            "note": "Live replay sends captured request shapes without captured credentials. Differences may come from auth, state or live changes — not proof of incompatibility."}


# ------------------------------------------------------------------ comparisons
def compare_schemas(schema_a, schema_b) -> dict:
    fa, fb = _flatten_schema(schema_a), _flatten_schema(schema_b)
    added = {k: fb[k] for k in sorted(fb.keys() - fa.keys())}
    removed = {k: fa[k] for k in sorted(fa.keys() - fb.keys())}
    changed = {k: {"a": fa[k], "b": fb[k]} for k in sorted(fa.keys() & fb.keys()) if fa[k] != fb[k]}
    both_missing = schema_a is None and schema_b is None
    return {"equal": (not added and not removed and not changed), "both_missing": both_missing,
            "added": added, "removed": removed, "type_changed": changed,
            "label": "Inferred (schemas inferred from captured bodies)"}


def compare_requests(a: dict, b: dict) -> dict:
    diffs = []
    if str(a.get("method", "")).upper() != str(b.get("method", "")).upper():
        diffs.append(f"method: {a.get('method')} vs {b.get('method')}")
    if (a.get("path") or "") != (b.get("path") or ""):
        diffs.append(f"path: {a.get('path')} vs {b.get('path')}")
    pa, pb = query_params(a), query_params(b)
    qa, qb = set(pa), set(pb)
    changed_query = []
    if qa != qb:
        diffs.append(f"query params differ: only_a={sorted(qa - qb)} only_b={sorted(qb - qa)}")
    else:
        changed_query = sorted(k for k in qa if pa[k] != pb[k])
        if changed_query:
            diffs.append(f"query param values differ: {changed_query}")
    sa = _flatten_schema(a.get("reqSchema"))
    sb = _flatten_schema(b.get("reqSchema"))
    if set(sa) != set(sb) or any(sa[k] != sb[k] for k in set(sa) & set(sb)):
        diffs.append("request body schema differs")
    ha = {k.lower() for k in (a.get("reqHeaders") or {})}
    hb = {k.lower() for k in (b.get("reqHeaders") or {})}
    if ha != hb:
        diffs.append(f"request header names differ: only_a={sorted(ha - hb)} only_b={sorted(hb - ha)}")
    return {"equal": not diffs, "differences": diffs, "query_params": {"a": sorted(qa), "b": sorted(qb)},
            "query_value_differences": changed_query,
            "request_schema": compare_schemas(a.get("reqSchema"), b.get("reqSchema")),
            "label": "Observed (supplied evidence)"}


def compare_responses(a: dict, b: dict) -> dict:
    diffs = []
    if a.get("status") != b.get("status"):
        diffs.append(f"status: {a.get('status')} vs {b.get('status')}")
    sc = compare_schemas(a.get("resSchema"), b.get("resSchema"))
    if not sc["equal"]:
        diffs.append("response schema differs")
    return {"equal": not diffs, "differences": diffs, "status": {"a": a.get("status"), "b": b.get("status")},
            "schema": sc, "label": "Observed (supplied evidence)"}


def compare_error_behavior(a: dict, b: dict) -> dict:
    def is_err(e):
        return bool((isinstance(e.get("status"), int) and e["status"] >= 400) or e.get("errorSample"))

    ea, eb = is_err(a), is_err(b)
    diffs = []
    if ea != eb:
        diffs.append(f"error presence differs: a={ea} b={eb}")
    elif ea and eb:
        if a.get("status") != b.get("status"):
            diffs.append(f"error status: {a.get('status')} vs {b.get('status')}")
        ka = sorted(_flatten_schema(a.get("resSchema")).keys())
        kb = sorted(_flatten_schema(b.get("resSchema")).keys())
        if ka != kb:
            diffs.append(f"error body keys differ: {ka} vs {kb}")
    return {"equal": not diffs, "differences": diffs, "error_a": ea, "error_b": eb,
            "status_a": a.get("status"), "status_b": b.get("status"), "label": "Observed (supplied evidence)"}


def compare_headers(a: dict, b: dict) -> dict:
    """Header *name* sets only — header values were redacted and are never compared."""
    def names(e):
        return {"request": sorted({k.lower() for k in (e.get("reqHeaders") or {})}),
                "response": sorted({k.lower() for k in (e.get("resHeaders") or {})})}

    ha, hb = names(a), names(b)
    diffs = []
    for side in ("request", "response"):
        sa, sb = set(ha[side]), set(hb[side])
        if sa != sb:
            diffs.append(f"{side} header names differ: only_a={sorted(sa - sb)} only_b={sorted(sb - sa)}")
    return {"equal": not diffs, "differences": diffs, "headers_a": ha, "headers_b": hb,
            "note": "Header values were redacted at capture and are not compared.",
            "label": "Observed (header names)"}


def compare_auth_config(a: dict, b: dict) -> dict:
    ma, mb = sorted(a.get("auth") or []), sorted(b.get("auth") or [])
    return {"equal": ma == mb, "mechanisms_a": ma, "mechanisms_b": mb,
            "differences": [] if ma == mb else [f"auth mechanisms: {ma} vs {mb}"],
            "label": "Observed (auth mechanism names)"}


def differential_compare(inv_a: dict, inv_b: dict) -> dict:
    """Full differential report between two investigations (six dimensions)."""
    def keymap(inv):
        return {(e.get("method"), e.get("path")): e for e in inv.get("endpoints") or []}

    a, b = keymap(inv_a), keymap(inv_b)
    common = sorted(a.keys() & b.keys())
    endpoints = []
    for k in common:
        ca = {
            "request": compare_requests(a[k], b[k]), "response": compare_responses(a[k], b[k]),
            "schema": compare_responses(a[k], b[k])["schema"],
            "error": compare_error_behavior(a[k], b[k]), "headers": compare_headers(a[k], b[k]),
            "auth": compare_auth_config(a[k], b[k]),
        }
        diffs = {dim: c["differences"] for dim, c in ca.items() if not c["equal"] and c.get("differences")}
        endpoints.append({"endpoint": f"{k[0]} {k[1]}", "dimensions": ca, "differences": diffs,
                          "compatible": not diffs, "label": "Inferred" if diffs else "Observed"})
    summary = {
        "common": len(common), "compatible": sum(1 for e in endpoints if e["compatible"]),
        "incompatible": sum(1 for e in endpoints if not e["compatible"]),
        "added_in_b": sorted(f"{m} {p}" for m, p in b.keys() - a.keys()),
        "removed_in_b": sorted(f"{m} {p}" for m, p in a.keys() - b.keys()),
        "by_dimension": {
            dim: sum(1 for e in endpoints if not e["dimensions"][dim]["equal"])
            for dim in ("request", "response", "schema", "error", "headers", "auth")
        },
    }
    report = {"a": inv_a.get("title"), "b": inv_b.get("title"), "summary": summary, "endpoints": endpoints,
              "labels": "Differences are computed from supplied evidence only; header values are never compared; "
                        "'removed' means 'not in the newer evidence', not proof of removal."}
    report["fingerprint"] = _fp({"a": [(k, a[k].get("status")) for k in sorted(a)], 
                                 "b": [(k, b[k].get("status")) for k in sorted(b)],
                                 "diff": {e["endpoint"]: e["differences"] for e in endpoints}})
    return report
