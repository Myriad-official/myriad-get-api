"""Example MYRIAD marketplace plugin: compatibility evidence summary.

Contract: run(context: dict) -> dict. The context is redacted investigation
data passed as JSON on stdin by MYRIAD's isolated runner (subprocess, timeout,
restricted environment). Stdlib only; no network; no filesystem access beyond
this module. The plugin never claims compatibility — it only counts what the
supplied evidence contains and lists what is missing.
"""
from __future__ import annotations


def run(context: dict) -> dict:
    endpoints = context.get("endpoints") or []
    gaps: list[str] = []
    total = len(endpoints)
    with_schema = sum(1 for e in endpoints if e.get("resSchema"))
    with_req_schema = sum(1 for e in endpoints if e.get("reqSchema"))
    with_auth = sum(1 for e in endpoints if e.get("auth"))
    with_error = sum(1 for e in endpoints if (isinstance(e.get("status"), int) and e.get("status") >= 400) or e.get("errorSample"))
    with_status = sum(1 for e in endpoints if e.get("status") is not None)
    if total == 0:
        gaps.append("No endpoints in the supplied context — nothing to summarise.")
    if total and with_status < total:
        gaps.append(f"{total - with_status} endpoint(s) have no captured response status.")
    if total and with_schema < total:
        gaps.append(f"{total - with_schema} endpoint(s) have no inferred response schema (empty or non-JSON body).")
    if total and with_req_schema == 0:
        gaps.append("No request body schema captured for any endpoint.")
    if total and with_auth == 0:
        gaps.append("No authentication mechanism observed on any endpoint.")
    if total and with_error == 0:
        gaps.append("No error responses captured — error compatibility is unknown.")
    return {
        "total": total,
        "with_response_schema": with_schema,
        "with_request_schema": with_req_schema,
        "with_auth": with_auth,
        "with_error_sample": with_error,
        "schema_coverage": round(with_schema / total, 3) if total else None,
        "gaps": gaps,
        "label": "Inferred (counts derived from supplied evidence; compatibility not scored)",
        "note": "Produced by example-compat-report plugin in an isolated subprocess. Scores are not combined and no compatibility claim is made.",
    }
