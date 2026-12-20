"""Example MYRIAD plugin: deterministic evidence summariser.

Contract: run(context: dict) -> dict. Context is redacted investigation data
passed on stdin by MYRIAD's isolated runner. Stdlib only.
"""
from __future__ import annotations

from collections import Counter


def run(context: dict) -> dict:
    endpoints = context.get("endpoints") or []
    evidence = context.get("evidence") or []
    methods = dict(Counter(e.get("method", "?") for e in endpoints))
    gaps = []
    if endpoints and not any(e.get("resSchema") for e in endpoints):
        gaps.append("No inferred response schemas — re-capture with bodies.")
    if endpoints and not any(e.get("auth") for e in endpoints):
        gaps.append("No authentication observed — capture an authenticated session.")
    labels = Counter(ev.get("label", "?") for ev in evidence)
    return {
        "endpoint_count": len(endpoints),
        "methods": methods,
        "evidence_counts": dict(labels),
        "evidence_gaps": gaps,
        "note": "Produced by example-har-tools plugin (isolated subprocess).",
    }
