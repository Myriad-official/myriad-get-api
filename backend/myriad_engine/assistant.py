"""AI Investigation Assistant (Phase 3) — evidence-grounded by construction.

Deterministic core (works with NO AI provider):
- evidence search across investigations
- question answering from evidence (template-grounded, every claim cites refs)
- experiment suggestions derived from gaps (labelled Hypothesized)
- compare two investigations / implementations (endpoint & tool diffs)
- implementation plans (ordered steps tied to evidence refs)
- incomplete-findings report

Optional LLM: if a provider is configured, the same evidence pack is sent with
strict citation instructions; the deterministic answer is always included as
fallback/grounding so the feature never depends on a paid API.
"""
from __future__ import annotations

import re

from .ai import ai_enabled, explain_investigation


def _all_evidence(investigations: list[dict]) -> list[dict]:
    out = []
    for inv in investigations:
        for ev in inv.get("evidence") or []:
            out.append({**ev, "investigation_id": inv["id"], "investigation_title": inv.get("title")})
        for e in inv.get("endpoints") or []:
            out.append({"id": e.get("id"), "kind": "endpoint", "label": e.get("evidence", "Observed"),
                        "summary": f"{e.get('method')} {e.get('path')} status={e.get('status')} auth={'; '.join(e.get('auth') or []) or 'none'} pagination={'; '.join(e.get('pagination') or []) or 'none'}",
                        "refs": [e.get("url") or e.get("path", "")], "source": e.get("source", ""),
                        "investigation_id": inv["id"], "investigation_title": inv.get("title")})
    return out


def search_evidence(investigations: list[dict], query: str, limit: int = 25) -> dict:
    terms = [t for t in re.findall(r"[a-z0-9_./*-]+", (query or "").lower()) if len(t) > 1]
    scored = []
    for ev in _all_evidence(investigations):
        hay = (ev.get("summary", "") + " " + ev.get("kind", "") + " " + " ".join(ev.get("refs") or []).lower()).lower()
        score = sum(1 for t in terms if t.rstrip("*") in hay)
        if score:
            scored.append((score, ev))
    scored.sort(key=lambda kv: -kv[0])
    return {"query": query, "hits": [ev for _, ev in scored[:limit]],
            "count": len(scored)}


KEYWORD_ANSWERS = [
    (r"auth", "Authentication findings", lambda inv, evs: [e for e in evs if "auth" in (e.get("summary", "") + str(e.get("refs"))).lower()]),
    (r"pagina", "Pagination findings", lambda inv, evs: [e for e in evs if "pagina" in e.get("summary", "").lower()]),
    (r"error|404|fail", "Error findings", lambda inv, evs: [e for e in evs if re.search(r"error|404|status=[45]", e.get("summary", ""), re.I)]),
    (r"tool", "Tool findings", lambda inv, evs: [e for e in evs if e.get("kind") in ("tool", "endpoint") and "TOOL" in e.get("summary", "") or e.get("kind") == "tool"]),
    (r"database|db\b|sql", "Database findings", lambda inv, evs: [e for e in evs if re.search(r"database|db call|sqlalchemy|prisma", e.get("summary", "") + " ".join(e.get("refs") or []), re.I)]),
    (r"endpoint|api\b|route", "Endpoint/route findings", lambda inv, evs: [e for e in evs if e.get("kind") in ("endpoint", "route")]),
    (r"config|env", "Configuration findings", lambda inv, evs: [e for e in evs if e.get("kind") in ("config",) or "config" in e.get("summary", "").lower()]),
    (r"secur|risk|vuln", "Security findings (review flags)", lambda inv, evs: [e for e in evs if re.search(r"secur|hard-coded|tls|cors|shell|debug", e.get("summary", ""), re.I)]),
]


def ask(investigations: list[dict], question: str, investigation_id: str | None = None,
        provider: dict | None = None) -> dict:
    pool = [i for i in investigations if not investigation_id or i["id"] == investigation_id]
    evs = _all_evidence(pool)
    q = (question or "").lower()
    matched_topics = []
    claims = []
    for pat, title, fn in KEYWORD_ANSWERS:
        if re.search(pat, q):
            matched_topics.append(title)
            for e in fn(None, evs)[:12]:
                claims.append({"label": e.get("label", "Observed"), "text": e.get("summary", "") + f"  [{e.get('investigation_title', '')}]",
                               "refs": e.get("refs") or [], "evidence_id": e.get("id")})
    if not matched_topics:
        # generic: return top evidence digest
        matched_topics.append("Evidence digest")
        for e in evs[:12]:
            claims.append({"label": e.get("label", "Observed"), "text": e.get("summary", "") + f"  [{e.get('investigation_title', '')}]",
                           "refs": e.get("refs") or [], "evidence_id": e.get("id")})
    answer_lines = [f"Grounded answer ({'; '.join(matched_topics)}) — every claim below cites its evidence:"]
    if claims:
        for c in claims:
            answer_lines.append(f"- [{c['label']}] {c['text']} (refs: {', '.join(str(r) for r in c['refs'][:3]) or 'investigation record'})")
    else:
        answer_lines.append("- No matching evidence exists in the current investigations. Capture more evidence (HAR/OpenAPI/repo/agent config) before concluding anything.")
    result = {
        "question": question,
        "answer": "\n".join(answer_lines),
        "claims": claims,
        "evidence_refs": sorted({r for c in claims for r in c["refs"] if r}),
        "investigations_searched": [i.get("title") for i in pool],
        "ai_provider": {"enabled": ai_enabled(provider)},
    }
    # Optional LLM enrichment over the SAME investigation (never replaces grounding)
    if ai_enabled(provider) and pool:
        try:
            llm = explain_investigation(pool[0], provider=provider, question=question)
            if llm.get("enabled"):
                result["ai_provider"] = {"enabled": True, "model": llm.get("model")}
                result["ai_enrichment"] = llm.get("answer")
        except Exception as exc:
            result["ai_provider"] = {"enabled": True, "error": str(exc)[:300]}
    return result


def suggest_experiments(investigation: dict) -> list[dict]:
    """Gap-driven, authorized-only next steps. Labelled Hypothesized suggestions."""
    exps, seen = [], set()

    def add(kind, text, why):
        key = (kind, text)
        if key not in seen:
            seen.add(key)
            exps.append({"kind": kind, "suggestion": text, "why": why, "label": "Hypothesized",
                         "requires": "authorization for the target system"})

    eps = investigation.get("endpoints") or []
    evs = investigation.get("evidence") or []
    code = (investigation.get("artifacts") or {}).get("codebase") or {}
    have_auth = any(e.get("auth") for e in eps) or (code.get("auth_architecture") or {}).get("present")
    have_errors = any(re.search(r"status=[45]", e.get("summary", "")) for e in evs) or any(e.get("status") and int(e["status"]) >= 400 for e in eps)
    have_pagination = any(e.get("pagination") for e in eps)
    if not eps:
        add("capture-evidence", "Capture a HAR (browser devtools/mitmproxy on your own session) or import an OpenAPI spec.",
            "No endpoints discovered yet — conclusions would be unverified.")
    if eps and not any(e.get("resSchema") for e in eps):
        add("capture-bodies", "Re-capture with response bodies enabled, then re-import.",
            "Schemas cannot be inferred without response bodies.")
    if eps and not have_auth:
        add("auth-flow", "Sign in (your own account) and capture the authenticated session to HAR.",
            "No auth mechanism observed; authenticated surface may differ.")
    if eps and not have_errors:
        add("error-paths", "Request one known-invalid id on your authorized staging copy and capture the 4xx body.",
            "Error formats/rate limits are still Unverified.")
    if eps and not have_pagination:
        add("pagination", "Walk the list endpoint to its end on your authorized copy.",
            "Pagination behaviour is Unverified.")
    if code.get("routes"):
        add("route-verification", "For each AST route, send one authorized request and compare with captured behaviour.",
            "AST routes are code-level truth; runtime exposure is Hypothesized until observed.")
    if (code.get("security_signals")):
        add("security-review", f"Manually review {len(code['security_signals'])} flagged file(s) in the Evidence explorer before any active testing.",
            "Pattern flags are Inferred and need human confirmation.")
    arts = investigation.get("artifacts") or {}
    if (arts.get("agent_report") or {}).get("tools"):
        add("agent-tools-list", "Call the agent/MCP server's tools/list on your authorized copy and compare with the config.",
            "Config-declared tools are Observed in config; runtime registry may differ.")
    if not exps:
        add("regression-baseline", "Export this investigation and re-run it after changes to detect drift.",
            "Baseline exists; keep it reproducible.")
    return {"investigation": investigation.get("title"), "suggestions": exps}


def compare(investigations: list[dict], id_a: str, id_b: str) -> dict:
    def eps(inv_id):
        inv = next((i for i in investigations if i["id"] == inv_id), None)
        if not inv:
            raise ValueError(f"Investigation not found: {inv_id}")
        return inv, {(e.get("method"), e.get("path")): e for e in inv.get("endpoints") or []}

    a, ea = eps(id_a)
    b, eb = eps(id_b)
    only_a = sorted(f"{m} {p}" for m, p in ea.keys() - eb.keys())
    only_b = sorted(f"{m} {p}" for m, p in eb.keys() - ea.keys())
    common = sorted(f"{m} {p}" for m, p in ea.keys() & eb.keys())
    schema_diffs = []
    for key in ea.keys() & eb.keys():
        if ea[key].get("resSchema") != eb[key].get("resSchema"):
            schema_diffs.append({"endpoint": f"{key[0]} {key[1]}",
                                 "a_schema": ea[key].get("resSchema"), "b_schema": eb[key].get("resSchema"),
                                 "label": "Inferred (from captured bodies)"})
    return {
        "a": a.get("title"), "b": b.get("title"),
        "only_in_a": only_a, "only_in_b": only_b, "common": common,
        "schema_differences": schema_diffs,
        "counts": {"a": len(ea), "b": len(eb)},
        "note": "Endpoint identity is METHOD+normalised path. Differences are Observed where both sides were captured; missing on one side means 'not in that evidence', not 'does not exist'.",
    }


def implementation_plan(investigation: dict) -> dict:
    steps = []
    arts = investigation.get("artifacts") or {}
    code = arts.get("codebase") or {}
    report = arts.get("agent_report") or investigation.get("agent_report") or {}
    eps = investigation.get("endpoints") or []
    if eps:
        steps.append({"step": 1, "action": "Freeze the observed contract: export OpenAPI + HAR from this investigation.",
                      "refs": [f"{len(eps)} endpoints"], "evidence": "Observed"})
    if code.get("routes"):
        steps.append({"step": 2, "action": f"Map {len(code['routes'])} AST routes to handlers; verify each with one authorized request.",
                      "refs": [r["path"] for r in code["routes"][:5]], "evidence": "Observed (AST)"})
    if report.get("tools"):
        steps.append({"step": 3, "action": "Generate tool adapters (Code & Docs → MCP Server JSON) and register them in your MCP client.",
                      "refs": [t["name"] for t in report["tools"][:5]], "evidence": "Observed (config)"})
    if code.get("auth_architecture", {}).get("present"):
        steps.append({"step": 4, "action": "Reproduce the auth architecture (see Evidence → auth findings) using your own credentials store; never hardcode tokens.",
                      "refs": ["auth evidence"], "evidence": "Inferred"})
    steps.append({"step": len(steps) + 1, "action": "Add a regression suite from the Testing Lab and re-run after every change (drift detection).",
                  "refs": [], "evidence": "Hypothesized (process suggestion)"})
    return {"investigation": investigation.get("title"), "plan": steps}


def incomplete_findings(investigation: dict) -> dict:
    gaps = []
    eps = investigation.get("endpoints") or []
    if not eps:
        gaps.append({"gap": "No endpoints/tools discovered", "label": "Unverified",
                     "next": "Capture HAR/OpenAPI/agent config evidence."})
    no_schema = [e for e in eps if not e.get("resSchema")]
    if no_schema:
        gaps.append({"gap": f"{len(no_schema)} endpoint(s) without an inferred response schema",
                     "label": "Hypothesized", "next": "Re-capture bodies; see suggested experiments."})
    no_auth = [e for e in eps if not e.get("auth")]
    if eps and not any(e.get("auth") for e in eps):
        gaps.append({"gap": "No authentication mechanism observed on any endpoint", "label": "Unverified",
                     "next": "Capture an authenticated session (your account)."})
        if no_auth:
            pass
    evs = investigation.get("evidence") or []
    unver = [e for e in evs if e.get("label") == "Unverified"]
    hyp = [e for e in evs if e.get("label") == "Hypothesized"]
    if unver:
        gaps.append({"gap": f"{len(unver)} unverified evidence item(s)", "label": "Unverified", "next": "Confirm or drop them."})
    if hyp:
        gaps.append({"gap": f"{len(hyp)} hypothesized item(s) not yet confirmed", "label": "Hypothesized", "next": "Run the suggested experiments."})
    return {"investigation": investigation.get("title"), "gaps": gaps,
            "coverage": {"endpoints": len(eps), "with_schema": len(eps) - len(no_schema),
                         "evidence_items": len(evs)}}
