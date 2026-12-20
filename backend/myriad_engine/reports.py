"""Professional evidence-linked investigation reports (Phase 4).

build_report(inv, run=None) -> {"markdown": str, "structured": {...}, ...}

Strict labelling discipline: Observed / Inferred / Hypothesized / Unverified.
Every quantitative claim is computed from the investigation's evidence; gaps
are listed as limitations rather than filled with assumptions. Secrets are
redacted before rendering.
"""
from __future__ import annotations

import hashlib
import json
import re

from .behavior import analyze_behavior, relationship_graph
from .engine import redact_text


def _fp(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _md_table(headers, rows):
    if not rows:
        return "_None._"
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    for r in rows:
        out.append("| " + " | ".join(str(x).replace("|", "\\|").replace("\n", " ") for x in r) + " |")
    return "\n".join(out)


def _heading(txt, level=2):
    return "#" * level + " " + txt


def build_report(inv: dict, run: dict | None = None) -> dict:
    inv = inv or {}
    title = inv.get("title") or (run or {}).get("title") or "Investigation"
    target_type = inv.get("target_type") or inv.get("kind") or (run or {}).get("target_type") or "api"
    endpoints = inv.get("endpoints") or []
    evidence = inv.get("evidence") or []
    artifacts = inv.get("artifacts") or {}
    notes = inv.get("notes") or []

    # Support multiagent's expected call shape: build_report(inv, run=run)
    behavior = analyze_behavior(inv) if endpoints else {
        "findings": [], "label_counts": {}, "parameter_variants": [], "shared_parameters": {},
        "state_differences": [], "auth_differences": [], "pagination_patterns": [],
        "error_patterns": [], "response_to_request_chains": []}
    relationships = relationship_graph(inv) if endpoints else {
        "nodes": [], "edges": [], "counts": {"nodes": 0, "edges": 0, "by_relation": {}}}

    label_counts: dict[str, int] = {}
    for e in evidence:
        label_counts[e.get("label", "Unverified")] = label_counts.get(e.get("label", "Unverified"), 0) + 1
    for e in endpoints:
        lab = e.get("evidence", "Unverified")
        label_counts.setdefault(lab, 0)  # endpoints already reflected in evidence usually

    hosts = sorted({e.get("host") for e in endpoints if e.get("host")})
    auth_mechs: dict[str, list[str]] = {}
    pagination: dict[str, list[str]] = {}
    error_eps = []
    for e in endpoints:
        key = f"{e.get('method', '')} {e.get('path', '')}".strip()
        for a in e.get("auth") or []:
            auth_mechs.setdefault(a, []).append(key)
        for p in e.get("pagination") or []:
            pagination.setdefault(p, []).append(key)
        if (e.get("status") or 0) >= 400 or e.get("errorSample"):
            error_eps.append(e)

    codebase = artifacts.get("codebase") or {}
    agent_report = artifacts.get("agent_report") or inv.get("agent_report") or {}
    pages = artifacts.get("pages") or inv.get("pages") or []

    def by_label(label):
        return [e for e in evidence if e.get("label") == label]

    limitations = []
    if not endpoints:
        limitations.append("No endpoints were observed in the supplied evidence. Capture traffic (HAR/mitmproxy), import an OpenAPI spec, or run an authorized website/repository investigation.")
    if endpoints and not any(e.get("resSchema") for e in endpoints):
        limitations.append("No response schemas could be inferred (response bodies were not captured); field-level contracts are unverified.")
    if endpoints and not any(e.get("auth") for e in endpoints):
        limitations.append("No authentication mechanism was observed in the captured requests; this may reflect the capture rather than the system. Auth conclusions are Unverified.")
    if endpoints and not any(e.get("status") for e in endpoints):
        limitations.append("No HTTP statuses were observed; success/failure behaviour is unverified.")
    unverified = by_label("Unverified")
    if unverified:
        limitations.append(f"{len(unverified)} evidence item(s) are Unverified and are listed separately below; they must not be treated as findings.")
    limitations.append("Findings describe the supplied/captured evidence only. Absence of an endpoint in this report means 'not in evidence', not 'does not exist'.")
    limitations.append("No unauthenticated vs authenticated differential testing was performed unless explicitly recorded; state-dependent behaviour requires authorized experiments.")

    reproduction = {
        "steps": [
            "1. Re-import the same source evidence (HAR/OpenAPI/agent config/repo path) with the same MYRIAD version.",
            "2. Confirm endpoint/evidence fingerprints match the values in §12.",
            "3. For live re-verification, use the Testing Lab regression suite against a system you own/are authorized to test; never replay captured credentials (they are redacted).",
        ],
        "endpoint_fingerprint": _fp([(e.get("method"), e.get("path"), e.get("status")) for e in endpoints]),
        "evidence_fingerprint": _fp([(e.get("kind"), e.get("label"), e.get("summary")) for e in evidence]),
        "relationship_fingerprint": relationships.get("fingerprint"),
    }

    deps = []
    dep_src = codebase.get("dependency_graph") or {}
    if isinstance(dep_src, dict):
        for ed in (dep_src.get("edges") or [])[:40]:
            deps.append([str(ed.get("from", "")), str(ed.get("to", "")), str(ed.get("relation", ""))])
    dependency_notes = codebase.get("dependencies") or codebase.get("dependency_files") or []

    artifacts_list = []
    if codebase:
        artifacts_list.append({"type": "codebase_analysis", "summary": f"{len(codebase.get('routes') or [])} AST routes, frameworks: {', '.join(codebase.get('frameworks') or []) or 'none detected'}"})
    if agent_report:
        artifacts_list.append({"type": "agent_analysis", "summary": f"{len(agent_report.get('tools') or [])} declared tool(s)"})
    if pages:
        artifacts_list.append({"type": "website_capture", "summary": f"{len(pages)} page(s) captured"})
    if artifacts.get("operations"):
        artifacts_list.append({"type": "protocol_operations", "summary": f"{len(artifacts['operations'])} operation(s)/event(s)"})
    if run:
        artifacts_list.append({"type": "autonomous_run", "summary": f"Run {run.get('id')} status={run.get('status')}, {sum(1 for t in run.get('tasks', []) if t.get('state') == 'completed')}/{len(run.get('tasks', []))} tasks completed"})

    structured = {
        "title": title,
        "generated_by": "MYRIAD Phase 4 report engine",
        "target_type": target_type,
        "target": inv.get("target") or (run or {}).get("target") or "",
        "status": inv.get("status"),
        "scope": {
            "title": title, "target_type": target_type,
            "target": inv.get("target") or (run or {}).get("target") or "",
            "host(s)": hosts,
            "investigation_id": inv.get("id"),
            "engine_version": inv.get("engine_version"),
            "created": inv.get("created"),
            "authorization": "Operator-attested (owned/authorized systems only); active techniques require explicit per-task approval.",
            "sources": sorted({str(e.get("source")) for e in endpoints if e.get("source")}) or notes[:3],
        },
        "summary": {
            "endpoints": len(endpoints),
            "evidence_items": len(evidence),
            "evidence_by_label": {k: label_counts.get(k, 0) for k in ("Observed", "Inferred", "Hypothesized", "Unverified")},
            "hosts": hosts,
        },
        "findings": {
            "observed": [{"kind": e.get("kind"), "summary": redact_text(str(e.get("summary", ""))), "refs": e.get("refs") or []} for e in by_label("Observed")],
            "inferred": [{"kind": e.get("kind"), "summary": redact_text(str(e.get("summary", ""))), "refs": e.get("refs") or []} for e in by_label("Inferred")],
            "hypothesized": [{"kind": e.get("kind"), "summary": redact_text(str(e.get("summary", ""))), "refs": e.get("refs") or []} for e in by_label("Hypothesized")],
            "unverified": [{"kind": e.get("kind"), "summary": redact_text(str(e.get("summary", ""))), "refs": e.get("refs") or []} for e in by_label("Unverified")],
            "behavioral_findings": behavior["findings"],
        },
        "endpoint_inventory": [
            {"method": e.get("method"), "path": e.get("path"), "host": e.get("host"),
             "status": e.get("status"), "evidence": e.get("evidence"), "source": e.get("source"),
             "auth": e.get("auth") or [], "pagination": e.get("pagination") or [],
             "observations": e.get("count", 1),
             "request_schema": e.get("reqSchema"), "response_schema": e.get("resSchema"),
             "refs": [e.get("url") or e.get("path", "")]}
            for e in endpoints
        ],
        "behavior": {
            "label_counts": behavior["label_counts"],
            "parameter_variants": behavior["parameter_variants"],
            "shared_parameters": behavior["shared_parameters"],
            "state_differences": behavior["state_differences"],
            "auth_differences": behavior["auth_differences"],
            "pagination_patterns": behavior["pagination_patterns"],
            "error_patterns": behavior["error_patterns"],
            "response_to_request_chains": behavior["response_to_request_chains"],
        },
        "relationships": relationships,
        "architecture": {
            "frameworks": codebase.get("frameworks") or [],
            "routes": codebase.get("routes") or [],
            "auth_architecture": codebase.get("auth_architecture") or {},
            "db_relationships": codebase.get("db_relationships") or {},
            "config_keys": codebase.get("config_keys") or [],
            "signals": codebase.get("signals") or {},
        },
        "dependencies": {"edges": deps, "notes": dependency_notes},
        "authentication": {
            "mechanisms": {k: sorted(set(v)) for k, v in sorted(auth_mechs.items())},
            "pagination": {k: sorted(set(v)) for k, v in sorted(pagination.items())},
            "label": "Observed" if auth_mechs else "Unverified",
        },
        "errors": [
            {"endpoint": f"{e.get('method')} {e.get('path')}", "status": e.get("status"),
             "sample": redact_text(str(e.get("errorSample") or ""))[:300], "label": "Observed"}
            for e in error_eps
        ],
        "compatibility": {
            "agent_report": {"tools": agent_report.get("tools") or [], "servers": agent_report.get("servers") or []} if agent_report else {},
            "notes": "Adapters/clients may only be generated from endpoints/tools listed above (declared or observed). See the SDK Reconstruction artefact.",
        },
        "artifacts": artifacts_list,
        "limitations": limitations,
        "reproduction": reproduction,
        "run": ({"id": run.get("id"), "status": run.get("status"),
                 "tasks": [{"kind": t.get("kind"), "state": t.get("state"), "investigator": t.get("investigator")} for t in run.get("tasks", [])],
                 "events": run.get("events") or []} if run else None),
        "notes": [redact_text(str(n)) for n in notes],
    }
    structured["fingerprint"] = _fp({
        "endpoints": [(e.get("method"), e.get("path")) for e in endpoints],
        "evidence": [(e.get("kind"), e.get("label"), e.get("summary")) for e in evidence],
    })

    md: list[str] = []
    md.append(f"# Investigation report — {title}")
    md.append("")
    md.append(f"- **Target type:** {target_type}  ")
    md.append(f"- **Target:** {inv.get('target') or (run or {}).get('target') or '—'}  ")
    md.append(f"- **Status:** {inv.get('status') or '—'}  ")
    md.append(f"- **Investigation ID:** {inv.get('id') or '—'}  ")
    md.append(f"- **Report fingerprint:** `{structured['fingerprint']}`")
    md.append("")
    md.append(_heading("1. Scope & authorization"))
    md.append("MYRIAD investigated only evidence supplied by the operator and, where explicitly authorized and approved, systems the operator owns or is authorized to assess. Secrets are redacted. Active/state-changing techniques require a per-task human approval gate and are never reported as executed unless they were.")
    md.append("")
    md.append(_heading("2. Sources"))
    srcs = structured["scope"]["sources"]
    md.append("\n".join(f"- {redact_text(str(s))}" for s in srcs) if srcs else "- No source metadata recorded.")
    md.append("")
    md.append(_heading("3. Executive summary"))
    md.append(f"{len(endpoints)} endpoint(s) observed across {len(hosts) or 0} host(s); {len(evidence)} evidence item(s) "
              f"(Observed {label_counts.get('Observed', 0)} · Inferred {label_counts.get('Inferred', 0)} · "
              f"Hypothesized {label_counts.get('Hypothesized', 0)} · Unverified {label_counts.get('Unverified', 0)}). "
              f"{len(behavior['findings'])} behavioural finding(s); {relationships['counts']['edges']} relationship edge(s) "
              f"({relationships['counts'].get('inferred', 0)} inferred).")
    md.append("")
    md.append(_heading("4. Observed findings"))
    md.append(_md_table(["Kind", "Summary", "Refs"], [[f["kind"], f["summary"], ", ".join(map(str, f["refs"][:3]))] for f in structured["findings"]["observed"][:60]]))
    md.append("")
    md.append(_heading("5. Inferred findings"))
    md.append(_md_table(["Kind", "Summary", "Refs"], [[f["kind"], f["summary"], ", ".join(map(str, f["refs"][:3]))] for f in structured["findings"]["inferred"][:60]]))
    md.append("")
    md.append(_heading("6. Hypothesized & unverified (not findings)"))
    md.append(_md_table(["Label", "Kind", "Summary"], [[f["kind"] and ("Hypothesized"), f["kind"], f["summary"]] for f in structured["findings"]["hypothesized"][:30]] +
                                                     [["Unverified", f["kind"], f["summary"]] for f in structured["findings"]["unverified"][:30]]))
    md.append("")
    md.append(_heading("7. Endpoint inventory"))
    md.append(_md_table(["Method", "Path", "Status", "Evidence", "Auth", "Observations"],
                        [[e["method"], e["path"], e["status"], e["evidence"], "; ".join(e["auth"]) or "—", e["observations"]] for e in structured["endpoint_inventory"]]))
    md.append("")
    md.append(_heading("8. Behavioural analysis"))
    for f in behavior["findings"]:
        md.append(f"- **[{f['label']}]** ({f['kind']}) {redact_text(f['summary'])}"+(f" _(refs: {', '.join(map(str, f['refs'][:2]))})_" if f["refs"] else ""))
    if behavior["response_to_request_chains"]:
        md.append("")
        md.append("Chained workflows (response → request):")
        for c in behavior["response_to_request_chains"]:
            md.append(f"- `{c['from']}` → `{c['to']}` [{c['label']}]: {redact_text(c['detail'])}")
    if not behavior["findings"]:
        md.append("_No behavioural findings derivable from the available evidence._")
    md.append("")
    md.append(_heading("9. API relationships"))
    rel_rows = [[e["from"].replace("endpoint:", ""), e["to"].replace("endpoint:", ""), e["relation"], e["label"], e.get("detail", "")[:120]] for e in relationships["edges"][:80]]
    md.append(_md_table(["From", "To", "Relation", "Label", "Detail"], rel_rows))
    md.append("")
    md.append(_heading("10. Authentication, pagination & errors"))
    if auth_mechs:
        for mech, eps_ in sorted(auth_mechs.items()):
            md.append(f"- **Auth (Observed):** {mech} — on {', '.join(sorted(set(eps_))[:6])}.")
    else:
        md.append("- **Auth:** none observed in captured evidence (Unverified).")
    for sig, eps_ in sorted(pagination.items()):
        md.append(f"- **Pagination (Observed):** {sig} — on {', '.join(sorted(set(eps_))[:6])}.")
    for er in structured["errors"]:
        md.append(f"- **Error (Observed):** `{er['endpoint']}` → HTTP {er['status']}"+(f" — {er['sample']}" if er["sample"] else ""))
    md.append("")
    md.append(_heading("11. Architecture & dependencies"))
    if codebase:
        md.append(f"- Frameworks (Inferred): {', '.join(codebase.get('frameworks') or []) or 'none detected'}.")
        md.append(f"- Routes (Observed, AST): {len(codebase.get('routes') or [])}.")
        if codebase.get("auth_architecture"):
            md.append(f"- Auth architecture signal: present={codebase['auth_architecture'].get('present')}.")
        if deps:
            md.append(_md_table(["From", "To", "Relation"], deps[:30]))
    elif agent_report:
        md.append(f"- Agent/MCP: {len(agent_report.get('tools') or [])} declared tool(s), {len(agent_report.get('servers') or [])} server(s) (Observed in config).")
    else:
        md.append("_No repository/agent architecture evidence was supplied._")
    md.append("")
    md.append(_heading("12. Compatibility & generated artefacts"))
    for a in artifacts_list:
        md.append(f"- **{a['type']}**: {a['summary']}")
    if not artifacts_list:
        md.append("- None generated. Generate clients/adapters only from the endpoints/tools above.")
    md.append("")
    md.append(_heading("13. Limitations"))
    for lim in limitations:
        md.append(f"- {lim}")
    md.append("")
    md.append(_heading("14. Reproduction"))
    for step in reproduction["steps"]:
        md.append(step)
    md.append(f"- Endpoint fingerprint: `{reproduction['endpoint_fingerprint']}`")
    md.append(f"- Evidence fingerprint: `{reproduction['evidence_fingerprint']}`")
    if reproduction["relationship_fingerprint"]:
        md.append(f"- Relationship fingerprint: `{reproduction['relationship_fingerprint']}`")
    md.append("")
    if run:
        md.append(_heading("Appendix A. Autonomous run"))
        done = sum(1 for t in run.get("tasks", []) if t.get("state") == "completed")
        md.append(f"Run `{run.get('id')}` — status **{run.get('status')}**, {done}/{len(run.get('tasks', []))} tasks completed. "
                  "Tasks are marked completed only with real output refs; approval-gated tasks remain unexecuted until approved.")
        md.append(_md_table(["Kind", "Investigator", "State"],
                            [[t.get("kind"), t.get("investigator"), t.get("state")] for t in run.get("tasks", [])]))
        md.append("")
    if notes:
        md.append(_heading("Appendix B. Investigation notes"))
        for n in notes:
            md.append(f"- {redact_text(str(n))}")
        md.append("")

    markdown = redact_text("\n".join(md))
    return {
        "title": title,
        "markdown": markdown,
        "structured": structured,
        "fingerprint": structured["fingerprint"],
        "counts": {"endpoints": len(endpoints), "evidence": len(evidence),
                   "behavior_findings": len(behavior["findings"]),
                   "relationship_edges": relationships["counts"]["edges"],
                   "by_label": {k: label_counts.get(k, 0) for k in ("Observed", "Inferred", "Hypothesized", "Unverified")}},
    }
