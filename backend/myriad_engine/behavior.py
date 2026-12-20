"""Deep behavioral analysis + API relationship discovery (Phase 4).

Everything here is derived *only* from the captured/supplied evidence stored
on an investigation (endpoints with query strings, bodies, headers, statuses,
inferred schemas). Conclusions are labelled:

- Observed  — directly present in the evidence (e.g. a parameter name that
  appears in a captured request).
- Inferred  — deduced from patterns across endpoints (e.g. two endpoints
  sharing a parameter name, or a value in one response reappearing in the
  next request).
- Hypothesized — plausible workflow links that need an authorized experiment
  to confirm.

``relationship_graph`` returns nodes/edges where every edge is
evidence-labelled and carries refs back to the underlying evidence.
"""
from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import parse_qsl, urlparse

from .engine import redact_text, try_json

ID_KEY_RE = re.compile(r"(^id$|_id$|uuid$|guid$)", re.I)
VERSION_RE = re.compile(r"^v\d+$", re.I)
PAGINATION_PARAMS = {"page", "limit", "per_page", "page_size", "offset", "skip",
                     "cursor", "after", "next", "take"}
AUTH_PARAMS = {"api_key", "apikey", "access_token", "token", "auth", "session"}


# ---------------------------------------------------------------- helpers
def _ep_key(ep: dict) -> str:
    return f"{ep.get('method', '')} {ep.get('path', '')}".strip()


def _node_id(ep: dict) -> str:
    return f"endpoint:{_ep_key(ep)}"


def query_params(ep: dict) -> dict[str, str]:
    """Query parameters observed for an endpoint (values redacted)."""
    q = ep.get("query") or ""
    if not q and ep.get("url"):
        q = urlparse(ep["url"]).query or ""
    out = {}
    for k, v in parse_qsl(q, keep_blank_values=True):
        out[k] = redact_text(v)[:120]
    return out


def body_obj(ep: dict, which: str = "reqBody"):
    raw = ep.get(which) or ""
    if isinstance(raw, (dict, list)):
        return raw
    parsed = try_json(str(raw))
    return parsed


def body_keys(ep: dict, which: str = "reqBody") -> list[str]:
    obj = body_obj(ep, which)
    if isinstance(obj, dict):
        return sorted(obj.keys())
    return []


def schema_keys(schema) -> list[str]:
    if isinstance(schema, dict):
        return sorted(schema.keys())
    if isinstance(schema, list) and schema and isinstance(schema[0], dict):
        return sorted(schema[0].keys())
    return []


def _schema_fp(schema) -> str:
    return hashlib.sha256(json.dumps(schema, sort_keys=True, default=str).encode()).hexdigest()[:12]


def _resource_segments(path: str) -> list[str]:
    return [s for s in (path or "").split("/") if s and not (s.startswith("{") and s.endswith("}"))]


def _singular(name: str) -> str:
    n = name.lower()
    if n.endswith("ies") and len(n) > 3:
        return n[:-3] + "y"
    if n.endswith("ses") and len(n) > 3:
        return n[:-2]
    if n.endswith("s") and len(n) > 1:
        return n[:-1]
    return n


def _path_params(path: str) -> list[str]:
    return re.findall(r"\{([^}/]+)\}", path or "")


def _version_of(path: str) -> str | None:
    for seg in (path or "").split("/"):
        if VERSION_RE.match(seg):
            return seg.lower()
    return None


def _strip_version(path: str) -> str:
    parts = [("" if VERSION_RE.match(s) else s) for s in (path or "").split("/")]
    return re.sub(r"/{2,}", "/", "/".join(parts))


def _values_in(obj, depth=0):
    """Scalar values from a parsed JSON body (bounded)."""
    out = []
    if depth > 4:
        return out
    if isinstance(obj, dict):
        for v in obj.values():
            out += _values_in(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj[:10]:
            out += _values_in(v, depth + 1)
    elif isinstance(obj, (str, int, float)) and not isinstance(obj, bool):
        out.append(obj)
    return out


def _response_id_values(ep: dict) -> dict[str, object]:
    """id-like key -> value pairs observed in a response body."""
    out: dict[str, object] = {}
    obj = body_obj(ep, "resBody")

    def walk(o, depth=0):
        if depth > 4:
            return
        if isinstance(o, dict):
            for k, v in o.items():
                if ID_KEY_RE.search(str(k)) and isinstance(v, (str, int)):
                    out[str(k)] = v
                walk(v, depth + 1)
        elif isinstance(o, list):
            for v in o[:5]:
                walk(v, depth + 1)

    walk(obj)
    return out


def _request_value_strings(ep: dict) -> set[str]:
    vals: set[str] = set()
    for v in list(query_params(ep).values()):
        vals.add(str(v))
    for bs in (ep.get("reqBody") or "",):
        obj = body_obj(ep, "reqBody")
        for v in _values_in(obj):
            vals.add(str(v))
    if ep.get("url"):
        vals.add(urlparse(ep["url"]).path)
        for seg in urlparse(ep["url"]).path.split("/"):
            if re.fullmatch(r"\d+|[0-9a-f-]{8,}", seg or "", re.I):
                vals.add(seg)
    return vals


# ---------------------------------------------------------------- comparison
def compare_endpoints(a: dict, b: dict) -> dict:
    """Request/parameter/response comparison of two observed endpoints."""
    qa, qb = query_params(a), query_params(b)
    labels = set()
    if set(qa) != set(qb):
        labels.add("Inferred")
    return {
        "a": _ep_key(a), "b": _ep_key(b),
        "label": "Inferred" if labels else "Observed",
        "same_path": a.get("path") == b.get("path"),
        "same_method": a.get("method") == b.get("method"),
        "query_params": {
            "only_in_a": sorted(set(qa) - set(qb)),
            "only_in_b": sorted(set(qb) - set(qa)),
            "shared": sorted(set(qa) & set(qb)),
        },
        "request_body_keys": {"a": body_keys(a, "reqBody"), "b": body_keys(b, "reqBody")},
        "response_body_keys": {"a": body_keys(a, "resBody"), "b": body_keys(b, "resBody")},
        "response_schema_keys": {"a": schema_keys(a.get("resSchema")), "b": schema_keys(b.get("resSchema"))},
        "status": {"a": a.get("status"), "b": b.get("status")},
        "auth": {"a": a.get("auth") or [], "b": b.get("auth") or []},
        "pagination": {"a": a.get("pagination") or [], "b": b.get("pagination") or []},
        "evidence": {"a": a.get("evidence"), "b": b.get("evidence")},
        "refs": [a.get("url") or a.get("path", ""), b.get("url") or b.get("path", "")],
    }


def analyze_behavior(inv: dict) -> dict:
    """Behavioral analysis across all observed variants of an investigation.

    Groups endpoints that share a path template and compares their observed
    parameters, bodies, auth, pagination, statuses and error behaviour.
    """
    endpoints = inv.get("endpoints") or []
    findings: list[dict] = []

    def add(kind, label, summary, refs, subject=""):
        findings.append({"id": f"beh-{len(findings)+1}", "kind": kind, "label": label,
                         "summary": summary, "refs": [r for r in refs if r], "subject": subject})

    by_path: dict[str, list[dict]] = {}
    for e in endpoints:
        by_path.setdefault(e.get("path", ""), []).append(e)

    parameter_variants, state_differences, auth_differences = [], [], []
    pagination_patterns, error_patterns = [], []

    for path, eps in sorted(by_path.items()):
        if len(eps) < 2:
            # single-observation behaviour still worth recording
            e = eps[0]
            qp = query_params(e)
            if qp:
                parameter_variants.append({"endpoint": _ep_key(e), "params": sorted(qp),
                                           "label": "Observed", "refs": [e.get("url") or path]})
            if (e.get("status") or 0) >= 400 or e.get("errorSample"):
                error_patterns.append({"endpoint_path": path,
                                       "error_statuses": sorted({e.get("status") for e in [e] if e.get("status")}),
                                       "samples": [redact_text(str(e.get("errorSample") or ""))[:200]],
                                       "label": "Observed", "refs": [e.get("url") or path]})
                add("error-pattern", "Observed",
                    f"{path}: error response observed (status {e.get('status')}).",
                    [e.get("url") or path], path)
            continue
        # --- parameter variants ---
        param_sets = [set(query_params(e)) | set(body_keys(e, "reqBody")) for e in eps]
        union = set().union(*param_sets) if param_sets else set()
        inter = set.intersection(*param_sets) if param_sets else set()
        if union:
            parameter_variants.append({
                "endpoint_path": path,
                "observations": len(eps),
                "always_present": sorted(inter),
                "sometimes_present": sorted(union - inter),
                "variants": [{"params": sorted(p), "status": e.get("status"),
                              "auth": e.get("auth") or []} for p, e in zip(param_sets, eps)],
                "label": "Inferred", "refs": [e.get("url") or path for e in eps],
            })
            if union - inter:
                add("parameter-variant", "Inferred",
                    f"{path}: parameters {sorted(union - inter)} appear in some captured requests but not others.",
                    [e.get("url") or path for e in eps], path)
        # --- state differences: status / auth / pagination across variants ---
        statuses = {e.get("status") for e in eps if e.get("status") is not None}
        if len(statuses) > 1:
            state_differences.append({"endpoint_path": path, "field": "status",
                                      "values": sorted(statuses, key=str), "label": "Observed",
                                      "refs": [e.get("url") or path for e in eps]})
            add("state-difference", "Observed",
                f"{path}: same endpoint observed returning differing statuses {sorted(statuses, key=str)} across captured requests.",
                [e.get("url") or path for e in eps], path)
        auth_sets = {tuple(sorted(e.get("auth") or [])) for e in eps}
        if len(auth_sets) > 1:
            auth_differences.append({"endpoint_path": path,
                                     "variants": [list(a) for a in sorted(auth_sets)],
                                     "label": "Observed",
                                     "refs": [e.get("url") or path for e in eps]})
            add("auth-difference", "Observed",
                f"{path}: authentication differs between captured requests ({len(auth_sets)} variant(s)); some requests carried credentials and others did not.",
                [e.get("url") or path for e in eps], path)
        pag_sets = {tuple(sorted(e.get("pagination") or [])) for e in eps}
        if len(pag_sets) > 1:
            diff = {"endpoint_path": path, "variants": [list(p) for p in sorted(pag_sets)],
                    "label": "Observed", "refs": [e.get("url") or path for e in eps]}
            pagination_patterns.append(diff)
            add("pagination-difference", "Observed",
                f"{path}: pagination signals differ between captured requests.",
                [e.get("url") or path for e in eps], path)
        # --- errors ---
        errs = [e for e in eps if (e.get("status") or 0) >= 400 or e.get("errorSample")]
        if errs:
            error_patterns.append({"endpoint_path": path,
                                   "error_statuses": sorted({e.get("status") for e in errs if e.get("status")}),
                                   "samples": [redact_text(str(e.get("errorSample") or ""))[:200] for e in errs[:3]],
                                   "label": "Observed", "refs": [e.get("url") or path for e in errs]})
            add("error-pattern", "Observed",
                f"{path}: error response(s) observed (statuses {sorted({e.get('status') for e in errs if e.get('status')})}).",
                [e.get("url") or path for e in errs], path)

    # --- cross-endpoint parameter / pagination / auth patterns ---
    param_users: dict[str, list[dict]] = {}
    auth_users: dict[str, list[dict]] = {}
    for e in endpoints:
        names = set(query_params(e)) | set(body_keys(e, "reqBody"))
        for n in names:
            param_users.setdefault(n, []).append(e)
        for a in e.get("auth") or []:
            auth_users.setdefault(a, []).append(e)

    shared_params = {k: [_ep_key(e) for e in v] for k, v in sorted(param_users.items()) if len(v) > 1}
    for name, users in shared_params.items():
        kind = "pagination-parameter" if name.lower() in PAGINATION_PARAMS else \
            ("auth-parameter" if name.lower() in AUTH_PARAMS else "shared-parameter")
        add(kind, "Inferred",
            f"Parameter '{name}' is shared by {len(users)} endpoint(s): {', '.join(sorted(set(users))[:6])}.",
            [e.get("url") or e.get("path", "") for e in param_users[name]], name)
    for mech, users in sorted(auth_users.items()):
        add("auth-mechanism", "Observed",
            f"Authentication mechanism observed on {len(users)} endpoint(s): {mech}.",
            [e.get("url") or e.get("path", "") for e in users], mech)
    for e in endpoints:
        if e.get("pagination"):
            add("pagination", "Observed",
                f"{_ep_key(e)}: pagination observed ({'; '.join(e['pagination'])}).",
                [e.get("url") or e.get("path", "")], _ep_key(e))
        if e.get("graphql"):
            add("graphql", "Observed", f"{_ep_key(e)}: GraphQL request body observed.",
                [e.get("url") or e.get("path", "")], _ep_key(e))

    # --- response -> request chains (stateful workflows) ---
    workflows = []
    for a in endpoints:
        ids = _response_id_values(a)
        if not ids:
            continue
        for b in endpoints:
            if b is a:
                continue
            req_vals = _request_value_strings(b)
            hits = {k: v for k, v in ids.items() if str(v) in req_vals}
            if hits:
                workflows.append({
                    "from": _ep_key(a), "to": _ep_key(b), "relation": "response_to_request",
                    "label": "Inferred",
                    "detail": f"Value(s) { {k: redact_text(str(v))[:40] for k, v in hits.items()} } returned by {a.get('method')} {a.get('path')} reappears in the request to {b.get('method')} {b.get('path')} — suggests a chained workflow.",
                    "refs": [a.get("url") or a.get("path", ""), b.get("url") or b.get("path", "")],
                })
                add("workflow-chain", "Inferred",
                    f"Response of {_ep_key(a)} feeds request of {_ep_key(b)} via {sorted(hits)} (chained workflow).",
                    [a.get("url") or a.get("path", ""), b.get("url") or b.get("path", "")], _ep_key(b))

    label_counts: dict[str, int] = {}
    for f in findings:
        label_counts[f["label"]] = label_counts.get(f["label"], 0) + 1

    return {
        "investigation": inv.get("title"),
        "endpoint_count": len(endpoints),
        "findings": findings,
        "label_counts": label_counts,
        "parameter_variants": parameter_variants,
        "shared_parameters": shared_params,
        "state_differences": state_differences,
        "auth_differences": auth_differences,
        "pagination_patterns": pagination_patterns,
        "error_patterns": error_patterns,
        "response_to_request_chains": workflows,
        "note": "All findings derive from captured evidence only. Parameter/state variation is Observed where present in requests; cross-endpoint relations are Inferred patterns, not proof of server-side behaviour. Confirm workflows with authorized experiments.",
    }


# ---------------------------------------------------------------- relationships
def relationship_graph(inv: dict) -> dict:
    """API relationship graph from observations.

    Edge relations: shares_parameter, response_to_request, references_resource,
    pagination_chain, auth_dependency, common_schema, version_variant,
    parent_child_path. Every edge carries {relation, label/evidence, refs}.
    """
    endpoints = [e for e in (inv.get("endpoints") or []) if e.get("path") or e.get("method")]
    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def node(ep):
        nid = _node_id(ep)
        if nid not in nodes:
            nodes[nid] = {"id": nid, "kind": "endpoint", "label": _ep_key(ep),
                          "path": ep.get("path", ""), "method": ep.get("method", ""),
                          "host": ep.get("host", ""), "status": ep.get("status"),
                          "evidence": ep.get("evidence", "Observed")}
        return nid

    def edge(a, b, relation, label, refs, detail=""):
        if a == b:
            return
        key = (a, b, relation)
        if any((e["from"], e["to"], e["relation"]) == key for e in edges):
            return
        edges.append({"from": a, "to": b, "relation": relation, "label": label,
                      "evidence": label, "refs": [r for r in refs if r], "detail": detail})

    for e in endpoints:
        node(e)

    # shared parameters (query + body)
    param_users: dict[str, list[dict]] = {}
    for e in endpoints:
        for n in set(query_params(e)) | set(body_keys(e, "reqBody")):
            param_users.setdefault(n, []).append(e)
    for name, users in sorted(param_users.items()):
        uniq = []
        seen = set()
        for u in users:
            if _node_id(u) not in seen:
                seen.add(_node_id(u)); uniq.append(u)
        for i in range(len(uniq)):
            for j in range(i + 1, len(uniq)):
                edge(_node_id(uniq[i]), _node_id(uniq[j]), "shares_parameter", "Inferred",
                     [uniq[i].get("url") or uniq[i].get("path", ""), uniq[j].get("url") or uniq[j].get("path", "")],
                     f"Both requests use parameter '{name}'.")
                if name.lower() in PAGINATION_PARAMS:
                    edge(_node_id(uniq[i]), _node_id(uniq[j]), "pagination_chain", "Inferred",
                         [uniq[i].get("url") or uniq[i].get("path", "")],
                         f"Both use pagination parameter '{name}'.")

    # auth dependencies
    auth_users: dict[str, list[dict]] = {}
    for e in endpoints:
        for a in e.get("auth") or []:
            auth_users.setdefault(a, []).append(e)
    for mech, users in sorted(auth_users.items()):
        uniq, seen = [], set()
        for u in users:
            if _node_id(u) not in seen:
                seen.add(_node_id(u)); uniq.append(u)
        for i in range(len(uniq)):
            for j in range(i + 1, len(uniq)):
                edge(_node_id(uniq[i]), _node_id(uniq[j]), "auth_dependency", "Inferred",
                     [uniq[i].get("url") or uniq[i].get("path", "")],
                     f"Both endpoints show the same auth mechanism: {mech}.")

    # common response schema
    schema_groups: dict[str, list[dict]] = {}
    for e in endpoints:
        if e.get("resSchema") is not None:
            schema_groups.setdefault(_schema_fp(e["resSchema"]), []).append(e)
    for fp, users in sorted(schema_groups.items()):
        uniq, seen = [], set()
        for u in users:
            if _node_id(u) not in seen:
                seen.add(_node_id(u)); uniq.append(u)
        if len(uniq) < 2:
            continue
        for i in range(len(uniq)):
            for j in range(i + 1, len(uniq)):
                edge(_node_id(uniq[i]), _node_id(uniq[j]), "common_schema", "Inferred",
                     [uniq[i].get("url") or uniq[i].get("path", "")],
                     f"Identical inferred response schema (fingerprint {fp}).")

    # parent/child paths + versions
    for a in endpoints:
        for b in endpoints:
            if a is b:
                continue
            pa, pb = a.get("path", ""), b.get("path", "")
            if pb.startswith(pa.rstrip("/") + "/") and "{id}" in pb[len(pa):]:
                edge(_node_id(a), _node_id(b), "parent_child_path", "Inferred",
                     [a.get("url") or pa, b.get("url") or pb],
                     f"{pb} is a child resource path of {pa}.")
            if pa != pb and _strip_version(pa) == _strip_version(pb):
                va, vb = _version_of(pa) or "?", _version_of(pb) or "?"
                edge(_node_id(a), _node_id(b), "version_variant", "Inferred",
                     [a.get("url") or pa, b.get("url") or pb],
                     f"Same path shape in API versions {va} and {vb}; compare behaviour before assuming parity.")

    # response -> request + resource references
    resources = {}
    for e in endpoints:
        segs = _resource_segments(e.get("path", ""))
        if segs:
            resources[e.get("path", "")] = segs[-1]
    for a in endpoints:
        ids = _response_id_values(a)
        a_req_vals = _request_value_strings(a)
        for b in endpoints:
            if b is a:
                continue
            # response value reused in next request
            req_vals = _request_value_strings(b)
            hits = {k: v for k, v in ids.items() if str(v) in req_vals and str(v) not in a_req_vals}
            if hits:
                edge(_node_id(a), _node_id(b), "response_to_request", "Inferred",
                     [a.get("url") or a.get("path", ""), b.get("url") or b.get("path", "")],
                     f"Response value(s) for {sorted(hits)} from {_ep_key(a)} reappear in the request to {_ep_key(b)}.")
            # request parameter referencing another endpoint's resource
            b_segs = _resource_segments(b.get("path", ""))
            if b_segs:
                res = b_segs[-1].lower()
                wanted = {f"{_singular(res)}_id", f"{res}_id", f"{_singular(res)}id"}
                a_params = set(query_params(a)) | set(body_keys(a, "reqBody"))
                ref_params = wanted & {p.lower() for p in a_params}
                pa_params = {p.lower() for p in _path_params(a.get("path", ""))}
                if ref_params and a.get("path") != b.get("path"):
                    edge(_node_id(a), _node_id(b), "references_resource", "Inferred",
                         [a.get("url") or a.get("path", ""), b.get("url") or b.get("path", "")],
                         f"{_ep_key(a)} sends {sorted(ref_params)} referencing the '{res}' resource ({b.get('path')}).")
                # /collection/{id} item endpoints relate to their collection
                if _path_params(a.get("path", "")) and a.get("path", "").rstrip("/").endswith("}"):
                    parent = re.sub(r"/\{[^}]+\}$", "", a.get("path", ""))
                    if parent == b.get("path"):
                        edge(_node_id(a), _node_id(b), "references_resource", "Inferred",
                             [a.get("url") or a.get("path", ""), b.get("url") or b.get("path", "")],
                             f"{a.get('path')} is an item of the {b.get('path')} collection.")

    node_list = list(nodes.values())
    rel_counts: dict[str, int] = {}
    for e in edges:
        rel_counts[e["relation"]] = rel_counts.get(e["relation"], 0) + 1
    fingerprint = hashlib.sha256(json.dumps(
        {"nodes": sorted(n["id"] for n in node_list),
         "edges": sorted((e["from"], e["to"], e["relation"]) for e in edges)},
        default=str).encode()).hexdigest()[:16]
    return {
        "investigation": inv.get("title"),
        "nodes": node_list,
        "edges": edges,
        "counts": {"nodes": len(node_list), "edges": len(edges),
                   "by_relation": rel_counts,
                   "observed": sum(1 for e in edges if e["label"] == "Observed"),
                   "inferred": sum(1 for e in edges if e["label"] == "Inferred")},
        "fingerprint": fingerprint,
        "note": "Relationship edges are pattern-based inferences over captured evidence (shared parameters, reused response values, path structure, schema equality). They describe the observed evidence, not guaranteed server internals.",
    }
