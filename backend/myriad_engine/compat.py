"""Behavioral Compatibility Engine (Phase 5).

Deliverables:
- ``build_contracts(inv)``: request/response contracts per operation, state
  dependencies, and explicit ``unsupported`` / ``unknown`` lists. Contracts are
  derived ONLY from Observed/Inferred evidence; unverified endpoints are listed
  as unknown unless ``include_unverified=True``.
- ``generate_compatible_implementation(inv)``: a standalone, stdlib-only Python
  module (``compat_impl.py``) plus a self-contained test (``test_compat_impl.py``)
  and README. It is a **fixture-backed observable-behaviour layer**: it
  reproduces the recorded response snapshot for operations present in the
  evidence and returns HTTP 501 ``{"error": "not_implemented", ...}`` for
  anything else. It is NOT a reimplementation of the original server, and the
  generated README states that plainly.
- ``validate_implementation_against_fixtures(...)``: replays fixtures against a
  generated implementation (in-process, offline), runs the generated test file
  as an independent subprocess, compares a supplied reference implementation
  too, and detects broken implementations.
- ``score_compatibility(inv)``: SEPARATE per-dimension scores (endpoint
  coverage, schema, response, error, workflow, auth config), each split into
  verified / inferred / unsupported / unknown. Scores are never combined:
  ``aggregate`` is always ``None``. A dimension with nothing observable has
  ``score: None`` and a note explaining why.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import uuid

from . import behavior as _beh
from .difftest import (VERIFIED_LABELS, build_fixtures, concrete_path, query_params,
                       replay_fixtures_offline)
from .engine import redact_text
from .testing import _flatten_schema

DISCLAIMER = ("Scores are reported separately per dimension and are never combined into an overall "
              "compatibility claim. 'Verified' = backed by Observed/Inferred evidence and passing fixture "
              "validation; 'inferred' = deduced from evidence patterns; 'unsupported' = not generated; "
              "'unknown' = no evidence.")


def _fp(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _key(e: dict) -> str:
    return f"{e.get('method', '')} {e.get('path', '')}".strip()


def _http_endpoints(inv: dict) -> list[dict]:
    return [e for e in inv.get("endpoints") or [] if str(e.get("method") or "").upper() not in ("TOOL", "WS")]


# ------------------------------------------------------------------ contracts
def build_contracts(inv: dict, *, include_unverified: bool = False) -> dict:
    """Normalised request/response contracts + state dependencies + gaps."""
    workflows_doc = None
    try:
        from .workflows import reconstruct_workflows
        workflows_doc = reconstruct_workflows(inv)
    except Exception:
        workflows_doc = None

    contracts, unsupported, unknown = [], [], []
    for e in inv.get("endpoints") or []:
        key = _key(e)
        method = str(e.get("method") or "GET").upper()
        ev = e.get("evidence", "Unverified")
        if method in ("TOOL", "WS"):
            unsupported.append({"operation": key, "label": "Unsupported",
                                "reason": f"{'Agent tool' if method == 'TOOL' else 'Protocol/WebSocket'} operation: "
                                          "no HTTP request/response contract exists in the evidence; use an adapter "
                                          "for this interface kind instead of the HTTP compatibility layer."})
            continue
        if ev not in VERIFIED_LABELS and not include_unverified:
            unknown.append({"operation": key, "label": "Unknown",
                            "reason": "evidence is not Observed/Inferred and no request/response snapshot exists."})
            continue
        qp = query_params(e)
        req_headers = sorted({str(k).lower() for k in (e.get("reqHeaders") or {})})
        res_headers = sorted({str(k).lower() for k in (e.get("resHeaders") or {})})
        req_schema, res_schema = e.get("reqSchema"), e.get("resSchema")
        status = e.get("status")
        deps = []
        if workflows_doc:
            for w in workflows_doc.get("workflows") or []:
                for i, s in enumerate(w.get("steps") or []):
                    prev = (w["steps"][i - 1].get("endpoint") if i > 0 else None)
                    if s.get("endpoint") == key and prev and prev != key:
                        deps.append({"depends_on": prev, "workflow": w["id"], "kind": w["kind"],
                                     "label": "Inferred"})
                    if s.get("endpoint") == key and w["kind"] == "resource-lifecycle":
                        deps.append({"lifecycle": w["name"], "workflow": w["id"],
                                     "operations": [st.get("endpoint") for st in w["steps"]],
                                     "label": "Inferred"})
                        break
        contract = {
            "operation": key, "method": method, "path_template": e.get("path") or "/",
            "concrete_path": concrete_path(e), "host": e.get("host") or "",
            "evidence": ev, "label": "Observed" if ev == "Observed" else ("Inferred" if ev == "Inferred" else "Unverified"),
            "source": e.get("source", ""),
            "request": {
                "query_parameters": sorted(qp.keys()),
                "query_sample": {k: redact_text(v)[:80] for k, v in qp.items()},
                "path_parameters": _beh._path_params(e.get("path") or ""),
                "header_names": req_headers,
                "body_schema": req_schema,
                "body_keys": _beh.body_keys(e, "reqBody"),
                "body_sample": redact_text(e.get("reqBody") or "")[:1200] or None,
                "auth_mechanisms": e.get("auth") or [],
            },
            "response": {
                "status": status,
                "schema": res_schema,
                "schema_fields": sorted(_flatten_schema(res_schema).keys()),
                "header_names": res_headers,
                "body_keys": _beh.schema_keys(res_schema) if res_schema else (
                    sorted(_flatten_schema(e.get("resBody")).keys()) if _beh.body_obj(e, "resBody") is not None else []),
                "body_sample": redact_text(e.get("resBody") or "")[:1200] or None,
                "pagination": e.get("pagination") or [],
                "error": bool((isinstance(status, int) and status >= 400) or e.get("errorSample")),
            },
            "state_dependencies": deps,
            "behaviour": {"count": e.get("count", 1), "graphql": bool(e.get("graphql")),
                          "pagination": e.get("pagination") or []},
        }
        contracts.append(contract)
        gaps = []
        if status is None:
            gaps.append("no response status captured")
        if req_schema is None and not _beh.body_keys(e, "reqBody"):
            gaps.append("no request body contract (no request body captured or bodyless operation)")
        if res_schema is None:
            gaps.append("no response schema inferred (empty or non-JSON body)")
        if not e.get("auth"):
            gaps.append("no authentication mechanism observed (whether the operation is public is unknown)")
        if gaps:
            contract["unknown"] = gaps
        unknown.extend({"operation": key, "label": "Unknown", "reason": g} for g in gaps
                       if g.startswith("no response status") or g.startswith("no response schema"))

    wf_steps = (workflows_doc or {}).get("test_plan_counts") or {}
    result = {
        "investigation_id": inv.get("id"), "investigation": inv.get("title"),
        "endpoint_count": len(contracts),
        "contracts": contracts,
        "state_dependencies": [d for c in contracts for d in c["state_dependencies"]],
        "workflow_fingerprint": (workflows_doc or {}).get("fingerprint"),
        "workflow_summary": {"count": (workflows_doc or {}).get("count", 0),
                             "kind_counts": (workflows_doc or {}).get("kind_counts", {}),
                             "test_plan": wf_steps},
        "unsupported": unsupported,
        "unknown": unknown,
        "labels": "Contracts come from Observed/Inferred evidence only" + (" (include_unverified=true)." if include_unverified else
                                                                           "; unverified endpoints are listed under unknown."),
        "note": "A contract describes what was observed, not the server's complete behaviour. Anything absent from the evidence is listed in unknown/unsupported and is never assumed.",
    }
    result["fingerprint"] = _fp({"contracts": [(c["operation"], c["evidence"], c["response"]["status"],
                                                c["response"]["schema"], c["request"]["query_parameters"]) for c in contracts],
                                 "unsupported": [u["operation"] for u in unsupported],
                                 "unknown": sorted({u["operation"] for u in unknown})})
    return result


# ------------------------------------------------------------------ generated implementation
_IMPL_TEMPLATE = '''"""Generated compatible implementation — {title}.

WHAT THIS IS
  A fixture-backed observable-behaviour layer generated from an authorised
  investigation's Observed/Inferred evidence. For every operation listed in
  SUPPORTED it returns the recorded response snapshot (status + body). For any
  other request it returns HTTP 501 with {{"error": "not_implemented"}}.

WHAT THIS IS NOT
  It is not a reimplementation of the original server. It does not perform
  business logic, persistence, authentication enforcement or any behaviour that
  was not captured. Full compatibility is NOT claimed: see SUPPORTED,
  UNSUPPORTED and UNKNOWN below and the generated README.

Credentials are never embedded. Stdlib only (json).
"""
import json

TITLE = {title_literal}
INVESTIGATION_ID = {inv_id_literal}
LABEL = "fixture-backed observable-behaviour layer (not a complete reimplementation)"

SUPPORTED = json.loads(r"""{supported_json}""")
UNSUPPORTED = json.loads(r"""{unsupported_json}""")
UNKNOWN = json.loads(r"""{unknown_json}""")
ENDPOINTS = json.loads(r"""{endpoints_json}""")


def _segments(path):
    return [s for s in str(path or "").split("?")[0].split("/") if s]


def _match(template, path):
    """Return (matched, exact) for a path template against a concrete path."""
    t, s = _segments(template), _segments(path)
    if len(t) != len(s):
        return False, False
    exact = True
    for a, b in zip(t, s):
        if a.startswith("{{") and a.endswith("}}"):
            exact = False
        elif a != b:
            return False, False
    return True, exact


class CompatImplementation:
    """handle(method, path, query=None, body=None, headers=None) -> (status, body)."""

    def __init__(self):
        self.calls = []

    def supported_operations(self):
        return [e["operation"] for e in ENDPOINTS]

    def handle(self, method, path, query=None, body=None, headers=None):
        method = str(method or "GET").upper()
        matches = []
        for ep in ENDPOINTS:
            if ep["method"] != method:
                continue
            ok, exact = _match(ep["path_template"], path)
            if ok:
                matches.append((exact, ep))
        self.calls.append({{"method": method, "path": str(path or "")}})
        if not matches:
            return 501, {{"error": "not_implemented", "label": "Unsupported",
                         "message": f"{{method}} {{path}} is not in the evidence-backed operation set; "
                                    "this fixture-backed layer implements only recorded operations."}}
        matches.sort(key=lambda item: not item[0])
        ep = matches[0][1]
        out = ep["response_body"]
        if isinstance(out, str) and out:
            try:
                out = json.loads(out)
            except Exception:
                pass
        elif out is None:
            out = ""
        status = ep["status"] if ep["status"] is not None else 200
        return status, out


def handle(method, path, query=None, body=None, headers=None):
    """Module-level convenience wrapper around a shared instance."""
    return _DEFAULT.handle(method, path, query=query, body=body, headers=headers)


_DEFAULT = CompatImplementation()
'''

_TEST_TEMPLATE = '''"""Generated tests for compat_impl.py (run: python test_compat_impl.py)."""
import json
import sys

import compat_impl

FIXTURES = json.loads(r"""{fixtures_json}""")
UNSUPPORTED = json.loads(r"""{unsupported_json}""")


def main():
    impl = compat_impl.CompatImplementation()
    failures = []
    for fx in FIXTURES:
        status, body = impl.handle(fx["method"], fx["path"], query=fx.get("query") or None,
                                   body=fx.get("request_body"), headers={{}})
        exp = fx["expected"]
        if exp.get("status") is not None and status != exp["status"]:
            failures.append(f"{{fx['name']}}: status {{status}} != expected {{exp['status']}}")
        if exp.get("body_keys") is not None and isinstance(body, dict):
            if sorted(body.keys()) != exp["body_keys"]:
                failures.append(f"{{fx['name']}}: body keys {{sorted(body.keys())}} != expected {{exp['body_keys']}}")
    # Unknown operation must be reported as unsupported, never faked.
    status, body = impl.handle("GET", "/__myriad_unobserved_operation__")
    if status != 501 or not isinstance(body, dict) or body.get("error") != "not_implemented":
        failures.append("unknown operation did not return 501 not_implemented")
    for u in UNSUPPORTED:
        method, _, path = u["operation"].partition(" ")
        if method in ("TOOL", "WS"):
            continue
        st, bd = impl.handle(method, path)
        if st != 501:
            failures.append(f"unsupported operation {{u['operation']}} returned {{st}} instead of 501")
    print(json.dumps({{"total": len(FIXTURES) + 1, "failures": failures, "ok": not failures}}))
    return 0 if not failures else 2


if __name__ == "__main__":
    sys.exit(main())
'''

_README_TEMPLATE = '''# Compatible implementation — {title}

Generated by MYRIAD from investigation `{inv_id}`.

## What this is

`compat_impl.py` is a **fixture-backed observable-behaviour layer** built from
{ep_count} Observed/Inferred operation(s). `CompatImplementation.handle(method,
path, query=None, body=None, headers=None)` returns `(status, body)`:

- recorded operations return the captured response snapshot (status + body);
- any other request returns HTTP `501` with `{{"error": "not_implemented", "label": "Unsupported"}}`.

## What this is NOT

This is **not a complete reimplementation** of the original service. It does not
implement business logic, persistence, side effects or authentication
enforcement, and it does not claim full compatibility. Anything that was not in
the evidence is listed below and returns 501.

## Supported operations ({ep_count})

{supported_md}

## Unsupported ({unsupported_count})

{unsupported_md}

## Unknown / gaps ({unknown_count})

{unknown_md}

## Verify

```bash
python test_compat_impl.py
```

The test checks each recorded fixture and asserts that unknown and unsupported
operations return 501. Credentials are never embedded.
'''


def _md_list(items: list[str], empty: str = "_None listed._") -> str:
    return "\n".join(f"- {i}" for i in items) if items else empty


def generate_compatible_implementation(inv: dict, *, include_unverified: bool = False) -> dict:
    """Generate a standalone fixture-backed compatible implementation + tests + README."""
    contracts = build_contracts(inv, include_unverified=include_unverified)
    fx_doc = build_fixtures(inv, include_unverified=include_unverified)
    fixtures = fx_doc["fixtures"]
    eps_by_key = {_key(e): e for e in _http_endpoints(inv)}
    embedded = []
    for fx in fixtures:
        e = eps_by_key.get(fx["name"]) or {}
        embedded.append({
            "operation": fx["name"], "method": fx["method"], "path_template": fx["path_template"],
            "path": fx["path"], "query": fx["query"], "request_body": fx["request_body"],
            "status": fx["expected"]["status"], "response_body": fx["expected"]["body"],
            "response_schema": fx["expected"]["schema"], "evidence": fx["evidence"],
            "label": fx["label"], "auth": fx["auth"], "header_names": fx["expected"]["header_names"],
            "source": fx["source"], "concrete_url": e.get("url") or "",
        })
    supported = [{"operation": c["operation"], "label": c["label"], "status": c["response"]["status"],
                  "note": "returns the recorded response snapshot; no business logic"} for c in contracts["contracts"]]
    unsupported = contracts["unsupported"]
    unknown = contracts["unknown"]
    title = inv.get("title") or "Investigation"
    impl_src = _IMPL_TEMPLATE.format(
        title=title[:160].replace('"""', "'''"), title_literal=json.dumps(title),
        inv_id_literal=json.dumps(inv.get("id") or ""),
        supported_json=json.dumps(supported, default=str).replace('"""', '\\"\\"\\"'),
        unsupported_json=json.dumps(unsupported, default=str).replace('"""', '\\"\\"\\"'),
        unknown_json=json.dumps(unknown, default=str).replace('"""', '\\"\\"\\"'),
        endpoints_json=json.dumps(embedded, default=str).replace('"""', '\\"\\"\\"'),
    )
    test_src = _TEST_TEMPLATE.format(
        fixtures_json=json.dumps(fixtures, default=str).replace('"""', '\\"\\"\\"'),
        unsupported_json=json.dumps(unsupported, default=str).replace('"""', '\\"\\"\\"'),
    )
    readme = _README_TEMPLATE.format(
        title=title, inv_id=inv.get("id") or "", ep_count=len(supported),
        supported_md=_md_list([f"`{s['operation']}` — {s['label']}, recorded status {s['status']}" for s in supported]),
        unsupported_count=len(unsupported),
        unsupported_md=_md_list([f"`{u['operation']}` — {u['reason']}" for u in unsupported]),
        unknown_count=len(unknown),
        unknown_md=_md_list([f"`{u['operation']}` — {u['reason']}" for u in unknown]),
    )
    files = {"compat_impl.py": impl_src, "test_compat_impl.py": test_src, "README.md": readme}
    result = {
        "investigation_id": inv.get("id"), "title": title,
        "kind": "fixture-backed-compatible-implementation",
        "disclosure": "Fixture-backed observable-behaviour layer. It reproduces recorded responses for supported operations and returns 501 for everything else. It is not a complete reimplementation and full compatibility is not claimed.",
        "files": files,
        "supported": supported, "unsupported": unsupported, "unknown": unknown,
        "include_unverified": include_unverified,
        "contracts_fingerprint": contracts["fingerprint"], "fixtures_fingerprint": fx_doc["fingerprint"],
        "note": "Download the files, run `python test_compat_impl.py`, or call validate_implementation_against_fixtures to replay fixtures offline.",
    }
    result["fingerprint"] = _fp({"supported": [s["operation"] for s in supported],
                                 "unsupported": [u["operation"] for u in unsupported],
                                 "fixtures": fx_doc["fingerprint"]})
    return result


# ------------------------------------------------------------------ validation
def _load_impl_module(source: str, name_hint: str = "compat_impl"):
    """Import generated source in an isolated temp dir (independent of MYRIAD's own modules)."""
    tmp = tempfile.mkdtemp(prefix="myriad-compat-")
    path = os.path.join(tmp, "compat_impl.py")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(source)
    mod_name = f"myriad_generated_{name_hint}_{uuid.uuid4().hex[:8]}"
    spec = importlib.util.spec_from_file_location(mod_name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, tmp


def run_generated_compat_tests(files: dict[str, str], timeout: float = 30.0) -> dict:
    """Run the generated ``test_compat_impl.py`` as an independent subprocess."""
    tmp = tempfile.mkdtemp(prefix="myriad-compat-tests-")
    try:
        for name, content in files.items():
            if "/" in name or "\\" in name or name.startswith("."):
                continue
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as fh:
                fh.write(content)
        env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": tmp}
        proc = subprocess.run([sys.executable, "test_compat_impl.py"], cwd=tmp, env=env,
                              capture_output=True, text=True, timeout=timeout)
        out = {"returncode": proc.returncode, "ok": proc.returncode == 0}
        try:
            out["report"] = json.loads(proc.stdout.strip().splitlines()[-1])
        except Exception:
            out["stdout"] = proc.stdout[-800:]
        if proc.stderr.strip():
            out["stderr"] = proc.stderr[-800:]
        out["label"] = "Observed (executed in an isolated subprocess)"
        return out
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"generated tests timed out after {timeout}s", "returncode": None}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "returncode": None}


def validate_implementation_against_fixtures(impl_files: dict[str, str] | str, inv: dict, *,
                                             include_unverified: bool = False,
                                             run_tests: bool = True) -> dict:
    """Replay the investigation's fixtures against a generated implementation offline.

    ``impl_files`` may be the generated files dict or just the ``compat_impl.py``
    source string (useful for testing a broken or third-party implementation).
    """
    source = impl_files if isinstance(impl_files, str) else (impl_files or {}).get("compat_impl.py", "")
    fx_doc = build_fixtures(inv, include_unverified=include_unverified)
    fixtures = fx_doc["fixtures"]
    report = {"fixtures_fingerprint": fx_doc["fingerprint"], "fixture_count": len(fixtures),
              "fixtures_skipped": fx_doc["skipped"]}
    if not source.strip():
        report.update({"ok": False, "error": "no compat_impl.py source supplied", "passed": 0, "failed": len(fixtures)})
        return report
    try:
        mod, _tmp = _load_impl_module(source)
        if not hasattr(mod, "CompatImplementation"):
            raise AttributeError("generated module does not define CompatImplementation")
        impl = mod.CompatImplementation()
        replay = replay_fixtures_offline(fixtures, impl.handle)
    except Exception as exc:
        report.update({"ok": False, "error": f"{type(exc).__name__}: {exc}",
                       "passed": 0, "failed": len(fixtures), "mode": "offline"})
        return report

    # Unsupported operations must never be answered with a fabricated 2xx.
    unsupported_checks = []
    for u in build_contracts(inv, include_unverified=include_unverified)["unsupported"]:
        method, _, path = u["operation"].partition(" ")
        if method in ("TOOL", "WS"):
            continue
        try:
            st, body = impl.handle(method, path)
            unsupported_checks.append({"operation": u["operation"], "status": st,
                                       "ok": st == 501, "label": "Observed"})
        except Exception as exc:
            unsupported_checks.append({"operation": u["operation"], "ok": False, "error": str(exc)})
    # A request to an operation absent from all evidence must get 501.
    try:
        st, body = impl.handle("GET", "/__myriad_unobserved_operation__")
        unknown_ok = st == 501 and isinstance(body, dict) and body.get("error") == "not_implemented"
    except Exception:
        unknown_ok = False

    report.update({
        "mode": "offline", "total": replay["total"], "passed": replay["passed"], "failed": replay["failed"],
        "ok": bool(replay["ok"] and unknown_ok and all(c["ok"] for c in unsupported_checks)),
        "results": replay["results"], "unsupported_checks": unsupported_checks,
        "unknown_operation_returns_501": unknown_ok,
        "labels": "Offline replay against the recorded fixtures. A pass proves snapshot-shape compatibility for the captured operations only.",
    })
    if run_tests and isinstance(impl_files, dict) and "test_compat_impl.py" in impl_files:
        report["independent_tests"] = run_generated_compat_tests(impl_files)
        if not report["independent_tests"].get("ok"):
            report["ok"] = False
    return report


# ------------------------------------------------------------------ scoring
def _dim(verified: int, inferred: int, unsupported: int, unknown: int, note: str,
         score: float | None = "auto", **extra) -> dict:
    total = verified + inferred + unsupported + unknown
    if score == "auto":
        score = round((verified + inferred) / total, 4) if total > 0 else None
    d = {"score": round(score, 4) if score is not None else None,
         "verified": verified, "inferred": inferred, "unsupported": unsupported, "unknown": unknown,
         "total": total, "note": note, "label": "Inferred (derived from supplied evidence)"}
    d.update(extra)
    return d


def score_compatibility(inv: dict, *, validation: dict | None = None,
                        include_unverified: bool = False) -> dict:
    """SEPARATE compatibility scores per dimension — never combined into one number."""
    from .workflows import reconstruct_workflows
    contracts = build_contracts(inv, include_unverified=include_unverified)
    eps = inv.get("endpoints") or []
    http_eps = _http_endpoints(inv)
    non_http = [e for e in eps if e not in http_eps]
    dims: dict[str, dict] = {}

    # 1. Endpoint coverage
    verified = sum(1 for c in contracts["contracts"] if c["evidence"] == "Observed")
    inferred = sum(1 for c in contracts["contracts"] if c["evidence"] == "Inferred")
    unsupported_n = len(contracts["unsupported"])
    unknown_n = len({u["operation"] for u in contracts["unknown"]})
    if not eps:
        dims["endpoint_coverage"] = _dim(0, 0, 0, 0, "No endpoints or operations in evidence; nothing can be scored.", score=None)
    else:
        dims["endpoint_coverage"] = _dim(
            verified, inferred, unsupported_n, unknown_n,
            f"{verified} Observed + {inferred} Inferred operation(s) have HTTP contracts; "
            f"{unsupported_n} operation(s) are out of scope for the HTTP layer (tool/protocol); "
            f"{unknown_n} endpoint(s) have unknown contract fields.",
            not_generated=unsupported_n)

    # 2. Schema coverage
    with_resp_schema = [c for c in contracts["contracts"] if c["response"]["schema"] is not None]
    with_req_schema = [c for c in contracts["contracts"] if c["request"]["body_schema"] is not None
                       or c["request"]["body_keys"]]
    s_verified = sum(1 for c in with_resp_schema if c["evidence"] == "Observed")
    s_inferred = len(with_resp_schema) - s_verified
    s_unknown = len(contracts["contracts"]) - len(with_resp_schema)
    if not contracts["contracts"]:
        dims["schema"] = _dim(0, 0, unsupported_n, 0, "No HTTP contracts; schema compatibility cannot be scored.", score=None)
    else:
        dims["schema"] = _dim(s_verified, s_inferred, 0, s_unknown,
                              f"Response schema inferred for {len(with_resp_schema)} of {len(contracts['contracts'])} HTTP contract(s); "
                              f"request body schema for {len(with_req_schema)}. Schemas are inferred from captured bodies, not declared.",
                              request_schema_count=len(with_req_schema))

    # 3. Response coverage
    r_verified = sum(1 for c in contracts["contracts"]
                     if c["evidence"] == "Observed" and c["response"]["status"] is not None
                     and (c["response"]["schema"] is not None or c["response"]["body_sample"]))
    r_inferred = sum(1 for c in contracts["contracts"]
                     if c["evidence"] == "Inferred" and c["response"]["status"] is not None
                     and (c["response"]["schema"] is not None or c["response"]["body_sample"]))
    r_unknown = len(contracts["contracts"]) - r_verified - r_inferred
    if not contracts["contracts"]:
        dims["response"] = _dim(0, 0, unsupported_n, 0, "No HTTP responses in evidence; nothing can be scored.", score=None)
    else:
        note = (f"{r_verified + r_inferred} of {len(contracts['contracts'])} HTTP contract(s) have a recorded status and body/schema snapshot. "
                "Fixtures are single observed snapshots — matching them does not prove live equivalence.")
        d = _dim(r_verified, r_inferred, 0, r_unknown, note)
        if validation is not None:
            d["fixture_validation"] = {"ok": bool(validation.get("ok")), "passed": validation.get("passed", 0),
                                       "total": validation.get("total", validation.get("fixture_count", 0)),
                                       "label": "Observed (offline fixture replay)"}
        dims["response"] = d

    # 4. Error behaviour
    error_eps = [c for c in contracts["contracts"] if c["response"]["error"]]
    if not error_eps:
        dims["error"] = _dim(0, 0, 0, len(contracts["contracts"]),
                             "No error responses were observed in the evidence; error behaviour cannot be scored and is unknown for every endpoint.",
                             score=None)
    else:
        e_verified = sum(1 for c in error_eps if c["evidence"] == "Observed" and c["response"]["schema"] is not None)
        e_inferred = len(error_eps) - e_verified
        e_unknown = len(contracts["contracts"]) - len(error_eps)
        dims["error"] = _dim(e_verified, e_inferred, 0, e_unknown,
                             f"{len(error_eps)} error response(s) observed with status/body; "
                             f"{e_unknown} contract(s) have no observed error response (error behaviour unknown, not assumed absent).",
                             observed_error_operations=[c["operation"] for c in error_eps])

    # 5. Workflow
    try:
        wf = reconstruct_workflows(inv)
    except Exception as exc:
        wf = {"count": 0, "test_plan": [], "gaps": [], "workflows": [], "error": str(exc)}
    plan = wf.get("test_plan") or []
    exec_steps = [p for p in plan if p.get("executable")]
    gap_steps = [p for p in plan if p.get("gap")]
    w_verified = sum(1 for p in exec_steps if p.get("label") == "Observed")
    w_inferred = sum(1 for p in exec_steps if p.get("label") != "Observed")
    workflow_names = ", ".join(w["kind"] for w in wf.get("workflows") or [])
    if not wf.get("count"):
        dims["workflow"] = _dim(0, 0, 0, 0, "No workflows could be reconstructed (no chained values, collection/item pairs, pagination, auth variation or tools in evidence).",
                                score=None)
    else:
        dims["workflow"] = _dim(w_verified, w_inferred, 0, len(gap_steps),
                                f"{wf['count']} workflow(s) reconstructed ({workflow_names}); {len(exec_steps)} step(s) are replayable offline, "
                                f"{len(gap_steps)} step(s)/gap(s) are unobserved, inferred or hypothesized and listed as gaps.",
                                gaps=[{"workflow": g.get("workflow"), "step": g.get("step"), "label": g.get("label")}
                                      for g in (wf.get("gaps") or [])][:20])

    # 6. Auth configuration
    auth_wfs = [w for w in wf.get("workflows") or [] if w.get("kind") == "auth-dependent"]
    if not auth_wfs:
        dims["auth_config"] = _dim(0, 0, 0, len(contracts["contracts"]),
                                   "No authentication mechanisms or auth-dependent requests were observed; auth configuration compatibility cannot be scored.",
                                   score=None)
    else:
        a_verified = sum(1 for w in auth_wfs for s in w["steps"] if s.get("observed"))
        a_unknown = sum(len(w.get("gaps") or []) for w in auth_wfs)
        dims["auth_config"] = _dim(a_verified, 0, 0, a_unknown,
                                   f"{len(auth_wfs)} auth-dependent workflow(s): observed credential mechanisms are recorded by name only "
                                   f"(values are never stored or replayed); {a_unknown} unobserved auth variant(s) remain unknown. "
                                   "The generated implementation does not enforce authentication.",
                                   workflows=[w["id"] for w in auth_wfs])

    result = {
        "investigation_id": inv.get("id"), "investigation": inv.get("title"),
        "dimensions": dims,
        "aggregate": None,
        "disclaimer": DISCLAIMER,
        "labels": "All scores are Inferred from supplied evidence. score is null when the dimension is unobservable.",
        "validation": ({"ok": bool(validation.get("ok")), "passed": validation.get("passed"),
                        "total": validation.get("total", validation.get("fixture_count"))}
                       if validation is not None else None),
        "contracts_fingerprint": contracts["fingerprint"],
        "workflow_fingerprint": wf.get("fingerprint"),
    }
    result["fingerprint"] = _fp({"dims": {k: (v["score"], v["verified"], v["inferred"], v["unknown"]) for k, v in dims.items()},
                                 "contracts": contracts["fingerprint"]})
    return result
