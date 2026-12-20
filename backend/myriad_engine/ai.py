"""Optional AI layer — OpenAI-compatible HTTP, OFF unless explicitly configured.

Env: MYRIAD_AI_BASE_URL (default https://api.openai.com/v1), MYRIAD_AI_API_KEY,
MYRIAD_AI_MODEL. Works with any OpenAI-compatible endpoint (local llama.cpp /
Ollama OpenAI shim / OpenRouter / ...). Core analysis never depends on this.
The model is instructed to only use supplied evidence and label confidence.
"""
from __future__ import annotations

import json
import os

_SYSTEM = (
    "You are MYRIAD's investigation analyst. You receive STRUCTURED EVIDENCE captured from "
    "systems the user owns or is authorized to inspect. Rules: (1) never invent endpoints, "
    "auth methods, or undocumented behaviour; (2) label every claim Observed, Inferred, "
    "Hypothesized, or Unverified; (3) if evidence is missing, say what to capture next; "
    "(4) suggest only lawful, authorized next steps. Answer concisely with evidence labels."
)


def ai_enabled(provider: dict | None = None) -> bool:
    p = provider or {}
    return bool(p.get("base_url") or os.environ.get("MYRIAD_AI_BASE_URL")) and bool(
        p.get("model") or os.environ.get("MYRIAD_AI_MODEL"))


def _cfg(provider: dict | None):
    p = provider or {}
    return {
        "base_url": (p.get("base_url") or os.environ.get("MYRIAD_AI_BASE_URL", "https://api.openai.com/v1")).rstrip("/"),
        "api_key": p.get("api_key") or os.environ.get("MYRIAD_AI_API_KEY", ""),
        "model": p.get("model") or os.environ.get("MYRIAD_AI_MODEL", "gpt-4o-mini"),
    }


def explain_investigation(inv: dict, provider: dict | None = None, question: str | None = None) -> dict:
    """Ask the configured model about an investigation. httpx is imported lazily."""
    if not ai_enabled(provider):
        return {"enabled": False,
                "message": ("No AI provider configured. Set MYRIAD_AI_BASE_URL, MYRIAD_AI_API_KEY and "
                            "MYRIAD_AI_MODEL (any OpenAI-compatible endpoint, incl. local), or pass a "
                            "provider object. All deterministic analysis works without AI."),
                "answer": None}
    import httpx  # local import: optional dependency path

    cfg = _cfg(provider)
    evidence = {
        "title": inv.get("title"), "kind": inv.get("kind"), "target": inv.get("target"),
        "notes": inv.get("notes"),
        "endpoints": [{k: e.get(k) for k in ("method", "path", "status", "evidence", "source", "auth", "pagination", "resSchema")}
                      for e in inv.get("endpoints", [])],
    }
    prompt = question or ("Explain this system's API surface and workflows. Connect related "
                          "operations, flag gaps, and suggest the next authorized evidence to capture.")
    body = {
        "model": cfg["model"],
        "messages": [{"role": "system", "content": _SYSTEM},
                     {"role": "user", "content": f"Evidence (JSON):\n{json.dumps(evidence)[:12000]}\n\nQuestion: {prompt}"}],
        "temperature": 0.2,
    }
    headers = {"Authorization": f"Bearer {cfg['api_key']}"} if cfg["api_key"] else {}
    with httpx.Client(timeout=60) as client:
        r = client.post(f"{cfg['base_url']}/chat/completions", json=body, headers=headers)
        r.raise_for_status()
        data = r.json()
    answer = data["choices"][0]["message"]["content"]
    return {"enabled": True, "model": cfg["model"], "answer": answer, "evidence_used": len(evidence["endpoints"])}
