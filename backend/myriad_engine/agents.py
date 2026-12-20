"""AI Agent / MCP server analysis (deterministic, no LLM required).

Ingests agent configs (MCP server lists, tool definitions, skill manifests,
framework configs like Claude/GPT-style JSON) and produces a structured
intelligence report: servers, tools with input/output schemas, providers,
transport hints, and a compatibility verdict usable by adapters/agents.
"""
from __future__ import annotations

import json
import re

from .engine import infer_schema, redact_text

_TOOL_KEYS = ("name", "description", "inputSchema", "parameters", "input_schema")


def _tool_record(t: dict, source: str) -> dict:
    schema = t.get("inputSchema") or t.get("parameters") or t.get("input_schema")
    return {
        "name": t.get("name", "?"),
        "description": redact_text(t.get("description", ""))[:500],
        "inputSchema": schema,
        "inferredInputTypes": infer_schema(schema) if schema is not None else None,
        "source": source,
    }


def analyze_agent_config(text: str) -> dict:
    """Return {tools, servers, providers, formats, notes, compatibility}."""
    try:
        data = json.loads(text)
    except Exception:
        return {"tools": [], "servers": [], "providers": [], "formats": [],
                "notes": ["Input was not valid JSON — agent config analysis needs a JSON config."],
                "compatibility": {"mcp": False, "openai_tools": False, "generic": False}}

    tools: list[dict] = []
    servers: list[dict] = []
    providers: set[str] = set()
    formats: set[str] = set()

    PROVIDER_HINTS = [
        (r"openai", "OpenAI"), (r"anthropic|claude", "Anthropic"), (r"google|gemini", "Google"),
        (r"ollama", "Ollama (local)"), (r"llama\.cpp|lm[-_ ]?studio", "Local model runtime"),
        (r"mistral", "Mistral"), (r"cohere", "Cohere"), (r"groq", "Groq"),
    ]
    hay = json.dumps(data).lower()
    for pat, label in PROVIDER_HINTS:
        if re.search(pat, hay):
            providers.add(label)

    def walk(v, depth=0):
        if depth > 7 or not isinstance(v, (dict, list)):
            return
        if isinstance(v, list):
            for item in v[:80]:
                walk(item, depth + 1)
            return
        if isinstance(v.get("mcpServers"), dict):
            formats.add("MCP client config (mcpServers)")
            for name, srv in v["mcpServers"].items():
                servers.append({"name": name, "transport": _transport(srv),
                                "command": (srv or {}).get("command"), "url": (srv or {}).get("url")})
        if isinstance(v.get("servers"), list):
            formats.add("MCP server list")
            for s in v["servers"]:
                if isinstance(s, dict) and s.get("name"):
                    servers.append({"name": s["name"], "transport": _transport(s),
                                    "command": s.get("command"), "url": s.get("url")})
                    for t in (s.get("tools") or []):
                        if isinstance(t, dict) and t.get("name"):
                            tools.append(_tool_record(t, f"MCP server {s['name']}"))
        if isinstance(v.get("tools"), list):
            formats.add("Tool definitions (tools[])")
            for t in v["tools"]:
                if not isinstance(t, dict):
                    continue
                # OpenAI / Chat Completions style: {"type": "function", "function": {name, description, parameters}}
                inner = t.get("function") if isinstance(t.get("function"), dict) else t
                if inner.get("name"):
                    src = "tools[] (function)" if inner is not t else "tools[]"
                    tools.append(_tool_record(inner, src))
        if isinstance(v.get("skills"), list):
            formats.add("Skills manifest")
            for sk in v["skills"]:
                name = sk.get("name") if isinstance(sk, dict) else str(sk)
                tools.append({"name": f"skill:{name}", "description": "", "inputSchema": None,
                              "inferredInputTypes": None, "source": "skills[]"})
        for val in list(v.values())[:40]:
            walk(val, depth + 1)

    walk(data)

    seen: set[tuple[str, str]] = set()
    uniq_tools = []
    for t in tools:
        key = (t["name"], t["source"])
        if key not in seen:
            seen.add(key)
            uniq_tools.append(t)

    compat = {
        "mcp": any("MCP" in f for f in formats),
        "openai_tools": "Tool definitions (tools[])" in formats,
        "generic": bool(uniq_tools),
        "adapter_hint": ("Generate an MCP Server (JSON) adapter via Code & Docs, then point "
                         "any MCP client at this server's tools_array." if uniq_tools else
                         "No enumerable tools found — capture the agent's tool-list response or config.")}
    notes = []
    if not uniq_tools:
        notes.append("No tools/servers/skills enumerated in the supplied config. Try the agent's "
                     "tools/list response, its MCP config, or its framework config file.")
    if servers:
        notes.append(f"Found {len(servers)} MCP server(s): " + ", ".join(s["name"] for s in servers) + ".")
    if providers:
        notes.append("Model/provider signals (Observed in config text): " + ", ".join(sorted(providers)) + ".")
    notes.append("Evidence: tool names/schemas are Observed from the supplied config; provider hints are Inferred from text signals.")

    return {"tools": uniq_tools, "servers": servers, "providers": sorted(providers),
            "formats": sorted(formats), "notes": notes, "compatibility": compat}


def _transport(srv: dict | None) -> str:
    s = srv or {}
    if s.get("url"):
        return "http/sse" if re.search(r"sse|events", str(s["url"])) else "http"
    if s.get("command"):
        return "stdio"
    return "unknown"
