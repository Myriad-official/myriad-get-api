"""Agent Intelligence v2 (Phase 3): framework-aware agent/MCP analysis.

Extends agents.py with format detection for Hermes Agent, Claude-compatible
configs, OpenAI-compatible tool formats, and generic MCP servers; extracts
tool registries, skill manifests, workflow hints (ordered steps / triggers),
plugin architectures, and model providers. Generates compatible adapters:
MCP server JSON, OpenAI function/tool definitions, and Claude tool definitions
— from the *declared* tools only (Observed in config), never invented ones.
"""
from __future__ import annotations

import json
import re

from .agents import analyze_agent_config
from .engine import redact_text

# Format signatures: (pattern in text, format name, adapter targets)
FORMATS = [
    (r"hermes", "Hermes Agent", ["mcp", "openai-tools"]),
    (r"mcpServers|modelcontextprotocol|\"transport\"\s*:\s*\"(stdio|sse|streamable)", "MCP client config", ["mcp"]),
    (r"\"tools\"\s*:\s*\[\s*\{\s*\"type\"\s*:\s*\"function\"", "OpenAI function/tool definitions", ["openai-tools", "mcp"]),
    (r"\"name\"\s*:[^,]+,\s*\"description\"\s*:[^,]+,\s*\"input_schema\"", "Claude tool definitions", ["claude-tools", "mcp"]),
    (r"skills?\"?\s*:\s*\[|SKILL\.md", "Skill manifest", ["mcp"]),
    (r"\"agents\"\s*:\s*\{", "Multi-agent roster", ["mcp", "openai-tools"]),
    (r"langchain|langgraph|crewai|autogen|semantic-kernel", "Agent framework (LangChain-family)", ["mcp"]),
    (r"workflows?\"?\s*:\s*\[", "Workflow definitions", ["mcp"]),
    (r"plugins?\"?\s*:\s*\[", "Plugin-based agent", ["mcp"]),
]

PROVIDERS = [
    (r"anthropic|claude", "Anthropic (Claude)"), (r"openai|gpt-", "OpenAI"),
    (r"google|gemini", "Google (Gemini)"), (r"ollama", "Ollama (local)"),
    (r"llama\.cpp|lm[-_ ]?studio", "Local model runtime"), (r"mistral", "Mistral"),
    (r"cohere", "Cohere"), (r"groq", "Groq"), (r"deepseek", "DeepSeek"),
    (r"xai|grok", "xAI"), (r"hermes", "Hermes (Nous)"),
]


def detect_formats(text: str) -> list[dict]:
    found = []
    for pat, name, adapters in FORMATS:
        if re.search(pat, text or "", re.I):
            found.append({"format": name, "evidence": "Inferred (config signature)",
                          "adapters_available": adapters})
    return found


def detect_providers(text: str) -> list[str]:
    return sorted({label for pat, label in PROVIDERS if re.search(pat, text or "", re.I)})


def extract_workflows(data) -> list[dict]:
    """Pull workflow/step structures if present in parsed JSON."""
    out = []

    def walk(v, path="$"):
        if isinstance(v, dict):
            if isinstance(v.get("workflow"), (dict, list)):
                out.append({"path": path, "workflow": str(v["workflow"])[:500]})
            if isinstance(v.get("steps"), list) and v["steps"]:
                steps = [str(s.get("name") or s.get("tool") or s)[:80] for s in v["steps"][:12] if isinstance(s, (dict, str))]
                out.append({"path": path, "steps": steps})
            if isinstance(v.get("triggers"), list):
                out.append({"path": path, "triggers": [str(t)[:80] for t in v["triggers"][:8]]})
            for k, val in list(v.items())[:30]:
                walk(val, f"{path}.{k}")
        elif isinstance(v, list):
            for i, item in enumerate(v[:30]):
                walk(item, f"{path}[{i}]")

    walk(data)
    return out[:20]


def analyze_agent_v2(text: str) -> dict:
    base = analyze_agent_config(text)
    try:
        data = json.loads(text)
    except Exception:
        data = None
    formats = detect_formats(text)
    providers = detect_providers(text)
    workflows = extract_workflows(data) if data is not None else []

    # Tool registry: merge base tools with OpenAI/Claude-schema normalisation
    registry = []
    for t in base["tools"]:
        registry.append({
            "name": t["name"], "description": t.get("description", ""),
            "source": t.get("source"),
            "input_schema": t.get("inputSchema") or {"type": "object"},
            "evidence": "Observed (config)",
        })

    return {
        **base,
        "formats": formats,
        "providers_v2": providers,
        "tool_registry": registry,
        "workflows": workflows,
        "adapters": generate_adapters(registry, base.get("servers", [])),
        "notes": base["notes"] + [
            f"Format detection: {len(formats)} signature(s) — {[f['format'] for f in formats] or 'none matched'} (Inferred).",
            "Adapters are generated ONLY from tools declared in the supplied config (Observed); nothing is invented.",
        ],
    }


def generate_adapters(tools: list[dict], servers: list[dict] | None = None) -> dict:
    """Compatible adapters from declared tools: MCP config, OpenAI tools, Claude tools."""
    mcp_tools = []
    openai_tools = []
    claude_tools = []
    for t in tools:
        schema = t.get("input_schema") or t.get("inputSchema") or {"type": "object"}
        mcp_tools.append({"name": t["name"], "description": t.get("description", ""),
                          "inputSchema": schema})
        openai_tools.append({"type": "function", "function": {
            "name": t["name"], "description": t.get("description", ""),
            "parameters": schema}})
        claude_tools.append({"name": t["name"], "description": t.get("description", ""),
                             "input_schema": schema})
    return {
        "mcp_server_config": {"mcpServers": {"myriad-adapter": {
            "command": "python", "args": ["-m", "myriad_mcp"],
            "env": {"MYRIAD_TOOLS": ",".join(t["name"] for t in tools)},
            "description": "Adapter generated by MYRIAD from declared agent tools.",
            "tools": mcp_tools}}},
        "openai_tools": openai_tools,
        "claude_tools": claude_tools,
        "tool_count": len(tools),
        "evidence": "Observed tools from supplied config; adapter shapes are standard MCP/OpenAI/Claude formats.",
    }
