"""Tests for the project-local OpenCode MCP client configuration."""

from __future__ import annotations

import json
from pathlib import Path


def test_opencode_config_registers_local_forensic_mcp_without_api_secrets() -> None:
    """The local MCP server uses uv and contains no embedded API credentials."""
    project_root = Path(__file__).resolve().parent.parent
    config = json.loads((project_root / "opencode.json").read_text(encoding="utf-8"))
    server = config["mcp"]["forensic-mind"]

    assert config["$schema"] == "https://opencode.ai/config.json"
    assert server["type"] == "local"
    assert server["command"] == ["uv", "run", "python", "mcp_server.py"]
    assert server["cwd"] == "."
    assert server["enabled"] is True
    assert "environment" not in server
