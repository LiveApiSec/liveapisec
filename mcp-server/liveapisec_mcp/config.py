"""Configuration for the LiveAPISec MCP server.

All values come from environment variables so the same package works for:
  - local stdio (Claude Desktop / Cursor / Codex / pi),
  - hosted streamable HTTP (`mcp_dev` / `mcp_prod` containers).

Secrets are read from env and never logged.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

DEFAULT_API_URL = "https://api.liveapisec.com"
ENV_API_URL = "LIVEAPISEC_API_URL"
ENV_API_KEY = "LIVEAPISEC_API_KEY"
ENV_ALLOW_WRITES = "LIVEAPISEC_MCP_ALLOW_WRITES"
ENV_RATE_LIMIT = "LIVEAPISEC_MCP_RATE_LIMIT_PER_MIN"
ENV_TIMEOUT = "LIVEAPISEC_MCP_TIMEOUT"
ENV_AUDIT = "LIVEAPISEC_MCP_AUDIT"
ENV_BLOCK_PRIVATE = "LIVEAPISEC_MCP_BLOCK_PRIVATE_TARGETS"
ENV_TRANSPORT = "LIVEAPISEC_MCP_TRANSPORT"
ENV_HOST = "LIVEAPISEC_MCP_HOST"
ENV_PORT = "LIVEAPISEC_MCP_PORT"


def _truthy(value: str | None, default: bool = False) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Runtime settings (immutable, never stores/logs the key in repr)."""

    api_url: str = DEFAULT_API_URL
    api_key: str = ""
    allow_writes: bool = False
    rate_limit_per_min: int = 60
    timeout: float = 30.0
    audit_enabled: bool = True
    block_private_targets: bool = False

    def __repr__(self) -> str:
        return (
            "Settings("
            f"api_url={self.api_url!r}, api_key={'***' if self.api_key else ''!r}, "
            f"allow_writes={self.allow_writes!r}, "
            f"rate_limit_per_min={self.rate_limit_per_min!r}, "
            f"timeout={self.timeout!r}, audit_enabled={self.audit_enabled!r}, "
            f"block_private_targets={self.block_private_targets!r})"
        )

    __str__ = __repr__


def settings_from_env() -> Settings:
    """Build Settings from environment variables (never raises on missing key)."""
    api_url = (os.environ.get(ENV_API_URL) or DEFAULT_API_URL).strip().rstrip("/")
    try:
        rate = int(os.environ.get(ENV_RATE_LIMIT) or "60")
    except ValueError:
        rate = 60
    try:
        timeout = float(os.environ.get(ENV_TIMEOUT) or "30")
    except ValueError:
        timeout = 30.0
    return Settings(
        api_url=api_url,
        api_key=(os.environ.get(ENV_API_KEY) or "").strip(),
        allow_writes=_truthy(os.environ.get(ENV_ALLOW_WRITES), default=False),
        rate_limit_per_min=max(1, rate),
        timeout=max(1.0, timeout),
        audit_enabled=_truthy(os.environ.get(ENV_AUDIT), default=True),
        block_private_targets=_truthy(os.environ.get(ENV_BLOCK_PRIVATE), default=False),
    )
