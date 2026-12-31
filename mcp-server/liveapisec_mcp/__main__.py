"""Allow `python -m liveapisec_mcp` (used by some MCP clients/CI)."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
