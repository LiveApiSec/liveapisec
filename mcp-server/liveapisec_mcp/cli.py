"""Console entrypoint: `liveapisec-mcp` (stdio by default, or streamable HTTP)."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from dataclasses import replace

from . import __version__
from .config import (
    ENV_ALLOW_WRITES,
    ENV_HOST,
    ENV_PORT,
    ENV_TRANSPORT,
    settings_from_env,
)
from .runtime import RuntimeUnavailable
from .server import build_server, create_http_app


def _configure_logging() -> None:
    logging.basicConfig(
        level=os.environ.get("LIVEAPISEC_MCP_LOG_LEVEL", "INFO").upper(),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="liveapisec-mcp",
        description="LiveAPISec MCP server — Developer API tools for AI agents.",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default=os.environ.get(ENV_TRANSPORT, "stdio"),
        help="MCP transport (default: env LIVEAPISEC_MCP_TRANSPORT or stdio)",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get(ENV_HOST, "0.0.0.0"),
        help="Bind host for streamable-http (default 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get(ENV_PORT) or "8060"),
        help="Bind port for streamable-http (default 8060)",
    )
    parser.add_argument("--api-url", default=None, help="Override LIVEAPISEC_API_URL")
    parser.add_argument(
        "--allow-writes",
        action="store_true",
        default=None,
        help=f"Enable write tools (same as {ENV_ALLOW_WRITES}=true)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_logging()
    args = build_parser().parse_args(argv)
    settings = settings_from_env()
    overrides: dict = {}
    if args.api_url:
        overrides["api_url"] = args.api_url.strip().rstrip("/")
    if args.allow_writes:
        overrides["allow_writes"] = True
    if overrides:
        settings = replace(settings, **overrides)

    try:
        if args.transport == "stdio":
            # stdio must keep stdout clean (JSON-RPC only); logs go to stderr.
            server = build_server(settings, host="127.0.0.1", port=args.port)
            server.run(transport="stdio")
            return 0
        import uvicorn

        app = create_http_app(settings)
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
        return 0
    except RuntimeUnavailable as exc:
        print(f"liveapisec-mcp: configuration error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:  # pragma: no cover - interactive Ctrl+C
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
