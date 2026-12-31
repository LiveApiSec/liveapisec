"""Transport tests: real MCP clients over stdio and Streamable HTTP."""

from __future__ import annotations

import asyncio
import os
import socket
import sys
import threading
import time

import httpx
import pytest
import uvicorn
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamablehttp_client

from liveapisec_mcp.config import Settings
from liveapisec_mcp.runtime import MCPRuntime
from liveapisec_mcp.server import build_server, create_http_app

from .fake_api import fake_api

TOKEN = "las_dev_test_transport_token"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.anyio
async def test_stdio_transport_lists_tools_and_calls_whoami():
    with fake_api() as (api_url, _state):
        env = {
            "LIVEAPISEC_API_URL": api_url,
            "LIVEAPISEC_API_KEY": TOKEN,
            "LIVEAPISEC_MCP_AUDIT": "false",
            "PATH": os.environ.get("PATH", ""),
            "PYTHONPATH": os.pathsep.join(
                p for p in [os.environ.get("PYTHONPATH", ""), os.getcwd()] if p
            ),
        }
        params = StdioServerParameters(
            command=sys.executable, args=["-m", "liveapisec_mcp"], env=env
        )
        async with (
            stdio_client(params) as (read, write),
            ClientSession(read, write) as session,
        ):
            init = await session.initialize()
            assert init.serverInfo.name == "liveapisec-mcp"
            tools = await session.list_tools()
            names = {t.name for t in tools.tools}
            assert {
                "whoami",
                "list_projects",
                "get_project",
                "list_scans",
                "get_scan",
                "get_findings",
                "get_verdict",
                "get_compliance",
                "start_scan",
                "start_hacker_scan",
                "ask",
                "get_certificate",
            }.issubset(names)
            result = await session.call_tool("whoami", {})
            assert not result.isError
            text = " ".join(getattr(c, "text", "") for c in (result.content or []))
            assert "org_test" in text


@pytest.mark.anyio
async def test_streamable_http_transport_auth_and_tool_call():
    with fake_api() as (api_url, _state):
        port = _free_port()
        cfg = Settings(
            api_url=api_url,
            api_key="",
            allow_writes=False,
            audit_enabled=False,
            timeout=5.0,
        )
        app = create_http_app(cfg)
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"
        try:
            # wait for startup
            deadline = time.time() + 10
            async with httpx.AsyncClient(timeout=2) as http:
                health = None
                while time.time() < deadline:
                    try:
                        health = await http.get(f"{base}/healthz")
                        if health.status_code == 200:
                            break
                    except httpx.HTTPError:
                        pass
                    await asyncio.sleep(0.1)
                assert health is not None and health.status_code == 200
                assert "api_key" not in health.text.lower()
                assert health.json()["service"] == "liveapisec-mcp"

                # missing Bearer -> 401 (gate before MCP handshake)
                unauth = await http.post(f"{base}/mcp", json={"jsonrpc": "2.0", "id": 1})
                assert unauth.status_code == 401

            headers = {"Authorization": f"Bearer {TOKEN}"}
            async with (
                streamablehttp_client(f"{base}/mcp", headers=headers) as (
                    read,
                    write,
                    _get_session_id,
                ),
                ClientSession(read, write) as session,
            ):
                await session.initialize()
                tools = await session.list_tools()
                assert "whoami" in {t.name for t in tools.tools}
                result = await session.call_tool("whoami", {})
                assert not result.isError
                text = " ".join(getattr(c, "text", "") for c in (result.content or []))
                assert "org_test" in text
        finally:
            server.should_exit = True
            thread.join(timeout=5)


def test_build_server_constructs_without_network():
    mcp = build_server(Settings(api_url="http://127.0.0.1:9", audit_enabled=False))
    assert mcp.name == "liveapisec-mcp"
    assert isinstance(MCPRuntime, type)
