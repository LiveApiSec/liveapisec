"""Unit tests for MCP runtime: tools, scopes, read-only default, rate limit, audit."""

from __future__ import annotations

import logging

import pytest

from liveapisec_mcp.config import Settings
from liveapisec_mcp.runtime import MCPRuntime, ToolFailure
from liveapisec_mcp.security import (
    has_scope,
    is_ssrf_blocked,
    normalize_scopes,
    redact,
    validate_api_base_url,
)

from .fake_api import fake_api

TOKEN = "las_dev_test_secret_token_123456"


def _runtime(base_url: str, **overrides) -> MCPRuntime:
    values = {
        "api_url": base_url,
        "api_key": TOKEN,
        "allow_writes": False,
        "rate_limit_per_min": 60,
        "timeout": 5.0,
        "audit_enabled": True,
    }
    values.update(overrides)
    return MCPRuntime(Settings(**values))


@pytest.mark.anyio
async def test_read_tools_and_whoami():
    with fake_api() as (url, state):
        rt = _runtime(url)
        who = await rt.execute("whoami", {}, token=TOKEN)
        assert who["organisation_id"] == "org_test"
        assert who["scopes"] == ["projects:read"]

        projects = await rt.execute("list_projects", {"limit": 10, "offset": 0}, token=TOKEN)
        assert projects[0]["project_id"] == "proj-1"
        project = await rt.execute("get_project", {"project_id": "proj-1"}, token=TOKEN)
        assert project["name"] == "demo"
        scans = await rt.execute("list_scans", {"project_id": "proj-1"}, token=TOKEN)
        assert scans[0]["scan_id"] == "scan-1"
        scan = await rt.execute(
            "get_scan", {"project_id": "proj-1", "scan_id": "scan-1"}, token=TOKEN
        )
        assert scan["status"] == "completed"
        findings = await rt.execute(
            "get_findings", {"project_id": "proj-1", "scan_id": "scan-1"}, token=TOKEN
        )
        assert findings[0]["title"] == "BOLA"
        verdict = await rt.execute(
            "get_verdict",
            {
                "project_id": "proj-1",
                "scan_id": "scan-1",
                "baseline_scan_id": "scan-0",
                "fail_on": "high",
            },
            token=TOKEN,
        )
        assert verdict["verdict"] == "fail"
        compliance = await rt.execute(
            "get_compliance", {"project_id": "proj-1", "scan_id": "scan-1"}, token=TOKEN
        )
        assert "disclaimer" in compliance
        cert = await rt.execute(
            "get_certificate",
            {"project_id": "proj-1", "include_pdf": True, "scan_id": "scan-1"},
            token=TOKEN,
        )
        assert cert["trust_url"].endswith("/trust/demo")
        assert cert["pdf_base64"]
        # audit endpoint received events without any token/secret
        assert any(p.get("tool") == "whoami" and p.get("ok") for p in state.audit_payloads)
        assert all(TOKEN not in str(p) for p in state.audit_payloads)


@pytest.mark.anyio
async def test_read_only_default_blocks_writes():
    with fake_api() as (url, state):
        state.scopes = ["projects:read", "projects:write", "scans:trigger"]
        rt = _runtime(url, allow_writes=False)
        with pytest.raises(ToolFailure, match="read-only"):
            await rt.execute("start_scan", {"project_id": "proj-1"}, token=TOKEN)
        # write action of ask is blocked too; read action still works
        with pytest.raises(ToolFailure, match="read-only"):
            await rt.execute(
                "ask", {"action": "create_session", "project_id": "proj-1"}, token=TOKEN
            )
        sessions = await rt.execute(
            "ask", {"action": "list_sessions", "project_id": "proj-1"}, token=TOKEN
        )
        assert sessions[0]["session_id"] == "ask-1"


@pytest.mark.anyio
async def test_scope_enforced_for_writes():
    with fake_api() as (url, state):
        state.scopes = ["projects:read"]
        rt = _runtime(url, allow_writes=True)
        with pytest.raises(ToolFailure, match="insufficient scope"):
            await rt.execute("start_scan", {"project_id": "proj-1"}, token=TOKEN)
        with pytest.raises(ToolFailure, match="insufficient scope"):
            await rt.execute(
                "ask", {"action": "create_session", "project_id": "proj-1"}, token=TOKEN
            )


@pytest.mark.anyio
async def test_write_tools_with_opt_in_and_scope():
    with fake_api() as (url, state):
        state.scopes = ["projects:read", "projects:write", "scans:trigger"]
        rt = _runtime(url, allow_writes=True)
        scan = await rt.execute(
            "start_scan",
            {
                "project_id": "proj-1",
                "branch": "main",
                "commit": "abc123",
                "environment": "dev",
                "auth_b": {"auth_method": "bearer", "fields": {"token": "x"}},
            },
            token=TOKEN,
        )
        assert scan["scan_id"] == "scan-new"
        assert scan["payload"]["branch"] == "main"
        hacker = await rt.execute(
            "start_hacker_scan",
            {"project_id": "proj-1", "environment": "dev", "goal": "test IDOR"},
            token=TOKEN,
        )
        assert hacker["mode"] == "hacker"
        created = await rt.execute(
            "ask",
            {"action": "create_session", "project_id": "proj-1", "include_ai": False},
            token=TOKEN,
        )
        assert created["session_id"] == "ask-new"
        got = await rt.execute("ask", {"action": "get_session", "session_id": "ask-1"}, token=TOKEN)
        assert got["session_id"] == "ask-1"
        answered = await rt.execute(
            "ask",
            {
                "action": "answer",
                "session_id": "ask-1",
                "qid": "SEC-ASK-1",
                "verdict": "pass",
                "note": "ok",
            },
            token=TOKEN,
        )
        assert answered["session_id"] == "ask-1"
        follow = await rt.execute(
            "ask", {"action": "followups", "session_id": "ask-1", "rounds": 2}, token=TOKEN
        )
        assert follow["added"] == 2


@pytest.mark.anyio
async def test_rate_limit():
    with fake_api() as (url, _state):
        rt = _runtime(url, rate_limit_per_min=2, audit_enabled=False)
        await rt.execute("whoami", {}, token=TOKEN)
        await rt.execute("whoami", {}, token=TOKEN)
        with pytest.raises(ToolFailure, match="rate limit"):
            await rt.execute("whoami", {}, token=TOKEN)


@pytest.mark.anyio
async def test_parameter_validation():
    with fake_api() as (url, _state):
        rt = _runtime(url, audit_enabled=False)
        with pytest.raises(ToolFailure, match="project_id"):
            await rt.execute("get_project", {"project_id": "../etc"}, token=TOKEN)
        with pytest.raises(ToolFailure, match="fail_on"):
            await rt.execute(
                "get_verdict",
                {
                    "project_id": "proj-1",
                    "scan_id": "scan-1",
                    "baseline_scan_id": "scan-0",
                    "fail_on": "bogus",
                },
                token=TOKEN,
            )
        with pytest.raises(ToolFailure, match="action"):
            await rt.execute("ask", {"action": "nope"}, token=TOKEN)
        with pytest.raises(ToolFailure, match="invalid format"):
            await rt.execute("ask", {"action": "get_session", "session_id": "bad id"}, token=TOKEN)


@pytest.mark.anyio
async def test_missing_or_invalid_key_redacted():
    with fake_api() as (url, state):
        rt = _runtime(url, api_key="", audit_enabled=False)
        with pytest.raises(ToolFailure, match="missing API key"):
            await rt.execute("whoami", {}, token=None)
        state.fail_whoami_status = 401
        with pytest.raises(ToolFailure) as err:
            await rt.execute("list_projects", {}, token=TOKEN)
        assert TOKEN not in str(err.value)
        assert "las_dev_secret" not in str(err.value)


@pytest.mark.anyio
async def test_audit_log_never_contains_key(caplog):
    with fake_api() as (url, _state):
        rt = _runtime(url, audit_enabled=False)
        with caplog.at_level(logging.INFO, logger="liveapisec_mcp.audit"):
            await rt.execute("whoami", {}, token=TOKEN)
        joined = "\n".join(r.getMessage() for r in caplog.records)
        assert "whoami" in joined
        assert TOKEN not in joined
        assert "las_dev_test" in joined  # prefix is safe


def test_security_helpers():
    assert is_ssrf_blocked("http://127.0.0.1:8050/")
    assert is_ssrf_blocked("http://localhost/")
    assert is_ssrf_blocked("http://169.254.169.254/latest/meta-data/")
    assert is_ssrf_blocked("file:///etc/passwd")
    assert is_ssrf_blocked("")
    assert "***" in redact(f"bad key {TOKEN}", TOKEN)
    assert "las_dev_***" in redact("token las_dev_abcdef123 end")
    assert normalize_scopes(["sites:read"]) == {"projects:read"}
    assert has_scope([], "projects:write")
    assert not has_scope(["projects:read"], "scans:trigger")
    assert validate_api_base_url("http://backend:8050/") == "http://backend:8050"
    with pytest.raises(ValueError):
        validate_api_base_url("ftp://example.com")
    with pytest.raises(ValueError, match="private"):
        validate_api_base_url("http://127.0.0.1:8050", block_private=True)
