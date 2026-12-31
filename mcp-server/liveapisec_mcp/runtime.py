"""Tool runtime for the LiveAPISec MCP server.

`MCPRuntime.execute()` is transport-independent: it validates parameters,
authenticates with the caller's `las_dev_*` (passed by HTTP header or env),
enforces scopes + read-only default, applies a per-key rate limit, calls the
Developer API and writes an audit entry (structured log + best-effort backend
audit endpoint) without ever logging the API key.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from typing import Any

from .client import DevApiClient, DevApiError, pdf_to_base64
from .config import Settings
from .security import (
    ASK_WRITE_ACTIONS,
    WRITE_TOOLS,
    RateLimiter,
    has_scope,
    key_fingerprint,
    key_prefix,
    redact,
    validate_api_base_url,
)

logger = logging.getLogger("liveapisec_mcp")
audit_logger = logging.getLogger("liveapisec_mcp.audit")

TOOLS = (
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
)
READ_TOOLS = frozenset(set(TOOLS) - WRITE_TOOLS)

_ID_RE = re.compile(r"^[A-Za-z0-9@._-]{1,120}$")
_SCAN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,100}$")
_ENV_RE = re.compile(r"^[a-z0-9-]{1,40}$")
_ASK_ACTIONS = frozenset({"list_sessions", "create_session", "get_session", "answer", "followups"})
_VERDICTS = frozenset({"pass", "fail", "na", "info"})
_AUTH_METHODS = frozenset({"api_key", "bearer", "basic", "oauth2", "cookie", "login"})


class ToolFailure(RuntimeError):
    """Error returned to the MCP client (safe, already redacted)."""


class RuntimeUnavailable(RuntimeError):
    """Server misconfiguration (e.g. invalid API URL)."""


def _header(ctx: Any, name: str) -> str:
    """Read a request header from FastMCP Context (HTTP transport) if present."""
    try:
        request_context = getattr(ctx, "request_context", None)
        request = getattr(request_context, "request", None)
        headers = getattr(request, "headers", None)
        if headers is not None:
            return str(headers.get(name, "") or "")
    except Exception:  # noqa: BLE001 — stdio/context unavailable
        return ""
    return ""


def resolve_credentials(ctx: Any, settings: Settings) -> tuple[str, bool]:
    """Return `(api_key, allow_writes_header)` from HTTP headers or env."""
    header = _header(ctx, "authorization")
    token = ""
    if header.lower().startswith("bearer "):
        token = header[7:].strip()
    allow_header = _header(ctx, "x-liveapisec-mcp-allow-writes").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    if not token:
        token = settings.api_key
    return token, allow_header


def _check_id(
    name: str, value: Any, *, required: bool = True, pattern: re.Pattern[str] = _ID_RE
) -> str | None:
    if value is None or value == "":
        if required:
            raise ToolFailure(f"{name} is required")
        return None
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ToolFailure(f"{name} has an invalid format")
    return value


def _check_optional_str(name: str, value: Any, max_len: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > max_len:
        raise ToolFailure(f"{name} must be a string of at most {max_len} characters")
    return value


def _check_bool(name: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise ToolFailure(f"{name} must be a boolean")
    return value


def _check_int(name: str, value: Any, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (lo <= value <= hi):
        raise ToolFailure(f"{name} must be an integer between {lo} and {hi}")
    return value


def _validate_auth_b(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ToolFailure("auth_b must be an object {auth_method, fields}")
    method = value.get("auth_method")
    fields = value.get("fields")
    if method not in _AUTH_METHODS:
        raise ToolFailure("auth_b.auth_method must be one of: " + ", ".join(sorted(_AUTH_METHODS)))
    if not isinstance(fields, dict) or not fields or len(fields) > 20:
        raise ToolFailure("auth_b.fields must be a non-empty object (max 20 fields)")
    clean: dict[str, str] = {}
    for k, v in fields.items():
        if not isinstance(k, str) or not re.fullmatch(r"[A-Za-z0-9_]{1,60}", k):
            raise ToolFailure("auth_b.fields contains an invalid field name")
        if isinstance(v, (dict, list)) or v is None:
            raise ToolFailure("auth_b.fields values must be strings")
        sv = str(v)
        if len(sv) > 4000:
            raise ToolFailure("auth_b.fields value is too long")
        clean[k] = sv
    return {"auth_method": method, "fields": clean}


class MCPRuntime:
    """Executes MCP tool calls against the LiveAPISec Developer API."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: Any = None,
        client: DevApiClient | None = None,
    ) -> None:
        self.settings = settings
        try:
            api_url = validate_api_base_url(
                settings.api_url, block_private=settings.block_private_targets
            )
        except ValueError as exc:
            raise RuntimeUnavailable(str(exc)) from exc
        self.client = client or DevApiClient(api_url, timeout=settings.timeout, transport=transport)
        self.limiter = RateLimiter(settings.rate_limit_per_min)
        self._identity_cache: dict[str, tuple[float, list[str], dict]] = {}

    # --- auth / scopes --------------------------------------------------------
    async def _scopes_for(self, token: str) -> list[str]:
        fp = key_fingerprint(token)
        cached = self._identity_cache.get(fp)
        now = time.monotonic()
        if cached and cached[0] > now:
            return cached[1]
        who = await self.client.whoami(token)
        scopes = list(who.get("scopes") or []) if isinstance(who, dict) else []
        self._identity_cache[fp] = (now + 60.0, scopes, who if isinstance(who, dict) else {})
        return scopes

    def _required_scope(self, tool: str, args: dict[str, Any]) -> str:
        if tool == "whoami":
            return ""
        if tool in ("start_scan", "start_hacker_scan"):
            return "scans:trigger"
        if tool == "ask":
            action = args.get("action") or "list_sessions"
            return "projects:write" if action in ASK_WRITE_ACTIONS else "projects:read"
        if tool == "get_findings":
            return "projects:read"
        return "projects:read"

    def _is_write(self, tool: str, args: dict[str, Any]) -> bool:
        if tool in ("start_scan", "start_hacker_scan"):
            return True
        if tool == "ask":
            return (args.get("action") or "list_sessions") in ASK_WRITE_ACTIONS
        return False

    # --- audit ----------------------------------------------------------------
    async def _audit(
        self,
        token: str,
        tool: str,
        *,
        ok: bool,
        duration_ms: int,
        error: str | None = None,
    ) -> None:
        entry = {
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tool": tool,
            "ok": ok,
            "duration_ms": duration_ms,
            "key_prefix": key_prefix(token),
            "key_id": key_fingerprint(token),
        }
        if error:
            entry["error"] = redact(error, token)
        # Structured local audit log — never includes the API key.
        audit_logger.info(json.dumps(entry, ensure_ascii=False))
        if not self.settings.audit_enabled or not token or not token.startswith("las_dev_"):
            return
        payload = {
            "tool": tool,
            "ok": ok,
            "duration_ms": duration_ms,
            "error": entry.get("error"),
        }
        try:
            await asyncio.wait_for(self.client.audit(token, payload), timeout=2.0)
        except Exception as exc:  # noqa: BLE001 — audit must never break a tool call
            logger.debug("MCP audit persistence failed: %s", redact(str(exc), token))

    # --- main entrypoint ------------------------------------------------------
    async def handle_tool(self, tool: str, arguments: dict[str, Any], ctx: Any = None) -> Any:
        token, allow_header = resolve_credentials(ctx, self.settings)
        return await self.execute(tool, arguments, token=token, allow_writes_header=allow_header)

    async def execute(
        self,
        tool: str,
        arguments: dict[str, Any] | None = None,
        *,
        token: str | None = None,
        allow_writes_header: bool = False,
    ) -> Any:
        args = dict(arguments or {})
        effective_token = (token or self.settings.api_key or "").strip()
        started = time.monotonic()

        async def _fail(message: str) -> None:
            duration = int((time.monotonic() - started) * 1000)
            await self._audit(effective_token, tool, ok=False, duration_ms=duration, error=message)
            raise ToolFailure(redact(message, effective_token) or "tool failed")

        if tool not in TOOLS:
            await _fail(f"unknown tool: {tool}")
        if not effective_token:
            await _fail(
                "missing API key — set LIVEAPISEC_API_KEY or send Authorization: Bearer las_dev_..."
            )
        try:
            self.limiter.check(effective_token)
        except ValueError as exc:
            await _fail(str(exc))

        # Read-only default: writes need explicit server opt-in (env/header) + scope.
        if self._is_write(tool, args) and not (self.settings.allow_writes or allow_writes_header):
            await _fail(
                "write tools are disabled (read-only mode); set LIVEAPISEC_MCP_ALLOW_WRITES=true "
                "or send X-LiveAPISec-MCP-Allow-Writes: true"
            )

        try:
            required = self._required_scope(tool, args)
            if required:
                scopes = await self._scopes_for(effective_token)
                if not has_scope(scopes, required):
                    await _fail(f"insufficient scope: API key needs {required}")
            result = await self._dispatch(tool, args, effective_token)
        except ToolFailure:
            raise
        except DevApiError as exc:
            await _fail(
                f"{exc.title}: {exc.detail} (HTTP {exc.status})" if exc.status else str(exc)
            )
        except ValueError as exc:
            await _fail(str(exc))

        duration = int((time.monotonic() - started) * 1000)
        await self._audit(effective_token, tool, ok=True, duration_ms=duration)
        return result

    # --- dispatch -------------------------------------------------------------
    async def _dispatch(self, tool: str, args: dict[str, Any], token: str) -> Any:
        handler = getattr(self, f"_tool_{tool}")
        return await handler(args, token)

    async def _tool_whoami(self, args: dict[str, Any], token: str) -> dict:
        who = await self.client.whoami(token)
        scopes = list(who.get("scopes") or []) if isinstance(who, dict) else []
        self._identity_cache[key_fingerprint(token)] = (
            time.monotonic() + 60.0,
            scopes,
            who if isinstance(who, dict) else {},
        )
        return who

    async def _tool_list_projects(self, args: dict[str, Any], token: str) -> list:
        limit = _check_int("limit", args.get("limit", 100), 1, 200)
        offset = _check_int("offset", args.get("offset", 0), 0, 100_000)
        return await self.client.list_projects(token, limit, offset)

    async def _tool_get_project(self, args: dict[str, Any], token: str) -> dict:
        project_id = _check_id("project_id", args.get("project_id"))
        return await self.client.get_project(token, project_id or "")

    async def _tool_list_scans(self, args: dict[str, Any], token: str) -> list:
        project_id = _check_id("project_id", args.get("project_id"))
        return await self.client.list_scans(token, project_id or "")

    async def _tool_get_scan(self, args: dict[str, Any], token: str) -> dict:
        project_id = _check_id("project_id", args.get("project_id"))
        scan_id = _check_id("scan_id", args.get("scan_id"), pattern=_SCAN_ID_RE)
        scans = await self.client.list_scans(token, project_id or "")
        for scan in scans or []:
            if isinstance(scan, dict) and str(scan.get("scan_id")) == scan_id:
                return scan
        raise ToolFailure("scan not found for this project")

    async def _tool_get_findings(self, args: dict[str, Any], token: str) -> list:
        project_id = _check_id("project_id", args.get("project_id"))
        scan_id = _check_id("scan_id", args.get("scan_id"), pattern=_SCAN_ID_RE)
        return await self.client.get_findings(token, project_id or "", scan_id or "")

    async def _tool_get_verdict(self, args: dict[str, Any], token: str) -> dict:
        project_id = _check_id("project_id", args.get("project_id"))
        scan_id = _check_id("scan_id", args.get("scan_id"), pattern=_SCAN_ID_RE)
        baseline_scan_id = _check_id(
            "baseline_scan_id", args.get("baseline_scan_id"), pattern=_SCAN_ID_RE
        )
        fail_on = str(args.get("fail_on") or "high").lower()
        if fail_on not in {"info", "low", "medium", "high", "critical"}:
            raise ToolFailure("fail_on must be one of: info, low, medium, high, critical")
        return await self.client.get_verdict(
            token, project_id or "", scan_id or "", baseline_scan_id or "", fail_on
        )

    async def _tool_get_compliance(self, args: dict[str, Any], token: str) -> dict:
        project_id = _check_id("project_id", args.get("project_id"))
        scan_id = _check_id("scan_id", args.get("scan_id"), pattern=_SCAN_ID_RE)
        return await self.client.get_compliance(token, project_id or "", scan_id or "")

    async def _tool_start_scan(self, args: dict[str, Any], token: str) -> dict:
        project_id = _check_id("project_id", args.get("project_id"))
        environment = _check_id(
            "environment", args.get("environment"), required=False, pattern=_ENV_RE
        )
        branch = _check_optional_str("branch", args.get("branch"), 200)
        commit = _check_optional_str("commit", args.get("commit"), 200)
        tunnel = _check_bool("tunnel", args.get("tunnel", False))
        payload: dict[str, Any] = {
            "branch": branch,
            "commit": commit,
            "environment": environment,
            "tunnel": tunnel,
        }
        auth_b = _validate_auth_b(args.get("auth_b"))
        if auth_b:
            payload["auth_b"] = auth_b
        return await self.client.start_scan(token, project_id or "", payload)

    async def _tool_start_hacker_scan(self, args: dict[str, Any], token: str) -> dict:
        project_id = _check_id("project_id", args.get("project_id"))
        environment = _check_id("environment", args.get("environment"), pattern=_ENV_RE)
        goal = _check_optional_str("goal", args.get("goal"), 200)
        payload: dict[str, Any] = {
            "environment": environment,
            "goal": goal,
            "destructive": _check_bool("destructive", args.get("destructive", False)),
            "thorough": _check_bool("thorough", args.get("thorough", False)),
            "tunnel": _check_bool("tunnel", args.get("tunnel", False)),
        }
        auth_b = _validate_auth_b(args.get("auth_b"))
        if auth_b:
            payload["auth_b"] = auth_b
        return await self.client.start_hacker_scan(token, project_id or "", payload)

    async def _tool_ask(self, args: dict[str, Any], token: str) -> Any:
        action = str(args.get("action") or "list_sessions")
        if action not in _ASK_ACTIONS:
            raise ToolFailure("action must be one of: " + ", ".join(sorted(_ASK_ACTIONS)))
        if action == "list_sessions":
            project_id = _check_id("project_id", args.get("project_id"))
            return await self.client.ask_list_sessions(token, project_id or "")
        if action == "create_session":
            project_id = _check_id("project_id", args.get("project_id"))
            include_ai = _check_bool("include_ai", args.get("include_ai", True))
            return await self.client.ask_create_session(
                token, project_id or "", {"include_ai": include_ai}
            )
        session_id = _check_id("session_id", args.get("session_id"), pattern=_SCAN_ID_RE)
        if action == "get_session":
            return await self.client.ask_get_session(token, session_id or "")
        if action == "answer":
            qid = _check_id("qid", args.get("qid"))
            verdict = str(args.get("verdict") or "")
            if verdict not in _VERDICTS:
                raise ToolFailure("verdict must be one of: pass, fail, na, info")
            note = _check_optional_str("note", args.get("note"), 2000) or ""
            return await self.client.ask_answer(
                token, session_id or "", {"qid": qid, "verdict": verdict, "note": note}
            )
        rounds = _check_int("rounds", args.get("rounds", 1), 1, 10)
        until_dry = _check_bool("until_dry", args.get("until_dry", False))
        return await self.client.ask_followups(token, session_id or "", rounds, until_dry)

    async def _tool_get_certificate(self, args: dict[str, Any], token: str) -> dict:
        project_id = _check_id("project_id", args.get("project_id"))
        scope = str(args.get("scope") or "project")
        if scope not in ("project", "site"):
            raise ToolFailure("scope must be 'project'")
        result = await self.client.get_certificate(token, project_id or "", scope)
        include_pdf = _check_bool("include_pdf", args.get("include_pdf", False))
        if include_pdf:
            scan_id = _check_id("scan_id", args.get("scan_id"), pattern=_SCAN_ID_RE)
            variant = str(args.get("variant") or "full")
            if variant not in ("full", "client"):
                raise ToolFailure("variant must be 'full' or 'client'")
            data = await self.client.get_certificate_pdf(
                token, project_id or "", scan_id or "", variant
            )
            result = dict(result or {})
            result["pdf_base64"] = pdf_to_base64(data)
            result["pdf_mime"] = "application/pdf"
        return result
