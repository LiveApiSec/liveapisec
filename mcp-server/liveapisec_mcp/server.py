"""FastMCP server wiring: tools, health route, stdio + streamable HTTP transports."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import Context, FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import JSONResponse

from . import __version__
from .config import Settings, settings_from_env
from .runtime import MCPRuntime

INSTRUCTIONS = (
    "LiveAPISec security testing tools. Authenticate with a Developer API key "
    "(las_dev_..., Settings → Developer API) via LIVEAPISEC_API_KEY (stdio) or "
    "Authorization: Bearer (HTTP). Tools are read-only by default; start_scan, "
    "start_hacker_scan and ask write actions require a key scope (scans:trigger / "
    "projects:write) and explicit opt-in (LIVEAPISEC_MCP_ALLOW_WRITES=true or "
    "X-LiveAPISec-MCP-Allow-Writes: true). Never pass secrets in prompts; "
    "credentials for the API under test are only sent through start_scan/auth_b."
)


class BearerAuthMiddleware:
    """Minimal ASGI gate: MCP endpoints require `Authorization: Bearer ...`.

    The token is validated by the LiveAPISec Developer API on the actual tool call
    (invalid/revoked/expired keys fail there); the gate only rejects missing /
    malformed headers before the MCP handshake and keeps `/healthz` public.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope.get("type") == "http":
            path = scope.get("path") or ""
            if path not in ("/healthz", "/healthz/"):
                headers = {k.lower(): v for k, v in (scope.get("headers") or [])}
                auth = headers.get(b"authorization", b"").decode("latin-1")
                if not auth.lower().startswith("bearer ") or not auth[7:].strip():
                    response = JSONResponse(
                        {"error": "missing_or_invalid_bearer_token"},
                        status_code=401,
                        headers={"WWW-Authenticate": "Bearer"},
                    )
                    await response(scope, receive, send)
                    return
        await self.app(scope, receive, send)


def _context_kwargs(ctx: Context) -> Any:  # pragma: no cover - single place for typing
    return ctx


def build_server(
    settings: Settings | None = None,
    *,
    runtime: MCPRuntime | None = None,
    host: str = "0.0.0.0",
    port: int = 8060,
) -> FastMCP:
    """Create the FastMCP instance with all LiveAPISec tools registered."""
    cfg = settings or settings_from_env()
    rt = runtime or MCPRuntime(cfg)
    # Containers listen on 0.0.0.0; DNS-rebinding protection is for localhost only.
    transport_security = TransportSecuritySettings(enable_dns_rebinding_protection=False)
    mcp = FastMCP(
        "liveapisec-mcp",
        instructions=INSTRUCTIONS,
        host=host,
        port=port,
        streamable_http_path="/mcp",
        transport_security=transport_security,
    )

    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(_request: Any) -> JSONResponse:
        # No secrets: only mode/capabilities. Useful for container healthcheck.
        return JSONResponse(
            {
                "status": "ok",
                "service": "liveapisec-mcp",
                "version": __version__,
                "read_only": not cfg.allow_writes,
            }
        )

    async def call(tool: str, arguments: dict[str, Any], ctx: Context) -> Any:
        result = await rt.handle_tool(tool, arguments, ctx)
        # FastMCP flattens bare lists into content blocks (an empty list becomes no
        # content at all), so wrap list results in an object for stable JSON output.
        if isinstance(result, list):
            return {"items": result, "count": len(result)}
        return result

    @mcp.tool(
        name="whoami", description="Identify the API key: organisation, scopes, prefix, expiry."
    )
    async def whoami(ctx: Context) -> Any:
        return await call("whoami", {}, ctx)

    @mcp.tool(name="list_projects", description="List projects (API specs) for the organisation.")
    async def list_projects(limit: int = 100, offset: int = 0, ctx: Context = None) -> Any:  # type: ignore[assignment]
        return await call("list_projects", {"limit": limit, "offset": offset}, ctx)

    @mcp.tool(
        name="get_project",
        description="Get one project (id or slug): URLs, endpoints count, auth profile.",
    )
    async def get_project(project_id: str, ctx: Context = None) -> Any:  # type: ignore[assignment]
        return await call("get_project", {"project_id": project_id}, ctx)

    @mcp.tool(name="list_scans", description="List recent security tests (scans) for a project.")
    async def list_scans(project_id: str, ctx: Context = None) -> Any:  # type: ignore[assignment]
        return await call("list_scans", {"project_id": project_id}, ctx)

    @mcp.tool(
        name="get_scan", description="Get one scan's status and summary (by project + scan id)."
    )
    async def get_scan(project_id: str, scan_id: str, ctx: Context = None) -> Any:  # type: ignore[assignment]
        return await call("get_scan", {"project_id": project_id, "scan_id": scan_id}, ctx)

    @mcp.tool(
        name="get_findings",
        description="List findings for a scan (category, severity, evidence, AI analysis).",
    )
    async def get_findings(project_id: str, scan_id: str, ctx: Context = None) -> Any:  # type: ignore[assignment]
        return await call("get_findings", {"project_id": project_id, "scan_id": scan_id}, ctx)

    @mcp.tool(
        name="get_verdict",
        description="CI verdict comparing a scan to a baseline (new/fixed/persisting findings).",
    )
    async def get_verdict(
        project_id: str,
        scan_id: str,
        baseline_scan_id: str,
        fail_on: str = "high",
        ctx: Context = None,  # type: ignore[assignment]
    ) -> Any:
        return await call(
            "get_verdict",
            {
                "project_id": project_id,
                "scan_id": scan_id,
                "baseline_scan_id": baseline_scan_id,
                "fail_on": fail_on,
            },
            ctx,
        )

    @mcp.tool(
        name="get_compliance",
        description="Compliance mapping (PCI DSS, SOC 2, ISO 27001, GDPR, NIS2) for a scan.",
    )
    async def get_compliance(project_id: str, scan_id: str, ctx: Context = None) -> Any:  # type: ignore[assignment]
        return await call("get_compliance", {"project_id": project_id, "scan_id": scan_id}, ctx)

    @mcp.tool(
        name="start_scan",
        description=(
            "Start a security scan for a project (write tool: needs scans:trigger scope + opt-in). "
            "Optional branch/commit for CI context, environment (URL name), tunnel, auth_b."
        ),
    )
    async def start_scan(
        project_id: str,
        branch: str | None = None,
        commit: str | None = None,
        environment: str | None = None,
        tunnel: bool = False,
        auth_b: dict[str, Any] | None = None,
        ctx: Context = None,  # type: ignore[assignment]
    ) -> Any:
        return await call(
            "start_scan",
            {
                "project_id": project_id,
                "branch": branch,
                "commit": commit,
                "environment": environment,
                "tunnel": tunnel,
                "auth_b": auth_b,
            },
            ctx,
        )

    @mcp.tool(
        name="start_hacker_scan",
        description=(
            "Start an AI hacker-mode scan against a dev/staging environment (write tool: needs "
            "scans:trigger scope + opt-in; production and unverified public domains are refused by the API)."
        ),
    )
    async def start_hacker_scan(
        project_id: str,
        environment: str,
        goal: str | None = None,
        destructive: bool = False,
        thorough: bool = False,
        tunnel: bool = False,
        auth_b: dict[str, Any] | None = None,
        ctx: Context = None,  # type: ignore[assignment]
    ) -> Any:
        return await call(
            "start_hacker_scan",
            {
                "project_id": project_id,
                "environment": environment,
                "goal": goal,
                "destructive": destructive,
                "thorough": thorough,
                "tunnel": tunnel,
                "auth_b": auth_b,
            },
            ctx,
        )

    @mcp.tool(
        name="ask",
        description=(
            "Ask-mode questionnaire sessions. Actions: list_sessions, create_session, get_session, "
            "answer (qid + verdict pass|fail|na|info + note), followups. Write actions need "
            "projects:write scope + opt-in."
        ),
    )
    async def ask(
        action: str = "list_sessions",
        project_id: str | None = None,
        session_id: str | None = None,
        qid: str | None = None,
        verdict: str | None = None,
        note: str | None = None,
        include_ai: bool = True,
        rounds: int = 1,
        until_dry: bool = False,
        ctx: Context = None,  # type: ignore[assignment]
    ) -> Any:
        return await call(
            "ask",
            {
                "action": action,
                "project_id": project_id,
                "session_id": session_id,
                "qid": qid,
                "verdict": verdict,
                "note": note,
                "include_ai": include_ai,
                "rounds": rounds,
                "until_dry": until_dry,
            },
            ctx,
        )

    @mcp.tool(
        name="get_certificate",
        description=(
            "Get a project's certificate / Trust Page links and embed snippets. Set include_pdf=true "
            "with scan_id to also return the certificate PDF as base64 (only when the scan passed)."
        ),
    )
    async def get_certificate(
        project_id: str,
        scope: str = "project",
        scan_id: str | None = None,
        include_pdf: bool = False,
        variant: str = "full",
        ctx: Context = None,  # type: ignore[assignment]
    ) -> Any:
        return await call(
            "get_certificate",
            {
                "project_id": project_id,
                "scope": scope,
                "scan_id": scan_id,
                "include_pdf": include_pdf,
                "variant": variant,
            },
            ctx,
        )

    return mcp


def create_http_app(settings: Settings | None = None, *, runtime: MCPRuntime | None = None) -> Any:
    """ASGI app serving MCP over Streamable HTTP at `/mcp` + `/healthz`."""
    mcp = build_server(settings, runtime=runtime)
    return BearerAuthMiddleware(mcp.streamable_http_app())
