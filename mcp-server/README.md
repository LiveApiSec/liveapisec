# liveapisec-mcp — MCP server for LiveAPISec

<!-- mcp-name: io.github.LiveApiSec/liveapisec-mcp -->

Model Context Protocol (MCP) server that exposes the **LiveAPISec Developer API**
as tools for AI agents (Claude Desktop, Cursor, Codex, pi, …). One package, two
transports:

- **stdio** (default, local subprocess) — `liveapisec-mcp`
- **Streamable HTTP** (`/mcp` + `/healthz`) — `liveapisec-mcp --transport streamable-http`

It can also run in Docker (`mcp-server/Dockerfile`, compose services `mcp_dev` /
`mcp_prod`); the LiveAPISec backend proxies `/mcp` to it so the hosted URL is
`https://api.liveapisec.com/mcp`.

## Install

```bash
# local (isolated, recommended)
pipx install liveapisec-mcp
# or without installing
uvx --from liveapisec-mcp liveapisec-mcp
# or from source
pip install ./mcp-server
```

## Configure

| Env var | Default | Description |
|---|---|---|
| `LIVEAPISEC_API_URL` | `https://api.liveapisec.com` | LiveAPISec backend/API base URL |
| `LIVEAPISEC_API_KEY` | — | Developer API key `las_dev_...` (stdio; for HTTP use `Authorization: Bearer`) |
| `LIVEAPISEC_MCP_ALLOW_WRITES` | `false` | Enable write tools (still requires key scope) |
| `LIVEAPISEC_MCP_RATE_LIMIT_PER_MIN` | `60` | Per-key tool calls per minute |
| `LIVEAPISEC_MCP_AUDIT` | `true` | Structured audit log + best-effort `POST /developers/mcp/audit` |
| `LIVEAPISEC_MCP_TIMEOUT` | `30` | Developer API request timeout (seconds) |
| `LIVEAPISEC_MCP_BLOCK_PRIVATE_TARGETS` | `false` | Block private/internal `LIVEAPISEC_API_URL` (SSRF hardening) |
| `LIVEAPISEC_MCP_TRANSPORT` | `stdio` | `stdio` or `streamable-http` |
| `LIVEAPISEC_MCP_HOST` / `LIVEAPISEC_MCP_PORT` | `0.0.0.0` / `8060` | HTTP bind address |

The API key is **never logged**. Audit entries contain only a short prefix and
a non-reversible fingerprint.

## MCP client configuration

### stdio (local desktop agents)

```json
{
  "mcpServers": {
    "liveapisec": {
      "command": "uvx",
      "args": ["--from", "liveapisec-mcp", "liveapisec-mcp"],
      "env": {
        "LIVEAPISEC_API_URL": "https://api.liveapisec.com",
        "LIVEAPISEC_API_KEY": "las_dev_...",
        "LIVEAPISEC_MCP_ALLOW_WRITES": "false"
      }
    }
  }
}
```

### Streamable HTTP (hosted)

```json
{
  "mcpServers": {
    "liveapisec": {
      "url": "https://api.liveapisec.com/mcp",
      "headers": {
        "Authorization": "Bearer las_dev_...",
        "X-LiveAPISec-MCP-Allow-Writes": "false"
      }
    }
  }
}
```

Generate the key in **Settings → Developer API → Create API key** (the plaintext
is shown once). Use least privilege: `projects:read` for read tools, add
`scans:trigger` to allow `start_scan` / `start_hacker_scan`, and
`projects:write` for `ask` create/answer/followups. Legacy keys without scopes
have full access.

## Tools

| Tool | Scope | Notes |
|---|---|---|
| `whoami` | any valid key | org, prefix, scopes, expiry |
| `list_projects` | `projects:read` | pagination `limit`/`offset` |
| `get_project` | `projects:read` | project id or slug |
| `list_scans` | `projects:read` | recent scans |
| `get_scan` | `projects:read` | one scan status/summary |
| `get_findings` | `projects:read` | findings for a scan |
| `get_verdict` | `projects:read` | CI verdict vs baseline (`fail_on`) |
| `get_compliance` | `projects:read` | PCI DSS / SOC 2 / ISO 27001 / GDPR / NIS2 mapping |
| `get_certificate` | `projects:read` | Trust Page links + embed snippets; `include_pdf=true` + `scan_id` returns base64 PDF |
| `ask` (list/get) | `projects:read` | ask-mode sessions |
| `ask` (create/answer/followups) | `projects:write` | **write**: needs opt-in |
| `start_scan` | `scans:trigger` | **write**: needs opt-in |
| `start_hacker_scan` | `scans:trigger` | **write**: needs opt-in; dev/staging only |

**Read-only by default:** write tools are refused unless you set
`LIVEAPISEC_MCP_ALLOW_WRITES=true` (stdio) or send
`X-LiveAPISec-MCP-Allow-Writes: true` (HTTP) **and** the key has the required
scope. The Developer API enforces key validity, revocation, scopes, plan limits
and SSRF/authorization checks for scans.

## Security

- Keys are validated by the Developer API; revoked/expired keys fail with 401/402
  and the hosted `/mcp` proxy rejects them before the MCP handshake.
- Parameters are validated (ids, enums, lengths, `auth_b` shape); errors are
  redacted so keys never appear in tool output or logs.
- Per-key sliding-window rate limit (default 60 tool calls/min) on top of the
  backend per-IP limiter.
- Structured JSON audit log (`liveapisec_mcp.audit` logger → stderr) + best-effort
  audit event persisted in the organisation audit log
  (`POST /developers/mcp/audit`).
- `is_ssrf_blocked()` rejects non-http(s), localhost/private/link-local/metadata
  hosts and DNS-rebinding; used for URL inputs and optional API base validation.

## Run as HTTP server / Docker

```bash
# local HTTP
LIVEAPISEC_API_URL=http://127.0.0.1:8050 \
liveapisec-mcp --transport streamable-http --host 0.0.0.0 --port 8060

# Docker
docker build -t liveapisec-mcp ./mcp-server
docker run --rm -p 8060:8060 \
  -e LIVEAPISEC_API_URL=http://host.docker.internal:8050 \
  liveapisec-mcp

# compose (repo root): mcp_dev / mcp_prod services
docker compose -f docker-compose.dev.yml up -d mcp_dev
curl http://10.0.0.10:8060/healthz
```

MCP endpoint: `POST/GET/DELETE http://<host>:8060/mcp` (Bearer required),
health: `GET /healthz` (no secrets).

## Tests & lint

```bash
cd mcp-server
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q          # runtime + stdio + streamable HTTP transport tests
ruff check liveapisec_mcp tests
```

## Publishing (PyPI / uvx / Docker)

The package metadata is ready for PyPI (`liveapisec-mcp`), `uvx` and Docker.
Publishing itself needs repository credentials:

```bash
cd mcp-server
python -m pip install build twine
python -m build
twine upload dist/*        # requires PyPI token
# uvx --from liveapisec-mcp liveapisec-mcp  works after the PyPI release
docker build -t liveapisec/liveapisec-mcp:latest ./mcp-server
```
