"""Thin async HTTP client for the LiveAPISec Developer API (`/developers/*`).

Uses the caller's `las_dev_*` key as `Authorization: Bearer …`. The key is never
logged; errors are normalised to `DevApiError` with status/title/detail.
"""

from __future__ import annotations

import base64
from typing import Any

import httpx


class DevApiError(RuntimeError):
    """Developer API error (RFC 7807 problem details)."""

    def __init__(self, status: int | None, title: str, detail: str = "") -> None:
        super().__init__(f"{title}: {detail}".strip(" :"))
        self.status = status
        self.title = title
        self.detail = detail


class DevApiClient:
    def __init__(
        self,
        api_url: str,
        timeout: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout
        self._transport = transport

    async def request(
        self,
        method: str,
        path: str,
        *,
        token: str,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        expect_bytes: bool = False,
    ) -> Any:
        if not token:
            raise DevApiError(
                401, "Missing API key", "set LIVEAPISEC_API_KEY or Authorization header"
            )
        if not token.startswith("las_dev_"):
            raise DevApiError(401, "Invalid API key", "Developer API key must start with las_dev_")
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        url = f"{self.api_url}{path}"
        try:
            async with httpx.AsyncClient(timeout=self.timeout, transport=self._transport) as client:
                resp = await client.request(method, url, headers=headers, params=params, json=json)
        except httpx.HTTPError as exc:
            raise DevApiError(None, "Connection error", str(exc)) from exc
        if resp.status_code >= 400:
            title, detail = "Error", ""
            try:
                body = resp.json()
                title = body.get("title") or body.get("error") or "Error"
                detail = body.get("detail") or body.get("error_description") or ""
            except Exception:  # noqa: BLE001
                detail = resp.text[:300]
            raise DevApiError(resp.status_code, str(title), str(detail))
        if resp.status_code == 204 or not resp.content:
            return None
        if expect_bytes:
            return resp.content
        try:
            return resp.json()
        except ValueError as exc:
            raise DevApiError(resp.status_code, "Invalid response", "expected JSON") from exc

    # --- Developer API methods ------------------------------------------------
    async def whoami(self, token: str) -> dict:
        return await self.request("GET", "/developers/whoami", token=token)

    async def list_projects(self, token: str, limit: int, offset: int) -> list:
        return await self.request(
            "GET",
            "/developers/projects",
            token=token,
            params={"limit": limit, "offset": offset},
        )

    async def get_project(self, token: str, project_id: str) -> dict:
        return await self.request("GET", f"/developers/projects/{project_id}", token=token)

    async def list_scans(self, token: str, project_id: str) -> list:
        return await self.request("GET", f"/developers/projects/{project_id}/scans", token=token)

    async def get_findings(self, token: str, project_id: str, scan_id: str) -> list:
        return await self.request(
            "GET",
            f"/developers/projects/{project_id}/scans/{scan_id}/findings",
            token=token,
        )

    async def get_verdict(
        self,
        token: str,
        project_id: str,
        scan_id: str,
        baseline_scan_id: str,
        fail_on: str,
    ) -> dict:
        return await self.request(
            "GET",
            f"/developers/projects/{project_id}/scans/{scan_id}/verdict",
            token=token,
            params={"baseline_scan_id": baseline_scan_id, "fail_on": fail_on},
        )

    async def get_compliance(self, token: str, project_id: str, scan_id: str) -> dict:
        return await self.request(
            "GET",
            f"/developers/projects/{project_id}/scans/{scan_id}/compliance",
            token=token,
        )

    async def start_scan(self, token: str, project_id: str, payload: dict) -> dict:
        return await self.request(
            "POST", f"/developers/projects/{project_id}/scans", token=token, json=payload
        )

    async def start_hacker_scan(self, token: str, project_id: str, payload: dict) -> dict:
        return await self.request(
            "POST",
            f"/developers/projects/{project_id}/hacker-scans",
            token=token,
            json=payload,
        )

    async def ask_list_sessions(self, token: str, project_id: str) -> list:
        return await self.request(
            "GET", f"/developers/projects/{project_id}/ask-sessions", token=token
        )

    async def ask_create_session(self, token: str, project_id: str, payload: dict) -> dict:
        return await self.request(
            "POST",
            f"/developers/projects/{project_id}/ask-sessions",
            token=token,
            json=payload,
        )

    async def ask_get_session(self, token: str, session_id: str) -> dict:
        return await self.request("GET", f"/developers/ask-sessions/{session_id}", token=token)

    async def ask_answer(self, token: str, session_id: str, payload: dict) -> dict:
        return await self.request(
            "POST", f"/developers/ask-sessions/{session_id}/answers", token=token, json=payload
        )

    async def ask_followups(
        self, token: str, session_id: str, rounds: int, until_dry: bool
    ) -> dict:
        return await self.request(
            "POST",
            f"/developers/ask-sessions/{session_id}/followups",
            token=token,
            params={"rounds": rounds, "until_dry": str(until_dry).lower()},
        )

    async def get_certificate(self, token: str, project_id: str, scope: str) -> dict:
        return await self.request(
            "GET",
            "/developers/certificate",
            token=token,
            params={"scope": scope, "project": project_id},
        )

    async def get_certificate_pdf(
        self, token: str, project_id: str, scan_id: str, variant: str
    ) -> bytes:
        data = await self.request(
            "GET",
            f"/developers/projects/{project_id}/scans/{scan_id}/certificate.pdf",
            token=token,
            params={"variant": variant},
            expect_bytes=True,
        )
        return data or b""

    async def audit(self, token: str, payload: dict) -> None:
        await self.request("POST", "/developers/mcp/audit", token=token, json=payload)


def pdf_to_base64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")
