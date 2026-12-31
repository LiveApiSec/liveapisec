"""Security helpers: scope normalisation, SSRF checks, rate limiting, redaction."""

from __future__ import annotations

import hashlib
import ipaddress
import socket
import threading
import time
from collections import deque
from urllib.parse import urlparse

LEGACY_SCOPES = {"sites:read": "projects:read", "sites:write": "projects:write"}

# Tools that mutate state or spend scan quota.
WRITE_TOOLS = frozenset({"start_scan", "start_hacker_scan", "ask"})
# `ask` write actions are narrower than the whole tool:
ASK_WRITE_ACTIONS = frozenset({"create_session", "answer", "followups"})


def normalize_scopes(scopes: list[str] | None) -> set[str]:
    return {LEGACY_SCOPES.get(s, s) for s in (scopes or [])}


def has_scope(scopes: list[str] | None, required: str) -> bool:
    """Legacy keys without `scopes` have full access; otherwise check the scope."""
    if not scopes:
        return True
    return required in normalize_scopes(scopes)


def key_fingerprint(token: str) -> str:
    """Short non-reversible id for rate-limit buckets/audit (never the key itself)."""
    if not token:
        return "anon"
    return hashlib.sha256(token.encode()).hexdigest()[:16]


def key_prefix(token: str) -> str:
    """Visible key prefix (las_dev_ab12…) — safe for audit logs."""
    return (token or "")[:13]


def is_local_host(host: str | None) -> bool:
    if not host:
        return True
    h = host.strip().lower().rstrip(".")
    if h in {"localhost", "localtest.me", "lvh.me"} or h.endswith(".local"):
        return True
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def is_ssrf_blocked(url: str | None) -> bool:
    """True when fetching/forwarding this URL could reach a private/internal host.

    Mirrors backend `authz.is_ssrf_blocked`: rejects non-http(s), localhost,
    private/link-local/metadata addresses and DNS rebinding (resolved private IP).
    """
    if not url:
        return True
    try:
        parsed = urlparse(url)
    except ValueError:
        return True
    if parsed.scheme not in ("http", "https"):
        return True
    host = parsed.hostname
    if not host or is_local_host(host):
        return True
    try:
        for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP):
            if is_local_host(info[4][0]):
                return True
    except OSError:
        # Cannot resolve — fail closed for arbitrary tool-supplied URLs.
        return True
    return False


def validate_api_base_url(url: str, *, block_private: bool = False) -> str:
    """Validate the configured Developer API base URL (scheme + optional private block)."""
    try:
        parsed = urlparse((url or "").strip())
    except ValueError as exc:
        raise ValueError("invalid LIVEAPISEC_API_URL") from exc
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("LIVEAPISEC_API_URL must be an http(s) URL")
    if block_private and is_ssrf_blocked(url):
        raise ValueError("LIVEAPISEC_API_URL points to a private/internal address (blocked)")
    return url.strip().rstrip("/")


def redact(text: str | None, token: str = "") -> str | None:
    """Remove the API key (and las_dev_* tokens) from error strings before logging."""
    if text is None:
        return None
    out = str(text)
    if token:
        out = out.replace(token, "***")
    # Generic belt-and-braces for accidental key leakage in messages.
    parts = out.split("las_dev_")
    if len(parts) > 1:
        rebuilt = parts[0]
        for part in parts[1:]:
            suffix = ""
            for i, ch in enumerate(part):
                if not (ch.isalnum() or ch == "_"):
                    suffix = part[i:]
                    break
            rebuilt += "las_dev_***" + suffix
        out = rebuilt
    return out[:500]


class RateLimiter:
    """In-memory sliding-window limiter keyed by a hash of the API key."""

    def __init__(self, limit_per_min: int) -> None:
        self.limit = max(1, int(limit_per_min))
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, token: str) -> None:
        key = key_fingerprint(token)
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            bucket = self._hits.get(key)
            if bucket is None:
                bucket = deque()
                self._hits[key] = bucket
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.limit:
                raise ValueError(
                    f"rate limit exceeded ({self.limit} tool calls/min); try again shortly"
                )
            bucket.append(now)
