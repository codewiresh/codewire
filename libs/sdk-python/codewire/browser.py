"""Managed sandbox browser (``EnvironmentBrowserService``) and single-call
ephemeral browser sessions (``BrowserSessionService``).

Responses carrying ``connect_url`` contain a short-lived ``cwb_`` connect
ticket. Do not log ``connect_url``.
"""
from __future__ import annotations

from typing import Any

from codewire._context import ConnectContext
from codewire._convert import timestamp_string
from codewire.v1 import environment_browser_pb2 as pb
from codewire.v1.environment_browser_connect import (
    BrowserSessionServiceClientSync,
    EnvironmentBrowserServiceClientSync,
)

# Starting Chromium inside a running Sandbox waits until port 9222 serves a
# live page target; allow slightly more headroom than the server's 40s budget.
START_TIMEOUT_MS = 45_000

# Creating a browser session may fall back to a cold Sandbox boot (up to 60s
# server readiness wait) before launching Chromium.
CREATE_SESSION_TIMEOUT_MS = 75_000

_BROWSER_STATES = {
    pb.ENVIRONMENT_BROWSER_STATE_UNAVAILABLE: "unavailable",
    pb.ENVIRONMENT_BROWSER_STATE_STOPPED: "stopped",
    pb.ENVIRONMENT_BROWSER_STATE_STARTING: "starting",
    pb.ENVIRONMENT_BROWSER_STATE_RUNNING: "running",
}

_SESSION_STATUSES = {
    pb.BROWSER_SESSION_STATUS_CREATED: "created",
    pb.BROWSER_SESSION_STATUS_RUNNING: "running",
    pb.BROWSER_SESSION_STATUS_COMPLETED: "completed",
    pb.BROWSER_SESSION_STATUS_FAILED: "failed",
    pb.BROWSER_SESSION_STATUS_TIMED_OUT: "timed_out",
}


def browser_to_dict(message: pb.EnvironmentBrowser) -> dict[str, Any]:
    """Render an ``EnvironmentBrowser`` message as a plain dictionary."""
    value: dict[str, Any] = {"state": _BROWSER_STATES.get(message.state, "unknown")}
    if message.unavailable_reason:
        value["unavailable_reason"] = message.unavailable_reason
    if message.HasField("running"):
        running = message.running
        entry: dict[str, Any] = {
            "port": running.port,
            "headless": running.headless,
            "viewport_width": running.viewport_width,
            "viewport_height": running.viewport_height,
        }
        if running.HasField("started_at"):
            entry["started_at"] = timestamp_string(running.started_at)
        value["running"] = entry
    return value


def browser_session_to_dict(message: pb.BrowserSession) -> dict[str, Any]:
    """Render a ``BrowserSession`` message as a plain dictionary."""
    value: dict[str, Any] = {
        "session_id": message.session_id,
        "org_id": message.org_id,
        "status": _SESSION_STATUSES.get(message.status, "unknown"),
        "headless": message.headless,
        "viewport_width": message.viewport_width,
        "viewport_height": message.viewport_height,
        "labels": dict(message.labels),
    }
    if message.HasField("created_at"):
        value["created_at"] = timestamp_string(message.created_at)
    if message.HasField("expires_at"):
        value["expires_at"] = timestamp_string(message.expires_at)
    if message.HasField("ended_at"):
        value["ended_at"] = timestamp_string(message.ended_at)
    return value


class Browser:
    """Starts, reads, mints connect URLs for, and stops the browser of one environment."""

    def __init__(self, context: ConnectContext, environment_id: str) -> None:
        self._context = context
        self._environment_id = environment_id
        self._client = context.transport.client(EnvironmentBrowserServiceClientSync)

    def start(
        self,
        *,
        headless: bool | None = None,
        viewport_width: int = 0,
        viewport_height: int = 0,
        proxy_server: str = "",
    ) -> dict[str, Any]:
        """Start the managed browser (or return the running one) and mint a CDP connect URL."""
        kwargs: dict[str, Any] = {
            "org_id": self._context.resolve_org_id(),
            "environment_id": self._environment_id,
            "viewport_width": viewport_width,
            "viewport_height": viewport_height,
            "proxy_server": proxy_server,
        }
        if headless is not None:
            kwargs["headless"] = headless
        response = self._context.unary(
            self._client.start_browser,
            pb.StartBrowserRequest(**kwargs),
            timeout_ms=START_TIMEOUT_MS,
        )
        result: dict[str, Any] = {
            "browser": _browser(response),
            "connect_url": response.connect_url,
        }
        if response.HasField("connect_url_expires_at"):
            result["connect_url_expires_at"] = timestamp_string(
                response.connect_url_expires_at
            )
        return result

    def get(self) -> dict[str, Any]:
        """Read the managed browser's state without minting a connect URL."""
        response = self._context.unary(
            self._client.get_browser,
            pb.GetBrowserRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=self._environment_id,
            ),
        )
        return _browser(response)

    def mint_connect_url(self) -> dict[str, Any]:
        """Mint a fresh short-lived CDP WebSocket connect URL for a running browser."""
        response = self._context.unary(
            self._client.mint_browser_connect_url,
            pb.MintBrowserConnectUrlRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=self._environment_id,
            ),
        )
        result: dict[str, Any] = {"connect_url": response.connect_url}
        if response.HasField("expires_at"):
            result["expires_at"] = timestamp_string(response.expires_at)
        return result

    def stop(self) -> dict[str, Any]:
        """Stop the managed browser. Stopping one that does not run succeeds."""
        response = self._context.unary(
            self._client.stop_browser,
            pb.StopBrowserRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=self._environment_id,
            ),
        )
        return _browser(response)


class BrowserSessions:
    """Single-call ephemeral browser session API (``BrowserSessionService``)."""

    def __init__(self, context: ConnectContext) -> None:
        self._context = context
        self._client = context.transport.client(BrowserSessionServiceClientSync)

    def create(
        self,
        *,
        headless: bool | None = None,
        viewport_width: int = 0,
        viewport_height: int = 0,
        timeout_seconds: int = 0,
        proxy_server: str = "",
        labels: dict[str, str] | None = None,
        idempotency_key: str = "",
    ) -> dict[str, Any]:
        """Create an ephemeral browser session and return ``session`` + ``connect_url``."""
        kwargs: dict[str, Any] = {
            "org_id": self._context.resolve_org_id(),
            "viewport_width": viewport_width,
            "viewport_height": viewport_height,
            "timeout_seconds": timeout_seconds,
            "proxy_server": proxy_server,
            "labels": labels or {},
            "idempotency_key": idempotency_key,
        }
        if headless is not None:
            kwargs["headless"] = headless
        response = self._context.unary(
            self._client.create_browser_session,
            pb.CreateBrowserSessionRequest(**kwargs),
            timeout_ms=CREATE_SESSION_TIMEOUT_MS,
        )
        result: dict[str, Any] = {
            "session": _session(response),
            "connect_url": response.connect_url,
        }
        if response.HasField("connect_url_expires_at"):
            result["connect_url_expires_at"] = timestamp_string(
                response.connect_url_expires_at
            )
        return result

    def get(
        self,
        session_id: str,
        *,
        include_connect_url: bool = False,
    ) -> dict[str, Any]:
        """Retrieve a browser session by ID."""
        response = self._context.unary(
            self._client.get_browser_session,
            pb.GetBrowserSessionRequest(
                org_id=self._context.resolve_org_id(),
                session_id=session_id,
                include_connect_url=include_connect_url,
            ),
        )
        result: dict[str, Any] = {"session": _session(response)}
        if response.connect_url:
            result["connect_url"] = response.connect_url
        if response.HasField("connect_url_expires_at"):
            result["connect_url_expires_at"] = timestamp_string(
                response.connect_url_expires_at
            )
        return result

    def list(self, *, include_ended: bool = False) -> list[dict[str, Any]]:
        """List browser sessions in the organization. Never returns ``connect_url``."""
        response = self._context.unary(
            self._client.list_browser_sessions,
            pb.ListBrowserSessionsRequest(
                org_id=self._context.resolve_org_id(),
                include_ended=include_ended,
            ),
        )
        return [browser_session_to_dict(session) for session in response.sessions]

    def destroy(self, session_id: str) -> dict[str, Any]:
        """Destroy a browser session and its underlying environment idempotently."""
        response = self._context.unary(
            self._client.destroy_browser_session,
            pb.DestroyBrowserSessionRequest(
                org_id=self._context.resolve_org_id(),
                session_id=session_id,
            ),
        )
        return _session(response)

    def get_connect_url(self, session_id: str) -> dict[str, Any]:
        """Mint a fresh short-lived CDP WebSocket connect URL for a running session."""
        response = self._context.unary(
            self._client.get_browser_session_connect_url,
            pb.GetBrowserSessionConnectUrlRequest(
                org_id=self._context.resolve_org_id(),
                session_id=session_id,
            ),
        )
        result: dict[str, Any] = {"connect_url": response.connect_url}
        if response.HasField("expires_at"):
            result["expires_at"] = timestamp_string(response.expires_at)
        return result

    def close(self) -> None:
        self._client.close()


def _browser(response: Any) -> dict[str, Any]:
    if not response.HasField("browser"):
        raise RuntimeError("browser response omitted browser")
    return browser_to_dict(response.browser)


def _session(response: Any) -> dict[str, Any]:
    if not response.HasField("session"):
        raise RuntimeError("browser session response omitted session")
    return browser_session_to_dict(response.session)
