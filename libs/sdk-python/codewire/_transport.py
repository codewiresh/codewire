"""Private synchronous boundary over generated Connect clients.

The generated ``connectrpc`` surface is intentionally contained here. Public
SDK modules keep their existing ergonomic, dictionary-based API while later
transport-flip work items supply generated request and response conversion.
"""

from __future__ import annotations

import atexit
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
import threading
from typing import Any, TypeVar

from connectrpc.client import ConnectClientSync
import pyqwest


ClientT = TypeVar("ClientT", bound=ConnectClientSync)
ResponseT = TypeVar("ResponseT")
_UNSET = object()

_DEFAULT_POOL_IDLE_TIMEOUT_SECONDS = 60.0
_DEFAULT_TCP_KEEPALIVE_INTERVAL_SECONDS = 30.0

_SHARED_TRANSPORTS_LOCK = threading.Lock()
_SHARED_TRANSPORTS: dict[bool, pyqwest.SyncHTTPTransport] = {}
_SHARED_CLIENTS: dict[bool, pyqwest.SyncClient] = {}


def _shared_http_client(https: bool) -> pyqwest.SyncClient:
    """Return a process-wide persistent pyqwest SyncClient (HTTP/2 for HTTPS).

    Sharing the connection pool across Codewire/Sandbox instances eliminates
    fresh TCP+TLS handshakes on short-lived helper calls (such as repeated
    ``Sandbox.create_and_exec`` calls) without caching any credentials; every
    RPC still supplies its own Authorization header per call.
    """
    with _SHARED_TRANSPORTS_LOCK:
        client = _SHARED_CLIENTS.get(https)
        if client is not None:
            return client
        http_version = pyqwest.HTTPVersion.HTTP2 if https else None
        transport = pyqwest.SyncHTTPTransport(
            http_version=http_version,
            pool_idle_timeout=_DEFAULT_POOL_IDLE_TIMEOUT_SECONDS,
            tcp_keepalive_interval=_DEFAULT_TCP_KEEPALIVE_INTERVAL_SECONDS,
        )
        client = pyqwest.SyncClient(transport)
        _SHARED_TRANSPORTS[https] = transport
        _SHARED_CLIENTS[https] = client
        return client


def _close_shared_transports() -> None:
    with _SHARED_TRANSPORTS_LOCK:
        transports = list(_SHARED_TRANSPORTS.values())
        _SHARED_TRANSPORTS.clear()
        _SHARED_CLIENTS.clear()
    for transport in transports:
        try:
            transport.close()
        except Exception:
            pass


atexit.register(_close_shared_transports)


class _HttpxResponse:
    """Expose the response attributes the generated client consumes."""

    def __init__(self, response: Any) -> None:
        self._response = response
        self.status = response.status_code
        self.headers = response.headers

    @property
    def content(self) -> bytes:
        return self._response.content

    def json(self) -> Any:
        return self._response.json()


class _HttpxStreamResponse(_HttpxResponse):
    """Adapt HTTPX's streaming response to the generated runtime protocol."""

    trailers: Mapping[str, str] = {}

    @property
    def content(self) -> Iterator[bytes]:
        return self._response.iter_bytes()


class _HttpxClient:
    """Adapt the SDK's caller-owned HTTPX client to connectrpc's transport."""

    def __init__(self, http_client: Any) -> None:
        self._http_client = http_client

    def post(
        self,
        *,
        url: str,
        headers: Any = None,
        content: bytes | None = None,
        timeout: float | None = None,
    ) -> _HttpxResponse:
        response = self._http_client.post(
            url=url,
            headers=list(headers.items()) if headers is not None else None,
            content=content,
            timeout=timeout,
        )
        return _HttpxResponse(response)

    def get(
        self,
        *,
        url: str,
        headers: Any = None,
        timeout: float | None = None,
    ) -> _HttpxResponse:
        response = self._http_client.get(
            url=url,
            headers=list(headers.items()) if headers is not None else None,
            timeout=timeout,
        )
        return _HttpxResponse(response)

    @contextmanager
    def stream(
        self,
        *,
        method: str,
        url: str,
        headers: Any = None,
        content: Iterator[bytes] | None = None,
        timeout: float | None = None,
    ) -> Iterator[_HttpxStreamResponse]:
        with self._http_client.stream(
            method=method,
            url=url,
            headers=list(headers.items()) if headers is not None else None,
            content=content,
            timeout=timeout,
        ) as response:
            yield _HttpxStreamResponse(response)


class ConnectTransport:
    """Own generated synchronous clients, request metadata, and deadlines."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = 30,
        http_client: Any = None,
    ) -> None:
        self._address = base_url.rstrip("/")
        self._headers: Mapping[str, str] = (
            {"Authorization": f"Bearer {api_key}"} if api_key else {}
        )
        self._timeout_ms = int(timeout * 1000)
        self._owned_transport: pyqwest.SyncHTTPTransport | None = None
        if http_client is not None:
            self._http_client: Any = _HttpxClient(http_client)
        else:
            # Share one persistent HTTP/2 connection pool across every generated
            # Connect client and across Codewire/Sandbox instances in this
            # process. HTTPS endpoints force HTTP/2 over TLS ALPN; cleartext
            # http:// keeps auto-negotiation so local HTTP/1.1 servers keep
            # working.
            self._http_client = _shared_http_client(
                self._address.lower().startswith("https://")
            )

    def close(self) -> None:
        """Close any per-transport pool without closing shared or caller-owned clients."""
        if self._owned_transport is not None:
            transport = self._owned_transport
            self._owned_transport = None
            transport.close()

    def client(
        self,
        client_type: type[ClientT],
        *,
        send_compression: Any = _UNSET,
    ) -> ClientT:
        """Construct one generated synchronous client with the SDK deadline."""
        kwargs: dict[str, Any] = {
            "timeout_ms": self._timeout_ms,
            "http_client": self._http_client,
        }
        if send_compression is not _UNSET:
            kwargs["send_compression"] = send_compression
        return client_type(self._address, **kwargs)

    def unary(
        self,
        call: Callable[..., ResponseT],
        request: object,
        *,
        timeout_ms: int | None = None,
    ) -> ResponseT:
        """Issue a generated unary call without translating its errors."""
        return call(request, headers=self._headers, timeout_ms=timeout_ms)

    def server_stream(
        self,
        call: Callable[..., Iterator[ResponseT]],
        request: object,
        *,
        timeout_ms: int | None = None,
    ) -> Iterator[ResponseT]:
        """Return the generated stream lazily without consuming it."""
        return call(request, headers=self._headers, timeout_ms=timeout_ms)

    def client_stream(
        self,
        call: Callable[..., ResponseT],
        request: Iterator[object],
        *,
        timeout_ms: int | None = None,
    ) -> ResponseT:
        """Issue a generated client-streaming call without translating errors."""
        return call(request, headers=self._headers, timeout_ms=timeout_ms)

    def bidi_stream(
        self,
        call: Callable[..., Iterator[ResponseT]],
        request: Iterator[object],
        *,
        timeout_ms: int | None = None,
    ) -> Iterator[ResponseT]:
        """Issue a generated bidirectional-streaming call without translating errors."""
        return call(request, headers=self._headers, timeout_ms=timeout_ms)
