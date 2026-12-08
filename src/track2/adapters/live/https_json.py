"""Bounded HTTPS JSON client for live provider adapters (S10-C2, ADR-001).

Standard library only, using a direct ``http.client`` HTTPS connection.

Security properties:

* **Destination.** The exact host is fixed at construction by the composition
  root from trusted server configuration and validated as a lowercase DNS
  name; requests may choose only a validated absolute path. The scheme is
  always ``https`` on the default port. No caller-supplied URL, userinfo,
  port, query, or fragment is accepted, so prompts, provider output, and
  retrieved content cannot steer the destination.
* **Redirects** are never followed (a 3xx is a sanitized ``redirect`` error),
  so the bearer credential is never forwarded to another destination.
* **Proxies.** Direct connections ignore environment proxy settings,
  so ``HTTPS_PROXY`` and similar cannot silently reroute traffic carrying the
  credential. Proxy support would need an explicit, reviewed deployment change.
* **TLS.** Certificate and hostname verification use the system trust store.
  The TLS context does not enable environment-driven key logging.
* **Bounds.** Request bodies are capped before sending. Responses are read in
  chunks and refused as soon as the cap is exceeded, never loaded unbounded.
* **Time.** A bounded worker enforces the caller's overall I/O deadline.
  On deadline the connected socket is shut down, which also interrupts
  buffered header or body reads. A stalled resolver or a stalled TLS
  handshake can keep occupying a worker after the caller's deadline has
  been reported (the worker is not forcibly terminated, and at most
  ``MAX_IN_FLIGHT`` workers exist per client), but neither can send the
  authenticated request: the request is written only after the connection
  is established and the cancellation and deadline checks pass.
* **Sanitized failures.** Errors carry only a fixed ``kind``; no URL, header,
  body, credential, or provider error text appears in exceptions or ``repr``.
  Non-2xx bodies are never read.
* **Raw bodies (S10-C3).** ``post_bytes`` sends pre-serialized bytes to a
  validated path with an optional validated query (for example a reviewed
  capability URL whose query holds a signature), with only caller-named,
  validated, non-reserved headers and **no** ``Authorization`` header. It
  uses the same destination, TLS, proxy, redirect, deadline, worker, and
  bounded-read machinery. It returns the status of a 3xx without following
  it, and never reads a non-2xx body.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import math
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from queue import Empty, Queue
from threading import BoundedSemaphore, Event, Thread
from typing import Protocol

_HOST = re.compile(
    r"(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"
)
_PATH = re.compile(r"/[A-Za-z0-9._~:/-]{1,1024}")
_BEARER = re.compile(r"[A-Za-z0-9._~+/=-]{16,4096}")
CHUNK_BYTES = 16384
MAX_IN_FLIGHT = 2
_QUERY = re.compile(r"[A-Za-z0-9._~%=&+-]{1,4096}")
_HEADER_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,63}")
_HEADER_VALUE = re.compile(r"[\x21-\x7e](?:[\x20-\x7e]{0,4094}[\x21-\x7e])?")
MAX_EXTRA_HEADERS = 8
RESERVED_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "cookie",
        "expect",
        "te",
        "upgrade",
    }
)


class TransportError(Exception):
    """A sanitized transport failure. ``kind`` is a fixed code."""

    KINDS = frozenset(
        {
            "invalid_request",
            "request_too_large",
            "timeout",
            "connection",
            "tls",
            "redirect",
            "response_too_large",
            "invalid_json",
        }
    )

    def __init__(self, kind: str) -> None:
        if kind not in self.KINDS:
            kind = "connection"
        super().__init__(kind)
        self.kind = kind


@dataclass(frozen=True)
class JsonResponse:
    """HTTP status and, for 2xx only, the strictly parsed JSON body."""

    status: int
    body: object = field(default=None, repr=False)


@dataclass(frozen=True)
class RawReply:
    """HTTP status and, for 2xx only, the bounded raw body (``post_bytes``)."""

    status: int
    body: bytes = field(default=b"", repr=False)


class RawResponse(Protocol):
    """The subset of ``http.client.HTTPResponse`` the client reads."""

    status: int

    def read(self, amount: int) -> bytes: ...

    def close(self) -> None: ...


Opener = Callable[[urllib.request.Request, float], RawResponse]
"""In-process transport seam for synthetic verification."""


def _no_constant(name: str) -> object:
    raise ValueError("non-finite number")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite number")
    return number


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def strict_json_bytes(data: bytes) -> object:
    """Parse UTF-8 JSON refusing duplicate keys, NaN, and Infinity."""
    return json.loads(
        data.decode("utf-8"),
        object_pairs_hook=_pairs,
        parse_constant=_no_constant,
        parse_float=_finite_float,
    )


def valid_host(host: object) -> bool:
    """Whether ``host`` is an acceptable fixed destination (lowercase DNS name)."""
    return isinstance(host, str) and _HOST.fullmatch(host) is not None


def valid_target(path: object, query: object = None) -> bool:
    """Whether a ``post_bytes`` path and optional query pass validation."""
    if (
        not isinstance(path, str)
        or not _PATH.fullmatch(path)
        or "//" in path
        or "/." in path
    ):
        return False
    return query is None or (
        isinstance(query, str) and _QUERY.fullmatch(query) is not None
    )


def valid_headers(headers: Sequence[tuple[str, str]]) -> bool:
    """Whether extra ``post_bytes`` headers are valid, unique, and unreserved."""
    if len(headers) > MAX_EXTRA_HEADERS:
        return False
    seen: set[str] = set()
    for name, value in headers:
        if (
            not isinstance(name, str)
            or not isinstance(value, str)
            or not _HEADER_NAME.fullmatch(name)
            or not _HEADER_VALUE.fullmatch(value)
            or name.lower() in RESERVED_HEADERS
            or name.lower() in seen
        ):
            return False
        seen.add(name.lower())
    return True


class HttpsJsonClient:
    """POST JSON to one fixed, trusted HTTPS host."""

    def __init__(
        self,
        host: str,
        *,
        timeout_seconds: float,
        deadline_seconds: float,
        max_request_bytes: int,
        max_response_bytes: int,
        opener: Opener | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        """Validate and fix the destination and bounds (composition root only).

        Raises:
            ValueError: On an invalid host or out-of-range bound.
        """
        if not isinstance(host, str) or not _HOST.fullmatch(host):
            raise ValueError("invalid host")
        for value, low, high in (
            (timeout_seconds, 0.1, 120.0),
            (deadline_seconds, 0.1, 600.0),
        ):
            if isinstance(value, bool) or not isinstance(value, int | float):
                raise TypeError("invalid timeout")
            if not low <= float(value) <= high:
                raise ValueError("invalid timeout")
        for size in (max_request_bytes, max_response_bytes):
            if type(size) is not int or not 1 <= size <= 64 * 1024 * 1024:
                raise ValueError("invalid size bound")
        self._host = host
        self._timeout = float(timeout_seconds)
        self._deadline = float(deadline_seconds)
        self._max_request = max_request_bytes
        self._max_response = max_response_bytes
        self._open = opener
        self._monotonic = monotonic
        self._slots = BoundedSemaphore(MAX_IN_FLIGHT)
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if opener is None:
            self._context.load_default_certs()

    def __repr__(self) -> str:
        return "HttpsJsonClient(<fixed host>)"

    @property
    def host(self) -> str:
        """The fixed destination host (not secret)."""
        return self._host

    def post(
        self, path: str, payload: Mapping[str, object], *, bearer: str
    ) -> JsonResponse:
        """Send one POST and return the status and (2xx) parsed body.

        Raises:
            TransportError: On any refusal or failure (sanitized ``kind``).
        """
        if (
            not isinstance(path, str)
            or not _PATH.fullmatch(path)
            or "//" in path
            or "/." in path
        ):
            raise TransportError("invalid_request")
        if not isinstance(bearer, str) or not _BEARER.fullmatch(bearer):
            raise TransportError("invalid_request")
        try:
            body = json.dumps(
                dict(payload), separators=(",", ":"), ensure_ascii=True, allow_nan=False
            ).encode("ascii")
        except TypeError, ValueError:
            raise TransportError("invalid_request") from None
        if len(body) > self._max_request:
            raise TransportError("request_too_large")
        request = urllib.request.Request(
            "https://" + self._host + path,
            data=body,
            method="POST",
            headers={
                "Authorization": "Bearer " + bearer,
                "Content-Type": "application/json; charset=utf-8",
                "Accept": "application/json",
            },
        )
        started = self._monotonic()
        if self._open is None:
            status, data = self._exchange_with_deadline(path, request, started)
        else:
            status, data = self._exchange_test(request, started, self._open)
        if 300 <= status < 400:
            raise TransportError("redirect")
        if not 200 <= status < 300:
            return JsonResponse(status)
        try:
            parsed = strict_json_bytes(data)
        except UnicodeDecodeError, ValueError, RecursionError:
            raise TransportError("invalid_json") from None
        return JsonResponse(status, parsed)

    def post_bytes(
        self,
        path: str,
        body: bytes,
        *,
        query: str | None = None,
        headers: Sequence[tuple[str, str]] = (),
    ) -> RawReply:
        """Send one POST of pre-serialized bytes; never follow a redirect.

        Args:
            path: Validated absolute path (same rule as ``post``).
            body: Request bytes (capped before sending).
            query: Optional validated query string without ``?``. It may hold a
                capability signature, so it never appears in errors or ``repr``.
            headers: Extra request headers. Names must be valid, unique, and
                not reserved (no ``Authorization``, ``Host``, framing, or
                cookies); values must be printable ASCII.

        Returns:
            The status and, for 2xx only, the bounded raw body. A 3xx status is
            returned without being followed, with an empty body.

        Raises:
            TransportError: On any refusal or failure (sanitized ``kind``).
        """
        if not valid_target(path, query) or not valid_headers(headers):
            raise TransportError("invalid_request")
        if not isinstance(body, bytes):
            raise TransportError("invalid_request")
        if len(body) > self._max_request:
            raise TransportError("request_too_large")
        target = path if query is None else path + "?" + query
        request = urllib.request.Request(
            "https://" + self._host + target,
            data=body,
            method="POST",
            headers=dict(headers),
        )
        started = self._monotonic()
        if self._open is None:
            status, data = self._exchange_with_deadline(target, request, started)
        else:
            status, data = self._exchange_test(request, started, self._open)
        if not 200 <= status < 300:
            return RawReply(status)
        return RawReply(status, data)

    def _exchange_with_deadline(
        self, path: str, request: urllib.request.Request, started: float
    ) -> tuple[int, bytes]:
        if not self._slots.acquire(blocking=False):
            raise TransportError("timeout")
        cancelled = Event()
        result: Queue[tuple[int, bytes] | TransportError] = Queue(maxsize=1)
        connected: list[socket.socket] = []

        def exchange() -> None:
            try:
                connection = http.client.HTTPSConnection(
                    self._host, timeout=self._remaining(started), context=self._context
                )
                with contextlib.closing(connection):
                    connection.connect()
                    sock = connection.sock
                    if sock is None:
                        raise TransportError("connection")
                    connected.append(sock)
                    if cancelled.is_set():
                        raise TransportError("timeout")
                    sock.settimeout(self._remaining(started))
                    connection.request(
                        "POST", path, request.data, dict(request.headers)
                    )
                    sock.settimeout(self._remaining(started))
                    with connection.getresponse() as response:
                        status = response.status
                        data = (
                            self._read_bounded(response, started)
                            if 200 <= status < 300
                            else b""
                        )
                result.put_nowait((status, data))
            except TransportError as error:
                result.put_nowait(TransportError(error.kind))
            except TimeoutError:
                result.put_nowait(TransportError("timeout"))
            except ssl.SSLError:
                result.put_nowait(TransportError("tls"))
            except OSError, ValueError, http.client.HTTPException:
                result.put_nowait(TransportError("connection"))
            finally:
                self._slots.release()

        try:
            Thread(target=exchange, daemon=True, name="track2-https").start()
        except RuntimeError:
            self._slots.release()
            raise TransportError("connection") from None
        try:
            self._remaining(started)
            outcome = result.get(
                timeout=max(0.0, self._deadline - (self._monotonic() - started))
            )
        except Empty, TransportError:
            cancelled.set()
            for sock in connected:
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)
            raise TransportError("timeout") from None
        self._remaining(started)
        if isinstance(outcome, TransportError):
            raise outcome
        return outcome

    def _exchange_test(
        self, request: urllib.request.Request, started: float, opener: Opener
    ) -> tuple[int, bytes]:
        response: RawResponse | None = None
        try:
            response = opener(request, self._remaining(started))
            self._remaining(started)
            status = int(response.status)
            if not 200 <= status < 300:
                return status, b""
            return status, self._read_bounded(response, started)
        except urllib.error.HTTPError as error:
            code = int(error.code)
            error.close()
            self._remaining(started)
            return code, b""
        except TransportError:
            raise
        except TimeoutError:
            raise TransportError("timeout") from None
        except ssl.SSLError:
            raise TransportError("tls") from None
        except urllib.error.URLError as error:
            if isinstance(error.reason, TimeoutError):
                raise TransportError("timeout") from None
            if isinstance(error.reason, ssl.SSLError):
                raise TransportError("tls") from None
            raise TransportError("connection") from None
        except OSError, ValueError:
            raise TransportError("connection") from None
        finally:
            if response is not None:
                with contextlib.suppress(Exception):  # never mask the result
                    response.close()

    def _remaining(self, started: float) -> float:
        remaining = self._deadline - (self._monotonic() - started)
        if remaining <= 0:
            raise TransportError("timeout")
        return min(self._timeout, remaining)

    def _read_bounded(self, response: RawResponse, started: float) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            self._remaining(started)
            chunk = response.read(min(CHUNK_BYTES, self._max_response - total + 1))
            self._remaining(started)
            if not chunk:
                break
            total += len(chunk)
            if total > self._max_response:
                raise TransportError("response_too_large")
            chunks.append(chunk)
        return b"".join(chunks)
