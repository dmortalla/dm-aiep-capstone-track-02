"""Pinned MCP client: the platform's trust boundary to MCP servers (S06).

Implements ADR-008 §1–7 with a deliberately small, standard-library JSON-RPC
2.0 subset of the Model Context Protocol. **Implemented and tested:**

* ``initialize`` — the server's ``serverInfo.name``, ``serverInfo.version``,
  and ``protocolVersion`` must equal the reviewed pin.
* ``tools/list`` — the advertised catalog (every tool's name, description,
  and input schema) is fingerprinted with SHA-256 over canonical JSON and
  must equal the reviewed fingerprint.
* ``tools/call`` — only pinned, allowlisted tools; the result must be
  ``{"structuredContent": {...}, "isError": false}``.

Not implemented (and refused): notifications, batching, pagination cursors,
resources, prompts, sampling, streaming, and any transport other than the
injected ``McpTransport``. This is **not** a general MCP client and claims no
compatibility with arbitrary servers.

Fail-closed rules: any identity mismatch, catalog drift (added, removed, or
changed tool, schema, or description), credential problem, protocol error, or
oversized response blocks the server. A blocked client never unblocks itself;
re-enabling requires a new reviewed pin (no automatic trust promotion).

Server descriptions are only fingerprinted, never shown to models: the harness
owns every description. The credential is read from the secrets port and
handed to the transport beside the message, never inside it, and responses
that echo the credential are refused.
"""

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from threading import Lock

from track2.ports import McpTransport, SecretsPort

MCP_PROTOCOL_VERSION = "2025-06-18"
"""The single protocol revision this subset implements and pins."""

MAX_RESPONSE_BYTES = 65_536


class McpState(StrEnum):
    """Client lifecycle."""

    NEW = "new"
    READY = "ready"
    BLOCKED = "blocked"


class McpError(Exception):
    """An MCP failure; ``code`` is sanitized and safe to record."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ServerPin:
    """Reviewed identity, version, and catalog of one allowlisted MCP server."""

    server_name: str
    server_version: str
    catalog_fingerprint: str
    allowed_tools: frozenset[str]
    credential_secret: str | None = None
    protocol_version: str = MCP_PROTOCOL_VERSION

    @property
    def identity(self) -> str:
        """Provenance label for tool results."""
        return f"mcp:{self.server_name}@{self.server_version}"


def catalog_fingerprint(tools: object) -> str:
    """Fingerprint a ``tools/list`` catalog (names, descriptions, input schemas).

    Raises:
        McpError: ``protocol_error`` if the catalog shape is invalid.
    """
    if not isinstance(tools, list):
        raise McpError("protocol_error")
    entries = []
    for tool in tools:
        if (
            not isinstance(tool, dict)
            or not isinstance(tool.get("name"), str)
            or not isinstance(tool.get("description"), str)
            or not isinstance(tool.get("inputSchema"), dict)
        ):
            raise McpError("protocol_error")
        entries.append(
            {
                "name": tool["name"],
                "description": tool["description"],
                "inputSchema": tool["inputSchema"],
            }
        )
    entries.sort(key=lambda entry: str(entry["name"]))
    canonical = json.dumps(entries, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class McpClient:
    """Client for one pinned server; blocks permanently on any trust failure."""

    def __init__(
        self, pin: ServerPin, transport: McpTransport, secrets: SecretsPort
    ) -> None:
        """Bind a reviewed pin to a transport and the server-side secrets port."""
        self.pin = pin
        self._transport = transport
        self._secrets = secrets
        self._state = McpState.NEW
        self.block_reason: str | None = None
        self._next_id = 0
        self._lock = Lock()

    @property
    def state(self) -> McpState:
        """Current lifecycle state."""
        return self._state

    def connect(self) -> None:
        """Verify identity and catalog; READY on success, BLOCKED otherwise.

        Raises:
            McpError: The sanitized reason the server is blocked.
        """
        with self._lock:
            if self._state is McpState.BLOCKED:
                raise McpError(self.block_reason or "server_blocked")
            try:
                info = self._rpc(
                    "initialize",
                    {
                        "protocolVersion": self.pin.protocol_version,
                        "capabilities": {},
                        "clientInfo": {"name": "track2-tool-harness", "version": "1"},
                    },
                )
                server = info.get("serverInfo")
                if (
                    info.get("protocolVersion") != self.pin.protocol_version
                    or not isinstance(server, dict)
                    or server.get("name") != self.pin.server_name
                    or server.get("version") != self.pin.server_version
                ):
                    raise McpError("identity_mismatch")
                listing = self._rpc("tools/list", {})
                if set(listing) - {"tools"}:
                    raise McpError("protocol_error")
                if (
                    catalog_fingerprint(listing.get("tools"))
                    != self.pin.catalog_fingerprint
                ):
                    raise McpError("catalog_drift")
            except McpError as error:
                self._block(error.code)
                raise
            self._state = McpState.READY

    def call_tool(
        self, name: str, arguments: Mapping[str, object]
    ) -> dict[str, object]:
        """Call one pinned, allowlisted tool and return its structured content.

        Raises:
            McpError: Sanitized failure; protocol or trust failures also block.
        """
        if self._state is not McpState.READY:
            self.connect()
        if name not in self.pin.allowed_tools:
            raise McpError("tool_not_pinned")
        with self._lock:
            try:
                result = self._rpc(
                    "tools/call", {"name": name, "arguments": dict(arguments)}
                )
            except McpError as error:
                if error.code != "server_error":
                    self._block(error.code)
                raise
        if (
            set(result) != {"structuredContent", "isError"}
            or type(result["isError"]) is not bool
        ):
            raise McpError("invalid_result")
        if result["isError"]:
            raise McpError("tool_error")
        content = result["structuredContent"]
        if not isinstance(content, dict):
            raise McpError("invalid_result")
        return content

    def _block(self, reason: str) -> None:
        self._state = McpState.BLOCKED
        self.block_reason = reason

    def _credential(self) -> str | None:
        if self.pin.credential_secret is None:
            return None
        value = self._secrets.get(self.pin.credential_secret)
        if not value:
            raise McpError("credential_unavailable")
        return value

    def _rpc(self, method: str, params: dict[str, object]) -> dict[str, object]:
        self._next_id += 1
        request_id = self._next_id
        message = json.dumps(
            {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
        )
        credential = self._credential()
        try:
            raw = self._transport.exchange(message, credential=credential)
        except Exception:  # noqa: BLE001 - transport faults fail closed, sanitized.
            raise McpError("transport_error") from None
        if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_RESPONSE_BYTES:
            raise McpError(
                "response_too_large" if isinstance(raw, str) else "protocol_error"
            )
        if credential and credential in raw:
            raise McpError("credential_echo")
        try:
            response = json.loads(raw)
        except ValueError:
            raise McpError("protocol_error") from None
        if (
            not isinstance(response, dict)
            or response.get("jsonrpc") != "2.0"
            or response.get("id") != request_id
            or ("result" in response) == ("error" in response)
            or set(response) - {"jsonrpc", "id", "result", "error"}
        ):
            raise McpError("protocol_error")
        if "error" in response:
            error = response["error"]
            if not isinstance(error, dict) or type(error.get("code")) is not int:
                raise McpError("protocol_error")
            raise McpError(
                "unauthorized" if error["code"] == -32001 else "server_error"
            )
        result = response["result"]
        if not isinstance(result, dict):
            raise McpError("protocol_error")
        return result
