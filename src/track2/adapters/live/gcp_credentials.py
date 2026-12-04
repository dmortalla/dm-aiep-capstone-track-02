"""GCP access-token boundary for Vertex AI (S10-C2, owner decision HD-3).

The token is read only through the existing ``SecretsPort`` by name. The
preferred source is a non-persistent, process-scoped, short-lived access token
supplied by the owner (for example a process environment entry the server
maps into its secrets port); a protected, git-ignored ``.env`` is the local
development alternative. This module never runs a credential helper, never
invokes ``gcloud``, never reads Application Default Credentials or any
credential store or key file, never contacts a metadata server, and never
persists or prints the token. Managed workload identity is S14.

Format validation is not authentication: only the provider can accept or
reject the token. A provider rejection (401/403) latches this source closed
for the life of the process, so later calls fail without retrying and without
any deterministic fallback.
"""

from __future__ import annotations

import re
from threading import Lock

from track2.ports import SecretsPort

GCP_ACCESS_TOKEN = "GCP_ACCESS_TOKEN"
"""Secrets-port name of the short-lived Vertex AI access token."""

_TOKEN = re.compile(r"[A-Za-z0-9._~+/=-]{20,4096}")


class CredentialUnavailable(Exception):
    """The access token is missing, malformed, or was rejected (sanitized)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class AccessTokenSource:
    """Reads and format-checks the short-lived access token on every use."""

    def __init__(self, secrets: SecretsPort, name: str = GCP_ACCESS_TOKEN) -> None:
        self._secrets = secrets
        self._name = name
        self._rejected = False
        self._lock = Lock()

    def __repr__(self) -> str:
        return "AccessTokenSource(<redacted>)"

    def token(self) -> str:
        """Return the current token.

        Raises:
            CredentialUnavailable: Missing, malformed, or provider-rejected.
        """
        with self._lock:
            if self._rejected:
                raise CredentialUnavailable("live_credential_rejected")
        try:
            value = self._secrets.get(self._name)
        except Exception:  # noqa: BLE001 - secrets faults fail closed, no detail.
            value = None
        if value is None or value == "":
            raise CredentialUnavailable("live_credential_missing")
        if not isinstance(value, str) or not _TOKEN.fullmatch(value):
            raise CredentialUnavailable("live_credential_malformed")
        return value

    def mark_rejected(self) -> None:
        """Latch closed after the provider rejected the credential."""
        with self._lock:
            self._rejected = True

    @property
    def rejected(self) -> bool:
        """Whether the provider has rejected the credential in this process."""
        with self._lock:
            return self._rejected
