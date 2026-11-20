"""Authentication trust boundary (SEC-01).

A presented credential becomes a ``VerifiedPrincipal`` only here. The identity
provider proves who the caller is; the application-owned principal directory,
never the credential or the request, decides the principal kind and tenant.
Authorization is a separate step (``track2.authorization``).

No cryptography is implemented here. Credential verification is delegated to
an ``IdentityProvider`` adapter selected only by the composition root.
"""

import re
import weakref
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from track2.ports import (
    IdentityAssertion,
    IdentityProvider,
    PrincipalDirectory,
    PrincipalRecord,
)

Clock = Callable[[], datetime]

_IDENTIFIER = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_BEARER = re.compile(r"Bearer ([A-Za-z0-9._~-]{8,512})")


def is_identifier(value: object) -> bool:
    """Return whether ``value`` is a well-formed application identifier.

    Args:
        value: Candidate identifier from any source.

    Returns:
        True only for short lowercase ASCII identifiers.
    """
    return isinstance(value, str) and _IDENTIFIER.fullmatch(value) is not None


def aware_now(clock: Clock) -> datetime:
    """Read a clock and require a timezone-aware result.

    Args:
        clock: The injected time source.

    Returns:
        The current time.

    Raises:
        ValueError: If the clock returns a naive or non-datetime value.
    """
    now = clock()
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("Clock must return a timezone-aware datetime")
    return now


class DeploymentProfile(StrEnum):
    """Deployment profile; fixture identities are allowed only in ``LOCAL``."""

    LOCAL = "local"
    STAGING = "staging"
    PRODUCTION = "production"


class PrincipalKind(StrEnum):
    """Human principals hold human roles; service principals never do."""

    HUMAN = "human"
    SERVICE = "service"


class AuthenticationReason(StrEnum):
    """Sanitized authentication failure codes."""

    MISSING_CREDENTIAL = "missing_credential"
    MALFORMED_CREDENTIAL = "malformed_credential"
    INVALID_CREDENTIAL = "invalid_credential"
    EXPIRED_CREDENTIAL = "expired_credential"
    UNTRUSTED_ISSUER = "untrusted_issuer"
    UNKNOWN_PRINCIPAL = "unknown_principal"
    PROVIDER_UNAVAILABLE = "provider_unavailable"


class AuthenticationError(Exception):
    """Authentication failed; carries only a sanitized reason code."""

    def __init__(self, reason: AuthenticationReason) -> None:
        super().__init__(f"Authentication failed: {reason.value}")
        self.reason = reason


class ProfileError(ValueError):
    """A component was composed for a profile it is not permitted in."""


@dataclass(frozen=True)
class VerifiedPrincipal:
    """An authenticated principal issued by ``IdentityVerifier``.

    Only the issuing verifier can validate this instance for authorization.
    Roles are deliberately absent: they are re-read from the
    role directory at every authorization decision.

    Attributes:
        principal_id: Application principal identifier.
        kind: Human or service.
        tenant_id: Tenant from the principal directory, never from a request.
        issuer: Identity provider issuer that verified the credential.
        authenticated_at: Verification time.
        expires_at: Credential expiry; authority ends here.
        fixture_identity: True for deterministic fixture identities.
    """

    principal_id: str
    kind: PrincipalKind
    tenant_id: str
    issuer: str
    authenticated_at: datetime
    expires_at: datetime
    fixture_identity: bool


class _IssuedPrincipals:
    """Identity-keyed record of principals issued by the verifier."""

    def __init__(self) -> None:
        self._entries: dict[
            int, tuple[weakref.ref[VerifiedPrincipal], dict[str, object]]
        ] = {}

    def add(self, principal: VerifiedPrincipal) -> None:
        key = id(principal)

        def forget(ref: weakref.ref[VerifiedPrincipal]) -> None:
            entry = self._entries.get(key)
            if entry is not None and entry[0] is ref:
                del self._entries[key]

        self._entries[key] = (weakref.ref(principal, forget), vars(principal).copy())

    def contains(self, principal: object) -> bool:
        if type(principal) is not VerifiedPrincipal:
            return False
        entry = self._entries.get(id(principal))
        if entry is None or entry[0]() is not principal:
            return False
        fields = vars(principal)
        return fields.keys() == entry[1].keys() and all(
            type(fields[name]) is type(original) and fields[name] == original
            for name, original in entry[1].items()
        )


class IdentityVerifier:
    """Authenticates a bearer credential and issues a verified principal."""

    def __init__(
        self,
        provider: IdentityProvider,
        directory: PrincipalDirectory,
        *,
        trusted_issuers: frozenset[str],
        profile: DeploymentProfile,
        clock: Clock,
        max_clock_skew: timedelta = timedelta(minutes=2),
    ) -> None:
        """Create a verifier.

        Args:
            provider: Credential verification adapter.
            directory: Application-owned principal registry.
            trusted_issuers: Issuers whose assertions are accepted.
            profile: Deployment profile this verifier runs in.
            clock: Injected time source.
            max_clock_skew: Tolerance for issue times slightly in the future.

        Raises:
            ProfileError: If a fixture provider is used outside ``LOCAL``.
            ValueError: If the issuer set or skew is invalid.
        """
        if not isinstance(profile, DeploymentProfile):
            raise ProfileError("Unknown deployment profile")
        fixture_only = provider.fixture_only
        if type(fixture_only) is not bool:
            raise ProfileError("Invalid identity provider profile")
        if fixture_only and profile is not DeploymentProfile.LOCAL:
            raise ProfileError("Fixture identities are permitted only locally")
        if not trusted_issuers or not all(
            isinstance(issuer, str) and issuer for issuer in trusted_issuers
        ):
            raise ValueError("At least one trusted issuer is required")
        if max_clock_skew < timedelta(0):
            raise ValueError("Clock skew must not be negative")
        self._provider = provider
        self._directory = directory
        self._fixture_only = fixture_only
        self._trusted_issuers = frozenset(trusted_issuers)
        self._clock = clock
        self._skew = max_clock_skew
        self._issued = _IssuedPrincipals()

    def is_issued(self, principal: object) -> bool:
        """Return whether this verifier issued the unmodified principal."""
        return self._issued.contains(principal)

    def authenticate(self, authorization: str | None) -> VerifiedPrincipal:
        """Verify an ``Authorization`` header value.

        Args:
            authorization: The raw header value, or ``None`` if absent.

        Returns:
            A verified principal whose tenant and kind come from the directory.

        Raises:
            AuthenticationError: On any failure. Provider or directory errors
                fail closed as ``PROVIDER_UNAVAILABLE``.
        """
        if not authorization:
            raise AuthenticationError(AuthenticationReason.MISSING_CREDENTIAL)
        if not isinstance(authorization, str):
            raise AuthenticationError(AuthenticationReason.MALFORMED_CREDENTIAL)
        match = _BEARER.fullmatch(authorization)
        if match is None:
            raise AuthenticationError(AuthenticationReason.MALFORMED_CREDENTIAL)
        try:
            now = aware_now(self._clock)
            assertion = self._provider.verify(match.group(1))
            if assertion is None:
                raise AuthenticationError(AuthenticationReason.INVALID_CREDENTIAL)
            self._check_assertion(assertion, now)
            record = self._directory.lookup(assertion.issuer, assertion.subject)
        except AuthenticationError:
            raise
        except Exception:  # noqa: BLE001 - fail closed. Any provider fault fails closed, without detail.
            raise AuthenticationError(
                AuthenticationReason.PROVIDER_UNAVAILABLE
            ) from None
        if record is None:
            raise AuthenticationError(AuthenticationReason.UNKNOWN_PRINCIPAL)
        if (
            not isinstance(record, PrincipalRecord)
            or not is_identifier(record.principal_id)
            or not is_identifier(record.tenant_id)
            or not isinstance(record.kind, str)
            or record.kind
            not in (PrincipalKind.HUMAN.value, PrincipalKind.SERVICE.value)
        ):
            raise AuthenticationError(AuthenticationReason.PROVIDER_UNAVAILABLE)
        if record.active is not True:
            raise AuthenticationError(AuthenticationReason.UNKNOWN_PRINCIPAL)
        principal = VerifiedPrincipal(
            principal_id=record.principal_id,
            kind=PrincipalKind(record.kind),
            tenant_id=record.tenant_id,
            issuer=assertion.issuer,
            authenticated_at=now,
            expires_at=assertion.expires_at,
            fixture_identity=self._fixture_only,
        )
        self._issued.add(principal)
        return principal

    def _check_assertion(self, assertion: object, now: datetime) -> None:
        if not isinstance(assertion, IdentityAssertion):
            raise AuthenticationError(AuthenticationReason.PROVIDER_UNAVAILABLE)
        if (
            not isinstance(assertion.issuer, str)
            or assertion.issuer not in self._trusted_issuers
        ):
            raise AuthenticationError(AuthenticationReason.UNTRUSTED_ISSUER)
        issued, expires = assertion.issued_at, assertion.expires_at
        if (
            not isinstance(issued, datetime)
            or not isinstance(expires, datetime)
            or issued.utcoffset() is None
            or expires.utcoffset() is None
            or expires <= issued
            or issued > now + self._skew
            or not isinstance(assertion.subject, str)
            or not assertion.subject
        ):
            raise AuthenticationError(AuthenticationReason.INVALID_CREDENTIAL)
        if now >= expires:
            raise AuthenticationError(AuthenticationReason.EXPIRED_CREDENTIAL)
