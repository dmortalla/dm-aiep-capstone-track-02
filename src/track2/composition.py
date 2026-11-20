"""The sole runtime adapter selection boundary."""

from dataclasses import dataclass

from track2.adapters.deterministic import EnvironmentSecrets, FixtureModel
from track2.adapters.fixture_security import (
    FIXTURE_ISSUER,
    FixtureIdentityProvider,
    FixtureParticipationSource,
    FixturePolicySource,
    FixturePrincipalDirectory,
    FixtureResourceInventory,
    FixtureRoleDirectory,
    FixtureWorkflowReader,
    fixture_clock,
)
from track2.api import ApiApp
from track2.audit import AuthorizationAuditLog
from track2.authorization import Authorizer
from track2.contracts import Mode
from track2.identity import Clock, DeploymentProfile, IdentityVerifier, ProfileError
from track2.operations import DecisionSink, SecureOperations
from track2.ports import ModelPort, RoleDirectory, SecretsPort


@dataclass(frozen=True)
class Runtime:
    mode: Mode
    model: ModelPort
    secrets: SecretsPort


def compose(
    mode: Mode = Mode.DETERMINISTIC, *, secrets: SecretsPort | None = None
) -> Runtime:
    if mode is not Mode.DETERMINISTIC:
        raise ValueError("Live mode is not implemented")
    return Runtime(
        mode=mode,
        model=FixtureModel(),
        secrets=secrets if secrets is not None else EnvironmentSecrets({}),
    )


@dataclass(frozen=True)
class SecurityRuntime:
    """Wired S03 security components sharing one set of authority sources."""

    mode: Mode
    profile: DeploymentProfile
    verifier: IdentityVerifier
    authorizer: Authorizer
    operations: SecureOperations
    api: ApiApp
    roles: RoleDirectory
    audit: AuthorizationAuditLog


def compose_security(
    mode: Mode = Mode.DETERMINISTIC,
    profile: DeploymentProfile = DeploymentProfile.LOCAL,
    *,
    clock: Clock | None = None,
    on_decision: DecisionSink | None = None,
) -> SecurityRuntime:
    """Wire identity, authorization, operations, and the API.

    Only deterministic fixture authority sources exist so far, so only the
    ``local`` profile in deterministic mode can be composed. Live identity
    and inventory sources belong to later stories and are refused here.

    Args:
        mode: Execution mode; only deterministic is implemented.
        profile: Deployment profile; fixture identities require ``LOCAL``.
        clock: Time source; defaults to the fixed fixture clock.
        on_decision: Optional observer for every authorization decision. It
            runs after the decision is recorded in the audit log.

    Returns:
        The composed security runtime with fresh fixture state.

    Raises:
        ValueError: If live mode is requested.
        ProfileError: If a non-local profile is requested.
    """
    if mode is not Mode.DETERMINISTIC:
        raise ValueError("Live mode is not implemented")
    if profile is not DeploymentProfile.LOCAL:
        raise ProfileError("Fixture identities are permitted only locally")
    now = clock if clock is not None else fixture_clock
    principals = FixturePrincipalDirectory()
    roles = FixtureRoleDirectory()
    workflows = FixtureWorkflowReader()
    verifier = IdentityVerifier(
        FixtureIdentityProvider(),
        principals,
        trusted_issuers=frozenset({FIXTURE_ISSUER}),
        profile=profile,
        clock=now,
    )
    authorizer = Authorizer(
        verifier=verifier,
        principals=principals,
        roles=roles,
        workflows=workflows,
        inventory=FixtureResourceInventory(),
        policy=FixturePolicySource(),
        participation=FixtureParticipationSource(),
        clock=now,
    )
    audit = AuthorizationAuditLog(mode)

    operations = SecureOperations(
        authorizer,
        workflows=workflows,
        roles=roles,
        on_decision=on_decision,
        audit=audit,
    )
    api = ApiApp(verifier, operations, mode=mode, clock=now, audit=audit)
    return SecurityRuntime(
        mode, profile, verifier, authorizer, operations, api, roles, audit
    )
