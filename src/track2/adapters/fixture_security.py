"""Deterministic security fixtures for the ``local`` profile only.

These fixtures are clearly labeled reviewer identities, not live provider
authentication. Credential handles are public test values with no secret
meaning, so the identity provider marks itself ``fixture_only`` and the
verifier refuses it outside the ``local`` profile. A caller cannot choose an
identity: only the listed handles verify, and the principal directory, not the
caller, assigns kind and tenant.
"""

import hmac
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from types import MappingProxyType

from track2.authorization import PolicyState, TargetScope
from track2.contracts import WorkflowRecord
from track2.ports import IdentityAssertion, InventoryRecord, PrincipalRecord

FIXTURE_ISSUER = "track2-local-fixture"
FIXTURE_NOW = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)
FIXTURE_POLICY_VERSION = "s03-fixture-policy-1"
TENANT_A = "tenant-a"
TENANT_B = "tenant-b"


def fixture_clock() -> datetime:
    """Return the fixed deterministic time used by fixture credentials."""
    return FIXTURE_NOW


_VALID_FROM = datetime(2026, 11, 19, 0, 0, tzinfo=UTC)
_VALID_UNTIL = datetime(2026, 11, 20, 0, 0, tzinfo=UTC)

# principal_id: (kind, tenant, active, raw role names)
_PRINCIPALS: Mapping[str, tuple[str, str, bool, tuple[str, ...]]] = MappingProxyType(
    {
        "alice": ("human", TENANT_A, True, ("operator",)),
        "avery": ("human", TENANT_A, True, ("approver",)),
        "adam": ("human", TENANT_A, True, ("admin",)),
        "vera": ("human", TENANT_A, True, ("viewer",)),
        "nora": ("human", TENANT_A, True, ("superuser",)),
        "noel": ("human", TENANT_A, True, ()),
        "dora": ("human", TENANT_A, False, ("operator",)),
        "bob": ("human", TENANT_B, True, ("operator",)),
        "beth": ("human", TENANT_B, True, ("admin",)),
        "svc-worker-a": ("service", TENANT_A, True, ("workflow_worker",)),
        "svc-agent-a": ("service", TENANT_A, True, ("agent_runtime",)),
        "svc-callback-a": ("service", TENANT_A, True, ("integration_callback",)),
        "svc-misrole-a": ("service", TENANT_A, True, ("admin",)),
    }
)


def _handles() -> Mapping[str, IdentityAssertion]:
    handles = {
        f"local-fixture.{principal_id}": IdentityAssertion(
            principal_id, FIXTURE_ISSUER, _VALID_FROM, _VALID_UNTIL
        )
        for principal_id in _PRINCIPALS
    }
    handles["local-fixture.alice-expired"] = IdentityAssertion(
        "alice",
        FIXTURE_ISSUER,
        datetime(2026, 11, 17, tzinfo=UTC),
        datetime(2026, 11, 18, tzinfo=UTC),
    )
    handles["local-fixture.untrusted-issuer"] = IdentityAssertion(
        "alice", "unregistered-issuer", _VALID_FROM, _VALID_UNTIL
    )
    handles["local-fixture.unregistered"] = IdentityAssertion(
        "mallory", FIXTURE_ISSUER, _VALID_FROM, _VALID_UNTIL
    )
    return MappingProxyType(handles)


FIXTURE_HANDLES = _handles()


class FixtureIdentityProvider:
    """Verifies only the fixed fixture handles above."""

    @property
    def fixture_only(self) -> bool:
        """Always True: this provider must never run outside ``local``."""
        return True

    def verify(self, credential: str) -> IdentityAssertion | None:
        """Return the assertion for a known handle, else ``None``.

        Args:
            credential: The presented bearer value.

        Returns:
            The fixture assertion, or ``None`` for any other value.
        """
        presented = credential.encode("utf-8")
        found: IdentityAssertion | None = None
        for handle, assertion in FIXTURE_HANDLES.items():
            if hmac.compare_digest(handle.encode("utf-8"), presented):
                found = assertion
        return found


class FixturePrincipalDirectory:
    """Application-owned registry of fixture principals."""

    def lookup(self, issuer: str, subject: str) -> PrincipalRecord | None:
        """Resolve a fixture-issuer subject to a principal record."""
        if issuer != FIXTURE_ISSUER:
            return None
        return self.get(subject)

    def get(self, principal_id: str) -> PrincipalRecord | None:
        """Resolve a principal identifier to its record."""
        entry = _PRINCIPALS.get(principal_id)
        if entry is None:
            return None
        kind, tenant, active, _ = entry
        return PrincipalRecord(principal_id, kind, tenant, active)


class FixtureRoleDirectory:
    """Mutable, per-composition copy of fixture role assignments."""

    def __init__(self) -> None:
        self._roles: dict[tuple[str, str], list[str]] = {
            (principal_id, tenant): list(roles)
            for principal_id, (_, tenant, _, roles) in _PRINCIPALS.items()
        }

    def roles_for(self, principal_id: str, tenant_id: str) -> Sequence[str]:
        """Return a copy of the raw roles held in the tenant."""
        return tuple(self._roles.get((principal_id, tenant_id), ()))

    def grant(self, principal_id: str, tenant_id: str, role: str) -> None:
        """Record an already-authorized grant (idempotent)."""
        held = self._roles.setdefault((principal_id, tenant_id), [])
        if role not in held:
            held.append(role)

    def revoke(self, principal_id: str, tenant_id: str, role: str) -> None:
        """Remove a role, simulating an authoritative change between calls."""
        held = self._roles.get((principal_id, tenant_id), [])
        if role in held:
            held.remove(role)


_FRESH = FIXTURE_NOW - timedelta(hours=6)


def _target(
    resource_id: str,
    owner: str,
    resource_type: str = "service",
    environment: str = "production",
    as_of: datetime = _FRESH,
) -> InventoryRecord:
    return InventoryRecord(
        resource_id, owner, resource_type, environment, "fixture-inventory", 3, as_of
    )


# Records are partitioned by the tenant the source files them under. The
# "conflict" record is filed under tenant-a but owned by tenant-b, simulating a
# corrupted source; the authorizer must still deny it.
_INVENTORY: Mapping[str, tuple[InventoryRecord, ...]] = MappingProxyType(
    {
        TENANT_A: (
            _target("svc-a-web", TENANT_A),
            _target("svc-a-api", TENANT_A, environment="staging"),
            _target("svc-a-lab", TENANT_A, environment="sandbox"),
            _target("db-a-main", TENANT_A, resource_type="database"),
            _target("svc-a-old", TENANT_A, as_of=datetime(2026, 11, 1, tzinfo=UTC)),
            _target("svc-a-dup", TENANT_A),
            _target("svc-a-dup", TENANT_A, environment="staging"),
            _target("svc-a-conflict", TENANT_B),
        ),
        TENANT_B: (_target("svc-b-web", TENANT_B),),
    }
)


class FixtureResourceInventory:
    """Deterministic multi-tenant inventory (ARCHITECTURE.md section 4.2)."""

    def resolve(self, tenant_id: str, resource_id: str) -> Sequence[InventoryRecord]:
        """Return the records filed under the tenant for the resource."""
        return tuple(
            record
            for record in _INVENTORY.get(tenant_id, ())
            if record.resource_id == resource_id
        )


_WORKFLOWS: Mapping[str, tuple[WorkflowRecord, ...]] = MappingProxyType(
    {
        TENANT_A: (
            WorkflowRecord("wf-a-001", TENANT_A, "RECEIVED"),
            WorkflowRecord("wf-a-002", TENANT_A, "RECEIVED"),
            WorkflowRecord("wf-a-corrupt", TENANT_B, "RECEIVED"),
        ),
        TENANT_B: (WorkflowRecord("wf-b-001", TENANT_B, "RECEIVED"),),
    }
)


class FixtureWorkflowReader:
    """Read-only fixture workflow records, partitioned by tenant."""

    def find(self, tenant_id: str, workflow_id: str) -> Sequence[WorkflowRecord]:
        """Return the records filed under the tenant for the workflow."""
        return tuple(
            record
            for record in _WORKFLOWS.get(tenant_id, ())
            if record.workflow_id == workflow_id
        )

    def list_for_tenant(self, tenant_id: str) -> Sequence[WorkflowRecord]:
        """Return all records filed under the tenant."""
        return _WORKFLOWS.get(tenant_id, ())


class FixturePolicySource:
    """Fixed fixture policy: service targets in staging or production."""

    def load(self) -> PolicyState:
        """Return the fixture policy state."""
        scope = TargetScope(
            environments=frozenset({"staging", "production"}),
            resource_types=frozenset({"service"}),
            max_resource_age=timedelta(hours=24),
        )
        return PolicyState(
            version=FIXTURE_POLICY_VERSION,
            tenant_scopes=MappingProxyType({TENANT_A: scope, TENANT_B: scope}),
        )
