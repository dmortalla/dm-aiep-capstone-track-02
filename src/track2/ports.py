"""Provider-independent interfaces."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from track2.contracts import AgentInput, AgentOutput, WorkflowRecord


class ModelPort(Protocol):
    def propose(self, request: AgentInput) -> AgentOutput: ...


class SecretsPort(Protocol):
    def get(self, name: str) -> str | None: ...


@dataclass(frozen=True)
class IdentityAssertion:
    """What an identity provider asserts about a presented credential.

    Attributes:
        subject: Provider subject identifier. It carries no tenant or role.
        issuer: Provider issuer identifier, checked against trusted issuers.
        issued_at: Timezone-aware issue time.
        expires_at: Timezone-aware expiry time.
    """

    subject: str
    issuer: str
    issued_at: datetime
    expires_at: datetime


@dataclass(frozen=True)
class PrincipalRecord:
    """Application-owned principal registration (kind and home tenant).

    Attributes:
        principal_id: Application principal identifier.
        kind: ``"human"`` or ``"service"``; validated by the identity boundary.
        tenant_id: The only tenant this principal acts in.
        active: Inactive principals cannot authenticate or be authorized.
    """

    principal_id: str
    kind: str
    tenant_id: str
    active: bool


@dataclass(frozen=True)
class InventoryRecord:
    """Authoritative tenant resource inventory record (ARCHITECTURE.md 4.2).

    Attributes:
        resource_id: Resource identifier.
        owner_tenant_id: Owning tenant.
        resource_type: Scope attribute, for example ``"service"``.
        environment: Scope attribute, for example ``"production"``.
        source: Identifier of the application-controlled source.
        version: Record version, compared with the version used earlier.
        as_of: Timezone-aware freshness timestamp.
    """

    resource_id: str
    owner_tenant_id: str
    resource_type: str
    environment: str
    source: str
    version: int
    as_of: datetime


class IdentityProvider(Protocol):
    """Verifies presented credentials. It never assigns tenants or roles."""

    @property
    def fixture_only(self) -> bool:
        """Whether this provider serves deterministic fixture identities."""
        ...

    def verify(self, credential: str) -> IdentityAssertion | None:
        """Return an assertion for a valid credential, or ``None``."""
        ...


class PrincipalDirectory(Protocol):
    """Application-owned registry mapping provider subjects to principals."""

    def lookup(self, issuer: str, subject: str) -> PrincipalRecord | None:
        """Resolve a provider subject to a registered principal."""
        ...

    def get(self, principal_id: str) -> PrincipalRecord | None:
        """Resolve an application principal identifier."""
        ...


class RoleDirectory(Protocol):
    """Application-owned, tenant-scoped role assignments."""

    def roles_for(self, principal_id: str, tenant_id: str) -> Sequence[str]:
        """Return raw role names assigned to the principal in the tenant."""
        ...

    def grant(self, principal_id: str, tenant_id: str, role: str) -> None:
        """Record a role assignment that the authorizer already allowed."""
        ...

    def grant_if_current(
        self,
        principal_id: str,
        tenant_id: str,
        role: str,
        *,
        actor_id: str,
        actor_roles: frozenset[str],
    ) -> bool:
        """Atomically check actor roles and subject conflicts, then grant.

        Return false on a failed precondition. False or an exception leaves
        the directory unchanged.
        """
        ...


class ResourceInventory(Protocol):
    """Tenant-filtered authoritative resource inventory lookup."""

    def resolve(self, tenant_id: str, resource_id: str) -> Sequence[InventoryRecord]:
        """Return the tenant's records for the resource (zero, one, or more)."""
        ...


class WorkflowReader(Protocol):
    """Tenant-filtered workflow state reads."""

    def find(self, tenant_id: str, workflow_id: str) -> Sequence[WorkflowRecord]:
        """Return the tenant's records for the workflow (zero, one, or more)."""
        ...

    def list_for_tenant(self, tenant_id: str) -> Sequence[WorkflowRecord]:
        """Return the tenant's workflow records."""
        ...


@dataclass(frozen=True)
class WorkflowParticipation:
    """Application-owned record of who has touched a workflow (FR-05).

    Used only to enforce approver independence. It never grants authority.

    Attributes:
        workflow_id: Workflow identifier.
        tenant_id: Owning tenant.
        submitted_by: Principal that submitted the signal (human or machine).
        triggered_by: Humans who manually triggered or re-triggered it.
        plan_editors: Humans who edited its plan.
        valid_until: Authority-source expiry for the participation snapshot.
    """

    workflow_id: str
    tenant_id: str
    submitted_by: str
    triggered_by: tuple[str, ...]
    plan_editors: tuple[str, ...]
    valid_until: datetime


class WorkflowParticipationSource(Protocol):
    """Tenant-filtered workflow participation reads."""

    def participation(
        self, tenant_id: str, workflow_id: str
    ) -> Sequence[WorkflowParticipation]:
        """Return the tenant's participation records for the workflow."""
        ...
