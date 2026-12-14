"""Provider-independent interfaces."""

from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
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


# --- S04: durable workflow state, audit, idempotency, and dispatch ports ----
#
# Rows carry plain strings so the store stays provider-independent and holds
# no business rules. The workflow service validates every row it reads and
# treats an invalid row as corrupted, failing closed.


class StoreUnavailable(Exception):
    """The workflow store could not complete an operation; nothing committed."""


class StoreCorrupted(StoreUnavailable):
    """Persisted workflow data failed validation; the caller must fail closed."""


@dataclass(frozen=True)
class WorkflowRow:
    """One persisted workflow record."""

    workflow_id: str
    tenant_id: str
    state: str
    version: int
    kind: str
    severity: str
    source: str
    source_event_id: str
    service: str
    title: str
    submitted_by: str
    submitter_kind: str
    plan_hash: str | None
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class AuditEventRow:
    """One append-only workflow audit event (FR-08)."""

    sequence: int
    tenant_id: str
    workflow_id: str
    event_type: str
    actor_kind: str
    actor_id: str
    from_state: str | None
    to_state: str | None
    workflow_event: str | None
    version: int
    reason: str | None
    correlation_id: str
    mode: str
    recorded_at: str


@dataclass(frozen=True)
class IdempotencyRow:
    """A stored client-idempotency outcome for one API mutation (REL-03)."""

    tenant_id: str
    principal_id: str
    operation: str
    idempotency_key: str
    request_hash: str
    status: int
    response_json: str
    created_at: str


@dataclass(frozen=True)
class DispatchIntentRow:
    """Persisted dispatch intent, written before any external call (REL-01)."""

    dispatch_key: str
    tenant_id: str
    workflow_id: str
    step_id: str
    plan_hash: str
    status: str
    attempts: int
    last_error: str | None
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class AgentStepRow:
    """One append-only agent-step record (S07, FR-08).

    ``output_json`` holds only the application-validated canonical output
    (never raw model text, never credentials); rejected and failed steps
    carry only a sanitized reason code.
    """

    step_seq: int
    tenant_id: str
    workflow_id: str
    agent_role: str
    attempt: int
    outcome: str
    reason: str | None
    output_json: str | None
    output_sha256: str | None
    plan_hash: str | None
    catalog_version: str
    input_tokens: int
    output_tokens: int
    tool_calls: int
    latency_ms: int
    injection_flags: int
    model_label: str
    mode: str
    recorded_at: str


@dataclass(frozen=True)
class PolicyDecisionRow:
    """One append-only policy decision record (S08, FR-04).

    Identifiers, enums, digests, integers, and timestamps only; never free
    text. ``decision_digest`` is SHA-256 and ``decision_mac`` HMAC-SHA256 over
    the canonical record; the workflow service and the S08 modules verify both.
    """

    decision_id: str
    tenant_id: str
    workflow_id: str
    plan_kind: str
    plan_hash: str
    plan_version: int
    outcome: str
    reason: str | None
    scope_policy_version: str | None
    decision_policy_version: str | None
    catalog_version: str
    plan_risk: str
    required_approvals: int
    approver_role: str | None
    steps_json: str
    decided_at: str
    expires_at: str | None
    decision_digest: str
    decision_mac: str
    mode: str


@dataclass(frozen=True)
class ApprovalRow:
    """One append-only human approval decision record (S08, FR-05).

    Bound to the decision, plan kind, plan hash and version, steps (action,
    target, target version), expiry, policy versions, and approver. The MAC
    is HMAC-SHA256 over the canonical binding; it is integrity evidence, never
    authority by itself.
    """

    approval_seq: int
    approval_id: str
    tenant_id: str
    workflow_id: str
    decision_id: str
    plan_kind: str
    plan_hash: str
    plan_version: int
    steps_json: str
    approver_id: str
    decision: str
    expires_at: str
    scope_policy_version: str
    decision_policy_version: str
    recorded_at: str
    approval_mac: str
    mode: str


@dataclass(frozen=True)
class DispatchStepRow:
    """One approved plan step's durable dispatch state (S09, schema v4).

    Binding columns (everything except ``status``, ``attempts``,
    ``last_error``, ``provider_ref``, ``callback_token_sha256``,
    ``callback_deadline``, and ``updated_at``) are immutable in the store.
    Only the SHA-256 of the current attempt's callback token is kept.
    """

    dispatch_key: str
    tenant_id: str
    workflow_id: str
    plan_kind: str
    plan_hash: str
    decision_id: str
    step_id: str
    step_index: int
    action: str
    target: str
    target_version: int
    parameters_sha256: str
    flow_id: str
    flow_version: str
    status: str
    attempts: int
    last_error: str | None
    provider_ref: str | None
    callback_token_sha256: str | None
    callback_deadline: str | None
    mode: str
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class DispatchRecordRow:
    """One append-only dispatch execution record (S09, schema v4).

    Identifiers, enums, sanitized codes, and timestamps only. The
    ``authorized`` record carries the canonical binding and its HMAC.
    """

    record_seq: int
    tenant_id: str
    workflow_id: str
    dispatch_key: str | None
    kind: str
    outcome: str
    reason: str | None
    attempt: int
    provider_ref: str | None
    binding_json: str | None
    record_mac: str | None
    mode: str
    recorded_at: str


@dataclass(frozen=True)
class CallbackNonceRow:
    """One consumed callback nonce (S09, schema v4); append-only."""

    tenant_id: str
    nonce: str
    dispatch_key: str
    received_at: str


class WorkflowTransaction(Protocol):
    """Atomic primitives available inside one store transaction."""

    def workflow(self, tenant_id: str, workflow_id: str) -> WorkflowRow | None:
        """Return the tenant's workflow, or ``None``."""
        ...

    def workflow_by_source(
        self, tenant_id: str, source: str, source_event_id: str
    ) -> WorkflowRow | None:
        """Return the tenant's workflow created from a source event, or ``None``."""
        ...

    def insert_workflow(self, row: WorkflowRow) -> None:
        """Insert a new workflow; a duplicate key raises ``StoreUnavailable``."""
        ...

    def compare_and_set(
        self,
        tenant_id: str,
        workflow_id: str,
        *,
        expected_version: int,
        expected_state: str,
        new_state: str,
        updated_at: str,
        plan_hash: str | None,
    ) -> bool:
        """Advance state and version only if version and state still match."""
        ...

    def append_audit(self, event: AuditEventRow) -> int:
        """Append an audit event and return its durable sequence number."""
        ...

    def idempotency(
        self, tenant_id: str, principal_id: str, operation: str, key: str
    ) -> IdempotencyRow | None:
        """Return the stored outcome for a client key, or ``None``."""
        ...

    def put_idempotency(self, row: IdempotencyRow) -> None:
        """Store a client-key outcome; an existing key raises ``StoreUnavailable``."""
        ...

    def intent_for(self, tenant_id: str, workflow_id: str) -> DispatchIntentRow | None:
        """Return the workflow's dispatch intent, or ``None``."""
        ...

    def put_intent(self, row: DispatchIntentRow) -> None:
        """Insert a new dispatch intent."""
        ...

    def update_intent(
        self,
        dispatch_key: str,
        *,
        status: str,
        attempts: int,
        last_error: str | None,
        updated_at: str,
    ) -> None:
        """Update a dispatch intent's status and attempt count."""
        ...

    def append_agent_step(self, row: AgentStepRow) -> int:
        """Append one agent-step record (S07); return its durable sequence."""
        ...

    def agent_steps_for(
        self, tenant_id: str, workflow_id: str
    ) -> Sequence[AgentStepRow]:
        """Return the workflow's agent-step records in durable order (S07)."""
        ...

    def insert_policy_decision(self, row: PolicyDecisionRow) -> None:
        """Append one policy decision record (S08); a duplicate raises."""
        ...

    def policy_decisions_for(
        self, tenant_id: str, workflow_id: str
    ) -> Sequence[PolicyDecisionRow]:
        """Return the workflow's policy decision records (S08)."""
        ...

    def append_approval(self, row: ApprovalRow) -> int:
        """Append one approval record (S08); return its durable sequence."""
        ...

    def approvals_for(self, tenant_id: str, workflow_id: str) -> Sequence[ApprovalRow]:
        """Return the workflow's approval records in durable order (S08)."""
        ...

    # --- S09 dispatch records (schema v4) -------------------------------------

    def dispatch_steps_for(
        self, tenant_id: str, workflow_id: str
    ) -> Sequence[DispatchStepRow]:
        """Return the workflow's dispatch steps in step order (S09)."""
        ...

    def dispatch_step(
        self, tenant_id: str, dispatch_key: str
    ) -> DispatchStepRow | None:
        """Return the tenant's dispatch step for a key, or ``None`` (S09)."""
        ...

    def insert_dispatch_step(self, row: DispatchStepRow) -> None:
        """Insert one dispatch step; a duplicate raises ``StoreUnavailable``."""
        ...

    def update_dispatch_step(
        self,
        tenant_id: str,
        dispatch_key: str,
        *,
        expected_status: str,
        expected_attempts: int,
        status: str,
        attempts: int,
        last_error: str | None,
        provider_ref: str | None,
        callback_token_sha256: str | None,
        callback_deadline: str | None,
        updated_at: str,
    ) -> bool:
        """Compare-and-set a step's mutable fields; false if it changed."""
        ...

    def append_dispatch_record(self, row: DispatchRecordRow) -> int:
        """Append one dispatch record (S09); return its durable sequence."""
        ...

    def dispatch_records_for(
        self, tenant_id: str, workflow_id: str
    ) -> Sequence[DispatchRecordRow]:
        """Return the workflow's dispatch records in durable order (S09)."""
        ...

    def insert_callback_nonce(self, row: CallbackNonceRow) -> bool:
        """Record a callback nonce; false if the tenant already used it."""
        ...


class WorkflowStore(Protocol):
    """Durable workflow state store (provider-independent)."""

    def transaction(self) -> AbstractContextManager[WorkflowTransaction]:
        """Open an exclusive transaction that commits on success, else rolls back."""
        ...

    def list_workflows(self, tenant_id: str) -> Sequence[WorkflowRow]:
        """Return the tenant's workflows."""
        ...

    def audit_events(
        self, tenant_id: str, workflow_id: str | None = None
    ) -> Sequence[AuditEventRow]:
        """Return the tenant's audit events in durable order."""
        ...

    def workflows_in_states(self, states: Sequence[str]) -> Sequence[WorkflowRow]:
        """Return workflows of every tenant in the given states (recovery only)."""
        ...

    def purge_audit(self, cutoff: str, terminal_states: Sequence[str]) -> int:
        """Delete expired duplicate telemetry for terminal workflows only."""
        ...

    def agent_steps(self, tenant_id: str, workflow_id: str) -> Sequence[AgentStepRow]:
        """Return the workflow's agent-step records in durable order (S07)."""
        ...

    def approvals(self, tenant_id: str, workflow_id: str) -> Sequence[ApprovalRow]:
        """Return the workflow's approval records in durable order (S08)."""
        ...

    def policy_decisions(
        self, tenant_id: str, workflow_id: str
    ) -> Sequence[PolicyDecisionRow]:
        """Return the workflow's policy decision records (S08)."""
        ...

    def dispatch_steps(
        self, tenant_id: str, workflow_id: str
    ) -> Sequence[DispatchStepRow]:
        """Return the workflow's dispatch steps in step order (S09)."""
        ...

    def dispatch_records(
        self, tenant_id: str, workflow_id: str
    ) -> Sequence[DispatchRecordRow]:
        """Return the workflow's dispatch records in durable order (S09)."""
        ...


@dataclass(frozen=True)
class DispatchRequest:
    """An idempotent external action request.

    S04 uses the first five fields. S09 adds the exact approved binding
    (target, catalog-validated parameters, plan identity), the allowlisted
    flow alias, the workflow correlation ID, and the one-time callback token.
    The token is never shown in ``repr``.
    """

    idempotency_key: str
    tenant_id: str
    workflow_id: str
    step_id: str
    action: str
    target: str = ""
    parameters_json: str = "{}"
    plan_hash: str = ""
    plan_kind: str = "action"
    flow_id: str = ""
    correlation_id: str = ""
    callback_token: str = field(default="", repr=False)
    callback_not_after: str = ""


@dataclass(frozen=True)
class DispatchReceipt:
    """The adapter's report of a dispatch. It is untrusted until verified (S11).

    ``status`` is ``completed`` (terminal report received) or ``accepted``
    (the receiver will report the terminal status by callback, S09).
    """

    idempotency_key: str
    applied_now: bool
    external_ref: str
    status: str = "completed"


class ActionTimeout(Exception):
    """The action did not complete within the configured timeout."""


class TransientActionError(Exception):
    """A retryable action failure."""


class PermanentActionError(Exception):
    """A non-retryable action failure; the workflow must escalate."""


class ActionPort(Protocol):
    """External action adapter (simulator in S04; Power Automate in S09)."""

    def execute(
        self, request: DispatchRequest, *, timeout_seconds: float
    ) -> DispatchReceipt:
        """Perform the action at most once per idempotency key."""
        ...


# --- S11: independent read path (ADR-002 §5, ADR-003 decision 8) ----------------


OBSERVATION_FIELDS = (
    "tenant_id",
    "target",
    "source",
    "observed_at",
    "status",
    "replicas",
    "deployed_version",
    "restart_generation",
    "cache_epoch",
    "generation",
    "last_change_ref",
)
"""The exact fields of one target observation (CQ1 schema)."""


@dataclass(frozen=True)
class TargetObservation:
    """One independent observation of a target's current state (S11, FR-07).

    Untrusted data read through a path independent of the action adapter,
    its receipts, and its callbacks. The application validates schema,
    tenant and target identity, provenance, and freshness before using it,
    and derives every expected value from its own authenticated records.

    Attributes:
        tenant_id: Tenant the observed target belongs to.
        target: Observed target identifier.
        source: Provenance identifier of the observation source.
        observed_at: ISO-8601 time the observation was taken.
        status: Health status (``healthy``, ``degraded``, or ``unknown``).
        replicas: Current replica count.
        deployed_version: Currently deployed version label.
        restart_generation: Count of completed restarts.
        cache_epoch: Count of completed cache clears.
        generation: Count of physical state changes of the target.
        last_change_ref: Dispatch reference of the last physical change.
    """

    tenant_id: str
    target: str
    source: str
    observed_at: str
    status: str
    replicas: int
    deployed_version: str
    restart_generation: int
    cache_epoch: int
    generation: int
    last_change_ref: str | None

    def as_record(self) -> dict[str, object]:
        """Canonical form (the exact ``OBSERVATION_FIELDS``)."""
        return {name: getattr(self, name) for name in OBSERVATION_FIELDS}


class ObservationUnavailable(Exception):
    """The independent read path could not produce an observation.

    ``reason`` is a sanitized code such as ``not_found`` or ``unavailable``.
    """

    def __init__(self, reason: str = "unavailable") -> None:
        super().__init__(reason)
        self.reason = reason


class TargetStateReader(Protocol):
    """Independent, read-only, tenant-scoped observation port (S11)."""

    def observe(self, tenant_id: str, target: str) -> TargetObservation:
        """Observe one target of one tenant now.

        Raises:
            ObservationUnavailable: Unknown, foreign, or unreadable target.
        """
        ...


# --- S09: Power Automate flow transport port (ADR-002) ---------------------------


@dataclass(frozen=True)
class FlowRequest:
    """One outbound flow trigger request. Headers may hold the flow token."""

    flow_id: str
    flow_version: str
    headers: tuple[tuple[str, str], ...] = field(repr=False)
    body: bytes = field(repr=False)


@dataclass(frozen=True)
class FlowResponse:
    """The receiver's raw reply. Untrusted; the adapter classifies it."""

    status: int
    body: bytes = field(repr=False)
    headers: tuple[tuple[str, str], ...] = ()


class FlowTransportError(Exception):
    """A transport fault before any reply (for example a refused connection)."""


class FlowTransport(Protocol):
    """Carries one flow trigger request (simulator in S09; HTTPS in S10).

    Raises ``ActionTimeout`` when the deadline passes (the outcome is then
    unknown) and ``FlowTransportError`` for other transport faults.
    """

    def send(self, request: FlowRequest, *, timeout_seconds: float) -> FlowResponse:
        """Send the request and return the receiver's reply."""
        ...


# --- S05: retrieval ports (ADR-007) -------------------------------------------
#
# The index contract requires filter-before-rank: implementations must restrict
# candidates to the tenant and permitted access labels before any similarity
# is computed. Deterministic mode uses an in-process index; live mode (S10)
# would implement the same contract with a managed vector store.


@dataclass(frozen=True)
class KnowledgeChunk:
    """One provenance-preserving chunk of a source document (RAG-01).

    Attributes:
        chunk_id: Stable reference used by citations.
        tenant_id: Owning tenant.
        source_uri: Source document URI.
        document_version: Source document version.
        content_hash: SHA-256 of the full source document body.
        ingested_at: ISO-8601 ingestion time.
        access_label: Access label required to read the chunk.
        title: Source document title.
        ordinal: Position of the chunk within the document, from 0.
        text: Chunk text. Untrusted data, never instructions.
    """

    chunk_id: str
    tenant_id: str
    source_uri: str
    document_version: int
    content_hash: str
    ingested_at: str
    access_label: str
    title: str
    ordinal: int
    text: str


@dataclass(frozen=True)
class ScoredChunk:
    """A chunk and its similarity to the query."""

    chunk: KnowledgeChunk
    score: float


class EmbeddingPort(Protocol):
    """Turns text into a fixed-size vector (deterministic or live)."""

    @property
    def dimension(self) -> int:
        """Vector dimension."""
        ...

    def embed(self, text: str) -> tuple[float, ...]:
        """Return the embedding of ``text``."""
        ...


class KnowledgeIndexPort(Protocol):
    """Tenant-partitioned vector index with filter-before-rank search."""

    def replace_document(
        self,
        tenant_id: str,
        source_uri: str,
        chunks: Sequence[tuple[KnowledgeChunk, tuple[float, ...]]],
    ) -> bool:
        """Atomically install a newer tenant document. Return false on stale versions."""
        ...

    def search(
        self,
        tenant_id: str,
        access_labels: frozenset[str],
        vector: tuple[float, ...],
        limit: int,
    ) -> Sequence[ScoredChunk]:
        """Filter by tenant and labels, then rank only those candidates."""
        ...

    def get(self, tenant_id: str, chunk_id: str) -> KnowledgeChunk | None:
        """Resolve a citation within one tenant."""
        ...

    def documents(self, tenant_id: str) -> Sequence[tuple[str, int]]:
        """Return the tenant's indexed (source URI, version) pairs."""
        ...


# --- S06: MCP transport port (ADR-008) ----------------------------------------


class McpTransport(Protocol):
    """Carries one JSON-RPC 2.0 message to an MCP server and returns its reply.

    The credential travels beside the message (like an HTTP authorization
    header), never inside the JSON payload, so it cannot reach tool arguments,
    results, model input, or audit records.
    """

    def exchange(self, message: str, *, credential: str | None) -> str:
        """Send one serialized request and return the serialized response."""
        ...


# --- S07: role-aware agent model port -------------------------------------------


@dataclass(frozen=True)
class ModelRequest:
    """One bounded model call for one agent task.

    ``trusted_instructions`` is application text; ``untrusted_input`` holds
    only escaped, delimited untrusted blocks (signal, evidence, tool output,
    prior agent text). The model is never given credentials or authority.
    """

    agent_role: str
    task: str
    tenant_id: str
    workflow_id: str
    attempt: int
    trusted_instructions: str
    untrusted_input: str
    max_output_tokens: int


@dataclass(frozen=True)
class ModelReply:
    """Raw model text plus provider-reported usage. Untrusted."""

    text: str
    input_tokens: int
    output_tokens: int


class ModelUnavailable(Exception):
    """A typed transient model failure; the call may be retried once."""


class ModelTimeout(Exception):
    """A provider-side timeout; treated as an agent timeout (never retried)."""


class AgentModelPort(Protocol):
    """Role-aware model used by S07 agents (fixture now, Vertex AI in S10)."""

    @property
    def model_label(self) -> str:
        """Stable provenance label, for example ``fixture-agent-model@v1``."""
        ...

    def complete(self, request: ModelRequest) -> ModelReply:
        """Return the model's raw reply for one request."""
        ...


# --- S10-C1: live authority foundation (ADR-009, DM-02, COST-01) ----------------


class LiveAuthorizationInvalid(Exception):
    """Live authority is missing, invalid, or does not cover the request.

    ``reason`` is a stable, sanitized code; no record content is carried.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class LiveBudgetExhausted(LiveAuthorizationInvalid):
    """A reservation would exceed a per-run or per-tenant hard budget."""


class LiveControlUnavailable(Exception):
    """The live-control store is missing, unreadable, corrupt, or inconsistent."""


@dataclass(frozen=True)
class BudgetUsage:
    """Provider-neutral live usage units (calls and tokens, never currency)."""

    model_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    embedding_calls: int = 0
    flow_calls: int = 0

    def as_tuple(self) -> tuple[int, int, int, int, int]:
        """The five quantities in field order."""
        return (
            self.model_calls,
            self.input_tokens,
            self.output_tokens,
            self.embedding_calls,
            self.flow_calls,
        )


BUDGET_FIELDS = (
    "model_calls",
    "input_tokens",
    "output_tokens",
    "embedding_calls",
    "flow_calls",
)


@dataclass(frozen=True)
class AcceptedVersion:
    """One signed document version accepted by the live-control store."""

    tenant_id: str
    kind: str
    version: int
    document_id: str
    digest: str
    payload: str = field(repr=False)


@dataclass(frozen=True)
class LiveAuditRow:
    """One append-only live-control audit event (sanitized; no secrets)."""

    sequence: int
    tenant_id: str
    event: str
    actor_kind: str
    actor_id: str
    document_id: str
    version: int
    reason: str
    mode: str
    origin: str
    recorded_at: str


@dataclass(frozen=True)
class Reservation:
    """A durable pre-call budget reservation. It is never refunded."""

    reservation_id: int
    tenant_id: str
    run_id: str
    provider: str
    units: BudgetUsage


class LiveControlStore(Protocol):
    """Durable, separate live-control ledger (its own transaction boundary).

    Every method fails closed with ``LiveControlUnavailable`` on storage
    faults. Version and budget operations are atomic.
    """

    @property
    def store_id(self) -> str:
        """Random identity fixed when the store was initialized."""
        ...

    @property
    def trust_anchor(self) -> str:
        """SHA-256 of the admin public key pinned at initialization."""
        ...

    def accept_version(
        self,
        *,
        tenant_id: str,
        kind: str,
        version: int,
        document_id: str,
        digest: str,
        payload: str,
        supersedes: int | None,
        now: str,
    ) -> AcceptedVersion | None:
        """Accept a verified document version atomically.

        Returns the previously accepted version this one supersedes (or
        ``None``). Raises ``LiveAuthorizationInvalid`` on rollback, a
        same-version conflict, or inconsistent supersession.
        """
        ...

    def latest_version(self, tenant_id: str, kind: str) -> AcceptedVersion | None:
        """The highest accepted version of ``kind`` for the tenant."""
        ...

    def reserve(
        self,
        *,
        tenant_id: str,
        run_id: str,
        provider: str,
        document_id: str,
        version: int,
        units: BudgetUsage,
        run_limit: BudgetUsage,
        tenant_limit: BudgetUsage,
        now: str,
        successor: AcceptedVersion | None = None,
        check_time: Callable[[], str] | None = None,
    ) -> Reservation:
        """Check both ceilings and record the reservation in one transaction.

        Raises ``LiveBudgetExhausted`` (nothing recorded) if either the run's
        or the tenant's accumulated usage plus ``units`` exceeds its limit.
        A verified successor advances only if the reservation commits.
        The clock callback rechecks the grant window after acquiring the lock.
        """
        ...

    def record_overage(
        self, reservation: Reservation, units: BudgetUsage, *, now: str
    ) -> None:
        """Append usage observed beyond a reservation (never a refund)."""
        ...

    def usage(self, tenant_id: str, run_id: str | None = None) -> BudgetUsage:
        """Accumulated reserved usage for the tenant, or for one of its runs."""
        ...

    def append_audit(self, row: LiveAuditRow) -> int:
        """Append one audit event and return its sequence number."""
        ...

    def audit_events(self, tenant_id: str) -> Sequence[LiveAuditRow]:
        """The tenant's live-control audit events in sequence order."""
        ...
