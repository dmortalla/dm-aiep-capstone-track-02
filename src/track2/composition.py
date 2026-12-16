"""The sole runtime adapter selection boundary."""

import json
import secrets as secret_tokens
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from opentelemetry import metrics, trace
from opentelemetry.metrics import Meter
from opentelemetry.trace import Tracer

from track2.action_dispatch import (
    ApprovedDispatcher,
    BaselineReader,
    CallbackIntake,
    CompensationDispatcher,
)
from track2.adapters.action_simulator import SimulatedOutcome, SqliteActionSimulator
from track2.adapters.deterministic import EnvironmentSecrets, FixtureModel
from track2.adapters.fixture_lifecycle import DeterministicLifecycleFixture
from track2.adapters.fixture_mcp_server import (
    FIXTURE_SERVER_NAME,
    FIXTURE_SERVER_VERSION,
    FixtureMcpServer,
    FixtureMode,
    StatusSource,
)
from track2.adapters.fixture_model import (
    DEFAULT_SCENARIOS,
    FixtureAgentModel,
    ScenarioSet,
    load_scenarios,
)
from track2.adapters.fixture_policy import (
    FixtureDecisionPolicy,
    OverlayInventory,
    OverlayScopePolicy,
    ParticipationOverlay,
)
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
from track2.adapters.knowledge_index import (
    HashedEmbedder,
    InMemoryKnowledgeIndex,
    Similarity,
    cosine,
    tokens,
)
from track2.adapters.power_automate_simulator import (
    FlowFault,
    SimulatedFlowTransport,
)
from track2.adapters.simulated_target_system import (
    TARGET_SOURCE,
    SimulatedTargetObserver,
    SimulatedTargetSystem,
)
from track2.adapters.sqlite_live_control import SqliteLiveControlStore
from track2.adapters.sqlite_store import SqliteWorkflowStore
from track2.agents.base import override_budgets
from track2.api import ApiApp
from track2.approvals import ApprovalService
from track2.audit import AuthorizationAuditLog
from track2.authorization import Authorizer, PolicySource
from track2.contracts import Mode
from track2.dispatch import Checkpoint, DispatchCoordinator, RetryPolicy
from track2.identity import (
    Clock,
    DeploymentProfile,
    IdentityVerifier,
    ProfileError,
    is_identifier,
)
from track2.live_authorization import (
    MAX_ENVELOPE_BYTES as LIVE_MAX_ENVELOPE_BYTES,
)
from track2.live_authorization import (
    MAX_INVENTORY_ENVELOPE_BYTES as LIVE_MAX_INVENTORY_BYTES,
)
from track2.live_authorization import PROVIDERS as LIVE_PROVIDERS
from track2.live_authorization import (
    LiveAuthority,
    LiveGate,
    LiveRefusal,
    TrustAnchor,
)
from track2.live_inventory import ValidatedInventory
from track2.mcp_client import McpClient, McpError, ServerPin, catalog_fingerprint
from track2.observability import instrument_lifecycle_runtime
from track2.operations import DecisionSink, SecureOperations
from track2.orchestrator import (
    MAX_AGENT_STEPS_PER_RUN,
    MAX_TOKENS_PER_WORKFLOW,
    Orchestrator,
)
from track2.policy import (
    APPROVAL_MAC_KEY,
    DecisionPolicySource,
    PolicyStage,
    RecordSigner,
)
from track2.ports import (
    BUDGET_FIELDS,
    AgentModelPort,
    BudgetUsage,
    EmbeddingPort,
    LiveAuthorizationInvalid,
    LiveControlUnavailable,
    ModelPort,
    ResourceInventory,
    RoleDirectory,
    ScoredChunk,
    SecretsPort,
    WorkflowParticipationSource,
    WorkflowReader,
)
from track2.power_automate import (
    FLOW_ALLOWLIST,
    SIMULATED_FLOW_TOKEN,
    FlowAllowlist,
    LiveFlowAllowlist,
    PowerAutomateActionAdapter,
)
from track2.rag import (
    DEFAULT_CORPUS,
    IngestReport,
    KnowledgeService,
    RetrievalUnavailable,
    load_corpus,
)
from track2.tool_harness import (
    ToolAuditLog,
    ToolHarness,
    ToolInvocationContext,
    ToolKind,
    ToolRegistry,
    ToolSpec,
    ToolUnavailable,
)
from track2.verification import VerificationStage
from track2.workflow import (
    LiveRuntimeAuthority,
    RetentionPolicy,
    WorkflowService,
    require_runtime_mode,
)

if TYPE_CHECKING:
    from track2.adapters.live.https_json import Opener
    from track2.adapters.live.power_automate_http import (
        HttpsFlowTransport,
        ProcessCallCap,
    )
    from track2.adapters.live.vertex_ai import VertexConfig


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
    workflows: WorkflowReader | None = None,
    participation: WorkflowParticipationSource | None = None,
    workflow_service: WorkflowService | None = None,
    knowledge: KnowledgeService | None = None,
    inventory: ResourceInventory | None = None,
    scope_policy: PolicySource | None = None,
    approvals: Callable[[Authorizer, WorkflowService], ApprovalService] | None = None,
    live_authority: LiveRuntimeAuthority | None = None,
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
        workflows: Workflow ownership source; defaults to the S03 fixtures.
        participation: Participation source; defaults to the S03 fixtures.
        workflow_service: Durable workflow service (S04), if composed.
        knowledge: Retrieval service (S05), if composed.
        inventory: Target inventory; defaults to the S03 fixture inventory.
        scope_policy: Scope policy source; defaults to the S03 fixture policy.
        approvals: Builds the S08 approval service over this authorizer.

    Returns:
        The composed security runtime with fresh fixture state.

    Raises:
        ValueError: If live mode is requested.
        ProfileError: If a non-local profile is requested.
    """
    require_runtime_mode(mode, live_authority)
    if profile is not DeploymentProfile.LOCAL:
        raise ProfileError("Fixture identities are permitted only locally")
    now = clock if clock is not None else fixture_clock
    principals = FixturePrincipalDirectory()
    roles = FixtureRoleDirectory()
    workflows = workflows if workflows is not None else FixtureWorkflowReader()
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
        inventory=inventory if inventory is not None else FixtureResourceInventory(),
        policy=scope_policy if scope_policy is not None else FixturePolicySource(),
        participation=(
            participation if participation is not None else FixtureParticipationSource()
        ),
        clock=now,
    )
    audit = AuthorizationAuditLog(mode)

    operations = SecureOperations(
        authorizer,
        workflows=workflows,
        roles=roles,
        on_decision=on_decision,
        audit=audit,
        workflow_service=workflow_service,
        knowledge=knowledge,
        approvals=(
            approvals(authorizer, workflow_service)
            if approvals is not None and workflow_service is not None
            else None
        ),
    )
    api = ApiApp(verifier, operations, mode=mode, clock=now, audit=audit)
    return SecurityRuntime(
        mode, profile, verifier, authorizer, operations, api, roles, audit
    )


@dataclass(frozen=True)
class WorkflowRuntime:
    """The S04 durable workflow runtime composed over the S03 security core."""

    security: SecurityRuntime
    store: SqliteWorkflowStore
    service: WorkflowService
    coordinator: DispatchCoordinator
    simulator: SqliteActionSimulator
    fixture: DeterministicLifecycleFixture


def compose_workflow_runtime(
    database: Path,
    ledger: Path,
    *,
    clock: Clock | None = None,
    faults: Iterable[SimulatedOutcome | str] = (),
    retry: RetryPolicy | None = None,
    retention: RetentionPolicy | None = None,
    sleep: Callable[[float], None] | None = None,
    checkpoint: Checkpoint | None = None,
    knowledge: KnowledgeService | None = None,
) -> WorkflowRuntime:
    """Wire the local deterministic durable workflow runtime (S04).

    SQLite is the owner-approved local store; the production database is
    undecided and would be another adapter behind the same port. The action
    adapter is the deterministic simulator with its own durable ledger. The
    lifecycle fixture is a trusted deterministic stand-in for S07, S08, and
    S11 event producers and is never reachable through the API.

    Args:
        database: Workflow store file.
        ledger: Simulator side-effect ledger file (independent of the store).
        clock: Time source; defaults to the fixed fixture clock.
        faults: Scripted simulator outcomes for fault injection.
        retry: Dispatch timeout and retry policy.
        retention: Audit retention policy.
        sleep: Backoff sleeper; defaults to no wait in deterministic mode.
        checkpoint: Interruption hook for restart demonstrations.
        knowledge: Retrieval service (S05) exposed through the same API.

    Returns:
        The composed runtime. Every call reopens SQLite, so a fresh process
        composing the same files sees exactly the committed state.
    """
    now = clock if clock is not None else fixture_clock
    store = SqliteWorkflowStore(database)
    service = WorkflowService(
        store,
        mode=Mode.DETERMINISTIC,
        clock=now,
        allow_fixture_events=True,
        retention=retention,
    )
    security = compose_security(
        clock=now,
        workflows=service,
        participation=service,
        workflow_service=service,
        knowledge=knowledge,
    )
    simulator = SqliteActionSimulator(ledger, faults)
    coordinator = DispatchCoordinator(
        service,
        simulator,
        policy=retry,
        sleep=sleep if sleep is not None else (lambda seconds: None),
        checkpoint=checkpoint,
    )
    return WorkflowRuntime(
        security,
        store,
        service,
        coordinator,
        simulator,
        DeterministicLifecycleFixture(service),
    )


@dataclass(frozen=True)
class KnowledgeBase:
    """A deterministic knowledge base built from a versioned corpus (S05)."""

    service: KnowledgeService
    index: InMemoryKnowledgeIndex
    embedder: HashedEmbedder
    dataset_version: str
    report: IngestReport


def build_knowledge_base(
    corpus: Path = DEFAULT_CORPUS,
    *,
    clock: Clock | None = None,
    similarity: Similarity = cosine,
    threshold: float | None = None,
) -> KnowledgeBase:
    """Ingest a versioned corpus into the deterministic retrieval adapters.

    Deterministic mode: hashed embeddings and an in-process, tenant-partitioned
    index (ADR-007). Live embeddings and a managed vector store belong to S10
    behind the same ports.

    Args:
        corpus: Versioned corpus file.
        clock: Ingestion clock; defaults to the fixed fixture clock.
        similarity: Scoring function (injectable to observe scoring).
        threshold: Grounding threshold; defaults to the calibrated value.
    """
    loaded = load_corpus(corpus)
    index = InMemoryKnowledgeIndex(similarity)
    embedder = HashedEmbedder()
    extra = {} if threshold is None else {"threshold": threshold}
    service = KnowledgeService(
        index,
        embedder,
        clock=clock if clock is not None else fixture_clock,
        tokenize=tokens,
        **extra,  # type: ignore[arg-type]
    )
    report = service.ingest(loaded.documents)
    return KnowledgeBase(service, index, embedder, loaded.dataset_version, report)


# --- S06: reviewed tool catalog, pinned MCP server, harness wiring -------------

OPS_MCP_CREDENTIAL = "OPS_MCP_TOKEN"
"""Secrets-port name of the fixture MCP server credential (server-side only)."""

_REVIEWED_SERVER_INPUT: Mapping[str, object] = {
    "type": "object",
    "properties": {
        "service": {"type": "string", "maxLength": 64},
        "tenant": {"type": "string", "maxLength": 64},
    },
    "required": ["service", "tenant"],
    "additionalProperties": False,
}

REVIEWED_OPS_CATALOG: tuple[Mapping[str, object], ...] = (
    {
        "name": "service_status",
        "description": "Read the current health status of one service.",
        "inputSchema": _REVIEWED_SERVER_INPUT,
    },
    {
        "name": "recent_deployments",
        "description": "Read the most recent deployments of one service.",
        "inputSchema": _REVIEWED_SERVER_INPUT,
    },
)
"""The server catalog exactly as reviewed, transcribed here independently of
the fixture server. The pin fingerprints this reviewed content, so any change
the server makes (or any edit to this literal) changes the fingerprint."""

OPS_SERVER_PIN = ServerPin(
    server_name=FIXTURE_SERVER_NAME,
    server_version=FIXTURE_SERVER_VERSION,
    catalog_fingerprint=catalog_fingerprint(
        [dict(tool) for tool in REVIEWED_OPS_CATALOG]
    ),
    allowed_tools=frozenset({"service_status", "recent_deployments"}),
    credential_secret=OPS_MCP_CREDENTIAL,
)
"""Reviewed pin: identity, version, catalog fingerprint, and allowlisted tools.
Changing any of these is a reviewed code change (ADR-008 §2–3)."""

_SERVICE_ARGUMENTS: Mapping[str, object] = {
    "type": "object",
    "properties": {"service": {"type": "string", "maxLength": 64}},
    "required": ["service"],
    "additionalProperties": False,
}


def reviewed_tool_specs(timeout_seconds: float = 1.0) -> list[ToolSpec]:
    """The reviewed, harness-owned tool catalog (descriptions included)."""
    return [
        ToolSpec(
            name="knowledge_search",
            kind=ToolKind.LOCAL,
            description=(
                "Search the tenant's operational knowledge base and return cited, "
                "untrusted evidence (S05 retrieval)."
            ),
            input_schema={
                "type": "object",
                "properties": {"query": {"type": "string", "maxLength": 200}},
                "required": ["query"],
                "additionalProperties": False,
            },
            output_schema={
                "type": "object",
                "properties": {
                    "abstained": {"type": "boolean"},
                    "abstention_reason": {"type": "string", "maxLength": 32},
                    "citations": {"type": "string", "maxLength": 200},
                    "evidence": {"type": "string", "maxLength": 3500},
                },
                "required": ["abstained", "abstention_reason", "citations", "evidence"],
                "additionalProperties": False,
            },
            max_output_bytes=4096,
            timeout_seconds=timeout_seconds,
            source="local:knowledge",
        ),
        ToolSpec(
            name="service_status",
            kind=ToolKind.MCP,
            description="Read the current health status of one service in this tenant.",
            input_schema=_SERVICE_ARGUMENTS,
            output_schema={
                "type": "object",
                "properties": {
                    "service": {"type": "string", "maxLength": 64},
                    "status": {
                        "type": "string",
                        "maxLength": 16,
                        "enum": ["healthy", "degraded", "unknown"],
                    },
                    "note": {"type": "string", "maxLength": 400},
                },
                "required": ["service", "status", "note"],
                "additionalProperties": False,
            },
            max_output_bytes=1024,
            timeout_seconds=timeout_seconds,
            source=OPS_SERVER_PIN.identity,
        ),
        ToolSpec(
            name="recent_deployments",
            kind=ToolKind.MCP,
            description="Read the most recent deployments of one service in this tenant.",
            input_schema=_SERVICE_ARGUMENTS,
            output_schema={
                "type": "object",
                "properties": {
                    "service": {"type": "string", "maxLength": 64},
                    "count": {"type": "integer"},
                    "latest_version": {"type": "string", "maxLength": 32},
                    "note": {"type": "string", "maxLength": 400},
                },
                "required": ["service", "count", "latest_version", "note"],
                "additionalProperties": False,
            },
            max_output_bytes=1024,
            timeout_seconds=timeout_seconds,
            source=OPS_SERVER_PIN.identity,
        ),
    ]


@dataclass(frozen=True)
class ToolRuntime:
    """The S06 harness wired to the S05 knowledge tool and the pinned MCP server."""

    harness: ToolHarness
    audit: ToolAuditLog
    client: McpClient
    server: FixtureMcpServer


FIXTURE_MODES = tuple(mode.value for mode in FixtureMode)
"""Fixture MCP server behaviors available to non-adapter callers."""


def build_tool_harness(
    mode: FixtureMode | str = FixtureMode.NORMAL,
    *,
    knowledge: KnowledgeService | None = None,
    credential: str | None = None,
    timeout_seconds: float = 1.0,
    delay_seconds: float = 0.5,
    include_evidence_hashes: bool = False,
    status_source: StatusSource | None = None,
) -> ToolRuntime:
    """Wire the deterministic tool harness (S06; DETERMINISTIC, no external MCP).

    The MCP credential lives only in the secrets port and the fixture server;
    the harness, tool results, model renders, and audit never see it.

    Args:
        mode: Fixture MCP server behavior (adversarial modes for review).
        knowledge: S05 retrieval service; defaults to the fixture corpus.
        credential: Server credential; a random one is generated by default.
        timeout_seconds: Per-call timeout for every reviewed tool.
        delay_seconds: Response delay used by the ``slow`` fixture mode.
        include_evidence_hashes: Bind S07 citations to complete S05 evidence blocks.
        status_source: S11 simulated target state for ``service_status``
            (default: the server's static fixture table, unchanged).
    """
    token = credential if credential is not None else secret_tokens.token_urlsafe(24)
    server = FixtureMcpServer(
        FixtureMode(mode),
        credential=token,
        delay_seconds=delay_seconds,
        status_source=status_source,
    )
    client = McpClient(
        OPS_SERVER_PIN, server, EnvironmentSecrets({OPS_MCP_CREDENTIAL: token})
    )
    retrieval = knowledge if knowledge is not None else build_knowledge_base().service

    def run_local(
        spec: ToolSpec, arguments: Mapping[str, object], context: ToolInvocationContext
    ) -> object:
        if spec.name != "knowledge_search":
            raise ToolUnavailable()
        result = retrieval.context(
            context.tenant_id, context.access_labels, str(arguments["query"]), 3
        )
        if include_evidence_hashes:
            # Keep citations aligned with the complete blocks the tool can return.
            blocks: list[str] = []
            labels: list[str] = []
            output = {
                "abstained": True,
                "abstention_reason": result.abstention_reason or "no_evidence",
                "citations": "",
                "evidence": "",
            }
            for item in result.evidence:
                rendered = replace(result, evidence=(item,)).to_model_input()
                header, _, body = str(rendered["untrusted_evidence"]).partition("\n")
                block = f"{header[:-3]} hash={item.chunk.content_hash}>>>\n{body}"
                evidence = "\n\n".join([*blocks, block])
                candidate = {
                    "abstained": False,
                    "abstention_reason": "",
                    "citations": ",".join([*labels, item.citation]),
                    "evidence": evidence,
                }
                size = len(
                    json.dumps(
                        candidate, separators=(",", ":"), ensure_ascii=False
                    ).encode("utf-8")
                )
                if len(evidence) > 3500 or size > spec.max_output_bytes:
                    break
                blocks.append(block)
                labels.append(item.citation)
                output = candidate
            return output
        evidence = str(result.to_model_input()["untrusted_evidence"])
        return {
            "abstained": result.abstained,
            "abstention_reason": result.abstention_reason or "",
            "citations": ",".join(item.citation for item in result.evidence),
            "evidence": evidence[:3500],
        }

    def run_mcp(
        spec: ToolSpec, arguments: Mapping[str, object], context: ToolInvocationContext
    ) -> object:
        try:
            # The tenant is added here, from trusted context, after validation.
            return client.call_tool(
                spec.name, {**arguments, "tenant": context.tenant_id}
            )
        except McpError as error:
            raise ToolUnavailable(error.code) from None

    audit = ToolAuditLog()
    harness = ToolHarness(
        ToolRegistry(reviewed_tool_specs(timeout_seconds)),
        {ToolKind.LOCAL: run_local, ToolKind.MCP: run_mcp},
        audit=audit,
    )
    return ToolRuntime(harness, audit, client, server)


# --- S07: deterministic multi-agent orchestration ---------------------------------


@dataclass(frozen=True)
class OrchestrationRuntime:
    """S04 workflow service and store, S05 knowledge, S06 harness, S07 agents."""

    security: SecurityRuntime
    store: SqliteWorkflowStore
    service: WorkflowService
    knowledge: KnowledgeBase
    tools: ToolRuntime
    scenarios: ScenarioSet
    model: FixtureAgentModel
    inventory: ResourceInventory
    orchestrator: Orchestrator

    def close(self) -> None:
        """Release model and tool worker pools."""
        self.orchestrator.close()
        self.tools.harness.close()


def compose_orchestration_runtime(
    database: Path,
    *,
    mode: Mode = Mode.DETERMINISTIC,
    scenarios: Path = DEFAULT_SCENARIOS,
    budgets: Mapping[str, Mapping[str, object]] | None = None,
    mcp_mode: FixtureMode | str = FixtureMode.NORMAL,
    credential: str | None = None,
    tracer: Tracer | None = None,
    meter: Meter | None = None,
    checkpoint: Callable[[str], None] | None = None,
    clock: Clock | None = None,
    max_agent_steps: int = MAX_AGENT_STEPS_PER_RUN,
    max_workflow_tokens: int = MAX_TOKENS_PER_WORKFLOW,
    slow_seconds: float = 0.6,
    inventory: ResourceInventory | None = None,
    participation: WorkflowParticipationSource | None = None,
    scope_policy: PolicySource | None = None,
    approvals: Callable[[Authorizer, WorkflowService], ApprovalService] | None = None,
    status_source: StatusSource | None = None,
) -> OrchestrationRuntime:
    """Wire the deterministic S07 orchestration runtime.

    DETERMINISTIC FIXTURE MODEL — NOT A LIVE PROVIDER. No dispatch coordinator
    or action adapter is composed: S07 ends at ``PLANNED``. The orchestrator
    is constructed only here. Telemetry defaults to the OpenTelemetry API's
    no-op providers; no exporter is configured. Live mode is refused.

    Args:
        database: Workflow store file (schema version 2; v1 is migrated).
        mode: Execution mode; only deterministic is implemented.
        scenarios: Versioned scenario set for the fixture model.
        budgets: Per-role budget overrides (for budget and timeout tests).
        mcp_mode: Fixture MCP server behaviour.
        credential: MCP fixture credential; random by default.
        tracer: Optional OpenTelemetry tracer (tests inject an SDK one).
        meter: Optional OpenTelemetry meter (tests inject an SDK one).
        checkpoint: Interruption hook called after every committed step.
        clock: Time source; defaults to the fixed fixture clock.
        max_agent_steps: Per-workflow agent step cap.
        max_workflow_tokens: Per-workflow token cap.
        slow_seconds: Delay used by the fixture model's ``slow`` behaviour.
        inventory: Shared target inventory (orchestrator and authorizer).
        participation: Participation source; defaults to the workflow service.
        scope_policy: Scope policy source; defaults to the S03 fixture policy.
        approvals: Builds the S08 approval service over the authorizer.
        status_source: S11 simulated target state for ``service_status``.

    Raises:
        ValueError: If live mode is requested.
    """
    if mode is not Mode.DETERMINISTIC:
        raise ValueError("Live mode is not implemented")
    now = clock if clock is not None else fixture_clock
    store = SqliteWorkflowStore(database)
    service = WorkflowService(store, mode=mode, clock=now)
    knowledge = build_knowledge_base(clock=now)
    shared_inventory = (
        inventory if inventory is not None else FixtureResourceInventory()
    )
    security = compose_security(
        clock=now,
        workflows=service,
        participation=participation if participation is not None else service,
        workflow_service=service,
        knowledge=knowledge.service,
        inventory=shared_inventory,
        scope_policy=scope_policy,
        approvals=approvals,
    )
    tools = build_tool_harness(
        mcp_mode,
        knowledge=knowledge.service,
        credential=credential,
        include_evidence_hashes=True,
        status_source=status_source,
    )
    scenarios_loaded = load_scenarios(scenarios)
    model = FixtureAgentModel(scenarios_loaded, slow_seconds=slow_seconds)
    orchestrator = Orchestrator(
        service,
        tools.harness,
        model,
        shared_inventory,
        budgets=override_budgets(budgets or {}),
        tracer=tracer,
        meter=meter,
        checkpoint=checkpoint,
        mode=mode,
        max_agent_steps=max_agent_steps,
        max_workflow_tokens=max_workflow_tokens,
    )
    return OrchestrationRuntime(
        security,
        store,
        service,
        knowledge,
        tools,
        scenarios_loaded,
        model,
        shared_inventory,
        orchestrator,
    )


def scenario_set(path: Path = DEFAULT_SCENARIOS) -> ScenarioSet:
    """Load the versioned S07 scenario set (fixture model scripts)."""
    return load_scenarios(path)


# --- S08: policy, risk, and human approvals ---------------------------------------

S08_SCENARIOS = DEFAULT_SCENARIOS.with_name("agent-scenarios-s08-v1.json")
"""Versioned S08 scenario set (fixture model scripts)."""


@dataclass(frozen=True)
class PolicyRuntime:
    """The S07 runtime plus the S08 policy stage and approval service."""

    orchestration: OrchestrationRuntime
    policy: PolicyStage
    approvals: ApprovalService
    signer: RecordSigner
    decision_policy: DecisionPolicySource
    inventory: OverlayInventory
    scope_policy: OverlayScopePolicy
    participation: ParticipationOverlay

    @property
    def security(self) -> SecurityRuntime:
        """The S03 security core (API, operations, authorizer)."""
        return self.orchestration.security

    @property
    def service(self) -> WorkflowService:
        """The S04 workflow service."""
        return self.orchestration.service

    def close(self) -> None:
        """Release model and tool worker pools."""
        self.orchestration.close()


def synthetic_secrets(marker: str = "") -> SecretsPort:
    """A fresh, random, SYNTHETIC approval MAC key held only in memory.

    Never embedded in source or fixtures. Reuse the returned port to reopen
    the same database (restart); a different key fails verification closed.
    ``marker`` (a non-secret canary) is embedded so leak checks can search
    for it without ever seeing the key.
    """
    prefix = f"synthetic-s08-{marker}-" if marker else "synthetic-s08-"
    return EnvironmentSecrets(
        {APPROVAL_MAC_KEY: prefix + secret_tokens.token_urlsafe(32)}
    )


def deterministic_now() -> datetime:
    """The fixed deterministic fixture time (start of every demo clock)."""
    return fixture_clock()


def compose_policy_runtime(
    database: Path,
    *,
    mode: Mode = Mode.DETERMINISTIC,
    scenarios: Path = S08_SCENARIOS,
    secrets: SecretsPort | None = None,
    decision_policy: DecisionPolicySource | None = None,
    budgets: Mapping[str, Mapping[str, object]] | None = None,
    credential: str | None = None,
    tracer: Tracer | None = None,
    meter: Meter | None = None,
    checkpoint: Callable[[str], None] | None = None,
    clock: Clock | None = None,
    slow_seconds: float = 0.6,
    status_source: StatusSource | None = None,
) -> PolicyRuntime:
    """Wire the deterministic S08 policy and approval runtime.

    DETERMINISTIC FIXTURE MODEL — NOT A LIVE PROVIDER. Builds on the S07
    orchestration runtime with one shared inventory, scope policy, and
    participation source, so S07 plan validation, the S08 pre-policy target
    check, and approver independence read the same authority. No dispatch
    coordinator or action adapter is composed: S08 ends at ``APPROVED``.

    The approval MAC key comes only from ``secrets`` (``APPROVAL_MAC_KEY``);
    by default a fresh synthetic key is generated in memory. Telemetry
    defaults to the OpenTelemetry API's no-op providers; no exporter is
    configured. Live mode is refused.

    Raises:
        ValueError: If live mode is requested or the MAC key is unusable.
    """
    if mode is not Mode.DETERMINISTIC:
        raise ValueError("Live mode is not implemented")
    signer = RecordSigner(secrets if secrets is not None else synthetic_secrets())
    if not signer.available():
        raise ValueError("Approval MAC key unavailable")
    rules = decision_policy if decision_policy is not None else FixtureDecisionPolicy()
    inventory = OverlayInventory(FixtureResourceInventory())
    scope = OverlayScopePolicy(FixturePolicySource())
    participation = ParticipationOverlay()
    holder: list[ApprovalService] = []

    def build_approvals(
        authorizer: Authorizer, workflows: WorkflowService
    ) -> ApprovalService:
        service = ApprovalService(
            workflows, authorizer, rules, signer, tracer=tracer, meter=meter, mode=mode
        )
        holder.append(service)
        return service

    orchestration = compose_orchestration_runtime(
        database,
        mode=mode,
        scenarios=scenarios,
        budgets=budgets,
        credential=credential,
        tracer=tracer,
        meter=meter,
        clock=clock,
        slow_seconds=slow_seconds,
        inventory=inventory,
        participation=participation,
        scope_policy=scope,
        approvals=build_approvals,
        status_source=status_source,
    )
    participation.bind(orchestration.service)
    stage = PolicyStage(
        orchestration.service,
        orchestration.security.authorizer,
        rules,
        signer,
        orchestration.orchestrator.advise,
        tracer=tracer,
        meter=meter,
        mode=mode,
        checkpoint=checkpoint,
    )
    return PolicyRuntime(
        orchestration,
        stage,
        holder[0],
        signer,
        rules,
        inventory,
        scope,
        participation,
    )


# --- S09 Power Automate dispatch runtime (deterministic) ---------------------------


@dataclass(frozen=True)
class DispatchRuntime:
    """The S08 policy runtime plus the S09 dispatcher, adapter, and callbacks.

    DETERMINISTIC — SIMULATED POWER AUTOMATE — NOT A LIVE PROVIDER.
    """

    policy_runtime: PolicyRuntime
    dispatcher: ApprovedDispatcher
    callbacks: CallbackIntake
    adapter: PowerAutomateActionAdapter
    transport: SimulatedFlowTransport
    secrets: SecretsPort

    @property
    def security(self) -> SecurityRuntime:
        """The S03 security core (API, operations, authorizer)."""
        return self.policy_runtime.security

    @property
    def service(self) -> WorkflowService:
        """The S04 workflow service."""
        return self.policy_runtime.service

    def close(self) -> None:
        """Release model and tool worker pools."""
        self.policy_runtime.close()


def synthetic_dispatch_secrets(marker: str = "") -> SecretsPort:
    """Fresh SYNTHETIC approval MAC key and simulated flow token, memory only.

    Reuse the returned port to reopen the same database (restart); a
    different or missing key fails closed. ``marker`` is a non-secret canary
    embedded in both values so leak checks can search for it.
    """
    prefix = f"synthetic-s09-{marker}-" if marker else "synthetic-s09-"
    return EnvironmentSecrets(
        {
            APPROVAL_MAC_KEY: prefix + secret_tokens.token_urlsafe(32),
            SIMULATED_FLOW_TOKEN: prefix + secret_tokens.token_urlsafe(24),
        }
    )


def compose_dispatch_runtime(
    database: Path,
    ledger: Path,
    *,
    mode: Mode = Mode.DETERMINISTIC,
    scenarios: Path = S08_SCENARIOS,
    secrets: SecretsPort | None = None,
    faults: Iterable[FlowFault | str] = (),
    retry: RetryPolicy | None = None,
    clock: Clock | None = None,
    checkpoint: Callable[[str], None] | None = None,
    sleep: Callable[[float], None] | None = None,
    token_factory: Callable[[], str] | None = None,
    tracer: Tracer | None = None,
    meter: Meter | None = None,
    allowlist: FlowAllowlist | None = None,
    status_source: StatusSource | None = None,
    target_system: SimulatedTargetSystem | None = None,
    baseline: BaselineReader | None = None,
    scenario_budgets: Mapping[str, Mapping[str, object]] | None = None,
) -> DispatchRuntime:
    """Wire the deterministic S09 dispatch runtime over the S08 runtime.

    DETERMINISTIC — SIMULATED POWER AUTOMATE — NOT A LIVE PROVIDER. The
    action adapter is the shared Power Automate adapter over the simulated
    flow transport (its own durable ledger). Live mode is refused here; the
    governed live path is ``compose_live_dispatch_runtime`` (S10-C3), which
    needs server configuration and C1 authority. The approval MAC key and
    the simulated flow token come only from ``secrets`` (a fresh synthetic
    port by default). The dispatcher re-verifies S08 decisions and approvals
    through ``ApprovalService.verify_stored``, re-checks targets through the
    S03 authorizer, and signs its authorization record with the S08 signer.

    S11 (all optional, default absent so S09 and S10 behaviour is unchanged):
    ``status_source`` routes the fixture ``service_status`` tool to the
    simulated target system, ``target_system`` lets the simulated flow change
    that state inside its ledger transaction, ``baseline`` makes the
    dispatcher sign a pre-dispatch observation per step, and
    ``scenario_budgets`` overrides agent budgets.

    Raises:
        ValueError: If live mode is requested or the MAC key is unusable.
    """
    if mode is not Mode.DETERMINISTIC:
        raise ValueError("Live mode is not implemented")
    port = secrets if secrets is not None else synthetic_dispatch_secrets()
    policy_runtime = compose_policy_runtime(
        database,
        mode=mode,
        scenarios=scenarios,
        secrets=port,
        tracer=tracer,
        meter=meter,
        clock=clock,
        status_source=status_source,
        budgets=scenario_budgets,
    )
    flows = allowlist if allowlist is not None else FlowAllowlist()
    configured = port.get(SIMULATED_FLOW_TOKEN)
    expected = (
        {binding.flow_id: configured for binding in FLOW_ALLOWLIST.values()}
        if isinstance(configured, str)
        else {}
    )
    transport = SimulatedFlowTransport(
        ledger, expected, faults, target_system=target_system
    )
    service = policy_runtime.service
    adapter = PowerAutomateActionAdapter(
        transport, port, now=service.now, allowlist=flows, mode=mode.value
    )
    authorizer = policy_runtime.security.authorizer

    def check_target(
        tenant: str, target: str, version: int, target_type: str
    ) -> str | None:
        check = authorizer.check_policy_target(tenant, target, expected_version=version)
        if not check.allowed or check.record is None:
            return check.reason.value
        if check.record.resource_type != target_type:
            return "target_action_mismatch"
        return None

    signer = policy_runtime.signer
    dispatcher = ApprovedDispatcher(
        service,
        adapter,
        verify_stored=policy_runtime.approvals.verify_stored,
        check_target=check_target,
        mac=signer.mac,
        verify_mac=signer.verify,
        allowlist=flows,
        mode=mode,
        policy=retry,
        sleep=sleep if sleep is not None else (lambda seconds: None),
        checkpoint=checkpoint,
        token_factory=token_factory,
        tracer=tracer,
        meter=meter,
        baseline=baseline,
    )
    callbacks = CallbackIntake(service, mode=mode, tracer=tracer, meter=meter)
    policy_runtime.security.operations.bind_dispatch_status(callbacks.report)
    return DispatchRuntime(
        policy_runtime, dispatcher, callbacks, adapter, transport, port
    )


# --- S11 verification, compensation, and recovery (deterministic only) -------------

S11_SCENARIOS = DEFAULT_SCENARIOS.with_name("agent-scenarios-s11-v1.json")
"""Versioned S11 scenario set (fixture model scripts)."""


@dataclass(frozen=True)
class LifecycleRuntime:
    """The S09 runtime plus S11 verification, compensation, and recovery.

    DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER.
    """

    dispatch_runtime: DispatchRuntime
    target_system: SimulatedTargetSystem
    observer: SimulatedTargetObserver
    verification: VerificationStage
    compensation: CompensationDispatcher

    @property
    def security(self) -> SecurityRuntime:
        """The S03 security core (API, operations, authorizer)."""
        return self.dispatch_runtime.security

    @property
    def service(self) -> WorkflowService:
        """The S04 workflow service."""
        return self.dispatch_runtime.service

    @property
    def policy_runtime(self) -> PolicyRuntime:
        """The S08 policy runtime (policy stage, approvals, overlays)."""
        return self.dispatch_runtime.policy_runtime

    def recover(self) -> dict[str, int]:
        """Restart recovery across every governed stage (REL-01, REL-06).

        Order: S09 action dispatch, S11 verification and planning, S11
        compensation dispatch, then verification of finished compensations.
        Nothing is re-executed outside the idempotent, re-gated paths.
        """
        dispatched = self.dispatch_runtime.dispatcher.recover()
        verified = self.verification.recover()
        compensated = self.compensation.recover()
        finished = self.verification.recover()
        return {
            "dispatch": len(dispatched),
            "verification": len(verified),
            "compensation": len(compensated),
            "compensation_verification": len(finished),
        }

    def close(self) -> None:
        """Release model and tool worker pools."""
        self.dispatch_runtime.close()


def compose_lifecycle_runtime(
    database: Path,
    ledger: Path,
    *,
    mode: Mode = Mode.DETERMINISTIC,
    scenarios: Path = S11_SCENARIOS,
    secrets: SecretsPort | None = None,
    faults: Iterable[FlowFault | str] = (),
    retry: RetryPolicy | None = None,
    clock: Clock | None = None,
    checkpoint: Callable[[str], None] | None = None,
    sleep: Callable[[float], None] | None = None,
    token_factory: Callable[[], str] | None = None,
    budgets: Mapping[str, Mapping[str, object]] | None = None,
    tracer: Tracer | None = None,
    meter: Meter | None = None,
) -> LifecycleRuntime:
    """Wire the complete deterministic S11 lifecycle over the S09 runtime.

    DETERMINISTIC — SIMULATED TARGET SYSTEM — NOT A LIVE PROVIDER. The
    simulated target system lives in the flow simulator's ledger file and is
    changed only inside the flow's ledger transaction; the observer opens it
    read-only (the independent read path). The fixture MCP ``service_status``
    tool reads the same state for the Verification agent. The dispatcher
    signs a pre-dispatch baseline per step. The verification stage, the
    compensation policy (S08 engine with SEC-02 target checks), the S11
    compensation approvals (through the existing API and operations), and the
    compensation dispatcher share the S08 record signer.

    Live mode is refused: live workflows stay at the accepted S10 boundary
    (``VERIFYING``) until a separately approved live observation source and
    live compensation exist.

    S12 (optional, default absent so S11 behaviour is unchanged): ``tracer``
    and ``meter`` reach every governed stage, and also install the S12 spans
    and metrics for intake, tool and retrieval calls, verification, and
    compensation dispatch (OBS-01, OBS-02; OpenTelemetry API only).

    Raises:
        ValueError: If live mode is requested or the MAC key is unusable.
    """
    if mode is not Mode.DETERMINISTIC:
        raise ValueError("S11 lifecycle is deterministic only")
    now = clock if clock is not None else fixture_clock
    target_system = SimulatedTargetSystem(ledger)
    holder: list[VerificationStage] = []

    def observe_now() -> str:
        return now().astimezone(UTC).isoformat()

    observer = SimulatedTargetObserver(ledger, observe_now)

    def baseline(tenant: str, target: str) -> Mapping[str, object]:
        return holder[0].baseline(tenant, target)

    runtime = compose_dispatch_runtime(
        database,
        ledger,
        mode=mode,
        scenarios=scenarios,
        secrets=secrets,
        faults=faults,
        retry=retry,
        clock=now,
        checkpoint=checkpoint,
        sleep=sleep,
        token_factory=token_factory,
        status_source=observer.status,
        target_system=target_system,
        baseline=baseline,
        scenario_budgets=budgets,
        tracer=tracer,
        meter=meter,
    )
    policy_runtime = runtime.policy_runtime
    signer = policy_runtime.signer
    stage = VerificationStage(
        runtime.service,
        observer,
        verify_agent=policy_runtime.orchestration.orchestrator.verify,
        compensation_policy=policy_runtime.policy.decide_compensation,
        mac=signer.mac,
        verify_mac=signer.verify,
        expected_source=TARGET_SOURCE,
        mode=mode,
    )
    holder.append(stage)
    authorizer = policy_runtime.security.authorizer

    def check_target(
        tenant: str, target: str, version: int, target_type: str
    ) -> str | None:
        check = authorizer.check_policy_target(tenant, target, expected_version=version)
        if not check.allowed or check.record is None:
            return check.reason.value
        if check.record.resource_type != target_type:
            return "target_action_mismatch"
        return None

    compensation = CompensationDispatcher(
        runtime.service,
        runtime.adapter,
        verify_compensation=policy_runtime.approvals.verify_compensation_stored,
        check_target=check_target,
        reconcile=stage.reconcile_step,
        mac=signer.mac,
        verify_mac=signer.verify,
        allowlist=runtime.adapter.allowlist,
        mode=mode,
        policy=retry,
        sleep=sleep if sleep is not None else (lambda seconds: None),
        checkpoint=checkpoint,
        token_factory=token_factory,
    )
    lifecycle = LifecycleRuntime(runtime, target_system, observer, stage, compensation)
    if tracer is not None or meter is not None:
        instrument_lifecycle_runtime(lifecycle, tracer, meter, mode=mode.value)
    return lifecycle


# --- S10-C1: live authority gate (DM-02, SCN-08) ---------------------------------
#
# Server-side configuration is necessary but never sufficient: live mode also
# needs a valid signed live authorization record, the pinned trust anchor, an
# intact live-control store, and (for dispatch) a validated inventory. In C1
# no live provider adapter exists, so even fully valid authority is refused
# with ``live_adapters_unavailable``; nothing ever returns a deterministic
# runtime under a live label. The configuration mapping comes only from the
# server process (never from requests, UI, models, tools, or callbacks).

LIVE_CONFIG_KEYS = (
    "TRACK2_MODE",
    "TRACK2_LIVE_TENANT",
    "TRACK2_LIVE_RUN_ID",
    "TRACK2_LIVE_PROVIDERS",
    "TRACK2_LIVE_AUTHORIZATION_PATH",
    "TRACK2_LIVE_CONTROL_STORE_PATH",
    "TRACK2_LIVE_ADMIN_PUBLIC_KEY",
    "TRACK2_LIVE_INVENTORY_PATH",
)
LIVE_RUN_LIMIT_KEYS: Mapping[str, str] = {
    name: "TRACK2_LIVE_RUN_MAX_" + name.upper() for name in BUDGET_FIELDS
}


class LiveModeRefused(ValueError):
    """Live mode was requested and refused (fails closed, stays deterministic)."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"Live mode refused: {reason}")
        self.reason = reason


@dataclass(frozen=True)
class LiveSettings:
    """Validated server-side live configuration (no secret values)."""

    tenant_id: str
    run_id: str
    providers: tuple[str, ...]
    record_path: Path
    control_store_path: Path
    trust_anchor: TrustAnchor
    inventory_path: Path | None
    run_limit: BudgetUsage | None


@dataclass(frozen=True)
class LiveAuthorityRuntime:
    """Verified live authority for one tenant and run (no provider adapters)."""

    settings: LiveSettings
    store: SqliteLiveControlStore
    authority: LiveAuthority
    gate: LiveGate
    inventory: ValidatedInventory | None


def bounded_file_reader(path: Path, limit: int) -> Callable[[], bytes | None]:
    """Read a signed document from disk on every call (size-bounded)."""

    def read() -> bytes | None:
        try:
            with path.open("rb") as handle:
                return handle.read(limit + 1)
        except OSError:
            return None

    return read


def live_settings(config: Mapping[str, str]) -> LiveSettings:
    """Parse the live configuration strictly.

    Raises:
        LiveModeRefused: Missing or invalid configuration.
    """
    required = (
        "TRACK2_LIVE_TENANT",
        "TRACK2_LIVE_RUN_ID",
        "TRACK2_LIVE_PROVIDERS",
        "TRACK2_LIVE_AUTHORIZATION_PATH",
        "TRACK2_LIVE_CONTROL_STORE_PATH",
        "TRACK2_LIVE_ADMIN_PUBLIC_KEY",
    )
    if any(not isinstance(config.get(key), str) or not config[key] for key in required):
        raise LiveModeRefused(LiveRefusal.CONFIG_MISSING.value)
    tenant = config["TRACK2_LIVE_TENANT"]
    run_id = config["TRACK2_LIVE_RUN_ID"]
    providers = tuple(
        sorted({part.strip() for part in config["TRACK2_LIVE_PROVIDERS"].split(",")})
    )
    if (
        not is_identifier(tenant)
        or not is_identifier(run_id)
        or not providers
        or any(provider not in LIVE_PROVIDERS for provider in providers)
    ):
        raise LiveModeRefused(LiveRefusal.CONFIG_INVALID.value)
    try:
        anchor = TrustAnchor.from_hex(config["TRACK2_LIVE_ADMIN_PUBLIC_KEY"])
    except LiveAuthorizationInvalid as refused:
        raise LiveModeRefused(refused.reason) from None
    limits: dict[str, int] = {}
    for name, key in LIVE_RUN_LIMIT_KEYS.items():
        raw = config.get(key)
        if raw is None:
            continue
        if not raw.isascii() or not raw.isdigit() or len(raw) > 12:
            raise LiveModeRefused(LiveRefusal.RUN_LIMIT_INVALID.value)
        limits[name] = int(raw)
    run_limit = None
    if limits:
        if set(limits) != set(BUDGET_FIELDS):
            raise LiveModeRefused(LiveRefusal.RUN_LIMIT_INVALID.value)
        run_limit = BudgetUsage(**limits)
    inventory = config.get("TRACK2_LIVE_INVENTORY_PATH")
    if "power_automate" in providers and not inventory:
        raise LiveModeRefused(LiveRefusal.INVENTORY_UNVALIDATED.value)
    return LiveSettings(
        tenant_id=tenant,
        run_id=run_id,
        providers=providers,
        record_path=Path(config["TRACK2_LIVE_AUTHORIZATION_PATH"]),
        control_store_path=Path(config["TRACK2_LIVE_CONTROL_STORE_PATH"]),
        trust_anchor=anchor,
        inventory_path=Path(inventory) if inventory else None,
        run_limit=run_limit,
    )


def compose_live_authority(
    config: Mapping[str, str],
    *,
    clock: Clock,
    tracer: Tracer | None = None,
    meter: Meter | None = None,
) -> LiveAuthorityRuntime:
    """Verify every live-authority precondition; refuse with an audit on failure.

    Opens the existing live-control store (never creates one), binds the
    configured trust anchor to the store's pinned anchor, verifies the signed
    record for every configured provider, and validates the inventory
    snapshot when one is configured (required for ``power_automate``).

    Raises:
        LiveModeRefused: With the sanitized reason. Refusals are audited in
            the live-control store whenever the store itself is usable.
    """
    if config.get("TRACK2_MODE") != Mode.LIVE.value:
        raise LiveModeRefused(LiveRefusal.CONFIG_INVALID.value)
    settings = live_settings(config)
    try:
        store = SqliteLiveControlStore(settings.control_store_path)
    except LiveControlUnavailable:
        raise LiveModeRefused(LiveRefusal.CONTROL_UNAVAILABLE.value) from None
    try:
        authority = LiveAuthority(settings.trust_anchor, store, clock=clock)
    except LiveAuthorizationInvalid as refused:
        raise LiveModeRefused(refused.reason) from None
    live_tracer = tracer if tracer is not None else trace.get_tracer("track2.live")
    live_meter = meter if meter is not None else metrics.get_meter("track2.live")
    gate = LiveGate(
        authority,
        bounded_file_reader(settings.record_path, LIVE_MAX_ENVELOPE_BYTES),
        tenant_id=settings.tenant_id,
        run_id=settings.run_id,
        run_limit=settings.run_limit,
        tracer=live_tracer,
        reservations_counter=live_meter.create_counter(
            "track2.live.budget.reservations",
            unit="{reservation}",
            description="Live budget reservation attempts",
        ),
    )
    try:
        record = None
        for provider in settings.providers:
            record = gate.check(provider)
        inventory = None
        if settings.inventory_path is not None:
            inventory = ValidatedInventory(
                settings.trust_anchor,
                store,
                bounded_file_reader(settings.inventory_path, LIVE_MAX_INVENTORY_BYTES),
                tenant_id=settings.tenant_id,
                clock=clock,
            )
            inventory.validate()
        authority.audit(
            tenant_id=settings.tenant_id,
            event="live_authorization_verified",
            reason="verified",
            record=record,
        )
    except LiveAuthorizationInvalid as refused:
        _audit_live_refusal(authority, settings.tenant_id, refused.reason)
        raise LiveModeRefused(refused.reason) from None
    return LiveAuthorityRuntime(settings, store, authority, gate, inventory)


def _audit_live_refusal(authority: LiveAuthority, tenant: str, reason: str) -> None:
    try:
        authority.audit(tenant_id=tenant, event="live_mode_refused", reason=reason)
    except LiveAuthorizationInvalid:
        pass  # The refusal stands; the store could not record it.


def resolve_runtime_mode(
    config: Mapping[str, str] | None = None,
    *,
    clock: Clock | None = None,
    tracer: Tracer | None = None,
    meter: Meter | None = None,
) -> Mode:
    """Select the runtime mode from server-side configuration only.

    Deterministic is the default and needs no keys. ``TRACK2_MODE=live``
    verifies the full live authority and then, in S10-C1, refuses because no
    live provider adapter exists. There is no fallback: a refusal raises.

    Raises:
        LiveModeRefused: Live requested but refused (always, in C1).
    """
    settings = config if config is not None else {}
    requested = settings.get("TRACK2_MODE", Mode.DETERMINISTIC.value)
    if requested == Mode.DETERMINISTIC.value:
        return Mode.DETERMINISTIC
    if requested != Mode.LIVE.value:
        raise LiveModeRefused(LiveRefusal.CONFIG_INVALID.value)
    runtime = compose_live_authority(
        settings,
        clock=clock if clock is not None else _wall_clock,
        tracer=tracer,
        meter=meter,
    )
    if runtime.settings.providers in (
        ("vertex_ai",),
        ("power_automate", "vertex_ai"),
    ) and _vertex_configured(settings):
        try:
            vertex_settings(settings)
        except LiveModeRefused as refused:
            _audit_live_refusal(
                runtime.authority, runtime.settings.tenant_id, refused.reason
            )
            raise
        # S10-C2: a Vertex-only live runtime can be composed; the caller must
        # then use ``compose_live_orchestration_runtime``, which re-verifies
        # the authority and checks the credential before any provider call.
        # S10-C3: with both providers (and the validated inventory verified
        # above) the caller must use ``compose_live_dispatch_runtime``.
        # A Power Automate-only runtime stays refused: a live runtime never
        # composes the fixture model.
        return Mode.LIVE
    _audit_live_refusal(
        runtime.authority,
        runtime.settings.tenant_id,
        LiveRefusal.ADAPTERS_UNAVAILABLE.value,
    )
    raise LiveModeRefused(LiveRefusal.ADAPTERS_UNAVAILABLE.value)


def _wall_clock() -> datetime:
    return datetime.now(UTC)


# --- S10-C2: Vertex AI live orchestration runtime (ADR-001, ADR-009) ------------
#
# The live adapters are imported lazily inside the live path, so deterministic
# composition never imports or instantiates them. Every Vertex request goes
# through the C1 LiveGate (verify, then durable reservation). The S08 policy
# and approval components are composed here with C1 authority. The standalone
# policy and dispatch composition entry points continue to refuse live mode.

VERTEX_CONFIG_KEYS = (
    "TRACK2_VERTEX_PROJECT",
    "TRACK2_VERTEX_LOCATION",
    "TRACK2_VERTEX_MODEL",
    "TRACK2_VERTEX_EMBEDDING_LOCATION",
    "TRACK2_VERTEX_EMBEDDING_MODEL",
    "TRACK2_VERTEX_EMBEDDING_DIMENSION",
)
VERTEX_OPTIONAL_KEYS = ("TRACK2_VERTEX_MAX_OUTPUT_TOKENS",)
GENERATION_TIMEOUT_SECONDS = 30.0
GENERATION_DEADLINE_SECONDS = 60.0
EMBEDDING_TIMEOUT_SECONDS = 15.0
EMBEDDING_DEADLINE_SECONDS = 30.0


def _vertex_configured(config: Mapping[str, str]) -> bool:
    return any(config.get(key) for key in VERTEX_CONFIG_KEYS)


def vertex_settings(config: Mapping[str, str]) -> VertexConfig:
    """Parse the trusted Vertex configuration strictly.

    Raises:
        LiveModeRefused: Missing or invalid configuration.
    """
    from track2.adapters.live.vertex_ai import VertexConfig

    if any(not config.get(key) for key in VERTEX_CONFIG_KEYS):
        raise LiveModeRefused(LiveRefusal.CONFIG_MISSING.value)
    dimension = config["TRACK2_VERTEX_EMBEDDING_DIMENSION"]
    max_output = config.get("TRACK2_VERTEX_MAX_OUTPUT_TOKENS", "2048")
    if not (dimension.isascii() and dimension.isdigit() and len(dimension) <= 5):
        raise LiveModeRefused(LiveRefusal.CONFIG_INVALID.value)
    if not (max_output.isascii() and max_output.isdigit() and len(max_output) <= 6):
        raise LiveModeRefused(LiveRefusal.CONFIG_INVALID.value)
    try:
        return VertexConfig(
            project=config["TRACK2_VERTEX_PROJECT"],
            generation_location=config["TRACK2_VERTEX_LOCATION"],
            generation_model=config["TRACK2_VERTEX_MODEL"],
            embedding_location=config["TRACK2_VERTEX_EMBEDDING_LOCATION"],
            embedding_model=config["TRACK2_VERTEX_EMBEDDING_MODEL"],
            embedding_dimension=int(dimension),
            max_output_tokens=int(max_output),
        )
    except TypeError, ValueError:
        raise LiveModeRefused(LiveRefusal.CONFIG_INVALID.value) from None


@dataclass(frozen=True)
class LiveOrchestrationRuntime:
    """Vertex-backed orchestration, policy, and approvals (S10-C2, mode=live).

    The live model drives Triage, Context, Planning, and the advisory
    Risk/Policy step. The S08 policy stage and approval service are the
    accepted application components, labelled live: decisions come from the
    deterministic engine and rules, approvals only from eligible independent
    humans (synthetic local fixture identities, HD-5). The runtime ends at
    ``APPROVED``: no dispatcher or action adapter is composed (live dispatch
    and its validated inventory are C3 and still refused). Read-only tools
    remain the reviewed fixture MCP server (live MCP is out of S10 scope).
    """

    mode: Mode
    authority: LiveAuthorityRuntime
    security: SecurityRuntime
    store: SqliteWorkflowStore
    service: WorkflowService
    knowledge: KnowledgeService
    index: InMemoryKnowledgeIndex
    ingest: IngestReport
    tools: ToolRuntime
    model: AgentModelPort
    embedder: EmbeddingPort
    orchestrator: Orchestrator
    policy: PolicyStage
    approvals: ApprovalService
    signer: RecordSigner
    decision_policy: DecisionPolicySource
    inventory: OverlayInventory
    scope_policy: OverlayScopePolicy
    participation: ParticipationOverlay

    def close(self) -> None:
        """Release model and tool worker pools."""
        self.orchestrator.close()
        self.tools.harness.close()


class _TenantKnowledgeService(KnowledgeService):
    """Keep a tenant's paid embedding adapter behind its retrieval boundary."""

    def __init__(
        self,
        tenant: str,
        index: InMemoryKnowledgeIndex,
        embedder: EmbeddingPort,
        *,
        clock: Clock,
    ) -> None:
        super().__init__(index, embedder, clock=clock, tokenize=tokens)
        self._tenant = tenant

    def ingest(self, documents: Iterable[object]) -> IngestReport:
        return super().ingest(
            document
            for document in documents
            if not isinstance(document, Mapping)
            or document.get("tenant_id") == self._tenant
        )

    def retrieve(
        self,
        tenant_id: str,
        access_labels: frozenset[str],
        query: str,
        top_k: int = 3,
    ) -> tuple[ScoredChunk, ...]:
        if tenant_id != self._tenant:
            raise RetrievalUnavailable()
        return super().retrieve(tenant_id, access_labels, query, top_k)


def compose_live_orchestration_runtime(
    database: Path,
    *,
    config: Mapping[str, str],
    secrets: SecretsPort,
    clock: Clock,
    opener: Opener | None = None,
    corpus: Path = DEFAULT_CORPUS,
    budgets: Mapping[str, Mapping[str, object]] | None = None,
    tracer: Tracer | None = None,
    meter: Meter | None = None,
    checkpoint: Callable[[str], None] | None = None,
    max_agent_steps: int = MAX_AGENT_STEPS_PER_RUN,
    max_workflow_tokens: int = MAX_TOKENS_PER_WORKFLOW,
    decision_policy: DecisionPolicySource | None = None,
) -> LiveOrchestrationRuntime:
    """Compose the live Vertex AI orchestration runtime, or refuse.

    Order: explicit ``TRACK2_MODE=live``; the full C1 live authority (signed
    record, pinned trust anchor, control store, tenant, stable run ID,
    provider ``vertex_ai`` only); the reviewed Vertex configuration; the
    short-lived access token and the approval MAC key through ``secrets``;
    then live corpus ingestion, where every embedding request is authorized
    and budget-reserved. The S08 policy stage and approval service are then
    composed exactly as in ``compose_policy_runtime`` but labelled live. Any
    failure raises ``LiveModeRefused`` (audited when the control store is
    usable). There is no deterministic substitute on any path.

    Raises:
        LiveModeRefused: With a sanitized reason.
    """
    if config.get("TRACK2_MODE") != Mode.LIVE.value:
        raise LiveModeRefused(LiveRefusal.CONFIG_INVALID.value)
    authority = compose_live_authority(config, clock=clock, tracer=tracer, meter=meter)
    return _compose_live_orchestration(
        database,
        authority,
        ("vertex_ai",),
        config=config,
        secrets=secrets,
        clock=clock,
        opener=opener,
        corpus=corpus,
        budgets=budgets,
        tracer=tracer,
        meter=meter,
        checkpoint=checkpoint,
        max_agent_steps=max_agent_steps,
        max_workflow_tokens=max_workflow_tokens,
        decision_policy=decision_policy,
        inventory=None,
    )


def _compose_live_orchestration(
    database: Path,
    authority: LiveAuthorityRuntime,
    providers: tuple[str, ...],
    *,
    config: Mapping[str, str],
    secrets: SecretsPort,
    clock: Clock,
    opener: Opener | None,
    corpus: Path,
    budgets: Mapping[str, Mapping[str, object]] | None,
    tracer: Tracer | None,
    meter: Meter | None,
    checkpoint: Callable[[str], None] | None,
    max_agent_steps: int,
    max_workflow_tokens: int,
    decision_policy: DecisionPolicySource | None,
    inventory: ResourceInventory | None,
) -> LiveOrchestrationRuntime:
    """Shared live Vertex orchestration composition (C2 behaviour, unchanged).

    ``providers`` is the exact provider set the verified record and server
    configuration must name (``("vertex_ai",)`` for the C2 runtime, both
    providers for the C3 live dispatch runtime). ``inventory`` is the
    validated live inventory for live dispatch, or ``None`` for the accepted
    C2 runtime, which keeps the fixture inventory (it composes no dispatch).
    """
    tenant = authority.settings.tenant_id
    try:
        from track2.adapters.live.gcp_credentials import (
            AccessTokenSource,
            CredentialUnavailable,
        )
        from track2.adapters.live.https_json import HttpsJsonClient
        from track2.adapters.live.vertex_ai import (
            VertexAgentModel,
            VertexConfig,
            VertexEmbedding,
        )

        if authority.settings.providers != providers:
            # A Power Automate runtime is composed only by
            # ``compose_live_dispatch_runtime`` (S10-C3), with both providers.
            raise LiveModeRefused(LiveRefusal.ADAPTERS_UNAVAILABLE.value)
        settings = vertex_settings(config)
        credentials = AccessTokenSource(secrets)
        try:
            credentials.token()
        except CredentialUnavailable as missing:
            raise LiveModeRefused(missing.reason) from None
        signer = RecordSigner(secrets)
        if not signer.available():
            # Decisions and approvals cannot be bound without the MAC key.
            raise LiveModeRefused(LiveRefusal.CONFIG_MISSING.value)
        live_tracer = tracer if tracer is not None else trace.get_tracer("track2.live")
        live_meter = meter if meter is not None else metrics.get_meter("track2.live")
        calls = live_meter.create_counter(
            "track2.live.provider.calls",
            unit="{request}",
            description="Live provider requests by operation and outcome",
        )
        generation_client = HttpsJsonClient(
            VertexConfig.host_for(settings.generation_location),
            timeout_seconds=GENERATION_TIMEOUT_SECONDS,
            deadline_seconds=GENERATION_DEADLINE_SECONDS,
            max_request_bytes=512 * 1024,
            max_response_bytes=1024 * 1024,
            opener=opener,
        )
        embedding_client = HttpsJsonClient(
            VertexConfig.host_for(settings.embedding_location),
            timeout_seconds=EMBEDDING_TIMEOUT_SECONDS,
            deadline_seconds=EMBEDDING_DEADLINE_SECONDS,
            max_request_bytes=256 * 1024,
            max_response_bytes=256 * 1024,
            opener=opener,
        )
        live_authority = authority.authority

        def provider_failure(reason: str) -> None:
            live_authority.audit(
                tenant_id=tenant, event="live_provider_failed", reason=reason
            )

        model = VertexAgentModel(
            settings,
            generation_client,
            credentials,
            authority.gate,
            tracer=live_tracer,
            calls=calls,
            audit=provider_failure,
        )
        embedder = VertexEmbedding(
            settings,
            embedding_client,
            credentials,
            authority.gate,
            tracer=live_tracer,
            calls=calls,
            audit=provider_failure,
        )
        index = InMemoryKnowledgeIndex(cosine)
        knowledge = _TenantKnowledgeService(tenant, index, embedder, clock=clock)
        try:
            report = knowledge.ingest(load_corpus(corpus).documents)
        except LiveAuthorizationInvalid:
            raise
        except Exception:  # noqa: BLE001 - provider faults fail composition closed.
            raise LiveModeRefused("live_provider_failed") from None
    except LiveModeRefused as refused:
        _audit_live_refusal(authority.authority, tenant, refused.reason)
        raise
    except LiveAuthorizationInvalid as refused:
        _audit_live_refusal(authority.authority, tenant, refused.reason)
        raise LiveModeRefused(refused.reason) from None
    store = SqliteWorkflowStore(database)
    service = WorkflowService(store, mode=Mode.LIVE, clock=clock)
    rules = decision_policy if decision_policy is not None else FixtureDecisionPolicy()
    shared_inventory = OverlayInventory(
        inventory if inventory is not None else FixtureResourceInventory()
    )
    scope = OverlayScopePolicy(FixturePolicySource())
    participation = ParticipationOverlay()
    holder: list[ApprovalService] = []
    component_authority = LiveRuntimeAuthority(authority.gate, "vertex_ai")

    def build_approvals(
        authorizer: Authorizer, workflows: WorkflowService
    ) -> ApprovalService:
        approvals = ApprovalService(
            workflows,
            authorizer,
            rules,
            signer,
            tracer=tracer,
            meter=meter,
            mode=Mode.LIVE,
            live_authority=component_authority,
        )
        holder.append(approvals)
        return approvals

    security = compose_security(
        Mode.LIVE,
        clock=clock,
        workflows=service,
        participation=participation,
        workflow_service=service,
        knowledge=knowledge,
        inventory=shared_inventory,
        scope_policy=scope,
        approvals=build_approvals,
        live_authority=component_authority,
    )
    participation.bind(service)
    tools = build_tool_harness(
        FixtureMode.NORMAL, knowledge=knowledge, include_evidence_hashes=True
    )
    orchestrator = Orchestrator(
        service,
        tools.harness,
        model,
        shared_inventory,
        budgets=override_budgets(budgets or {}),
        tracer=tracer,
        meter=meter,
        checkpoint=checkpoint,
        mode=Mode.LIVE,
        max_agent_steps=max_agent_steps,
        max_workflow_tokens=max_workflow_tokens,
        live_authority=component_authority,
    )
    stage = PolicyStage(
        service,
        security.authorizer,
        rules,
        signer,
        orchestrator.advise,
        tracer=tracer,
        meter=meter,
        mode=Mode.LIVE,
        checkpoint=checkpoint,
        live_authority=component_authority,
    )
    authority.authority.audit(
        tenant_id=tenant, event="live_runtime_composed", reason="vertex_ai"
    )
    return LiveOrchestrationRuntime(
        Mode.LIVE,
        authority,
        security,
        store,
        service,
        knowledge,
        index,
        report,
        tools,
        model,
        embedder,
        orchestrator,
        stage,
        holder[0],
        signer,
        rules,
        shared_inventory,
        scope,
        participation,
    )


# --- S10-C3: governed live Power Automate dispatch runtime (ADR-002, H.6) --------
#
# Live dispatch needs every live precondition at once: explicit server-side
# ``TRACK2_MODE=live``; a signed record naming BOTH providers for this tenant
# and run; a validated, signed inventory snapshot (it replaces the fixture
# inventory for planning, policy, approvals, and dispatch target checks);
# the live Vertex orchestration (no fixture model in a live runtime); the
# reviewed, pinned live flow binding table (EMPTY in the shipped code, so
# every live dispatch refuses ``flow_not_allowlisted`` with zero calls); and
# the live HTTPS flow transport, which reserves one durable flow call per
# physical attempt under a hard per-process cap. No simulator is composed and
# live callbacks stay refused (no callback intake is bound).

LIVE_FLOW_TIMEOUT_SECONDS = 20.0


def fake_provider_model(scenarios: Path = S08_SCENARIOS) -> AgentModelPort:
    """The scripted fixture agent model, for FAKE provider endpoints only.

    Used by the S10 deterministic demonstration to answer fake Vertex
    requests in-process. It is never composed into a live runtime.
    """
    return FixtureAgentModel(load_scenarios(scenarios))


def fake_provider_embedder(dimension: int) -> EmbeddingPort:
    """The hashed embedder, for FAKE provider endpoints only (see above)."""
    return HashedEmbedder(dimension)


def mapping_secrets(values: Mapping[str, str]) -> SecretsPort:
    """A secrets port over an explicit server-side mapping (never loads .env)."""
    return EnvironmentSecrets(values)


def with_approval_key(values: Mapping[str, str], key: str) -> dict[str, str]:
    """``values`` plus the approval MAC key under its reviewed secret name."""
    return {**values, APPROVAL_MAC_KEY: key}


@dataclass(frozen=True)
class LiveDispatchRuntime:
    """Live orchestration plus governed live Power Automate dispatch (mode=live).

    ``callbacks`` is always ``None``: live callback intake stays refused, so a
    live dispatch must end on a synchronous acknowledgement.
    """

    orchestration: LiveOrchestrationRuntime
    dispatcher: ApprovedDispatcher
    adapter: PowerAutomateActionAdapter
    transport: HttpsFlowTransport
    allowlist: LiveFlowAllowlist
    callbacks: None = None

    @property
    def mode(self) -> Mode:
        """Always ``Mode.LIVE``."""
        return Mode.LIVE

    @property
    def security(self) -> SecurityRuntime:
        """The S03 security core (API, operations, authorizer)."""
        return self.orchestration.security

    @property
    def service(self) -> WorkflowService:
        """The S04 workflow service."""
        return self.orchestration.service

    def close(self) -> None:
        """Release model and tool worker pools."""
        self.orchestration.close()


def compose_live_dispatch_runtime(
    database: Path,
    *,
    config: Mapping[str, str],
    secrets: SecretsPort,
    clock: Clock,
    opener: Opener | None = None,
    flow_opener: Opener | None = None,
    live_allowlist: LiveFlowAllowlist | None = None,
    flow_call_cap: ProcessCallCap | None = None,
    corpus: Path = DEFAULT_CORPUS,
    budgets: Mapping[str, Mapping[str, object]] | None = None,
    tracer: Tracer | None = None,
    meter: Meter | None = None,
    checkpoint: Callable[[str], None] | None = None,
    token_factory: Callable[[], str] | None = None,
    decision_policy: DecisionPolicySource | None = None,
) -> LiveDispatchRuntime:
    """Compose the governed live dispatch runtime (the live dispatch path), or refuse.

    The deterministic ``compose_dispatch_runtime`` keeps refusing
    ``Mode.LIVE``: it has no server configuration or secrets to verify.

    Args:
        database: Workflow store path.
        config: Server-side configuration only (never request or model data).
        secrets: Server-side secrets port: approval MAC key, Vertex access
            token, and ``PA_FLOW_URL__<alias>`` / ``PA_FLOW_TOKEN__<alias>``
            per reviewed live binding (read per call).
        clock: Trusted clock.
        opener: Vertex HTTPS seam (synthetic verification only).
        flow_opener: Power Automate HTTPS seam (synthetic verification only).
        live_allowlist: Reviewed live binding table; defaults to the shipped,
            EMPTY ``LIVE_FLOW_ALLOWLIST``. A code-level trusted composition
            parameter, never configuration: tests and the deterministic
            demonstration inject synthetic bindings here.
        flow_call_cap: Per-process call allowance (shared default, max 5).
        corpus: RAG corpus ingested with live embeddings.
        budgets: Agent step budget overrides.
        tracer: OpenTelemetry tracer (no exporter is configured).
        meter: OpenTelemetry meter.
        checkpoint: Interruption hook.
        token_factory: Callback token source.
        decision_policy: Policy rule source.

    Raises:
        LiveModeRefused: With a sanitized reason (audited when the control
            store is usable). There is no deterministic substitute.
    """
    from track2.adapters.live.power_automate_http import (
        PROCESS_FLOW_CALLS,
        HttpsFlowTransport,
    )

    if config.get("TRACK2_MODE") != Mode.LIVE.value:
        raise LiveModeRefused(LiveRefusal.CONFIG_INVALID.value)
    authority = compose_live_authority(config, clock=clock, tracer=tracer, meter=meter)
    tenant = authority.settings.tenant_id
    providers = ("power_automate", "vertex_ai")
    try:
        if authority.settings.providers != providers:
            raise LiveModeRefused(LiveRefusal.ADAPTERS_UNAVAILABLE.value)
        if authority.inventory is None:
            raise LiveModeRefused(LiveRefusal.INVENTORY_UNVALIDATED.value)
        if flow_opener is None and (
            live_allowlist is not None or flow_call_cap is not None
        ):
            raise LiveModeRefused(LiveRefusal.CONFIG_INVALID.value)
        flows = live_allowlist if live_allowlist is not None else LiveFlowAllowlist()
        if type(flows) is not LiveFlowAllowlist:
            raise LiveModeRefused(LiveRefusal.CONFIG_INVALID.value)
    except LiveModeRefused as refused:
        _audit_live_refusal(authority.authority, tenant, refused.reason)
        raise
    orchestration = _compose_live_orchestration(
        database,
        authority,
        providers,
        config=config,
        secrets=secrets,
        clock=clock,
        opener=opener,
        corpus=corpus,
        budgets=budgets,
        tracer=tracer,
        meter=meter,
        checkpoint=checkpoint,
        max_agent_steps=MAX_AGENT_STEPS_PER_RUN,
        max_workflow_tokens=MAX_TOKENS_PER_WORKFLOW,
        decision_policy=decision_policy,
        inventory=authority.inventory,
    )
    live_authority = authority.authority

    def provider_failure(reason: str) -> None:
        live_authority.audit(
            tenant_id=tenant, event="live_provider_failed", reason=reason
        )

    live_tracer = tracer if tracer is not None else trace.get_tracer("track2.live")
    live_meter = meter if meter is not None else metrics.get_meter("track2.live")
    try:
        transport = HttpsFlowTransport(
            flows,
            secrets,
            authority.gate,
            opener=flow_opener,
            call_cap=flow_call_cap if flow_call_cap is not None else PROCESS_FLOW_CALLS,
            tracer=live_tracer,
            calls=live_meter.create_counter(
                "track2.live.provider.calls",
                unit="{request}",
                description="Live provider requests by operation and outcome",
            ),
            audit=provider_failure,
        )
    except ValueError:
        orchestration.close()
        _audit_live_refusal(live_authority, tenant, LiveRefusal.CONFIG_INVALID.value)
        raise LiveModeRefused(LiveRefusal.CONFIG_INVALID.value) from None
    service = orchestration.service
    adapter = PowerAutomateActionAdapter(
        transport, secrets, now=service.now, allowlist=flows, mode=Mode.LIVE.value
    )
    authorizer = orchestration.security.authorizer

    def check_target(
        tenant_id: str, target: str, version: int, target_type: str
    ) -> str | None:
        check = authorizer.check_policy_target(
            tenant_id, target, expected_version=version
        )
        if not check.allowed or check.record is None:
            return check.reason.value
        if check.record.resource_type != target_type:
            return "target_action_mismatch"
        return None

    try:
        dispatcher = ApprovedDispatcher(
            service,
            adapter,
            verify_stored=orchestration.approvals.verify_stored,
            check_target=check_target,
            mac=orchestration.signer.mac,
            verify_mac=orchestration.signer.verify,
            allowlist=flows,
            mode=Mode.LIVE,
            sleep=lambda seconds: None,
            checkpoint=checkpoint,
            token_factory=token_factory,
            tracer=tracer,
            meter=meter,
            live_authority=LiveRuntimeAuthority(authority.gate, "power_automate"),
        )
    except ValueError:
        orchestration.close()
        _audit_live_refusal(
            live_authority, tenant, LiveRefusal.ADAPTERS_UNAVAILABLE.value
        )
        raise LiveModeRefused(LiveRefusal.ADAPTERS_UNAVAILABLE.value) from None
    live_authority.audit(
        tenant_id=tenant, event="live_runtime_composed", reason="power_automate"
    )
    return LiveDispatchRuntime(orchestration, dispatcher, adapter, transport, flows)
