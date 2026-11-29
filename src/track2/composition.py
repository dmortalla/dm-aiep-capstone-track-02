"""The sole runtime adapter selection boundary."""

import json
import secrets as secret_tokens
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path

from opentelemetry.metrics import Meter
from opentelemetry.trace import Tracer

from track2.action_dispatch import ApprovedDispatcher, CallbackIntake
from track2.adapters.action_simulator import SimulatedOutcome, SqliteActionSimulator
from track2.adapters.deterministic import EnvironmentSecrets, FixtureModel
from track2.adapters.fixture_lifecycle import DeterministicLifecycleFixture
from track2.adapters.fixture_mcp_server import (
    FIXTURE_SERVER_NAME,
    FIXTURE_SERVER_VERSION,
    FixtureMcpServer,
    FixtureMode,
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
from track2.adapters.sqlite_store import SqliteWorkflowStore
from track2.agents.base import override_budgets
from track2.api import ApiApp
from track2.approvals import ApprovalService
from track2.audit import AuthorizationAuditLog
from track2.authorization import Authorizer, PolicySource
from track2.contracts import Mode
from track2.dispatch import Checkpoint, DispatchCoordinator, RetryPolicy
from track2.identity import Clock, DeploymentProfile, IdentityVerifier, ProfileError
from track2.mcp_client import McpClient, McpError, ServerPin, catalog_fingerprint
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
    ModelPort,
    ResourceInventory,
    RoleDirectory,
    SecretsPort,
    WorkflowParticipationSource,
    WorkflowReader,
)
from track2.power_automate import (
    FLOW_ALLOWLIST,
    SIMULATED_FLOW_TOKEN,
    FlowAllowlist,
    PowerAutomateActionAdapter,
)
from track2.rag import DEFAULT_CORPUS, IngestReport, KnowledgeService, load_corpus
from track2.tool_harness import (
    ToolAuditLog,
    ToolHarness,
    ToolInvocationContext,
    ToolKind,
    ToolRegistry,
    ToolSpec,
    ToolUnavailable,
)
from track2.workflow import RetentionPolicy, WorkflowService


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
    if mode is not Mode.DETERMINISTIC:
        raise ValueError("Live mode is not implemented")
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
    """
    token = credential if credential is not None else secret_tokens.token_urlsafe(24)
    server = FixtureMcpServer(
        FixtureMode(mode), credential=token, delay_seconds=delay_seconds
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
) -> DispatchRuntime:
    """Wire the deterministic S09 dispatch runtime over the S08 runtime.

    DETERMINISTIC — SIMULATED POWER AUTOMATE — NOT A LIVE PROVIDER. The
    action adapter is the shared Power Automate adapter over the simulated
    flow transport (its own durable ledger). No live transport exists in S09
    (owner decision B2: S10); live mode is refused. The approval MAC key and
    the simulated flow token come only from ``secrets`` (a fresh synthetic
    port by default). The dispatcher re-verifies S08 decisions and approvals
    through ``ApprovalService.verify_stored``, re-checks targets through the
    S03 authorizer, and signs its authorization record with the S08 signer.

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
    )
    flows = allowlist if allowlist is not None else FlowAllowlist()
    configured = port.get(SIMULATED_FLOW_TOKEN)
    expected = (
        {binding.flow_id: configured for binding in FLOW_ALLOWLIST.values()}
        if isinstance(configured, str)
        else {}
    )
    transport = SimulatedFlowTransport(ledger, expected, faults)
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
    )
    callbacks = CallbackIntake(service, mode=mode, tracer=tracer, meter=meter)
    policy_runtime.security.operations.bind_dispatch_status(callbacks.report)
    return DispatchRuntime(
        policy_runtime, dispatcher, callbacks, adapter, transport, port
    )
