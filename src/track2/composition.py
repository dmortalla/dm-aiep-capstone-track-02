"""The sole runtime adapter selection boundary."""

import secrets as secret_tokens
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from track2.adapters.action_simulator import SimulatedOutcome, SqliteActionSimulator
from track2.adapters.deterministic import EnvironmentSecrets, FixtureModel
from track2.adapters.fixture_lifecycle import DeterministicLifecycleFixture
from track2.adapters.fixture_mcp_server import (
    FIXTURE_SERVER_NAME,
    FIXTURE_SERVER_VERSION,
    FixtureMcpServer,
    FixtureMode,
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
from track2.adapters.sqlite_store import SqliteWorkflowStore
from track2.api import ApiApp
from track2.audit import AuthorizationAuditLog
from track2.authorization import Authorizer
from track2.contracts import Mode
from track2.dispatch import Checkpoint, DispatchCoordinator, RetryPolicy
from track2.identity import Clock, DeploymentProfile, IdentityVerifier, ProfileError
from track2.mcp_client import McpClient, McpError, ServerPin, catalog_fingerprint
from track2.operations import DecisionSink, SecureOperations
from track2.ports import (
    ModelPort,
    RoleDirectory,
    SecretsPort,
    WorkflowParticipationSource,
    WorkflowReader,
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
        inventory=FixtureResourceInventory(),
        policy=FixturePolicySource(),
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
