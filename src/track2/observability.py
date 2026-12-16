"""S12 observability: span and metric coverage for the untraced seams, redaction,
and structured logs (OBS-01, OBS-02, SEC-07; ADR-010).

Uses the OpenTelemetry **API only**. No SDK, exporter, or provider is created
here: callers inject a tracer and meter (tests and the evidence script use the
dev-only SDK with in-memory exporters), and the no-op providers apply
otherwise. Everything here is behavior-neutral: the wrappers delegate to the
original methods, return their results unchanged, and re-raise their
exceptions unchanged. Telemetry never carries prompts, queries, titles, tool
arguments, URLs, or any free text (the attribute allowlist below).

Historical R-08: S04 intake, S05 retrieval, and S06 tool calls were delivered
without spans. S12 adds them here as composition-time wrappers so the accepted
modules stay untouched. Retrieval is observed where agents use it: the
``knowledge_search`` tool executor.

DETERMINISTIC unless the mode label says otherwise. Not live evidence.
"""

import json
import re
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

from opentelemetry import context as otel_context
from opentelemetry import metrics, trace
from opentelemetry.metrics import Meter
from opentelemetry.trace import Tracer

from track2.tool_harness import ToolCallRefused

S12_ATTRIBUTE_KEYS = frozenset(
    {
        "track2.workflow.id",
        "track2.tenant.id",
        "track2.mode",
        "track2.stage",
        "track2.outcome",
        "track2.reason",
    }
)
"""The only attribute keys S12 spans and metrics may carry (ADR-010)."""

REDACTED = "<redacted>"
MAX_REDACTION_DEPTH = 8
MIN_SECRET_VALUE_LENGTH = 8
VERIFY_OK_STATES = frozenset({"VERIFIED", "VERIFYING"})
COMPENSATION_OK_STATES = frozenset({"COMPENSATED", "COMPENSATING"})
"""Stage outcomes that are not verification failures; any other is counted."""

_SENSITIVE_SUBSTRINGS = (
    "password",
    "passwd",
    "secret",
    "authorization",
    "credential",
    "cookie",
    "bearer",
    "signature",
    "apikey",
    "api_key",
    "api-key",
    "private_key",
    "mac_key",
    "access_key",
    "signing_key",
)
_WORD = re.compile(r"[A-Za-z][a-z0-9]*|[0-9]+")
_VALUE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        REDACTED,
    ),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]{8,}"), "Bearer " + REDACTED),
    (
        re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*"),
        REDACTED,
    ),
    (
        re.compile(
            r"(?i)([?&](?:access_token|token|key|api_key|apikey|sig|signature|"
            r"code|password|secret)=)[^&\s#]+"
        ),
        r"\1" + REDACTED,
    ),
)
_EVENT = re.compile(r"[a-z][a-z0-9_.]{0,63}")


def is_sensitive_key(name: str, extra: frozenset[str] = frozenset()) -> bool:
    """True when a field name designates a secret or a configured sensitive field."""
    lowered = name.lower()
    if lowered in extra:
        return True
    if any(part in lowered for part in _SENSITIVE_SUBSTRINGS):
        return True
    return "token" in (w.lower() for w in _WORD.findall(name))


class Redactor:
    """Fail-closed redaction of secrets and configured sensitive fields (SEC-07).

    Redaction is non-mutating: it returns a new structure. Field names that
    look like secrets, configured sensitive field names, known secret values
    (exact match, as supplied by the server), and secret-shaped substrings
    (bearer tokens, JWTs, PEM private keys, URL query credentials) are
    replaced. Unknown object types and over-deep structures are replaced
    entirely rather than rendered.
    """

    def __init__(
        self,
        *,
        sensitive_fields: Sequence[str] = (),
        secret_values: Sequence[str] = (),
    ) -> None:
        self._fields = frozenset(f.lower() for f in sensitive_fields)
        self._values = tuple(
            sorted(
                {v for v in secret_values if len(v) >= MIN_SECRET_VALUE_LENGTH},
                key=len,
                reverse=True,
            )
        )

    def __repr__(self) -> str:
        return "Redactor(values=<redacted>)"

    def text(self, value: str) -> str:
        """Redact one string."""
        for secret in self._values:
            value = value.replace(secret, REDACTED)
        for pattern, replacement in _VALUE_PATTERNS:
            value = pattern.sub(replacement, value)
        return value

    def value(self, value: object, _depth: int = 0) -> object:
        """Return a redacted copy of a JSON-like value."""
        if _depth > MAX_REDACTION_DEPTH:
            return REDACTED
        if value is None or isinstance(value, bool | int | float):
            return value
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, Mapping):
            out: dict[str, object] = {}
            for key, item in value.items():
                name = key if isinstance(key, str) else str(type(key).__name__)
                if is_sensitive_key(name, self._fields):
                    out[self.text(name)] = REDACTED
                else:
                    out[self.text(name)] = self.value(item, _depth + 1)
            return out
        if isinstance(value, list | tuple | set | frozenset):
            return [self.value(item, _depth + 1) for item in value]
        return REDACTED


# --- structured logs (OBS-02) -------------------------------------------------


class StructuredLog:
    """Deterministic, redacted JSON-lines logger (no global logging state).

    Every record carries the event, level, and mode label, plus the tenant and
    workflow when supplied. Field values pass through the ``Redactor``. A clock
    adds a timestamp only when one is injected (the evaluation and evidence
    paths inject none, so their output is byte-reproducible).
    """

    LEVELS = ("debug", "info", "warning", "error")

    def __init__(
        self,
        sink: Callable[[str], None],
        *,
        mode: str = "deterministic",
        redactor: Redactor | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._sink = sink
        self._mode = mode
        self._redactor = redactor if redactor is not None else Redactor()
        self._clock = clock

    def emit(
        self,
        event: str,
        level: str = "info",
        *,
        tenant: str | None = None,
        workflow: str | None = None,
        **fields: object,
    ) -> str:
        """Write one JSON line and return it.

        Raises:
            ValueError: For an invalid event name or level.
        """
        if not _EVENT.fullmatch(event) or level not in self.LEVELS:
            raise ValueError("Invalid log event or level")
        record: dict[str, object] = {"event": event, "level": level}
        if self._clock is not None:
            record["ts"] = self._clock().astimezone(UTC).isoformat()
        record["mode"] = self._mode
        if tenant is not None:
            record["tenant"] = tenant
        if workflow is not None:
            record["workflow"] = workflow
        safe = self._redactor.value(fields)
        assert isinstance(safe, dict)
        record.update({k: v for k, v in safe.items() if k not in record})
        line = json.dumps(record, sort_keys=True, separators=(",", ":"))
        self._sink(line)
        return line


# --- spans and metrics --------------------------------------------------------


def checked_attributes(values: Mapping[str, str | int]) -> dict[str, str | int]:
    """Return ``values`` only if every key is allowlisted (ADR-010)."""
    if set(values) - S12_ATTRIBUTE_KEYS:
        raise ValueError("Telemetry attribute not allowlisted")
    return dict(values)


class StageRecord:
    """Mutable outcome holder a wrapper fills in before its span ends."""

    def __init__(self, tenant: str | None, workflow: str | None) -> None:
        self.tenant = tenant
        self.workflow = workflow
        self.outcome = "ok"
        self.reason: str | None = None


class Telemetry:
    """Span and metric helper bound to an injected tracer, meter, and mode."""

    def __init__(
        self,
        tracer: Tracer | None = None,
        meter: Meter | None = None,
        *,
        mode: str = "deterministic",
    ) -> None:
        self.tracer = (
            tracer
            if tracer is not None
            else trace.NoOpTracerProvider().get_tracer("track2.observability")
        )
        self.meter = (
            meter
            if meter is not None
            else metrics.NoOpMeterProvider().get_meter("track2.observability")
        )
        self.mode = mode
        self.stage_duration = self.meter.create_histogram(
            "track2.stage.duration", unit="s", description="Stage latency"
        )
        self.errors = self.meter.create_counter(
            "track2.errors", description="Stage failures by stage and reason code"
        )
        self.verification_failures = self.meter.create_counter(
            "track2.verification.failures",
            description="Verification stage outcomes that did not verify",
        )
        self.ledger_steps = self.meter.create_counter(
            "track2.cost.ledger.steps", description="Cost-ledger steps by cost basis"
        )
        self.ledger_tokens = self.meter.create_counter(
            "track2.cost.ledger.tokens", unit="{token}", description="Ledger tokens"
        )

    def _attributes(
        self,
        stage: str,
        tenant: str | None,
        workflow: str | None,
    ) -> dict[str, str | int]:
        values: dict[str, str | int] = {
            "track2.mode": self.mode,
            "track2.stage": stage,
        }
        if tenant is not None:
            values["track2.tenant.id"] = tenant
        if workflow is not None:
            values["track2.workflow.id"] = workflow
        return checked_attributes(values)

    @contextmanager
    def stage(
        self,
        name: str,
        stage: str,
        *,
        tenant: str | None = None,
        workflow: str | None = None,
        governed: tuple[type[BaseException], ...] = (),
    ) -> Iterator[StageRecord]:
        """Run one observed stage inside a span; metrics and outcome are recorded.

        Exceptions in ``governed`` are intentional refusals (outcome ``refused``,
        not counted as errors). Any other exception is an error: outcome
        ``error`` with the exception *type name* as the reason code, never its
        message. The exception is always re-raised unchanged.
        """
        record = StageRecord(tenant, workflow)
        started = time.perf_counter()
        with self.tracer.start_as_current_span(
            name,
            attributes=self._attributes(stage, tenant, workflow),
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            try:
                yield record
            except BaseException as exc:
                if isinstance(exc, governed):
                    record.outcome, record.reason = "refused", _reason_of(exc)
                else:
                    record.outcome, record.reason = "error", type(exc).__name__
                    self.errors.add(
                        1,
                        checked_attributes(
                            {
                                "track2.mode": self.mode,
                                "track2.stage": stage,
                                "track2.reason": record.reason,
                            }
                        ),
                    )
                raise
            finally:
                if record.workflow is not None and workflow is None:
                    span.set_attribute("track2.workflow.id", record.workflow)
                span.set_attribute("track2.outcome", record.outcome)
                if record.reason is not None:
                    span.set_attribute("track2.reason", record.reason)
                self.stage_duration.record(
                    time.perf_counter() - started,
                    checked_attributes(
                        {
                            "track2.mode": self.mode,
                            "track2.stage": stage,
                            "track2.outcome": record.outcome,
                        }
                    ),
                )

    def record_ledger(self, lines: Sequence[Any]) -> None:
        """Count cost-ledger steps and tokens (no tenant or workflow label)."""
        for line in lines:
            self.ledger_steps.add(
                1, {"track2.mode": self.mode, "track2.cost_basis": str(line.basis)}
            )
            self.ledger_tokens.add(
                int(line.input_tokens),
                {"track2.mode": self.mode, "gen_ai.token.type": "input"},
            )
            self.ledger_tokens.add(
                int(line.output_tokens),
                {"track2.mode": self.mode, "gen_ai.token.type": "output"},
            )


def _reason_of(exc: BaseException) -> str:
    reason = getattr(exc, "reason", None)
    value = getattr(reason, "value", reason)
    return value if isinstance(value, str) else type(exc).__name__


# --- composition-time instrumentation of the untraced seams ---------------------

_MARK = "_s12_instrumented"
_PARENTS: dict[int, otel_context.Context] = {}
_PARENTS_LOCK = threading.Lock()


def _patch(target: Any, name: str, replacement: Callable[..., Any]) -> None:
    setattr(target, name, replacement)


def _once(target: Any, kind: str) -> bool:
    marks: set[str] = target.__dict__.setdefault(_MARK, set())
    if kind in marks:
        return False
    marks.add(kind)
    return True


def instrument_intake(service: Any, telemetry: Telemetry) -> None:
    """Span ``intake.submit_signal`` around ``WorkflowService.submit_signal``."""
    if not _once(service, "intake"):
        return
    original = service.submit_signal

    def submit_signal(
        submitter: Any, tenant_id: str, signal: Any, idempotency: Any
    ) -> Any:
        with telemetry.stage(
            "intake.submit_signal", "intake", tenant=tenant_id
        ) as record:
            result = original(submitter, tenant_id, signal, idempotency)
            workflow = result.payload.get("workflow_id")
            record.workflow = workflow if isinstance(workflow, str) else None
            record.outcome = "duplicate" if result.status == 200 else "created"
            return result

    _patch(service, "submit_signal", submit_signal)


def instrument_tool_harness(harness: Any, telemetry: Telemetry) -> None:
    """Spans ``tool.call`` (every harness call) and its executors.

    The ``knowledge_search`` executor is the retrieval path agents use, so it
    appears as ``retrieval.search``; other tools appear as ``tool.execute``.
    The executors run on harness worker threads, so the caller's span context
    is handed over explicitly.
    """
    if not _once(harness, "tools"):
        return
    original = harness._invoke

    def invoke(context: Any, request: Any, session: Any) -> Any:
        with telemetry.stage(
            "tool.call",
            "tool",
            tenant=context.tenant_id,
            workflow=context.workflow_id,
            governed=(ToolCallRefused,),
        ):
            key = id(context)
            with _PARENTS_LOCK:
                _PARENTS[key] = otel_context.get_current()
            try:
                return original(context, request, session)
            finally:
                with _PARENTS_LOCK:
                    _PARENTS.pop(key, None)

    def wrap(executor: Callable[..., Any]) -> Callable[..., Any]:
        def run(spec: Any, arguments: Any, context: Any) -> Any:
            with _PARENTS_LOCK:
                parent = _PARENTS.get(id(context))
            token = otel_context.attach(parent) if parent is not None else None
            try:
                name, stage = (
                    ("retrieval.search", "retrieval")
                    if spec.name == "knowledge_search"
                    else ("tool.execute", "tool")
                )
                with telemetry.stage(
                    name,
                    stage,
                    tenant=context.tenant_id,
                    workflow=context.workflow_id,
                ):
                    return executor(spec, arguments, context)
            finally:
                if token is not None:
                    otel_context.detach(token)

        return run

    harness._executors = {kind: wrap(fn) for kind, fn in harness._executors.items()}
    _patch(harness, "_invoke", invoke)


def _outcome_method(
    target: Any,
    method: str,
    span_name: str,
    stage: str,
    telemetry: Telemetry,
    *,
    ok_states: frozenset[str] | None,
) -> None:
    original = getattr(target, method)

    def run(tenant_id: str, workflow_id: str) -> Any:
        with telemetry.stage(
            span_name, stage, tenant=tenant_id, workflow=workflow_id
        ) as record:
            outcome = original(tenant_id, workflow_id)
            state = outcome.state.value
            record.outcome = state.lower()
            record.reason = outcome.reason
            if ok_states is not None and state not in ok_states:
                telemetry.verification_failures.add(
                    1,
                    checked_attributes(
                        {
                            "track2.mode": telemetry.mode,
                            "track2.stage": stage,
                            "track2.reason": outcome.reason or state.lower(),
                        }
                    ),
                )
            return outcome

    _patch(target, method, run)


def instrument_verification(stage: Any, telemetry: Telemetry) -> None:
    """Spans for the S11 verification and compensation planning calls."""
    if not _once(stage, "verification"):
        return
    _outcome_method(
        stage,
        "verify",
        "verification.verify",
        "verification",
        telemetry,
        ok_states=VERIFY_OK_STATES,
    )
    _outcome_method(
        stage,
        "plan_compensation",
        "verification.plan_compensation",
        "verification",
        telemetry,
        ok_states=None,
    )
    _outcome_method(
        stage,
        "verify_compensation",
        "verification.verify_compensation",
        "verification",
        telemetry,
        ok_states=COMPENSATION_OK_STATES,
    )


def instrument_compensation(dispatcher: Any, telemetry: Telemetry) -> None:
    """Span ``compensation.dispatch`` around the S11 compensation dispatcher."""
    if not _once(dispatcher, "compensation"):
        return
    _outcome_method(
        dispatcher,
        "dispatch",
        "compensation.dispatch",
        "compensation",
        telemetry,
        ok_states=None,
    )


def instrument_lifecycle_runtime(
    runtime: Any,
    tracer: Tracer | None = None,
    meter: Meter | None = None,
    *,
    mode: str = "deterministic",
) -> Telemetry:
    """Instrument intake, tools and retrieval, verification, and compensation.

    ``runtime`` is a ``LifecycleRuntime``. Orchestrator, policy, approval, and
    dispatch spans already exist (S07 to S09) and receive the same tracer when
    it is passed to ``compose_lifecycle_runtime``.
    """
    telemetry = Telemetry(tracer, meter, mode=mode)
    instrument_intake(runtime.service, telemetry)
    instrument_tool_harness(
        runtime.policy_runtime.orchestration.tools.harness, telemetry
    )
    instrument_verification(runtime.verification, telemetry)
    instrument_compensation(runtime.compensation, telemetry)
    return telemetry
