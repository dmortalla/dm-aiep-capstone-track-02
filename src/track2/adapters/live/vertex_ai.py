"""Vertex AI live adapters: generation (``AgentModelPort``) and embeddings
(``EmbeddingPort``). S10-C2, ADR-001, ADR-009.

Contract basis (official Google Cloud documentation retrieved 2026-12-01,
cited in the Step 135 Builder report): REST ``v1``;
``POST https://{host}/v1/projects/{project}/locations/{location}/publishers/
google/models/{model}:generateContent`` with ``contents``,
``systemInstruction``, and ``generationConfig.maxOutputTokens``; the response
has ``candidates[].content.parts[].text``, ``candidates[].finishReason``,
``promptFeedback.blockReason``, ``usageMetadata`` (``promptTokenCount``,
``candidatesTokenCount``, ``thoughtsTokenCount``, ...) and ``responseId``.
Embeddings use ``:predict`` with ``instances[].content``, ``task_type``,
``parameters.autoTruncate`` and ``parameters.outputDimensionality``, returning
``predictions[].embeddings.values`` and ``statistics.token_count`` /
``truncated``. Regional host ``{location}-aiplatform.googleapis.com``; global
host ``aiplatform.googleapis.com`` with location ``global``.

Every physical request is preceded by the C1 ``LiveGate.reserve``, which
re-verifies the signed live authorization (tenant, provider, validity,
revocation, rollback) and durably reserves budget for the stable run and
tenant. There is no retry loop here: the orchestrator's single bounded retry
calls ``complete`` again, which takes a fresh reservation. No tools, function
calling, or provider-side actions are ever requested. Provider output is
untrusted and validated strictly; the S07 agent parsers still decide.

Conservative token reservation (an assumption, stated plainly): the input
reservation is the UTF-8 byte length of all request text plus a fixed margin.
It relies on the tokenizer emitting at least one byte of text per token (no
official tokenizer bound is published); it is backed by a post-call check.
The output reservation is the full ``maxOutputTokens``, and reported
candidate plus thinking tokens must fit inside it. Any reported usage above
the reservation is recorded as overage, latches this adapter closed for the
process, and fails the call (no refund exists; an administrator revocation is
the durable remedy).
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager, suppress
from dataclasses import dataclass
from threading import Lock

from track2.adapters.live.gcp_credentials import (
    AccessTokenSource,
    CredentialUnavailable,
)
from track2.adapters.live.https_json import (
    HttpsJsonClient,
    JsonResponse,
    TransportError,
)
from track2.live_authorization import CounterLike, LiveGate, SpanLike, TracerLike
from track2.ports import (
    BudgetUsage,
    LiveAuthorizationInvalid,
    ModelReply,
    ModelRequest,
    ModelTimeout,
    ModelUnavailable,
    Reservation,
)

PROVIDER = "vertex_ai"

GENERATION_MODELS = frozenset(
    {
        "gemini-3.5-flash",
        "gemini-3.5-flash-lite",
        "gemini-3.1-flash-lite",
        "gemini-3.8-flash",
    }
)
"""Reviewed GA generation models (documented GA, retirement on or after
2027-05-07 at retrieval). Preview models and models past retirement are
excluded; changing this set is a reviewed code change."""

EMBEDDING_MODELS: Mapping[str, int] = {
    "gemini-embedding-001": 3072,
    "text-embedding-005": 768,
    "text-multilingual-embedding-002": 768,
}
"""Reviewed GA embedding models and their documented maximum dimension."""

STOP_REASONS = frozenset({"STOP", "FINISH_REASON_STOP"})
"""The reference and inference pages spell the stop reason differently."""

_RESPONSE_FIELDS = frozenset(
    {
        "candidates",
        "modelVersion",
        "createTime",
        "responseId",
        "promptFeedback",
        "usageMetadata",
    }
)
_CANDIDATE_FIELDS = frozenset(
    {
        "index",
        "content",
        "avgLogprobs",
        "logprobsResult",
        "finishReason",
        "safetyRatings",
        "citationMetadata",
        "groundingMetadata",
        "urlContextMetadata",
        "finishMessage",
    }
)
_USAGE_INT_FIELDS = frozenset(
    {
        "promptTokenCount",
        "candidatesTokenCount",
        "totalTokenCount",
        "toolUsePromptTokenCount",
        "thoughtsTokenCount",
        "cachedContentTokenCount",
    }
)
_USAGE_FIELDS = _USAGE_INT_FIELDS | {
    "promptTokensDetails",
    "cacheTokensDetails",
    "candidatesTokensDetails",
    "toolUsePromptTokensDetails",
    "trafficType",
}
_EMBED_RESPONSE_FIELDS = frozenset(
    {
        "predictions",
        "metadata",
        "deployedModelId",
        "model",
        "modelDisplayName",
        "modelVersionId",
    }
)
_RETRYABLE = frozenset({408, 429, 500, 502, 503, 504})
_PROJECT = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
_REGION = re.compile(r"[a-z]+-[a-z]+[0-9]{1,2}")
_REFERENCE = re.compile(r"[A-Za-z0-9_-]{1,128}")
MAX_COUNT = 2**31


class VertexProviderError(Exception):
    """A sanitized, non-retryable provider failure (escalates, never falls back)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class VertexConfig:
    """Trusted server-side Vertex configuration (no secrets)."""

    project: str
    generation_location: str
    generation_model: str
    embedding_location: str
    embedding_model: str
    embedding_dimension: int
    max_output_tokens: int = 2048
    max_input_bytes: int = 120_000
    input_margin_tokens: int = 256

    def __post_init__(self) -> None:
        if not _PROJECT.fullmatch(self.project):
            raise ValueError("invalid project")
        if self.generation_location != "global" and not _REGION.fullmatch(
            self.generation_location
        ):
            raise ValueError("invalid generation location")
        if not _REGION.fullmatch(self.embedding_location):
            raise ValueError("invalid embedding location")
        if self.generation_model not in GENERATION_MODELS:
            raise ValueError("generation model not reviewed")
        maximum = EMBEDDING_MODELS.get(self.embedding_model)
        if maximum is None:
            raise ValueError("embedding model not reviewed")
        for value, low, high in (
            (self.embedding_dimension, 16, maximum),
            (self.max_output_tokens, 1, 32_768),
            (self.max_input_bytes, 1, 1_000_000),
            (self.input_margin_tokens, 16, 4096),
        ):
            if type(value) is not int or not low <= value <= high:
                raise ValueError("invalid bound")

    @staticmethod
    def host_for(location: str) -> str:
        """Documented host for a location (global or regional)."""
        if location == "global":
            return "aiplatform.googleapis.com"
        return f"{location}-aiplatform.googleapis.com"

    def path(self, location: str, model: str, method: str) -> str:
        """Publisher-model resource path for ``method``."""
        return (
            f"/v1/projects/{self.project}/locations/{location}"
            f"/publishers/google/models/{model}:{method}"
        )


class _NoSpan:
    def set_attribute(self, key: str, value: str | int | bool) -> object:
        return None


class _NoTracer:
    @contextmanager
    def _span(self) -> Iterator[SpanLike]:
        yield _NoSpan()

    def start_as_current_span(
        self,
        name: str,
        *,
        record_exception: bool = True,
        set_status_on_exception: bool = True,
    ) -> AbstractContextManager[SpanLike]:
        return self._span()


class _NoCounter:
    def add(self, amount: int, attributes: Mapping[str, str] | None = None) -> None:
        return None


def _count(value: object) -> int:
    if type(value) is not int or not 0 <= value < MAX_COUNT:
        raise VertexProviderError("provider_response_invalid")
    return value


def _utf8(text: str) -> int:
    if not isinstance(text, str):
        raise VertexProviderError("request_input_invalid")
    try:
        return len(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise VertexProviderError("request_input_invalid") from None


class _Base:
    def __init__(
        self,
        config: VertexConfig,
        client: HttpsJsonClient,
        credentials: AccessTokenSource,
        gate: LiveGate,
        *,
        tracer: TracerLike | None,
        calls: CounterLike | None,
        audit: Callable[[str], None] | None = None,
    ) -> None:
        self._config = config
        self._client = client
        self._credentials = credentials
        self._gate = gate
        self._tracer: TracerLike = tracer if tracer is not None else _NoTracer()
        self._calls: CounterLike = calls if calls is not None else _NoCounter()
        self._tripped = False
        self._audit = audit
        self._lock = Lock()
        self.provider_references: list[str] = []

    def __repr__(self) -> str:
        return f"{type(self).__name__}(<live vertex_ai>)"

    def _check_open(self) -> None:
        with self._lock:
            if self._tripped:
                raise VertexProviderError("live_usage_integrity_failure")

    def _trip(self) -> None:
        with self._lock:
            self._tripped = True

    def _send(
        self, path: str, body: Mapping[str, object], token: str, *, retryable: bool
    ) -> object:
        try:
            response: JsonResponse = self._client.post(path, body, bearer=token)
        except TransportError as error:
            if error.kind == "timeout" and retryable:
                raise ModelTimeout() from None
            if error.kind == "connection" and retryable:
                raise ModelUnavailable() from None
            raise VertexProviderError(f"provider_transport_{error.kind}") from None
        if response.status in (401, 403):
            self._credentials.mark_rejected()
            raise VertexProviderError("live_credential_rejected")
        if response.status in _RETRYABLE and retryable:
            raise ModelUnavailable()
        if not 200 <= response.status < 300:
            raise VertexProviderError("provider_rejected")
        return response.body

    def _record(self, span: SpanLike, kind: str, outcome: str, reason: str) -> None:
        if outcome in {"failed", "transient"} and self._audit is not None:
            try:
                self._audit(reason)  # typed, sanitized live-control audit
            except Exception:  # noqa: BLE001, S110 - the failure stands regardless.
                pass
        span.set_attribute("track2.outcome", outcome)
        span.set_attribute("track2.reason", reason)
        self._calls.add(
            1,
            {
                "track2.mode": "live",
                "track2.provider": PROVIDER,
                "track2.operation": kind,
                "track2.outcome": outcome,
            },
        )

    def _over(self, reservation: Reservation, extra: BudgetUsage) -> None:
        """Record usage above the reservation, latch closed, and fail."""
        self._trip()
        try:
            self._gate.record_overage(reservation, extra)
        except LiveAuthorizationInvalid:
            pass  # The latch and the refusal stand even if accounting failed.
        raise VertexProviderError("live_usage_exceeded_reservation")

    def _keep_reference(self, value: object) -> None:
        if isinstance(value, str) and _REFERENCE.fullmatch(value):
            with self._lock:
                self.provider_references = (self.provider_references + [value])[-32:]


class VertexAgentModel(_Base):
    """``AgentModelPort`` over Vertex AI ``generateContent``."""

    @property
    def model_label(self) -> str:
        """Provenance label (provider and reviewed model ID)."""
        return f"vertex-ai:{self._config.generation_model}"

    def complete(self, request: ModelRequest) -> ModelReply:
        """One authorized, budget-reserved generation request."""
        with self._tracer.start_as_current_span(
            "vertex.generate", record_exception=False, set_status_on_exception=False
        ) as span:
            span.set_attribute("track2.mode", "live")
            span.set_attribute("track2.provider", PROVIDER)
            try:
                reply = self._complete(request)
            except ModelUnavailable:
                self._record(span, "generate", "transient", "provider_unavailable")
                raise
            except ModelTimeout:
                self._record(span, "generate", "failed", "provider_transport_timeout")
                raise
            except LiveAuthorizationInvalid as refused:
                self._record(span, "generate", "refused", refused.reason)
                raise
            except VertexProviderError as failed:
                self._record(span, "generate", "failed", failed.reason)
                raise
            except CredentialUnavailable as missing:
                self._record(span, "generate", "failed", missing.reason)
                raise VertexProviderError(missing.reason) from None
            span.set_attribute("gen_ai.usage.input_tokens", reply.input_tokens)
            span.set_attribute("gen_ai.usage.output_tokens", reply.output_tokens)
            self._record(span, "generate", "ok", "ok")
            return reply

    def _complete(self, request: ModelRequest) -> ModelReply:
        self._check_open()
        if request.tenant_id != self._gate.tenant_id:
            raise LiveAuthorizationInvalid("live_authorization_wrong_tenant")
        max_out = request.max_output_tokens
        if (
            type(max_out) is not int
            or not 1 <= max_out <= self._config.max_output_tokens
        ):
            raise VertexProviderError("request_output_bound_invalid")
        text_bytes = _utf8(request.trusted_instructions) + _utf8(
            request.untrusted_input
        )
        if text_bytes > self._config.max_input_bytes:
            raise VertexProviderError("request_input_too_large")
        input_bound = text_bytes + self._config.input_margin_tokens
        token = self._credentials.token()  # fails closed before any reservation
        reservation = self._gate.reserve(
            PROVIDER,
            BudgetUsage(model_calls=1, input_tokens=input_bound, output_tokens=max_out),
        )
        body = {
            "contents": [
                {"role": "user", "parts": [{"text": request.untrusted_input}]}
            ],
            "systemInstruction": {"parts": [{"text": request.trusted_instructions}]},
            "generationConfig": {
                "maxOutputTokens": max_out,
                "responseMimeType": "application/json",
            },
        }
        path = self._config.path(
            self._config.generation_location,
            self._config.generation_model,
            "generateContent",
        )
        raw = self._send(path, body, token, retryable=True)
        usage = None
        with suppress(VertexProviderError):
            usage = _generation_usage(raw)
        if usage is not None and (usage[0] > input_bound or usage[1] > max_out):
            prompt, output = usage
            self._over(
                reservation,
                BudgetUsage(
                    input_tokens=max(0, prompt - input_bound),
                    output_tokens=max(0, output - max_out),
                ),
            )
        text, prompt, output = parse_generation(raw)
        if isinstance(raw, dict):
            self._keep_reference(raw.get("responseId"))
        return ModelReply(text=text, input_tokens=prompt, output_tokens=output)


def parse_generation(raw: object) -> tuple[str, int, int]:
    """Strictly validate a ``GenerateContentResponse``.

    Returns:
        (text, prompt tokens, candidate plus thinking tokens).

    Raises:
        VertexProviderError: Blocked, truncated, ambiguous, or malformed.
    """
    invalid = VertexProviderError("provider_response_invalid")
    if not isinstance(raw, dict) or not set(raw) <= _RESPONSE_FIELDS:
        raise invalid
    feedback = raw.get("promptFeedback")
    if feedback is not None:
        if not isinstance(feedback, dict):
            raise invalid
        if feedback.get("blockReason") not in (None, "BLOCKED_REASON_UNSPECIFIED"):
            raise VertexProviderError("provider_blocked")
    candidates = raw.get("candidates")
    if not isinstance(candidates, list) or len(candidates) != 1:
        raise invalid
    candidate = candidates[0]
    if not isinstance(candidate, dict) or not set(candidate) <= _CANDIDATE_FIELDS:
        raise invalid
    reason = candidate.get("finishReason")
    if not isinstance(reason, str) or reason not in STOP_REASONS:
        raise VertexProviderError(
            "provider_truncated"
            if reason in ("MAX_TOKENS", "FINISH_REASON_MAX_TOKENS")
            else "provider_blocked"
        )
    ratings = candidate.get("safetyRatings", [])
    if not isinstance(ratings, list) or any(
        not isinstance(r, dict) or r.get("blocked", False) is not False for r in ratings
    ):
        raise VertexProviderError("provider_blocked")
    content = candidate.get("content")
    if not isinstance(content, dict) or not set(content) <= {"role", "parts"}:
        raise invalid
    if content.get("role", "model") != "model":
        raise invalid
    parts = content.get("parts")
    if not isinstance(parts, list) or not parts:
        raise invalid
    texts: list[str] = []
    for part in parts:
        if not isinstance(part, dict):
            raise invalid
        if (
            part.get("thought") is True
            and set(part) <= {"text", "thought", "thoughtSignature"}
            and isinstance(part.get("text", ""), str)
            and isinstance(part.get("thoughtSignature", ""), str)
        ):
            continue  # model reasoning is never returned to the application
        if set(part) != {"text"} or not isinstance(part["text"], str):
            raise invalid  # function calls, files, or unknown parts are refused
        texts.append(part["text"])
    text = "".join(texts)
    if not text.strip():
        raise invalid
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise invalid from None
    prompt, output = _generation_usage(raw)
    return text, prompt, output


def _generation_usage(raw: object) -> tuple[int, int]:
    invalid = VertexProviderError("provider_response_invalid")
    if not isinstance(raw, dict):
        raise invalid
    usage = raw.get("usageMetadata")
    if not isinstance(usage, dict) or not set(usage) <= _USAGE_FIELDS:
        raise invalid
    if "promptTokenCount" not in usage or "candidatesTokenCount" not in usage:
        raise invalid
    counts = {name: _count(usage[name]) for name in _USAGE_INT_FIELDS if name in usage}
    if counts.get("toolUsePromptTokenCount", 0):
        raise invalid  # no tools are ever offered
    prompt = counts["promptTokenCount"]
    output = counts["candidatesTokenCount"] + counts.get("thoughtsTokenCount", 0)
    total = counts.get("totalTokenCount")
    if total is not None and total < prompt + output:
        raise invalid
    return prompt, max(output, total - prompt) if total is not None else output


class VertexEmbedding(_Base):
    """``EmbeddingPort`` over Vertex AI ``predict`` (one text per request)."""

    @property
    def dimension(self) -> int:
        """Fixed configured output dimension."""
        return self._config.embedding_dimension

    def embed(self, text: str) -> tuple[float, ...]:
        """One authorized, budget-reserved embedding request.

        Any failure raises; the S05 retrieval path turns query-time faults
        into ``RetrievalUnavailable`` and ingest-time faults fail composition.
        """
        with self._tracer.start_as_current_span(
            "vertex.embed", record_exception=False, set_status_on_exception=False
        ) as span:
            span.set_attribute("track2.mode", "live")
            span.set_attribute("track2.provider", PROVIDER)
            try:
                vector = self._embed(text)
            except LiveAuthorizationInvalid as refused:
                self._record(span, "embed", "refused", refused.reason)
                raise
            except VertexProviderError as failed:
                self._record(span, "embed", "failed", failed.reason)
                raise
            except CredentialUnavailable as missing:
                self._record(span, "embed", "failed", missing.reason)
                raise VertexProviderError(missing.reason) from None
            self._record(span, "embed", "ok", "ok")
            return vector

    def _embed(self, text: str) -> tuple[float, ...]:
        self._check_open()
        if not isinstance(text, str) or not text:
            raise VertexProviderError("request_input_invalid")
        text_bytes = _utf8(text)
        if text_bytes > self._config.max_input_bytes:
            raise VertexProviderError("request_input_too_large")
        input_bound = text_bytes + self._config.input_margin_tokens
        token = self._credentials.token()
        reservation = self._gate.reserve(
            PROVIDER, BudgetUsage(embedding_calls=1, input_tokens=input_bound)
        )
        body = {
            "instances": [{"content": text, "task_type": "SEMANTIC_SIMILARITY"}],
            "parameters": {
                "autoTruncate": False,
                "outputDimensionality": self._config.embedding_dimension,
            },
        }
        path = self._config.path(
            self._config.embedding_location, self._config.embedding_model, "predict"
        )
        raw = self._send(path, body, token, retryable=False)
        vector, used = parse_embedding(raw, self._config.embedding_dimension)
        if used > input_bound:
            self._over(reservation, BudgetUsage(input_tokens=used - input_bound))
        return vector


def parse_embedding(raw: object, dimension: int) -> tuple[tuple[float, ...], int]:
    """Strictly validate a ``predict`` embedding response.

    Returns:
        (vector of exactly ``dimension`` finite floats, reported token count).
    """
    invalid = VertexProviderError("provider_response_invalid")
    if not isinstance(raw, dict) or not set(raw) <= _EMBED_RESPONSE_FIELDS:
        raise invalid
    predictions = raw.get("predictions")
    if not isinstance(predictions, list) or len(predictions) != 1:
        raise invalid
    prediction = predictions[0]
    if not isinstance(prediction, dict) or set(prediction) != {"embeddings"}:
        raise invalid
    embeddings = prediction["embeddings"]
    if not isinstance(embeddings, dict) or not set(embeddings) <= {
        "values",
        "statistics",
    }:
        raise invalid
    values = embeddings.get("values")
    if not isinstance(values, list) or len(values) != dimension:
        raise VertexProviderError("provider_embedding_dimension_invalid")
    vector: list[float] = []
    for value in values:
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise VertexProviderError("provider_embedding_value_invalid")
        try:
            number = float(value)
        except OverflowError:
            raise VertexProviderError("provider_embedding_value_invalid") from None
        if not math.isfinite(number):
            raise VertexProviderError("provider_embedding_value_invalid")
        vector.append(number)
    if not any(vector):
        raise VertexProviderError("provider_embedding_value_invalid")
    statistics = embeddings.get("statistics")
    if not isinstance(statistics, dict) or not set(statistics) <= {
        "token_count",
        "truncated",
    }:
        raise invalid
    if statistics.get("truncated") is not False:
        raise VertexProviderError("provider_embedding_truncated")
    count = statistics.get("token_count")
    if isinstance(count, bool) or not isinstance(count, int | float):
        raise invalid
    if not 0 <= count < MAX_COUNT or count != int(count):
        raise invalid
    return tuple(vector), int(count)


def reviewed_models() -> Sequence[str]:
    """Reviewed generation and embedding model IDs (for documentation tests)."""
    return sorted(GENERATION_MODELS | set(EMBEDDING_MODELS))
