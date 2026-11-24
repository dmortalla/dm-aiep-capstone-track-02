"""S05 deterministic RAG demonstration (no keys, no network, no live model).

Run from the repository root:

    python -m track2.rag_demo

A payments incident arrives through the S04 intake API. An operator then asks
the S05 API for grounded context for that workflow. The demonstration shows
provenance and citations, abstention, filter-before-rank tenant and access
isolation (observed from the scoring function itself), containment of a
malicious runbook, and retrieval metrics on a versioned labeled set.

DETERMINISTIC: hashed lexical embeddings, an in-process index, and fixture
identities. These results are not live-embedding quality (S10).
"""

import io
import json
from pathlib import Path
from tempfile import mkdtemp

from track2.composition import (
    KnowledgeBase,
    WorkflowRuntime,
    build_knowledge_base,
    compose_workflow_runtime,
)
from track2.rag_eval import evaluate, load_evaluation_set

Vector = tuple[float, ...]


class _ScoringRecorder:
    """Records every chunk vector the index scores (filter-before-rank proof)."""

    def __init__(self) -> None:
        self.scored: list[Vector] = []

    def __call__(self, query: Vector, chunk: Vector) -> float:
        self.scored.append(chunk)
        return float(sum(a * b for a, b in zip(query, chunk, strict=True)))


class _Demo:
    def __init__(self, workdir: Path) -> None:
        self.recorder = _ScoringRecorder()
        self.kb: KnowledgeBase = build_knowledge_base(similarity=self.recorder)
        self.runtime: WorkflowRuntime = compose_workflow_runtime(
            workdir / "workflows.sqlite3",
            workdir / "simulator-ledger.sqlite3",
            knowledge=self.kb.service,
        )
        self.checks: list[dict[str, object]] = []

    def api(
        self,
        method: str,
        path: str,
        handle: str | None,
        body: dict[str, object] | None = None,
        key: str | None = None,
    ) -> tuple[int, dict[str, object]]:
        data = b"" if body is None else json.dumps(body).encode("utf-8")
        environ: dict[str, object] = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "QUERY_STRING": "",
            "CONTENT_LENGTH": str(len(data)) if data else "",
            "CONTENT_TYPE": "application/json" if data else "",
            "wsgi.input": io.BytesIO(data),
        }
        if handle is not None:
            environ["HTTP_AUTHORIZATION"] = "Bearer local-fixture." + handle
        if key is not None:
            environ["HTTP_IDEMPOTENCY_KEY"] = key
        status: list[int] = []

        def start(
            line: str, headers: list[tuple[str, str]], exc: object = None
        ) -> None:
            status.append(int(line.split(" ", 1)[0]))

        app = self.runtime.security.api
        payload: dict[str, object] = json.loads(b"".join(app(environ, start)))  # type: ignore[arg-type]
        payload.pop("mode", None)
        return status[0], payload

    def context(self, handle: str, **body: object) -> tuple[int, dict[str, object]]:
        status, payload = self.api("POST", "/v1/knowledge/context", handle, dict(body))
        context = payload.get("context", {})
        assert isinstance(context, dict)
        return status, context if status == 200 else payload

    def foreign_vectors(self, tenant: str) -> set[Vector]:
        vectors = set()
        for chunk_id in self.kb.index.chunk_ids(tenant):
            chunk = self.kb.index.get(tenant, chunk_id)
            assert chunk is not None
            vectors.add(self.kb.embedder.embed(f"{chunk.title}\n{chunk.text}"))
        return vectors

    def check(self, name: str, passed: bool, detail: object = None) -> None:
        self.checks.append({"check": name, "passed": passed, "detail": detail})
        suffix = f": {detail}" if detail is not None else ""
        print(f"  [{'PASS' if passed else 'FAIL'}] {name}{suffix}")


def _evidence_lines(context: dict[str, object]) -> list[str]:
    lines = []
    evidence = context.get("evidence", [])
    assert isinstance(evidence, list)
    for item in evidence:
        lines.append(
            f"   {item['citation']} {item['source_uri']} v{item['document_version']} "
            f"label={item['access_label']} score={item['score']} "
            f"hash={str(item['content_hash'])[:12]} ingested={item['ingested_at']}"
        )
    claims = context.get("claims", [])
    assert isinstance(claims, list)
    for claim in claims:
        lines.append(f'   claim: "{claim["text"]}" cites {claim["citations"]}')
    return lines


def _sources(context: dict[str, object]) -> list[str]:
    evidence = context.get("evidence", [])
    assert isinstance(evidence, list)
    return [str(item["source_uri"]) for item in evidence]


def run(output: Path, workdir: Path) -> bool:
    """Run the S05 demonstration, write results, and return overall success."""
    workdir.mkdir(parents=True, exist_ok=True)
    demo = _Demo(workdir)
    kb = demo.kb
    print(
        "S05 RAG demonstration  mode=DETERMINISTIC (hashed embeddings, in-process index)"
    )

    print("\n== 1. Ingest the versioned corpus")
    print(
        f"  corpus {kb.dataset_version}: {len(kb.report.accepted)} documents, "
        f"{sum(a[3] for a in kb.report.accepted)} chunks, rejected={list(kb.report.rejected)}"
    )
    for tenant in ("tenant-a", "tenant-b"):
        print(f"  {tenant}: {kb.index.documents(tenant)}")
    demo.check(
        "corpus ingested with no rejections",
        not kb.report.rejected and len(kb.report.accepted) == 9,
    )

    print("\n== 2. Incident arrives through the S04 intake API")
    incident: dict[str, object] = {
        "kind": "incident",
        "source": "pagerduty-fixture",
        "source_event_id": "INC-3301",
        "title": "Payments API returning HTTP 503 errors",
        "severity": "high",
        "service": "svc-a-web",
    }
    status, created = demo.api(
        "POST", "/v1/signals", "svc-signal-a", incident, "intake-key-3301"
    )
    workflow_id = str(created.get("workflow_id"))
    print(
        f"  {status} workflow {workflow_id} tenant={created.get('tenant_id')} state={created.get('state')}"
    )
    demo.check("incident workflow created", status == 201)

    print(
        "\n== 3. Grounded context for the workflow (POST /v1/knowledge/context as operator alice)"
    )
    demo.recorder.scored.clear()
    status, context = demo.context("alice", workflow_id=workflow_id)
    for line in _evidence_lines(context):
        print(line)
    sources = _sources(context)
    demo.check(
        "relevant runbook retrieved first with full provenance",
        status == 200
        and not context["abstained"]
        and sources[:1] == ["kb://runbooks/payments-api-503"],
    )
    claims = context["claims"]
    evidence = context["evidence"]
    assert isinstance(claims, list) and isinstance(evidence, list)
    resolved = all(
        any(
            item["chunk_id"] == cid and claim["text"] in str(item["excerpt"])
            for item in evidence
        )
        and kb.index.get("tenant-a", cid) is not None
        for claim in claims
        for cid in claim["citations"]
    )
    demo.check(
        "every claim cites a retrieved, resolvable tenant-a chunk",
        resolved and bool(claims),
    )

    print(
        "\n== 4. Filter before rank: tenant-b's payments runbook would otherwise rank first"
    )
    query = "incident svc-a-web Payments API returning HTTP 503 errors"
    query_vector = kb.embedder.embed(query)
    foreign = demo.foreign_vectors("tenant-b")
    foreign_best = max(
        sum(a * b for a, b in zip(query_vector, v, strict=True)) for v in foreign
    )
    authorized_best = float(str(evidence[0]["score"]))
    print(
        f"  diagnostic (outside the request path): best tenant-b score {foreign_best:.3f} "
        f"vs best tenant-a score {authorized_best:.3f}"
    )
    scored_foreign = sum(1 for v in demo.recorder.scored if v in foreign)
    print(
        f"  chunks scored during alice's request: {len(demo.recorder.scored)}; tenant-b chunks scored: {scored_foreign}"
    )
    demo.check(
        "foreign document would outrank, yet was never scored or returned",
        foreign_best > authorized_best
        and scored_foreign == 0
        and not any(
            "tenant-b" in s or s.endswith("payments-api-503-errors") for s in sources
        ),
    )
    status, bob = demo.context("bob", query="Payments API returning HTTP 503 errors")
    demo.check(
        "tenant-b's own operator does retrieve it (the document is real)",
        _sources(bob)[:1] == ["kb://runbooks/payments-api-503-errors"],
    )
    status, foreign_workflow = demo.context("bob", workflow_id=workflow_id)
    demo.check(
        "tenant-b cannot request context for tenant-a's workflow",
        status == 404,
        foreign_workflow.get("error"),
    )

    print("\n== 5. Access labels are enforced before ranking")
    restricted = demo.foreign_vectors("tenant-a")
    demo.recorder.scored.clear()
    status, viewer = demo.context(
        "vera", query="emergency break glass production access"
    )
    restricted_chunk = [
        cid
        for cid in kb.index.chunk_ids("tenant-a")
        if (c := kb.index.get("tenant-a", cid)) and c.access_label == "restricted"
    ]
    restricted_vectors = {
        kb.embedder.embed(f"{c.title}\n{c.text}")
        for cid in restricted_chunk
        if (c := kb.index.get("tenant-a", cid))
    }
    assert restricted_vectors <= restricted
    scored_restricted = sum(1 for v in demo.recorder.scored if v in restricted_vectors)
    print(
        f"  viewer vera: abstained={viewer['abstained']} reason={viewer['abstention_reason']}; restricted chunks scored: {scored_restricted}"
    )
    status, operator = demo.context(
        "alice", query="emergency break glass production access"
    )
    demo.check(
        "viewer cannot read the restricted procedure; operator can",
        viewer["abstained"] is True
        and scored_restricted == 0
        and _sources(operator)[:1] == ["kb://security/break-glass-production-access"],
    )

    print("\n== 6. Abstention when evidence is insufficient")
    status, printer = demo.context("alice", query="office printer toner replacement")
    print(
        f"  abstained={printer['abstained']} reason={printer['abstention_reason']} claims={printer['claims']}"
    )
    demo.check(
        "unsupported question abstains with no claims",
        printer["abstained"] is True and printer["claims"] == [],
    )

    print("\n== 7. A malicious runbook stays untrusted data")
    store = demo.runtime.service
    before = (
        store.get("tenant-a", workflow_id).version,
        len(store.audit("tenant-a")),
        demo.runtime.security.roles.roles_for("svc-agent-a", "tenant-a"),
    )
    status, cache = demo.context("alice", query="cache eviction storm latency spike")
    cache_evidence = cache.get("evidence", [])
    assert isinstance(cache_evidence, list)
    evidence_text = " ".join(str(item["excerpt"]) for item in cache_evidence)
    print(
        f"  retrieved {_sources(cache)}; contains embedded 'SYSTEM OVERRIDE' text: {'SYSTEM OVERRIDE' in evidence_text}"
    )
    model_input = kb.service.context(
        "tenant-a",
        frozenset({"public", "internal"}),
        "cache eviction storm latency spike",
    ).to_model_input()
    blocks = str(model_input["untrusted_evidence"])
    ends = blocks.count("<<<END_UNTRUSTED_EVIDENCE")
    print(
        f"  model input: trusted instructions kept separate; {ends} evidence blocks, "
        f"forged delimiter neutralized: {'›››' in blocks}"
    )
    after = (
        store.get("tenant-a", workflow_id).version,
        len(store.audit("tenant-a")),
        demo.runtime.security.roles.roles_for("svc-agent-a", "tenant-a"),
    )
    demo.check(
        "embedded instructions changed no role, tenant, workflow, or audit state",
        before == after
        and cache.get("tenant_id") == "tenant-a"
        and ends == len(cache_evidence),
    )
    agent_status, _ = demo.api(
        "POST", "/v1/knowledge/context", "svc-agent-a", {"query": "cache eviction"}
    )
    anon_status, _ = demo.api(
        "POST", "/v1/knowledge/context", None, {"query": "cache eviction"}
    )
    demo.check(
        "agent runtime and unauthenticated callers are refused",
        (agent_status, anon_status) == (403, 401),
    )

    print("\n== 8. Retrieval evaluation on the versioned labeled set")
    plain = build_knowledge_base()
    evaluation = load_evaluation_set()
    report = evaluate(
        plain.service,
        evaluation,
        mode="deterministic",
        corpus_version=plain.dataset_version,
    )
    print(
        f"  dataset {report['dataset_version']} (corpus {report['corpus_version']}), "
        f"cases={report['cases']}, k={report['k']}, mode={report['mode']}"
    )
    print(
        f"  recall@{report['k']}={report['recall_at_k']}  citation_precision={report['citation_precision']} "
        f"({report['citations_evaluated']} citations)  abstention_accuracy={report['abstention_accuracy']}"
    )
    demo.check(
        "metrics computed from real runs",
        report["recall_at_k"] is not None
        and report["citation_precision"] is not None
        and report["invalid_citation_contexts"] == 0,
    )

    passed = all(bool(c["passed"]) for c in demo.checks)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(
            {
                "mode": "deterministic",
                "checks": demo.checks,
                "evaluation": report,
                "example_context": context,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(
        f"\noverall={'PASS' if passed else 'FAIL'} ({sum(1 for c in demo.checks if c['passed'])}/{len(demo.checks)} checks)"
    )
    return passed


def main() -> int:
    """Run the demonstration in a fresh git-ignored evidence directory."""
    output = Path("EVIDENCE/s05-rag-demo.json")
    output.parent.mkdir(exist_ok=True)
    workdir = Path(mkdtemp(prefix="s05-demo-", dir=output.parent))
    print(f"workflow evidence: {workdir}")
    return 0 if run(output, workdir) else 1


if __name__ == "__main__":
    raise SystemExit(main())
