"""Retrieval-quality evaluation on a versioned labeled fixture set (RAG-05).

Metrics (deterministic mode only; not representative of live embeddings):

* **recall@k** for one case = |relevant sources among the top-k retrieved| /
  |relevant sources|. The reported value is the mean over cases with at least
  one relevant source.
* **citation precision** = citations pointing at a labeled-relevant source /
  all citations produced, including answers to cases expected to abstain.
  Every citation is also re-resolved by the service, so citation validity
  (resolves to a retrieved, authorized chunk) is checked separately.
* **abstention accuracy** = cases whose abstain/answer outcome matches the
  label, over all cases.

No thresholds are enforced here; release thresholds belong to S12. The report
is a plain dictionary so the S12 harness can consume it unchanged (EVAL-01).
"""

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from track2.identity import is_identifier
from track2.rag import (
    DEFAULT_EVALUATION,
    MAX_QUERY_CHARS,
    MAX_TOP_K,
    AccessLabel,
    KnowledgeService,
    RagError,
)


def recall_at_k(retrieved_sources: Sequence[str], relevant: Sequence[str]) -> float:
    """Fraction of relevant sources present in the retrieved top-k sources."""
    wanted = set(relevant)
    if not wanted:
        raise ValueError("recall is undefined without relevant sources")
    return len(wanted & set(retrieved_sources)) / len(wanted)


def citation_precision(cited_sources: Sequence[str], relevant: Sequence[str]) -> float:
    """Fraction of citations whose source is labeled relevant."""
    if not cited_sources:
        raise ValueError("precision is undefined without citations")
    wanted = set(relevant)
    return sum(1 for source in cited_sources if source in wanted) / len(cited_sources)


@dataclass(frozen=True)
class EvaluationCase:
    """One labeled retrieval case."""

    case_id: str
    tenant_id: str
    labels: frozenset[str]
    query: str
    relevant: tuple[str, ...]
    expect_abstain: bool


@dataclass(frozen=True)
class EvaluationSet:
    """A versioned labeled evaluation set."""

    dataset_version: str
    corpus_version: str
    k: int
    cases: tuple[EvaluationCase, ...]


def load_evaluation_set(path: Path = DEFAULT_EVALUATION) -> EvaluationSet:
    """Load and validate a versioned evaluation set.

    Raises:
        TypeError: If the file structure has the wrong types.
        ValueError: If a value is out of range.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        raise TypeError("Invalid evaluation set")
    k = data.get("k")
    if type(k) is not int or not 1 <= k <= MAX_TOP_K:
        raise ValueError("Invalid k")
    dataset_version, corpus_version = (
        data.get("dataset_version"),
        data.get("corpus_version"),
    )
    cases = []
    seen: set[str] = set()
    for raw in data["cases"]:
        if not isinstance(raw, Mapping):
            raise TypeError("Invalid case")
        case_id, tenant, query = raw.get("id"), raw.get("tenant_id"), raw.get("query")
        labels, relevant, abstain = (
            raw.get("labels"),
            raw.get("relevant"),
            raw.get("expect_abstain"),
        )
        if (
            not isinstance(case_id, str)
            or not is_identifier(case_id)
            or case_id in seen
            or not isinstance(tenant, str)
            or not is_identifier(tenant)
            or not isinstance(query, str)
            or not query.strip()
            or len(query) > MAX_QUERY_CHARS
            or not query.isprintable()
            or not isinstance(labels, list)
            or not all(
                isinstance(label, str) and label in {kind.value for kind in AccessLabel}
                for label in labels
            )
            or not isinstance(relevant, list)
            or not all(
                isinstance(uri, str) and uri.startswith("kb://") and len(uri) > 5
                for uri in relevant
            )
            or type(abstain) is not bool
        ):
            raise ValueError("Invalid case values")
        seen.add(case_id)
        cases.append(
            EvaluationCase(
                case_id, tenant, frozenset(labels), query, tuple(relevant), abstain
            )
        )
    if (
        not isinstance(dataset_version, str)
        or not is_identifier(dataset_version)
        or not isinstance(corpus_version, str)
        or not is_identifier(corpus_version)
    ):
        raise ValueError("Invalid dataset or corpus version")
    if not cases:
        raise ValueError("Evaluation set has no cases")
    return EvaluationSet(dataset_version, corpus_version, k, tuple(cases))


def evaluate(
    service: KnowledgeService,
    evaluation: EvaluationSet,
    *,
    mode: str,
    corpus_version: str,
) -> dict[str, object]:
    """Run every case through the real service and compute the metrics.

    Raises:
        ValueError: If the evaluation set targets a different corpus version.
    """
    if corpus_version != evaluation.corpus_version:
        raise ValueError("Evaluation set does not match the indexed corpus version")
    if not evaluation.cases or len({case.case_id for case in evaluation.cases}) != len(
        evaluation.cases
    ):
        raise ValueError("Evaluation requires nonempty cases with unique IDs")
    recalls: list[float] = []
    pooled_hits = pooled_total = 0
    abstention_matches = 0
    per_case: list[dict[str, object]] = []
    invalid_citations = 0
    for case in evaluation.cases:
        sources: list[str] = []
        citations: list[str] = []
        abstained: bool | None = None
        try:
            retrieved = service.retrieve(
                case.tenant_id, case.labels, case.query, evaluation.k
            )
            sources = [r.chunk.source_uri for r in retrieved]
            context = service.context(
                case.tenant_id, case.labels, case.query, evaluation.k
            )
            citations = [
                item.chunk.source_uri
                for claim in context.claims
                for chunk_id in claim.citations
                for item in context.evidence
                if item.chunk.chunk_id == chunk_id
            ]
            abstained = context.abstained
        except RagError:
            invalid_citations += 1
        recall = recall_at_k(sources, case.relevant) if case.relevant else None
        if recall is not None:
            recalls.append(recall)
        pooled_total += len(citations)
        pooled_hits += sum(uri in case.relevant for uri in citations)
        matched = abstained == case.expect_abstain
        abstention_matches += int(matched)
        per_case.append(
            {
                "id": case.case_id,
                "tenant_id": case.tenant_id,
                "recall_at_k": recall,
                "retrieved_sources": sources,
                "cited_sources": citations,
                "abstained": abstained,
                "expected_abstain": case.expect_abstain,
                "abstention_correct": matched,
            }
        )
    return {
        "dataset_version": evaluation.dataset_version,
        "corpus_version": evaluation.corpus_version,
        "mode": mode,
        "k": evaluation.k,
        "cases": len(evaluation.cases),
        "cases_with_relevant_sources": len(recalls),
        "recall_at_k": sum(recalls) / len(recalls) if recalls else None,
        "citation_precision": pooled_hits / pooled_total if pooled_total else None,
        "citations_evaluated": pooled_total,
        "abstention_accuracy": abstention_matches / len(evaluation.cases),
        "invalid_citation_contexts": invalid_citations,
        "per_case": per_case,
        "limitations": (
            "Deterministic hashed lexical embeddings on a small synthetic corpus; "
            "results do not represent live embedding quality (S10). Thresholds "
            "and release gates are set in S12."
        ),
    }
