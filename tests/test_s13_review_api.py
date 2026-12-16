"""S13 review route, roles, tenants, pump, and canary (UI-02, SEC-06c)."""

import io
import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from track2.composition import synthetic_dispatch_secrets
from track2.contracts import Mode
from track2.local_run import LocalStack
from track2.ui_demo import CANARY, contains_canary

TOKEN = "Bearer local-fixture."


@pytest.fixture(scope="module")
def stack(tmp_path_factory: pytest.TempPathFactory) -> Iterator[LocalStack]:
    work = tmp_path_factory.mktemp("s13-api")
    built = LocalStack(work, secrets=synthetic_dispatch_secrets(marker=CANARY))
    built.workflow_ids = built.seed()  # type: ignore[attr-defined]
    yield built
    built.close()


def call(
    stack: LocalStack,
    method: str,
    path: str,
    handle: str | None,
    body: dict[str, object] | None = None,
    *,
    extra: dict[str, str] | None = None,
    query: str = "",
) -> tuple[int, dict[str, object]]:
    data = b"" if body is None else json.dumps(body).encode("utf-8")
    environ: dict[str, object] = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": query,
        "CONTENT_LENGTH": str(len(data)) if data else "",
        "CONTENT_TYPE": "application/json" if data else "",
        "wsgi.input": io.BytesIO(data),
    }
    if handle is not None:
        environ["HTTP_AUTHORIZATION"] = TOKEN + handle
    if method == "POST":
        environ["HTTP_IDEMPOTENCY_KEY"] = "t-" + str(
            abs(hash((path, handle, str(body))))
        )
    environ.update(extra or {})
    status: list[str] = []

    def start(line: str, headers: object, exc: object = None) -> None:
        status.append(line)

    chunks = stack.runtime.security.api(environ, start)  # type: ignore[arg-type]
    return int(status[0].split(" ")[0]), json.loads(b"".join(chunks))


def ids(stack: LocalStack) -> list[str]:
    return stack.workflow_ids  # type: ignore[attr-defined, no-any-return]


@pytest.mark.parametrize("handle", ["alice", "avery", "vera", "adam"])
def test_review_is_readable_by_tenant_roles(stack: LocalStack, handle: str) -> None:
    status, payload = call(
        stack, "GET", f"/v1/workflows/{ids(stack)[0]}/review", handle
    )
    assert status == 200 and payload["mode"] == Mode.DETERMINISTIC.value
    review = payload["review"]
    assert isinstance(review, dict)
    assert set(review) == {
        "workflow",
        "agent_steps",
        "policy_decisions",
        "verification",
    }
    assert len(review["agent_steps"]) >= 4 and len(review["policy_decisions"]) == 1


def test_review_hides_secrets_and_internal_fields(stack: LocalStack) -> None:
    _, payload = call(stack, "GET", f"/v1/workflows/{ids(stack)[0]}/review", "alice")
    text = json.dumps(payload)
    assert not contains_canary(text)
    for banned in ("decision_mac", "callback_token", "provider_ref", "dispatch_key"):
        assert banned not in text


def test_review_requires_authentication_and_rejects_forgery(stack: LocalStack) -> None:
    path = f"/v1/workflows/{ids(stack)[0]}/review"
    assert call(stack, "GET", path, None)[0] == 401
    assert call(stack, "GET", path, "alice", extra={"HTTP_X_ROLE": "admin"})[0] == 400
    assert call(stack, "GET", path, "alice", query="a=1")[0] == 400
    assert call(stack, "POST", path, "alice", {"x": 1})[0] == 405
    assert call(stack, "GET", "/v1/workflows/BAD ID/review", "alice")[0] in (400, 404)
    assert call(stack, "GET", "/v1/workflows/wf-nope/review", "alice")[0] == 404


def test_other_tenant_cannot_review_or_approve(stack: LocalStack) -> None:
    wf = ids(stack)[0]
    assert call(stack, "GET", f"/v1/workflows/{wf}/review", "bob")[0] == 404
    assert call(stack, "GET", f"/v1/workflows/{wf}/review", "beth")[0] == 404
    assert call(stack, "GET", f"/v1/workflows/{wf}/approval-request", "bob")[0] in (
        403,
        404,
    )
    assert call(stack, "GET", "/v1/workflows", "bob")[1]["workflows"] == []


@pytest.mark.parametrize("handle", ["vera", "alice", "adam", "svc-worker-a", "bob"])
def test_only_approvers_can_decide_through_the_api(
    stack: LocalStack, handle: str
) -> None:
    wf = ids(stack)[1]
    _, view = call(stack, "GET", f"/v1/workflows/{wf}/approval-request", "avery")
    request = view["approval_request"]
    assert isinstance(request, dict)
    body = {
        "decision": "approve",
        "plan_hash": request["plan_hash"],
        "workflow_version": request["workflow_version"],
        "steps": request["steps"],
    }
    status, _ = call(stack, "POST", f"/v1/workflows/{wf}/approvals", handle, body)
    assert status in (403, 404)
    detail = call(stack, "GET", f"/v1/workflows/{wf}/detail", "alice")[1]
    workflow = detail["workflow"]
    assert isinstance(workflow, dict) and workflow["state"] == "AWAITING_APPROVAL"


def test_existing_routes_keep_their_shape(stack: LocalStack) -> None:
    status, listed = call(stack, "GET", "/v1/workflows", "alice")
    rows = listed["workflows"]
    assert status == 200 and isinstance(rows, list)
    assert all(set(r) == {"workflow_id", "status"} for r in rows)


def test_approval_then_pump_reaches_verified_with_review(stack: LocalStack) -> None:
    wf = ids(stack)[0]
    _, view = call(stack, "GET", f"/v1/workflows/{wf}/approval-request", "avery")
    request = view["approval_request"]
    assert isinstance(request, dict)
    status, _ = call(
        stack,
        "POST",
        f"/v1/workflows/{wf}/approvals",
        "avery",
        {
            "decision": "approve",
            "plan_hash": request["plan_hash"],
            "workflow_version": request["workflow_version"],
            "steps": request["steps"],
        },
    )
    assert status == 200
    assert stack.pump() is True
    _, payload = call(stack, "GET", f"/v1/workflows/{wf}/review", "vera")
    review = payload["review"]
    assert isinstance(review, dict)
    verification = review["verification"]
    assert verification["outcome"]["state"] == "VERIFIED"
    assert verification["dispatch_steps"][0]["status"] == "completed"
    assert not contains_canary(json.dumps(payload))


def test_local_stack_refuses_live_mode(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        LocalStack(tmp_path / "x", mode=Mode.LIVE)
