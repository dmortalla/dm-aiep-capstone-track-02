"""S13 typed API client: request shape, error mapping, URL limits (ADR-011)."""

import io
import json
from urllib.error import HTTPError, URLError
from urllib.request import Request

import pytest

from track2.client import ApiClient, ApiError, ApprovalRequestView
from track2.contracts import Mode

BASE = "http://127.0.0.1:9"


class _Response:
    def __init__(self, status: int, body: object) -> None:
        self.status = status
        self._raw = json.dumps(body).encode("utf-8")

    def read(self, amt: int = -1, /) -> bytes:
        return self._raw


class _Opener:
    def __init__(self, status: int, body: object) -> None:
        self.status, self.body = status, body
        self.requests: list[Request] = []

    def open(self, request: Request, timeout: float) -> _Response:
        self.requests.append(request)
        if self.status >= 400:
            raise HTTPError(
                request.full_url,
                self.status,
                "x",
                {},  # type: ignore[arg-type]
                io.BytesIO(json.dumps(self.body).encode("utf-8")),
            )
        return _Response(self.status, self.body)


def _request_view() -> ApprovalRequestView:
    return ApprovalRequestView(
        Mode.DETERMINISTIC,
        "a" * 64,
        4,
        (
            {
                "step_id": "s1",
                "action": "restart_service",
                "target": "t",
                "target_version": 3,
            },
        ),
        {},
    )


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com",
        "ftp://127.0.0.1",
        "http://127.0.0.1/?x=1",
        "http://" + "name" + ":" + "x" + "@127.0.0.1",
        "",
        "127.0.0.1:8765",
    ],
)
def test_base_url_is_limited(url: str) -> None:
    with pytest.raises(ValueError):
        ApiClient(url, "alice")


def test_https_and_loopback_urls_are_accepted() -> None:
    ApiClient("https://api.example.com", "alice")
    ApiClient("http://localhost:8765", "alice")
    ApiClient("http://[::1]:8765", "alice")


@pytest.mark.parametrize("handle", ["", "a b", "../x", "a" * 65, "x;y"])
def test_handle_is_validated(handle: str) -> None:
    with pytest.raises(ValueError):
        ApiClient(BASE, handle)


def test_get_sends_only_a_bearer_token() -> None:
    opener = _Opener(
        200,
        {
            "mode": "deterministic",
            "principal_id": "alice",
            "kind": "human",
            "tenant_id": "tenant-a",
            "fixture_identity": True,
        },
    )
    me = ApiClient(BASE, "alice", opener=opener).me()
    request = opener.requests[0]
    assert me.mode is Mode.DETERMINISTIC and me.tenant_id == "tenant-a"
    assert request.data is None and request.get_method() == "GET"
    headers = {k.lower(): v for k, v in request.header_items()}
    assert headers == {"authorization": "Bearer local-fixture.alice"}


def test_decision_echoes_only_the_binding_with_an_idempotency_key() -> None:
    opener = _Opener(200, {"mode": "deterministic", "state": "APPROVED"})
    client = ApiClient(BASE, "avery", opener=opener, key_source=lambda: "ui-fixed01")
    result = client.decide("wf-1", "approve", _request_view())
    request = opener.requests[0]
    assert isinstance(request.data, bytes)
    body = json.loads(request.data)
    assert set(body) == {"decision", "plan_hash", "workflow_version", "steps"}
    forbidden = {
        "tenant",
        "tenant_id",
        "role",
        "roles",
        "principal",
        "mode",
        "approved",
    }
    assert not forbidden & set(body)
    headers = {k.lower(): v for k, v in request.header_items()}
    assert headers["idempotency-key"] == "ui-fixed01"
    assert request.full_url.endswith("/v1/workflows/wf-1/approvals")
    assert result.status == 200 and result.mode is Mode.DETERMINISTIC


def test_compensation_decision_uses_its_own_endpoint() -> None:
    opener = _Opener(200, {"mode": "deterministic"})
    ApiClient(BASE, "avery", opener=opener).decide_compensation(
        "wf-1", "reject", _request_view()
    )
    assert opener.requests[0].full_url.endswith("/compensation-approvals")


def test_decision_value_is_validated_before_any_request() -> None:
    opener = _Opener(200, {"mode": "deterministic"})
    with pytest.raises(ValueError):
        ApiClient(BASE, "avery", opener=opener).decide("wf-1", "maybe", _request_view())
    assert opener.requests == []


def test_server_refusal_becomes_a_sanitized_api_error() -> None:
    opener = _Opener(
        403,
        {
            "mode": "deterministic",
            "error": "forbidden",
            "reason": "permission_not_granted",
        },
    )
    with pytest.raises(ApiError) as caught:
        ApiClient(BASE, "vera", opener=opener).approval_request("wf-1")
    assert (caught.value.status, caught.value.code, caught.value.reason) == (
        403,
        "forbidden",
        "permission_not_granted",
    )


def test_unreachable_and_malformed_responses_fail_closed() -> None:
    class Down:
        def open(self, request: Request, timeout: float) -> _Response:
            raise URLError("down")

    with pytest.raises(ApiError) as down:
        ApiClient(BASE, "alice", opener=Down()).me()
    assert (down.value.status, down.value.code) == (0, "unreachable")
    with pytest.raises(ApiError):
        ApiClient(
            BASE, "alice", opener=_Opener(200, {"mode": "bogus"})
        ).list_workflows()
    with pytest.raises(ApiError):
        ApiClient(BASE, "alice", opener=_Opener(200, ["not", "a", "mapping"])).me()
