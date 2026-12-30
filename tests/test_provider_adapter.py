from unittest.mock import patch

import httpx
import pytest

from aegis.provider_adapter import (
    MAX_INSPECTION_RESPONSE_BYTES,
    AEGISAdapterError,
    AEGISRequestBlocked,
    AEGISReviewRequired,
    inspect_text,
    require_allow,
)


class FakeStreamingResponse:
    def __init__(self, body, *, status_code=200, headers=None, chunks=None):
        self.status_code = status_code
        self.headers = headers or {}
        self.chunks = chunks if chunks is not None else [body]
        self.request = httpx.Request("POST", "https://aegis.example/v1/inspect")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def raise_for_status(self):
        if self.status_code >= 300:
            response = httpx.Response(self.status_code, request=self.request)
            raise httpx.HTTPStatusError("unexpected status", request=self.request, response=response)

    def iter_raw(self):
        yield from self.chunks


def response_for(decision="ALLOW", *, headers=None, chunks=None):
    body = (
        b'{"decision":"' + decision.encode() +
        b'","rule_id":"test","reason":"No example rule matched."}'
    )
    return FakeStreamingResponse(body, headers=headers, chunks=chunks)


def test_inspect_streams_bounded_raw_response_and_disables_compression():
    response = response_for()
    with patch("aegis.provider_adapter.httpx.stream", return_value=response) as mocked:
        result = inspect_text("hello", base_url="https://aegis.example", api_key="secret")

    args, kwargs = mocked.call_args
    assert args == ("POST", "https://aegis.example/v1/inspect")
    assert kwargs["headers"]["Authorization"] == "Bearer secret"
    assert kwargs["headers"]["Accept-Encoding"] == "identity"
    assert kwargs["json"] == {"text": "hello"}
    assert kwargs["follow_redirects"] is False
    assert result.decision == "ALLOW"


@pytest.mark.parametrize("decision,error", [
    ("BLOCK", AEGISRequestBlocked),
    ("ISOLATED", AEGISRequestBlocked),
    ("REVIEW", AEGISReviewRequired),
])
def test_require_allow_stops_non_allow_decisions(decision, error):
    with patch("aegis.provider_adapter.httpx.stream", return_value=response_for(decision)):
        with pytest.raises(error):
            require_allow("request", base_url="https://aegis.example", api_key="secret")


def test_service_failure_fails_closed():
    with patch(
        "aegis.provider_adapter.httpx.stream",
        side_effect=httpx.ConnectError("offline"),
    ):
        with pytest.raises(AEGISAdapterError):
            require_allow("request", base_url="https://aegis.example", api_key="secret")


def test_rejects_non_https_remote_url():
    with pytest.raises(AEGISAdapterError):
        inspect_text("request", base_url="http://aegis.example", api_key="secret")


def test_rejects_empty_text():
    with pytest.raises(ValueError):
        inspect_text("", base_url="https://aegis.example", api_key="secret")


def test_rejects_redirect_without_following_it():
    response = response_for()
    response.status_code = 302
    with patch("aegis.provider_adapter.httpx.stream", return_value=response) as mocked:
        with pytest.raises(AEGISAdapterError):
            inspect_text("request", base_url="https://aegis.example", api_key="secret")
    assert mocked.call_args.kwargs["follow_redirects"] is False


def test_rejects_compressed_response_before_reading_body():
    response = response_for(headers={"content-encoding": "gzip"})
    with patch("aegis.provider_adapter.httpx.stream", return_value=response):
        with pytest.raises(AEGISAdapterError, match="encoded response"):
            inspect_text("request", base_url="https://aegis.example", api_key="secret")


def test_rejects_declared_response_larger_than_limit():
    response = response_for(headers={"content-length": str(MAX_INSPECTION_RESPONSE_BYTES + 1)})
    with patch("aegis.provider_adapter.httpx.stream", return_value=response):
        with pytest.raises(AEGISAdapterError, match="64 KB limit"):
            inspect_text("request", base_url="https://aegis.example", api_key="secret")


def test_rejects_streamed_response_larger_than_limit_without_content_length():
    response = response_for(chunks=[b"x" * (MAX_INSPECTION_RESPONSE_BYTES + 1)])
    with patch("aegis.provider_adapter.httpx.stream", return_value=response):
        with pytest.raises(AEGISAdapterError, match="64 KB limit"):
            inspect_text("request", base_url="https://aegis.example", api_key="secret")


def test_rejects_malformed_content_length():
    response = response_for(headers={"content-length": "not-a-number"})
    with patch("aegis.provider_adapter.httpx.stream", return_value=response):
        with pytest.raises(AEGISAdapterError, match="invalid response length"):
            inspect_text("request", base_url="https://aegis.example", api_key="secret")


def test_rejects_invalid_json_response():
    response = FakeStreamingResponse(b"not-json")
    with patch("aegis.provider_adapter.httpx.stream", return_value=response):
        with pytest.raises(AEGISAdapterError, match="inspection failed"):
            inspect_text("request", base_url="https://aegis.example", api_key="secret")
