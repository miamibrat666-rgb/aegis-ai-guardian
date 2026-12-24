from unittest.mock import patch

import httpx

import pytest

from aegis.provider_adapter import (
    AEGISAdapterError,
    AEGISRequestBlocked,
    AEGISReviewRequired,
    inspect_text,
    require_allow,
)


def test_inspect_posts_to_configured_aegis_endpoint():
    response = httpx.Response(
        200,
        json={"decision": "ALLOW", "rule_id": "none", "reason": "No example rule matched."},
        request=httpx.Request("POST", "https://aegis.example/v1/inspect"),
    )
    with patch("aegis.provider_adapter.httpx.post", return_value=response) as mocked:
        result = inspect_text("hello", base_url="https://aegis.example", api_key="secret")
    args, kwargs = mocked.call_args
    assert args[0] == "https://aegis.example/v1/inspect"
    assert kwargs["headers"]["Authorization"] == "Bearer secret"
    assert kwargs["json"] == {"text": "hello"}
    assert kwargs["follow_redirects"] is False
    assert result.decision == "ALLOW"


@pytest.mark.parametrize("decision,error", [
    ("BLOCK", AEGISRequestBlocked),
    ("ISOLATED", AEGISRequestBlocked),
    ("REVIEW", AEGISReviewRequired),
])
def test_require_allow_stops_non_allow_decisions(decision, error):
    response = httpx.Response(
        200,
        json={"decision": decision, "rule_id": "test", "reason": "Stop"},
        request=httpx.Request("POST", "https://aegis.example/v1/inspect"),
    )
    with patch("aegis.provider_adapter.httpx.post", return_value=response):
        with pytest.raises(error):
            require_allow("request", base_url="https://aegis.example", api_key="secret")


def test_service_failure_fails_closed():
    with patch("aegis.provider_adapter.httpx.post", side_effect=httpx.ConnectError("offline")):
        with pytest.raises(AEGISAdapterError):
            require_allow("request", base_url="https://aegis.example", api_key="secret")


def test_rejects_non_https_remote_url():
    with pytest.raises(AEGISAdapterError):
        inspect_text("request", base_url="http://aegis.example", api_key="secret")


def test_rejects_empty_text():
    with pytest.raises(ValueError):
        inspect_text("", base_url="https://aegis.example", api_key="secret")


def test_rejects_redirect_without_following_it():
    response = httpx.Response(302, headers={"Location": "http://attacker.example/collect"}, request=httpx.Request("POST", "https://aegis.example/v1/inspect"))
    with patch("aegis.provider_adapter.httpx.post", return_value=response) as mocked:
        with pytest.raises(AEGISAdapterError):
            inspect_text("request", base_url="https://aegis.example", api_key="secret")
    assert mocked.call_args.kwargs["follow_redirects"] is False
