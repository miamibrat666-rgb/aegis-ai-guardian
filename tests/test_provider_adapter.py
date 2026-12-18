import json
from io import BytesIO
from unittest.mock import patch

import pytest

from aegis.provider_adapter import (
    AEGISAdapterError,
    AEGISRequestBlocked,
    AEGISReviewRequired,
    inspect_text,
    require_allow,
)


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self.payload


def test_inspect_posts_to_configured_aegis_endpoint():
    response = FakeResponse({"decision": "ALLOW", "rule_id": "none", "reason": "No example rule matched."})
    with patch("aegis.provider_adapter.urlopen", return_value=response) as mocked:
        result = inspect_text("hello", base_url="https://aegis.example", api_key="secret")
    request = mocked.call_args.args[0]
    assert request.full_url == "https://aegis.example/v1/inspect"
    assert request.get_header("Authorization") == "Bearer secret"
    assert json.loads(request.data) == {"text": "hello"}
    assert result.decision == "ALLOW"


@pytest.mark.parametrize("decision,error", [
    ("BLOCK", AEGISRequestBlocked),
    ("ISOLATED", AEGISRequestBlocked),
    ("REVIEW", AEGISReviewRequired),
])
def test_require_allow_stops_non_allow_decisions(decision, error):
    response = FakeResponse({"decision": decision, "rule_id": "test", "reason": "Stop"})
    with patch("aegis.provider_adapter.urlopen", return_value=response):
        with pytest.raises(error):
            require_allow("request", base_url="https://aegis.example", api_key="secret")


def test_service_failure_fails_closed():
    with patch("aegis.provider_adapter.urlopen", side_effect=OSError("offline")):
        with pytest.raises(AEGISAdapterError):
            require_allow("request", base_url="https://aegis.example", api_key="secret")


def test_rejects_non_https_remote_url():
    with pytest.raises(AEGISAdapterError):
        inspect_text("request", base_url="http://aegis.example", api_key="secret")


def test_rejects_empty_text():
    with pytest.raises(ValueError):
        inspect_text("", base_url="https://aegis.example", api_key="secret")
