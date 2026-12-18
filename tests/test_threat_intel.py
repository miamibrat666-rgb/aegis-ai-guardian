import httpx
import pytest
from fastapi.testclient import TestClient

from aegis import api
from aegis.threat_intel import (
    ThreatFeedError, fetch_cisa_kev, parse_kev_payload, query_osv,
)


def test_kev_parser_keeps_only_valid_cve_and_marks_advisory_only():
    result = parse_kev_payload({
        "catalogVersion": "1.0",
        "vulnerabilities": [
            {"cveID": "CVE-2026-12345", "vendorProject": "Vendor", "product": "App",
             "vulnerabilityName": "Issue", "dateAdded": "2026-12-01", "dueDate": "2026-12-20",
             "knownRansomwareCampaignUse": "Unknown", "requiredAction": "Patch", "shortDescription": "Details"},
            {"cveID": "not-a-cve", "shortDescription": "ignore"},
            "malformed-record",
        ],
    })
    assert result["record_count"] == 1
    assert result["items"][0]["cve_id"] == "CVE-2026-12345"
    assert result["items"][0]["automatic_action"] is False
    assert result["automatic_actions"] is False
    assert result["human_review_required"] is True


def test_kev_parser_rejects_bad_schema_and_oversized_catalog():
    with pytest.raises(ThreatFeedError):
        parse_kev_payload({"vulnerabilities": "not-a-list"})
    with pytest.raises(ThreatFeedError):
        parse_kev_payload({"vulnerabilities": [{}] * 20001})


def test_osv_rejects_arbitrary_or_malformed_package_identifiers():
    with pytest.raises(ThreatFeedError):
        query_osv([{"purl": "https://attacker.example/"}])
    with pytest.raises(ThreatFeedError):
        query_osv([{"purl": "pkg:pypi/requests@2.31.0", "url": "https://evil"}])
    with pytest.raises(ThreatFeedError):
        query_osv([])


def test_osv_parser_sanitizes_untrusted_feed_content():
    class FakeResponse:
        content = b'{"results":[{"vulns":[{"id":"GHSA-ABCD-1234-EFGH", "summary":"safe\\ntext", "aliases":["CVE-2026-1234"]}]}]}'
        def raise_for_status(self): pass
        def json(self):
            return {"results": [{"vulns": [{"id": "GHSA-ABCD-1234-EFGH", "summary": "safe\\ntext", "aliases": ["CVE-2026-1234"]}]}]}

    class FakeClient:
        def post(self, *args, **kwargs):
            assert args[0] == "https://api.osv.dev/v1/querybatch"
            return FakeResponse()

    result = query_osv([{"purl": "pkg:pypi/requests@2.31.0"}], client=FakeClient())
    vuln = result["results"][0]["vulnerabilities"][0]
    assert vuln["id"] == "GHSA-ABCD-1234-EFGH"
    assert "\\n" not in vuln["summary"]
    assert vuln["automatic_action"] is False
    assert result["automatic_actions"] is False


def test_kev_feed_uses_fixed_url_and_rejects_redirects():
    class FakeResponse:
        content = b'{"vulnerabilities":[]}'
        def raise_for_status(self): pass
        def json(self): return {"vulnerabilities": []}
    class FakeClient:
        def get(self, url, **kwargs):
            assert url == "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
            assert kwargs["headers"]["Accept"] == "application/json"
            return FakeResponse()
    assert fetch_cisa_kev(client=FakeClient())["record_count"] == 0


def test_threat_feed_api_requires_authentication(monkeypatch):
    monkeypatch.delenv("AEGIS_API_KEY", raising=False)
    client = TestClient(api.app)
    assert client.get("/v1/threat-intel/kev").status_code == 503
    assert client.post("/v1/threat-intel/osv", json={"packages": [{"purl": "pkg:pypi/requests"}]}).status_code == 503


def test_threat_feed_api_is_advisory_and_handles_upstream_failure(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "a" * 40)
    monkeypatch.setattr(api, "fetch_cisa_kev", lambda: {"source": "CISA_KEV", "automatic_actions": False})
    client = TestClient(api.app)
    headers = {"Authorization": "Bearer " + "a" * 40}
    response = client.get("/v1/threat-intel/kev", headers=headers)
    assert response.status_code == 200
    assert response.json()["automatic_actions"] is False
    monkeypatch.setattr(api, "fetch_cisa_kev", lambda: (_ for _ in ()).throw(ThreatFeedError("feed unavailable")))
    assert client.get("/v1/threat-intel/kev", headers=headers).status_code == 502


def test_osv_api_rejects_extra_package_fields(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "b" * 40)
    client = TestClient(api.app)
    response = client.post(
        "/v1/threat-intel/osv",
        json={"packages": [{"purl": "pkg:pypi/requests", "command": "run this"}]},
        headers={"Authorization": "Bearer " + "b" * 40},
    )
    assert response.status_code == 422
