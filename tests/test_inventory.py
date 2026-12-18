import pytest

from aegis.inventory import correlate_inventory


def test_inventory_correlation_prioritizes_cisa_kev_and_ransomware():
    packages = [{"purl": "pkg:pypi/example@1.0"}]
    osv = {"results": [{"purl": packages[0]["purl"], "vulnerabilities": [
        {"id": "GHSA-ABCD-1234-EFGH", "summary": "Example issue",
         "aliases": ["CVE-2026-12345"]},
        {"id": "GHSA-WXYZ-1234-ABCD", "summary": "Other issue", "aliases": []},
    ]}]}
    kev = {"items": [{"cve_id": "CVE-2026-12345",
                      "known_ransomware_use": "Known"}]}
    result = correlate_inventory(packages, osv, kev)
    assert result["known_exploited_count"] == 1
    assert result["packages"][0]["findings"][0]["priority"] == "urgent_review"
    assert result["packages"][0]["findings"][1]["priority"] == "review"
    assert result["automatic_actions"] is False
    assert result["human_review_required"] is True


def test_inventory_correlation_rejects_mismatched_osv_results():
    with pytest.raises(ValueError):
        correlate_inventory(
            [{"purl": "pkg:pypi/example@1.0"}],
            {"results": [{"purl": "pkg:pypi/other@1.0", "vulnerabilities": []}]},
            {"items": []},
        )


def test_inventory_correlation_does_not_trust_invalid_cve_aliases():
    packages = [{"purl": "pkg:pypi/example@1.0"}]
    osv = {"results": [{"purl": packages[0]["purl"], "vulnerabilities": [
        {"id": "GHSA-ABCD-1234-EFGH", "aliases": ["not-a-cve"]}
    ]}]}
    result = correlate_inventory(packages, osv, {"items": []})
    finding = result["packages"][0]["findings"][0]
    assert finding["known_exploited"] is False
    assert finding["cve_ids"] == []
