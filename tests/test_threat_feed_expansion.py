from pathlib import Path
from runpy import run_path


MODULE = run_path("scripts/public_threat_watch.py")


def test_urlhaus_counts_only_url_indicators_without_exposing_them():
    payload = (
        "id,dateadded,url\n"
        "1,2026-12-23,https://malware.example/payload.bin\n"
        "2,2026-12-23,ftp://malware.example/dropper\n"
        "3,2026-12-23,javascript:alert(1)\n"
    )
    assert MODULE["count_urlhaus_indicators"](payload) == 2


def test_urlhaus_is_explicitly_unconfigured_without_operator_secret():
    result = MODULE["urlhaus_summary"](None)
    assert result == {"status": "not configured", "indicator_count": None}


def test_urlhaus_rejects_invalid_auth_key_before_network_access():
    try:
        MODULE["urlhaus_summary"]("bad/key")
    except ValueError as exc:
        assert "invalid format" in str(exc)
    else:
        raise AssertionError("invalid URLhaus key was accepted")


def test_atlas_metadata_parser_extracts_only_version_and_technique_count():
    payload = (
        "collection:\n"
        "  id: test-collection\n"
        '  version: "2026.12"\n'
        "techniques:\n"
        "  - id: AML.T0001\n"
        "    name: Example technique\n"
        "  - id: AML.T0002\n"
        "    name: Another technique\n"
        "mitigations:\n"
        "  - id: AML.M0001\n"
    )
    assert MODULE["parse_atlas_metadata"](payload) == {
        "version": "2026.12",
        "technique_count": 2,
    }


def test_atlas_parser_rejects_missing_release_version():
    try:
        MODULE["parse_atlas_metadata"]("collection:\n  id: missing-version\n")
    except ValueError as exc:
        assert "version" in str(exc)
    else:
        raise AssertionError("ATLAS metadata without a version was accepted")


def test_urlhaus_secret_is_not_exposed_to_pull_request_runs():
    workflow = Path(".github/workflows/public-threat-watch.yml").read_text(encoding="utf-8")
    assert "github.event_name == 'schedule'" in workflow
    assert "github.ref == 'refs/heads/main'" in workflow
    assert "secrets.URLHAUS_AUTH_KEY" in workflow


def test_docs_disclose_auth_and_ai_coverage_limits():
    docs = Path("docs/PUBLIC-THREAT-WATCH.md").read_text(encoding="utf-8")
    assert "URLHAUS_AUTH_KEY" in docs
    assert "does not print, resolve, visit, block, or download" in docs
    assert "MITRE ATLAS" in docs
    assert "release/version watch" in docs
