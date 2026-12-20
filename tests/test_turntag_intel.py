from scripts.turntag_intel import SOURCE_URL, advisory_report_lines


def test_turntag_report_is_advisory_and_names_verified_scope():
    report = "\n".join(advisory_report_lines())
    assert "TURNTAG / STRUVITE" in report
    assert "CompactLogix" in report
    assert "MicroLogix controllers using separate tooling" in report
    assert "TCP/44818" in report
    assert SOURCE_URL in report


def test_turntag_report_does_not_create_blocking_indicators_or_actions():
    report = "\n".join(advisory_report_lines())
    assert "does not provide a validated IP, domain, file hash, or filename blocklist" in report
    assert "automatic blocking, isolation, device changes, and production actions are disabled" in report
    assert "does not scan networks" in report
