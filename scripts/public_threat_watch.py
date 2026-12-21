"""Read-only, bounded public threat-feed review for AEGIS CI.

Fetches the CISA KEV catalog and OSV package-level advisories for direct PyPI
requirements. Feed data is untrusted input and is summarized, never executed.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sys
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from turntag_intel import advisory_report_lines

CISA_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_URL = "https://api.osv.dev/v1/querybatch"
MAX_BYTES = 8 * 1024 * 1024
MAX_PACKAGES = 50
TIMEOUT = 12

PRIORITY_WATCHLIST = {
    "CVE-2026-142748": {
        "name": "NemesIIS / ASP.NET .NET Framework remote code execution",
        "scope": "Windows IIS servers using affected classic ASP.NET/.NET Framework configurations",
        "assessment": "Active exploitation and worm-like follow-on activity reported; verify vendor patches, restart, and investigate for persistence.",
        "reference": "https://www.ncsc.nl/en/alerts/update-active-exploitation-of-a-vulnerability-in-microsoft-net-framework-nemesiis",
    },
    "CVE-2026-105519": {
        "name": "IIS access-restriction bypass",
        "scope": "Specific IIS applications using ASP.NET Forms authentication and configuration-based access restrictions",
        "assessment": "Reported as actively exploited; apply the separate Windows out-of-band update and investigate affected hosts.",
        "reference": "https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet",
    },
    "CVE-2026-145705": {
        "name": "HTTP.sys information disclosure (iis2bleed)",
        "scope": "Affected Windows versions using HTTP.sys; verify the exact OS build against Microsoft guidance",
        "assessment": "NCSC-NL confirmed active exploitation on 17 Dec 2026. Patch and restart affected hosts; investigate IIS/HTTP.sys telemetry and possible credential exposure.",
        "reference": "https://www.ncsc.nl/en/alerts/case-microsoft-net-framework-nemesiis",
    },
    "CVE-2026-139934": {
        "name": "Azure API Management Classic authorization flaw",
        "scope": "Azure API Management Classic Developer, Basic, Standard, and Premium tiers; v2 and Consumption are not affected",
        "assessment": "Microsoft deployed a platform-side fix on 19 Nov 2026. Check Azure Service Health for impacted instances, rotate APIM and referenced Key Vault secrets, and investigate their downstream use.",
        "reference": "https://www.securityweek.com/cisa-adds-exploited-azure-api-management-vulnerability-to-kev/",
    },
}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPError(req.full_url, code, "redirect refused", headers, fp)


def fetch(url: str, *, data: bytes | None = None, content_type: str = "application/json") -> object:
    request = Request(
        url,
        data=data,
        headers={"Accept": "application/json", "Content-Type": content_type, "User-Agent": "AEGIS-public-threat-watch/1.0"},
        method="POST" if data is not None else "GET",
    )
    opener = build_opener(NoRedirect())
    with opener.open(request, timeout=TIMEOUT) as response:
        if response.status != 200:
            raise ValueError(f"unexpected HTTP status {response.status}")
        raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("response exceeded size limit")
    return json.loads(raw.decode("utf-8"))


def clean(value: object, limit: int = 100) -> str:
    if not isinstance(value, str):
        return ""
    value = re.sub(r"[^A-Za-z0-9 ._:/+-]", "", value)
    return value[:limit]


def direct_pypi_requirements() -> list[str]:
    path = Path(__file__).resolve().parents[1] / "requirements.txt"
    names: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http:")):
            continue
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        if match:
            names.add(re.sub(r"[-_.]+", "-", match.group(1)).lower())
    if not names or len(names) > MAX_PACKAGES:
        raise ValueError("requirements inventory is empty or exceeds the package limit")
    return sorted(names)


def main() -> int:
    now = datetime.now(timezone.utc)
    kev_records: list[dict] = []
    kev_available = False
    lines = [
        "# AEGIS public threat-watch report",
        "",
        f"- Checked: {now.isoformat()}",
        "- Scope: public CISA KEV catalog and OSV package-level records for direct PyPI requirements.",
        "- Safety: read-only; no package installation, exploit testing, automatic fixes, issue creation, or deployment.",
        "",
    ]
    lines += advisory_report_lines()
    failures: list[str] = []

    try:
        kev = fetch(CISA_URL)
        records = kev.get("vulnerabilities") if isinstance(kev, dict) else None
        if not isinstance(records, list) or len(records) > 20000:
            raise ValueError("CISA KEV schema or record count was invalid")
        kev_records = records
        kev_available = True
        cutoff = (now - timedelta(days=7)).date()
        recent = []
        for item in records:
            if not isinstance(item, dict):
                continue
            date_text = item.get("dateAdded")
            try:
                date_added = datetime.strptime(date_text, "%Y-%m-%d").date()
            except (TypeError, ValueError):
                continue
            if date_added >= cutoff:
                cve = item.get("cveID", "")
                if isinstance(cve, str) and re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
                    recent.append((date_text, cve, clean(item.get("vendorProject")), clean(item.get("product"))))
        recent.sort(reverse=True)
        lines += ["## CISA Known Exploited Vulnerabilities", "", f"- Feed status: successful; catalog records: {len(records)}", f"- Entries added in the last 7 days: {len(recent)}"]
        if recent:
            lines += ["", "| Date added | CVE | Vendor | Product |", "|---|---|---|---|"]
            for date_text, cve, vendor, product in recent[:20]:
                lines.append(f"| {date_text} | {cve} | {vendor} | {product} |")
        else:
            lines.append("- No catalog additions were dated within the last 7 days.")
    except (HTTPError, URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        failures.append("CISA KEV: " + clean(str(exc), 180))
        lines += ["## CISA Known Exploited Vulnerabilities", "", "- Feed status: unavailable or invalid; no conclusion can be drawn."]

    try:
        packages = direct_pypi_requirements()
        query = {"queries": [{"package": {"name": name, "ecosystem": "PyPI"}} for name in packages]}
        osv = fetch(OSV_URL, data=json.dumps(query).encode("utf-8"))
        results = osv.get("results") if isinstance(osv, dict) else None
        if not isinstance(results, list) or len(results) != len(packages):
            raise ValueError("OSV response schema did not match the request")
        found = []
        for name, result in zip(packages, results):
            vulns = result.get("vulns", []) if isinstance(result, dict) else None
            if not isinstance(vulns, list):
                raise ValueError("OSV vulnerability list was invalid")
            for vuln in vulns[:100]:
                if isinstance(vuln, dict) and isinstance(vuln.get("id"), str) and re.fullmatch(r"[A-Z][A-Z0-9_-]{1,39}", vuln["id"]):
                    found.append((name, vuln["id"], clean(vuln.get("summary"), 180)))
        lines += ["", "## OSV package-level advisories", "", f"- Feed status: successful; direct requirements checked: {len(packages)}", f"- Advisory records returned: {len(found)}", "- Important limitation: requirements use version ranges, not exact resolved versions; package-level matches are leads, not proof of exposure."]
        if found:
            lines += ["", "| Direct dependency | Advisory | Summary |", "|---|---|---|"]
            for name, vuln_id, summary in found[:50]:
                lines.append(f"| {name} | {vuln_id} | {summary} |")
        else:
            lines.append("- No package-level advisory records were returned for the listed direct dependencies.")
    except (HTTPError, URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        failures.append("OSV: " + clean(str(exc), 180))
        lines += ["", "## OSV package-level advisories", "", "- Feed status: unavailable or invalid; no conclusion can be drawn."]

    lines += [
        "",
        "## Triage and core-values guardrails",
        "",
        "- Treat feed matches as leads. Verify affected versions, reachable code paths, and vendor guidance before calling an issue an AEGIS vulnerability.",
        "- No match does not prove safety; transitive dependencies, runtime images, operating systems, and hosting layers are outside this direct-requirements check.",
        "- Protect life: prioritize credible, actively exploited issues that could affect availability or user safety.",
        "- Prevent harm: do not run exploits, install suspect packages, retaliate, or make automatic production changes.",
        "- Act responsibly: preserve source links and uncertainty; require human review, tests, rollback planning, and explicit approval for changes.",
        "- This is a six-hour scheduled feed check, not continuous real-time monitoring or an AI self-learning system.",
    ]
    lines += ["", "## AEGIS priority vulnerability watch", "",
        "This fixed watchlist is a triage aid, not proof that AEGIS or any connected device is affected.",
        "The CISA KEV column reflects whether the CVE appeared in the catalog returned by this run.",
        ""]
    kev_ids = {
        item.get("cveID") for item in kev_records
        if isinstance(item, dict) and isinstance(item.get("cveID"), str)
    }
    lines += ["| CVE | CISA KEV | Issue and scope | Current triage guidance | Reference |",
              "|---|---|---|---|---|"]
    for cve, details in PRIORITY_WATCHLIST.items():
        listed = "Listed" if cve in kev_ids else ("Not found in this feed snapshot" if kev_available else "Unknown (feed unavailable)")
        name = clean(details["name"], 120)
        scope = clean(details["scope"], 180)
        assessment = clean(details["assessment"], 240)
        reference = details["reference"]
        lines.append(f"| {cve} | {listed} | {name}; {scope} | {assessment} | [Advisory]({reference}) |")

    if failures:
        lines += ["", "## Source failures", ""] + [f"- {item}" for item in failures]

    report = "\n".join(lines) + "\n"
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as stream:
            stream.write(report)
    else:
        print(report)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
