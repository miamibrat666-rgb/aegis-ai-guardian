"""Read-only threat-intelligence clients for trusted public feeds.

Only fixed HTTPS endpoints are contacted. Feed content is treated as untrusted data:
it is schema-checked, size-bounded, summarized, and never interpreted as commands.
"""
from datetime import datetime, timezone
import re
from typing import Any

import httpx

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
MAX_FEED_BYTES = 8 * 1024 * 1024
MAX_KEV_RECORDS = 20_000
MAX_OSV_PACKAGES = 50
_TIMEOUT = httpx.Timeout(10.0, connect=5.0)
_PURL_RE = re.compile(r"^pkg:[a-z0-9.+-]+/[A-Za-z0-9._+%~-]+(?:@[A-Za-z0-9._+:%~-]+)?(?:\?.*)?$")


class ThreatFeedError(ValueError):
    """A trusted feed was unavailable or did not match its expected schema."""


def _bounded_text(value: Any, limit: int = 500) -> str:
    if not isinstance(value, str):
        return ""
    # Remove control characters and bound untrusted upstream text.
    return "".join(ch for ch in value if ch >= " " or ch in "\t").strip()[:limit]


def parse_kev_payload(payload: Any) -> dict:
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ThreatFeedError("CISA KEV feed has an invalid schema.")
    records = payload["vulnerabilities"]
    if len(records) > MAX_KEV_RECORDS:
        raise ThreatFeedError("CISA KEV feed exceeds the record limit.")
    items = []
    for item in records:
        if not isinstance(item, dict):
            continue
        cve = item.get("cveID")
        if not isinstance(cve, str) or not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            continue
        items.append({
            "cve_id": cve,
            "vendor": _bounded_text(item.get("vendorProject"), 120),
            "product": _bounded_text(item.get("product"), 120),
            "vulnerability": _bounded_text(item.get("vulnerabilityName"), 240),
            "date_added": _bounded_text(item.get("dateAdded"), 20),
            "due_date": _bounded_text(item.get("dueDate"), 20),
            "known_ransomware_use": _bounded_text(item.get("knownRansomwareCampaignUse"), 20),
            "required_action": _bounded_text(item.get("requiredAction"), 500),
            "description": _bounded_text(item.get("shortDescription"), 500),
            "source": "CISA_KEV",
            "automatic_action": False,
        })
    return {
        "source": "CISA_KEV",
        "catalog_version": _bounded_text(payload.get("catalogVersion"), 40),
        "date_released": _bounded_text(payload.get("dateReleased"), 40),
        "record_count": len(items),
        "items": items,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "automatic_actions": False,
        "human_review_required": True,
    }


def fetch_cisa_kev(client: httpx.Client | None = None) -> dict:
    owned = client is None
    client = client or httpx.Client(timeout=_TIMEOUT, follow_redirects=False)
    try:
        response = client.get(CISA_KEV_URL, headers={"Accept": "application/json"})
        response.raise_for_status()
        if len(response.content) > MAX_FEED_BYTES:
            raise ThreatFeedError("CISA KEV feed exceeds the download size limit.")
        try:
            payload = response.json()
        except ValueError as exc:
            raise ThreatFeedError("CISA KEV feed did not contain valid JSON.") from exc
        return parse_kev_payload(payload)
    except (httpx.HTTPError, OSError) as exc:
        raise ThreatFeedError("CISA KEV feed is temporarily unavailable.") from exc
    finally:
        if owned:
            client.close()


def query_osv(packages: list[dict], client: httpx.Client | None = None) -> dict:
    if not isinstance(packages, list) or not packages or len(packages) > MAX_OSV_PACKAGES:
        raise ThreatFeedError("Provide between 1 and 50 package identifiers.")
    normalized = []
    for package in packages:
        if not isinstance(package, dict) or set(package) != {"purl"}:
            raise ThreatFeedError("Each package must contain only a purl field.")
        purl = package.get("purl")
        if not isinstance(purl, str) or len(purl) > 300 or not _PURL_RE.fullmatch(purl):
            raise ThreatFeedError("Package identifiers must be valid package URLs.")
        normalized.append({"package": {"purl": purl}})
    owned = client is None
    client = client or httpx.Client(timeout=_TIMEOUT, follow_redirects=False)
    try:
        response = client.post(
            OSV_QUERYBATCH_URL,
            json={"queries": normalized},
            headers={"Accept": "application/json", "Content-Type": "application/json"},
        )
        response.raise_for_status()
        if len(response.content) > MAX_FEED_BYTES:
            raise ThreatFeedError("OSV response exceeds the download size limit.")
        try:
            payload = response.json()
        except ValueError as exc:
            raise ThreatFeedError("OSV response did not contain valid JSON.") from exc
        results = payload.get("results") if isinstance(payload, dict) else None
        if not isinstance(results, list) or len(results) != len(normalized):
            raise ThreatFeedError("OSV response has an invalid schema.")
        output = []
        for package, result in zip(packages, results):
            if not isinstance(result, dict) or not isinstance(result.get("vulns", []), list):
                raise ThreatFeedError("OSV returned an invalid vulnerability record.")
            vulns = []
            for vuln in result.get("vulns", [])[:100]:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = vuln.get("id")
                if not isinstance(vuln_id, str) or not re.fullmatch(r"[A-Z][A-Z0-9_-]{1,39}", vuln_id):
                    continue
                aliases = vuln.get("aliases", [])
                if not isinstance(aliases, list):
                    aliases = []
                vulns.append({
                    "id": vuln_id,
                    "modified": _bounded_text(vuln.get("modified"), 40),
                    "summary": _bounded_text(vuln.get("summary"), 500),
                    "aliases": [_bounded_text(alias, 40) for alias in aliases[:20] if isinstance(alias, str)],
                    "source": "OSV",
                    "automatic_action": False,
                })
            output.append({"purl": package["purl"], "vulnerabilities": vulns})
        return {
            "source": "OSV",
            "package_count": len(output),
            "results": output,
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "automatic_actions": False,
            "human_review_required": True,
        }
    except (httpx.HTTPError, OSError) as exc:
        raise ThreatFeedError("OSV vulnerability service is temporarily unavailable.") from exc
    finally:
        if owned:
            client.close()
