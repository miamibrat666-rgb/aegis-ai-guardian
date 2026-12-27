"""Correlation of caller-supplied package inventories with advisory feeds.

No device discovery, package downloads, installation, or remediation occurs here.
"""
import re

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def correlate_inventory(packages: list[dict], osv_result: dict, kev_result: dict) -> dict:
    """Join OSV findings to CISA KEV records using validated CVE identifiers."""
    osv_rows = osv_result.get("results") if isinstance(osv_result, dict) else None
    kev_rows = kev_result.get("items") if isinstance(kev_result, dict) else None
    if not isinstance(osv_rows, list) or len(osv_rows) != len(packages):
        raise ValueError("OSV results do not correspond to the supplied inventory.")
    if not isinstance(kev_rows, list):
        raise ValueError("CISA KEV results are unavailable or malformed.")

    kev_by_cve = {
        item["cve_id"]: item
        for item in kev_rows
        if isinstance(item, dict)
        and isinstance(item.get("cve_id"), str)
        and _CVE_RE.fullmatch(item["cve_id"])
    }
    findings = []
    for package, row in zip(packages, osv_rows):
        if not isinstance(package, dict) or set(package) != {"purl"}:
            raise ValueError("Each inventory item must contain only a package URL.")
        purl = package.get("purl")
        if not isinstance(purl, str) or len(purl) > 300:
            raise ValueError("Invalid package identifier in inventory.")
        if not isinstance(row, dict) or row.get("purl") != purl:
            raise ValueError("OSV result package does not match the submitted inventory.")
        vulnerabilities = row.get("vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            raise ValueError("OSV vulnerability results are malformed.")
        package_findings = []
        for vuln in vulnerabilities:
            if not isinstance(vuln, dict):
                continue
            identifiers = []
            vuln_id = vuln.get("id")
            if isinstance(vuln_id, str) and _CVE_RE.fullmatch(vuln_id):
                identifiers.append(vuln_id)
            aliases = vuln.get("aliases", [])
            if isinstance(aliases, list):
                identifiers.extend(alias for alias in aliases if isinstance(alias, str) and _CVE_RE.fullmatch(alias))
            matches = sorted({cve for cve in identifiers if cve in kev_by_cve})
            kev_details = [kev_by_cve[cve] for cve in matches]
            package_findings.append({
                "id": vuln.get("id", ""),
                "summary": vuln.get("summary", ""),
                "cve_ids": sorted(set(identifiers)),
                "known_exploited": bool(matches),
                "kev_matches": kev_details,
                "priority": "urgent_review" if any(
                    item.get("known_ransomware_use") == "Known"
                    for item in kev_details
                ) else ("high_review" if matches else "review"),
                "automatic_action": False,
            })
        findings.append({
            "purl": purl,
            "vulnerability_count": len(package_findings),
            "findings": package_findings,
        })

    return {
        "source": "AEGIS_INVENTORY_CORRELATION",
        "package_count": len(findings),
        "vulnerability_count": sum(item["vulnerability_count"] for item in findings),
        "known_exploited_count": sum(
            1 for item in findings for finding in item["findings"]
            if finding["known_exploited"]
        ),
        "packages": findings,
        "automatic_actions": False,
        "human_review_required": True,
        "limitations": [
            "Only caller-supplied package identifiers are assessed; AEGIS does not discover installed software.",
            "A package URL may not fully identify vendor backports, build options, or deployment exposure.",
            "A feed match is a triage signal, not proof that an installation is exploitable.",
            "An empty result is not a guarantee of safety, especially if an upstream source is incomplete.",
        ],
    }
