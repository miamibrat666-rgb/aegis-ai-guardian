"""Curated, advisory-only TURNTAG intelligence for the scheduled report.

This is not a live detector, IOC feed, network scanner, or blocking rule.
"""
SOURCE_URL = "https://www.dragos.com/blog/turntag-ics-malware-struvite"


def advisory_report_lines() -> list[str]:
    """Return safe, human-readable TURNTAG triage guidance."""
    return [
        "## TURNTAG / STRUVITE industrial-control threat",
        "",
        "- Intelligence status: public research summary; advisory only.",
        "- Source: Dragos, published 2026-12-09: " + SOURCE_URL,
        "- Reported target: internet-exposed Rockwell Automation CompactLogix PLCs.",
        "- Campaign context: STRUVITE activity also targeted Rockwell MicroLogix controllers using separate tooling; do not label every campaign action TURNTAG.",
        "- Reported behavior: connect using native industrial protocols, read controller tags, write altered values, and later read tags back to check the changes.",
        "- Reported impact: manipulation of process values, alarm timers, bypass or shutdown states, and alarm notification settings.",
        "- Defensive review: inventory industrial controllers; verify none are directly reachable from the public internet; restrict remote access to approved VPN or jump-host paths; review unexpected EtherNet/IP/CIP sessions and unauthorized tag writes; compare critical values with a trusted baseline.",
        "- Port note: TCP/44818 is used by EtherNet/IP. Monitor and restrict it at appropriate network boundaries; do not blindly block it where legitimate industrial operations depend on it.",
        "- Public indicator status: the Dragos public article reviewed here does not provide a validated IP, domain, file hash, or filename blocklist. No speculative indicators are added.",
        "- Applicability: this is relevant to operators of Rockwell PLCs and OT networks, not evidence that ordinary home routers, phones, or TVs are affected.",
        "- AEGIS capability boundary: this report does not scan networks, inspect PLC traffic, connect to devices, or verify whether any asset is exposed.",
        "- Action policy: alert and human review only; automatic blocking, isolation, device changes, and production actions are disabled.",
        "",
    ]
