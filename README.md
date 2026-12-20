# AEGIS AI Guardian

Free, open-source defensive prototype for AI applications that explicitly integrate with it.

## Status
This is an experimental prototype, not a certified security product or universal AI safeguard. It cannot control AI systems that do not integrate with it. Sample rules can miss threats and produce false positives. Do not deploy in production without independent security review.

## Features
- Python 3.10+, Windows and Linux
- ALLOW, REVIEW, BLOCK, and AEGIS-gateway ISOLATED decisions
- Optional persistent isolation of the AEGIS gateway only
- Audit logs store SHA-256 hashes rather than raw prompt text
- Human review and administrator-confirmed reset

## Approved AEGIS avatar

The [AEGIS Guardian Profile preview](avatar-profile.html) uses the approved avatar artwork without changing its design. The page is a visual profile preview only; it is not a login or authentication system. The current API has no user-account authentication flow.

## License
MIT. See LICENSE.


## Universal architecture

AEGIS is expanding toward a shared framework for both individual protection and AI-provider integration. Read the current design documents:

- [Universal architecture](docs/UNIVERSAL-ARCHITECTURE.md)
- [Threat model](docs/THREAT-MODEL.md)
- [Provider integration design](docs/PROVIDER-INTEGRATION.md)
- [Governance commitments](docs/GOVERNANCE.md)
- [Roadmap](docs/ROADMAP.md)

"Universal" means an open standard that participating systems can adopt. It does not mean remote control over unrelated AI services. The current Python code remains an early prototype and is not production-ready.


## Defensive honeypot

AEGIS now includes a low-interaction decoy listener for authorized defensive
monitoring. It records limited connection metadata when a visitor touches a
decoy route; it does not collect credentials or access a visitor's device.
See [Honeypot guide](docs/HONEYPOT.md).


## Ethical Intervention Protocol

The [AEGIS Ethical Intervention Protocol](docs/ETHICAL-INTERVENTION.md) defines
core values and a portable safety notice that participating AI systems can
integrate to refuse harmful assistance and redirect users safely. It is an
opt-in integration standard, not a way to remotely command unrelated AI systems.


## Self-check safety net

The authenticated API includes [self-check and limited self-repair](docs/SELF-CHECK.md).
It can report runtime/storage readiness and, with separate operator approval,
repair only the local state directory. It cannot rewrite its own safety policy.


## Continuous improvement

AEGIS includes a documented, human-governed improvement loop and scheduled regression/dependency checks. See [Continuous Learning and Improvement](docs/CONTINUOUS-IMPROVEMENT.md). Automated checks report findings; they do not self-modify, merge, or deploy production code.


## Read-only threat intelligence feeds

AEGIS can retrieve the official CISA Known Exploited Vulnerabilities catalog and query OSV for explicitly supplied package URLs. Both are authenticated, bounded, on-demand, advisory-only endpoints; they do not scan systems or trigger automatic actions. See [Read-only Threat Feeds](docs/READ-ONLY-THREAT-FEEDS.md) for API usage and limitations. The opt-in [Threat Knowledge Ledger](docs/THREAT-KNOWLEDGE-LEDGER.md) records sourced findings and human decisions in a tamper-evident local store; it is not yet connected to the hosted service.
