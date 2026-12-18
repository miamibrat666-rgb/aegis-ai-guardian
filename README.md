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

## License
MIT. See LICENSE.
