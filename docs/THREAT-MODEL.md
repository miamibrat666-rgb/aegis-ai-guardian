# AEGIS Threat Model
**Status:** Initial working document, version 0.1

## Assets to protect
- People interacting with AI systems, including minors and vulnerable users.
- Credentials, private conversations, personal data, and account access.
- AI provider infrastructure, connected tools, and customer applications.
- Integrity of policy rules, audit records, threat indicators, and software updates.
- The availability and fairness of protective services.

## Threat scenarios
AEGIS should be evaluated against:
- AI-assisted fraud, impersonation, phishing, and social engineering.
- Harassment, stalking, coercion, and targeted abuse.
- Requests for violent wrongdoing or exploitation.
- Non-consensual exposure or misuse of private information.
- Malicious or unauthorized tool use, data exfiltration, and account compromise.
- Prompt injection and attempts to bypass safety policy.
- Abuse of reporting systems, false accusations, and denial-of-service.
- Supply-chain compromise, poisoned threat feeds, and tampered updates.
- Overblocking, discriminatory outcomes, and privacy-invasive monitoring.

## Trust boundaries
- User device to Personal Shield.
- Application to provider gateway.
- Gateway to model and tools.
- Provider to optional threat-intelligence service.
- Operators and reviewers to audit data.
- Build/release pipeline to deployed software.

Treat content from users, models, tools, websites, and shared feeds as untrusted input. Authenticate services and sign releases and threat feeds.

## Abuse resistance
- Use least-privilege tool credentials and scoped tokens.
- Require explicit authorization for consequential external actions.
- Separate detection from enforcement.
- Rate-limit reporting and protect against coordinated false reports.
- Do not expose detailed detection thresholds that enable easy evasion.
- Require multiple signals and human review for high-impact actions.
- Keep emergency isolation local to the participating gateway.
- Provide appeal, correction, and recovery procedures.

## Privacy and retention
- Collect the minimum event data needed for security and debugging.
- Prefer coarse risk labels and short-lived random event IDs.
- Do not centralize raw prompts, private messages, or identity data by default.
- Define retention periods, access controls, deletion processes, and audit access before any pilot.
- Obtain informed consent and meet applicable privacy, child-safety, and data-protection requirements.

## Known limitations
- Classifiers are probabilistic and can miss novel or encoded abuse.
- Context can be ambiguous; benign research and safety work can resemble harmful requests.
- Detection performance varies by language, culture, and accessibility needs.
- AEGIS cannot protect systems that do not integrate with it.
- No single automated score establishes intent, guilt, or imminent danger.

## Required validation
Before production use: independent penetration testing, adversarial evaluation, privacy impact assessment, bias and accessibility testing, incident-response exercises, and published false-positive/false-negative rates. A failed or unavailable detector must not be marketed as protection.
