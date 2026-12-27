# AEGIS Child Safety Watch — Design Proposal

**Status:** Design proposal only. Not implemented, deployed, or connected to household devices.
**Principles:** Protect life. Prevent harm. Act responsibly.

## Purpose and scope

Child Safety Watch is a consent-based, adult-supervised safety layer covering:
1. Online and connected-device risks.
2. Physical home-safety risks.

It is a decision-support and education feature, not a substitute for active adult supervision, emergency services, professional safeguarding support, or certified life-safety equipment.

## Non-negotiable safeguards

- No covert recording, microphone/camera activation, keystroke logging, hidden message reading, or secret location tracking.
- Collect the minimum data needed. Prefer device security events and user-submitted reports over content inspection.
- Do not infer abuse, grooming, bullying, intent, or guilt from a single signal. Explain uncertainty and possible benign explanations.
- No automated confrontation, public accusation, law-enforcement report, account change, device shutdown, router block, or physical intervention.
- A responsible adult reviews alerts and chooses any response. A child-facing explanation should be age-appropriate and non-punitive.
- Separate child profiles and guardian permissions; disclose what is monitored in plain language. Respect applicable consent, privacy, and child-protection laws.
- Protect alert records with access controls, encryption in transit/at rest, short configurable retention, and an auditable access history. Avoid retaining message contents or precise location histories.
- Do not use facial recognition, emotion inference, biometric identification, or generalized behavioral scoring.
- Do not change the approved AEGIS avatar or core governance rules.

## Online and device safety

### Candidate signal sources (opt-in and documented)
- Browser or DNS security events from a guardian-configured protection service: known phishing, malware, scam, and clearly age-inappropriate destinations.
- Device security alerts supplied by the operating system or a reputable endpoint-protection product.
- Child- or guardian-submitted reports, including a URL or a short description.
- Public threat intelligence used only to enrich known malicious-domain or malware indicators.

Do not inspect private messages, photos, calls, browsing content, or social accounts by default. A future integration requiring content access needs a separate privacy, legal, and child-safeguarding review and explicit informed consent.

### Alert categories
- **High confidence:** known malware/phishing indicator or a verified device security warning.
- **Needs adult review:** suspicious contact or possible exploitation concern reported by a child/adult; show the exact reported facts, not a conclusion.
- **Wellbeing support:** bullying or harmful-content concern voluntarily reported by a child or guardian.

Each alert includes source, timestamp, confidence/limitations, a plain-language explanation, and safe next steps. Avoid alarming language.

## Physical home safety

Use only approved, visible, purpose-limited safety sensors and integrations, such as:
- Smoke/CO alarms and their official alarm-state integrations.
- Water-leak sensors.
- Door/window contact sensors used transparently for household safety.
- Environmental sensors for temperature or other hazards.

Do not use cameras, microphones, facial recognition, or continuous child-location tracking as the default. Do not claim a sensor is monitored unless a tested integration and alert-delivery path exist.

For life-safety alarms, direct occupants to the alarm manufacturer's instructions and emergency services. AEGIS must not silence, reset, or override alarms, locks, medical devices, or safety systems.

## Alert handling

1. Receive a documented signal from an authorized integration or a voluntary report.
2. Validate source, timestamp, freshness, and integrity; reject malformed or stale events.
3. Classify the event using transparent, testable rules. Do not let an AI model make a high-stakes finding about a person.
4. Present evidence and uncertainty to the authorized adult.
5. Offer proportionate, non-punitive guidance. Require adult confirmation for any consequential action.
6. Record only the minimum audit metadata and the adult's decision.

If someone appears to be in immediate danger, tell the adult to contact local emergency services. AEGIS is not an emergency dispatch system.

## Initial implementation phases

### Phase 1 — Offline design and tests
- Define event schemas with no message bodies, photos, audio, or precise child location.
- Build a local mock alert dashboard using synthetic events only.
- Add tests for stale events, spoofed sources, duplicate alerts, false positives, permission failures, and audit access.
- Add child-readable explanations and guardian-facing review controls.

### Phase 2 — Limited opt-in integrations
- Integrate one official device-security event source and one certified home-safety alert source in a test environment.
- Verify authentication, least-privilege permissions, encryption, delivery latency, failure handling, and data deletion.
- Conduct privacy and child-safeguarding review before any real child profile is enabled.

### Phase 3 — Independent review
- Threat-model guardian account takeover, insider misuse, false reports, sensor spoofing, alert fatigue, and data exposure.
- Obtain independent security and privacy review; test with synthetic data before a controlled pilot.
- Publish limitations and a clear opt-out/deletion procedure.

## Acceptance criteria

- No hidden sensors or unannounced collection.
- No private-message or media inspection in the initial release.
- Every alert identifies its source and uncertainty.
- No high-impact action can occur without an authorized adult's explicit confirmation.
- Missing, stale, or disconnected integrations are clearly reported as unavailable—not represented as safe.
- A failed alert-delivery path is visible and tested.
- Synthetic tests cover false positives, false negatives, permissions, data retention, deletion, and audit access.
- No production readiness claim until independent review and real integration tests pass.

## Current limitations

This document does not create a functioning monitoring system. The current AEGIS repository does not thereby gain access to the user's router, phones, televisions, sensors, or household. No continuous monitoring, emergency notification, or physical protection is active. Any such capability requires separately configured, tested, authorized integrations and human oversight.
