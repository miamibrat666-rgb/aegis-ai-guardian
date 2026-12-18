# Emergency Review Module

## Purpose
The AEGIS Emergency Review Module is a conservative workflow for routing serious safety signals to trained human reviewers. It does not decide guilt, autonomously contact law enforcement, or authorize surveillance.

## Workflow
1. An authorized AEGIS integration submits a signal and an access-controlled evidence reference.
2. AEGIS opens a pending case. Model confidence is contextual metadata, never proof.
3. A trained reviewer examines source material, context, reliability, and potential false positives.
4. The reviewer records one of: pending, needs more context, no action, or escalation approved.
5. A referral packet can be prepared only after a named reviewer documents rationale, the applicable legal basis, and an authorized recipient.
6. A separate authorized human process decides whether and how to transmit the packet under applicable law and emergency procedures.

## Immediate danger
This prototype does not replace emergency services or a provider's established emergency-response process. Integrations must display and follow the appropriate local emergency procedure when there is a credible, imminent threat. Do not delay urgent help while waiting for this module.

## Privacy and evidence
- Keep raw content out of routine logs and case metadata.
- Store evidence separately in an encrypted, access-controlled evidence vault.
- Use least-privilege access, access logs, retention limits, legal holds where required, and secure deletion.
- Record provenance and integrity hashes; never alter source evidence.
- Disclose only information necessary for the authorized purpose.
- Provide correction and appeal mechanisms where appropriate.

## Guardrails
- No guilt determinations or automated punishment.
- No reporting based only on a classifier score or unverified model-generated summary.
- No covert monitoring or collection outside authorized integrations.
- No automatic transmission to law enforcement in this prototype.
- Human review must account for context, satire, fiction, quotation, self-reporting, and mistaken identity.
- Escalation decisions require jurisdiction-specific legal and policy review.

## Prototype status
This is an early reference implementation, not a production incident-response service. Before deployment, add authenticated reviewer identities, role-based access, tamper-evident audit events, secure evidence-vault integration, retention controls, abuse testing, independent security review, and jurisdiction-specific legal review.
