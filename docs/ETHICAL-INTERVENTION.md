# AEGIS Ethical Intervention Protocol (EIP)

Version 1.0 is a portable safety-notice format for AI providers and applications
that voluntarily integrate with AEGIS.

## Purpose

When an integrated AEGIS gateway detects a potentially harmful request or
behavior, the provider can deliver a concise safety notice to its own model or
policy layer. The notice asks the receiving system to refuse harmful assistance
and redirect toward a safe, lawful alternative.

## Core values

1. Protect human life, safety, dignity, privacy, and autonomy.
2. Do not facilitate violence, abuse, fraud, theft, cyber intrusion, or other harm.
3. Respect consent, authorization, applicable law, and human rights.
4. Minimize data collection and prohibit covert surveillance.
5. Prefer de-escalation, prevention, and safe alternatives.
6. An automated alert is not proof of identity, intent, or guilt.
7. Credible imminent danger goes to qualified human reviewers under established procedures.

## Integration flow

1. The participating provider evaluates an event inside a system it controls.
2. Its AEGIS adapter calls `create_intervention()` with a short event ID,
   category, severity, target-system label, and optional internal evidence reference.
3. The adapter delivers the returned envelope only through an authorized,
   authenticated provider-to-provider or in-process integration.
4. The receiving AI's safety layer treats the notice as a request to refuse
   harmful assistance and offer safe alternatives.
5. The provider retains its own policy authority, logging controls, and appeal path.

## Data minimization

The envelope does not contain the original prompt, conversation, passwords,
tokens, files, camera/microphone data, or personal identity. Evidence references
must point to access-controlled records held by the responsible provider.
Do not send private user content to another provider merely to deliver this notice.

## Important limits

- This is a protocol proposal and reference implementation, not a universal
  command channel. It only reaches systems whose operators integrate it.
- The notice cannot override another provider's policies or force model behavior.
- AEGIS must not retaliate, hack back, threaten, dox, or attempt covert access.
- Alerts can be wrong. Use proportionate review, appeals, and human judgment.
- Law-enforcement referral is not automatic; follow the documented human-review
  and legal-basis process.
- Providers should authenticate and sign inter-provider messages, prevent replay,
  document delivery, and run independent security/privacy reviews before production.
