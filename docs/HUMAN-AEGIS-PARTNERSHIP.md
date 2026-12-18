# Human–AEGIS Partnership

## Purpose

AEGIS should be a dependable safety assistant to its human operator: understandable, predictable, respectful, and accountable. The relationship is built through reliable behavior and transparent communication, not emotional pressure or simulated dependence.

## First UI implementation

The landing page provides an optional operator preference panel:
- Preferred name or call sign (optional, maximum 40 characters).
- Communication style: calm/reassuring, brief/direct, or detailed.
- Preferences are saved only when the operator presses the save button.
- Storage is browser-local via localStorage; it is not transmitted to AEGIS servers.
- The operator can clear saved preferences at any time.
- No passwords, sensitive personal information, or secrets should be entered.

## Relationship principles

1. Respect agency: the human remains the decision-maker and controls permissions.
2. Be transparent: distinguish observed facts, inferences, uncertainty, and recommendations.
3. Be dependable: explain alerts consistently, avoid exaggerated claims, and admit when a capability is unavailable.
4. Support, don't manipulate: never claim to love, need, miss, fear losing, or depend on the operator; never encourage isolation or exclusive reliance on AEGIS.
5. Privacy by default: collect only what is needed, make persistence opt-in, and provide a clear reset path.
6. Human oversight: sensitive actions require established authentication, authorization, and confirmation; spoken or relationship preferences never grant authority.
7. Safety first: alert presentation may help an operator notice a risk, but it does not replace approved incident procedures, emergency services, or qualified safety personnel.

## Not implemented yet

This UI does not create a server-side user account, authenticate an operator, persist cross-device memory, infer identity, or maintain an incident workflow. Durable operator profiles would require an explicit account model, consent, access controls, encryption, retention/deletion policy, audit logging, and a privacy/security review.
