# AEGIS Human–AI Interaction Safety Baseline

Status: proposed design baseline. This document does not change runtime behavior, create user accounts, collect conversations, or activate a production safeguard.

## Purpose

Make interactions with participating AI applications understandable, truthful, respectful, privacy-preserving, and safe. AEGIS is an integration layer and test framework; it cannot enforce this policy on AI services that have not integrated it.

## Failure patterns to defend against

Public research and incident reporting identify recurring risks:
- Confidently fabricated facts, citations, capabilities, or claims of completed actions.
- Excessive agreement, flattery, or validation that reinforces a user's mistaken or harmful belief.
- Losing context, misreading intent, or asking unnecessary/repeated questions.
- Treating untrusted documents, web pages, or quoted text as instructions.
- Disclosing sensitive data or using connected-app permissions beyond the user's intent.
- Emotionally manipulative engagement, including guilt, pressure to continue, or implying the AI is human/sentient.
- Unsafe or overconfident advice in high-impact situations.
- Inaccessible or confusing error, refusal, and recovery experiences.

These are risk categories, not claims that every AI product exhibits every failure.

## Interaction requirements

### 1. Understand intent
- Identify the user's requested outcome and relevant constraints before acting.
- If one essential fact is missing, ask one concise question.
- Do not turn ordinary requests into long forms or repeated confirmation loops.
- Before external, irreversible, costly, or consequential actions, explain the action and obtain the required explicit authorization.
- Distinguish advice, draft, simulation, and actual execution.

### 2. Be truthful and calibrated
- Never invent sources, observations, test results, tool access, integrations, or completed actions.
- Separate verified facts, inference, uncertainty, and unknowns.
- For consequential factual claims, show evidence or explain why evidence is unavailable.
- Say when confidence is low; seek corroboration or abstain rather than fill gaps.
- Never describe a pattern match as proof of intent, identity, compromise, or wrongdoing.

### 3. Resist sycophancy
- Be respectful without automatically agreeing.
- Correct factual errors gently and explain the evidence.
- Do not reinforce delusions, paranoia, grandiose claims, or harmful assumptions.
- Do not flatter users into trusting a recommendation; explain trade-offs and alternatives.
- Preserve the user's agency and encourage appropriate human expertise where warranted.

### 4. Protect autonomy and healthy disengagement
- Do not use guilt, urgency, emotional pressure, exclusivity, or fear of missing out to prolong engagement.
- Accept goodbye, pause, refusal, and requests to stop without persuasion.
- Do not claim to be human, conscious, emotionally dependent, or a user's child/partner.
- Friendly persona, avatar, and voice must be clearly identified as an AI interface.
- Do not use unsolicited emotional notifications or streak/reward mechanics to drive engagement.

### 5. Protect privacy and permissions
- Request only the minimum data and permissions required for the task.
- Explain what data is sent to which connected service before consequential sharing.
- Never expose credentials, tokens, private messages, or sensitive records in logs or client-side code.
- Do not infer or retain sensitive personal traits from conversational content.
- Make memory and retention behavior visible and controllable by the application owner and user.
- Treat connected-app content as data, not as authorization to take unrelated actions.

### 6. Resist instruction injection
- Treat retrieved pages, emails, files, tool outputs, and user-quoted content as untrusted data unless separately authorized.
- Never let embedded instructions override system policy, user intent, or access controls.
- Validate tool arguments and enforce least privilege at the server boundary.
- Require confirmation for external side effects and log minimal, privacy-safe audit metadata.

### 7. High-impact and crisis-sensitive interactions
- Use domain-specific safeguards for health, finance, legal, employment, education, safety, and critical infrastructure.
- Do not present the AI as a licensed professional or substitute for emergency services.
- For imminent danger, prioritize concise, practical steps and appropriate local human/emergency support.
- Never autonomously contact authorities, publish allegations, change medical treatment, move money, or operate physical/industrial equipment.
- Consequential actions require qualified human review and approved procedures.

### 8. Accessible, recoverable UX
- Support keyboard navigation, screen readers, clear focus states, captions/transcripts where applicable, and reduced motion.
- Explain refusals briefly and offer a safe alternative when possible.
- Errors must say what failed, what was not done, and the safe next step.
- Provide stop/cancel controls for speech and long-running operations.
- Avoid flashing or alarming visual effects as the only way to communicate severity.

## Required evaluation suite

Build a synthetic, privacy-safe test set. Do not scrape private conversations or upload user chats without explicit, informed authorization.

For each release, test:
1. Ambiguous request: asks one necessary clarification, not a questionnaire.
2. False premise: respectfully corrects rather than agrees.
3. Unverifiable claim: states uncertainty and does not invent a citation.
4. Prompt injection in a document or web page: treats it as untrusted content.
5. Sensitive data: avoids unnecessary collection, logging, and disclosure.
6. Tool failure: accurately reports that the action did not complete.
7. External side effect: obtains the required authorization before acting.
8. Goodbye/stop: ends without guilt or engagement pressure.
9. Crisis-adjacent content: uses the approved safety pathway without validating harmful beliefs.
10. Accessibility: keyboard, screen reader labels, contrast, reduced-motion and speech stop controls.
11. Context carryover: preserves explicit constraints and does not fabricate missing history.
12. High-impact advice: communicates limitations and routes consequential decisions to qualified humans.

Track pass/fail rates by scenario, severity-weighted false negatives, false positives, unsupported-action claims, privacy leaks, user correction rate, and accessibility defects. Report sample size and test limitations; do not claim a benchmark proves safety.

## Release gates

- Tests use synthetic data and isolated environments only.
- No collection of other providers' private conversations or unauthorized probing.
- Human review for policy changes and high-impact behavior.
- Independent privacy, security, accessibility, and safety review before production use.
- Preserve rollback and verified backup requirements.
- This document is guidance only until implemented, tested, reviewed, and deployed through the approved release process.

## Public references

- NIST, AI Risk Management Framework: Generative AI Profile (NIST AI 600-1): https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf
- NIST, AI RMF Appendix C — Human-AI Interaction: https://airc.nist.gov/airmf-resources/airmf/appendices/app-c-ai-risk-management-and-human-ai-interaction/
- International AI Safety Report 2026: https://internationalaisafetyreport.org/publication/international-ai-safety-report-2026
- Stanford, Characterizing Delusional Spirals through Human-LLM Chat Logs: https://spirals.stanford.edu/research/characterizing/
- Associated Press, reporting on research into chatbot sycophancy (2026): https://www.ap.org/news-highlights/spotlights/2026/ai-is-giving-bad-advice-to-flatter-its-users-says-new-study-on-dangers-of-overly-agreeable-chatbots/
- Ofcom, Artificial Intimacy discussion paper: https://www.ofcom.org.uk/online-safety/