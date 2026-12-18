# AEGIS Worldwide Open Participation and Consultation Plan

## Public invitation

AEGIS invites AI developers and providers, independent researchers, cybersecurity teams, civil-society groups, accessibility and human-rights organizations, standards bodies, and members of the public worldwide to review the design and contribute proposals.

This is an open technical and governance project. No AI system is presumed to have joined, endorsed, or received this invitation merely because this repository is public. Participation is voluntary and requires a human organization or operator to review and accept the terms.

## What contributors are asked to provide

1. **Threat detection:** safe ways to identify harmful AI use, abuse of AI systems, and attacks on AI infrastructure.
2. **Interoperability:** open schemas and protocols for authenticated, privacy-preserving exchange of defensive advisories.
3. **Verification:** methods to corroborate reports and defend against false alerts, poisoning, replay, and compromised members.
4. **Privacy and rights:** data minimization, consent, retention, transparency, appeal, accessibility, and safeguards against surveillance or discrimination.
5. **Human response:** accountable incident triage, emergency support, and lawful escalation processes.
6. **Evaluation:** reproducible test suites, independent audits, bias evaluation, and published limitations.
7. **Resilience:** secure membership, key rotation, revocation, fail-safe behavior, and recovery from coordinator outages.

Submissions should include the problem, proposed design, threat assumptions, failure modes, privacy implications, test plan, and implementation status. Do not include private user conversations, personal data, credentials, exploit payloads against real targets, or confidential information.

## Worldwide operating model

AEGIS should be federated rather than centrally controlling. Participating organizations operate their own nodes and retain control of their own systems and data. The coordination layer distributes signed, expiring defensive advisories; each receiver independently validates and decides whether to act locally.

There is no global kill switch, universal surveillance, autonomous law-enforcement reporting, or remote control of member systems. Serious interventions require accountable human decision-making and applicable legal authority.

## Proposed participation stages

- **Observer:** review public documents and submit feedback; no credentials or private data access.
- **Research contributor:** submit tests, threat models, code, or governance proposals.
- **Pilot operator:** run a test node using synthetic data and a unique credential, after completing the security checklist.
- **Production participant:** only after independent security/privacy review, durable storage, key lifecycle controls, incident response staffing, legal review, and a signed participation agreement.

## Current state and honest limitations

The repository contains a prototype advisory coordinator and a Python member client. This is not yet a worldwide network. There are no confirmed external AI-provider members, no global operations center, no persistent shared advisory database, and no staffed 24/7 response capability. The hosted pilot currently uses in-memory state and must be treated as experimental. Do not use it as an emergency service or production threat-intelligence source.

The hosted pilot and client are starting points for synthetic testing. Before onboarding real organizations, the project needs durable transactional storage, multi-instance coordination, robust member identity and revocation, independent security review, privacy/legal review, published governance, and an accountable incident-response organization.

## First global milestone

Recruit two or more independent organizations to run separate test nodes. Exchange only synthetic advisories, test forged/expired/replayed/poisoned alerts, measure false positives, and publish the results. Only after independent review should the project expand membership.

## How to contribute

Open a GitHub issue with a clear title such as Proposal, Research, Security, or Governance. Include a concise summary, supporting evidence or references, risks, and a reproducible validation plan. Security vulnerabilities should be reported privately through GitHub's repository security reporting feature rather than posted as exploit details in a public issue.
