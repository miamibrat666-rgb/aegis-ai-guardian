# Child Safety Watch — Offline Prototype

**Status: experimental, local-only prototype. Not deployed, not connected to devices, and not a child-protection or emergency-response service.**

This prototype is a small, deterministic advisory engine. It accepts only enumerated signal codes and source types, then returns a plain-language alert. It does not inspect content, infer intent, identify a person, or take action.

## Included synthetic scenarios

- A child or adult reports a suspicious link, phishing attempt, cyberbullying concern, or possible exploitation concern.
- An approved device integration reports a malware warning (the integration is not included).
- An approved home sensor reports smoke, carbon monoxide, water leak, unsafe temperature, or door/window status (sensor integrations are not included).

All demo events are fictional. A signal is not proof of wrongdoing or proof of an emergency. The child-safety concern category is a prompt for a calm, supportive adult check—not an accusation or automated finding.

## Hard limits

- No reading private messages, browsing history, photos, microphone, camera, keystrokes, or location.
- No covert monitoring, tracking, biometric/emotion inference, or collection of names, addresses, URLs, or raw message content.
- No network calls, device/sensor integrations, persistent event storage, or background monitoring.
- No automated blocking, isolation, shutdown, account changes, confrontation, or emergency dispatch.
- Every alert requires adult review. Unknown signals and unsupported source/signal combinations are rejected.

## Run locally

From the repository root, with the project's Python dependencies installed:

```bash
PYTHONPATH=. python scripts/child_safety_watch_demo.py
python -m pytest -q tests/test_child_safety_watch.py
```

The demo prints only synthetic advisory results. The prototype is not wired into the FastAPI service.

## Before any real-world integration

A separate design and approval step is required for each data source. It must include explicit adult/guardian consent, age-appropriate transparency, minimum data collection, access controls, retention/deletion rules, security and privacy review, false-positive/false-negative evaluation, accessibility review, and a safe fallback when sensors or integrations fail. No production use should be claimed until independent review and controlled testing are complete.

For an actual fire, carbon-monoxide alarm, or immediate danger, follow the household emergency plan and contact emergency services. AEGIS does not dispatch help.
