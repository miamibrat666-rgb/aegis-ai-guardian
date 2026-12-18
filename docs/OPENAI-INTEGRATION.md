# OpenAI-compatible application integration

This is an **opt-in application-side preflight**, not a connection to OpenAI's
hosted ChatGPT service and not an OpenAI endorsement or partnership. AEGIS
cannot change or control a provider's hosted model. The operator of an
application that uses an OpenAI API client must add the preflight call to code
they control.

## 1. Configure the application

Install this repository as a Python package in your application, then configure
these values in the application's secret manager (never commit or paste keys):

- `AEGIS_API_URL=https://aegis-ai-guardian-api.onrender.com`
- `AEGIS_API_KEY=<the AEGIS inspection key configured by the AEGIS operator>`

The AEGIS key must be at least 32 characters. Keep it server-side. Do not put
it in browser code, mobile apps, prompts, logs, or source control. Use a
separate least-privilege key for each integration where possible.

## 2. Gate a model call you control

```python
from openai import OpenAI
from aegis.provider_adapter import require_allow, AEGISAdapterError

client = OpenAI()  # reads OPENAI_API_KEY from the application's secret store

def protected_response(user_text: str):
    # Explicitly sends user_text to the configured AEGIS service.
    # Any REVIEW, BLOCK, ISOLATED, timeout, or service error stops this call.
    require_allow(user_text)
    return client.responses.create(
        model="YOUR_APPROVED_MODEL",
        input=user_text,
    )
```

Replace the model placeholder with a model available to your account. Handle
`AEGISReviewRequired`, `AEGISRequestBlocked`, and `AEGISAdapterError` in
your application. A review result should go to an authorized human review
workflow; do not silently convert it to ALLOW.

## 3. Important limits and privacy

- The adapter sends the exact text passed to `require_allow` to AEGIS over
  HTTPS. Do not send secrets, credentials, private records, or unrelated
  conversation history. Minimize and redact content before inspection where
  feasible and permitted.
- AEGIS currently uses a small experimental rule set. `ALLOW` means only
  that no current example rule matched; it is **not** a safety guarantee.
  Continue to use the model provider's safeguards, tool permissions, output
  checks, abuse monitoring, and human oversight.
- This check must run before the model call and before consequential tool
  actions. A preflight alone cannot validate generated output or guarantee
  safety throughout a conversation.
- If AEGIS is unavailable or returns an unexpected response, this adapter
  fails closed. Your application should present a safe retry or human-support
  path, not bypass the check automatically.
- Do not use AEGIS results to identify, accuse, surveil, or automatically
  report a person. Keep any security telemetry proportionate and lawful.

## 4. What is and is not connected

Adding this adapter to an application creates a connection only for that
application after its operator configures credentials and deploys the code.
It does not connect OpenAI, ChatGPT, Google Gemini, Anthropic Claude, or
Microsoft Copilot globally. Each provider or application must authorize and
implement its own integration. No external provider participant is implied.
