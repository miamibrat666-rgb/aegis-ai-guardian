# Static-analysis findings and remediation

The malware/supply-chain workflow initially failed on four Bandit findings.

## B108: hardcoded temporary directory

The API previously defaulted its state directory to `/tmp/aegis-state`. That path is shared temporary storage and is not a suitable default for state that can contain isolation state and audit records.

The API now defaults to a user-owned path under `~/.local/state/aegis-state`. Deployments that need durable state must explicitly set `AEGIS_STATE_DIR` to a persistent, access-controlled mount. The same helper is used by startup, self-check, and the explicitly approved self-repair endpoint so those operations cannot silently target different directories.

## B310: urllib urlopen

The provider adapter validates that remote endpoints use HTTPS and permits plain HTTP only for loopback. Bandit nevertheless flags `urllib.request.urlopen` because its URL-handler behavior is broad.

The adapter uses the existing `httpx` dependency, explicitly disables redirects, requests identity encoding, and reads the response through the raw streaming interface. It rejects any non-identity content encoding and enforces a 64 KB response-body limit before JSON parsing. Both the declared content length and the actual streamed byte count are checked. Transport, status, malformed JSON, encoding, and size-limit failures continue to fail closed.

## HTTPX advisory mitigation note

Public records published in December 2026 describe resource-exhaustion risks involving response decompression and long content-encoding chains in HTTPX. The available advisory records do not identify a package ecosystem or a confirmed upstream patched release. A dependency pin alone would therefore be speculative.

The adapter-level mitigation above avoids automatic response decompression for this request path and rejects encoded responses. It is defense in depth, not proof that every HTTPX use in the application is unaffected or that the upstream library is patched. Re-check the upstream advisories and resolved dependency inventory when a package-specific fixed version is published. Other HTTPX call sites must be reviewed separately.

## Validation

The regression tests cover:
- user-scoped default state location and explicit `AEGIS_STATE_DIR` override;
- adapter request URL, bearer header, JSON payload, identity encoding, and disabled redirects;
- redirect, transport, compressed-response, malformed-length, declared-size, and streamed-size failures stopping the protected operation;
- fail-closed behavior for non-ALLOW decisions.

Run locally:

```sh
python -m pytest -q
python -m bandit --recursive aegis scripts --severity-level medium --confidence-level medium
```

This change does not alter hosted configuration, secrets, production state, or deployment behavior. Hosted persistent storage remains an operator configuration requirement.
