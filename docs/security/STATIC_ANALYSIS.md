# Static-analysis findings and remediation

The malware/supply-chain workflow initially failed on four Bandit findings.

## B108: hardcoded temporary directory

The API previously defaulted its state directory to `/tmp/aegis-state`. That path is shared temporary storage and is not a suitable default for state that can contain isolation state and audit records.

The API now defaults to a user-owned path under `~/.local/state/aegis-state`. Deployments that need durable state must explicitly set `AEGIS_STATE_DIR` to a persistent, access-controlled mount. The same helper is used by startup, self-check, and the explicitly approved self-repair endpoint so those operations cannot silently target different directories.

## B310: urllib urlopen

The provider adapter validates that remote endpoints use HTTPS and permits plain HTTP only for loopback. Bandit nevertheless flags `urllib.request.urlopen` because its URL-handler behavior is broad.

The adapter now uses the already-required `httpx` dependency, checks HTTP status, and explicitly disables redirects. This prevents an inspection request carrying an authorization header from being transparently redirected to a different origin. Transport and response failures continue to fail closed.

## Validation

The regression tests cover:
- user-scoped default state location and explicit `AEGIS_STATE_DIR` override;
- adapter request URL, bearer header, JSON payload, and disabled redirects;
- redirect and transport failures stopping the protected operation.

Run locally:

```sh
python -m pytest -q
python -m bandit --recursive aegis scripts --severity-level medium --confidence-level medium
```

This change does not alter hosted configuration, secrets, production state, or deployment behavior. Hosted persistent storage remains an operator configuration requirement.
