# Trust registry check

After a credential's signature verifies, Inji Verify checks that its issuer is authorised to issue that credential type. The check is **on by default**.

## Modes

| Mode | Source of truth | Use |
| --- | --- | --- |
| `api` | The trust registry's public read API | Deployments |
| `file` | A JSON file (`classpath:`, `file:` or `https://`) | Development and tests |

In `api` mode the service calls only `GET {base-url}/v1/authorizations/check?issuerId=...&credentialType=...`. It never calls the registry's `/v1/admin/**` endpoints and needs no credentials. The response must contain a boolean `authorised`; a response without it, a non-200 status or a timeout counts as "registry unavailable", not as a "no".

## Configuration

| Environment variable | Default | Meaning |
| --- | --- | --- |
| `INJI_VERIFY_TRUST_REGISTRY_ENABLED` | `true` | Set `false` only for development |
| `INJI_VERIFY_TRUST_REGISTRY_MODE` | `file` | `api` or `file` |
| `INJI_VERIFY_TRUST_REGISTRY_API_BASE_URL` | empty | Registry base URL without `/v1`; required in `api` mode |
| `INJI_VERIFY_TRUST_REGISTRY_API_TIMEOUT_SECONDS` | `5` | Per-request timeout |
| `INJI_VERIFY_TRUST_REGISTRY_CACHE_TTL_SECONDS` | `300` | How long a decision is cached |
| `INJI_VERIFY_TRUST_REGISTRY_FAIL_OPEN` | `false` | Accept credentials when the registry is unreachable. Keep `false` in production |
| `INJI_VERIFY_TRUST_REGISTRY_LOCATION` | bundled `trusted-issuers.json` | File mode only |
| `INJI_VERIFY_TRUST_REGISTRY_API_USERNAME`, `..._API_PASSWORD` | empty | Leave empty. The check endpoint is public |

## Startup checks

With enforcement on, the service refuses to start if the mode is not `file` or `api`, or if `api` mode has no base URL. It logs a warning if fail-open is on or if registry credentials are set.

## Failure codes

`ISSUER_NOT_TRUSTED`, `ISSUER_NOT_ACTIVE`, `CREDENTIAL_TYPE_NOT_ALLOWED`, `SIGNING_KEY_ISSUER_MISMATCH`, `ISSUER_NOT_FOUND_IN_CREDENTIAL`, `TRUST_REGISTRY_UNAVAILABLE`.

## Behaviour change

Enforcement used to default to off. A deployment that relied on that must either set `INJI_VERIFY_TRUST_REGISTRY_ENABLED=false` or list its issuers in the registry.
