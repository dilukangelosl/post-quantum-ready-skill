# CRYPTO.md: crypto inventory, decisions & exceptions

<!-- Template from the post-quantum-ready skill. Keep it next to the code; review quarterly. -->

**Runtime floor:** <!-- e.g. Node >= 24.7 / Go 1.24 / OpenSSL >= 3.5 in base image -->
**Crypto module:** <!-- the one place that owns public-key crypto, e.g. src/crypto.mjs -->
**CI gate:** `python3 tools/pq_scan.py . --fail-on high`
**Last reviewed:** <!-- YYYY-MM-DD, by -->

## Inventory

| # | Use | Algorithm (`alg` id) | Where (file / service) | Data or key lifetime | Key storage | Rotation / swap plan | PQ status |
|---|---|---|---|---|---|---|---|
| 1 | Inbound TLS | TLS 1.3, `X25519MLKEM768:X25519` | deploy/nginx.conf | session data → <lifetime of data carried> | cert key on host / LB | drop X25519 when `$ssl_curve` shows < X% classical | ✅ hybrid |
| 2 | Data at rest | KMS envelope, AES-256-GCM | src/storage.ts | 10 y | AWS KMS | yearly KMS rotation | ✅ |
| 3 | Access tokens | HS256, 15 min, `kid` | src/auth.ts | 15 min | secret manager | 2 active kids | ✅ symmetric |
| 4 | Webhooks | ML-DSA-65 / HMAC | src/webhooks.ts | key 1 y | secret manager | dual-sign | ✅ |
| 5 | TLS certificate | ECDSA P-256 | LB | 90 d | ACME | → ML-DSA / MTC when supported | ⚠ exception E1 |

## Exceptions (mirrored in `.pq-scan-ignore`)

| ID | What | Why it can't move yet | Risk | Owner | Review by |
|---|---|---|---|---|---|
| E1 | Public TLS certificate is ECDSA | no client support for ML-DSA certs | low (short-lived, signature-only) | <name> | <date> |

## Decisions & rationale

- <!-- e.g. "KMS envelope instead of app-level KEM because the server always has KMS access." -->
- <!-- e.g. "Hybrid, not pure ML-KEM: hedges against an ML-KEM break." -->
