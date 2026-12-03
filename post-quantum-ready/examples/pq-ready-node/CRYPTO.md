# CRYPTO.md — crypto inventory & decisions (PQ-ready from day one)

Runtime floor: Node >= 24.7 (pinned 24.10.0 in `.nvmrc`; CI fails fast if `ml-kem-768` is unavailable).
Edge: nginx built on OpenSSL >= 3.5. All public-key crypto lives in `src/crypto.mjs`.
CI gate: `npm run pq-scan` (tools/pq_scan.py from the post-quantum-ready skill).

| # | Use | Algorithm (alg id) | Where | Data/secret lifetime | Key storage | Rotation / swap plan |
|---|---|---|---|---|---|---|
| 1 | Client → edge TLS (mobile app, partners calling us) | TLS 1.3 only, groups `X25519MLKEM768:X25519` | `deploy/nginx.conf` | Session traffic, but carries login creds + documents (10y) → HNDL-critical | TLS cert key: ECDSA P-256 for now (no browser/mobile ML-DSA certs yet) | Drop `X25519` fallback once `$ssl_curve` logs show ~100% hybrid. Move cert to ML-DSA / Merkle Tree Certs when clients support. |
| 2 | Edge → app | Plain HTTP on loopback (127.0.0.1:3000) | `deploy/nginx.conf` | — | — | If app moves off-host: TLS 1.3 + `X25519MLKEM768` or mTLS. |
| 3 | Documents at rest (10 years) | `X25519MLKEM768-XWC-HKDF256-A256GCM.v1`: per-doc random 256-bit DEK, AES-256-GCM body; DEK wrapped by AES-256-GCM KEK = HKDF-SHA-256(SHA3-256(ss_MLKEM ‖ ss_X25519 ‖ ct_X25519 ‖ pk_X25519 ‖ X-Wing label), info=`myapp/doc-envelope/kek/v1|<kid>`). Header `{v,alg,kid,docId}` is AAD on both layers. | `src/crypto.mjs` | 10 years → Critical | Doc-KEM private keys (X25519 + ML-KEM-768, PKCS#8) in secret manager/KMS, loaded by kid; public keys in config | New KEM key every 12 months (`kid` = date). Old private keys kept decrypt-only until `rewrapDocument` migrates all envelopes, then destroyed. Alg swap = new `alg` string + `v`. |
| 4 | Outbound webhooks to partners | ML-DSA-65 (FIPS 204), context `myapp/webhook/v1`, message `id.timestamp.body`, header `webhook-signature: ML-DSA-65.v1,<kid>,<b64url sig>` | `src/crypto.mjs` | Short-lived (5 min replay window); key ~1-2 years | ML-DSA private key in secret manager; public keys published at a JWKS-like URL by kid | Dual-sign (space-separated sigs) during key rotation. Fallback for partners that can't verify ML-DSA: HMAC-SHA-256 per-partner shared secret (also PQ-safe). |
| 5 | Mobile access tokens | HS256 (HMAC-SHA-256), 15 min TTL, `kid` in header; refresh tokens = opaque random 256-bit, stored hashed (SHA-256) server-side | `src/crypto.mjs` | 15 min / refresh 30 days | 256-bit secrets in secret manager by kid | Issuer == verifier → no public key needed. If third parties ever verify tokens: ML-DSA-65 JWS (`alg` "ML-DSA-65", RFC 9964). |
| 6 | Passwords | Argon2id (m=64 MiB, t=3, p=1) | auth service (TBD) | Lifetime of account | DB | Rehash on login when params change. |
| 7 | Hashes / MACs elsewhere | SHA-256, HMAC-SHA-256 | — | — | — | — |

## Not PQ yet (exceptions, owner, review date)
- **TLS server certificate** (ECDSA/RSA) — no client support for ML-DSA certs. Signatures only matter once a CRQC exists; re-check 2027-06.
- **Mobile app → us on old OS TLS stacks** may lack X25519MLKEM768 and fall back to X25519. Measured via nginx `$ssl_curve`. Note: the app's own HTTP client must be on a stack that offers the hybrid group (Android: Conscrypt/BoringSSL version; iOS 26+), or traffic is classical.
- **Partners' TLS** on our outbound webhook POSTs — depends on their server; Node 24 client offers the hybrid by default.

## Decisions & rationale
- Hybrid (not pure ML-KEM) for documents: protects against an ML-KEM break as well as a quantum break.
- Combiner: X-Wing-shaped (draft-connolly-cfrg-xwing-kem) because Node has no HPKE/X-Wing API. NOT wire-compatible with X-Wing (keys are generated separately, not from one seed). Replace with standard HPKE (`MLKEM768-X25519` / X-Wing) once node:crypto ships it — the `alg` field allows coexistence.
- Envelope (DEK + KEK) rather than encrypting the doc directly with the KEM output, so key rotation is a small re-wrap.
