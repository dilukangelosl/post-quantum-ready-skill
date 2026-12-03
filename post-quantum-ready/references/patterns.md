# Design patterns for app-level PQ crypto

Working code for most of this file: `examples/pq-ready-node/src/crypto.mjs`, tested by `examples/pq-ready-node/test/crypto.test.mjs` on Node 24.7+.

## Encryption at rest: KMS or app-level?

Use the first option that fits:

1. **The server can call a KMS/HSM at encrypt and decrypt time** → **KMS envelope encryption.** Generate a random AES-256-GCM data key (DEK) per object or tenant, wrap it with a KMS key, and store the wrapped DEK next to the ciphertext. KMS keys are symmetric, so nothing in the stored data is quantum-vulnerable. The remaining risk is the TLS link to the KMS: make sure your client offers X25519MLKEM768 (AWS KMS, ACM and Secrets Manager endpoints support hybrid PQ TLS; check yours). **This is the right answer for most server apps.**
2. **The encryptor must not hold a decryption capability** (clients encrypting to a server, end-to-end, offline/escrow, cross-org exchange) → **public-key hybrid KEM.**
   - Use a standard API if one exists: HPKE with an ML-KEM or X-Wing KEM, GCP Cloud KMS `KEM_XWING` / `ML_KEM_768`, Node 24.22+/26.10+ WebCrypto hybrid KEM, Bouncy Castle / AWS-LC HPKE.
   - Otherwise use the combiner below.
3. **Never** use RSA-OAEP, RSA-KEM, ECIES or NaCl `box` to protect long-lived data.

### Hybrid KEM combiner (only when no standard API exists)

Use the X-Wing construction (IETF `draft-connolly-cfrg-xwing-kem`) for the shared secret:

```
ss_M, ct_M = ML-KEM-768.Encaps(pk_M)
eph        = X25519.KeyGen();  ss_X = X25519(eph.priv, pk_X);  ct_X = eph.pub (32 bytes raw)
ss         = SHA3-256( ss_M || ss_X || ct_X || pk_X || "\.//^\" )        # label = 0x5c2e2f2f5e5c
KEK        = HKDF-SHA-256(ikm=ss, salt="", info="<app>/<purpose>/v1|<kid>", L=32)
```

Rules:
- Bind `ct_X` and `pk_X` into the combiner. Plain `HKDF(ss_M || ss_X)` is the most common mistake.
- Generating the two key pairs separately (instead of from one 32-byte seed) makes this **X-Wing-shaped but not wire-compatible with X-Wing.** Label it with your own `alg` string.
- Node `hkdfSync` limits `info` (and `salt`) to 1024 bytes, and the ML-KEM-768 ciphertext is 1088 bytes. Don't put ciphertexts in `info`; bind them in the combiner hash instead.
- Use the KEK to wrap a random per-object DEK (AES-256-GCM), and the DEK to encrypt the data. Rotating keys then means re-wrapping 32 bytes, not re-encrypting the payload.
- Authenticate the header (`v`, `alg`, `kid`, object id) as AES-GCM AAD on **both** layers, so they can't be swapped. Use a fresh 96-bit random IV per encryption.
- Node specifics:
  - Raw X25519 public key: `Buffer.from(pub.export({format:'jwk'}).x, 'base64url')`.
  - ML-KEM keys export as SPKI/PKCS#8 only (1206-byte SPKI for ML-KEM-768).
  - `crypto.encapsulate(pub)` returns `{ sharedKey, ciphertext }`.
- Test: round-trip, tampering with every field (body, header, `ct_M`, `ct_X`), wrong `kid`, and reading the old format during migration.

## Tokens

- **Who verifies?** If only your own backend verifies tokens (nobody fetches your public key or JWKS), then issuer == verifier. Use **HMAC (HS256)** JWTs or opaque random tokens. They're symmetric and therefore PQ-safe.
  - Signs that a third party verifies: a published `/.well-known/jwks.json`, an OIDC provider role, other services or partners holding `jwt.pub`. If you find a public key that's loaded but never used, ask.
- Access tokens: TTL ≤ 15 min, `kid` in the header, secrets of 256 bits or more held in a secret manager, and support for several active `kid`s during rotation.
- Refresh tokens: opaque, 256-bit random, stored **hashed** (SHA-256), rotated on every use.
- Third parties must verify → ML-DSA-65 JWS (`alg: "ML-DSA-65"`, RFC 9964) when your library supports it, or sign with a KMS-held ML-DSA key. Until then keep tokens short-lived; short-lived classical signatures are a medium risk.

## Webhooks / outbound signatures

- **Simplest PQ-safe option: per-partner HMAC-SHA-256 secret** (Standard Webhooks style). Use it when partners can store a secret.
- **Public-key option: ML-DSA-65.**
  - Sign `id.timestamp.body` to prevent replay and substitution.
  - Pass a **context string** (`myapp/webhook/v1`) for domain separation; Node supports `context` in `crypto.sign`.
  - Header format: `webhook-signature: ML-DSA-65.v1,<kid>,<base64url sig>`. Allow several space-separated signatures for **dual-signing** during key or algorithm rotation.
  - The signature is 3309 bytes, about 4.4 KB as a base64url header. Check partner and proxy header limits, or put the signature in the body envelope.
  - Publish public keys by `kid` at a stable URL.
  - Verifiers reject timestamps older than about 5 minutes.
- Key **lifetime** matters more than message lifetime. A webhook key valid for 5 years is high priority even though each message is short-lived.

## Certificates

- **Today:** browsers and most clients can't verify ML-DSA certificates. Keep an ECDSA P-256 (or RSA) certificate from a public CA, and automate renewal (ACME). This is an accepted **exception**: signatures only matter once a quantum computer exists, and short-lived certificates limit exposure.
- **Watch for:** Merkle Tree Certificates (Chrome + Cloudflare; Cloudflare plans production MTC issuance for 2027), ML-DSA in private PKI (OpenSSL 3.5, Go 1.27 x509, AWS Private CA / KMS ML-DSA).
- **Private PKI / mTLS / code signing that you control:** you can move to ML-DSA (or composite ML-DSA + ECDSA) now. Use SLH-DSA or ML-DSA-87 for roots that must last 10+ years.
- Terraform `hashicorp/tls` `tls_private_key` supports only RSA, ECDSA and Ed25519, and the key ends up in state. Prefer a managed CA, or a KMS-held key, for roots.

## Mobile clients

A PQ-ready server doesn't make the connection PQ unless the client offers the hybrid group.
- **iOS / macOS 26+:** the system TLS stack (URLSession, Network.framework) offers X25519MLKEM768.
- **Android:** depends on the TLS provider (Conscrypt/BoringSSL version, OkHttp, Cronet). Check your minimum OS and HTTP stack, and confirm with server-side group logging.
- Pinned or custom TLS stacks (Flutter, React Native) need their own upgrade.

## Rollout & removing the classical fallback

1. Deploy `X25519MLKEM768` first, classical last (`X25519MLKEM768:X25519`).
2. **Measure** the negotiated group:
   - nginx: `log_format pq '$remote_addr $ssl_protocol $ssl_curve';` (`$ssl_curve` needs nginx 1.21.5+).
   - Go: `tls.ConnectionState().CurveID` (Go 1.25+).
   - Cloudflare / AWS: their analytics and access logs.
3. When the non-PQ share is acceptable, remove the classical group, or restrict the fallback to specific listeners. Raise the minimum to TLS 1.3 at the same time, since hybrid groups are TLS 1.3-only.
4. Record the decision in `CRYPTO.md`.

## Re-encrypting long-lived data

1. Readers accept both the old and new `alg` (dual-read). Writers emit only the new one.
2. Run a background job that re-encrypts or re-wraps the old records. With envelopes, re-wrap the DEK only.
3. Track progress by counting records per `alg`. When old-format records reach zero, destroy the old private keys.
4. Keep the old decrypt path behind a feature flag for one release, then delete it.
