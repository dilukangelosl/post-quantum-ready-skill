---
name: post-quantum-ready
description: Use when building a new application that uses cryptography (TLS, JWT, signing, key exchange, encryption, certificates, SSH, wallets) OR when auditing/migrating an existing codebase to post-quantum cryptography (PQC). Finds quantum-vulnerable RSA/ECC/DH usage, ranks it, and gives concrete replacements (ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768 hybrid TLS). Triggers: "post-quantum", "PQC", "quantum safe", "quantum ready", "migrate RSA", "ML-KEM", "Kyber", "Dilithium", "harvest now decrypt later", "crypto inventory", "CBOM".
metadata:
  author: Diluk Angelo
  version: 1.0.0
---

# Post-Quantum Ready

Two modes. Pick one from the request:

- **NEW** — designing/writing a new app → follow *Build it PQ-ready* below.
- **MIGRATE** — existing codebase → follow *Find & migrate* below.

Background and dates: `references/why-now.md`. Algorithm choices: `references/algorithms.md`.
Per-language/server recipes: `references/recipes.md`.

## Ground rules (both modes)

1. **Never roll your own crypto.** Use the platform/library PQC implementation (OpenSSL 3.5+, Go 1.24+, Node 24.5+/22.20+, Java 24+/27+, BoringSSL, AWS-LC, rustls, liboqs only for experiments).
2. **Key exchange first, signatures second.** Encrypted traffic recorded today can be decrypted later ("harvest now, decrypt later"). Forged signatures only matter once a quantum computer exists. So: ML-KEM / hybrid TLS now; ML-DSA as libraries & CAs allow.
3. **Hybrid during transition.** Use `X25519MLKEM768` (classical + PQ) for key agreement, not pure classical and not pure PQ, unless a standard (e.g. CNSA 2.0) says otherwise.
4. **Symmetric & hashes are fine at size:** AES-256-GCM, ChaCha20-Poly1305, SHA-256/384/512, SHA-3, HMAC-SHA-256+. Upgrade AES-128 → AES-256 for long-lived data.
5. **Crypto agility:** algorithm choice lives in config, not hard-coded; every ciphertext/signature/key carries an algorithm identifier so you can rotate.
6. **Done = classical fallback disabled.** Supporting ML-KEM while still accepting classical-only handshakes leaves a downgrade path. Track that as the final step.

## NEW: Build it PQ-ready

Apply this checklist while designing. Put the answers in the app's README / ADR.

| Concern | Use | Avoid |
|---|---|---|
| TLS (server & client) | TLS 1.3 only, groups `X25519MLKEM768:X25519` (OpenSSL 3.5+ / Go 1.24+ default) | TLS ≤1.2, RSA key exchange, static DH |
| App-level key exchange / envelope encryption | ML-KEM-768 (hybrid with X25519 via HPKE or a KEM combiner) → AES-256-GCM | RSA-OAEP, raw ECDH-only |
| Signatures (tokens, documents, releases) | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots / firmware / code signing | RSA-PKCS1, ECDSA, Ed25519 as the *only* option for new long-lived keys |
| JWT / sessions | Short-lived; prefer HMAC-SHA-256 (symmetric, PQ-safe) or opaque tokens when issuer == verifier; ML-DSA JWS (`alg` "ML-DSA-65", IETF draft) when public verification needed; keep `kid`+`alg` agile | Long-lived RS256/ES256 tokens |
| Data at rest | AES-256-GCM, keys wrapped by KMS/HSM; ML-KEM key wrapping where KMS supports it | RSA-wrapped DEKs on long-retention data |
| Passwords | Argon2id / scrypt / bcrypt (unchanged) | — |
| SSH | `mlkem768x25519-sha256` (OpenSSH 10 default) or `sntrup761x25519-sha512` | `diffie-hellman-group*`, `ssh-rsa` only |
| Certificates / PKI | Plan for ML-DSA certs / Merkle Tree Certs; keep chains short; automate renewal (ACME) | Manual long-lived certs |
| Blockchain / wallets | Keep secp256k1 where the chain mandates it, but isolate signing behind an interface; avoid address reuse (exposes pubkey); track the chain's PQ roadmap | Assuming on-chain ECDSA is PQ-safe |

Also for new apps:
- Add a `CRYPTO.md` (or section) listing every algorithm, where it's used, data lifetime, and the swap plan. This *is* your crypto inventory / CBOM seed.
- Pin minimum runtime versions in CI (e.g. `go 1.24`, `node >=24.5`, OpenSSL ≥3.5 in base image).
- Add a CI check: run `scripts/pq_scan.py --fail-on high` (see below) so no new RSA/ECC sneaks in.

## MIGRATE: Find & migrate

### Step 1 — Inventory (automated)

```bash
python3 <skill-dir>/scripts/pq_scan.py <repo-path>            # human-readable report
python3 <skill-dir>/scripts/pq_scan.py <repo-path> --json      # machine-readable (CBOM seed)
python3 <skill-dir>/scripts/pq_scan.py <repo-path> --fail-on high   # CI gate, exit 1 on findings
```

The scanner is a regex heuristic (stdlib only). It finds RSA/ECDSA/ECDH/DH/DSA/Ed25519/secp256k1 APIs, JWT RS*/ES*/PS*/EdDSA algs, PEM private keys and certs, weak TLS config, SSH key types, Kyber draft codepoints, and AES-128/SHA-1/MD5. Each finding has severity + suggested replacement. **Then read the flagged code** — the scanner cannot see crypto hidden inside dependencies, cloud services, HSMs, or config outside the repo.

Also check (manually, list them in the inventory):
- Dependencies: TLS libraries & versions (`openssl version`, lockfiles, base Docker images).
- Live endpoints: `openssl s_client -connect host:443 -groups X25519MLKEM768 </dev/null 2>&1 | grep -i 'group\|Negotiated'` (needs OpenSSL 3.5+). Success = PQ key agreement offered.
- Cloud KMS / HSM key specs, CA/cert profiles, SSH host keys, VPNs, DB TLS, message brokers, third-party APIs.

### Step 2 — Prioritize

Rank each finding by **(data secrecy lifetime) × (exposure)**:

1. **Critical** — key exchange / encryption protecting data that must stay secret > 5 years, over public networks (HNDL risk). TLS termination, RSA-OAEP / ECIES encrypting stored secrets, VPN.
2. **High** — long-lived signing keys: root/intermediate CAs, code/firmware signing, release signing, wallet/custody keys, SSO/IdP signing keys.
3. **Medium** — short-lived auth signatures (JWT, session tokens, webhooks), internal service TLS.
4. **Low** — legacy hashes/ciphers already PQ-tolerable at larger sizes (AES-128 → 256, SHA-1/MD5 is a *classical* problem, fix anyway).

### Step 3 — Migrate (cheapest wins first)

1. **Upgrade runtimes/libraries** → hybrid PQ TLS usually turns on by default (OpenSSL 3.5, Go 1.24, Node 24.5/22.20, Java 27, rustls 0.23.27, nginx built on OpenSSL 3.5, Caddy 2.10, Traefik 3.4.2). See `references/recipes.md`.
2. **Put a PQ-terminating edge in front** of legacy services (Cloudflare, AWS ALB/CloudFront with PQ policies, an nginx/Caddy proxy on OpenSSL 3.5) and tunnel internal traffic through PQ links while the rest is migrated.
3. **Replace app-level key exchange/encryption** with ML-KEM-768 hybrid → AES-256-GCM. Re-encrypt long-retention data under new keys.
4. **Introduce agility** — wrap crypto behind one module; tag outputs with alg IDs; support dual-verify (classical + ML-DSA) during rollover.
5. **Signatures** — move long-lived signing keys to ML-DSA-65 / SLH-DSA as your KMS/HSM/CA supports; issue dual (composite or parallel) signatures during transition.
6. **Disable classical fallback** once clients are upgraded. Measure first (log negotiated group).

### Step 4 — Verify

- Re-run `pq_scan.py`; remaining findings must each be fixed or have a written exception (owner, reason, deadline).
- Test endpoints with the `openssl s_client -groups X25519MLKEM768` command above.
- Check logs/metrics for negotiated TLS group share.
- Add the `--fail-on high` CI gate.

## Output format when using this skill

Deliver:
1. Findings table: file:line, what, severity, replacement.
2. A prioritized migration plan (Step 2 order) with concrete code/config diffs for the top items.
3. Exceptions list (things that can't move yet, and why — e.g. blockchain-mandated secp256k1, HSM without ML-DSA).
4. Keep claims about library versions tied to `references/recipes.md`; if unsure, tell the user to verify against release notes — this field moves fast.
