# Algorithm cheat sheet

## Standardized PQC (NIST)

| Algorithm | Standard | Use | Default param | Notes |
|---|---|---|---|---|
| **ML-KEM** (was Kyber) | FIPS 203 (Aug 2024) | Key encapsulation / key exchange | **ML-KEM-768** (NIST default); ML-KEM-1024 for CNSA 2.0 | pk 1184 B, ct 1088 B @768. Fast. |
| **ML-DSA** (was Dilithium) | FIPS 204 (Aug 2024) | General signatures | **ML-DSA-65**; ML-DSA-87 for CNSA 2.0 | pk 1952 B, sig 3309 B @65. |
| **SLH-DSA** (was SPHINCS+) | FIPS 205 (Aug 2024) | Conservative hash-based signatures | SLH-DSA-SHA2-128s / -192s | Slow signing, big sigs (~8–16 KB), relies only on hashes — good for roots, firmware, code signing. |
| **FN-DSA** (was Falcon) | FIPS 206 (draft, not final as of Dec 2026) | Compact signatures | FN-DSA-512 | Smaller sigs, tricky constant-time float impl. Wait for final standard. |
| **HQC** | Selected Mar 2025 (draft FIPS 207 pending; final ~2027) | Backup KEM (code-based) | — | Diversity hedge if lattices fall. |
| **LMS / XMSS** | SP 800-208 | Stateful hash signatures | — | Firmware/boot signing only; state must never be reused. |

## Hybrids (use during transition)

| Name | Where | Codepoint |
|---|---|---|
| `X25519MLKEM768` | TLS 1.3 key share (**RFC 10024**; the only one IANA marks Recommended) | `0x11EC` (4588) |
| `SecP256r1MLKEM768` | TLS 1.3, FIPS-friendly (RFC 10024) | `0x11EB` |
| `SecP384r1MLKEM1024` | TLS 1.3, CNSA-leaning (RFC 10024) | `0x11ED` |
| `mlkem768x25519-sha256` | SSH KEX (OpenSSH 9.9+, default in 10.0) | — |
| X-Wing (`KEM_XWING`) | General-purpose hybrid KEM (ML-KEM-768 + X25519), IETF draft-connolly-cfrg-xwing-kem; GCP KMS, HPKE | — |
| `sntrup761x25519-sha512` | SSH KEX (OpenSSH 9.0+) | — |
| `ssh-mldsa44-ed25519` | SSH host/user/CA keys, composite ML-DSA-44 + Ed25519 (OpenSSH 10.6+; CA use 10.6p2+) | — |
| Composite ML-DSA (e.g. ML-DSA-65 + Ed25519/ECDSA) | X.509 / signatures (IETF lamps drafts) | — |

**Obsolete, remove:** `X25519Kyber768Draft00` (`0x6399`) and `SecP256r1Kyber768Draft00` (`0x639A`). IANA marks them obsolete, replaced by RFC 10024. Remove any `kyber*` pre-standard names too.

## Interim classical sizes

Use these only where PQ isn't available yet, and record an exception. The Dec 2026 NSA advisory makes **RSA-3072 or P-384** the base size for roots. It treats P-384/P-521 as the only acceptable curves. Some cryptographers read it as a sign that 256-bit curves (P-256, X25519, Ed25519) may be weaker than thought, but the NSA hasn't confirmed that (why-now.md). Hybrid `X25519MLKEM768` is still the right key exchange, because the ML-KEM half protects it either way.

## Quantum-vulnerable → replacement

| Vulnerable | Replace with |
|---|---|
| RSA key transport / RSA-OAEP / RSA-KEM | ML-KEM-768 (hybrid with X25519) |
| ECDH / X25519 / DH / FFDH alone | X25519MLKEM768 hybrid |
| ECIES | HPKE with ML-KEM / X-Wing (or the combiner in patterns.md) + AES-256-GCM; KMS envelope if the server can call KMS |
| RSA / ECDSA / EdDSA signatures | ML-DSA-65 (composite / dual-sign during transition); HMAC where both sides share a secret |
| Long-lived roots, firmware, code signing | SLH-DSA or LMS/XMSS, or ML-DSA-87 (interim, if unavailable: RSA-3072+/P-384) |
| DSA | Remove (already broken/deprecated classically) |

## Still fine (resize if needed)

- AES-256-GCM, ChaCha20-Poly1305 — keep. AES-128 → AES-256 for long-lived secrets.
- SHA-256/384/512, SHA-3, BLAKE2/3 — keep. Drop MD5/SHA-1 (classical breaks).
- HMAC-SHA-256+, HKDF — keep.
- Argon2id / scrypt / bcrypt / PBKDF2 — keep.

## CNSA 2.0 (US national security systems)

ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512. Pure PQ (no hybrid) is the end state. Prefer PQ from 2025. Software/firmware signing exclusively PQ by 2030; browsers, servers and cloud by 2033; operating systems by 2033.
