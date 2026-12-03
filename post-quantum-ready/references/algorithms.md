# Algorithm cheat sheet

## Standardized PQC (NIST)

| Algorithm | Standard | Use | Default param | Notes |
|---|---|---|---|---|
| **ML-KEM** (was Kyber) | FIPS 203 (Aug 2024) | Key encapsulation / key exchange | **ML-KEM-768** (NIST default); ML-KEM-1024 for CNSA 2.0 | pk 1184 B, ct 1088 B @768. Fast. |
| **ML-DSA** (was Dilithium) | FIPS 204 (Aug 2024) | General signatures | **ML-DSA-65**; ML-DSA-87 for CNSA 2.0 | pk 1952 B, sig 3309 B @65. |
| **SLH-DSA** (was SPHINCS+) | FIPS 205 (Aug 2024) | Conservative hash-based signatures | SLH-DSA-SHA2-128s / -192s | Slow signing, big sigs (~8–16 KB), relies only on hashes — good for roots, firmware, code signing. |
| **FN-DSA** (was Falcon) | FIPS 206 (in progress) | Compact signatures | FN-DSA-512 | Smaller sigs, tricky constant-time float impl. Wait for final standard. |
| **HQC** | Selected Mar 2025 (standard pending) | Backup KEM (code-based) | — | Diversity hedge if lattices fall. |
| **LMS / XMSS** | SP 800-208 | Stateful hash signatures | — | Firmware/boot signing only; state must never be reused. |

## Hybrids (use during transition)

| Name | Where | Codepoint |
|---|---|---|
| `X25519MLKEM768` | TLS 1.3 key share (IETF draft-ietf-tls-ecdhe-mlkem) | `0x11EC` |
| `SecP256r1MLKEM768` | TLS 1.3, FIPS-friendly | `0x11EB` |
| `SecP384r1MLKEM1024` | TLS 1.3, CNSA-leaning | `0x11ED` |
| `mlkem768x25519-sha256` | SSH KEX (OpenSSH 9.9+, default in 10.0) | — |
| `sntrup761x25519-sha512` | SSH KEX (OpenSSH 9.0+) | — |
| Composite ML-DSA (e.g. ML-DSA-65 + Ed25519/ECDSA) | X.509 / signatures (IETF lamps drafts) | — |

**Deprecated, remove:** `X25519Kyber768Draft00` (codepoint `0x6399`) and any `kyber*` pre-standard names — they were interim drafts; clients have dropped them.

## Quantum-vulnerable → replacement

| Vulnerable | Replace with |
|---|---|
| RSA key transport / RSA-OAEP / RSA-KEM | ML-KEM-768 (hybrid with X25519) |
| ECDH / X25519 / DH / FFDH alone | X25519MLKEM768 hybrid |
| ECIES | HPKE with ML-KEM (or X25519+ML-KEM KEM combiner) + AES-256-GCM |
| RSA / ECDSA / EdDSA signatures | ML-DSA-65 (composite with classical during transition) |
| Long-lived roots, firmware, code signing | SLH-DSA or LMS/XMSS, or ML-DSA-87 |
| DSA | Remove (already broken/deprecated classically) |

## Still fine (resize if needed)

- AES-256-GCM, ChaCha20-Poly1305 — keep. AES-128 → AES-256 for long-lived secrets.
- SHA-256/384/512, SHA-3, BLAKE2/3 — keep. Drop MD5/SHA-1 (classical breaks).
- HMAC-SHA-256+, HKDF — keep.
- Argon2id / scrypt / bcrypt / PBKDF2 — keep.

## CNSA 2.0 (US national security systems)

ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512. Pure PQ (no hybrid) is the end state; vendors were asked to prefer PQ by 2025 and complete by 2030–2033 depending on category.
