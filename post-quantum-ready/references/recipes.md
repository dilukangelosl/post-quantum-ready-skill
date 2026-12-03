# Recipes: turn on PQ per stack

Versions from Cloudflare's PQC support list (updated 2026-06) — verify against release notes before pinning; this moves fast.

## Default hybrid PQ TLS (X25519MLKEM768) — minimum versions

| Stack | PQ key agreement on by default | PQ signatures (ML-DSA) |
|---|---|---|
| OpenSSL | 3.5.0+ (3.6 adds SecP256r1MLKEM768 etc.) | 3.5.0+ |
| BoringSSL / AWS-LC | yes | yes |
| Go | 1.24+ | internal 1.26, public `crypto/mldsa` proposed 1.27 |
| Node.js | 24.5.0+, 22.20.0+ (bundles OpenSSL 3.5) | 24.5.0+ |
| Java (OpenJDK) | 27+ (JEP 527) | ML-DSA/ML-KEM APIs 24+ (JEP 496/497), not in JSSE |
| rustls | 0.23.27+ | unstable |
| Botan | 3.7.0+ | 3.6.0+ |
| GnuTLS | 3.8.9+ (with leancrypto) | 3.8.10+ |
| nginx | built on OpenSSL 3.5+ | with OpenSSL 3.5+ |
| Caddy | 2.10.0+ | waiting on Go |
| Traefik | 3.4.2+, 2.11.26+ | waiting on Go |
| Browsers | Chrome/Edge 131+, Firefox 132+, Safari 26+ | not yet (Chrome: Merkle Tree Certs planned) |
| OpenSSH | 9.9+ (`mlkem768x25519-sha256`), default 10.0+ | — |

## Check an endpoint

```bash
# needs local OpenSSL 3.5+
openssl s_client -connect example.com:443 -groups X25519MLKEM768 -tls1_3 </dev/null 2>&1 | grep -iE 'Negotiated TLS1.3 group|Server Temp Key|error'
```
Handshake succeeds with group `X25519MLKEM768` → PQ ready. Failure → server doesn't offer it.

## nginx (OpenSSL 3.5+)

```nginx
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

## OpenSSL config (system-wide)

```ini
[system_default_sect]
Groups = X25519MLKEM768:X25519:secp256r1
MinProtocol = TLSv1.3
```

## Go

PQ is default from 1.24. Don't override `CurvePreferences` with a classical-only list. If you set it:
```go
cfg := &tls.Config{
    MinVersion:       tls.VersionTLS13,
    CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
}
```
App-level KEM: `crypto/mlkem` (Go 1.24+): `mlkem.GenerateKey768()`, `ek.Encapsulate()`, `dk.Decapsulate(ct)`.

## Node.js (24.5+ / 22.20+)

```js
https.createServer({ key, cert, minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:X25519' }, app);
```
App-level: `crypto.generateKeyPairSync('ml-kem-768')`, `crypto.encapsulate(publicKey)` / `crypto.decapsulate(privateKey, ct)`; signatures `crypto.generateKeyPairSync('ml-dsa-65')` + `crypto.sign(null, data, privateKey)`. Verify names against your Node version docs.

## Python

- TLS: Python's `ssl` uses the system/bundled OpenSSL. Use a build linked to OpenSSL 3.5+; then `ctx.set_ecdh_curve` is not enough for hybrids — PQ groups are on by default in OpenSSL 3.5. Check `ssl.OPENSSL_VERSION`.
- App-level: `cryptography` (recent releases expose ML-KEM / ML-DSA when built against OpenSSL 3.5 / AWS-LC — check version docs), or `liboqs-python` for experiments (not production).

## Java

- JDK 24+: `KeyPairGenerator.getInstance("ML-KEM")`, `KEM.getInstance("ML-KEM")`, `Signature.getInstance("ML-DSA")`.
- JDK 27+: hybrid TLS default in JSSE. Before that: Bouncy Castle (`bcprov`/`bctls`) supports ML-KEM/ML-DSA and hybrid TLS groups.

## Rust

- rustls ≥0.23.27 with `aws-lc-rs` provider: X25519MLKEM768 on by default.
- App-level: `aws-lc-rs` (`kem::ML_KEM_768`), RustCrypto `ml-kem`, `ml-dsa`.

## .NET

.NET 10: `System.Security.Cryptography.MLKem`, `MLDsa`, `SlhDsa` (platform OpenSSL 3.5+ / Windows CNG support required). Check `MLKem.IsSupported`.

## SSH

`~/.ssh/config` / `sshd_config`:
```
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
```

## Cloud

- **Cloudflare:** PQ on by default for visitors→edge; enable PQ to origin (origin needs OpenSSL 3.5+ or equivalent). Cloudflare Tunnel / WARP give PQ for internal traffic.
- **AWS:** ALB/NLB/CloudFront PQ TLS security policies (`ELBSecurityPolicy-TLS13-1-2-PQ-*`); KMS, ACM, Secrets Manager endpoints support hybrid PQ TLS; KMS has ML-DSA keys.
- **GCP:** Cloud KMS ML-DSA / SLH-DSA / ML-KEM keys (check region/preview status).
- **Azure:** Key Vault / SymCrypt PQ roadmap — verify current status.

## JWT / JOSE

- Same issuer & verifier → HS256 (HMAC) is PQ-safe; no public keys involved.
- Public verification needed → ML-DSA JWS (IETF `draft-ietf-cose-dilithium`, `alg` "ML-DSA-65"); library support is early — keep tokens short-lived and `alg`/`kid` agile meanwhile.

## Blockchain / Web3

ECDSA secp256k1 / Ed25519 are chain-mandated; you can't swap them unilaterally. Do: never reuse addresses (pubkey stays hidden behind hash until spend), keep signing behind one interface, follow the chain's PQ proposal (e.g. Ethereum account abstraction PQ signature schemes, Bitcoin BIP-360 P2QRH), and make sure *off-chain* parts (APIs, custody, backups, TLS) are PQ now.
