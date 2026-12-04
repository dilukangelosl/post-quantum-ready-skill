# Recipes: turn on PQ per stack

*As of December 2026.* Sources: Cloudflare's PQC support list, vendor release notes, and local testing (OpenSSL 4.1, OpenSSH 10.2, Node 24.10). Check release notes before pinning a version; this field moves fast.

## Minimum versions

| Stack | Hybrid PQ TLS key agreement (X25519MLKEM768) on by default | App-level ML-KEM / ML-DSA API |
|---|---|---|
| OpenSSL | **3.5.0+** (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024; 3.6 adds curveSM2MLKEM768) | 3.5.0+ (EVP `ML-KEM-768`, `ML-DSA-65`, `SLH-DSA-*`) |
| BoringSSL / AWS-LC | yes | yes |
| Go | **1.24+** (`tls.X25519MLKEM768`) | `crypto/mlkem` 1.24+; **`crypto/mldsa` 1.27+** (also x509 + TLS `MLDSA44/65/87`) |
| Node.js | **24.5.0+, 22.20.0+** (bundled OpenSSL 3.5; check `process.versions.openssl`) | **24.7.0+**: `ml-kem-*`, `ml-dsa-*`, `slh-dsa-*`, `crypto.encapsulate/decapsulate`; WebCrypto hybrid KEM 24.22+/26.10+ |
| Java (OpenJDK) | **JDK 27** (JEP 527, X25519MLKEM768 first in default groups) | JDK 24+: ML-KEM (JEP 496), ML-DSA (JEP 497); not in JSSE signatures |
| .NET | via platform TLS (OpenSSL 3.5 on Linux, Windows SChannel per OS) | .NET 10 `MLKem` (stable), `MLDsa` / `SlhDsa` / `CompositeMLDsa` (`[Experimental]` SYSLIB5006); check `IsSupported`; **no macOS** |
| Python | via linked OpenSSL (3.5+ → hybrid by default) | `cryptography` 47+ (`hazmat.primitives.asymmetric.mlkem` / `.mldsa`, AWS-LC/BoringSSL builds), 48+ with OpenSSL 3.5 |
| rustls | **0.23.27+** (aws-lc-rs provider) | ML-DSA certs on by default 0.23.44+ (aws-lc-rs); RustCrypto `ml-kem`, `ml-dsa`; `aws-lc-rs` `kem::ML_KEM_768` |
| Botan | 3.7.0+ | 3.6.0+ |
| GnuTLS | 3.8.9+ (with leancrypto) | 3.8.10+ |
| nginx | built against OpenSSL 3.5+ (`nginx -V 2>&1 \| grep -i openssl`) | — |
| Caddy | 2.10.0+ | (Go 1.27 now has ML-DSA; check Caddy's release notes) |
| Traefik | 3.4.2+, 2.11.26+ | (same) |
| Browsers | Chrome/Edge 131+, Firefox 132+ (135+ for QUIC), Safari / iOS / macOS 26+ | no ML-DSA certs yet (Chrome: Merkle Tree Certs planned) |
| OpenSSH | 9.9+ `mlkem768x25519-sha256`, **default in 10.0+**; `sntrup761x25519-sha512` since 9.0 | **10.6+**: hybrid host/user keys `ssh-mldsa44-ed25519`; **10.6p2+** also as CA signature algorithm (10.4 had an experimental, incompatible version) |

## Check an endpoint

```bash
# needs local OpenSSL 3.5+. Offering ONLY the PQ group: success => server supports it.
openssl s_client -connect HOST:443 -servername HOST -groups X25519MLKEM768 -tls1_3 </dev/null 2>&1 \
  | grep -q 'group: X25519MLKEM768' && echo "PQ OK" || echo "NOT PQ"
# A classical-only server answers with "handshake failure" (alert 40).
```

## nginx (built on OpenSSL 3.5+)

```nginx
ssl_protocols TLSv1.3;                         # hybrid groups are TLS 1.3-only; keep TLSv1.2 only if you must serve old clients
ssl_ecdh_curve X25519MLKEM768:X25519;          # PQ first, classical fallback (add prime256v1 if you need P-256-only clients)
log_format pq '$remote_addr $ssl_protocol $ssl_curve "$request" $status';
access_log /var/log/nginx/access_pq.log pq;    # measure before removing the fallback
```
There's no `ssl_groups` directive; `ssl_ecdh_curve` takes the OpenSSL groups list. For upstream TLS (`proxy_pass https://…`), set `proxy_ssl_conf_command Groups X25519MLKEM768:X25519;`.

## OpenSSL system config

OpenSSL 3.5's defaults already offer X25519MLKEM768 first. Only pin groups if you need to, and wire up the whole chain:
```ini
openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
Groups = X25519MLKEM768:X25519:secp256r1
MinProtocol = TLSv1.3
```

## Go

- 1.24+: PQ is the default. Don't override `CurvePreferences` with a classical-only list. If you must set it:
  ```go
  cfg := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
  ```
- KEM: `dk, _ := mlkem.GenerateKey768(); ss, ct := dk.EncapsulationKey().Encapsulate(); ss2, err := dk.Decapsulate(ct)`. `Encapsulate` returns `(sharedKey, ciphertext)`, with no error.
- HKDF: `crypto/hkdf` (1.24+). Signatures: `crypto/mldsa` (1.27+).
- **On an older toolchain (< 1.24)** none of these compile. Upgrade first (set `go 1.24` in go.mod, which is the cheapest PQ win), or temporarily use `github.com/cloudflare/circl` (`kem/mlkem`, `sign/mldsa`).

## Node.js

```js
// TLS (24.5+/22.20+). An unknown group name throws at server start: fail-fast on old runtimes.
https.createServer({ key, cert, minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:X25519' }, app);

// KEM (24.7+)
const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-768');
const { sharedKey, ciphertext } = crypto.encapsulate(publicKey);     // ciphertext 1088 B
const ss = crypto.decapsulate(privateKey, ciphertext);

// Signatures (24.7+)
const kp = crypto.generateKeyPairSync('ml-dsa-65');
const sig = crypto.sign(null, data, { key: kp.privateKey, context: Buffer.from('myapp/v1') });  // 3309 B
crypto.verify(null, data, { key: kp.publicKey, context: Buffer.from('myapp/v1') }, sig);
```
Traps:
- `hkdfSync` caps `info`/`salt` at 1024 bytes, which is less than an ML-KEM-768 ciphertext.
- Get a raw X25519 public key via JWK export (`.x`).
- Full hybrid example: `examples/pq-ready-node/`.

## Python

- TLS: `ssl` uses the linked OpenSSL. Check `ssl.OPENSSL_VERSION` ≥ 3.5; hybrid is then the default.
- App-level: `cryptography` 47+/48+ (`from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa`; check the docs for your version and backend). Use `liboqs-python` only for experiments.

## Java

- JDK 24+: `KeyPairGenerator.getInstance("ML-KEM")`, `KEM.getInstance("ML-KEM")`, `Signature.getInstance("ML-DSA")`.
- JDK 27+: hybrid TLS by default in JSSE. Before that, use Bouncy Castle (`bcprov` / `bctls`) for ML-KEM/ML-DSA and hybrid TLS groups, or `-Djdk.tls.namedGroups` once supported.

## Rust

rustls ≥ 0.23.27 with the `aws-lc-rs` provider negotiates X25519MLKEM768 by default. App-level crypto: `aws-lc-rs`, or RustCrypto `ml-kem` / `ml-dsa`.

## .NET 10

`MLKem.IsSupported`, `MLKem.GenerateKey(MLKemAlgorithm.MLKem768)`, `MLDsa` (experimental API, suppress SYSLIB5006 deliberately). Not supported on macOS.

## SSH

```
# sshd_config (OpenSSH 10.6+): PQ first, classical last for old clients
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
HostKey /etc/ssh/ssh_host_mldsa44-ed25519_key
HostKey /etc/ssh/ssh_host_ed25519_key
HostKeyAlgorithms ssh-mldsa44-ed25519,ssh-ed25519
PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-ed25519
```
```bash
ssh-keygen -t mldsa44-ed25519 -f /etc/ssh/ssh_host_mldsa44-ed25519_key -N ''   # host key
ssh-keygen -t mldsa44-ed25519                                                   # user key -> ~/.ssh/id_mldsa44-ed25519 (check the printed path)
```
- Keys made with OpenSSH 10.4's experimental `mldsa44-ed25519` scheme are incompatible: regenerate them on 10.6.
- Rotate `known_hosts` / `authorized_keys` to the new keys. Remove the ed25519 fallback once every client is on 10.6+.
- Since 10.1, `ssh` warns when a connection uses non-PQ key exchange. In 10.6, sshd logs it too (`WarnWeakCrypto`, on by default), so grep server logs to find old clients before you remove the classical fallback.
- On OpenSSH < 10.6, keep ed25519 host keys, record an exception and plan the upgrade.
- OpenSSH config lines can't hold trailing comments, so put scanner exceptions in `.pq-scan-ignore`.

## Cloud

- **Cloudflare:**
  - Visitor→edge is PQ by default.
  - Cloudflare→origin supports PQ encryption, and PQ authentication with a private CA. The origin needs OpenSSL 3.5+ or equivalent.
  - An origin that can't do PQ yet can sit behind Cloudflare Tunnel, which already uses PQ encryption. Cloudflare Access can carry SSH.
  - Cloudflare plans free PQ Merkle Tree Certificates from Q1 2027, and PQ JWTs on its own interfaces by Q2 2027.
- **AWS:**
  - ALB/NLB: set the listener explicitly to a PQ policy. AWS recommends `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` or `ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09`; there's also `ELBSecurityPolicy-TLS13-1-2-PQ-2025-09`.
  - KMS, ACM and Secrets Manager endpoints support hybrid PQ TLS.
  - KMS ML-DSA: `key_spec = "ML_DSA_65"` (also `ML_DSA_44`/`87`), `key_usage = "SIGN_VERIFY"`, signing algorithm `ML_DSA_SHAKE_256`.
  - In Terraform use `key_spec`, not the deprecated `customer_master_key_spec`, and an AWS provider version recent enough to accept ML-DSA specs.
  - CloudFront: check AWS docs for current PQ support.
- **GCP Cloud KMS:**
  - Signing: `PQ_SIGN_ML_DSA_65` (GA) and `PQ_SIGN_SLH_DSA_SHA2_128S` (or `PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256`).
  - KEMs: `ML_KEM_768`, `ML_KEM_1024`, hybrid `KEM_XWING`. Check GA status per region.
- **Azure:** check current Key Vault / SymCrypt PQ status before relying on it.

## Terraform

- `tls_private_key` (hashicorp/tls) supports only RSA, ECDSA and Ed25519, and the private key lands in state. For CAs use a managed CA (AWS Private CA, GCP CAS) or a KMS-held key, and record an exception until PQ is supported.
- KMS: see Cloud above.

## JWT / JOSE

- Issuer == verifier → HS256 (HMAC) is PQ-safe. How to tell: see `patterns.md` → Tokens.
- Public verification → ML-DSA JWS: **RFC 9964**, `alg` values `"ML-DSA-44" / "ML-DSA-65" / "ML-DSA-87"` (COSE -48/-49/-50). Library support is still arriving, so keep `alg`/`kid` agile and tokens short-lived meanwhile.

## Blockchain / Web3

ECDSA secp256k1 and Ed25519 are chain-mandated, so you can't swap them unilaterally. What you can do:
- Never reuse addresses (the public key stays hidden behind its hash until you spend).
- Keep signing behind one interface.
- Follow the chain's PQ plan:
  - Bitcoin: BIP-360 **P2MR** (Pay-to-Merkle-Root), draft.
  - Ethereum: account-abstraction PQ signatures (EIP-8141), with a full-PQ target around 2029; see ethereum.org quantum-resistance roadmap.
- Make all *off-chain* crypto PQ now: APIs, custody, backups, TLS.
