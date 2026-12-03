# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning: [SemVer](https://semver.org/).

## [1.1.0] - 2026-12-03

### Added
- `references/patterns.md`: KMS vs app-level encryption, X-Wing-style hybrid KEM combiner, tokens, webhooks, certificates, mobile, rollout, re-encryption.
- `references/CRYPTO.template.md`: inventory and exceptions register.
- `examples/pq-ready-node`: tested Node 24.7+ reference app (hybrid envelope encryption, ML-DSA webhooks, HMAC tokens, nginx, CI).
- `examples/vulnerable-app`: deliberately non-PQ demo.
- Scanner additions:
  - An 80-case self-test.
  - A `.pq-scan-ignore` exceptions file.
  - `--min-severity`.
  - Self-skip when vendored.
  - Report grouped by file.
  - Rules for KMS key specs, SSH KEX vs host keys, TLS 1.2 floor and crypto dependencies.
- Branding assets, CI on Python 3.10/3.12/3.14 and Node 24.

### Changed
- Scanner precision:
  - RSA signing is no longer reported as encryption.
  - Test paths, comments, imports and the classical halves of hybrids are downgraded.
  - TLS group lists without ML-KEM are now critical.
- References fact-checked and updated: RFC 10024, RFC 9964, Go 1.27 `crypto/mldsa`, OpenSSL 3.5 hybrids, NIST IR 8547 final, BIP-360 P2MR, AWS/GCP key specs.

## [1.0.0] - 2026-12-03

### Added
- Initial skill: NEW-app checklist, MIGRATE playbook, references (why-now, algorithms, recipes) and the `pq_scan.py` scanner.
