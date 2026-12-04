<p align="center">
  <img src="assets/banner.png" alt="post-quantum-ready: build PQ-ready apps, find and migrate RSA/ECC to ML-KEM and ML-DSA" width="100%">
</p>

<p align="center">
  <a href="https://github.com/dilukangelosl/post-quantum-ready-skill/actions/workflows/selftest.yml"><img alt="CI" src="https://github.com/dilukangelosl/post-quantum-ready-skill/actions/workflows/selftest.yml/badge.svg"></a>
  <a href="https://github.com/dilukangelosl/post-quantum-ready-skill/releases"><img alt="Release" src="https://img.shields.io/github/v/release/dilukangelosl/post-quantum-ready-skill?color=22D3EE&label=release"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-8B5CF6"></a>
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-398BF3">
  <img alt="Node 24.7+" src="https://img.shields.io/badge/node-24.7%2B-398BF3">
  <img alt="NIST FIPS 203/204/205" src="https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20204%20%7C%20205-0B1020">
</p>

<p align="center">
  <b>A Claude Code skill and a zero-dependency scanner that help any team build post-quantum-ready apps<br>and migrate existing RSA / ECC cryptography to ML-KEM and ML-DSA.</b>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-does">What it does</a> ·
  <a href="#the-scanner">Scanner</a> ·
  <a href="#why-now">Why now</a> ·
  <a href="#how-it-was-tested">Testing</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

## Quick start

**As a Claude Code skill**

```bash
git clone https://github.com/dilukangelosl/post-quantum-ready-skill
cp -r post-quantum-ready-skill/post-quantum-ready ~/.claude/skills/     # or <project>/.claude/skills/
```

Then ask Claude:

```text
Audit this repo for quantum-vulnerable crypto and migrate it.
I'm starting a new API. Make it post-quantum ready from day one.
Is our nginx / SSH / JWT setup PQ-safe?
```

**As a standalone scanner** (no Claude, no dependencies)

```bash
python3 post-quantum-ready/scripts/pq_scan.py path/to/repo --fail-on high
```

## What it does

| | **NEW app mode** | **MIGRATE mode** |
|---|---|---|
| Goal | Ship PQ-ready from day one | Find and fix quantum-vulnerable crypto |
| Process | Decision table: TLS, data at rest, tokens, webhooks, certificates, SSH, mobile, wallets | Inventory → prioritize by harvest-now-decrypt-later risk → migrate → verify |
| You get | `CRYPTO.md` inventory, edge/TLS config with group logging, one crypto module with tests, pinned runtimes, CI gate | Findings table, prioritized plan with diffs, exceptions register, before/after scan |
| Backed by | [`patterns.md`](post-quantum-ready/references/patterns.md) and a [tested Node reference app](post-quantum-ready/examples/pq-ready-node) | [`pq_scan.py`](post-quantum-ready/scripts/pq_scan.py) and [per-stack recipes](post-quantum-ready/references/recipes.md) |

**Core principles:**
- **Key exchange first.** Use hybrid `X25519MLKEM768` everywhere; traffic recorded today can be decrypted later.
- **Signatures next.** Prioritize long-lived keys: roots, code signing, KMS.
- **Use platform crypto, never custom.** Every recipe uses what OpenSSL 3.5, Go 1.24+, Node 24.7+, JDK 24/27, .NET 10, rustls, AWS KMS and GCP KMS already provide.
- **Crypto agility.** Tag everything with `alg` and `kid` so rotating algorithms is a config change.
- **"Done" means the classical fallback is gone,** removed only after you've measured the negotiated groups.

## The scanner

```text
$ python3 post-quantum-ready/scripts/pq_scan.py examples/vulnerable-app --include-tests
PQ readiness scan: 6 files | critical=6, high=4, medium=10, low=2 | suppressed=0 | PQ usage lines already present: 0

By rule:
  critical tls-classical-groups      3  -> Groups X25519MLKEM768:X25519 (keep MLKEM first)
  critical classical-key-agreement   2  -> Hybrid X25519MLKEM768 / ML-KEM-768 (+ HKDF)
  critical rsa-encryption            1  -> ML-KEM-768 hybrid (X25519MLKEM768 / HPKE) -> AES-256-GCM
  high     kms-classical-keyspec     1  -> ML-DSA key spec where the KMS supports it (AWS KMS ML_DSA_65, ...)
  high     tls-legacy                1  -> TLS 1.3 (with X25519MLKEM768); at most TLS 1.2 for legacy clients
  ...
```

- **Coverage:** about 20 rules across Python, JS/TS, Go, Java/Kotlin, C#, Rust, PHP, Ruby, Solidity, Terraform, nginx, OpenSSL configs, sshd and package manifests.
- **Severity matches real risk.** RSA *encryption* is critical (harvest-now-decrypt-later). Short-lived signatures are medium.
- **Low noise:**
  - Test fixtures, comments and import lines are automatically downgraded.
  - So is the classical half of a real ML-KEM hybrid.
  - Lockfiles and vendored code are skipped.
- **Exceptions are explicit.** Add `pq-scan: ignore` on a line, or list it in a `.pq-scan-ignore` file (`<glob> [rule]  # reason, owner, date`).
- **CI-ready:**
  - `--fail-on high`
  - `--json` output to seed a crypto inventory (CBOM)
  - `--min-severity` to hide low-priority findings
  - The scanner skips itself when you vendor it into `tools/`.

> It's a heuristic. It can't see crypto inside dependencies, cloud KMS/HSM or binaries; the skill tells Claude to check those by hand.

## Why now

- **Dec 2, 2026:** NSA / CISA / ONCD said AI companies disclosed *"discoveries that impact the security of some cryptography currently in use"*. NSA issued six immediate actions: inventory, TLS 1.3 + PQ, PQ roots (interim RSA-3072/P-384), reissue certificates, apply vendor PQC updates, isolate what can't be upgraded. Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle backed it. Some cryptographers read it as a warning about 256-bit ECC (P-256, X25519, Ed25519); NSA hasn't confirmed that.
- **US EO 14412:** PQ key establishment by **2030-12-31** and PQ signatures by **2031-12-31** for high-value federal systems. Contractors must comply by 2030.
- **NIST IR 8547 (final):** RSA and elliptic-curve crypto deprecated after **2030**, disallowed after **2035**.
- **Cloudflare:** 73% of human traffic already uses PQ key agreement. Full-PQ target moved from 2029 to **2027**.
- **OpenSSH 10.6:** PQ host and user keys (`ssh-mldsa44-ed25519`) are now available, so SSH can be fully PQ.

Details and primary sources: [`references/why-now.md`](post-quantum-ready/references/why-now.md).

## What's inside

```text
post-quantum-ready/                  ← the skill (copy this folder)
├── SKILL.md                         NEW checklist · MIGRATE playbook · output format
├── references/
│   ├── why-now.md                   news, deadlines, sources
│   ├── algorithms.md                ML-KEM · ML-DSA · SLH-DSA · hybrids · codepoints · replacements
│   ├── recipes.md                   per language / server / SSH / cloud / Terraform / JWT / blockchain
│   ├── patterns.md                  KMS vs app-level · hybrid KEM · tokens · webhooks · certs · mobile · rollout
│   └── CRYPTO.template.md           inventory + exceptions register
├── scripts/pq_scan.py               scanner (stdlib Python 3.10+)
└── examples/pq-ready-node/          tested Node 24.7+ reference app
examples/vulnerable-app/             deliberately non-PQ demo (Node, Go, nginx, sshd, Terraform)
```

## How it was tested

| Check | Result |
|---|---|
| Scanner self-test | 80 positive/negative cases; CI on Python 3.10 / 3.12 / 3.14 |
| Real-world precision | Run on pyjwt, golang-jwt, node-jsonwebtoken, jjwt, paramiko, nginx-proxy, bitcoinjs-lib, express; false positives fixed; express scans clean |
| Blind skill test: migrate | A fresh agent with only the skill migrated `examples/vulnerable-app` from 5 critical / 7 high findings to **0 / 0** |
| Blind skill test: new app | A fresh agent built [`pq-ready-node`](post-quantum-ready/examples/pq-ready-node) from scratch; round-trip, tamper, rotation, replay and malformed-token tests all pass |
| Toolchains | OpenSSL 4.1, OpenSSH 10.2 and Node 24.10 verified; live `s_client` against a PQ server and a classical-only one |
| Fact-check | Every version, RFC, codepoint and cloud key spec checked against primary sources (RFC 10024, RFC 9964, NIST IR 8547 final, …) |

## Contributing

Found a false positive, a missed pattern or an outdated version? See [CONTRIBUTING.md](CONTRIBUTING.md). Every scanner rule change needs a test case. To report a security issue, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © Diluk Angelo
