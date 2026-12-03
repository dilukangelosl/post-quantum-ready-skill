# post-quantum-ready: a Claude Code skill

**Author:** Diluk Angelo · **License:** MIT · **Status:** tested (see [Testing](#testing))

This skill helps Claude (and any developer) do two things:

1. **Build new apps PQ-ready.**
   - TLS 1.3 with hybrid `X25519MLKEM768`.
   - KMS envelope encryption, or hybrid X25519 + ML-KEM-768, for data at rest.
   - HMAC or ML-DSA tokens and webhooks.
   - A `CRYPTO.md` inventory and a CI gate.
2. **Find and migrate** quantum-vulnerable crypto in existing codebases: RSA, ECDH/DH, ECDSA/EdDSA, secp256k1, legacy TLS, classical KMS keys, Kyber drafts. Findings are ranked by "harvest now, decrypt later" risk, with concrete replacements and per-stack recipes.

## Why now (Dec 2026)

- **Dec 2, 2026:** Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle jointly urged migration to NIST PQC "as soon as possible", alongside an NSA/CISA/ONCD advisory.
- **US EO 14412:** PQ key establishment by **2030-12-31** and PQ signatures by **2031-12-31** for high-value federal systems. Contractors must comply by 2030.
- **NIST IR 8547 (final):** RSA/ECC deprecated after 2030, disallowed after 2035.
- **Cloudflare:** two-thirds or more of human traffic is already on PQ key agreement. Full-PQ target: 2029.

Details and sources: [`references/why-now.md`](post-quantum-ready/references/why-now.md).

## Install

```bash
git clone https://github.com/dilukangelosl/post-quantum-ready-skill
cp -r post-quantum-ready-skill/post-quantum-ready ~/.claude/skills/          # all your projects
# or: cp -r post-quantum-ready-skill/post-quantum-ready <project>/.claude/skills/
```

Then ask Claude, for example:
- "Audit this repo for quantum-vulnerable crypto and migrate it."
- "I'm starting a new API; make it post-quantum ready from day one."
- "Is our nginx / SSH / JWT setup PQ-safe?"

## Scanner (no Claude needed)

Requires only the Python standard library, version 3.10 or later.

```bash
python3 post-quantum-ready/scripts/pq_scan.py <repo>                        # grouped report
python3 post-quantum-ready/scripts/pq_scan.py <repo> --min-severity medium  # hide low
python3 post-quantum-ready/scripts/pq_scan.py <repo> --json                 # CBOM seed
python3 post-quantum-ready/scripts/pq_scan.py <repo> --fail-on high         # CI gate
python3 post-quantum-ready/scripts/pq_scan.py --selftest
```

- **What it covers:** about 20 rules across Python, JS/TS, Go, Java/Kotlin, C#, Rust, PHP, Ruby, Solidity, Terraform, nginx, OpenSSL, sshd, and package manifests.
- **Automatic downgrades to low:** test/fixture paths, comments, imports, and the classical half of a real ML-KEM hybrid.
- **Exceptions:** add `pq-scan: ignore` on a line, or list it in a `.pq-scan-ignore` file (`<glob> [rule]  # reason, owner, date`).
- **CI use:** you can copy the script into your app (`tools/pq_scan.py`); it skips itself.
- **Limits:** it's a heuristic. It can't see crypto inside dependencies, cloud KMS/HSM or binaries.

Try it: `python3 post-quantum-ready/scripts/pq_scan.py examples/vulnerable-app --include-tests`

## What's inside

```
post-quantum-ready/                 # ← the skill (copy this folder)
  SKILL.md                          # NEW checklist + MIGRATE playbook + output format
  references/why-now.md             # news, deadlines, sources
  references/algorithms.md          # ML-KEM / ML-DSA / SLH-DSA / hybrids / codepoints / replacements
  references/recipes.md             # per language, server, SSH, cloud, Terraform, JWT, blockchain (versions as of Dec 2026)
  references/patterns.md            # KMS vs app-level, hybrid KEM combiner, tokens, webhooks, certs, mobile, rollout, re-encryption
  references/CRYPTO.template.md     # inventory + exceptions register template
  scripts/pq_scan.py                # scanner
  examples/pq-ready-node/           # tested Node 24.7+ reference app (hybrid envelope encryption, ML-DSA webhooks, HMAC tokens, nginx, CI)
examples/vulnerable-app/            # deliberately non-PQ demo (Node, Go, nginx, sshd, Terraform)
```

## Testing

How this skill was validated (Dec 2026):
- **Scanner self-test:** 80 positive and negative cases across languages. CI runs it on Python 3.10, 3.12 and 3.14.
- **Real-world precision:** run against pyjwt, golang-jwt, node-jsonwebtoken, jjwt, paramiko, nginx-proxy, bitcoinjs-lib and express. False positives were fixed: RSA signing had been misread as encryption, test fixtures, lockfiles, comments, imports, and hybrid halves. express (no crypto) is clean. paramiko's real classical-only SSH KEX stays critical while its ML-KEM hybrid is recognised.
- **Skill tests with fresh agents:**
  - *Migrate:* an agent migrated `examples/vulnerable-app` using only the skill, going from 5 critical / 7 high findings to 0 / 0.
  - *New app:* an agent built `examples/pq-ready-node` from scratch. All tests pass: round-trip, tamper detection, key rotation, webhook replay/stale rejection, malformed tokens.
  - Both agents' feedback was folded back into the skill: 17 + 12 issues.
- **Toolchain checks:** OpenSSL 4.1 (ML-KEM/ML-DSA/hybrids), OpenSSH 10.2 (`mlkem768x25519-sha256`), Node 24.10 (ML-KEM/ML-DSA/SLH-DSA APIs and sizes), and a live `openssl s_client` against a PQ server and a classical-only one.
- **Fact-check:** every version, codepoint, RFC and cloud key spec was checked against primary sources. Corrections applied: RFC 10024, RFC 9964, Go 1.27 `crypto/mldsa`, OpenSSL 3.5 hybrids, NIST IR 8547 final, BIP-360 P2MR, AWS/GCP key specs.

## License

MIT © Diluk Angelo
