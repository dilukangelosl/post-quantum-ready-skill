# post-quantum-ready — a Claude Code skill

**Author:** Diluk Angelo

A skill that helps Claude:

1. **Build new apps PQ-ready.** It covers TLS 1.3 with hybrid `X25519MLKEM768`, ML-KEM-768 for key exchange, ML-DSA-65 and SLH-DSA for signatures, and crypto agility.
2. **Find and migrate** quantum-vulnerable crypto (RSA, ECDSA, ECDH, DH, DSA, Ed25519, secp256k1, legacy TLS, Kyber drafts) in existing codebases. It ranks findings by "harvest now, decrypt later" risk and gives concrete replacements.

## Why now (Dec 2026)

- On **Dec 2, 2026**, Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle issued a joint statement urging migration to NIST PQC "as soon as possible".
- **US EO 14412** sets deadlines for high-value federal systems: PQ key establishment by **2030-12-31** and PQ signatures by **2031-12-31**.
- **NIST IR 8547** deprecates RSA/ECC after 2030 and disallows it after 2035.
- **Cloudflare** reports 73% of its human traffic already uses PQ key agreement, and has set 2029 as its target for full PQ.

Details and sources: [`post-quantum-ready/references/why-now.md`](post-quantum-ready/references/why-now.md).

## Install

```bash
git clone https://github.com/dilukangelosl/post-quantum-ready-skill
cp -r post-quantum-ready-skill/post-quantum-ready ~/.claude/skills/        # personal
# or: cp -r ... <project>/.claude/skills/                                  # per project
```

Then ask Claude things like "make this app post-quantum ready" or "audit this repo for quantum-vulnerable crypto".

## Scanner (works without Claude too)

```bash
python3 post-quantum-ready/scripts/pq_scan.py <repo>                  # report
python3 post-quantum-ready/scripts/pq_scan.py <repo> --json           # CBOM seed
python3 post-quantum-ready/scripts/pq_scan.py <repo> --fail-on high   # CI gate
python3 post-quantum-ready/scripts/pq_scan.py --selftest
```

The scanner is a regex heuristic that only needs the Python standard library. It won't see crypto inside dependencies, cloud KMS or HSMs, so the skill tells Claude to review those by hand.

## Layout

```
post-quantum-ready/
  SKILL.md                 # workflow: NEW app checklist + MIGRATE playbook
  references/why-now.md    # news, deadlines, sources
  references/algorithms.md # ML-KEM / ML-DSA / SLH-DSA / hybrids / replacements
  references/recipes.md    # per-language/server/cloud config
  scripts/pq_scan.py       # inventory scanner
```

## License

MIT © Diluk Angelo
