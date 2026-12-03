# vulnerable-app (demo)

This app is deliberately **not** post-quantum ready. It contains RSA-OAEP on stored SSNs, X25519-only key agreement, ECDSA webhook keys, RS256 30-day JWTs, TLS 1.1/1.2 with classical groups, classical SSH KEX, an RSA KMS key, and a Terraform RSA root CA.

    python3 ../../post-quantum-ready/scripts/pq_scan.py . --include-tests

`--include-tests` is needed because this folder sits under `examples/`, which the scanner downgrades by default.

Expected: 6 critical, 4 high, `--fail-on high` exits 1. For the fixed version, ask Claude with the skill: "make examples/vulnerable-app post-quantum ready".
