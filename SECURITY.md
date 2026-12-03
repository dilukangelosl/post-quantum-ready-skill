# Security Policy

This project contains guidance and example cryptographic code. If you find something that could lead developers to an insecure implementation, please report it privately:

- Use GitHub's **[private vulnerability reporting](../../security/advisories/new)** for this repository.

Please include the affected file, a description, and (if possible) a suggested fix. You'll get an acknowledgement within 7 days.

**Scope:** `pq_scan.py`, the `examples/` code, and any recommendation in `SKILL.md` or `references/` that is wrong or unsafe.

The example code is a reference, **not** an audited library. Review it before production use, and prefer a standard HPKE / X-Wing API once your runtime provides one.
