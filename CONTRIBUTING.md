# Contributing

Thanks for helping make more of the internet post-quantum ready.

## Reporting
- **False positive / missed pattern:** open an issue with the *Scanner finding* template. Include the code line, file type, and what you expected.
- **Outdated version or fact:** open an issue with a link to a primary source (release notes, RFC, NIST, vendor docs).
- **Security issue in the scanner or example code:** see [SECURITY.md](SECURITY.md). Don't open a public issue.

## Changing the scanner
1. Edit `post-quantum-ready/scripts/pq_scan.py`. Add a **positive and a negative** case to `CASES` for every rule you touch.
2. Run `python3 post-quantum-ready/scripts/pq_scan.py --selftest`.
3. Keep the vendored copy in sync: `cp post-quantum-ready/scripts/pq_scan.py post-quantum-ready/examples/pq-ready-node/tools/pq_scan.py`.
4. Severity follows the table in `SKILL.md`, Step 2. Encryption and key exchange that protect long-lived data are critical; short-lived signatures are medium.
5. The scanner uses the Python standard library only.

## Changing the references
- Each version claim needs a source. Record the date in `references/recipes.md` ("As of …").
- Prefer platform crypto. Don't add instructions to hand-roll primitives.

## Example app
`node post-quantum-ready/examples/pq-ready-node/test/crypto.test.mjs` must pass on Node 24.7+.

## Commits & PRs
Keep PRs small and focused, and update `CHANGELOG.md` under an `Unreleased` heading.
