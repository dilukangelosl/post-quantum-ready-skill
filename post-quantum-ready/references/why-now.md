# Why migrate now (as of December 2026)

- **Dec 2, 2026 — joint industry statement.** Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle jointly urged organizations to move to NIST post-quantum standards and "accelerate the migration as soon as possible". It followed a same-day NSA / CISA / ONCD advisory noting AI companies had "disclosed discoveries that impact the security of some cryptography currently in use" (no immediate, widespread threat stated). Cloudflare's CEO said they were briefed on something undisclosed and called the move urgent. Cloudflare says the recent AI-assisted lattice research is theoretical and does not undermine deployed PQ systems.
- **Cloudflare:** 73% of human traffic to Cloudflare used PQ (X25519MLKEM768) key agreement as of Dec 1, 2026. Cloudflare moved its own full-PQ target (incl. authentication) to **2029** (April 2026). Launched a public CA with Merkle Tree Certificates (Sept 2026).
- **US Executive Order 14412** (June 22, 2026) "Securing the Nation Against Advanced Cryptographic Attacks":
  - High-value / high-impact federal systems: PQ **key establishment by Dec 31, 2030**, PQ **signatures by Dec 31, 2031**.
  - Federal contractors: FAR rules to require FIPS PQC compliance by **Dec 31, 2030**.
  - CISA + NIST to define minimum **CBOM** (cryptographic bill of materials) elements.
- **NIST IR 8547:** quantum-vulnerable public-key crypto (RSA, ECDSA, EdDSA, DH, ECDH) **deprecated after 2030, disallowed after 2035**. Symmetric crypto (AES) is not being replaced.
- **OMB M-26-15:** federal agencies must support TLS 1.3 by Jan 2, 2030.
- Past crypto transitions took 10–20 years. The deadlines above leave ~4 years.

## Threat model in one paragraph

Shor's algorithm on a large quantum computer breaks RSA, DH and all elliptic-curve crypto (ECDSA, ECDH, Ed25519, secp256k1). Grover only halves symmetric/hash strength, so AES-256 and SHA-256+ remain fine. Adversaries can record encrypted traffic now and decrypt it later ("harvest now, decrypt later"), so **key exchange is urgent today**; signatures become urgent when a cryptographically relevant quantum computer (or a classical/AI break) appears, but long-lived keys (roots, firmware, code signing) take years to rotate, so start now.

## Sources

- https://blog.cloudflare.com/post-quantum-eo-2026
- https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/
- https://www.cloudflare.com/press/press-releases/2026/cloudflare-announces-public-certificate-authority-for-the-post-quantum-web/
- https://fortune.com/2026/12/03/amazon-apple-openai-anthropic-and-other-top-ai-and-tech-companies-urge-moving-to-stronger-encryption-as-soon-as-possible-in-rare-joint-statement/
- https://www.helpnetsecurity.com/2026/10/28/nist-post-quantum-cryptography-migration-roadmap/
- NIST IR 8547: https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf
- FIPS 203/204/205: https://csrc.nist.gov/projects/post-quantum-cryptography
