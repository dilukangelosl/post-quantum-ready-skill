# Why migrate now (as of December 2026)

- **Nov 30, 2026: Anthropic lattice papers.** Anthropic published four math papers on lattice-based cryptography, with Lean formalizations. Cloudflare's analysis: the results are "purely theoretical, and [do] not impact the security of deployed cryptosystems". The attack would be orders of magnitude slower than the best classical attacks. ML-KEM and ML-DSA remain the recommendation.
- **Dec 2, 2026: US government.**
  - A joint ONCD / NSA / CISA statement says American AI companies "have disclosed discoveries that impact the security of some cryptography currently in use". It adds that these "do not present an immediate and widespread threat". It doesn't name the algorithms affected.
  - NSA advisory *Immediate Actions to Push Toward Post-Quantum*: seven pages, aimed at National Security Systems, no new deadline. Its six ordered actions (as reported; the PDF wasn't directly accessible):
    1. Inventory crypto across TLS, IPsec, SSH, PKI, code signing, Wi-Fi and identity. Record per system the algorithms for key establishment, signatures and certificates.
    2. TLS 1.3 with PQ settings; remove weak curves and deprecated DH groups.
    3. Stand up PQ CAs and roots of trust. Classical roots: RSA-3072 or P-384.
    4. Reissue certificates that use deprecated algorithms, re-sign software and firmware, and remove old trust anchors.
    5. Apply vendor PQC updates, test them, then restrict products to the approved profile.
    6. Isolate what can't be upgraded, write a mitigation plan for each, and detect weak crypto in live traffic.
  - The advisory accepts hybrid key exchange: "If needing a hybrid key exchange, configure according to IETF RFC 10024". This is a shift from NSA's earlier position against hybrids.
  - **Interpretation, not confirmed by NSA:** Filippo Valsorda reads the advisory's curve list as a sign that 256-bit curves (P-256, X25519, Ed25519) "are likely broken or significantly weaker than we thought". He calls RSA and P-384 a possible interim measure. His advice: "get your TLS connections to X25519MLKEM768, get your private PKI to ML-DSA (or RSA 3072/P-384 if you really can't do it), get ready to rotate your WebPKI certificates and update your TLS/ACME stack, update OpenSSH to 10.6 and rotate to ssh-mldsa44-ed25519 keys". Other cryptographers (e.g. Scott Aaronson) see no imminent danger.
  - **Practical upshot:** a hybrid X25519MLKEM768 key exchange stays safe while ML-KEM holds. A classical-only key exchange, and long-lived 256-bit ECC signatures, may fail sooner than "when a quantum computer exists".
- **Dec 2–3, 2026: industry.**
  - Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle said they "strongly support" moving to NIST post-quantum standards as soon as possible.
  - Cloudflare moved its own full-PQ target, covering encryption and authentication, **from 2029 to 2027**:
    - End of 2026: internal CA supports PQ.
    - Q1 2027: free PQ Merkle Tree Certificates.
    - Q2 2027: PQ JWTs, TLS and SSH on its interfaces.
    - 2027: all products fully PQ, and critical vendors required to use PQC.
- **Cloudflare adoption:** 73% of human traffic was PQ-encrypted (X25519MLKEM768) as of Dec 2026, up from more than 65% in April 2026.
- **US Executive Order 14412** (June 22, 2026) "Securing the Nation Against Advanced Cryptographic Attacks":
  - High-value / high-impact federal systems: PQ **key establishment by Dec 31, 2030**, PQ **signatures by Dec 31, 2031**.
  - Federal contractors: FAR rules to require FIPS PQC compliance by **Dec 31, 2030**.
  - CISA + NIST to define minimum **CBOM** (cryptographic bill of materials) elements.
- **NIST IR 8547 (final, Oct 27, 2026):** quantum-vulnerable public-key crypto (RSA, ECDSA, EdDSA, DH, ECDH) **deprecated after 2030, disallowed after 2035**. Symmetric crypto (AES) is not being replaced.
- **OMB M-26-15:** federal agencies must support TLS 1.3 by Jan 2, 2030.
- Past crypto transitions took 10–20 years. The deadlines above leave ~4 years.

## Threat model in one paragraph

Shor's algorithm on a large quantum computer breaks RSA, DH and all elliptic-curve crypto (ECDSA, ECDH, Ed25519, secp256k1). Grover only halves symmetric/hash strength, so AES-256 and SHA-256+ remain fine. Adversaries can record encrypted traffic now and decrypt it later ("harvest now, decrypt later"), so **key exchange is urgent today**; signatures become urgent when a cryptographically relevant quantum computer, or a classical/AI-assisted break, appears (the Dec 2026 advisory suggests the latter can't be ruled out for 256-bit ECC), but long-lived keys (roots, firmware, code signing) take years to rotate, so start now.

## Sources

- Cloudflare, "Post-quantum cryptography is still safe" (Dec 2026): https://blog.cloudflare.com/pq-is-still-safe/
- Cloudflare, "Cloudflare will be fully post-quantum in 2027": https://blog.cloudflare.com/project-quantum-leap/
- Joint ONCD/NSA/CISA statement: https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities
- NSA advisory PDF: https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
- Filippo Valsorda, "What to Make of the NSA Advisory": https://words.filippo.io/nsa-advisory/
- Coverage: https://therecord.media/cisa-oncd-nsa-cryptography-warnings-quantum-resistance-guidance, https://venturebeat.com/security/nsa-cites-ai-discoveries-in-encryption-warning-as-a-cryptographer-says-the-threat-may-not-require-quantum-computers
- OpenSSH release notes (10.6 `ssh-mldsa44-ed25519`): https://www.openssh.org/releasenotes.html

- https://blog.cloudflare.com/post-quantum-eo-2026
- https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/
- https://www.cloudflare.com/press/press-releases/2026/cloudflare-announces-public-certificate-authority-for-the-post-quantum-web/
- https://fortune.com/2026/12/03/amazon-apple-openai-anthropic-and-other-top-ai-and-tech-companies-urge-moving-to-stronger-encryption-as-soon-as-possible-in-rare-joint-statement/
- https://www.helpnetsecurity.com/2026/10/28/nist-post-quantum-cryptography-migration-roadmap/
- NIST IR 8547 (final): https://csrc.nist.gov/pubs/ir/8547/final and https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- EO 14412: https://www.federalregister.gov/documents/2026/06/25/2026-12909/
- Cloudflare PQ 2025/2026 status: https://blog.cloudflare.com/pq-2025
- RFC 10024 (hybrid ECDHE-MLKEM for TLS): https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/
- RFC 9964 (ML-DSA for JOSE/COSE): https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/
- OpenSSH PQ: https://www.openssh.com/pq.html
- FIPS 203/204/205: https://csrc.nist.gov/projects/post-quantum-cryptography
