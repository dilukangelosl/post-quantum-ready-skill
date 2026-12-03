#!/usr/bin/env python3
"""Post-quantum readiness scanner. Author: Diluk Angelo.

Regex heuristic over source/config files: flags quantum-vulnerable public-key
crypto (RSA, ECC, DH, DSA), legacy TLS, pre-standard Kyber, weak hashes.
Stdlib only.

  pq_scan.py PATH [--json] [--fail-on critical|high|medium|low]
  pq_scan.py --selftest

ponytail: regex, not AST. Misses crypto inside deps/cloud/HSM and may flag
comments. Upgrade path: add semgrep rules if false positives hurt.
"""
import argparse, json, os, re, sys

SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1}

# (id, severity, regex, what, replacement)
RULES = [
    ("pem-rsa-private-key", "high", r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
     "Private key material committed in repo (classical key)", "Remove from repo, rotate; new keys ML-DSA/ML-KEM via KMS/HSM"),
    ("pem-certificate", "medium", r"-----BEGIN CERTIFICATE-----",
     "X.509 certificate (likely RSA/ECDSA)", "Plan ML-DSA / composite certs; automate renewal (ACME)"),
    ("rsa-encrypt", "critical", r"(RSA[_/-]?OAEP|RSA/ECB|PKCS1_OAEP|PKCS1v15|publicEncrypt|privateDecrypt|rsa\.EncryptOAEP|rsa\.EncryptPKCS1v15|RSA_public_encrypt|padding\.OAEP)",
     "RSA encryption / key transport (harvest-now-decrypt-later)", "ML-KEM-768 hybrid (X25519MLKEM768 / HPKE) -> AES-256-GCM"),
    ("ecdh", "critical", r"(\bECDH\b|createECDH|ecdh\.|ECDHE?_|KeyAgreement\.getInstance\(\s*\"(EC)?DH|X25519PrivateKey|x25519\.|diffieHellman|createDiffieHellman|\bDH_generate|crypto/ecdh)",
     "Classical key agreement (ECDH/DH/X25519) alone", "Hybrid X25519MLKEM768 / ML-KEM-768"),
    ("ecies", "critical", r"\b(ECIES|eciesjs|eth-crypto\.encrypt|sealedbox|crypto_box_seal|nacl\.box|box\.seal)\b",
     "ECC-based public-key encryption", "HPKE with ML-KEM (hybrid) + AES-256-GCM"),
    ("rsa-keygen", "high", r"(generateKeyPair(Sync)?\(\s*['\"]rsa|rsa\.GenerateKey|RSA\.generate|rsa\.generate_private_key|KeyPairGenerator\.getInstance\(\s*\"RSA|RSA_generate_key|new RSACryptoServiceProvider|RSA\.Create\(|genrsa|-newkey rsa)",
     "RSA key generation", "ML-DSA-65 (signing) or ML-KEM-768 (encryption)"),
    ("ec-keygen", "high", r"(generateKeyPair(Sync)?\(\s*['\"](ec|ed25519|ed448|x25519)|ecdsa\.GenerateKey|ed25519\.GenerateKey|ec\.generate_private_key|Ed25519PrivateKey\.generate|KeyPairGenerator\.getInstance\(\s*\"(EC|Ed25519|EdDSA)|ECDsa\.Create|ecparam -genkey|genpkey -algorithm (ED25519|EC))",
     "Elliptic-curve key generation", "ML-DSA-65 for signing; X25519MLKEM768 for key exchange"),
    ("dsa", "high", r"(\bDSA\.generate|dsa\.GenerateParameters|KeyPairGenerator\.getInstance\(\s*\"DSA|SHA\d*withDSA|\bssh-dss\b)",
     "DSA (classically deprecated + quantum-vulnerable)", "Remove; ML-DSA-65"),
    ("classical-sign", "medium", r"(SHA\d+with(RSA|ECDSA)|ecdsa\.Sign|ecdsa\.Verify|rsa\.SignPKCS1v15|rsa\.SignPSS|ed25519\.Sign|createSign\(|PKCS1_v1_5|pss\.new|\.sign\([^)]*ec\.ECDSA|ECDSA\()",
     "Classical signature (RSA/ECDSA/EdDSA)", "ML-DSA-65 (composite with classical during transition); SLH-DSA for long-lived roots"),
    ("secp256k1", "medium", r"\b(secp256k1|ethers\.Wallet|signTransaction|personal_sign|eth_sign|bitcoinjs|elliptic\.ec)\b",
     "secp256k1 / wallet signing (chain-mandated, quantum-vulnerable)", "Exception: isolate signer, avoid address reuse, track chain PQ roadmap"),
    ("jwt-asym", "medium", r"['\"](RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|ES256K|EdDSA)['\"]",
     "JWT/JOSE with classical asymmetric alg", "Short-lived tokens; HS256 if issuer==verifier; ML-DSA-65 JWS when available; keep alg/kid agile"),
    ("tls-legacy", "high", r"(TLSv1(\.0|\.1)?\b|SSLv[23]|TLS1_[01]_VERSION|tls\.VersionTLS1[01]|ssl\.PROTOCOL_TLSv1\b|PROTOCOL_SSLv|MinVersion:\s*tls\.VersionTLS12|minVersion:\s*['\"]TLSv1\.2)",
     "TLS < 1.3 allowed (no PQ key share possible)", "TLS 1.3 only with X25519MLKEM768"),
    ("tls-classical-groups", "high", r"(CurvePreferences:\s*\[\]tls\.CurveID\{(?![^}]*MLKEM)|ssl_ecdh_curve\s+(?![^;]*MLKEM)|ecdhCurve:\s*['\"](?![^'\"]*MLKEM)|Groups\s*=\s*(?!.*MLKEM)|set_ecdh_curve\()",
     "TLS key-exchange groups pinned without ML-KEM hybrid", "Groups X25519MLKEM768:X25519"),
    ("kyber-draft", "medium", r"(X25519Kyber768Draft00|x25519_kyber768|\bkyber(512|768|1024)\b|0x6399|p256_kyber)",
     "Pre-standard Kyber draft", "Standard ML-KEM / X25519MLKEM768 (0x11EC)"),
    ("ssh-classical", "medium", r"\b(ssh-rsa|ecdsa-sha2-nistp\d+|diffie-hellman-group\d+-sha\d+|diffie-hellman-group-exchange)\b",
     "Classical SSH key/kex", "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512"),
    ("rsa-generic", "low", r"\b(RSA|rsa)[_.]?(PrivateKey|PublicKey|key)\b",
     "RSA key object", "Review usage: ML-KEM (encryption) / ML-DSA (signing)"),
    ("aes128", "low", r"\b(AES[-_]?128|aes-128-|AES128)\b",
     "AES-128 (Grover halves strength)", "AES-256-GCM for long-lived data"),
    ("weak-hash", "low", r"\b(MD5|md5|SHA1|sha1|SHA-1)\b(?!\w)",
     "MD5/SHA-1 (classically broken)", "SHA-256+ / SHA-3"),
]
COMPILED = [(i, s, re.compile(p), w, r) for i, s, p, w, r in RULES]

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__",
             "target", ".next", ".idea", "coverage", ".terraform"}
EXTS = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".java", ".kt", ".scala", ".rs",
        ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rb", ".php", ".swift", ".m", ".sol", ".dart",
        ".yaml", ".yml", ".json", ".toml", ".ini", ".conf", ".cfg", ".env", ".tf", ".sh", ".pem",
        ".crt", ".key", ".cnf", ".properties", ".xml", ".gradle"}
NAMES = {"Dockerfile", "nginx.conf", "sshd_config", "ssh_config", "Caddyfile", "openssl.cnf"}
MAX_BYTES = 2_000_000


def scan_text(text, path="<text>"):
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000:  # minified / data blobs
            continue
        for rid, sev, rx, what, repl in COMPILED:
            if rx.search(line):
                out.append({"file": path, "line": n, "rule": rid, "severity": sev, "what": what,
                            "replace_with": repl, "snippet": line.strip()[:160]})
    return out


def scan_path(root):
    if os.path.isfile(root):
        files = [root]
    else:
        files = []
        for d, dirs, fs in os.walk(root):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
            files += [os.path.join(d, f) for f in fs
                      if os.path.splitext(f)[1].lower() in EXTS or f in NAMES]
    findings = []
    for f in files:
        try:
            if os.path.getsize(f) > MAX_BYTES:
                continue
            with open(f, encoding="utf-8", errors="ignore") as fh:
                findings += scan_text(fh.read(), os.path.relpath(f, root) if f != root else f)
        except OSError:
            continue
    findings.sort(key=lambda x: (-SEV[x["severity"]], x["file"], x["line"]))
    return findings


def report(findings):
    if not findings:
        print("No quantum-vulnerable crypto patterns found (heuristic). Still check deps, cloud KMS, endpoints.")
        return
    counts = {s: sum(f["severity"] == s for f in findings) for s in SEV}
    print("PQ readiness scan: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    cur = None
    for f in findings:
        if f["severity"] != cur:
            cur = f["severity"]
            print(f"\n== {cur.upper()} ==")
        print(f"{f['file']}:{f['line']}  [{f['rule']}] {f['what']}\n    -> {f['replace_with']}\n    | {f['snippet']}")


def selftest():
    hit = lambda s: {f["rule"] for f in scan_text(s)}
    assert "rsa-encrypt" in hit("cipher = PKCS1_OAEP.new(key)")
    assert "rsa-keygen" in hit("k, _ := rsa.GenerateKey(rand.Reader, 2048)")
    assert "ec-keygen" in hit("crypto.generateKeyPairSync('ed25519')")
    assert "ecdh" in hit("const e = crypto.createECDH('prime256v1')")
    assert "jwt-asym" in hit("jwt.sign(p, k, { algorithm: 'RS256' })")
    assert "tls-legacy" in hit("MinVersion: tls.VersionTLS12,")
    assert "tls-classical-groups" in hit("ssl_ecdh_curve X25519:prime256v1;")
    assert "tls-classical-groups" not in hit("ssl_ecdh_curve X25519MLKEM768:X25519;")
    assert "tls-classical-groups" not in hit("CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},")
    assert "kyber-draft" in hit("groups = X25519Kyber768Draft00")
    assert "pem-rsa-private-key" in hit("-----BEGIN RSA PRIVATE KEY-----")
    assert "ssh-classical" in hit("KexAlgorithms diffie-hellman-group14-sha256")
    assert hit("key = AESGCM(os.urandom(32)); h = hashlib.sha256(x)") == set()
    assert hit("mlkem.GenerateKey768()") == set()
    print("selftest ok")


def main():
    ap = argparse.ArgumentParser(description="Scan a codebase for quantum-vulnerable cryptography.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", action="store_true", help="JSON output (CBOM seed)")
    ap.add_argument("--fail-on", choices=list(SEV), help="exit 1 if any finding at/above this severity")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    findings = scan_path(a.path)
    print(json.dumps(findings, indent=2)) if a.json else report(findings)
    if a.fail_on and any(SEV[f["severity"]] >= SEV[a.fail_on] for f in findings):
        sys.exit(1)


if __name__ == "__main__":
    main()
