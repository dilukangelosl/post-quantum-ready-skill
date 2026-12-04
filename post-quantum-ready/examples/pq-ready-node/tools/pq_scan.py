#!/usr/bin/env python3
"""Post-quantum readiness scanner. Author: Diluk Angelo. License: MIT.

Regex heuristic over source/config files: flags quantum-vulnerable public-key
crypto (RSA, ECC, DH, DSA), legacy TLS, pre-standard Kyber, classical KMS key
specs, weak hashes. Also counts PQ signals (ML-KEM/ML-DSA/...) already present.
Stdlib only, Python 3.10+.

  pq_scan.py [PATH] [--json] [--min-severity LEVEL] [--fail-on LEVEL] [--include-tests]
  pq_scan.py --selftest

Exceptions:
  - inline: put `pq-scan: ignore` in a comment on the line
  - file:   `.pq-scan-ignore` at the scan root, one `<glob> [rule-id]  # reason, owner, deadline` per line
            (use this for JSON/configs that can't hold comments; it doubles as your exception register)
Downgraded to low (and tagged): test/fixture/example paths (unless --include-tests),
comment lines, import lines, and classical key exchange sitting next to real ML-KEM usage
(likely the classical half of a hybrid).

pq-scan: skip-file   (this marker in a file's first 2 KB makes the scanner skip it, e.g. a vendored copy of this script)

ponytail: regex, not AST. Misses crypto inside deps/cloud/HSM and may flag
comments/docs. Upgrade path: semgrep rules if precision matters more than reach.
"""
import argparse, fnmatch, json, os, re, sys

SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1}

# (id, severity, regex, what, replacement)   -- order = report order within a severity
RULES = [
    # --- critical: harvest-now-decrypt-later (key exchange / public-key encryption)
    ("rsa-encryption", "critical",
     r"(RSA[_/-]?OAEP|RSA/ECB|RSA1_5|PKCS1_OAEP|\bpublicEncrypt\b|\bprivateDecrypt\b|rsa\.EncryptOAEP|rsa\.DecryptOAEP|"
     r"rsa\.EncryptPKCS1v15|rsa\.DecryptPKCS1v15|RSA_public_encrypt|RSA_private_decrypt|padding\.OAEP|"
     r"Cipher\.getInstance\(\s*\"RSA|RSAEncryptionPadding|openssl_public_encrypt|openssl_private_decrypt|\bOaep::new|Pkcs1v15Encrypt|"
     r"\brsautl\b|pkeyutl\s+-encrypt)",
     "RSA encryption / key transport (harvest-now-decrypt-later)",
     "ML-KEM-768 hybrid (X25519MLKEM768 / HPKE) -> AES-256-GCM"),
    ("classical-key-agreement", "critical",
     r"(\bECDH(_ES|-ES)?\b|createECDH|ecdh\.(P256|P384|P521|X25519)\(|\.ECDH\(|crypto/ecdh|generateKeyPair(Sync)?\(\s*['\"](x25519|x448)['\"]|KeyAgreement\.getInstance\(\s*\"(X?EC)?DH|X25519PrivateKey|X448PrivateKey|"
     r"\bx25519\.|createDiffieHellman|getDiffieHellman|diffieHellman\(|\bDH_generate|\bECDiffieHellman|agreement::(X25519|ECDH_P)|"
     r"x25519_dalek|\bscalarmult\b|crypto_kx_|crypto_scalarmult|deriveBits\(|genpkey\s+-algorithm\s+X(25519|448)|"
     r"KeyPairGenerator\.getInstance\(\s*\"(XDH|X25519|X448)\")",
     "Classical key agreement (ECDH/DH/X25519) on its own",
     "Hybrid X25519MLKEM768 / ML-KEM-768 (+ HKDF)"),
    ("ecc-encryption", "critical",
     r"(\bECIES\b|eciesjs|eccrypto|eth-crypto|\bsealedbox\b|SealedBox|crypto_box_seal|crypto_box\b|nacl\.box|box\.seal|"
     r"\bnacl\.public\.Box\b|PrivateKey\(\)\.public_key.*Box)",
     "ECC-based public-key encryption (ECIES / NaCl box)",
     "HPKE with ML-KEM hybrid + AES-256-GCM / ChaCha20-Poly1305"),
    # --- high: long-lived keys, legacy TLS, cloud key specs
    ("committed-private-key", "high", r"-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
     "Private key material in repo (classical key)",
     "Remove from repo and rotate; generate new keys in KMS/HSM (ML-DSA / ML-KEM where supported)"),
    ("rsa-keygen", "high",
     r"(generateKeyPair(Sync)?\(\s*['\"]rsa|rsa\.GenerateKey|RSA\.generate\(|rsa\.generate_private_key|rsa\.newkeys|"
     r"KeyPairGenerator\.getInstance\(\s*\"RSA|RSA_generate_key|RSACryptoServiceProvider|RSA\.Create\(|\bgenrsa\b|"
     r"-newkey\s+rsa|genpkey\s+-algorithm\s+RSA|RsaPrivateKey::new|name:\s*['\"]RSA-(OAEP|PSS)['\"]|"
     r"name:\s*['\"]RSASSA-PKCS1-v1_5['\"]|openssl_pkey_new|ssh-keygen\s+-t\s+rsa|algorithm\s*=\s*\"RSA\")",
     "RSA key generation", "ML-DSA-65 (signing) or ML-KEM-768 (encryption)"),
    ("ec-keygen", "high",
     r"(generateKeyPair(Sync)?\(\s*['\"](ec|ed25519|ed448)['\"]|ecdsa\.GenerateKey|ed25519\.GenerateKey|"
     r"ec\.generate_private_key|Ed25519PrivateKey\.generate|SigningKey\.generate|KeyPairGenerator\.getInstance\(\s*\"(EC|Ed25519|EdDSA)\"|"
     r"ECDsa\.Create|ecparam\s+-genkey|genpkey\s+-algorithm\s+(ED25519|EC)\b|"
     r"ssh-keygen\s+-t\s+(ecdsa|ed25519)|algorithm\s*=\s*\"(ECDSA|ED25519)\"|name:\s*['\"](ECDSA|Ed25519)['\"])",
     "Elliptic-curve signing key generation (ECDSA/EdDSA)", "ML-DSA-65 (or KMS-held ML-DSA key); SLH-DSA for long-lived roots"),
    ("dsa", "high",
     r"(\bDSA\.generate|dsa\.GenerateParameters|KeyPairGenerator\.getInstance\(\s*\"DSA\"|SHA\d*withDSA|\bssh-dss\b|dsaparam|DSACryptoServiceProvider)",
     "DSA (classically deprecated + quantum-vulnerable)", "Remove; ML-DSA-65"),
    ("tls-legacy", "high",
     r"(\bTLSv1(\.0|\.1)?\b(?!\.[23])|\bSSLv[23]\b|TLS1_[01]_VERSION|tls\.VersionTLS1[01]\b|ssl\.PROTOCOL_TLSv1(_1)?\b|PROTOCOL_SSLv|"
     r"TLSv1_method|SslProtocols\.(Tls|Tls11|Ssl3)\b|minVersion:\s*['\"]TLSv1(\.1)?['\"])",
     "TLS 1.0/1.1/SSL enabled", "TLS 1.3 (with X25519MLKEM768); at most TLS 1.2 for legacy clients"),
    ("tls-classical-groups", "critical",
     r"(CurvePreferences:\s*\[\]tls\.CurveID\{(?![^}]*MLKEM)|ssl_ecdh_curve\s+(?![^;]*MLKEM)|ecdhCurve:\s*['\"](?![^'\"]*MLKEM)|"
     r"^\s*Groups\s*=\s*(?!.*MLKEM)|\bset_ecdh_curve\(|\bcurves?\s*=\s*\[?\s*['\"]?(prime256v1|secp384r1|X25519)['\"]?\s*\]?\s*$|"
     r"jdk\.tls\.namedGroups=(?!.*MLKEM))",
     "TLS key-exchange groups pinned without an ML-KEM hybrid", "Groups X25519MLKEM768:X25519 (keep MLKEM first)"),
    ("kms-classical-keyspec", "high",
     r"(\b(KeySpec|key_spec|customer_master_key_spec|KeyUsage.*KeySpec|keySpec)\W+['\"]?(RSA_\d+|ECC_NIST_P\d+|ECC_SECG_P256K1)|"
     r"\b(EC_SIGN_P\d+_SHA\d+|RSA_SIGN_PSS_\d+|RSA_SIGN_PKCS1_\d+|RSA_DECRYPT_OAEP_\d+)\b|\bkey_algorithm\s*=\s*\"(RSA|EC)_)",
     "Cloud KMS / cert key spec is classical (RSA/ECC)", "ML-DSA key spec where the KMS supports it (AWS KMS ML_DSA_65, GCP PQ_SIGN_ML_DSA_65); plan rotation"),
    # --- medium: signatures, auth tokens, SSH, drafts, TLS 1.2 floor
    ("classical-signature", "medium",
     r"(SHA\d+with(RSA|ECDSA|PLAIN-ECDSA)|ecdsa\.Sign|ecdsa\.Verify|rsa\.SignPKCS1v15|rsa\.VerifyPKCS1v15|rsa\.SignPSS|rsa\.VerifyPSS|"
     r"ed25519\.Sign|ed25519\.Verify|\bcreateSign\(|\bcreateVerify\(|PKCS1_v1_5|PKCS1v15\(\)|padding\.PSS|\bpss\.new|"
     r"\bECDSA\(|ECDSA_P(256|384)|RSA_PKCS1_|RSA_PSS_|name:\s*['\"](ECDSA|RSA-PSS|RSASSA-PKCS1-v1_5|Ed25519)['\"]|"
     r"\bSignature\.getInstance\(\s*\"(Ed25519|EdDSA|RSASSA-PSS)\"|SigningKey::from|openssl_sign\(|openssl_verify\(|"
     r"\bk256::|\bp256::ecdsa|\bp384::ecdsa|ed25519_dalek|crypto_sign\b|nacl\.sign\b)",
     "Classical signature (RSA/ECDSA/EdDSA)",
     "ML-DSA-65 (composite/dual-sign with classical during transition); SLH-DSA for long-lived roots"),
    ("jwt-classical-alg", "medium",
     r"['\"](RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|ES256K|EdDSA|ECDH-ES(\+A\d+KW)?|RSA-OAEP(-256)?)['\"]",
     "JWT/JOSE with classical asymmetric alg",
     "Short-lived tokens; HS256 if issuer==verifier; ML-DSA JWS when your library supports it; keep alg/kid agile"),
    ("secp256k1", "medium",
     r"(\bsecp256k1\b|\becrecover\b|ethers\.Wallet|\bsignTransaction\b|personal_sign|eth_sign|"
     r"(from|require\()\s*['\"](bitcoinjs-lib|elliptic|tiny-secp256k1|@noble/secp256k1|@noble/curves/secp256k1)['\"]|\bnew\s+EC\(\s*['\"]secp256k1)",
     "secp256k1 / wallet signing (chain-mandated, quantum-vulnerable)",
     "Exception: isolate signer behind one interface, no address reuse, track the chain's PQ roadmap"),
    ("ssh-kex", "medium",
     r"\b(diffie-hellman-group\d+-sha\d+|diffie-hellman-group-exchange-sha\d+|curve25519-sha256(@libssh\.org)?|ecdh-sha2-nistp\d+)\b",
     "Classical SSH key exchange",
     "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512 first (OpenSSH 9.9+/10); classical last only as fallback"),
    ("ssh-host-key", "medium",
     r"(\b(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp\d+)\b|^\s*HostKey\s+\S*ssh_host_(rsa|dsa|ecdsa|ed25519)_key)",
     "Classical SSH host/user key",
     "OpenSSH 10.6+: ssh-keygen -t mldsa44-ed25519; list ssh-mldsa44-ed25519 first in HostKeyAlgorithms/PubkeyAcceptedAlgorithms; drop ssh-rsa/ssh-dss"),
    ("kyber-draft", "medium",
     r"(X25519Kyber768Draft00|x25519_kyber768|\bkyber(512|768|1024)\b|0x6399|\bp256_kyber|Kyber768Draft)",
     "Pre-standard Kyber draft", "Standard ML-KEM-768 / X25519MLKEM768 (0x11EC)"),
    ("tls12-floor", "medium",
     r"(ssl_protocols[^;]*TLSv1\.2|MinVersion:\s*tls\.VersionTLS12|minVersion:\s*['\"]TLSv1\.2['\"]|ssl\.TLSVersion\.TLSv1_2|"
     r"MinProtocol\s*=\s*TLSv1\.2|SslProtocols\.Tls12\b|TLS1_2_VERSION)",
     "TLS 1.2 still accepted (hybrid PQ key exchange is TLS 1.3-only -> downgrade path)",
     "TLS 1.3 minimum once clients allow; meanwhile monitor negotiated version/group"),
    ("crypto-dependency", "medium",
     r"^\s*['\"]?(node-rsa|node-forge|jsrsasign|elliptic|tweetnacl|eccrypto|eciesjs|ecdsa|rsa|pycryptodomex?|PyNaCl|"
     r"golang\.org/x/crypto/ssh|github\.com/decred/dcrd/dcrec/secp256k1|jsonwebtoken|jose|jws|python-jose|PyJWT|"
     r"github\.com/golang-jwt/jwt(/v\d)?|io\.jsonwebtoken|ethers|web3|bitcoinjs-lib)['\"]?\s*(['\"]?\s*:|[=<>~!]=?|==|\s+v\d|$)",
     "Dependency on a classical public-key crypto / JWT / wallet library", "Check which algorithms you use and the lib's PQ roadmap; wrap behind one agile interface"),
    # --- low: informational
    ("rsa-key-object", "low", r"(?i)\brsa[_.:]*(private|public)_?key\b",
     "RSA key object", "Review usage: ML-KEM (encryption) / ML-DSA (signing)"),
    ("aes128", "low", r"\b(AES[-_]?128|aes-128-|AES128|A128GCM|A128KW|aes128-(gcm|ctr|cbc))\b",
     "AES-128 (Grover halves effective strength)", "AES-256-GCM for long-lived data"),
    ("weak-hash", "low", r"(?<![\w-])(MD5|md5|SHA1|sha1|SHA-1)(?![\w-]|\.js)",
     "MD5/SHA-1 (classically broken)", "SHA-256+ / SHA-3"),
]
COMPILED = [(i, s, re.compile(p), w, r) for i, s, p, w, r in RULES]
PQ_SIGNAL = re.compile(r"(ML-?KEM|MLKEM|ML-?DSA|MLDSA|SLH-?DSA|SLHDSA|mlkem768x25519|sntrup761|FN-?DSA|XWing|X-Wing)", re.I)
PQ_KEM = re.compile(r"(ML-?KEM|MLKEM|mlkem768x25519|sntrup761|XWing|X-Wing)", re.I)
# real ML-KEM usage (calls/identifiers), not just a mention
PQ_KEM_USE = re.compile(r"(\bencapsulate|\bEncapsulate|\bdecapsulate|\bDecapsulate|mlkem\.|GenerateKey768|MLKEM768\b|X25519MLKEM768|"
                        r"['\"]ml-kem-\d+['\"]|['\"]ML-KEM(-\d+)?['\"]|ML_KEM_\d+|\bMLKem\b|KEM_XWING|mlkem768x25519|sntrup761x25519)")
HYBRID_HALF = {"classical-key-agreement", "ssh-kex"}
COMMENT = re.compile(r"^\s*(//|#|\*|/\*|<!--|--|;|%|')")
IMPORT = re.compile(r"^\s*(import\b|from\s+[\w.]+\s+import\b|#include\b|using\s+[\w.]+;|require\b|use\s+[\w:]+|\w*\s*\"[\w./-]+\"\s*$)")
IGNORE = re.compile(r"pq-scan:\s*ignore", re.I)
SKIP_MARK = "pq-scan: " + "skip-file"  # split so this line doesn't opt the scanner itself out by accident
TESTY = re.compile(r"(^|[\\/])(tests?|__tests__|spec|specs|testdata|test_data|fixtures?|examples?|samples?|mocks?|e2e)([\\/]|$)"
                   r"|([\\/]|^)[^\\/]*(_test\.go|\.test\.[jt]sx?|\.spec\.[jt]sx?|_spec\.rb|Test\.java|Tests?\.cs|^test_[^\\/]*\.py)$", re.I)

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", "out", ".venv", "venv", "env",
             "__pycache__", "target", ".next", ".nuxt", ".idea", ".vscode", "coverage", ".terraform", ".tox",
             ".mypy_cache", ".pytest_cache", "bower_components", "Pods", ".gradle", "site-packages"}
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum", "Cargo.lock", "poetry.lock",
              "Pipfile.lock", "composer.lock", "Gemfile.lock", "bun.lockb", "uv.lock"}
EXTS = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".java", ".kt", ".kts", ".scala", ".groovy",
        ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".fs", ".vb", ".rb", ".php", ".swift", ".m", ".mm",
        ".sol", ".dart", ".ex", ".exs", ".erl", ".clj", ".lua", ".pl", ".r", ".zig", ".nim",
        ".yaml", ".yml", ".json", ".toml", ".ini", ".conf", ".cfg", ".cnf", ".env", ".tf", ".tfvars", ".hcl",
        ".sh", ".bash", ".zsh", ".ps1", ".pem", ".crt", ".cer", ".key", ".pub", ".properties", ".xml", ".gradle",
        ".mod", ".txt"}
NAMES = {"Dockerfile", "nginx.conf", "sshd_config", "ssh_config", "Caddyfile", "openssl.cnf", "Containerfile",
         "Gemfile", "Pipfile", "authorized_keys", "known_hosts", "haproxy.cfg", "Jenkinsfile", "Makefile"}
MAX_BYTES = 2_000_000


def scan_text(text, path="<text>", include_tests=False):
    findings, pq = [], 0
    testy = not include_tests and bool(TESTY.search(path))
    is_txt = path.endswith(".txt")
    lines = text.splitlines()
    # classical KEX in a file that really calls ML-KEM = likely the classical half of a hybrid
    file_has_kem = any(PQ_KEM_USE.search(l) and not COMMENT.match(l) for l in lines)
    for n, line in enumerate(lines, 1):
        if len(line) > 2000:  # minified bundles / data blobs
            continue
        is_comment = bool(COMMENT.match(line)) and not path.endswith((".pem", ".crt", ".key", ".cer"))
        if PQ_SIGNAL.search(line) and not is_comment:
            pq += 1
        if IGNORE.search(line):
            continue
        is_import = bool(IMPORT.match(line))
        line_has_kem = bool(PQ_KEM.search(line))
        for rid, sev, rx, what, repl in COMPILED:
            if is_txt and rid != "crypto-dependency":  # .txt only scanned as requirements files
                continue
            if rid == "crypto-dependency" and not _is_manifest(path):
                continue
            if rx.search(line):
                hybrid = (rid in HYBRID_HALF and (file_has_kem or line_has_kem)) or \
                         (rid == "ssh-host-key" and "mldsa44-ed25519" in line)  # classical fallback next to the PQ hybrid key
                notes = [t for t, on in (("test path", testy), ("comment", is_comment), ("import", is_import and rid != "ecc-encryption"),
                                          ("likely hybrid w/ ML-KEM: verify", hybrid and rid != "ssh-host-key"),
                                          ("PQ hybrid key on same line: verify", hybrid and rid == "ssh-host-key")) if on]
                findings.append({"file": path, "line": n, "rule": rid,
                                 "severity": "low" if notes else sev, "notes": notes, "test_path": testy, "likely_hybrid": hybrid,
                                 "what": what, "replace_with": repl, "snippet": line.strip()[:160]})
    return findings, pq


def _is_manifest(path):
    b = os.path.basename(path)
    return b in {"package.json", "go.mod", "Cargo.toml", "pyproject.toml", "Pipfile", "Gemfile", "composer.json",
                 "build.gradle", "pom.xml", "setup.cfg"} or re.match(r"requirements.*\.txt$", b) is not None


def iter_files(root):
    if os.path.isfile(root):
        yield root
        return
    for d, dirs, fs in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS and not x.endswith(".egg-info")]
        for f in fs:
            if f in SKIP_FILES or f.endswith((".min.js", ".map")):
                continue
            if os.path.splitext(f)[1].lower() in EXTS or f in NAMES:
                yield os.path.join(d, f)


def load_ignore(root):
    """.pq-scan-ignore: `<glob> [rule-id]  # reason` per line."""
    rules = []
    p = os.path.join(root if os.path.isdir(root) else os.path.dirname(root) or ".", ".pq-scan-ignore")
    if os.path.isfile(p):
        for raw in open(p, encoding="utf-8", errors="ignore"):
            parts = raw.split("#", 1)[0].split()
            if parts:
                rules.append((parts[0], parts[1] if len(parts) > 1 else None))
    return rules


def ignored(f, rules):
    return any((fnmatch.fnmatch(f["file"], g) or fnmatch.fnmatch(f["file"], g.rstrip("/") + "/*"))
               and (r is None or r == f["rule"]) for g, r in rules)


def scan_path(root, include_tests=False):
    findings, pq, nfiles = [], 0, 0
    for f in iter_files(root):
        try:
            if os.path.getsize(f) > MAX_BYTES:
                continue
            with open(f, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue
        if "\x00" in text[:1024] or SKIP_MARK in text[:2048]:  # binary / opted out
            continue
        nfiles += 1
        rel = os.path.basename(f) if f == root else os.path.relpath(f, root)
        fs, p = scan_text(text, rel, include_tests)
        findings += fs
        pq += p
    rules = load_ignore(root)
    kept = [f for f in findings if not ignored(f, rules)]
    kept.sort(key=lambda x: (-SEV[x["severity"]], x["rule"], x["file"], x["line"]))
    return kept, pq, nfiles, len(findings) - len(kept)


def report(findings, pq, nfiles, min_sev, suppressed=0):
    shown = [f for f in findings if SEV[f["severity"]] >= SEV[min_sev]]
    counts = {s: sum(f["severity"] == s for f in findings) for s in SEV}
    print(f"PQ readiness scan: {nfiles} files | " + ", ".join(f"{k}={v}" for k, v in counts.items())
          + f" | suppressed={suppressed} | PQ usage lines already present: {pq}")
    if not findings:
        print("No quantum-vulnerable crypto patterns found (heuristic). Still check dependencies, cloud KMS/HSM, live endpoints.")
        return
    by_rule = {}
    for f in findings:
        by_rule.setdefault((f["severity"], f["rule"]), []).append(f)
    print("\nBy rule:")
    for (sev, rid), fs in sorted(by_rule.items(), key=lambda kv: (-SEV[kv[0][0]], -len(kv[1]))):
        print(f"  {sev:8} {rid:26} {len(fs):5}  -> {fs[0]['replace_with']}")
    groups = {}  # one entry per (severity, rule, file, notes) -> line list
    for f in shown:
        groups.setdefault((f["severity"], f["rule"], f["file"], tuple(f["notes"])), []).append(f)
    cur = None
    for (sev, rid, path, notes), fs in groups.items():
        if sev != cur:
            cur = sev
            print(f"\n== {cur.upper()} ==")
        tag = "".join(f" ({t})" for t in notes)
        print(f"{path}:{','.join(str(f['line']) for f in fs)}  [{rid}]{tag} {fs[0]['what']}\n    | {fs[0]['snippet']}")
    hidden = len(findings) - len(shown)
    if hidden:
        print(f"\n({hidden} findings below '{min_sev}' hidden; use --min-severity low to show)")


# (line, path, expected rule or None for "no finding at all")
CASES = [
    # critical
    ("cipher = PKCS1_OAEP.new(key)", "a.py", "rsa-encryption"),
    ("ct = key.encrypt(m, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))", "a.py", "rsa-encryption"),
    ("Cipher c = Cipher.getInstance(\"RSA\");", "A.java", "rsa-encryption"),
    ("ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)", "a.go", "rsa-encryption"),
    ("const ct = crypto.publicEncrypt(pub, buf)", "a.js", "rsa-encryption"),
    ("var ct = rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256);", "A.cs", "rsa-encryption"),
    ("openssl_public_encrypt($data, $out, $pub);", "a.php", "rsa-encryption"),
    ("let ct = pub_key.encrypt(&mut rng, Oaep::new::<Sha256>(), &data)?;", "a.rs", "rsa-encryption"),
    ("await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, data)", "a.ts", "rsa-encryption"),
    ("const e = crypto.createECDH('prime256v1')", "a.js", "classical-key-agreement"),
    ("shared = priv.exchange(ec.ECDH(), peer_pub)", "a.py", "classical-key-agreement"),
    ("k, _ := ecdh.P256().GenerateKey(rand.Reader)", "a.go", "classical-key-agreement"),
    ("KeyAgreement ka = KeyAgreement.getInstance(\"ECDH\");", "A.java", "classical-key-agreement"),
    ("using var dh = ECDiffieHellman.Create();", "A.cs", "classical-key-agreement"),
    ("agreement::agree_ephemeral(my_priv, &agreement::X25519, peer, |k| k.to_vec())", "a.rs", "classical-key-agreement"),
    ("const bits = await crypto.subtle.deriveBits({ name: 'X25519', public: pub }, priv, 256)", "a.ts", "classical-key-agreement"),
    ("box = nacl.box(msg, nonce, theirPub, mySecret)", "a.js", "ecc-encryption"),
    ("import { encrypt } from 'eciesjs'", "a.ts", "ecc-encryption"),
    # high
    ("-----BEGIN RSA PRIVATE KEY-----", "key.pem", "committed-private-key"),
    ("-----BEGIN OPENSSH PRIVATE KEY-----", "id", "committed-private-key"),
    ("k, _ := rsa.GenerateKey(rand.Reader, 2048)", "a.go", "rsa-keygen"),
    ("crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })", "a.js", "rsa-keygen"),
    ("openssl genrsa -out server.key 2048", "gen.sh", "rsa-keygen"),
    ("  algorithm = \"RSA\"", "main.tf", "rsa-keygen"),
    ("crypto.generateKeyPairSync('ed25519')", "a.js", "ec-keygen"),
    ("k = ec.generate_private_key(ec.SECP256R1())", "a.py", "ec-keygen"),
    ("KeyPairGenerator g = KeyPairGenerator.getInstance(\"EC\");", "A.java", "ec-keygen"),
    ("ssh-keygen -t ed25519 -f deploy_key", "setup.sh", "ec-keygen"),
    ("ssl_protocols TLSv1 TLSv1.1 TLSv1.2;", "nginx.conf", "tls-legacy"),
    ("ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)", "a.py", "tls-legacy"),
    ("MinVersion: tls.VersionTLS10,", "a.go", "tls-legacy"),
    ("ssl_ecdh_curve X25519:prime256v1;", "nginx.conf", "tls-classical-groups"),
    ("CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},", "a.go", "tls-classical-groups"),
    ("Groups = X25519:secp256r1", "openssl.cnf", "tls-classical-groups"),
    ("  key_spec = \"RSA_2048\"", "kms.tf", "kms-classical-keyspec"),
    ("KeySpec: 'ECC_NIST_P256',", "kms.ts", "kms-classical-keyspec"),
    ("  customer_master_key_spec = \"ECC_SECG_P256K1\"", "kms.tf", "kms-classical-keyspec"),
    # medium
    ("if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, h, sig); err != nil {", "a.go", "classical-signature"),
    ("sig = key.sign(msg, padding.PKCS1v15(), hashes.SHA256())", "a.py", "classical-signature"),
    ("r, s, err := ecdsa.Sign(rand.Reader, priv, h)", "a.go", "classical-signature"),
    ("Signature s = Signature.getInstance(\"SHA256withECDSA\");", "A.java", "classical-signature"),
    ("let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &doc, &rng)?;", "a.rs", "classical-signature"),
    ("const s = crypto.createSign('SHA256')", "a.js", "classical-signature"),
    ("jwt.sign(p, k, { algorithm: 'RS256' })", "a.js", "jwt-classical-alg"),
    ("token = jwt.encode(payload, key, algorithm=\"ES256\")", "a.py", "jwt-classical-alg"),
    ("address signer = ecrecover(hash, v, r, s);", "A.sol", "secp256k1"),
    ("import * as bitcoin from 'bitcoinjs-lib'", "a.ts", "secp256k1"),
    ("KexAlgorithms diffie-hellman-group14-sha256", "sshd_config", "ssh-kex"),
    ("HostKeyAlgorithms ssh-rsa", "ssh_config", "ssh-host-key"),
    ("HostKey /etc/ssh/ssh_host_rsa_key", "sshd_config", "ssh-host-key"),
    ("crypto.generateKeyPairSync('x25519')", "a.js", "classical-key-agreement"),
    ('    "jsonwebtoken": "^9.0.2",', "package.json", "crypto-dependency"),
    ("const msg = 'legacy RSA-OAEP records' // TODO", "a.js", "rsa-encryption"),
    ("groups = X25519Kyber768Draft00", "a.toml", "kyber-draft"),
    ("ssl_protocols TLSv1.2 TLSv1.3;", "nginx.conf", "tls12-floor"),
    ("MinVersion: tls.VersionTLS12,", "a.go", "tls12-floor"),
    ('    "node-forge": "^1.3.1",', "package.json", "crypto-dependency"),
    ("pycryptodome==3.20.0", "requirements.txt", "crypto-dependency"),
    ("rsa>=4.9", "requirements-dev.txt", "crypto-dependency"),
    # low
    ("let k: RsaPrivateKey = load()", "a.rs", "rsa-key-object"),
    ("cipher = 'aes-128-gcm'", "a.js", "aes128"),
    ("h = hashlib.md5(data)", "a.py", "weak-hash"),
    # negatives: PQ-ready / safe code must be clean
    ("key = AESGCM(os.urandom(32)); h = hashlib.sha256(x)", "a.py", None),
    ("dk, _ := mlkem.GenerateKey768()", "a.go", None),
    ("ssl_ecdh_curve X25519MLKEM768:X25519;", "nginx.conf", None),
    ("CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},", "a.go", None),
    ("Groups = X25519MLKEM768:X25519", "openssl.cnf", None),
    ("ssl_protocols TLSv1.3;", "nginx.conf", None),
    ("https.createServer({ minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:X25519' })", "a.js", None),
    ("const { publicKey } = crypto.generateKeyPairSync('ml-kem-768')", "a.js", None),
    ("jwt.sign(p, secret, { algorithm: 'HS256' })", "a.js", None),
    ("KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512", "sshd_config", None),
    ("import md5 from 'md5.js'", "package-lock.json", None),  # lockfile content irrelevant: file skipped in walk
    ("const bitcoinjsNetwork = 'mainnet' // bitcoinjs network object", "a.ts", None),
    ("rsa.EncryptOAEP(h, r, pub, m, nil) // pq-scan: ignore (legacy partner API, exp 2027-06)", "a.go", None),
    ("rsa>=4.9", "notes.txt", None),  # .txt that isn't a requirements file
    ("ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384';", "nginx.conf", None),  # TLS1.2 suites: covered by tls12-floor
    ("func terminalKey(peer *ecdh.PublicKey) ([]byte, error) {", "a.go", None),
    ("x = 1  # pq-scan: " + "skip-file", "a.py", None),
    ('    "rsa-pss-helper": "1.0.0",', "package.json", None),
]


def selftest():
    fails = 0
    for line, path, want in CASES:
        if path in SKIP_FILES:
            continue
        got = {f["rule"] for f in scan_text(line, path)[0]}
        ok = (not got) if want is None else (want in got)
        if not ok:
            fails += 1
            print(f"FAIL want={want} got={sorted(got)} :: {path} :: {line}")
    # test-path downgrade
    f, _ = scan_text("-----BEGIN RSA PRIVATE KEY-----", "tests/fixtures/k.pem")
    assert f and f[0]["severity"] == "low" and f[0]["test_path"], f
    f, _ = scan_text("-----BEGIN RSA PRIVATE KEY-----", "tests/fixtures/k.pem", include_tests=True)
    assert f[0]["severity"] == "high", f
    f, _ = scan_text("from x import X25519PrivateKey\nk = MLKEM768()", "kex_hybrid.py")
    assert f and all(x["severity"] == "low" and x["likely_hybrid"] for x in f), f
    sev = lambda txt, p="a.js": sorted((x["rule"], x["severity"], tuple(x["notes"])) for x in scan_text(txt, p)[0])
    # a comment mentioning ML-KEM must NOT hide real ECDH
    assert sev("// TODO: migrate to ML-KEM later\nconst e = crypto.createECDH('prime256v1')") == [("classical-key-agreement", "critical", ())]
    # ML-KEM in file must NOT hide ECDSA signing keygen
    assert ("ec-keygen", "high", ()) in sev("const k = crypto.encapsulate(pub)\ncrypto.generateKeyPairSync('ed25519')")
    # the skill's own hybrid SSH recipe: classical fallback on the same line as mlkem -> low
    assert sev("KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256", "sshd_config") == \
        [("ssh-kex", "low", ("likely hybrid w/ ML-KEM: verify",))]
    # SSH: PQ hybrid host key (OpenSSH 10.6) is not flagged; classical fallback beside it is low
    assert sev("HostKeyAlgorithms ssh-mldsa44-ed25519", "ssh_config") == []
    assert sev("HostKey /etc/ssh/ssh_host_mldsa44-ed25519_key", "sshd_config") == []
    assert sev("HostKeyAlgorithms ssh-mldsa44-ed25519,ssh-ed25519", "sshd_config") == \
        [("ssh-host-key", "low", ("PQ hybrid key on same line: verify",))]
    assert sev("HostKey /etc/ssh/ssh_host_ed25519_key", "sshd_config") == [("ssh-host-key", "medium", ())]
    # import lines and comments are low
    assert sev('import "crypto/ecdh"', "a.go") == [("classical-key-agreement", "low", ("import",))]
    assert sev("# old: rsa.EncryptOAEP(...)", "a.py")[0][1] == "low"
    # .pq-scan-ignore
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "infra"))
        open(os.path.join(d, "infra", "ca.tf"), "w").write('algorithm = "RSA"\n')
        open(os.path.join(d, "a.js"), "w").write("crypto.publicEncrypt(k, b)\n")
        open(os.path.join(d, ".pq-scan-ignore"), "w").write("infra/ rsa-keygen  # tf tls provider has no PQ; owner ops; 2027-06\n")
        fs, _, n, sup = scan_path(d)
        assert n == 2 and sup == 1 and [x["rule"] for x in fs] == ["rsa-encryption"], (fs, sup)
        # single-file scan under an examples/ absolute path is not treated as a test path
        assert scan_path(os.path.join(d, "a.js"))[0][0]["severity"] == "critical"
    assert scan_text("x = mlkem.GenerateKey768()\ny = 'ML-DSA-65'", "a.go")[1] == 2
    assert fails == 0, f"{fails} selftest case(s) failed"
    print(f"selftest ok ({len(CASES)} cases)")


def main():
    ap = argparse.ArgumentParser(description="Scan a codebase for quantum-vulnerable cryptography.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", action="store_true", help="JSON output (seed for a crypto inventory / CBOM)")
    ap.add_argument("--min-severity", choices=list(SEV), default="low", help="hide findings below this level in the text report")
    ap.add_argument("--fail-on", choices=list(SEV), help="exit 1 if any finding at/above this severity (CI gate)")
    ap.add_argument("--include-tests", action="store_true", help="don't downgrade findings in test/fixture/example paths")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not os.path.exists(a.path):
        ap.error(f"path not found: {a.path}")
    findings, pq, nfiles, suppressed = scan_path(a.path, a.include_tests)
    if a.json:
        print(json.dumps({"files_scanned": nfiles, "pq_usage_lines": pq, "suppressed": suppressed, "findings": findings}, indent=2))
    else:
        report(findings, pq, nfiles, a.min_severity, suppressed)
    if a.fail_on and any(SEV[f["severity"]] >= SEV[a.fail_on] for f in findings):
        sys.exit(1)


if __name__ == "__main__":
    import signal
    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)  # quiet when piped to head
    main()
