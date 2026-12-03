// Reference example from the post-quantum-ready skill (author: Diluk Angelo, MIT).
// Review before production use; prefer a standard HPKE/X-Wing API when your runtime ships one.
//
// crypto.mjs — the ONLY module in this app that touches public-key crypto.
// Requires Node >= 24.7 (ML-KEM/ML-DSA in node:crypto; verified on 24.10).
//
// 1. Document envelope encryption (data lifetime 10y -> HNDL-critical):
//    hybrid KEM = X25519 + ML-KEM-768, combined X-Wing style (SHA3-256 over both
//    shared secrets + X25519 ciphertext/pubkey + label), then HKDF-SHA-256 -> KEK.
//    KEK wraps a per-document random DEK (AES-256-GCM); DEK encrypts the doc (AES-256-GCM).
// 2. Webhook signing: ML-DSA-65 (FIPS 204) with a domain-separation context string.
// 3. Access tokens: HMAC-SHA-256 (issuer == verifier, so no public-key crypto needed).
//
// Every output carries an algorithm id + key id (crypto agility, rule 5).

import {
  generateKeyPairSync, createPublicKey, createPrivateKey, diffieHellman,
  encapsulate, decapsulate, sign, verify, hkdfSync, createHash, createHmac,
  createCipheriv, createDecipheriv, randomBytes, timingSafeEqual,
} from 'node:crypto';

// ---------- algorithm registry (config, not scattered literals) ----------
export const ALG = {
  DOC_ENVELOPE: 'X25519MLKEM768-XWC-HKDF256-A256GCM.v1',
  WEBHOOK_SIG: 'ML-DSA-65.v1',
  TOKEN_MAC: 'HS256',
};
const XWING_LABEL = Buffer.from('5c2e2f2f5e5c', 'hex'); // X-Wing label "\.//^\"
const HKDF_INFO_KEK = 'myapp/doc-envelope/kek/v1';
const WEBHOOK_CTX = Buffer.from('myapp/webhook/v1');

const b64u = (b) => Buffer.from(b).toString('base64url');
const unb64u = (s) => Buffer.from(s, 'base64url');

// X25519 raw public key (32 B) — needed by the combiner.
const x25519Raw = (pub) => unb64u(pub.export({ format: 'jwk' }).x);
const x25519FromRaw = (raw) => createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: b64u(raw) }, format: 'jwk' });

function aesGcmSeal(key, plaintext, aad) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(aad);
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return { iv, ct, tag: c.getAuthTag() };
}
function aesGcmOpen(key, { iv, ct, tag }, aad) {
  const d = createDecipheriv('aes-256-gcm', key, iv);
  d.setAAD(aad);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
}

// ---------- 1. Hybrid KEM (X25519 + ML-KEM-768) ----------
export function generateDocKeyPair(kid) {
  const x = generateKeyPairSync('x25519');
  const m = generateKeyPairSync('ml-kem-768');
  return {
    kid,
    publicKey: { kid, x25519: x.publicKey, mlkem: m.publicKey },
    privateKey: { kid, x25519: x.privateKey, mlkem: m.privateKey, x25519Pub: x.publicKey },
  };
}

// X-Wing-style combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || label).
// Binding ct_X and pk_X makes the combined secret IND-CCA even if one half breaks.
function combine(ssM, ssX, ctX, pkX) {
  return createHash('sha3-256').update(ssM).update(ssX).update(ctX).update(pkX).update(XWING_LABEL).digest();
}

function hybridEncap(pub) {
  const { sharedKey: ssM, ciphertext: ctM } = encapsulate(pub.mlkem);
  const eph = generateKeyPairSync('x25519');
  const ssX = diffieHellman({ privateKey: eph.privateKey, publicKey: pub.x25519 });
  const ctX = x25519Raw(eph.publicKey);
  return { ss: combine(ssM, ssX, ctX, x25519Raw(pub.x25519)), ctM, ctX };
}
function hybridDecap(priv, ctM, ctX) {
  const ssM = decapsulate(priv.mlkem, ctM);
  const ssX = diffieHellman({ privateKey: priv.x25519, publicKey: x25519FromRaw(ctX) });
  return combine(ssM, ssX, ctX, x25519Raw(priv.x25519Pub));
}

// Envelope: header is authenticated (AAD) on both layers, so alg/kid/docId can't be swapped.
export function encryptDocument(pub, plaintext, docId) {
  const { ss, ctM, ctX } = hybridEncap(pub);
  const header = { v: 1, alg: ALG.DOC_ENVELOPE, kid: pub.kid, docId: String(docId) };
  const aad = Buffer.from(JSON.stringify(header));
  const kek = Buffer.from(hkdfSync('sha256', ss, Buffer.alloc(0), `${HKDF_INFO_KEK}|${pub.kid}`, 32));
  const dek = randomBytes(32);
  const wrapped = aesGcmSeal(kek, dek, aad);
  const body = aesGcmSeal(dek, plaintext, aad);
  kek.fill(0); dek.fill(0);
  return {
    header,
    ek: { ctM: b64u(ctM), ctX: b64u(ctX) },
    wrappedDek: { iv: b64u(wrapped.iv), ct: b64u(wrapped.ct), tag: b64u(wrapped.tag) },
    body: { iv: b64u(body.iv), ct: b64u(body.ct), tag: b64u(body.tag) },
  };
}

export function decryptDocument(privByKid, env, expectedDocId) {
  const { header } = env;
  if (header.v !== 1 || header.alg !== ALG.DOC_ENVELOPE) throw new Error(`unsupported envelope alg ${header.alg}`);
  if (expectedDocId !== undefined && header.docId !== String(expectedDocId)) throw new Error('docId mismatch');
  const priv = privByKid(header.kid);
  if (!priv) throw new Error(`unknown kid ${header.kid}`);
  const aad = Buffer.from(JSON.stringify(header));
  const ss = hybridDecap(priv, unb64u(env.ek.ctM), unb64u(env.ek.ctX));
  const kek = Buffer.from(hkdfSync('sha256', ss, Buffer.alloc(0), `${HKDF_INFO_KEK}|${header.kid}`, 32));
  const u = (o) => ({ iv: unb64u(o.iv), ct: unb64u(o.ct), tag: unb64u(o.tag) });
  const dek = aesGcmOpen(kek, u(env.wrappedDek), aad);
  const pt = aesGcmOpen(dek, u(env.body), aad);
  kek.fill(0); dek.fill(0);
  return pt;
}

// Re-wrap DEK under a new KEM key (rotation) without re-encrypting the document body.
export function rewrapDocument(privByKid, newPub, env) {
  const pt = decryptDocument(privByKid, env); // simple + correct; optimize to DEK-only rewrap if bodies are large
  return encryptDocument(newPub, pt, env.header.docId);
}

// ---------- 2. Webhook signing (ML-DSA-65) ----------
export function generateWebhookKeyPair(kid) {
  const k = generateKeyPairSync('ml-dsa-65');
  return { kid, publicKey: k.publicKey, privateKey: k.privateKey };
}

// Signed content = id.timestamp.body (Standard-Webhooks shape) -> replay & substitution protection.
export function signWebhook({ kid, privateKey }, { id, timestamp, body }) {
  const msg = Buffer.from(`${id}.${timestamp}.${body}`);
  const sig = sign(null, msg, { key: privateKey, context: WEBHOOK_CTX });
  return { 'webhook-id': id, 'webhook-timestamp': String(timestamp),
    'webhook-signature': `${ALG.WEBHOOK_SIG},${kid},${b64u(sig)}` };
}

export function verifyWebhook(pubByKid, headers, body, { nowSec = Math.floor(Date.now() / 1000), toleranceSec = 300 } = {}) {
  const ts = Number(headers['webhook-timestamp']);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > toleranceSec) return false;
  // Multiple space-separated signatures allowed (dual-sign during key/alg rotation).
  for (const part of String(headers['webhook-signature'] || '').split(' ')) {
    const [alg, kid, sigB64] = part.split(',');
    if (alg !== ALG.WEBHOOK_SIG) continue;
    const pub = pubByKid(kid);
    if (!pub) continue;
    const msg = Buffer.from(`${headers['webhook-id']}.${ts}.${body}`);
    if (verify(null, msg, { key: pub, context: WEBHOOK_CTX }, unb64u(sigB64))) return true;
  }
  return false;
}

// ---------- 3. Access tokens (HMAC-SHA-256; issuer == verifier) ----------
export function issueToken(secretByKid, kid, claims, ttlSec = 900) {
  const now = Math.floor(Date.now() / 1000);
  const h = b64u(JSON.stringify({ alg: ALG.TOKEN_MAC, typ: 'JWT', kid }));
  const p = b64u(JSON.stringify({ ...claims, iat: now, exp: now + ttlSec }));
  const s = b64u(createHmac('sha256', secretByKid(kid)).update(`${h}.${p}`).digest());
  return `${h}.${p}.${s}`;
}
const parseJson = (s) => { try { return JSON.parse(unb64u(s)); } catch { return null; } };
export function verifyToken(secretByKid, token) {
  const [h, p, s, extra] = String(token).split('.');
  if (!s || extra !== undefined) return null;
  const hdr = parseJson(h);
  if (!hdr) return null;
  if (hdr.alg !== ALG.TOKEN_MAC) return null;
  const key = secretByKid(hdr.kid);
  if (!key) return null;
  const want = createHmac('sha256', key).update(`${h}.${p}`).digest();
  const got = unb64u(s);
  if (got.length !== want.length || !timingSafeEqual(got, want)) return null;
  const claims = parseJson(p);
  return claims && claims.exp > Math.floor(Date.now() / 1000) ? claims : null;
}

// ---------- key (de)serialization for storage in a secret manager ----------
export const exportDocPrivateKey = (priv) => ({
  kid: priv.kid,
  x25519: priv.x25519.export({ format: 'pem', type: 'pkcs8' }),
  mlkem: priv.mlkem.export({ format: 'pem', type: 'pkcs8' }),
});
export function importDocPrivateKey(o) {
  const x25519 = createPrivateKey(o.x25519);
  return { kid: o.kid, x25519, mlkem: createPrivateKey(o.mlkem), x25519Pub: createPublicKey(x25519) };
}
