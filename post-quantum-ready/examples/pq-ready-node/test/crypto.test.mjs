import assert from 'node:assert/strict';
import * as C from '../src/crypto.mjs';

// --- documents
const k1 = C.generateDocKeyPair('doc-2026-12');
const keyring = new Map([[k1.kid, k1.privateKey]]);
const doc = Buffer.from('passport scan bytes '.repeat(1000));
const env = C.encryptDocument(k1.publicKey, doc, 'doc-42');
assert.equal(env.header.alg, C.ALG.DOC_ENVELOPE);
assert.equal(Buffer.from(env.ek.ctM, 'base64url').length, 1088);
assert.ok(C.decryptDocument((k) => keyring.get(k), env, 'doc-42').equals(doc));
console.log('ok  doc round-trip (', doc.length, 'B, envelope', JSON.stringify(env).length, 'B )');

// tamper: body, header (docId swap), ML-KEM ct, X25519 ct
const t = structuredClone(env); t.body.ct = 'A' + t.body.ct.slice(1);
assert.throws(() => C.decryptDocument((k) => keyring.get(k), t));
const t2 = structuredClone(env); t2.header.docId = 'doc-43';
assert.throws(() => C.decryptDocument((k) => keyring.get(k), t2));
assert.throws(() => C.decryptDocument((k) => keyring.get(k), env, 'doc-43'));
const t3 = structuredClone(env); const cm = Buffer.from(t3.ek.ctM, 'base64url'); cm[0] ^= 1; t3.ek.ctM = cm.toString('base64url');
assert.throws(() => C.decryptDocument((k) => keyring.get(k), t3));
const t4 = structuredClone(env); const cx = Buffer.from(t4.ek.ctX, 'base64url'); cx[0] ^= 1; t4.ek.ctX = cx.toString('base64url');
assert.throws(() => C.decryptDocument((k) => keyring.get(k), t4));
console.log('ok  tamper detection (body, header, ML-KEM ct, X25519 ct)');

// key serialization + rotation
const restored = C.importDocPrivateKey(C.exportDocPrivateKey(k1.privateKey));
assert.ok(C.decryptDocument(() => restored, env).equals(doc));
const k2 = C.generateDocKeyPair('doc-2027-06'); keyring.set(k2.kid, k2.privateKey);
const env2 = C.rewrapDocument((k) => keyring.get(k), k2.publicKey, env);
assert.equal(env2.header.kid, 'doc-2027-06');
keyring.delete(k1.kid);
assert.ok(C.decryptDocument((k) => keyring.get(k), env2, 'doc-42').equals(doc));
assert.throws(() => C.decryptDocument((k) => keyring.get(k), env), /unknown kid/);
console.log('ok  key export/import + rotation (rewrap, old kid retired)');

// --- webhooks
const w = C.generateWebhookKeyPair('wh-1');
const pubs = new Map([[w.kid, w.publicKey]]);
const body = JSON.stringify({ event: 'document.created', id: 'doc-42' });
const ts = Math.floor(Date.now() / 1000);
const hdrs = C.signWebhook(w, { id: 'msg_1', timestamp: ts, body });
assert.ok(C.verifyWebhook((k) => pubs.get(k), hdrs, body));
assert.equal(C.verifyWebhook((k) => pubs.get(k), hdrs, body + ' '), false);
assert.equal(C.verifyWebhook((k) => pubs.get(k), { ...hdrs, 'webhook-id': 'msg_2' }, body), false);
assert.equal(C.verifyWebhook((k) => pubs.get(k), hdrs, body, { nowSec: ts + 3600 }), false);
// dual-sign during rotation
const w2 = C.generateWebhookKeyPair('wh-2');
const both = { ...hdrs, 'webhook-signature': hdrs['webhook-signature'] + ' ' + C.signWebhook(w2, { id: 'msg_1', timestamp: ts, body })['webhook-signature'] };
assert.ok(C.verifyWebhook((k) => (k === 'wh-2' ? w2.publicKey : undefined), both, body));
console.log('ok  webhook ML-DSA-65 sign/verify, tamper/replay/stale rejected, dual-sig rotation; sig header', hdrs['webhook-signature'].length, 'chars');

// --- tokens
const secrets = new Map([['t1', Buffer.alloc(32, 7)]]);
const tok = C.issueToken((k) => secrets.get(k), 't1', { sub: 'user-1' });
assert.equal(C.verifyToken((k) => secrets.get(k), tok).sub, 'user-1');
assert.equal(C.verifyToken((k) => secrets.get(k), tok.slice(0, -2) + 'AA'), null);
for (const bad of ['', 'x', 'a.b', '!!!.e30.AA', tok + '.x']) assert.equal(C.verifyToken((k) => secrets.get(k), bad), null);
console.log('ok  HMAC access token');
console.log('ALL TESTS PASSED');
