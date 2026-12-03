const https = require('https');
const fs = require('fs');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');

const privateKey = fs.readFileSync('keys/jwt.key');
const publicKey = fs.readFileSync('keys/jwt.pub');

// Long-lived access tokens signed with RSA
function issueToken(user) {
  return jwt.sign({ sub: user.id }, privateKey, { algorithm: 'RS256', expiresIn: '30d' });
}

// Encrypt customer SSNs for storage (kept 10 years)
function sealSSN(ssn, recipientPub) {
  return crypto.publicEncrypt({ key: recipientPub, oaepHash: 'sha256' }, Buffer.from(ssn)).toString('base64');
}

https.createServer({
  key: fs.readFileSync('keys/tls.key'),
  cert: fs.readFileSync('keys/tls.crt'),
  minVersion: 'TLSv1.2',
  ecdhCurve: 'X25519:prime256v1',
}, (req, res) => res.end('ok')).listen(443);

module.exports = { issueToken, sealSSN };
