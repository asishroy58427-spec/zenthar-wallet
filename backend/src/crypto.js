const crypto = require('crypto');
const noble = require('@noble/secp256k1');
noble.hashes.sha256 = (m) => crypto.createHash('sha256').update(m).digest();
noble.hashes.hmacSha256 = (k, m) => crypto.createHmac('sha256', k).update(m).digest();

function sha256(data) {
  if (typeof data === 'string') return crypto.createHash('sha256').update(data, 'utf8').digest('hex');
  return crypto.createHash('sha256').update(data).digest('hex');
}
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58Encode(buffer) {
  let num = BigInt('0x' + buffer.toString('hex'));
  let result = '';
  const base = BigInt(58);
  while (num > 0n) { const rem = num % base; num = num / base; result = BASE58_ALPHABET[Number(rem)] + result; }
  for (let i = 0; i < buffer.length && buffer[i] === 0; i++) result = '1' + result;
  return result;
}
function generateKeyPair() {
  const priv = noble.utils.randomSecretKey();
  const pub = noble.getPublicKey(priv);
  return { privateKey: Buffer.from(priv).toString('hex'), publicKey: Buffer.from(pub).toString('hex') };
}
function deriveKeyFromMnemonic(mnemonic) {
  // deterministic private key from mnemonic
  const hash = crypto.createHash('sha256').update(mnemonic, 'utf8').digest();
  // ensure valid secret key: if invalid, hash again
  let priv = hash;
  while (!noble.utils.isValidSecretKey(priv)) {
    priv = crypto.createHash('sha256').update(priv).digest();
  }
  const pub = noble.getPublicKey(priv);
  return { privateKey: Buffer.from(priv).toString('hex'), publicKey: Buffer.from(pub).toString('hex') };
}
function sign(privateKeyHex, data) {
  const priv = Uint8Array.from(Buffer.from(privateKeyHex, 'hex'));
  const hash = crypto.createHash('sha256').update(data, 'utf8').digest();
  const sig = noble.sign(hash, priv);
  return Buffer.from(sig).toString('hex');
}
function verify(publicKeyHex, data, signatureHex) {
  try {
    const pub = Uint8Array.from(Buffer.from(publicKeyHex, 'hex'));
    const sig = Uint8Array.from(Buffer.from(signatureHex, 'hex'));
    const hash = crypto.createHash('sha256').update(data, 'utf8').digest();
    return noble.verify(sig, hash, pub);
  } catch (e) { return false; }
}
function addressFromPublicKey(publicKeyHex) {
  const pubBuf = Buffer.from(publicKeyHex, 'hex');
  const h = crypto.createHash('sha256').update(pubBuf).digest();
  const hash160 = h.slice(0, 20);
  const prefix = Buffer.from([0x5a]);
  const payload = Buffer.concat([prefix, hash160]);
  return 'ZTH' + base58Encode(payload).slice(0, 31);
}
function computeTxId(tx) {
  const copy = { ...tx };
  delete copy.signature;
  delete copy.id;
  return sha256(JSON.stringify(copy));
}
module.exports = { sha256, base58Encode, generateKeyPair, deriveKeyFromMnemonic, sign, verify, addressFromPublicKey, computeTxId, noble };
