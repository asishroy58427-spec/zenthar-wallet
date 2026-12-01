const express = require('express');
const cors = require('cors');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const crypto = require('crypto');
const axios = require('axios');
const qrcode = require('qrcode');
const C = require('./crypto');
const bip39 = require('bip39');

const PORT = process.env.WALLET_PORT || 3001;
const CORE_URL = process.env.CORE_URL || 'http://127.0.0.1:8081';
const JWT_SECRET = process.env.JWT_SECRET || 'zenthar-wallet-dev-secret-change-me';
const path = require('path');
const DB_PATH = process.env.WALLET_DB || path.resolve(__dirname, '..', 'wallet.db');

const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT UNIQUE NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS otps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL,
  code TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS wallets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  address TEXT UNIQUE NOT NULL,
  public_key TEXT NOT NULL,
  priv_enc TEXT NOT NULL,
  salt TEXT NOT NULL,
  iv TEXT NOT NULL,
  tag TEXT NOT NULL,
  seed_enc TEXT,
  seed_salt TEXT,
  seed_iv TEXT,
  seed_tag TEXT,
  pin_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  FOREIGN KEY(user_id) REFERENCES users(id)
);
`);

const app = express();
app.use(cors());
app.use(express.json());

// ---------- email ----------
let transporter = null;
let smtpConfigured = false;
if (process.env.SMTP_HOST) {
  transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: parseInt(process.env.SMTP_PORT || '587', 10),
    secure: process.env.SMTP_SECURE === 'true',
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
  });
  smtpConfigured = true;
}

async function sendOtpEmail(email, code) {
  if (transporter) {
    await transporter.sendMail({
      from: process.env.SMTP_FROM || 'Zenthar Wallet <no-reply@zenthar.io>',
      to: email,
      subject: 'Your Zenthar Wallet verification code',
      text: `Your 6-digit verification code is: ${code}. It expires in 10 minutes.`
    });
    return { delivered: true };
  }
  // dev fallback
  console.log(`[DEV OTP] Email: ${email} Code: ${code}`);
  return { delivered: false, devCode: code };
}

// ---------- crypto helpers for PIN encryption ----------
function deriveKey(pin, salt) {
  return crypto.scryptSync(pin, salt, 32);
}
function encryptWithPin(plaintext, pin) {
  const salt = crypto.randomBytes(16);
  const key = deriveKey(pin, salt);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    enc: enc.toString('base64'),
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    tag: tag.toString('base64')
  };
}
function decryptWithPin(encB64, saltB64, ivB64, tagB64, pin) {
  const salt = Buffer.from(saltB64, 'base64');
  const key = deriveKey(pin, salt);
  const iv = Buffer.from(ivB64, 'base64');
  const tag = Buffer.from(tagB64, 'base64');
  const enc = Buffer.from(encB64, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const dec = Buffer.concat([decipher.update(enc), decipher.final()]);
  return dec.toString('utf8');
}

function authMiddleware(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'unauthorized' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (e) {
    return res.status(401).json({ error: 'invalid token' });
  }
}

// ---------- routes ----------

// request OTP
app.post('/api/auth/request-otp', async (req, res) => {
  try {
    const { email } = req.body;
    if (!email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return res.status(400).json({ error: 'invalid email' });
    const code = String(Math.floor(100000 + Math.random() * 900000));
    const expires = Date.now() + 10 * 60 * 1000;
    db.prepare('INSERT INTO otps (email, code, expires_at) VALUES (?,?,?)').run(email, code, expires);
    const r = await sendOtpEmail(email, code);
    const resp = { ok: true, smtp: smtpConfigured };
    if (!smtpConfigured) resp.devCode = code;
    res.json(resp);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// verify OTP
app.post('/api/auth/verify-otp', (req, res) => {
  try {
    const { email, code } = req.body;
    const row = db.prepare('SELECT * FROM otps WHERE email=? AND code=? AND used=0 ORDER BY id DESC LIMIT 1').get(email, code);
    if (!row) return res.status(400).json({ error: 'invalid code' });
    if (Date.now() > row.expires_at) return res.status(400).json({ error: 'code expired' });
    db.prepare('UPDATE otps SET used=1 WHERE id=?').run(row.id);
    let user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
    if (!user) {
      const info = db.prepare('INSERT INTO users (email, created_at) VALUES (?,?)').run(email, Date.now());
      user = { id: info.lastInsertRowid, email };
    }
    const token = jwt.sign({ userId: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ ok: true, token, user: { id: user.id, email: user.email } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// create wallet
app.post('/api/wallet/create', authMiddleware, (req, res) => {
  try {
    const { pin } = req.body;
    if (!pin || !/^\d{6}$/.test(pin)) return res.status(400).json({ error: 'PIN must be 6 digits' });
    const existing = db.prepare('SELECT id FROM wallets WHERE user_id=?').get(req.user.userId);
    if (existing) return res.status(400).json({ error: 'wallet already exists' });
    // generate mnemonic
    const mnemonic = bip39.generateMnemonic(128);
    const kp = C.deriveKeyFromMnemonic(mnemonic);
    const address = C.addressFromPublicKey(kp.publicKey);
    const pinHash = bcrypt.hashSync(pin, 10);
    const privEnc = encryptWithPin(kp.privateKey, pin);
    const seedEnc = encryptWithPin(mnemonic, pin);
    db.prepare(`INSERT INTO wallets (user_id,address,public_key,priv_enc,salt,iv,tag,seed_enc,seed_salt,seed_iv,seed_tag,pin_hash,created_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      req.user.userId, address, kp.publicKey,
      privEnc.enc, privEnc.salt, privEnc.iv, privEnc.tag,
      seedEnc.enc, seedEnc.salt, seedEnc.iv, seedEnc.tag,
      pinHash, Date.now()
    );
    res.json({ ok: true, address, publicKey: kp.publicKey, mnemonic });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// import wallet
app.post('/api/wallet/import', authMiddleware, (req, res) => {
  try {
    const { mnemonic, pin } = req.body;
    if (!mnemonic || !bip39.validateMnemonic(mnemonic)) return res.status(400).json({ error: 'invalid mnemonic' });
    if (!pin || !/^\d{6}$/.test(pin)) return res.status(400).json({ error: 'PIN must be 6 digits' });
    const existing = db.prepare('SELECT id FROM wallets WHERE user_id=?').get(req.user.userId);
    if (existing) return res.status(400).json({ error: 'wallet already exists' });
    const kp = C.deriveKeyFromMnemonic(mnemonic);
    const address = C.addressFromPublicKey(kp.publicKey);
    const pinHash = bcrypt.hashSync(pin, 10);
    const privEnc = encryptWithPin(kp.privateKey, pin);
    const seedEnc = encryptWithPin(mnemonic, pin);
    db.prepare(`INSERT INTO wallets (user_id,address,public_key,priv_enc,salt,iv,tag,seed_enc,seed_salt,seed_iv,seed_tag,pin_hash,created_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      req.user.userId, address, kp.publicKey,
      privEnc.enc, privEnc.salt, privEnc.iv, privEnc.tag,
      seedEnc.enc, seedEnc.salt, seedEnc.iv, seedEnc.tag,
      pinHash, Date.now()
    );
    res.json({ ok: true, address, publicKey: kp.publicKey });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// get wallet info (no private key)
app.get('/api/wallet', authMiddleware, async (req, res) => {
  try {
    const w = db.prepare('SELECT * FROM wallets WHERE user_id=?').get(req.user.userId);
    if (!w) return res.status(404).json({ error: 'no wallet' });
    // fetch balance from core
    let balance = 0;
    try {
      const r = await axios.get(`${CORE_URL}/api/balance/${w.address}`);
      balance = r.data.balance;
    } catch (e) {}
    res.json({ address: w.address, publicKey: w.public_key, balance, created_at: w.created_at });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// verify PIN
app.post('/api/wallet/verify-pin', authMiddleware, (req, res) => {
  try {
    const { pin } = req.body;
    const w = db.prepare('SELECT * FROM wallets WHERE user_id=?').get(req.user.userId);
    if (!w) return res.status(404).json({ error: 'no wallet' });
    const ok = bcrypt.compareSync(pin, w.pin_hash);
    res.json({ ok });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// reveal private key / seed (requires PIN)
app.post('/api/wallet/reveal', authMiddleware, (req, res) => {
  try {
    const { pin, field } = req.body; // field: 'privateKey' or 'seed'
    const w = db.prepare('SELECT * FROM wallets WHERE user_id=?').get(req.user.userId);
    if (!w) return res.status(404).json({ error: 'no wallet' });
    if (!bcrypt.compareSync(pin, w.pin_hash)) return res.status(403).json({ error: 'invalid PIN' });
    let value;
    if (field === 'seed') {
      value = decryptWithPin(w.seed_enc, w.seed_salt, w.seed_iv, w.seed_tag, pin);
    } else {
      value = decryptWithPin(w.priv_enc, w.salt, w.iv, w.tag, pin);
    }
    res.json({ ok: true, value });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// receive info (address + QR)
app.get('/api/wallet/receive', authMiddleware, async (req, res) => {
  try {
    const w = db.prepare('SELECT address FROM wallets WHERE user_id=?').get(req.user.userId);
    if (!w) return res.status(404).json({ error: 'no wallet' });
    const qr = await qrcode.toDataURL(w.address);
    res.json({ address: w.address, qr });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// send ZTH
app.post('/api/wallet/send', authMiddleware, async (req, res) => {
  try {
    const { to, amount, pin } = req.body;
    const w = db.prepare('SELECT * FROM wallets WHERE user_id=?').get(req.user.userId);
    if (!w) return res.status(404).json({ error: 'no wallet' });
    if (!bcrypt.compareSync(pin, w.pin_hash)) return res.status(403).json({ error: 'invalid PIN' });
    const privHex = decryptWithPin(w.priv_enc, w.salt, w.iv, w.tag, pin);
    const amountNum = parseFloat(amount);
    if (!to || isNaN(amountNum) || amountNum <= 0) return res.status(400).json({ error: 'invalid params' });
    // fetch utxos
    const ur = await axios.get(`${CORE_URL}/api/utxos/${w.address}`);
    const utxos = ur.data;
    // select utxos
    let total = 0;
    const selected = [];
    for (const u of utxos) {
      selected.push(u);
      total += u.amount;
      if (total >= amountNum + 0.001) break;
    }
    const fee = 0.001;
    if (total < amountNum + fee) return res.status(400).json({ error: 'insufficient funds' });
    const change = total - amountNum - fee;
    const inputs = selected.map(u => ({ txId: u.txId, index: u.index }));
    const outputs = [{ address: to, amount: amountNum }];
    if (change > 0) outputs.push({ address: w.address, amount: parseFloat(change.toFixed(8)) });
    const tx = {
      isCoinbase: false,
      inputs,
      outputs,
      timestamp: Math.floor(Date.now() / 1000),
      publicKey: w.public_key,
      signature: ''
    };
    tx.id = C.computeTxId(tx);
    tx.signature = C.sign(privHex, tx.id);
    const r = await axios.post(`${CORE_URL}/api/tx`, tx);
    res.json({ ok: true, txId: r.data.txId || tx.id, fee });
  } catch (e) {
    const msg = e.response ? (e.response.data && e.response.data.reason) || e.response.data : e.message;
    res.status(400).json({ error: msg });
  }
});

// history
app.get('/api/wallet/history', authMiddleware, async (req, res) => {
  try {
    const w = db.prepare('SELECT address FROM wallets WHERE user_id=?').get(req.user.userId);
    if (!w) return res.status(404).json({ error: 'no wallet' });
    const r = await axios.get(`${CORE_URL}/api/history/${w.address}`);
    res.json(r.data);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// QR for address (already in receive)
app.get('/api/health', (req, res) => res.json({ ok: true }));

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Zenthar Wallet backend listening on port ${PORT}`);
  console.log(`Core URL: ${CORE_URL}`);
  console.log(`SMTP configured: ${smtpConfigured}`);
});
