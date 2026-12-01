import React, { useState, useEffect } from 'react';
import axios from 'axios';

const API = import.meta.env.VITE_API_URL || '';

function Toast({ msg, type, onClose }) {
  if (!msg) return null;
  return <div className={`toast ${type}`} onClick={onClose}>{msg}</div>;
}

function Logo() {
  return (
    <div className="logo">
      <div className="logo-mark">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none"><path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5" stroke="#fff" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/></svg>
      </div>
      <span>Zenthar <span className="neon">Wallet</span></span>
    </div>
  );
}

export default function App() {
  const [token, setToken] = useState(localStorage.getItem('zth_token') || '');
  const [user, setUser] = useState(null);
  const [wallet, setWallet] = useState(null);
  const [view, setView] = useState('auth'); // auth, otp, setup, dashboard
  const [email, setEmail] = useState('');
  const [devCode, setDevCode] = useState('');
  const [otp, setOtp] = useState('');
  const [pin, setPin] = useState('');
  const [mnemonic, setMnemonic] = useState('');
  const [toast, setToast] = useState(null);
  const [tab, setTab] = useState('overview');
  const [sendForm, setSendForm] = useState({ to: '', amount: '' });
  const [sendPin, setSendPin] = useState('');
  const [revealPin, setRevealPin] = useState('');
  const [revealed, setRevealed] = useState(null);
  const [history, setHistory] = useState([]);
  const [receive, setReceive] = useState(null);

  const showToast = (msg, type = 'success') => { setToast({ msg, type }); setTimeout(() => setToast(null), 4000); };

  const api = axios.create({ baseURL: API, headers: token ? { Authorization: `Bearer ${token}` } : {} });

  useEffect(() => {
    if (token) {
      localStorage.setItem('zth_token', token);
      loadWallet();
    }
  }, [token]);

  async function loadWallet() {
    try {
      const r = await axios.get(`${API}/api/wallet`, { headers: { Authorization: `Bearer ${token}` } });
      setWallet(r.data);
      setView('dashboard');
      loadHistory();
    } catch (e) {
      if (e.response && e.response.status === 404) {
        setView('setup');
      } else {
        setToken(''); localStorage.removeItem('zth_token');
        setView('auth');
      }
    }
  }

  async function loadHistory() {
    try {
      const r = await axios.get(`${API}/api/wallet/history`, { headers: { Authorization: `Bearer ${token}` } });
      setHistory(r.data || []);
    } catch (e) {}
  }

  async function requestOtp(e) {
    e.preventDefault();
    try {
      const r = await axios.post(`${API}/api/auth/request-otp`, { email });
      if (r.data.devCode) { setDevCode(r.data.devCode); showToast('Dev OTP: ' + r.data.devCode); }
      else showToast('OTP sent to ' + email);
      setView('otp');
    } catch (err) { showToast(err.response?.data?.error || err.message, 'error'); }
  }

  async function verifyOtp(e) {
    e.preventDefault();
    try {
      const r = await axios.post(`${API}/api/auth/verify-otp`, { email, code: otp });
      setToken(r.data.token);
      setUser(r.data.user);
      showToast('Verified!');
    } catch (err) { showToast(err.response?.data?.error || err.message, 'error'); }
  }

  async function createWallet(mode) {
    try {
      if (mode === 'create') {
        const r = await axios.post(`${API}/api/wallet/create`, { pin }, { headers: { Authorization: `Bearer ${token}` } });
        setMnemonic(r.data.mnemonic);
        showToast('Wallet created!');
        setView('mnemonic');
      } else {
        const m = prompt('Enter your 12-word recovery phrase:');
        if (!m) return;
        await axios.post(`${API}/api/wallet/import`, { mnemonic: m, pin }, { headers: { Authorization: `Bearer ${token}` } });
        showToast('Wallet imported!');
        loadWallet();
      }
    } catch (err) { showToast(err.response?.data?.error || err.message, 'error'); }
  }

  async function finishMnemonic() {
    setMnemonic('');
    loadWallet();
  }

  async function doSend(e) {
    e.preventDefault();
    try {
      const r = await axios.post(`${API}/api/wallet/send`, { to: sendForm.to, amount: parseFloat(sendForm.amount), pin: sendPin }, { headers: { Authorization: `Bearer ${token}` } });
      showToast('Sent! Tx: ' + r.data.txId.slice(0, 12) + '...');
      setSendForm({ to: '', amount: '' });
      setSendPin('');
      loadWallet();
      loadHistory();
    } catch (err) { showToast(err.response?.data?.error || err.message, 'error'); }
  }

  async function loadReceive() {
    try {
      const r = await axios.get(`${API}/api/wallet/receive`, { headers: { Authorization: `Bearer ${token}` } });
      setReceive(r.data);
    } catch (err) { showToast(err.response?.data?.error || err.message, 'error'); }
  }

  async function reveal(field) {
    try {
      const r = await axios.post(`${API}/api/wallet/reveal`, { pin: revealPin, field }, { headers: { Authorization: `Bearer ${token}` } });
      setRevealed({ field, value: r.data.value });
    } catch (err) { showToast(err.response?.data?.error || err.message, 'error'); }
  }

  function logout() {
    setToken(''); setUser(null); setWallet(null); setView('auth'); localStorage.removeItem('zth_token');
  }

  // ---------- views ----------

  if (view === 'auth') {
    return (
      <div className="container center" style={{ minHeight: '100vh' }}>
        <div className="bg-grid" />
        <div className="glass card" style={{ maxWidth: 420, width: '100%' }}>
          <div style={{ marginBottom: 24 }}><Logo /></div>
          <h2 style={{ marginBottom: 8 }}>Welcome to Zenthar Wallet</h2>
          <p className="muted" style={{ marginBottom: 20 }}>Secure web wallet for ZTH. Login with your email.</p>
          <form onSubmit={requestOtp} className="stack">
            <div>
              <label className="label">Email address</label>
              <input className="input" type="email" value={email} onChange={e => setEmail(e.target.value)} placeholder="you@example.com" required />
            </div>
            <button className="btn" type="submit">Send verification code</button>
          </form>
        </div>
        <Toast msg={toast?.msg} type={toast?.type} onClose={() => setToast(null)} />
      </div>
    );
  }

  if (view === 'otp') {
    return (
      <div className="container center" style={{ minHeight: '100vh' }}>
        <div className="bg-grid" />
        <div className="glass card" style={{ maxWidth: 420, width: '100%' }}>
          <div style={{ marginBottom: 24 }}><Logo /></div>
          <h2 style={{ marginBottom: 8 }}>Verify your email</h2>
          <p className="muted" style={{ marginBottom: 20 }}>Enter the 6-digit code sent to {email}.</p>
          {devCode && <div className="badge" style={{ marginBottom: 16 }}>DEV CODE: {devCode}</div>}
          <form onSubmit={verifyOtp} className="stack">
            <div>
              <label className="label">6-digit code</label>
              <input className="input mono" value={otp} onChange={e => setOtp(e.target.value)} placeholder="123456" maxLength={6} required />
            </div>
            <button className="btn" type="submit">Verify</button>
            <button className="btn secondary" type="button" onClick={() => setView('auth')}>Back</button>
          </form>
        </div>
        <Toast msg={toast?.msg} type={toast?.type} onClose={() => setToast(null)} />
      </div>
    );
  }

  if (view === 'setup') {
    return (
      <div className="container center" style={{ minHeight: '100vh' }}>
        <div className="bg-grid" />
        <div className="glass card" style={{ maxWidth: 460, width: '100%' }}>
          <div style={{ marginBottom: 24 }}><Logo /></div>
          <h2 style={{ marginBottom: 8 }}>Create your wallet</h2>
          <p className="muted" style={{ marginBottom: 20 }}>Set a 6-digit security PIN. You'll need it to unlock and send.</p>
          <div className="stack">
            <div>
              <label className="label">6-digit PIN</label>
              <input className="input mono" type="password" value={pin} onChange={e => setPin(e.target.value)} placeholder="••••••" maxLength={6} />
            </div>
            <button className="btn" onClick={() => createWallet('create')}>Create new wallet</button>
            <button className="btn secondary" onClick={() => createWallet('import')}>Import existing wallet</button>
          </div>
        </div>
        <Toast msg={toast?.msg} type={toast?.type} onClose={() => setToast(null)} />
      </div>
    );
  }

  if (view === 'mnemonic') {
    return (
      <div className="container center" style={{ minHeight: '100vh' }}>
        <div className="bg-grid" />
        <div className="glass card" style={{ maxWidth: 560, width: '100%' }}>
          <div style={{ marginBottom: 24 }}><Logo /></div>
          <h2 style={{ marginBottom: 8 }}>Save your recovery phrase</h2>
          <p className="muted" style={{ marginBottom: 16 }}>Write these 12 words down. They are the only way to restore your wallet.</p>
          <div className="addr mono" style={{ lineHeight: 1.8 }}>{mnemonic}</div>
          <div style={{ marginTop: 20 }}>
            <button className="btn" onClick={finishMnemonic}>I have saved it, continue</button>
          </div>
        </div>
        <Toast msg={toast?.msg} type={toast?.type} onClose={() => setToast(null)} />
      </div>
    );
  }

  // dashboard
  return (
    <div className="container">
      <div className="bg-grid" />
      <div className="nav">
        <Logo />
        <div className="nav-links">
          {['overview','send','receive','history','security'].map(t => (
            <button key={t} className={tab === t ? 'active' : ''} onClick={() => { setTab(t); if (t === 'receive') loadReceive(); if (t === 'history') loadHistory(); }}>{t.charAt(0).toUpperCase()+t.slice(1)}</button>
          ))}
          <button onClick={logout}>Logout</button>
        </div>
      </div>

      {wallet && (
        <div className="glass card" style={{ marginBottom: 20 }}>
          <div className="row">
            <div className="col">
              <div className="muted" style={{ fontSize: 12, textTransform: 'uppercase', letterSpacing: .6 }}>Total Balance</div>
              <div style={{ fontSize: 40, fontWeight: 800 }} className="neon">{wallet.balance} <span style={{ fontSize: 18 }}>ZTH</span></div>
            </div>
            <div className="col">
              <div className="muted" style={{ fontSize: 12, textTransform: 'uppercase', letterSpacing: .6 }}>Address</div>
              <div className="addr" style={{ marginTop: 6 }}>{wallet.address}</div>
            </div>
          </div>
        </div>
      )}

      {tab === 'overview' && (
        <div className="row">
          <div className="glass card col">
            <h3>Network</h3>
            <p className="muted" style={{ marginTop: 8 }}>Zenthar PoW · Medium difficulty · Block time ~60s</p>
          </div>
          <div className="glass card col">
            <h3>Quick actions</h3>
            <div style={{ marginTop: 12, display: 'flex', gap: 8 }}>
              <button className="btn small" onClick={() => setTab('send')}>Send ZTH</button>
              <button className="btn small secondary" onClick={() => { setTab('receive'); loadReceive(); }}>Receive</button>
            </div>
          </div>
        </div>
      )}

      {tab === 'send' && (
        <div className="glass card" style={{ maxWidth: 520 }}>
          <h2 style={{ marginBottom: 16 }}>Send ZTH</h2>
          <form onSubmit={doSend} className="stack">
            <div>
              <label className="label">Recipient address</label>
              <input className="input mono" value={sendForm.to} onChange={e => setSendForm({ ...sendForm, to: e.target.value })} placeholder="ZTH..." required />
            </div>
            <div>
              <label className="label">Amount (ZTH)</label>
              <input className="input" type="number" step="0.0001" value={sendForm.amount} onChange={e => setSendForm({ ...sendForm, amount: e.target.value })} required />
            </div>
            <div>
              <label className="label">Security PIN</label>
              <input className="input mono" type="password" value={sendPin} onChange={e => setSendPin(e.target.value)} maxLength={6} required />
            </div>
            <button className="btn" type="submit">Send</button>
          </form>
        </div>
      )}

      {tab === 'receive' && (
        <div className="glass card" style={{ maxWidth: 460, textAlign: 'center' }}>
          <h2 style={{ marginBottom: 16 }}>Receive ZTH</h2>
          {receive ? (
            <>
              <img src={receive.qr} alt="QR" style={{ width: 220, height: 220, borderRadius: 12, background: '#fff', padding: 8 }} />
              <div className="addr" style={{ marginTop: 16 }}>{receive.address}</div>
            </>
          ) : <p className="muted">Loading...</p>}
        </div>
      )}

      {tab === 'history' && (
        <div className="glass card">
          <h2 style={{ marginBottom: 16 }}>Transaction history</h2>
          {history.length === 0 ? <p className="muted">No transactions yet.</p> : (
            <table className="table">
              <thead><tr><th>Block</th><th>Tx ID</th><th>Outputs</th><th>Time</th></tr></thead>
              <tbody>
                {history.map((h, i) => (
                  <tr key={i}>
                    <td>{h.blockHeight ?? 'pending'}</td>
                    <td className="mono">{h.tx.id.slice(0, 16)}...</td>
                    <td>{h.tx.outputs.map(o => `${o.amount} → ${o.address.slice(0, 8)}...`).join(', ')}</td>
                    <td>{new Date(h.timestamp * 1000).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {tab === 'security' && (
        <div className="glass card" style={{ maxWidth: 520 }}>
          <h2 style={{ marginBottom: 16 }}>Security & Recovery</h2>
          <div className="stack">
            <div>
              <label className="label">PIN</label>
              <input className="input mono" type="password" value={revealPin} onChange={e => setRevealPin(e.target.value)} maxLength={6} />
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
              <button className="btn small" onClick={() => reveal('privateKey')}>Reveal private key</button>
              <button className="btn small secondary" onClick={() => reveal('seed')}>Reveal seed phrase</button>
            </div>
            {revealed && (
              <div className="addr mono" style={{ marginTop: 12, wordBreak: 'break-all' }}>
                <div className="muted" style={{ marginBottom: 4, fontSize: 11, textTransform: 'uppercase' }}>{revealed.field}</div>
                {revealed.value}
              </div>
            )}
          </div>
        </div>
      )}

      <Toast msg={toast?.msg} type={toast?.type} onClose={() => setToast(null)} />
    </div>
  );
}