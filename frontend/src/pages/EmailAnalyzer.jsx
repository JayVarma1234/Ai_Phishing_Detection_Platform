import { useState } from 'react';
import { api } from '../api/client.js';
import Result from '../components/Result.jsx';
import { Alert, Spinner } from '../components/UI.jsx';

const EMPTY = { sender: '', subject: '', body: '' };

export default function EmailAnalyzer() {
  const [form, setForm] = useState(EMPTY);
  const [scan, setScan] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const set = (key) => (e) => setForm({ ...form, [key]: e.target.value });

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    setScan(null);
    try {
      setScan(await api('/scans/email', { method: 'POST', body: form }));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <h1>Email analysis</h1>
      <form className="card" onSubmit={submit}>
        <label>Sender (optional)
          <input maxLength={320} value={form.sender} onChange={set('sender')} placeholder="PayPal Support <help@example.com>" />
        </label>
        <label>Subject (optional)<input maxLength={500} value={form.subject} onChange={set('subject')} /></label>
        <label>Email text or HTML
          <textarea required rows={10} maxLength={20000} value={form.body} onChange={set('body')} />
        </label>
        <p className="muted">
          The email is saved to your history until you delete it. Links found in it may be checked with Google.
        </p>
        <div className="row">
          <button disabled={busy}>{busy ? 'Analysing…' : 'Analyse email'}</button>
          <button type="button" className="secondary" onClick={() => { setForm(EMPTY); setScan(null); }}>Clear</button>
        </div>
      </form>
      <Alert>{error}</Alert>
      {busy && <Spinner />}
      {scan && <Result key={scan.id} scan={scan} />}
    </>
  );
}
