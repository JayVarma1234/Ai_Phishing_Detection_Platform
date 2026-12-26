import { useState } from 'react';
import { api } from '../api/client.js';
import Result from '../components/Result.jsx';
import { Alert, Spinner } from '../components/UI.jsx';

export default function UrlScanner() {
  const [url, setUrl] = useState('');
  const [scan, setScan] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    setScan(null);
    try {
      setScan(await api('/scans/url', { method: 'POST', body: { url } }));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <h1>URL scanner</h1>
      <form className="card" onSubmit={submit}>
        <label>Suspicious URL
          <input required maxLength={2048} value={url} onChange={(e) => setUrl(e.target.value)}
                 placeholder="http://example-login-verify.com" autoCapitalize="none" spellCheck="false" />
        </label>
        <p className="muted">
          The link is never opened. It may be sent to VirusTotal and Google, so do not paste private
          links such as password-reset or document-sharing links.
        </p>
        <button disabled={busy}>{busy ? 'Scanning…' : 'Scan URL'}</button>
      </form>
      <Alert>{error}</Alert>
      {busy && <Spinner />}
      {scan && <Result key={scan.id} scan={scan} />}
    </>
  );
}
