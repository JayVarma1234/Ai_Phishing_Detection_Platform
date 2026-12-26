import { useState } from 'react';
import { api } from '../api/client.js';
import { Alert, Badge } from './UI.jsx';

const SOURCE_NAMES = { virustotal: 'VirusTotal', safe_browsing: 'Google Safe Browsing' };

export default function Result({ scan }) {
  const [message, setMessage] = useState(null);
  const { result } = scan;

  const saveReport = async () => {
    try {
      await api('/reports', { method: 'POST', body: { report_type: 'scan', scan_id: scan.id } });
      setMessage({ kind: 'success', text: 'Saved to Reports.' });
    } catch (e) {
      setMessage({ kind: 'error', text: e.message });
    }
  };

  return (
    <section className={`card result ${scan.risk_level}`} aria-live="polite">
      <div className="result-head">
        <div>
          <Badge level={scan.risk_level} />
          <h2>{result.status}</h2>
          {result.url && <code>{result.url}</code>}
        </div>
        <div className="score"><strong>{result.score}</strong><span>risk score / 100</span></div>
      </div>

      <h3>What we found</h3>
      {result.findings.length === 0 ? (
        <p>None of the rules matched. That does not guarantee it is safe.</p>
      ) : (
        <ul>
          {result.findings.map((f, i) => (
            <li key={i}>
              {f.message}
              {f.matches && <span className="muted"> ({f.matches.map((m) => `“${m}”`).join(', ')})</span>}
            </li>
          ))}
        </ul>
      )}

      {result.links?.length > 0 && (
        <>
          <h3>Links in this email (not clickable)</h3>
          <ul className="links">
            {result.links.map((link, i) => (
              <li key={i}>
                <Badge level={link.risk_level} /> <code>{link.url}</code>
                {link.findings.length > 0 && <div className="muted">{link.findings.join(' · ')}</div>}
              </li>
            ))}
          </ul>
          {result.links_found > result.links.length && (
            <p className="muted">Checked {result.links.length} of {result.links_found} links.</p>
          )}
        </>
      )}

      <h3>Threat intelligence</h3>
      <ul>
        {Object.entries(result.sources).map(([name, source]) => (
          <li key={name}><b>{SOURCE_NAMES[name]}:</b> {source.detail}</li>
        ))}
      </ul>

      <button className="secondary" onClick={saveReport}>Create threat report</button>
      <Alert kind={message?.kind}>{message?.text}</Alert>
    </section>
  );
}
