import { useState } from 'react';
import { api } from '../api/client.js';
import { Alert, Spinner, formatDate, useData } from '../components/UI.jsx';

export default function Reports() {
  const { data, error, loading, reload } = useData('/reports');
  const [actionError, setActionError] = useState('');
  const [busy, setBusy] = useState(false);

  const run = async (action) => {
    setBusy(true);
    setActionError('');
    try {
      await action();
    } catch (e) {
      setActionError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const generate = () => run(async () => {
    await api('/reports', { method: 'POST', body: { report_type: 'summary' } });
    reload();
  });

  const download = (report) => run(async () => {
    const blob = await api(`/reports/${report.id}/csv`, { raw: true });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `report-${report.id}.csv`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  });

  const remove = (report) => run(async () => {
    if (!window.confirm('Delete this report?')) return;
    await api(`/reports/${report.id}`, { method: 'DELETE' });
    reload();
  });

  return (
    <>
      <h1>Threat reports</h1>
      <p><button onClick={generate} disabled={busy}>Generate summary report</button></p>
      <Alert>{error || actionError}</Alert>
      {loading && !data ? <Spinner /> : data?.length === 0 ? <p>No reports yet.</p> : data?.map((report) => (
        <details className="card" key={report.id}>
          <summary><b>{report.title}</b> <span className="muted">{formatDate(report.created_at)}</span></summary>
          {report.details.totals && (
            <p>Total {report.details.totals.total} · High {report.details.totals.HIGH} · Medium {report.details.totals.MEDIUM} · Low {report.details.totals.LOW}</p>
          )}
          {report.details.findings && <ul>{report.details.findings.map((f, i) => <li key={i}>{f}</li>)}</ul>}
          <ul>
            {report.details.scans.map((s) => (
              <li key={s.id}>{s.risk_level}: <code>{s.content.slice(0, 120)}</code></li>
            ))}
          </ul>
          <div className="row">
            <button className="secondary" onClick={() => download(report)} disabled={busy}>Download CSV</button>
            <button className="danger" onClick={() => remove(report)} disabled={busy}>Delete</button>
          </div>
        </details>
      ))}
    </>
  );
}
