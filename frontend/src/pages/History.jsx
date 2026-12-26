import { useState } from 'react';
import { api } from '../api/client.js';
import Result from '../components/Result.jsx';
import { Alert, Badge, Filters, Pager, Spinner, formatDate, toQuery, useData } from '../components/UI.jsx';

export default function History() {
  const [filters, setFilters] = useState({ search: '', scan_type: '', risk_level: '', page: 1 });
  const { data, error, loading, reload } = useData(`/scans?${toQuery(filters)}`);
  const [selected, setSelected] = useState(null);
  const [actionError, setActionError] = useState('');

  const remove = async (scan) => {
    if (!window.confirm('Delete this scan permanently?')) return;
    try {
      await api(`/scans/${scan.id}`, { method: 'DELETE' });
      if (selected?.id === scan.id) setSelected(null);
      if (data.items.length === 1 && filters.page > 1) setFilters({ ...filters, page: filters.page - 1 });
      else reload();
    } catch (e) {
      setActionError(e.message);
    }
  };

  return (
    <>
      <h1>Detection history</h1>
      <Filters filters={filters} onChange={setFilters} placeholder="Search content" />
      <Alert>{error || actionError}</Alert>
      {loading && !data ? <Spinner /> : data && (
        <div className="card table-wrap">
          <table>
            <thead><tr><th>Risk</th><th>Type</th><th>Content</th><th>Date</th><th>Actions</th></tr></thead>
            <tbody>
              {data.items.map((s) => (
                <tr key={s.id}>
                  <td><Badge level={s.risk_level} /></td>
                  <td>{s.scan_type}</td>
                  <td className="truncate">{s.result.url || s.content.split('\n')[1]}</td>
                  <td>{formatDate(s.created_at)}</td>
                  <td className="row">
                    <button className="secondary" onClick={() => setSelected(s)}>View</button>
                    <button className="danger" onClick={() => remove(s)}>Delete</button>
                  </td>
                </tr>
              ))}
              {data.items.length === 0 && <tr><td colSpan={5}>No matching scans.</td></tr>}
            </tbody>
          </table>
          <Pager page={data.page} pageSize={data.page_size} total={data.total}
                 onChange={(page) => setFilters({ ...filters, page })} />
        </div>
      )}
      {selected && (
        <>
          <Result key={selected.id} scan={selected} />
          {selected.scan_type === 'email' && <pre className="card">{selected.content}</pre>}
        </>
      )}
    </>
  );
}
