import { useState } from 'react';
import { api } from '../api/client.js';
import { useAuth } from '../components/Auth.jsx';
import { Alert, Badge, Filters, Pager, Spinner, Stats, TrendChart, formatDate, toQuery, useData } from '../components/UI.jsx';

function Analytics() {
  const { data, error } = useData('/admin/analytics');
  if (!data) return error ? <Alert>{error}</Alert> : <Spinner />;
  return (
    <>
      <Stats items={[
        ['Users', data.users], ['Active users', data.active_users], ['Total scans', data.total],
        ['High risk', data.by_risk.HIGH, 'HIGH'], ['URL scans', data.by_type.url], ['Email scans', data.by_type.email],
      ]} />
      <TrendChart trend={data.trend} />
    </>
  );
}

function Users() {
  const { user: me } = useAuth();
  const { data, error, reload } = useData('/admin/users');
  const [actionError, setActionError] = useState('');

  const update = async (id, body, question) => {
    if (!window.confirm(question)) return;
    setActionError('');
    try {
      await api(`/admin/users/${id}`, { method: 'PATCH', body });
      reload();
    } catch (e) {
      setActionError(e.message);
    }
  };

  if (!data) return error ? <Alert>{error}</Alert> : <Spinner />;
  return (
    <div className="card table-wrap">
      <Alert>{actionError}</Alert>
      <table>
        <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Scans</th><th>High risk</th><th>Status</th><th>Actions</th></tr></thead>
        <tbody>
          {data.map((u) => (
            <tr key={u.id}>
              <td>{u.name}</td><td>{u.email}</td><td>{u.role}</td><td>{u.scans}</td><td>{u.high_risk}</td>
              <td>{u.is_active ? 'Active' : 'Disabled'}</td>
              <td className="row">
                {u.id !== me.id && (
                  <>
                    <button className={u.is_active ? 'danger' : 'secondary'}
                            onClick={() => update(u.id, { is_active: !u.is_active }, `${u.is_active ? 'Disable' : 'Enable'} ${u.email}?`)}>
                      {u.is_active ? 'Disable' : 'Enable'}
                    </button>
                    <button className="secondary"
                            onClick={() => update(u.id, { role: u.role === 'admin' ? 'user' : 'admin' }, `Change the role of ${u.email}?`)}>
                      {u.role === 'admin' ? 'Remove admin' : 'Make admin'}
                    </button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Logs() {
  const [filters, setFilters] = useState({ search: '', scan_type: '', risk_level: '', page: 1 });
  const { data, error } = useData(`/admin/logs?${toQuery(filters)}`);
  return (
    <>
      <Filters filters={filters} onChange={setFilters} placeholder="Search URL or user email" />
      <Alert>{error}</Alert>
      {!data ? <Spinner /> : (
        <div className="card table-wrap">
          <table>
            <thead><tr><th>Risk</th><th>User</th><th>Type</th><th>URL or subject</th><th>Date</th></tr></thead>
            <tbody>
              {data.items.map((s) => (
                <tr key={s.id}>
                  <td><Badge level={s.risk_level} /></td><td>{s.user}</td><td>{s.scan_type}</td>
                  <td className="truncate">{s.preview}</td><td>{formatDate(s.created_at)}</td>
                </tr>
              ))}
              {data.items.length === 0 && <tr><td colSpan={5}>No matching detections.</td></tr>}
            </tbody>
          </table>
          <Pager page={data.page} pageSize={data.page_size} total={data.total}
                 onChange={(page) => setFilters({ ...filters, page })} />
        </div>
      )}
    </>
  );
}

const TABS = { Analytics, Users, 'Detection logs': Logs };

export default function Admin() {
  const [tab, setTab] = useState('Analytics');
  const Panel = TABS[tab];
  return (
    <>
      <h1>Admin panel</h1>
      <div className="row tabs">
        {Object.keys(TABS).map((name) => (
          <button key={name} className={name === tab ? '' : 'secondary'} onClick={() => setTab(name)}>{name}</button>
        ))}
      </div>
      <Panel />
    </>
  );
}
