import { useCallback, useEffect, useState } from 'react';
import { api } from '../api/client.js';

export const Spinner = () => <div className="spinner" role="status" aria-label="Loading" />;

export const Alert = ({ kind = 'error', children }) =>
  children ? <div className={`alert ${kind}`} role="alert">{children}</div> : null;

export const Badge = ({ level }) => <span className={`badge ${level}`}>{level}</span>;

export const formatDate = (value) =>
  new Date(value).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });

/** Fetch `path`, ignoring answers that arrive after a newer request. */
export function useData(path) {
  const [state, setState] = useState({ data: null, error: '', loading: true });
  const [version, setVersion] = useState(0);

  useEffect(() => {
    let active = true;
    setState((s) => ({ ...s, loading: true, error: '' }));
    api(path)
      .then((data) => active && setState({ data, error: '', loading: false }))
      .catch((e) => active && setState((s) => ({ ...s, error: e.message, loading: false })));
    return () => { active = false; };
  }, [path, version]);

  return { ...state, reload: useCallback(() => setVersion((v) => v + 1), []) };
}

export function Stats({ items }) {
  return (
    <div className="stats">
      {items.map(([label, value, tone = '']) => (
        <div className={`card stat ${tone}`} key={label}>
          <span>{label}</span>
          <strong>{value}</strong>
        </div>
      ))}
    </div>
  );
}

export function TrendChart({ trend }) {
  const totals = trend.map((d) => d.LOW + d.MEDIUM + d.HIGH);
  const max = Math.max(1, ...totals);
  return (
    <div className="card">
      <h2>Scans in the last {trend.length} days</h2>
      <div className="chart">
        {trend.map((day, i) => (
          <div className="column" key={day.date}
               title={`${day.date}: ${day.HIGH} high, ${day.MEDIUM} medium, ${day.LOW} low`}>
            <span className="count">{totals[i] || ''}</span>
            <div className="bar">
              {['HIGH', 'MEDIUM', 'LOW'].map((level) => (
                <div key={level} className={level} style={{ height: `${(day[level] / max) * 100}%` }} />
              ))}
            </div>
            <small>{day.date.slice(8)}</small>
          </div>
        ))}
      </div>
      <p className="legend"><Badge level="HIGH" /> <Badge level="MEDIUM" /> <Badge level="LOW" /></p>
    </div>
  );
}

export function Pager({ page, pageSize, total, onChange }) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return (
    <div className="pager">
      <button className="secondary" disabled={page <= 1} onClick={() => onChange(page - 1)}>Previous</button>
      <span>Page {page} of {pages} ({total} results)</span>
      <button className="secondary" disabled={page >= pages} onClick={() => onChange(page + 1)}>Next</button>
    </div>
  );
}

export function Filters({ filters, onChange, placeholder }) {
  const set = (key) => (e) => onChange({ ...filters, [key]: e.target.value, page: 1 });
  return (
    <div className="filters">
      <input aria-label="Search" placeholder={placeholder} value={filters.search} onChange={set('search')} />
      <select aria-label="Type" value={filters.scan_type} onChange={set('scan_type')}>
        <option value="">All types</option>
        <option value="url">URL</option>
        <option value="email">Email</option>
      </select>
      <select aria-label="Risk level" value={filters.risk_level} onChange={set('risk_level')}>
        <option value="">All risk levels</option>
        <option value="HIGH">High</option>
        <option value="MEDIUM">Medium</option>
        <option value="LOW">Low</option>
      </select>
    </div>
  );
}

export const toQuery = (filters) =>
  new URLSearchParams(Object.entries(filters).filter(([, v]) => v !== '')).toString();
