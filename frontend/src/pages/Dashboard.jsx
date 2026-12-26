import { Link } from 'react-router-dom';
import { Alert, Badge, Spinner, Stats, TrendChart, formatDate, useData } from '../components/UI.jsx';

export default function Dashboard() {
  const { data, error, loading } = useData('/dashboard');
  if (loading && !data) return <Spinner />;
  if (!data) return <Alert>{error}</Alert>;

  return (
    <>
      <h1>Dashboard</h1>
      <Stats items={[
        ['Total scans', data.total],
        ['High risk', data.by_risk.HIGH, 'HIGH'],
        ['Medium risk', data.by_risk.MEDIUM, 'MEDIUM'],
        ['Low risk', data.by_risk.LOW, 'LOW'],
        ['URL scans', data.by_type.url],
        ['Email scans', data.by_type.email],
      ]} />
      <TrendChart trend={data.trend} />
      <div className="card">
        <h2>Recent detections</h2>
        {data.recent.length === 0 ? (
          <p>No scans yet. <Link to="/url">Scan your first URL</Link>.</p>
        ) : (
          <>
            <ul className="list">
              {data.recent.map((s) => (
                <li key={s.id}>
                  <Badge level={s.risk_level} />
                  <span className="truncate">{s.result.url || s.content.split('\n')[1]}</span>
                  <small>{formatDate(s.created_at)}</small>
                </li>
              ))}
            </ul>
            <Link to="/history">View all history</Link>
          </>
        )}
      </div>
    </>
  );
}
