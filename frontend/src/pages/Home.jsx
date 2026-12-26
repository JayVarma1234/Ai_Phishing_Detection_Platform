import { Link } from 'react-router-dom';
import { useAuth } from '../components/Auth.jsx';

const FEATURES = [
  ['URL scanner', 'Checks a link for look-alike domains and other tricks, plus VirusTotal and Google Safe Browsing when configured.'],
  ['Email analysis', 'Finds scam wording, threats, fake login requests and links that do not go where they claim.'],
  ['Dashboard and reports', 'Keeps your history, shows risk statistics and exports threat reports as CSV.'],
];

export default function Home() {
  const { user } = useAuth();
  return (
    <>
      <section className="hero">
        <h1>Check before you click</h1>
        <p>Paste a suspicious link or email and see the warning signs in plain language.</p>
        <Link className="button" to={user ? '/url' : '/register'}>{user ? 'Scan a URL' : 'Get started'}</Link>
      </section>
      <div className="features">
        {FEATURES.map(([title, text]) => (
          <div className="card" key={title}><h2>{title}</h2><p>{text}</p></div>
        ))}
      </div>
    </>
  );
}
