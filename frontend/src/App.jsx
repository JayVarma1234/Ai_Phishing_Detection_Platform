import { useEffect, useState } from 'react';
import { Link, NavLink, Route, Routes, useLocation } from 'react-router-dom';
import { Protected, useAuth } from './components/Auth.jsx';
import Admin from './pages/Admin.jsx';
import Dashboard from './pages/Dashboard.jsx';
import EmailAnalyzer from './pages/EmailAnalyzer.jsx';
import History from './pages/History.jsx';
import Home from './pages/Home.jsx';
import Login from './pages/Login.jsx';
import Reports from './pages/Reports.jsx';
import UrlScanner from './pages/UrlScanner.jsx';

function Nav() {
  const { user, signOut } = useAuth();
  const [open, setOpen] = useState(false);
  const { pathname } = useLocation();
  useEffect(() => setOpen(false), [pathname]);

  return (
    <header>
      <Link to="/" className="brand">PhishGuard</Link>
      <button className="menu" aria-expanded={open} onClick={() => setOpen(!open)}>Menu</button>
      <nav className={open ? 'open' : ''}>
        {user ? (
          <>
            <NavLink to="/dashboard">Dashboard</NavLink>
            <NavLink to="/url">URL scanner</NavLink>
            <NavLink to="/email">Email analysis</NavLink>
            <NavLink to="/history">History</NavLink>
            <NavLink to="/reports">Reports</NavLink>
            {user.role === 'admin' && <NavLink to="/admin">Admin</NavLink>}
            <button className="secondary" onClick={signOut}>Sign out</button>
          </>
        ) : (
          <>
            <NavLink to="/login">Sign in</NavLink>
            <NavLink to="/register">Create account</NavLink>
          </>
        )}
      </nav>
    </header>
  );
}

const guard = (element, admin) => <Protected admin={admin}>{element}</Protected>;

export default function App() {
  return (
    <>
      <Nav />
      <main>
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/login" element={<Login key="login" />} />
          <Route path="/register" element={<Login key="register" register />} />
          <Route path="/dashboard" element={guard(<Dashboard />)} />
          <Route path="/url" element={guard(<UrlScanner />)} />
          <Route path="/email" element={guard(<EmailAnalyzer />)} />
          <Route path="/history" element={guard(<History />)} />
          <Route path="/reports" element={guard(<Reports />)} />
          <Route path="/admin" element={guard(<Admin />, true)} />
          <Route path="*" element={<div className="card"><h1>Page not found</h1><Link to="/">Go home</Link></div>} />
        </Routes>
      </main>
      <footer>Results are guidance, not a guarantee. When in doubt, do not click.</footer>
    </>
  );
}
