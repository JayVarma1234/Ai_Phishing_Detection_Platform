import { useState } from 'react';
import { Link, Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '../components/Auth.jsx';
import { Alert } from '../components/UI.jsx';

export default function Login({ register = false }) {
  const { user, signIn } = useAuth();
  const { state } = useLocation();
  const [form, setForm] = useState({ name: '', email: '', password: '' });
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const set = (key) => (e) => setForm({ ...form, [key]: e.target.value });

  if (user) return <Navigate to={state?.from || '/dashboard'} replace />;

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await signIn(register ? '/auth/register' : '/auth/login',
        register ? form : { email: form.email, password: form.password });
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  };

  return (
    <form className="card narrow" onSubmit={submit}>
      <h1>{register ? 'Create account' : 'Sign in'}</h1>
      <Alert>{error}</Alert>
      {register && (
        <label>Name<input required minLength={2} maxLength={80} value={form.name} onChange={set('name')} autoComplete="name" /></label>
      )}
      <label>Email<input type="email" required value={form.email} onChange={set('email')} autoComplete="email" /></label>
      <label>Password
        <input type="password" required minLength={register ? 8 : 1} maxLength={72} value={form.password}
               onChange={set('password')} autoComplete={register ? 'new-password' : 'current-password'} />
      </label>
      {register && <p className="muted">At least 8 characters, with a letter and a number.</p>}
      <button disabled={busy}>{busy ? 'Please wait…' : register ? 'Create account' : 'Sign in'}</button>
      <p className="muted">
        {register ? <>Already registered? <Link to="/login">Sign in</Link></> : <>New here? <Link to="/register">Create an account</Link></>}
      </p>
    </form>
  );
}
