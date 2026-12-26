// Set VITE_API_URL only when the API is hosted on a different address.
const BASE = import.meta.env.VITE_API_URL || '';
const KEY = 'phishguard.token';

export const token = {
  get: () => localStorage.getItem(KEY),
  set: (value) => localStorage.setItem(KEY, value),
  clear: () => localStorage.removeItem(KEY),
};

export async function api(path, { method = 'GET', body, raw = false } = {}) {
  const headers = {};
  const current = token.get();
  if (current) headers.Authorization = `Bearer ${current}`;
  if (body) headers['Content-Type'] = 'application/json';

  let response;
  try {
    response = await fetch(`${BASE}/api${path}`, { method, headers, body: body && JSON.stringify(body) });
  } catch {
    throw new Error('Cannot reach the server. Check your connection and try again.');
  }
  if (response.status === 401 && current && !path.startsWith('/auth/login')) {
    token.clear();
    window.location.assign('/login');
  }
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    const detail = Array.isArray(data.detail)
      ? data.detail.map((e) => `${e.loc.at(-1)}: ${e.msg.replace('Value error, ', '')}`).join('. ')
      : data.detail;
    throw new Error(detail || `Request failed (${response.status})`);
  }
  if (response.status === 204) return null;
  return raw ? response.blob() : response.json();
}
