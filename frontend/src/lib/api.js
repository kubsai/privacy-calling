// REST API client for the SecuCall backend.
//
// Backend URL resolution (deployment-flexible):
//   - If VITE_API_URL is set (e.g. "https://api.secucall.app"), the frontend
//     calls that backend directly. Used for split deployments where the
//     frontend is on a static host (Vercel/Cloudflare Pages) and the backend
//     runs on a separate QUIC-capable server.
//   - If VITE_API_URL is empty or unset, BASE is "" (same-origin). The
//     backend serves the frontend and the API from the same host — the
//     default single-server deployment.
//
// All requests include credentials so the HttpOnly session cookie flows
// automatically. No tokens in headers, no localStorage for auth.

const BASE = (import.meta.env.VITE_API_URL || '').replace(/\/$/, '');

async function request(path, { method = 'GET', body, headers } = {}) {
  const opts = {
    method,
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(headers || {}),
    },
  };
  if (body !== undefined) opts.body = JSON.stringify(body);

  const resp = await fetch(`${BASE}${path}`, opts);
  const text = await resp.text();
  let data;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }
  if (!resp.ok) {
    const msg = data?.error || `HTTP ${resp.status}`;
    const err = new Error(msg);
    err.status = resp.status;
    err.data = data;
    throw err;
  }
  return data;
}

/**
 * Health check: pings the backend /health endpoint. Returns true if the
 * backend is reachable, false otherwise. Used by the app to detect
 * misconfigured or down backends before showing the UI.
 */
export async function healthCheck() {
  try {
    const resp = await fetch(`${BASE}/health`, {
      method: 'GET',
      credentials: 'include',
    });
    return resp.ok;
  } catch {
    return false;
  }
}

// ---- auth ----
export const auth = {
  register: (email) => request('/auth/register', { method: 'POST', body: { email } }),
  requestOtp: (email) => request('/auth/otp/request', { method: 'POST', body: { email } }),
  verifyOtp: (email, code) =>
    request('/auth/otp/verify', { method: 'POST', body: { email, code } }),
  logout: () => request('/auth/logout', { method: 'POST' }),
  me: () => request('/auth/me'),
  identity: () => request('/auth/identity'),
};

// ---- contacts / friendships ----
export const contacts = {
  sendRequest: (peerEmail) =>
    request('/contacts/request', { method: 'POST', body: { email: peerEmail } }),
  accept: (peerId) => request(`/contacts/accept/${encodeURIComponent(peerId)}`, { method: 'POST' }),
  decline: (peerId) =>
    request(`/contacts/decline/${encodeURIComponent(peerId)}`, { method: 'POST' }),
  remove: (peerId) =>
    request(`/contacts/remove/${encodeURIComponent(peerId)}`, { method: 'POST' }),
  list: () => request('/contacts/list'),
  pending: () => request('/contacts/pending'),
  sent: () => request('/contacts/sent'),
  search: (q, limit = 20) =>
    request(`/contacts/search?q=${encodeURIComponent(q)}&limit=${limit}`),
  relationship: (peerId) =>
    request(`/contacts/relationship/${encodeURIComponent(peerId)}`),
};

// ---- profile ----
export const profile = {
  update: (displayName, avatarColor) =>
    request('/profile', { method: 'POST', body: { display_name: displayName, avatar_color: avatarColor } }),
};

// ---- invites ----
export const invites = {
  create: () => request('/invites', { method: 'POST' }),
  getProfile: (token) =>
    request(`/invites/${encodeURIComponent(token)}/profile`),
  accept: (token) =>
    request(`/invites/${encodeURIComponent(token)}/accept`, { method: 'POST' }),
};

// ---- calls ----
export const calls = {
  start: (calleeId) => request('/calls/start', { method: 'POST', body: { callee_id: calleeId } }),
  accept: (token) => request('/calls/accept', { method: 'POST', body: { token } }),
  decline: (token) => request('/calls/decline', { method: 'POST', body: { token } }),
  end: (token) => request('/calls/end', { method: 'POST', body: { token } }),
  drop: (token) => request('/calls/drop', { method: 'POST', body: { token } }),
  status: (token) => request(`/calls/status/${encodeURIComponent(token)}`),
  permission: (token) => request(`/calls/permission/${encodeURIComponent(token)}`),
  incoming: () => request('/calls/incoming'),
  cleanup: () => request('/calls/cleanup', { method: 'POST' }),
};

// ---- status / monitoring ----
export const status = {
  overview: () => request('/status'),
  database: () => request('/status/database'),
  incidents: (limit = 50) => request(`/status/incidents?limit=${limit}`),
};
