// Auth + API client. Three modes, chosen by the server (GET /api/config):
//   oidc: Keycloak sign-in (authorization code + PKCE); tokens live in sessionStorage
//   key:  paste an API key (kept in localStorage)
//   open: dev mode, nothing required
let cfg = { auth: 'open' };
export const getConfig = () => cfg;

const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const rnd = (n) => b64u(crypto.getRandomValues(new Uint8Array(n)));
const redirectUri = () => location.origin + location.pathname;

async function discovery() {
  const r = await fetch(cfg.issuer + '/.well-known/openid-configuration');
  if (!r.ok) throw new Error('cannot reach the identity provider');
  return r.json();
}

export async function login() {
  const d = await discovery();
  const verifier = rnd(48);
  const state = rnd(16);
  sessionStorage.setItem('tw_pkce', JSON.stringify({ verifier, state }));
  const challenge = b64u(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
  location.assign(
    d.authorization_endpoint + '?' + new URLSearchParams({
      response_type: 'code', client_id: cfg.client_id, redirect_uri: redirectUri(), scope: 'openid profile email',
      state, code_challenge: challenge, code_challenge_method: 'S256',
    }),
  );
}

async function tokenRequest(params) {
  const d = await discovery();
  const r = await fetch(d.token_endpoint, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: cfg.client_id, ...params }),
  });
  if (!r.ok) throw new Error('token request failed');
  const t = await r.json();
  sessionStorage.setItem('tw_tok', JSON.stringify({ access: t.access_token, refresh: t.refresh_token, exp: Date.now() + (t.expires_in - 20) * 1000 }));
}

async function finishLogin() {
  const q = new URLSearchParams(location.search);
  if (!q.get('code')) return;
  const p = JSON.parse(sessionStorage.getItem('tw_pkce') || '{}');
  history.replaceState({}, '', redirectUri() + location.hash);
  sessionStorage.removeItem('tw_pkce');
  if (!p.state || q.get('state') !== p.state) throw new Error('login state mismatch; try signing in again');
  await tokenRequest({ grant_type: 'authorization_code', code: q.get('code'), redirect_uri: redirectUri(), code_verifier: p.verifier });
}

async function accessToken() {
  let t = JSON.parse(sessionStorage.getItem('tw_tok') || 'null');
  if (!t) return '';
  if (Date.now() > t.exp) {
    if (!t.refresh) { sessionStorage.removeItem('tw_tok'); return ''; }
    try {
      await tokenRequest({ grant_type: 'refresh_token', refresh_token: t.refresh });
      t = JSON.parse(sessionStorage.getItem('tw_tok'));
    } catch {
      sessionStorage.removeItem('tw_tok');
      return '';
    }
  }
  return t.access;
}

export async function logout() {
  sessionStorage.removeItem('tw_tok');
  if (cfg.auth !== 'oidc') return location.reload();
  const d = await discovery();
  location.assign(d.end_session_endpoint + '?' + new URLSearchParams({ client_id: cfg.client_id, post_logout_redirect_uri: redirectUri() }));
}

export const getApiKey = () => localStorage.getItem('tw_key') || '';
export const setApiKey = (k) => (k ? localStorage.setItem('tw_key', k) : localStorage.removeItem('tw_key'));

/** Loads server config, completes a pending OIDC redirect, and returns the signed-in user (or null). */
export async function init() {
  try { cfg = await (await fetch('/api/config')).json(); } catch { cfg = { auth: 'open' }; }
  if (cfg.auth === 'oidc') await finishLogin();
  try { return await api('/api/me'); } catch (e) { if (e.status === 401) return null; throw e; }
}

export class ApiError extends Error {
  constructor(msg, status) { super(msg); this.status = status; }
}

/** JSON API call. `body` objects are JSON-encoded; FormData is sent as-is. */
export async function api(path, { method = 'GET', body } = {}) {
  const headers = {};
  const bearer = cfg.auth === 'oidc' ? await accessToken() : '';
  if (bearer) headers.Authorization = 'Bearer ' + bearer;
  else if (getApiKey()) headers['X-API-Key'] = getApiKey();
  let payload = body;
  if (body !== undefined && !(body instanceof FormData)) payload = JSON.stringify(body);
  const r = await fetch(path, { method, headers, body: payload });
  const text = await r.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { /* non-JSON */ }
  if (!r.ok) throw new ApiError((data && data.error) || r.statusText || String(r.status), r.status);
  return data;
}

export const qs = (o) => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== undefined && v !== '' && v !== null)).toString();
