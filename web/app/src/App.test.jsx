import { render, screen } from '@testing-library/react';
import { HashRouter } from 'react-router-dom';
import App from './App.jsx';

afterEach(() => { vi.restoreAllMocks(); sessionStorage.clear(); localStorage.clear(); });

const respond = (map) => vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
  const hit = Object.entries(map).find(([k]) => String(url).startsWith(k));
  const [status, body] = hit ? hit[1] : [404, { error: 'not found' }];
  return new Response(JSON.stringify(body), { status });
});

test('oidc mode without a session shows the Keycloak sign-in button', async () => {
  respond({ '/api/config': [200, { auth: 'oidc', issuer: 'http://kc/realms/tracewire', client_id: 'tracewire' }], '/api/me': [401, { error: 'authentication required' }] });
  render(<HashRouter><App /></HashRouter>);
  expect(await screen.findByRole('button', { name: /sign in with keycloak/i })).toBeInTheDocument();
});

test('open mode goes straight to the app with the navigation', async () => {
  respond({
    '/api/config': [200, { auth: 'open' }], '/api/me': [200, { name: 'anonymous', role: 'admin' }],
    '/api/search': [200, { events: [] }], '/api/explore': [200, { buckets: [] }],
  });
  render(<HashRouter><App /></HashRouter>);
  expect(await screen.findByRole('link', { name: 'Rules & Correlation' })).toBeInTheDocument();
  expect(screen.getByRole('link', { name: /teams, keys, audit/i })).toBeInTheDocument(); // admin only
});

test('a viewer does not see the admin link', async () => {
  respond({ '/api/config': [200, { auth: 'open' }], '/api/me': [200, { name: 'vera', role: 'viewer' }], '/api/search': [200, { events: [] }], '/api/explore': [200, { buckets: [] }] });
  render(<HashRouter><App /></HashRouter>);
  expect(await screen.findByRole('link', { name: 'KQL' })).toBeInTheDocument();
  expect(screen.queryByRole('link', { name: /teams, keys, audit/i })).not.toBeInTheDocument();
});

test('key mode asks for an API key', async () => {
  respond({ '/api/config': [200, { auth: 'key' }], '/api/me': [401, { error: 'authentication required' }] });
  render(<HashRouter><App /></HashRouter>);
  expect(await screen.findByLabelText('API key')).toBeInTheDocument();
});
