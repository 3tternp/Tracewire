import React, { Suspense, lazy, useEffect, useState } from 'react';
import { NavLink, Navigate, Route, Routes } from 'react-router-dom';
import { Icon, Logo } from './icons.jsx';
import { getApiKey, getConfig, init, login, logout, setApiKey } from './auth.js';
const Explorer = lazy(() => import('./pages/Explorer.jsx'));
const Kql = lazy(() => import('./pages/Kql.jsx'));
const Analyze = lazy(() => import('./pages/Analyze.jsx'));
const Chains = lazy(() => import('./pages/Chains.jsx'));
const Alerts = lazy(() => import('./pages/Alerts.jsx'));
const Rules = lazy(() => import('./pages/Rules.jsx'));
const dash = (name) => lazy(() => import('./pages/Dashboards.jsx').then((m) => ({ default: m[name] })));
const DashboardGallery = dash('DashboardGallery');
const DashboardView = dash('DashboardView');
const DashboardEdit = dash('DashboardEdit');
const Parsers = lazy(() => import('./pages/Parsers.jsx'));
const Ocsf = lazy(() => import('./pages/Ocsf.jsx'));
const Intel = lazy(() => import('./pages/Intel.jsx'));
const Import = lazy(() => import('./pages/Import.jsx'));
const Admin = lazy(() => import('./pages/Admin.jsx'));

const ICONS = { '/analyze': 'analyze', '/explorer': 'explorer', '/kql': 'kql', '/alerts': 'alerts', '/chains': 'chains', '/rules': 'rules', '/dashboards': 'dashboards', '/import': 'import', '/parsers': 'parsers', '/ocsf': 'ocsf', '/intel': 'intel' };

const NAV = [
  ['Investigate', [['/analyze', 'Quick Analyze'], ['/explorer', 'Event Explorer'], ['/kql', 'KQL'], ['/alerts', 'Alerts'], ['/chains', 'Attack Chains']]],
  ['Detect', [['/rules', 'Rules & Correlation'], ['/dashboards', 'Dashboards']]],
  ['Data', [['/import', 'Import & Shares'], ['/parsers', 'Parser Builder'], ['/ocsf', 'OCSF Parser'], ['/intel', 'Threat Intel']]],
];

function Shell({ user }) {
  const cfg = getConfig();
  const [key, setKey] = useState(getApiKey());
  return (
    <div className="shell">
      <nav className="side" aria-label="Main">
        <div className="brand"><Logo />TRACE<b>WIRE</b></div>
        {NAV.map(([group, items]) => (
          <React.Fragment key={group}>
            <div className="sect">{group}</div>
            {items.map(([to, label]) => <NavLink key={to} to={to} className="nav"><Icon name={ICONS[to]} />{label}</NavLink>)}
          </React.Fragment>
        ))}
        {user.role === 'admin' && (
          <>
            <div className="sect">Admin</div>
            <NavLink to="/admin" className="nav"><Icon name="admin" />Teams, keys, audit</NavLink>
          </>
        )}
      </nav>
      <div className="main">
        <header className="top">
          {cfg.auth === 'key' && (
            <input type="password" placeholder="API key" value={key} aria-label="API key"
              onChange={(e) => { setKey(e.target.value); setApiKey(e.target.value); }} />
          )}
          <span className="dim">{user.name} · <b>{user.role}</b></span>
          {cfg.auth !== 'open' && <button onClick={logout}>Sign out</button>}
        </header>
        <main className="content">
          <Suspense fallback={<p className="dim">Loading…</p>}>
          <Routes>
            <Route path="/analyze" element={<Analyze user={user} />} />
            <Route path="/explorer" element={<Explorer user={user} />} />
            <Route path="/kql" element={<Kql user={user} />} />
            <Route path="/chains" element={<Chains user={user} />} />
            <Route path="/alerts" element={<Alerts user={user} />} />
            <Route path="/rules" element={<Rules user={user} />} />
            <Route path="/dashboards" element={<DashboardGallery user={user} />} />
            <Route path="/dashboards/new" element={<DashboardEdit user={user} />} />
            <Route path="/dashboards/:id" element={<DashboardView user={user} />} />
            <Route path="/dashboards/:id/edit" element={<DashboardEdit user={user} />} />
            <Route path="/import" element={<Import user={user} />} />
            <Route path="/parsers" element={<Parsers user={user} />} />
            <Route path="/ocsf" element={<Ocsf />} />
            <Route path="/intel" element={<Intel user={user} />} />
            <Route path="/admin" element={user.role === 'admin' ? <Admin /> : <Navigate to="/explorer" replace />} />
            <Route path="*" element={<Navigate to="/explorer" replace />} />
          </Routes>
          </Suspense>
        </main>
      </div>
    </div>
  );
}

export function SignIn({ cfg, error, onKey }) {
  return (
    <div className="login">
      <div className="brand" style={{ fontSize: 22 }}>TRACE<b>WIRE</b></div>
      <div className="card">
        {error && <div className="err" role="alert">{error}</div>}
        {cfg.auth === 'oidc' ? (
          <>
            <p className="dim">Sign in with your organisation account.</p>
            <p><button className="primary" onClick={login}>Sign in with Keycloak</button></p>
          </>
        ) : (
          <>
            <p className="dim">Enter an API key to continue.</p>
            <p><input type="password" placeholder="API key" aria-label="API key" defaultValue={getApiKey()}
              onChange={(e) => setApiKey(e.target.value)} /></p>
            <p><button className="primary" onClick={onKey}>Continue</button></p>
          </>
        )}
      </div>
    </div>
  );
}

export default function App() {
  const [state, setState] = useState({ loading: true, user: null, error: '' });
  const start = () => init().then(
    (user) => setState({ loading: false, user, error: '' }),
    (e) => setState({ loading: false, user: null, error: e.message }),
  );
  useEffect(() => { start(); }, []);
  if (state.loading) return <div className="login dim">Loading…</div>;
  if (!state.user) return <SignIn cfg={getConfig()} error={state.error} onKey={() => { setState({ loading: true, user: null, error: '' }); start(); }} />;
  return <Shell user={state.user} />;
}
