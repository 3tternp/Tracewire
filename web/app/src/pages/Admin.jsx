import React, { useState } from 'react';
import { api } from '../auth.js';
import { Card, Dim, Err, Page, Table, Tabs, fmtTime, useAsync } from '../ui.jsx';

function Teams() {
  const teams = useAsync(() => api('/api/teams'), []);
  const users = useAsync(() => api('/api/users'), []);
  const [form, setForm] = useState({ name: '', description: '' });
  const [err, setErr] = useState('');
  const act = async (fn) => { setErr(''); try { await fn(); teams.reload(); users.reload(); } catch (e) { setErr(e.message); } };
  const byId = Object.fromEntries((teams.data || []).map((t) => [t.id, t.name]));
  return (
    <>
      <Err>{err || teams.error}</Err>
      <Card title="Teams">
        <div className="body row">
          <input aria-label="Team name" placeholder="Team name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
          <input aria-label="Team description" className="grow" placeholder="Description (optional)" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
          <button className="primary" disabled={!form.name.trim()} onClick={() => act(async () => { await api('/api/teams', { method: 'POST', body: form }); setForm({ name: '', description: '' }); })}>Create team</button>
        </div>
        <Table rows={teams.data || []} empty="No teams yet." columns={[
          { key: 'name', label: 'Name' }, { key: 'description', label: 'Description' }, { key: 'members', label: 'Members' },
          { key: 'x', label: '', render: (t) => <button className="small danger" aria-label={`Delete team ${t.name}`} onClick={() => act(() => api('/api/teams/' + t.id, { method: 'DELETE' }))}>Delete</button> },
        ]} />
      </Card>
      <Card title="Users">
        <p className="dim pad">People appear here after their first sign-in. Identity, passwords and roles are managed in Keycloak; teams are assigned here.</p>
        <Table rows={users.data || []} empty={users.error || 'No users have signed in yet.'} columns={[
          { key: 'username', label: 'User' }, { key: 'email', label: 'Email' },
          { key: 'roles', label: 'Keycloak roles', render: (u) => (u.roles || []).filter((r) => r.startsWith('tracewire-')).join(', ') },
          { key: 'last_seen', label: 'Last seen', render: (u) => <Dim>{fmtTime(u.last_seen)}</Dim> },
          { key: 'team', label: 'Team', render: (u) => (
            <select aria-label={`Team of ${u.username}`} value={u.team_id || ''} onChange={(e) => act(() => api(`/api/users/${encodeURIComponent(u.sub)}/team`, { method: 'PUT', body: { team_id: e.target.value } }))}>
              <option value="">(none)</option>
              {Object.entries(byId).map(([id, n]) => <option key={id} value={id}>{n}</option>)}
            </select>
          ) },
        ]} />
      </Card>
    </>
  );
}

function Keys() {
  const keys = useAsync(() => api('/api/keys'), []);
  const [form, setForm] = useState({ name: '', role: 'ingest' });
  const [secret, setSecret] = useState(null);
  const [err, setErr] = useState('');
  const create = async () => {
    setErr('');
    try { const r = await api('/api/keys', { method: 'POST', body: form }); setSecret(r.secret); setForm({ ...form, name: '' }); keys.reload(); } catch (e) { setErr(e.message); }
  };
  return (
    <>
      <Err>{err || keys.error}</Err>
      {secret && (
        <Card title="New API key: copy it now, it is not shown again">
          <div className="body"><pre aria-label="New API key">{secret}</pre><button onClick={() => setSecret(null)} style={{ marginTop: 8 }}>I have saved it</button></div>
        </Card>
      )}
      <Card title="API keys (machines and collectors)">
        <div className="body row">
          <input aria-label="Key name" placeholder="Name, e.g. fw-collector" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
          <select aria-label="Key role" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>{['ingest', 'viewer', 'analyst', 'admin'].map((r) => <option key={r}>{r}</option>)}</select>
          <button className="primary" disabled={!form.name.trim()} onClick={create}>Create key</button>
        </div>
        <Table rows={keys.data || []} empty="No keys." columns={[
          { key: 'name', label: 'Name' }, { key: 'role', label: 'Role' }, { key: 'prefix', label: 'Prefix', render: (k) => <code>{k.prefix}…</code> },
          { key: 'created_by', label: 'Created by' }, { key: 'created_at', label: 'Created', render: (k) => <Dim>{fmtTime(k.created_at)}</Dim> },
          { key: 'revoked', label: '', render: (k) => (k.revoked ? <Dim>revoked</Dim> : (
            <button className="small danger" aria-label={`Revoke ${k.name}`} onClick={async () => { await api('/api/keys/' + k.id, { method: 'DELETE' }).catch((e) => setErr(e.message)); keys.reload(); }}>Revoke</button>
          )) },
        ]} />
      </Card>
    </>
  );
}

function Audit() {
  const a = useAsync(() => api('/api/audit?limit=300'), []);
  return (
    <Card title="Audit log" actions={<button className="small" onClick={a.reload}>Refresh</button>}>
      <Err>{a.error}</Err>
      <Table rows={a.data || []} empty="No entries." columns={[
        { key: 'time', label: 'When', render: (r) => <Dim>{fmtTime(r.time)}</Dim> }, { key: 'actor', label: 'Actor' },
        { key: 'action', label: 'Action' }, { key: 'target', label: 'Target' }, { key: 'detail', label: 'Detail' }, { key: 'ip', label: 'IP' },
      ]} />
    </Card>
  );
}

export default function Admin() {
  const [tab, setTab] = useState('teams');
  return (
    <Page title="Administration" sub="Teams, machine API keys and the audit trail. Sign-in and roles live in Keycloak.">
      <Tabs value={tab} onChange={setTab} tabs={[['teams', 'Teams & users'], ['keys', 'API keys'], ['audit', 'Audit log']]} />
      {tab === 'teams' && <Teams />}
      {tab === 'keys' && <Keys />}
      {tab === 'audit' && <Audit />}
    </Page>
  );
}
