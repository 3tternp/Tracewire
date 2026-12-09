import React, { useEffect, useRef, useState } from 'react';
import { api, qs } from '../auth.js';
import { Card, Dim, Err, Page, Table } from '../ui.jsx';

const KINDS = [['', 'All kinds'], ['feed', 'Feeds (bulk, matched offline)'], ['api', 'APIs (live lookup)'], ['pivot', 'Pivot links']];

export default function Intel({ user }) {
  const [kind, setKind] = useState('');
  const [q, setQ] = useState('');
  const [data, setData] = useState(null);
  const [sync, setSync] = useState(null);
  const [error, setError] = useState('');
  const [ioc, setIoc] = useState('');
  const [lookup, setLookup] = useState(null);
  const [apis, setApis] = useState(null);
  const timer = useRef();

  const load = () => api('/api/intel/sources?' + qs({ kind, q })).then(setData, (e) => setError(e.message));
  const loadSync = () => api('/api/intel/sync').then((s) => {
    setSync(s);
    if (s.running) { clearTimeout(timer.current); timer.current = setTimeout(() => { loadSync(); load(); }, 3000); }
  }, () => {});
  useEffect(() => { clearTimeout(timer.current); const t = setTimeout(load, 200); return () => clearTimeout(t); }, [kind, q]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { loadSync(); return () => clearTimeout(timer.current); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const startSync = async () => { try { await api('/api/intel/sync', { method: 'POST', body: {} }); loadSync(); } catch (e) { setError(e.message); } };
  const doLookup = async (run) => {
    const v = ioc.trim();
    if (!v) return;
    setError(''); setApis(null);
    try {
      setLookup(await api('/api/intel/lookup?' + qs({ ioc: v })));
      if (run) setApis(await api('/api/intel/lookup/run?' + qs({ ioc: v }), { method: 'POST' }));
    } catch (e) { setError(e.message); setLookup(null); }
  };

  const sum = data?.summary;
  return (
    <Page title="Threat Intel" sub="Open-source feeds, live APIs and pivot links. Feed indicators are matched against every ingested event.">
      <Err>{error}</Err>
      <Card title="Indicator lookup">
        <div className="body">
          <div className="row">
            <input className="grow" aria-label="Indicator" placeholder="IP, domain, URL, hash, email or CVE" value={ioc} onChange={(e) => setIoc(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && doLookup(false)} />
            <button onClick={() => doLookup(false)}>Look up</button>
            <button className="primary" onClick={() => doLookup(true)} disabled={user.role === 'viewer'} title={user.role === 'viewer' ? 'Analyst role needed to call external APIs' : ''}>Run API lookups</button>
          </div>
          {lookup && (
            <div style={{ marginTop: 10 }}>
              <p><b>{lookup.normalized}</b> <Dim>({lookup.type})</Dim>{' '}
                {lookup.hits?.length ? lookup.hits.map((h) => <span key={h} className="pill hit">{h}</span>) : <Dim>not listed in any synced feed</Dim>}</p>
              <p>{(lookup.pivots || []).map((p) => <a key={p.url} className="pill" href={p.url} target="_blank" rel="noopener noreferrer">{p.name}</a>)}</p>
            </div>
          )}
          {apis && <Table rows={apis} empty="No API sources are ready for this indicator." columns={[
            { key: 'name', label: 'API' },
            { key: 'status', label: 'Status', render: (r) => `${r.status || ''} ${r.error || ''}` },
            { key: 'body', label: 'Response', render: (r) => <code>{JSON.stringify(r.body).slice(0, 300)}</code> },
          ]} />}
        </div>
      </Card>
      <Card title="Catalogue" actions={
        <>
          <Dim>{sync?.running ? 'Syncing…' : sync?.finished_at && !sync.finished_at.startsWith('0001') ? `Last sync: ${sync.ok} ok, ${sync.failed} failed, ${sync.indicators} indicators` : `${sync?.indicators ?? 0} indicators loaded`}</Dim>
          <button onClick={startSync} disabled={user.role !== 'admin' || sync?.running} title={user.role !== 'admin' ? 'Admin role needed' : ''}>Sync feeds</button>
        </>
      }>
        <div className="body">
          {sum && <p><b style={{ fontSize: 22, color: 'var(--acc)' }}>{sum.total}</b> sources {Object.entries(sum.by_kind || {}).map(([k, v]) => <span key={k} className="pill">{v} {k}</span>)}</p>}
          <div className="row">
            <select aria-label="Kind" value={kind} onChange={(e) => setKind(e.target.value)}>{KINDS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
            <input aria-label="Filter sources" placeholder="Filter sources…" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
        </div>
        <Table rows={data?.sources || []} empty="No sources match." columns={[
          { key: 'kind', label: 'Kind' },
          { key: 'name', label: 'Source', render: (s) => (
            <>
              <a href={String(s.url).split('{')[0]} target="_blank" rel="noopener noreferrer">{s.name}</a>
              {s.auth && <Dim> [key: {s.auth.env}{s.ready ? ' ✓' : ''}]</Dim>}
            </>
          ) },
          { key: 'category', label: 'Category' },
          { key: 'iocs', label: 'IOCs', render: (s) => (s.iocs || []).join(', ') },
          { key: 'loaded', label: 'Loaded', render: (s) => (s.kind === 'feed' ? s.loaded : '') },
        ]} />
      </Card>
    </Page>
  );
}
