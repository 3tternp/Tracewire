import React, { useEffect, useState } from 'react';
import { api } from '../auth.js';
import Widget, { ResultTable } from '../Widget.jsx';
import { isChartable } from '../chartData.js';
import { Card, Dim, Err, Page, Table } from '../ui.jsx';

export default function Kql({ user }) {
  const [query, setQuery] = useState('events\n| where time > ago(1h)\n| summarize count() by host\n| order by count_ desc');
  const [result, setResult] = useState(null);
  const [view, setView] = useState('table');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState([]);
  const [samples, setSamples] = useState([]);
  const [save, setSave] = useState(null);
  const canWrite = user.role !== 'viewer';

  const loadSaved = () => api('/api/kql/queries').then(setSaved).catch(() => setSaved([]));
  useEffect(() => { loadSaved(); api('/api/kql/samples').then(setSamples).catch(() => {}); }, []);

  const run = async () => {
    setBusy(true); setError('');
    try {
      const r = await api('/api/kql/run', { method: 'POST', body: { query } });
      setResult(r);
      setView(isChartable(r) ? 'bar' : 'table');
    } catch (e) { setError(e.message); setResult(null); }
    setBusy(false);
  };

  const doSave = async () => {
    try {
      await api('/api/kql/queries', { method: 'POST', body: { name: save.name, category: save.category, shared: save.shared, query } });
      setSave(null);
      loadSaved();
    } catch (e) { setError(e.message); }
  };

  return (
    <Page title="KQL" sub="Kusto-style queries: where, project, order by, take, top, summarize, count, distinct.">
      <div className="row" style={{ alignItems: 'flex-start' }}>
        <div className="grow" style={{ minWidth: 320 }}>
          <Card title="Query" actions={
            <>
              <select aria-label="Samples" value="" onChange={(e) => e.target.value && setQuery(samples[e.target.value].query)}>
                <option value="">Samples…</option>
                {samples.map((s, i) => <option key={s.name} value={i}>{s.category}: {s.name}</option>)}
              </select>
              {canWrite && <button onClick={() => setSave({ name: '', category: '', shared: false })}>Save</button>}
              <button className="primary" disabled={busy} onClick={run}>{busy ? 'Running…' : 'Run (Ctrl+Enter)'}</button>
            </>
          }>
            <div className="pad">
              <textarea className="editor" aria-label="KQL query" spellCheck="false" value={query} onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } }} />
              {save && (
                <div className="row" style={{ marginTop: 8 }}>
                  <input placeholder="Name" aria-label="Query name" value={save.name} onChange={(e) => setSave({ ...save, name: e.target.value })} />
                  <input placeholder="Category" aria-label="Category" value={save.category} onChange={(e) => setSave({ ...save, category: e.target.value })} />
                  <label className="row dim"><input type="checkbox" checked={save.shared} onChange={(e) => setSave({ ...save, shared: e.target.checked })} /> Share</label>
                  <button className="primary" onClick={doSave} disabled={!save.name.trim()}>Save query</button>
                  <button onClick={() => setSave(null)}>Cancel</button>
                </div>
              )}
            </div>
          </Card>
          <Err>{error}</Err>
          {result && (
            <Card title={`${result.total} row${result.total === 1 ? '' : 's'}`} actions={
              <>
                <Dim>{result.execution_ms} ms</Dim>
                {isChartable(result) && ['table', 'bar', 'pie', 'timeseries'].map((v) => (
                  <button key={v} className={'small ' + (view === v ? 'primary' : '')} onClick={() => setView(v)}>{v}</button>
                ))}
              </>
            }>
              {result.truncated && <p className="dim pad">Showing the newest part of a larger result; add filters or a summarize to narrow it.</p>}
              {view === 'table' || !isChartable(result) ? <ResultTable result={result} max={500} /> : <Widget type={view} result={result} height={300} />}
            </Card>
          )}
        </div>
        <div style={{ width: 300 }}>
          <Card title="Saved queries">
            <Table rows={saved} empty="No saved queries." columns={[
              { key: 'name', label: 'Name', render: (r) => <a href="#/kql" onClick={(e) => { e.preventDefault(); setQuery(r.query); }}>{r.name}</a> },
              { key: 'owner', label: 'Owner', render: (r) => <Dim>{r.mine ? 'you' : r.owner}{r.shared ? ' · shared' : ''}</Dim> },
              { key: 'x', label: '', render: (r) => (r.mine || user.role === 'admin') && (
                <button className="small danger" aria-label={`Delete ${r.name}`} onClick={async () => { await api('/api/kql/queries/' + r.id, { method: 'DELETE' }).catch((e) => setError(e.message)); loadSaved(); }}>×</button>
              ) },
            ]} />
          </Card>
        </div>
      </div>
    </Page>
  );
}
