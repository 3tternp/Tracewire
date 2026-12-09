import React, { useRef, useState } from 'react';
import { api, qs } from '../auth.js';
import { Card, Dim, Err, Page, Table, fmtTime, useAsync, useInterval } from '../ui.jsx';

export default function Import({ user }) {
  const formats = useAsync(() => api('/api/import/formats'), []);
  const watch = useAsync(() => api('/api/watch'), []);
  const journal = useAsync(() => api('/api/journal'), []);
  useInterval(() => { watch.reload(); journal.reload(); }, 10000);
  const [opts, setOpts] = useState({ format: 'auto', source: '', host: '', year: '', detect: true });
  const [res, setRes] = useState(null);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [over, setOver] = useState(false);
  const input = useRef();
  const canImport = user.role !== 'viewer';

  const send = async (files) => {
    if (!files.length || !canImport) return;
    setBusy(`Importing ${files.length} file(s)…`); setError(''); setRes(null);
    const fd = new FormData();
    [...files].forEach((f) => fd.append('file', f, f.name));
    try { setRes(await api('/api/import?' + qs(opts), { method: 'POST', body: fd })); journal.reload(); } catch (e) { setError(e.message); }
    setBusy('');
  };

  const set = (k) => (e) => setOpts({ ...opts, [k]: e.target.value });
  return (
    <Page title="Import & Shares" sub="Upload offline logs, or watch an SMB share or folder: each file is ingested, enriched, checked by the rules, then removed once safely stored.">
      <Err>{error || watch.error}</Err>
      <Card title="Offline import">
        <div className="body">
          <div className="row" style={{ marginBottom: 10 }}>
            <select aria-label="Format" value={opts.format} onChange={set('format')}>{(formats.data || ['auto']).map((f) => <option key={f}>{f}</option>)}</select>
            <input aria-label="Source label" placeholder="Source label (optional)" value={opts.source} onChange={set('source')} />
            <input aria-label="Default host" placeholder="Default host (optional)" value={opts.host} onChange={set('host')} />
            <input aria-label="Year" placeholder="Year (syslog)" style={{ width: 110 }} value={opts.year} onChange={set('year')} />
            <label className="row dim"><input type="checkbox" checked={opts.detect} onChange={(e) => setOpts({ ...opts, detect: e.target.checked })} /> Run detection rules</label>
          </div>
          <div className={'drop' + (over ? ' over' : '')} onClick={() => input.current.click()}
            onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
            onDrop={(e) => { e.preventDefault(); setOver(false); send(e.dataTransfer.files); }}>
            {canImport ? 'Drop log files here, or click to choose (.log .json .csv .xml .gz .zip …)' : 'Your role may not import files.'}
            <input ref={input} type="file" multiple hidden aria-label="Log files" onChange={(e) => send(e.target.files)} />
          </div>
          {busy && <p className="dim">{busy}</p>}
          {res && (
            <>
              <p><b>{res.events}</b> events imported · {res.alerts_total} alerts raised</p>
              <Table rows={res.files} columns={[
                { key: 'file', label: 'File' }, { key: 'format', label: 'Format' }, { key: 'lines', label: 'Lines' },
                { key: 'events', label: 'Events' }, { key: 'skipped', label: 'Skipped' },
                { key: 'error', label: 'Error', render: (f) => <span style={{ color: 'var(--crit)' }}>{f.error}</span> },
              ]} />
            </>
          )}
        </div>
      </Card>
      <Card title="Share watchers">
        {(watch.data || []).length === 0 ? <p className="dim pad">No share or folder is being watched. Start the server with <code>-smb smb://user@host/share</code> or <code>-watch DIR</code>.</p> : (
          <Table rows={watch.data} columns={[
            { key: 'target', label: 'Target', render: (w) => <span className="pill">{w.target || 'connecting…'}</span> },
            { key: 'ingested', label: 'Ingested' }, { key: 'events', label: 'Events' },
            { key: 'deleted', label: 'Removed' }, { key: 'failed', label: 'Failed' }, { key: 'waiting', label: 'Waiting' },
            { key: 'mode', label: 'Mode', render: (w) => (w.delete_after_ingest ? 'delete after ingest' : 'keep files') },
            { key: 'last', label: 'Last scan', render: (w) => <Dim>{fmtTime(w.last_scan)}{w.last_error ? ` · ${w.last_error}` : ''}</Dim> },
          ]} />
        )}
      </Card>
      <Card title="Ingest journal (files taken from shares)">
        <Table rows={journal.data || []} empty={journal.error || 'No files ingested from shares yet.'} columns={[
          { key: 'time', label: 'When', render: (j) => <Dim>{fmtTime(j.time)}</Dim> }, { key: 'file', label: 'File' },
          { key: 'events', label: 'Events' }, { key: 'size', label: 'Bytes' },
          { key: 'deleted', label: 'Removed', render: (j) => (j.deleted ? 'yes' : 'no') },
          { key: 'sha256', label: 'SHA-256', render: (j) => <code>{String(j.sha256).slice(0, 12)}…</code> },
        ]} />
      </Card>
    </Page>
  );
}
