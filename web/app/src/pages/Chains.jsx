import React, { useState } from 'react';
import { api } from '../auth.js';
import { Card, Dim, Err, Page, RANGES, Sev, fmtTime, useAsync } from '../ui.jsx';

const COLOR = { critical: '#f87171', high: '#fb923c', medium: '#fbbf24', low: '#60a5fa', info: '#94a3b8' };

function Node({ node, depth, sel, onSel, root }) {
  const sev = String(node.severity || '').toLowerCase();
  const leafHot = node.children.length === 0 && (sev === 'critical' || sev === 'high');
  return (
    <div style={{ paddingLeft: depth ? 24 : 0 }}>
      <button
        type="button"
        className={'chain-node' + (sel === node.key ? ' on' : '')}
        style={{ borderLeftColor: COLOR[sev] || '#475569' }}
        onClick={() => onSel(node)}
        aria-label={`process ${node.process} pid ${node.pid}`}
      >
        <b className="mono">{node.process}</b>
        <Dim>pid {node.pid}</Dim>
        {node.severity && <Sev v={node.severity} />}
        {node.alerts?.map((a) => <span key={a} className="sev high">{a}</span>)}
        {root && <span className="tag gold">entry point</span>}
        {leafHot && <span className="tag red">end of chain</span>}
      </button>
      {node.children.map((c) => <Node key={c.key} node={c} depth={1} sel={sel} onSel={onSel} />)}
    </div>
  );
}

export default function Chains() {
  const [since, setSince] = useState('1440');
  const [alerted, setAlerted] = useState(true);
  const [q, setQ] = useState('');
  const [sel, setSel] = useState(null);
  const { data, error, loading, reload } = useAsync(
    () => api(`/api/chains?since_min=${since}&alerted=${alerted ? 1 : 0}&q=${encodeURIComponent(q)}`),
    [since, alerted, q],
  );
  const chains = data?.chains || [];
  return (
    <Page
      title="Attack Chains"
      sub="Process execution chains rebuilt from pid/ppid fields, with alerts pinned to the process that triggered them."
      actions={<button onClick={reload}>Refresh</button>}
    >
      <div className="row">
        <select aria-label="Time range" value={since} onChange={(e) => setSince(e.target.value)}>
          {RANGES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <label className="row"><input type="checkbox" checked={alerted} onChange={(e) => setAlerted(e.target.checked)} /> Only chains with alerts</label>
        <input aria-label="Filter" className="grow" placeholder="Optional hunt filter, e.g. host=WS-014" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      <Err>{error}</Err>
      <div className="row" style={{ alignItems: 'flex-start' }}>
        <div className="grow" style={{ minWidth: 420 }}>
          {loading && !data && <Dim>Loading…</Dim>}
          {data && chains.length === 0 && <Card title="No chains"><div className="pad"><Dim>No process events with pid/ppid{alerted ? ' and alerts' : ''} in this range. Send events carrying <code>pid</code>, <code>ppid</code>, <code>process</code> fields.</Dim></div></Card>}
          {chains.map((t) => (
            <Card key={t.root.key} title={`${t.host} — ${t.nodes} process${t.nodes === 1 ? '' : 'es'}, ${t.alerts} alert${t.alerts === 1 ? '' : 's'}`} actions={t.severity ? <Sev v={t.severity} /> : null}>
              <div className="pad"><Node node={t.root} depth={0} sel={sel?.key} onSel={setSel} root /></div>
            </Card>
          ))}
        </div>
        <div style={{ width: 340 }}>
          <Card title="Process detail">
            <div className="pad">
              {!sel ? <Dim>Select a process.</Dim> : (
                <dl className="kv">
                  <dt>Process</dt><dd className="mono">{sel.process}</dd>
                  <dt>Command</dt><dd className="mono">{sel.cmd || '-'}</dd>
                  <dt>PID / PPID</dt><dd>{sel.pid} / {sel.ppid || '-'}</dd>
                  <dt>User</dt><dd>{sel.user || '-'}</dd>
                  <dt>Host</dt><dd>{sel.host}</dd>
                  <dt>First seen</dt><dd>{fmtTime(sel.time)}</dd>
                  <dt>Events</dt><dd>{sel.events}</dd>
                  <dt>Alerts</dt><dd>{sel.alerts?.join(', ') || '-'}</dd>
                </dl>
              )}
            </div>
          </Card>
        </div>
      </div>
    </Page>
  );
}
