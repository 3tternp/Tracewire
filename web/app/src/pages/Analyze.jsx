import React, { useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { api, qs } from '../auth.js';
import { Card, Dim, Err, Page, Sev, fmtNum, fmtTime } from '../ui.jsx';
import Widget from '../Widget.jsx';

const rows = (list, key = 'name') => ({ columns: [key, 'count'], rows: (list || []).map((r) => ({ [key]: String(r.name), count: String(r.count) })) });
const Tile = ({ label, value, tone }) => (
  <div className="card tile"><div className="dim">{label}</div><div className={'stat-big ' + (tone || '')}>{value}</div></div>
);

function Ioc({ x }) {
  const [open, setOpen] = useState(false);
  const listed = x.verdict === 'listed';
  const okApis = (x.apis || []).filter((a) => !a.error);
  const failed = (x.apis || []).filter((a) => a.error);
  return (
    <>
      <tr className="click" onClick={() => setOpen(!open)} aria-expanded={open}>
        <td><span className={'verdict ' + x.verdict}>{listed ? 'LISTED' : 'no match'}</span></td>
        <td>{x.type}</td><td className="mono">{x.value}</td><td>{x.events}</td>
        <td>{listed ? x.feeds.join(', ') : <Dim>not in any loaded feed</Dim>}</td>
        <td><Dim>{okApis.length}/{(x.apis || []).length} lookups answered · {x.pivots} links</Dim></td>
      </tr>
      {open && (
        <tr><td colSpan={6}>
          <div className="pad">
            {okApis.map((a) => <div key={a.source}><b>{a.source}</b> <Dim>HTTP {a.status}</Dim> <code>{a.snippet}</code></div>)}
            {failed.length > 0 && (
              <details><summary className="dim">{failed.length} lookup{failed.length === 1 ? '' : 's'} could not run{okApis.length === 0 ? ' (no network access to these sources?)' : ''}</summary>
                {failed.map((a) => <div key={a.source} className="dim"><b>{a.source}</b>: {a.error}</div>)}
              </details>
            )}
            <div className="row" style={{ marginTop: 6 }}>
              {(x.links || []).map((l) => { const [n, u] = l.split('|'); return <a key={u} href={u} target="_blank" rel="noreferrer noopener">{n}</a>; })}
            </div>
          </div>
        </td></tr>
      )}
    </>
  );
}

export default function Analyze({ user }) {
  const [res, setRes] = useState(null);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [over, setOver] = useState(false);
  const input = useRef();
  const can = user.role !== 'viewer';

  const send = async (files) => {
    if (!files.length || !can) return;
    setBusy(`Analysing ${files.length} file(s): detecting format, parsing, checking OSINT…`); setError(''); setRes(null);
    const fd = new FormData();
    [...files].forEach((f) => fd.append('file', f, f.name));
    try { setRes(await api('/api/analyze?' + qs({ format: 'auto' }), { method: 'POST', body: fd })); } catch (e) { setError(e.message); }
    setBusy('');
  };

  return (
    <Page title="Quick Analyze" sub="Drop an offline log. Tracewire detects its type, parses it, and checks every indicator against OSINT in one step.">
      <Err>{error}</Err>
      <div className={'drop' + (over ? ' over' : '')} onClick={() => input.current.click()}
        onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
        onDrop={(e) => { e.preventDefault(); setOver(false); send(e.dataTransfer.files); }}>
        {can ? 'Drop log files here, or click to choose: syslog, Windows XML / Sysmon, CloudTrail, Suricata, CEF, Zeek, Apache, JSON, CSV, .gz, .zip' : 'Your role may not import files.'}
        <input ref={input} type="file" multiple hidden aria-label="Log files" onChange={(e) => send(e.target.files)} />
      </div>
      {busy && <p className="dim" role="status">{busy}</p>}
      {res && (
        <>
          <div className="tiles">
            <Tile label="Events parsed" value={fmtNum(res.events)} />
            <Tile label="Log types" value={res.files.map((f) => f.format).filter((v, i, a) => a.indexOf(v) === i).join(', ') || '-'} />
            <Tile label="Alerts raised" value={res.alerts.length} tone={res.alerts.length ? 'bad' : ''} />
            <Tile label="Indicators found" value={res.iocs.length} />
            <Tile label="Listed in OSINT" value={res.iocs_flagged} tone={res.iocs_flagged ? 'bad' : ''} />
          </div>

          <Card title="Detected log types">
            <table><thead><tr><th>File</th><th>Detected as</th><th>Lines</th><th>Events</th><th>Skipped</th></tr></thead>
              <tbody>{res.files.map((f) => <tr key={f.file}><td>{f.file}</td><td><span className="pill">{f.format}</span></td><td>{f.lines}</td><td>{f.events}</td><td>{f.skipped}{f.error && <span style={{ color: 'var(--crit)' }}> {f.error}</span>}</td></tr>)}</tbody></table>
          </Card>

          <Card title={`OSINT check · ${res.osint.sources} sources, ${fmtNum(res.osint.feed_indicators)} indicators in local feeds`}>
            {res.iocs.length === 0 ? <p className="dim pad">No public indicators (IPs, domains, hashes, URLs, CVEs) were found in this file.</p> : (
              <div className="tablewrap"><table>
                <thead><tr><th>Verdict</th><th>Type</th><th>Indicator</th><th>Events</th><th>Feeds</th><th>Lookups</th></tr></thead>
                <tbody>{res.iocs.map((x) => <Ioc key={x.type + x.value} x={x} />)}</tbody>
              </table></div>
            )}
            {res.osint.feed_indicators === 0 && <p className="dim pad">No threat feeds are loaded, so only API sources and pivot links can answer. Sync feeds on the Threat Intel page.</p>}
          </Card>

          <div className="grid12">
            <Card className="c6" title="Events over time"><Widget type="timeseries" result={{ columns: ['t', 'n'], rows: res.timeline.map((p) => ({ t: p.t, n: String(p.n) })) }} height={200} /></Card>
            <Card className="c6" title="OCSF classes"><Widget type="pie" result={rows(res.classes)} height={200} /></Card>
            <Card className="c4" title="Top hosts"><Widget type="bar" result={rows(res.hosts)} height={200} /></Card>
            <Card className="c4" title="Top users"><Widget type="bar" result={rows(res.users)} height={200} /></Card>
            <Card className="c4" title="Top source IPs"><Widget type="bar" result={rows(res.ips)} height={200} /></Card>
          </div>

          <Card title={`Alerts from this file (${res.alerts.length})`}>
            {res.alerts.length === 0 ? <p className="dim pad">No detection rule fired.</p> : (
              <table><thead><tr><th>Severity</th><th>Alert</th><th>Time</th><th>Events</th></tr></thead>
                <tbody>{res.alerts.map((a) => <tr key={a.id}><td><Sev v={a.severity} /></td><td>{a.name}</td><td><Dim>{fmtTime(a.time)}</Dim></td><td>{a.count}</td></tr>)}</tbody></table>
            )}
          </Card>

          {res.chains.length > 0 && (
            <Card title="Process chains found" actions={<Link to="/chains" className="nav">Open Attack Chains</Link>}>
              <div className="pad">{res.chains.map((c) => (
                <div key={c.root.key}><b>{c.host}</b> <Dim>{c.nodes} processes</Dim> <span className="mono">{flat(c.root)}</span></div>
              ))}</div>
            </Card>
          )}
          <p className="dim">{fmtNum(res.analysed)} events summarised · {res.from && fmtTime(res.from)} to {res.to && fmtTime(res.to)} · all events are now searchable in the Event Explorer.</p>
        </>
      )}
    </Page>
  );
}

function flat(n) {
  return n.process + (n.children.length ? ' → ' + flat(n.children[0]) + (n.children.length > 1 ? ` (+${n.children.length - 1})` : '') : '');
}
