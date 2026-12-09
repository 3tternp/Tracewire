import React, { useEffect, useMemo, useState } from 'react';
import { api } from '../auth.js';
import { Card, Dim, Err, Page, fmtTime, useAsync, useInterval } from '../ui.jsx';

const NAMES = ['time', 'level', 'host', 'msg', 'user', 'src_ip', 'dest_ip', 'src_port', 'dest_port', 'process', 'pid', 'action', 'status'];
const SAMPLE = '1772366400|WARN|DMZ-3|jdoe|203.0.113.9|login rejected: bad token';
const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);

export default function Parsers({ user }) {
  const canWrite = user.role === 'admin' || user.role === 'analyst';
  const [samples, setSamples] = useState(SAMPLE + '\n1772366461|ERROR|DMZ-3|svc_backup|198.51.100.7|disk quota exceeded\n1772366500|INFO|DMZ-4|asmith|192.0.2.15|session opened');
  const [tokens, setTokens] = useState([]);
  const [anchor, setAnchor] = useState(null);
  const [range, setRange] = useState(null); // [from,to]
  const [fname, setFname] = useState('');
  const [sels, setSels] = useState([]);
  const [loose, setLoose] = useState(false);
  const [built, setBuilt] = useState(null);
  const [test, setTest] = useState(null);
  const [name, setName] = useState('');
  const [source, setSource] = useState('');
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const [probe, setProbe] = useState('');
  const [probeOut, setProbeOut] = useState(null);

  const first = useMemo(() => samples.split('\n').map((l) => l.trim()).find(Boolean) || '', [samples]);
  const list = useAsync(() => api('/api/parsers'), []);
  const live = useAsync(() => api('/api/live'), []);
  useInterval(() => { live.reload(); }, 5000);

  useEffect(() => {
    const t = setTimeout(() => {
      if (!first) { setTokens([]); return; }
      api('/api/parsers/tokenize', { method: 'POST', body: { sample: first } })
        .then((r) => { setTokens(r.tokens || []); setSels([]); setRange(null); setAnchor(null); setErr(''); })
        .catch((e) => setErr(e.message));
    }, 250);
    return () => clearTimeout(t);
  }, [first]);

  // rebuild + preview whenever the selection changes
  useEffect(() => {
    if (!sels.length) { setBuilt(null); setTest(null); return undefined; }
    let dead = false;
    (async () => {
      try {
        const b = await api('/api/parsers/build', { method: 'POST', body: { sample: first, selections: sels, loose } });
        const parser = { id: 'preview', name: 'preview', pattern: b.pattern, time_format: b.time_format };
        const t = await api('/api/parsers/test', { method: 'POST', body: { parser, samples } });
        if (!dead) { setBuilt(b); setTest(t); setErr(''); }
      } catch (e) { if (!dead) { setErr(e.message); setBuilt(null); setTest(null); } }
    })();
    return () => { dead = true; };
  }, [sels, loose, samples, first]);

  const used = (i) => sels.some((s) => i >= s.from && i <= s.to);
  const click = (i, e) => {
    if (used(i)) return;
    if (e.shiftKey && anchor !== null) setRange([Math.min(anchor, i), Math.max(anchor, i)]);
    else { setAnchor(i); setRange([i, i]); setFname(tokens[i].suggest || ''); }
  };
  const addField = () => {
    if (!range || !fname) return;
    setSels([...sels, { from: range[0], to: range[1], name: fname }].sort((a, b) => a.from - b.from));
    setRange(null); setAnchor(null); setFname('');
  };
  const save = async () => {
    setMsg(''); setErr('');
    const id = slug(name);
    if (!id) { setErr('Give the parser a name.'); return; }
    try {
      await api('/api/parsers/' + id, { method: 'PUT', body: { id, name, source, pattern: built.pattern, time_format: built.time_format, sample: first, selections: sels, loose } });
      setMsg(`Saved "${name}" — active now, no restart needed.`);
      list.reload();
    } catch (e) { setErr(e.message); }
  };
  const del = async (id) => { try { await api('/api/parsers/' + id, { method: 'DELETE' }); list.reload(); } catch (e) { setErr(e.message); } };
  const send = async () => {
    try {
      setProbeOut(await api('/api/ingest/raw?channel=builder-test', { method: 'POST', body: probe }));
      list.reload(); live.reload();
    } catch (e) { setErr(e.message); }
  };

  const parsers = list.data?.parsers || [];
  return (
    <Page title="Parser Builder" sub="Onboard an unknown log format without code or a restart: paste samples, mark the fields, check the preview, save. New lines are parsed with it immediately.">
      <Err>{err}</Err>
      {msg && <div className="ok" role="status">{msg}</div>}
      <Card title="1 · Paste sample lines">
        <div className="pad">
          <textarea aria-label="Sample lines" className="mono" rows={5} style={{ width: '100%' }} value={samples} onChange={(e) => setSamples(e.target.value)} />
          <Dim>The first line is used to mark fields; the rest check that the pattern generalises.</Dim>
        </div>
      </Card>
      <Card title="2 · Mark the fields" actions={<label className="row"><input type="checkbox" checked={loose} onChange={(e) => setLoose(e.target.checked)} /> Loose (ignore text after the last field)</label>}>
        <div className="pad">
          <div className="tokens" role="group" aria-label="Tokens">
            {tokens.map((t, i) => {
              const s = sels.find((x) => i >= x.from && i <= x.to);
              const on = range && i >= range[0] && i <= range[1];
              return (
                <button key={i} type="button" className={'tok' + (on ? ' on' : '') + (s ? ' used' : '') + (t.type === 'space' ? ' sp' : '')}
                  title={s ? `field: ${s.name}` : t.type} disabled={!!s && !on} onClick={(e) => click(i, e)}>
                  {t.text.replace(/ /g, '·')}
                  {s && i === s.from && <i>{s.name}</i>}
                </button>
              );
            })}
          </div>
          <Dim>Click a token, shift-click to extend the range, name it, then Add field.</Dim>
          {range && (
            <div className="row" style={{ marginTop: 8 }}>
              <input aria-label="Field name" list="fnames" placeholder="field name" value={fname} onChange={(e) => setFname(e.target.value)} />
              <datalist id="fnames">{NAMES.map((n) => <option key={n} value={n} />)}</datalist>
              <button onClick={addField} disabled={!fname}>Add field</button>
            </div>
          )}
          {sels.length > 0 && (
            <div className="row" style={{ marginTop: 8, flexWrap: 'wrap' }}>
              {sels.map((s) => (
                <span key={s.from} className="tag gold">{s.name}
                  <button type="button" aria-label={`remove ${s.name}`} onClick={() => setSels(sels.filter((x) => x !== s))}>×</button>
                </span>
              ))}
            </div>
          )}
        </div>
      </Card>
      {built && (
        <Card title={`3 · Preview — ${test?.matched ?? 0}/${test?.total ?? 0} lines match`}>
          <div className="pad">
            <p><Dim>Generated regex (RE2, linear-time):</Dim> <code className="mono">{built.pattern}</code>{built.time_format && <> <Dim>· time format</Dim> <code>{built.time_format}</code></>}</p>
            <table className="tbl">
              <thead><tr><th></th><th>Time</th><th>Host</th><th>Level</th><th>Message</th><th>Extracted fields</th></tr></thead>
              <tbody>
                {(test?.results || []).map((r, i) => (
                  <tr key={i} className={r.matched ? '' : 'bad'}>
                    <td>{r.matched ? '✓' : '✗'}</td>
                    <td>{r.matched ? fmtTime(r.time) : ''}</td><td>{r.host}</td><td>{r.level}</td>
                    <td className="mono">{r.matched ? r.msg : r.line}</td>
                    <td className="mono">{r.fields && Object.entries(r.fields).filter(([k]) => k !== 'parser').map(([k, v]) => `${k}=${v}`).join(' ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {canWrite ? (
              <div className="row" style={{ marginTop: 10 }}>
                <input aria-label="Parser name" placeholder="Parser name, e.g. Acme gateway" value={name} onChange={(e) => setName(e.target.value)} />
                <input aria-label="Source" placeholder="source label (optional)" value={source} onChange={(e) => setSource(e.target.value)} />
                <button className="primary" onClick={save} disabled={!name}>Save &amp; activate</button>
              </div>
            ) : <Dim>Analyst or admin role required to save.</Dim>}
          </div>
        </Card>
      )}
      <div className="row" style={{ alignItems: 'flex-start' }}>
        <div className="grow" style={{ minWidth: 380 }}>
          <Card title="Parsers">
            <table className="tbl">
              <thead><tr><th>Name</th><th>Kind</th><th>Hits</th><th></th></tr></thead>
              <tbody>
                {parsers.map((p) => (
                  <tr key={p.id}>
                    <td><b>{p.name}</b> <Dim>{p.id}</Dim></td>
                    <td>{p.builtin ? 'built-in' : 'custom'}</td><td>{p.hits}</td>
                    <td>{!p.builtin && canWrite && <button onClick={() => del(p.id)} aria-label={`delete ${p.id}`}>Delete</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
        </div>
        <div style={{ width: 380 }}>
          <Card title="Live sources" actions={<button onClick={live.reload}>Refresh</button>}>
            <div className="pad">
              {(live.data?.listeners || []).map((l) => <div key={l.name}><b>{l.name}</b> <Dim>{l.proto} {l.addr}</Dim></div>)}
              {!(live.data?.listeners || []).length && <Dim>No UDP/TCP listener enabled (start with <code>-syslog</code> / <code>-syslog-tcp</code>). HTTP <code>POST /api/ingest/raw</code> is always on.</Dim>}
              <table className="tbl" style={{ marginTop: 8 }}>
                <thead><tr><th>Channel</th><th>Lines</th><th>Parsed</th><th>Last</th></tr></thead>
                <tbody>{(live.data?.channels || []).map((c) => <tr key={c.channel}><td>{c.channel}</td><td>{c.lines}</td><td>{c.parsed}</td><td>{fmtTime(c.last)}</td></tr>)}</tbody>
              </table>
            </div>
          </Card>
          <Card title="Send a test line">
            <div className="pad">
              <textarea aria-label="Test line" className="mono" rows={3} style={{ width: '100%' }} placeholder="Paste a raw log line" value={probe} onChange={(e) => setProbe(e.target.value)} />
              <button onClick={send} disabled={!probe.trim()}>Ingest</button>
              {probeOut && <p><Dim>accepted {probeOut.accepted} · parsed by</Dim> <code>{Object.keys(probeOut.via || {}).join(', ')}</code></p>}
            </div>
          </Card>
        </div>
      </div>
    </Page>
  );
}
