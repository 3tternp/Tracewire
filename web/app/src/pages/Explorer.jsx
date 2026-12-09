import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api, qs } from '../auth.js';
import { Card, Err, Page, RANGES, Sev, fmtTime, useInterval } from '../ui.jsx';

const BASE_FACETS = ['host', 'source', 'level'];
const needsQuote = (v) => /[\s"]/.test(v) || v === '';

export function addFilter(q, field, value, negate = false) {
  const term = `${field}${negate ? '!=' : '='}${needsQuote(value) ? `"${value.replace(/"/g, '')}"` : value}`;
  return q.trim() ? `${q.trim()} AND ${term}` : term;
}

function EventRow({ e, open, onToggle, onOcsf }) {
  return (
    <>
      <tr className="click" onClick={onToggle}>
        <td className="dim">{fmtTime(e.time)}</td><td>{e.host}</td><td>{e.source}</td><td><Sev v={e.level} /></td><td>{e.msg}</td>
      </tr>
      {open && (
        <tr><td colSpan={5}>
          <div className="row" style={{ marginBottom: 6 }}><button className="small" onClick={() => onOcsf(e)}>View as OCSF</button></div>
          <pre>{JSON.stringify(e.fields || {}, null, 2)}</pre>
        </td></tr>
      )}
    </>
  );
}

export default function Explorer() {
  const [q, setQ] = useState('');
  const [active, setActive] = useState('');
  const [since, setSince] = useState('60');
  const [events, setEvents] = useState([]);
  const [hist, setHist] = useState([]);
  const [facets, setFacets] = useState({});
  const [fields, setFields] = useState([]);
  const [extra, setExtra] = useState([]);
  const [open, setOpen] = useState(null);
  const [ocsf, setOcsf] = useState(null);
  const [error, setError] = useState('');
  const [live, setLive] = useState(false);

  const run = useCallback(async (query = active, range = since, more = extra) => {
    setError('');
    try {
      const p = { q: query, since_min: range };
      const [s, h, f, fl] = await Promise.all([
        api('/api/search?' + qs({ ...p, limit: 200 })),
        api('/api/explore/histogram?' + qs(p)),
        api('/api/explore/facets?' + qs({ ...p, fields: [...BASE_FACETS, ...more].join(','), n: 8 })),
        api('/api/explore/fields?' + qs(p)),
      ]);
      setEvents(s.events || []);
      setHist((h.buckets || []).map((b) => ({ t: b.t, n: b.n, label: new Date(b.t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) })));
      setFacets(f);
      setFields(fl || []);
    } catch (e) { setError(e.message); }
  }, [active, since, extra]);

  useEffect(() => { run(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  useInterval(() => live && run(), live ? 5000 : 0);

  const submit = (query = q, range = since, more = extra) => { setActive(query); setQ(query); run(query, range, more); };
  const total = useMemo(() => hist.reduce((a, b) => a + b.n, 0), [hist]);
  const pickable = fields.map((f) => f.name).filter((n) => !extra.includes(n)).slice(0, 60);

  const showOcsf = async (e) => {
    try { setOcsf((await api('/api/ocsf/parse', { method: 'POST', body: { events: [e] } })).events[0]); }
    catch (err) { setError(err.message); }
  };

  return (
    <Page title="Event Explorer" sub="Search, slice and pivot through events. Click a value on the left to filter.">
      <Card>
        <div className="row pad">
          <input className="grow" aria-label="Query" placeholder='host=web-1 AND level!=info AND msg~"failed login"' value={q}
            onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && submit()} />
          <select aria-label="Time range" value={since} onChange={(e) => { setSince(e.target.value); submit(q, e.target.value); }}>
            {RANGES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          <button className="primary" onClick={() => submit()}>Search</button>
          <label className="row dim"><input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} /> Live</label>
        </div>
      </Card>
      <Err>{error}</Err>
      <Card title={`${total.toLocaleString()} events`}>
        <div style={{ height: 120, padding: '4px 10px' }}>
          <ResponsiveContainer>
            <BarChart data={hist}>
              <XAxis dataKey="label" stroke="#8a94a6" fontSize={10} minTickGap={30} /><YAxis stroke="#8a94a6" fontSize={10} width={34} allowDecimals={false} />
              <Tooltip contentStyle={{ background: '#161b26', border: '1px solid #2a3142' }} labelStyle={{ color: '#e6e9ef' }} itemStyle={{ color: '#e6e9ef' }} cursor={{ fill: '#ffffff10' }} />
              <Bar dataKey="n" fill="#5aa9ff" radius={[2, 2, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </Card>
      <div className="explorer">
        <Card title="Fields">
          <div className="facet pad">
            {Object.entries(facets).map(([field, vals]) => (
              <div key={field}>
                <h4>{field}</h4>
                {vals.length === 0 && <span className="dim">no values</span>}
                {vals.map((v) => (
                  <button key={v.name} title={`Filter ${field}=${v.name}`} onClick={() => submit(addFilter(active, field, v.name))}>
                    <span>{v.name || '(none)'}</span><span className="n">{v.count}</span>
                  </button>
                ))}
              </div>
            ))}
            {pickable.length > 0 && (
              <select aria-label="Add field" value="" onChange={(e) => { const more = [...extra, e.target.value]; setExtra(more); run(active, since, more); }}>
                <option value="">+ add field…</option>
                {pickable.map((n) => <option key={n}>{n}</option>)}
              </select>
            )}
          </div>
        </Card>
        <Card>
          <div className="tablewrap" style={{ maxHeight: '60vh' }}>
            <table>
              <thead><tr><th>Time</th><th>Host</th><th>Source</th><th>Level</th><th>Message</th></tr></thead>
              <tbody>
                {events.map((e) => <EventRow key={e.id} e={e} open={open === e.id} onToggle={() => setOpen(open === e.id ? null : e.id)} onOcsf={showOcsf} />)}
              </tbody>
            </table>
            {!events.length && <p className="dim pad">No events match.</p>}
          </div>
        </Card>
      </div>
      {ocsf && (
        <Card title={`OCSF: ${ocsf.type_name}`} actions={<button className="small" onClick={() => setOcsf(null)}>Close</button>}>
          <div className="pad"><pre>{JSON.stringify(ocsf, null, 2)}</pre></div>
        </Card>
      )}
    </Page>
  );
}
