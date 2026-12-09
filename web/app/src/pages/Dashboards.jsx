import React, { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api } from '../auth.js';
import Widget from '../Widget.jsx';
import { Card, Dim, Err, Page, useAsync, useInterval } from '../ui.jsx';

const TYPES = ['stat', 'timeseries', 'bar', 'pie', 'table'];

/** One widget: runs its KQL and renders the result; errors stay inside the card. */
export function WidgetCard({ w, tick }) {
  const [state, setState] = useState({ result: null, error: '' });
  useEffect(() => {
    let live = true;
    api('/api/kql/run', { method: 'POST', body: { query: w.query } }).then(
      (result) => live && setState({ result, error: '' }),
      (e) => live && setState({ result: null, error: e.message }),
    );
    return () => { live = false; };
  }, [w.query, tick]);
  const span = Math.min(12, Math.max(2, Number(w.w) || 6));
  return (
    <div style={{ gridColumn: `span ${span}` }}>
      <Card title={w.title || 'Untitled'} className="widget">
        {state.error ? <Err>{state.error}</Err> : state.result ? <Widget type={w.type} result={state.result} height={Math.max(2, Number(w.h) || 4) * 50} /> : <p className="dim pad">Loading…</p>}
      </Card>
    </div>
  );
}

export function DashboardGallery({ user }) {
  const list = useAsync(() => api('/api/dashboards'), []);
  const tpl = useAsync(() => api('/api/dashboard-templates'), []);
  const nav = useNavigate();
  const [err, setErr] = useState('');
  const canWrite = user.role !== 'viewer';
  const fromTemplate = async (t) => {
    try {
      const d = await api('/api/dashboards', { method: 'POST', body: { name: t.name, description: t.description, widgets: t.widgets, shared: false } });
      nav('/dashboards/' + d.id);
    } catch (e) { setErr(e.message); }
  };
  return (
    <Page title="Dashboards" sub="Widgets are KQL queries rendered as stats, charts or tables." actions={canWrite && <Link to="/dashboards/new"><button className="primary">New dashboard</button></Link>}>
      <Err>{list.error || err}</Err>
      <Card title="Your dashboards">
        {(list.data || []).length === 0 && <p className="dim pad">None yet. Start from a template below.</p>}
        <div className="body grid12">
          {(list.data || []).map((d) => (
            <div key={d.id} style={{ gridColumn: 'span 4' }}>
              <Card title={<Link to={'/dashboards/' + d.id}>{d.name}</Link>}>
                <div className="pad"><Dim>{d.description || `${(d.widgets || []).length} widgets`}</Dim><br /><Dim>{d.mine ? 'yours' : d.owner}{d.shared ? ' · shared' : ''}</Dim></div>
              </Card>
            </div>
          ))}
        </div>
      </Card>
      {canWrite && (
        <Card title="Templates">
          <div className="body grid12">
            {(tpl.data || []).map((t) => (
              <div key={t.id} style={{ gridColumn: 'span 4' }}>
                <Card title={t.name}>
                  <div className="pad"><Dim>{t.description}</Dim><p><Dim>{t.widgets.length} widgets</Dim></p><button onClick={() => fromTemplate(t)}>Use template</button></div>
                </Card>
              </div>
            ))}
          </div>
        </Card>
      )}
    </Page>
  );
}

export function DashboardView({ user }) {
  const { id } = useParams();
  const nav = useNavigate();
  const { data, error } = useAsync(() => api('/api/dashboards/' + id), [id]);
  const [tick, setTick] = useState(0);
  const [every, setEvery] = useState('0');
  const [err, setErr] = useState('');
  useInterval(() => setTick((t) => t + 1), Number(every) * 1000);
  if (error) return <Page title="Dashboard"><Err>{error}</Err></Page>;
  if (!data) return <Page title="Dashboard"><p className="dim">Loading…</p></Page>;
  const canEdit = data.mine || user.role === 'admin';
  const remove = async () => {
    if (!window.confirm(`Delete dashboard "${data.name}"?`)) return;
    try { await api('/api/dashboards/' + id, { method: 'DELETE' }); nav('/dashboards'); } catch (e) { setErr(e.message); }
  };
  return (
    <Page title={data.name} sub={data.description} actions={
      <>
        <select aria-label="Auto refresh" value={every} onChange={(e) => setEvery(e.target.value)}>
          <option value="0">Manual refresh</option><option value="30">Every 30 s</option><option value="60">Every minute</option>
        </select>
        <button onClick={() => setTick((t) => t + 1)}>Refresh</button>
        {canEdit && <Link to={`/dashboards/${id}/edit`}><button>Edit</button></Link>}
        {canEdit && <button className="danger" onClick={remove}>Delete</button>}
      </>
    }>
      <Err>{err}</Err>
      <div className="grid12">{(data.widgets || []).map((w) => <WidgetCard key={w.id} w={w} tick={tick} />)}</div>
      {!(data.widgets || []).length && <p className="dim">This dashboard has no widgets yet.</p>}
    </Page>
  );
}

const newWidget = () => ({ title: '', type: 'bar', query: 'events | summarize count() by host | top 10 by count_', w: 6, h: 4 });

export function DashboardEdit() {
  const { id } = useParams();
  const nav = useNavigate();
  const [d, setD] = useState({ name: '', description: '', shared: false, widgets: [newWidget()] });
  const [err, setErr] = useState('');
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (id) api('/api/dashboards/' + id).then(setD, (e) => setErr(e.message));
  }, [id]);
  const setW = (i, k, v) => setD({ ...d, widgets: d.widgets.map((w, j) => (j === i ? { ...w, [k]: v } : w)) });
  const save = async () => {
    setErr('');
    try {
      const body = { name: d.name, description: d.description, shared: d.shared, widgets: d.widgets.map((w) => ({ ...w, w: Number(w.w) || 6, h: Number(w.h) || 4 })) };
      const saved = await api(id ? '/api/dashboards/' + id : '/api/dashboards', { method: id ? 'PUT' : 'POST', body });
      nav('/dashboards/' + saved.id);
    } catch (e) { setErr(e.message); }
  };
  return (
    <Page title={id ? 'Edit dashboard' : 'New dashboard'} actions={<><button onClick={() => setTick((t) => t + 1)}>Preview</button><button className="primary" onClick={save} disabled={!d.name.trim()}>Save</button></>}>
      <Err>{err}</Err>
      <Card><div className="body row">
        <div className="field grow"><label htmlFor="dn">Name</label><input id="dn" value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} /></div>
        <div className="field grow"><label htmlFor="dd">Description</label><input id="dd" value={d.description || ''} onChange={(e) => setD({ ...d, description: e.target.value })} /></div>
        <label className="row dim"><input type="checkbox" checked={!!d.shared} onChange={(e) => setD({ ...d, shared: e.target.checked })} /> Shared with everyone</label>
      </div></Card>
      {d.widgets.map((w, i) => (
        <Card key={i} title={`Widget ${i + 1}`} actions={<button className="small danger" onClick={() => setD({ ...d, widgets: d.widgets.filter((_, j) => j !== i) })}>Remove</button>}>
          <div className="body">
            <div className="row">
              <input aria-label={`Widget ${i + 1} title`} placeholder="Title" value={w.title} onChange={(e) => setW(i, 'title', e.target.value)} />
              <select aria-label={`Widget ${i + 1} type`} value={w.type} onChange={(e) => setW(i, 'type', e.target.value)}>{TYPES.map((t) => <option key={t}>{t}</option>)}</select>
              <label className="row dim">width <input aria-label={`Widget ${i + 1} width`} type="number" min="2" max="12" style={{ width: 64 }} value={w.w} onChange={(e) => setW(i, 'w', e.target.value)} />/12</label>
              <label className="row dim">height <input aria-label={`Widget ${i + 1} height`} type="number" min="2" max="10" style={{ width: 64 }} value={w.h} onChange={(e) => setW(i, 'h', e.target.value)} /></label>
            </div>
            <textarea aria-label={`Widget ${i + 1} query`} rows={2} style={{ marginTop: 8 }} value={w.query} onChange={(e) => setW(i, 'query', e.target.value)} />
            <div className="grid12" style={{ marginTop: 8 }}>{tick > 0 && <WidgetCard w={{ ...w, w: 12 }} tick={tick} />}</div>
          </div>
        </Card>
      ))}
      {d.widgets.length < 24 && <button onClick={() => setD({ ...d, widgets: [...d.widgets, newWidget()] })}>+ Add widget</button>}
    </Page>
  );
}
