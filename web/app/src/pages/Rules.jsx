import React, { useState } from 'react';
import { api } from '../auth.js';
import { Card, Dim, Err, Page, Sev, Table, useAsync } from '../ui.jsx';

const blank = { id: '', name: '', severity: 'medium', query: '', threshold: 0, window_sec: 60, group_by: '', tags: '', steps: null };
const blankStep = () => ({ name: '', query: '', min: 1 });

export const toForm = (r) => ({ ...blank, ...r, tags: (r.tags || []).join(', '), group_by: r.group_by || '', query: r.query || '', steps: r.steps && r.steps.length ? r.steps.map((s) => ({ name: '', query: '', min: 1, ...s })) : null });

export const fromForm = (f) => {
  const out = {
    name: f.name.trim(), severity: f.severity, group_by: f.group_by.trim(), window_sec: Number(f.window_sec) || 0,
    tags: f.tags.split(',').map((t) => t.trim()).filter(Boolean), disabled: !!f.disabled,
  };
  if (f.steps) out.steps = f.steps.map((s) => ({ name: s.name.trim(), query: s.query.trim(), min: Number(s.min) || 1 }));
  else { out.query = f.query.trim(); out.threshold = Number(f.threshold) || 0; }
  return out;
};

function Editor({ form, setForm, onSave, onCancel, isNew }) {
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  const seq = !!form.steps;
  const setStep = (i, k, v) => setForm({ ...form, steps: form.steps.map((s, j) => (j === i ? { ...s, [k]: v } : s)) });
  return (
    <Card title={isNew ? (seq ? 'New correlation rule' : 'New rule') : `Edit ${form.id}`}>
      <div className="body">
        <div className="row">
          <div className="field"><label htmlFor="rid">ID</label><input id="rid" value={form.id} disabled={!isNew} onChange={set('id')} placeholder="auth-bruteforce" /></div>
          <div className="field grow"><label htmlFor="rname">Name</label><input id="rname" value={form.name} onChange={set('name')} /></div>
          <div className="field"><label htmlFor="rsev">Severity</label>
            <select id="rsev" value={form.severity} onChange={set('severity')}>{['low', 'medium', 'high', 'critical'].map((s) => <option key={s}>{s}</option>)}</select></div>
        </div>
        <div className="row">
          <div className="field"><label htmlFor="rgrp">Group by (field)</label><input id="rgrp" value={form.group_by} onChange={set('group_by')} placeholder="src_ip" /></div>
          <div className="field"><label htmlFor="rwin">Window (seconds)</label><input id="rwin" type="number" min="0" value={form.window_sec} onChange={set('window_sec')} /></div>
          <div className="field grow"><label htmlFor="rtags">Tags (comma separated)</label><input id="rtags" value={form.tags} onChange={set('tags')} placeholder="T1110" /></div>
          <label className="row dim"><input type="checkbox" checked={!!form.disabled} onChange={(e) => setForm({ ...form, disabled: e.target.checked })} /> Disabled</label>
        </div>
        {seq ? (
          <>
            <p className="dim">Fires when the steps happen in order for the same <b>group by</b> value within the window.</p>
            {form.steps.map((s, i) => (
              <div className="step" key={i}>
                <div className="row">
                  <b>Step {i + 1}</b>
                  <input aria-label={`Step ${i + 1} name`} placeholder="Name" value={s.name} onChange={(e) => setStep(i, 'name', e.target.value)} />
                  <input className="grow" aria-label={`Step ${i + 1} query`} placeholder='msg~"failed login"' value={s.query} onChange={(e) => setStep(i, 'query', e.target.value)} />
                  <label className="row dim">at least <input aria-label={`Step ${i + 1} min`} type="number" min="1" style={{ width: 70 }} value={s.min} onChange={(e) => setStep(i, 'min', e.target.value)} /> event(s)</label>
                  {form.steps.length > 2 && <button className="small danger" onClick={() => setForm({ ...form, steps: form.steps.filter((_, j) => j !== i) })}>Remove</button>}
                </div>
              </div>
            ))}
            {form.steps.length < 6 && <button onClick={() => setForm({ ...form, steps: [...form.steps, blankStep()] })}>+ Add step</button>}
          </>
        ) : (
          <div className="row">
            <div className="field grow"><label htmlFor="rq">Query</label><input id="rq" value={form.query} onChange={set('query')} placeholder='msg~"failed login"' /></div>
            <div className="field"><label htmlFor="rth">Threshold (0 = every match)</label><input id="rth" type="number" min="0" value={form.threshold} onChange={set('threshold')} /></div>
          </div>
        )}
        <div className="row" style={{ marginTop: 10 }}>
          <button className="primary" onClick={onSave} disabled={!form.id.trim() || !form.name.trim()}>Save rule</button>
          <button onClick={onCancel}>Cancel</button>
        </div>
      </div>
    </Card>
  );
}

export default function Rules({ user }) {
  const { data, error, reload } = useAsync(() => api('/api/rules'), []);
  const [form, setForm] = useState(null);
  const [isNew, setIsNew] = useState(false);
  const [err, setErr] = useState('');
  const admin = user.role === 'admin';

  const save = async () => {
    setErr('');
    try {
      await api('/api/rules/' + encodeURIComponent(form.id.trim()), { method: 'PUT', body: fromForm(form) });
      setForm(null);
      reload();
    } catch (e) { setErr(e.message); }
  };
  const remove = async (r) => {
    if (!window.confirm(`Delete rule ${r.id}?`)) return;
    try { await api('/api/rules/' + encodeURIComponent(r.id), { method: 'DELETE' }); reload(); } catch (e) { setErr(e.message); }
  };
  const toggle = async (r) => {
    try { await api('/api/rules/' + encodeURIComponent(r.id), { method: 'PUT', body: { ...fromForm(toForm(r)), disabled: !r.disabled } }); reload(); } catch (e) { setErr(e.message); }
  };

  const rules = data || [];
  const cols = (corr) => [
    { key: 'id', label: 'ID' },
    { key: 'name', label: 'Name' },
    { key: 'severity', label: 'Severity', render: (r) => <Sev v={r.severity} /> },
    corr
      ? { key: 'steps', label: 'Sequence', render: (r) => r.steps.map((s, i) => <div key={i}>{i + 1}. {s.name || s.query}{s.min > 1 ? <Dim> ×{s.min}</Dim> : null}</div>) }
      : { key: 'query', label: 'Query', render: (r) => <code>{r.query}</code> },
    { key: 'win', label: corr ? 'Window / key' : 'Threshold', render: (r) => (corr
      ? `${r.window_sec || 300}s by ${r.group_by || '—'}`
      : (r.threshold ? `${r.threshold} in ${r.window_sec || 60}s by ${r.group_by || '—'}` : <Dim>every match</Dim>)) },
    { key: 'on', label: 'State', render: (r) => (r.disabled ? <Dim>disabled</Dim> : <span className="ok">on</span>) },
    admin && { key: 'act', label: '', render: (r) => (
      <div className="row">
        <button className="small" onClick={() => { setForm(toForm(r)); setIsNew(false); }}>Edit</button>
        <button className="small" onClick={() => toggle(r)}>{r.disabled ? 'Enable' : 'Disable'}</button>
        <button className="small danger" onClick={() => remove(r)}>Delete</button>
      </div>
    ) },
  ].filter(Boolean);

  return (
    <Page title="Rules & Correlation" sub="Detection rules match events; correlation rules match ordered sequences across events."
      actions={admin && (
        <>
          <button onClick={() => { setForm({ ...blank }); setIsNew(true); }}>New rule</button>
          <button className="primary" onClick={() => { setForm({ ...blank, window_sec: 300, steps: [blankStep(), blankStep()] }); setIsNew(true); }}>New correlation rule</button>
        </>
      )}>
      <Err>{error || err}</Err>
      {form && <Editor form={form} setForm={setForm} onSave={save} onCancel={() => setForm(null)} isNew={isNew} />}
      <Card title="Correlation rules"><Table rows={rules.filter((r) => r.steps && r.steps.length)} empty="No correlation rules." columns={cols(true)} /></Card>
      <Card title="Detection rules"><Table rows={rules.filter((r) => !(r.steps && r.steps.length))} empty="No rules." columns={cols(false)} /></Card>
    </Page>
  );
}
