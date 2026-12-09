import React, { useCallback, useEffect, useRef, useState } from 'react';

/** Runs an async loader on mount (and when `deps` change). */
export function useAsync(fn, deps = []) {
  const [state, set] = useState({ loading: true, data: null, error: '' });
  const run = useCallback(async () => {
    set((s) => ({ ...s, loading: true, error: '' }));
    try { set({ loading: false, data: await fn(), error: '' }); }
    catch (e) { set({ loading: false, data: null, error: e.message || String(e) }); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => { run(); }, [run]);
  return { ...state, reload: run };
}

/** Calls `fn` every `ms` while mounted (0 disables). */
export function useInterval(fn, ms) {
  const ref = useRef(fn);
  ref.current = fn;
  useEffect(() => {
    if (!ms) return undefined;
    const id = setInterval(() => ref.current(), ms);
    return () => clearInterval(id);
  }, [ms]);
}

export const Err = ({ children }) => (children ? <div className="err" role="alert">{children}</div> : null);
export const Dim = ({ children }) => <span className="dim">{children}</span>;
export const Card = ({ title, actions, children, className = '' }) => (
  <section className={'card ' + className}>
    {(title || actions) && <header className="card-h"><h3>{title}</h3><div className="row">{actions}</div></header>}
    {children}
  </section>
);
export const Sev = ({ v }) => <span className={'sev ' + String(v || '').toLowerCase()}>{v || '-'}</span>;
export const Page = ({ title, sub, actions, children }) => (
  <div className="page">
    <div className="page-h"><div><h2>{title}</h2>{sub && <p className="dim">{sub}</p>}</div><div className="row">{actions}</div></div>
    {children}
  </div>
);

export const fmtTime = (t) => (t ? new Date(t).toLocaleString() : '');
export const fmtNum = (n) => Number(n).toLocaleString();

/** Generic table. columns: [{key, label, render?}] */
export function Table({ columns, rows, empty = 'Nothing here yet.', onRow, rowKey }) {
  if (!rows || !rows.length) return <p className="dim pad">{empty}</p>;
  return (
    <div className="tablewrap">
      <table>
        <thead><tr>{columns.map((c) => <th key={c.key}>{c.label ?? c.key}</th>)}</tr></thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={rowKey ? rowKey(r, i) : i} onClick={onRow ? () => onRow(r) : undefined} className={onRow ? 'click' : ''}>
              {columns.map((c) => <td key={c.key}>{c.render ? c.render(r) : String(r[c.key] ?? '')}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Tabs({ tabs, value, onChange }) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map(([k, label]) => (
        <button key={k} role="tab" aria-selected={value === k} className={value === k ? 'on' : ''} onClick={() => onChange(k)}>{label}</button>
      ))}
    </div>
  );
}

export const RANGES = [
  ['15', 'Last 15 min'], ['60', 'Last hour'], ['240', 'Last 4 hours'], ['1440', 'Last 24 hours'], ['10080', 'Last 7 days'], ['0', 'All time'],
];
