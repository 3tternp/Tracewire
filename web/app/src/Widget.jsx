import React from 'react';
import { Bar, BarChart, CartesianGrid, Cell, Legend, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { fmtNum } from './ui.jsx';
import { toSeries, toStat, toTimeSeries } from './chartData.js';

export const PALETTE = ['#5aa9ff', '#7bd88f', '#ffcb6b', '#ff7b72', '#c792ea', '#4dd0e1', '#f78c6c', '#a3be8c'];
const axis = { stroke: '#8a94a6', fontSize: 11 };
const tip = { contentStyle: { background: '#161b26', border: '1px solid #2a3142', borderRadius: 6 }, labelStyle: { color: '#e6e9ef' }, itemStyle: { color: '#e6e9ef' } };

export function ResultTable({ result, max = 100 }) {
  if (!result.rows.length) return <p className="dim pad">No rows.</p>;
  return (
    <div className="tablewrap">
      <table>
        <thead><tr>{result.columns.map((c) => <th key={c}>{c}</th>)}</tr></thead>
        <tbody>{result.rows.slice(0, max).map((r, i) => <tr key={i}>{result.columns.map((c) => <td key={c}>{r[c]}</td>)}</tr>)}</tbody>
      </table>
    </div>
  );
}

/** Renders a KQL result as stat | bar | pie | timeseries | table. */
export default function Widget({ type, result, height = 220 }) {
  if (!result) return null;
  if (type === 'stat') {
    const v = toStat(result);
    return <div className="stat-big">{v === null ? '–' : fmtNum(v)}</div>;
  }
  if (type === 'table') return <ResultTable result={result} max={15} />;
  const data = type === 'timeseries' ? toTimeSeries(result) : toSeries(result);
  if (!data.length) return <p className="dim pad">No data.</p>;
  return (
    <div style={{ width: '100%', height }}>
      <ResponsiveContainer>
        {type === 'pie' ? (
          <PieChart>
            <Pie data={data} dataKey="value" nameKey="name" outerRadius="80%" innerRadius="45%" paddingAngle={2}>
              {data.map((_, i) => <Cell key={i} fill={PALETTE[i % PALETTE.length]} />)}
            </Pie>
            <Tooltip {...tip} />
            <Legend verticalAlign="middle" align="right" layout="vertical" iconType="circle" wrapperStyle={{ fontSize: 12, color: '#e6e9ef' }} />
          </PieChart>
        ) : type === 'timeseries' ? (
          <LineChart data={data}>
            <CartesianGrid stroke="#222a3a" vertical={false} />
            <XAxis dataKey="label" {...axis} /><YAxis {...axis} allowDecimals={false} width={40} />
            <Tooltip {...tip} /><Line type="monotone" dataKey="value" stroke={PALETTE[0]} dot={false} strokeWidth={2} />
          </LineChart>
        ) : (
          <BarChart data={data}>
            <CartesianGrid stroke="#222a3a" vertical={false} />
            <XAxis dataKey="name" {...axis} interval={0} tick={{ ...axis, fontSize: 10 }} /><YAxis {...axis} allowDecimals={false} width={40} />
            <Tooltip {...tip} cursor={{ fill: '#ffffff10' }} /><Bar dataKey="value" radius={[3, 3, 0, 0]}>
              {data.map((_, i) => <Cell key={i} fill={PALETTE[i % PALETTE.length]} />)}
            </Bar>
          </BarChart>
        )}
      </ResponsiveContainer>
    </div>
  );
}
