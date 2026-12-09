// Turns a KQL result ({columns, rows}) into what each widget type renders.
const num = (v) => {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
};

/** Series of {name, value} using the first column as the label and the last as the value. */
export function toSeries(result) {
  if (!result || !result.columns || result.columns.length < 1) return [];
  const label = result.columns[0];
  const value = result.columns[result.columns.length - 1];
  return (result.rows || []).map((r) => ({ name: r[label] === '' ? '(none)' : r[label], value: result.columns.length === 1 ? 1 : num(r[value]) }));
}

/** Single number for stat widgets: the last column of the first row. */
export function toStat(result) {
  if (!result || !result.rows || result.rows.length === 0) return null;
  const col = result.columns[result.columns.length - 1];
  return num(result.rows[0][col]);
}

/** Time-series points; the time label is shortened to HH:MM (or MM-DD HH:MM across days). */
export function toTimeSeries(result) {
  const pts = toSeries(result);
  const multiDay = pts.length > 1 && pts[0].name.slice(0, 10) !== pts[pts.length - 1].name.slice(0, 10);
  return pts.map((p) => ({ ...p, label: multiDay ? p.name.slice(5, 16).replace('T', ' ') : p.name.slice(11, 16) }));
}

/** True when the result has at least one non-label column that is entirely numeric. */
export function isChartable(result) {
  if (!result || result.mode !== 'aggregate' || result.columns.length < 2 || !result.rows.length) return false;
  const col = result.columns[result.columns.length - 1];
  return result.rows.every((r) => r[col] !== '' && Number.isFinite(Number(r[col])));
}
