import { isChartable, toSeries, toStat, toTimeSeries } from './chartData.js';

const agg = (columns, rows) => ({ mode: 'aggregate', columns, rows });

describe('chartData', () => {
  test('toSeries uses first column as label and last as value', () => {
    const r = agg(['host', 'count_'], [{ host: 'web-1', count_: '3' }, { host: '', count_: '1' }]);
    expect(toSeries(r)).toEqual([{ name: 'web-1', value: 3 }, { name: '(none)', value: 1 }]);
  });
  test('toStat reads the last column of the first row; empty result is null', () => {
    expect(toStat(agg(['count_'], [{ count_: '42' }]))).toBe(42);
    expect(toStat(agg(['count_'], []))).toBeNull();
    expect(toStat(null)).toBeNull();
  });
  test('non-numeric values never produce NaN', () => {
    expect(toSeries(agg(['a', 'b'], [{ a: 'x', b: 'oops' }]))[0].value).toBe(0);
  });
  test('toTimeSeries shortens labels, and shows the date when it spans days', () => {
    const same = toTimeSeries(agg(['time', 'count_'], [{ time: '2026-03-01T10:05:00Z', count_: '1' }, { time: '2026-03-01T10:10:00Z', count_: '2' }]));
    expect(same.map((p) => p.label)).toEqual(['10:05', '10:10']);
    const multi = toTimeSeries(agg(['time', 'count_'], [{ time: '2026-03-01T23:00:00Z', count_: '1' }, { time: '2026-03-02T01:00:00Z', count_: '2' }]));
    expect(multi[0].label).toBe('03-01 23:00');
  });
  test('isChartable requires an aggregate with a numeric last column', () => {
    expect(isChartable(agg(['host', 'count_'], [{ host: 'a', count_: '1' }]))).toBe(true);
    expect(isChartable(agg(['host', 'count_'], []))).toBe(false);
    expect(isChartable(agg(['host', 'name'], [{ host: 'a', name: 'x' }]))).toBe(false);
    expect(isChartable({ mode: 'events', columns: ['a', 'b'], rows: [{ a: '1', b: '2' }] })).toBe(false);
    expect(isChartable(agg(['count_'], [{ count_: '1' }]))).toBe(false);
  });
});
