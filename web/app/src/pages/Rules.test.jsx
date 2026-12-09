import { fromForm, toForm } from './Rules.jsx';

test('a correlation rule survives form round-trip with trimmed steps', () => {
  const rule = { id: 'x', name: 'N', severity: 'high', group_by: 'src_ip', window_sec: 300, tags: ['T1110'], steps: [{ name: 'f', query: 'msg~failed', min: 3 }, { query: 'msg~ok' }] };
  const form = toForm(rule);
  expect(form.tags).toBe('T1110');
  expect(form.steps[1].min).toBe(1);
  form.steps[0].query = '  msg~failed  ';
  const out = fromForm(form);
  expect(out.steps).toEqual([{ name: 'f', query: 'msg~failed', min: 3 }, { name: '', query: 'msg~ok', min: 1 }]);
  expect(out.query).toBeUndefined();
  expect(out.tags).toEqual(['T1110']);
});

test('a plain rule keeps threshold and drops steps', () => {
  const out = fromForm(toForm({ id: 'r', name: 'R', severity: 'low', query: 'a=b', threshold: 5, window_sec: 60 }));
  expect(out).toMatchObject({ query: 'a=b', threshold: 5, window_sec: 60 });
  expect(out.steps).toBeUndefined();
});
