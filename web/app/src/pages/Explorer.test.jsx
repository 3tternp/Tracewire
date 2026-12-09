import { addFilter } from './Explorer.jsx';

test('addFilter appends terms with AND and quotes values that need it', () => {
  expect(addFilter('', 'host', 'web-1')).toBe('host=web-1');
  expect(addFilter('level=error', 'host', 'web 1')).toBe('level=error AND host="web 1"');
  expect(addFilter('a=b', 'src_ip', '1.2.3.4', true)).toBe('a=b AND src_ip!=1.2.3.4');
  expect(addFilter('', 'user', '')).toBe('user=""');
  expect(addFilter('', 'msg', 'say "hi"')).toBe('msg="say hi"'); // quotes cannot appear inside the hunt language, so they are dropped
});
