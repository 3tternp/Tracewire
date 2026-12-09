import React, { useState } from 'react';
import { api } from '../auth.js';
import { Card, Err, Page, Sev, Table, fmtTime, useAsync, useInterval } from '../ui.jsx';

export default function Alerts({ user }) {
  const { data, error, reload } = useAsync(() => api('/api/alerts'), []);
  const [err, setErr] = useState('');
  useInterval(reload, 10000);
  const canWrite = user.role !== 'viewer';
  const setStatus = async (id, status) => {
    try { await api(`/api/alerts/${id}/status`, { method: 'POST', body: { status } }); reload(); } catch (e) { setErr(e.message); }
  };
  return (
    <Page title="Alerts" sub="Raised by detection and correlation rules. Refreshes every 10 s.">
      <Err>{error || err}</Err>
      <Card>
        <Table rows={data || []} empty="No alerts." columns={[
          { key: 'id', label: 'ID' },
          { key: 'severity', label: 'Severity', render: (a) => <Sev v={a.severity} /> },
          { key: 'name', label: 'Rule' },
          { key: 'group', label: 'Group' },
          { key: 'count', label: 'Events' },
          { key: 'time', label: 'Time', render: (a) => <span className="dim">{fmtTime(a.time)}</span> },
          { key: 'status', label: 'Status', render: (a) => (
            <select aria-label={`Status of ${a.id}`} value={a.status} disabled={!canWrite} onChange={(e) => setStatus(a.id, e.target.value)}>
              {['open', 'ack', 'closed'].map((s) => <option key={s}>{s}</option>)}
            </select>
          ) },
        ]} />
      </Card>
    </Page>
  );
}
