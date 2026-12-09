import React, { useState } from 'react';
import { api } from '../auth.js';
import { Card, Dim, Err, Page, Sev, Table, useAsync } from '../ui.jsx';

const SAMPLE = `Mar  1 10:00:01 web1 sshd[1234]: Failed password for invalid user root from 203.0.113.9 port 22 ssh2
CEF:0|Acme|Firewall|1.0|100|Port scan detected|8|src=198.51.100.7
{"Event":{"System":{"EventID":4625,"Computer":"DC01"},"EventData":{"TargetUserName":"admin","IpAddress":"10.0.0.5"}}}`;

export default function Ocsf() {
  const [text, setText] = useState(SAMPLE);
  const [out, setOut] = useState(null);
  const [error, setError] = useState('');
  const [sel, setSel] = useState(0);
  const classes = useAsync(() => api('/api/ocsf/classes'), []);

  const convert = async () => {
    setError('');
    try { setOut((await api('/api/ocsf/parse', { method: 'POST', body: { text } })).events); setSel(0); }
    catch (e) { setError(e.message); setOut(null); }
  };

  return (
    <Page title="OCSF Parser" sub="Paste raw logs (syslog, CEF, Windows event JSON, journald, generic JSON). Each line becomes an OCSF event.">
      <Card title="Raw log" actions={<button className="primary" onClick={convert}>Convert to OCSF</button>}>
        <div className="pad"><textarea aria-label="Raw log" rows={6} spellCheck="false" value={text} onChange={(e) => setText(e.target.value)} /></div>
      </Card>
      <Err>{error}</Err>
      {out && (
        <div className="row" style={{ alignItems: 'flex-start' }}>
          <div className="grow" style={{ minWidth: 340 }}>
            <Card title={`${out.length} event${out.length === 1 ? '' : 's'}`}>
              <Table rows={out} onRow={(r) => setSel(out.indexOf(r))} columns={[
                { key: 'type_name', label: 'Class: activity' },
                { key: 'severity', label: 'Severity', render: (r) => <Sev v={r.severity} /> },
                { key: 'status', label: 'Status' },
                { key: 'format', label: 'Detected as', render: (r) => <Dim>{r.metadata.original_format}</Dim> },
                { key: 'message', label: 'Message', render: (r) => <span title={r.message}>{String(r.message).slice(0, 60)}</span> },
              ]} />
            </Card>
          </div>
          <div className="grow" style={{ minWidth: 340 }}>
            <Card title="OCSF event"><div className="pad"><pre aria-label="OCSF JSON">{JSON.stringify(out[sel], null, 2)}</pre></div></Card>
          </div>
        </div>
      )}
      <Card title={`Classes this parser can emit (OCSF ${classes.data?.version || ''})`}>
        <Table rows={classes.data?.classes || []} columns={[
          { key: 'class_uid', label: 'UID' }, { key: 'class_name', label: 'Class' }, { key: 'category_name', label: 'Category' },
        ]} />
      </Card>
    </Page>
  );
}
