'use client';
import { useEffect, useState } from 'react';
import { ENDPOINTS } from '@/lib/endpoint';

interface Row {
  time: string; source_ip: string; destination_ip: string;
  prediction: string; confidence: number; severity: string;
}

const SEV_CLASS: Record<string, string> = {
  CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', BENIGN: 'low',
};

export default function DetectionTable() {
  const [rows,   setRows]   = useState<Row[]>([]);
  const [filter, setFilter] = useState('ALL');
  const [search, setSearch] = useState('');

  useEffect(() => {
    const id = setInterval(async () => {
      try {
        const { results } = await fetch(ENDPOINTS.DETECT_RESULTS).then(r => r.json());
        setRows((results ?? []).reverse());
      } catch { /* ignore */ }
    }, 2000);
    return () => clearInterval(id);
  }, []);

  const visible = rows
    .filter(r => filter === 'ALL' || r.severity === filter)
    .filter(r => !search || r.prediction.toLowerCase().includes(search.toLowerCase())
                         || r.source_ip.includes(search));

  const exportCSV = () => {
    const head = 'Time,Source IP,Dest IP,Prediction,Confidence,Severity\n';
    const body = visible.map(r =>
      `${r.time},${r.source_ip},${r.destination_ip},${r.prediction},${(r.confidence*100).toFixed(2)}%,${r.severity}`
    ).join('\n');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([head + body], { type: 'text/csv' }));
    a.download = 'detections.csv'; a.click();
  };

  return (
    <div className="card table-card">
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between',
        alignItems: 'center', marginBottom: 16, flexWrap: 'wrap', gap: 10 }}>
        <div>
          <h3 style={{ marginBottom: 2 }}>Detection Analysis</h3>
          <span style={{ fontSize: 13, color: '#94A3B8' }}>{visible.length} detections</span>
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
          <input style={{ background: '#252B34', border: '1px solid #434C59',
            borderRadius: 10, padding: '8px 14px', color: '#fff', fontSize: 13 }}
            placeholder="Search attack / IP..." value={search}
            onChange={e => setSearch(e.target.value)} />
          <select style={{ background: '#252B34', border: '1px solid #434C59',
            borderRadius: 10, padding: '8px 14px', color: '#fff', fontSize: 13 }}
            value={filter} onChange={e => setFilter(e.target.value)}>
            {['ALL','CRITICAL','HIGH','MEDIUM','LOW','BENIGN'].map(s =>
              <option key={s}>{s}</option>)}
          </select>
          {visible.length > 0 && (
            <button onClick={exportCSV}
              style={{ background: 'transparent', border: '1px solid var(--border)',
                borderRadius: 10, padding: '8px 16px', color: '#fff',
                fontSize: 13, cursor: 'pointer' }}>
              Export CSV
            </button>
          )}
        </div>
      </div>

      {/* Table */}
      <div style={{ overflowX: 'auto' }}>
        <table className="detection-table">
          <thead>
            <tr>
              {['Time','Source IP','Destination IP','Prediction','Confidence','Severity'].map(h => (
                <th key={h}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {visible.length === 0 ? (
              <tr><td colSpan={6} className="empty-table">
                No detections yet. Run a detection to see results here.
              </td></tr>
            ) : visible.slice(0, 100).map((r, i) => (
              <tr key={i}>
                <td style={{ fontFamily: 'monospace', fontSize: 12 }}>
                  {new Date(r.time).toLocaleTimeString()}</td>
                <td style={{ fontFamily: 'monospace', fontSize: 12 }}>{r.source_ip || '—'}</td>
                <td style={{ fontFamily: 'monospace', fontSize: 12 }}>{r.destination_ip || '—'}</td>
                <td style={{ fontWeight: 500 }}>{r.prediction}</td>
                <td>{(r.confidence * 100).toFixed(2)}%</td>
                <td>
                  <span className={`severity ${SEV_CLASS[r.severity] ?? 'low'}`}>
                    {r.severity}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}