'use client';
import { useEffect, useState } from 'react';
import { ENDPOINTS } from '@/lib/endpoint';

interface Status {
  running:  boolean;
  progress: number;
  stage:    string;
  elapsed:  string;
}

interface Summary { alerts: number; benign: number }

export default function DetectionProgress() {
  const [status,  setStatus]  = useState<Status>({ running: false, progress: 0, stage: 'Idle', elapsed: '00:00' });
  const [summary, setSummary] = useState<Summary>({ alerts: 0, benign: 0 });

  useEffect(() => {
    const poll = setInterval(async () => {
      try {
        const [s, r] = await Promise.all([
          fetch(ENDPOINTS.DETECT_STATUS).then(x => x.json()),
          fetch(ENDPOINTS.DETECT_RESULTS).then(x => x.json()),
        ]);
        setStatus(s);
        const results = r.results ?? [];
        setSummary({
          alerts: results.filter((x: { severity: string }) => x.severity !== 'BENIGN').length,
          benign: results.filter((x: { severity: string }) => x.severity === 'BENIGN').length,
        });
      } catch { /* backend offline */ }
    }, 1000);
    return () => clearInterval(poll);
  }, []);

  const pct = Math.min(status.progress, 100);

  return (
    <div className="progress-card">
      {/* Header */}
      <div className="progress-header">
        <div>
          <h3>Active Detection Overview</h3>
          <p>{status.running ? 'Detection in progress...' : 'Awaiting next run'}</p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <div className={`status-dot ${status.running ? 'running' : 'idle'}`} />
          <span style={{ fontSize: 13, color: '#95A5B3' }}>
            {status.running ? 'Running' : 'Idle'}
          </span>
        </div>
      </div>

      {/* Stage */}
      <div className="progress-stage">
        <span>Stage</span>
        <strong>{status.stage}</strong>
      </div>

      {/* Bar */}
      <div className="progress-bar">
        <div className="progress-fill" style={{ width: `${pct}%` }} />
      </div>

      {/* Footer */}
      <div className="progress-footer">
        <span>Elapsed: {status.elapsed}</span>
        <div className="progress-percent">{pct}%</div>
      </div>

      {/* Counters */}
      <div style={{ display: 'flex', gap: 12, marginTop: 8 }}>
        <div style={{ flex: 1, background: '#1a0e0e', border: '1px solid #5a1c1c',
          borderRadius: 12, padding: '12px 16px' }}>
          <div style={{ fontSize: 12, color: '#f87171', marginBottom: 4 }}>Attacks detected</div>
          <div style={{ fontSize: 22, fontWeight: 700, color: '#f87171' }}>{summary.alerts}</div>
        </div>
        <div style={{ flex: 1, background: '#0e1a12', border: '1px solid #1c5a2a',
          borderRadius: 12, padding: '12px 16px' }}>
          <div style={{ fontSize: 12, color: '#4ade80', marginBottom: 4 }}>Benign flows</div>
          <div style={{ fontSize: 22, fontWeight: 700, color: '#4ade80' }}>{summary.benign}</div>
        </div>
      </div>
    </div>
  );
}