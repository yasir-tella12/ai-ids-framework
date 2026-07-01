'use client';
import { useState } from 'react';
import { ENDPOINTS } from '@/lib/endpoint';

type Mode = 'live' | 'test' | 'file';

const INTERFACES = [
  { label: 'WiFi', value: '\\Device\\NPF_{5FB8D4AF-33DB-411C-93B0-1E2B39AF3E47}' },
  { label: 'Ethernet', value: '\\Device\\NPF_{95D4FDBF-CD68-4945-91B2-37230EBD11D3}' },
];

export default function DetectionControl() {
  const [mode, setMode] = useState<Mode>('live');
  const [iface, setIface] = useState(INTERFACES[0].value);
  const [duration, setDuration] = useState(30);
  const [filePath, setFilePath] = useState('');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState('');

  const handleRun = async () => {
    setError('');
    setRunning(true);

    let url: string = ''; // ✅ FIX: force string type
    let body: Record<string, unknown> = {};

    if (mode === 'live') {
      url = ENDPOINTS.LIVE_DETECTION;
      body = { interface: iface, duration };
    }

    if (mode === 'test') {
      url = ENDPOINTS.TEST_DETECTION;
    }

    if (mode === 'file') {
      url = ENDPOINTS.FILE_DETECTION;
      body = { input_path: filePath, evaluate: false };
    }

    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });

      if (!res.ok) throw new Error(await res.text());

      const poll = setInterval(async () => {
        try {
          const s = await fetch(ENDPOINTS.DETECT_STATUS).then(r => r.json());
          if (!s.running) {
            setRunning(false);
            clearInterval(poll);
          }
        } catch {
          clearInterval(poll);
          setRunning(false);
        }
      }, 2000);

    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to start detection');
      setRunning(false);
    }
  };

  return (
    <div className="detection-card">
      <div className="card-header">
        <h2>Run New Detection</h2>
      </div>

      {/* Mode selector */}
      <div className="form-group">
        <label>Select Detection Type</label>
        <div className="detection-mode-toggle">
          {(['live', 'test', 'file'] as Mode[]).map(m => (
            <button
              key={m}
              className={`mode-btn ${mode === m ? 'active' : ''}`}
              onClick={() => { setMode(m); setError(''); }}
            >
              {m === 'live'
                ? 'Live Detection'
                : m === 'test'
                ? 'Test Detection'
                : 'File Detection'}
            </button>
          ))}
        </div>
      </div>

      {/* Live mode */}
      {mode === 'live' && (
        <>
          <div className="form-group">
            <label>Select Capturing Interface</label>
            <select value={iface} onChange={e => setIface(e.target.value)}>
              {INTERFACES.map(i => (
                <option key={i.value} value={i.value}>
                  {i.label}
                </option>
              ))}
            </select>
          </div>

          <div className="form-group">
            <label>Capturing Duration (sec)</label>
            <input
              type="number"
              min={5}
              max={600}
              value={duration}
              onChange={e => setDuration(Number(e.target.value))}
            />
          </div>
        </>
      )}

      {/* File mode */}
      {mode === 'file' && (
        <div className="form-group">
          <label>CSV File Path</label>
          <input
            className="input"
            placeholder="data/processed/test_attacks.csv"
            value={filePath}
            onChange={e => setFilePath(e.target.value)}
          />
        </div>
      )}

      {/* Test mode */}
      {mode === 'test' && (
        <div className="mode-pill">
          Uses the saved test split — <strong>504,133 flows</strong>.
          Evaluation report generated automatically.
        </div>
      )}

      {error && (
        <p style={{ color: 'var(--danger)', fontSize: 13, marginTop: 8 }}>
          {error}
        </p>
      )}

      <button className="run-btn" onClick={handleRun} disabled={running}>
        {running ? 'Running...' : 'Run New Detection'}
      </button>
    </div>
  );
}