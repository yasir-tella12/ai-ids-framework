'use client';
import { useEffect, useRef, useState } from 'react';
import { ENDPOINTS } from '@/lib/endpoint';

export default function DetectionTerminal() {
  const [lines,  setLines]  = useState<string[]>([]);
  const [active, setActive] = useState(false);
  const bodyRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const poll = setInterval(async () => {
      try {
        const [lg, st] = await Promise.all([
          fetch(ENDPOINTS.DETECT_LOGS).then(r => r.json()),
          fetch(ENDPOINTS.DETECT_STATUS).then(r => r.json()),
        ]);
        setLines(lg.logs ?? []);
        setActive(st.running ?? false);
      } catch { /* ignore */ }
    }, 1000);
    return () => clearInterval(poll);
  }, []);

  // Auto-scroll to bottom
  useEffect(() => {
    if (bodyRef.current)
      bodyRef.current.scrollTop = bodyRef.current.scrollHeight;
  }, [lines]);

  return (
    <div className="terminal-card">
      <div className="terminal-header">
        <span className="terminal-title">Detection Log</span>
        <span style={{ fontSize: 12, color: active ? 'var(--success)' : '#64748B' }}>
          {active ? '● Live' : '○ Idle'}
        </span>
      </div>
      <div className="terminal-body" ref={bodyRef}>
        {lines.length === 0
          ? <span className="terminal-placeholder">Output will appear here during detection...</span>
          : lines.map((l, i) => <div key={i} className="terminal-line">{l}</div>)
        }
      </div>
    </div>
  );
}