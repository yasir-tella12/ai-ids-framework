'use client';
import { useEffect, useState } from 'react';
import { ENDPOINTS } from '@/lib/endpoint';

interface KPI { label: string; value: string; sub: string; color: string }

export default function KPICards() {
  const [kpis, setKpis] = useState<KPI[]>([
    { label: 'Total Flows',    value: '—', sub: 'classified',    color: 'var(--primary)' },
    { label: 'Alerts Fired',   value: '—', sub: 'attack flows',  color: 'var(--danger)'  },
    { label: 'Avg Confidence', value: '—', sub: 'of model',      color: 'var(--success)' },
    { label: 'Alert Rate',     value: '—', sub: 'of all flows',  color: 'var(--warning)' },
  ]);

  useEffect(() => {
    const update = async () => {
      try {
        const { results } = await fetch(ENDPOINTS.DETECT_RESULTS).then(r => r.json());
        if (!results?.length) return;
        const total   = results.length;
        const alerts  = results.filter((x: { severity: string }) => x.severity !== 'BENIGN').length;
        const avgConf = results.reduce((s: number, x: { confidence: number }) => s + x.confidence, 0) / total;
        setKpis([
          { label: 'Total Flows',    value: total.toLocaleString(),         sub: 'classified',   color: 'var(--primary)' },
          { label: 'Alerts Fired',   value: alerts.toLocaleString(),        sub: 'attack flows', color: 'var(--danger)'  },
          { label: 'Avg Confidence', value: `${(avgConf * 100).toFixed(1)}%`, sub: 'of model',   color: 'var(--success)' },
          { label: 'Alert Rate',     value: `${((alerts / total) * 100).toFixed(2)}%`, sub: 'of all flows', color: 'var(--warning)' },
        ]);
      } catch { /* ignore */ }
    };
    update();
    const id = setInterval(update, 3000);
    return () => clearInterval(id);
  }, []);

  return (
    <>
      {kpis.map(k => (
        <div key={k.label} className="kpi-card">
          <div style={{ fontSize: 12, color: '#94A3B8', marginBottom: 6,
            textTransform: 'uppercase', letterSpacing: '0.5px' }}>{k.label}</div>
          <div style={{ fontSize: 28, fontWeight: 700, color: k.color,
            marginBottom: 4 }}>{k.value}</div>
          <div style={{ fontSize: 12, color: '#64748B' }}>{k.sub}</div>
        </div>
      ))}
    </>
  );
}