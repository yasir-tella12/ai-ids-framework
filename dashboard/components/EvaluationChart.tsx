'use client';
import { useEffect, useState } from 'react';
import { ENDPOINTS } from '@/lib/endpoint';

const LABELS: Record<string, string> = {
  '1_confusion_matrix.png':     'Confusion Matrix',
  '2_per_class_f1.png':         'Per-Class F1',
  '3_detection_rate.png':       'Detection Rate (%)',
  '4_cv_performance.png':       'CV Performance',
  '5_confidence_distribution.png': 'Confidence Distribution',
  '6_class_distribution.png':   'Class Distribution',
  '7_roc_auc.png':              'ROC-AUC',
  '8_feature_importance.png':   'Feature Importance',
  '9_runtime_latency.png':      'Runtime Latency',
};

export default function EvaluationChart() {
  const [charts, setCharts] = useState<string[]>([]);
  const [idx,    setIdx]    = useState(0);

  useEffect(() => {
    fetch(ENDPOINTS.CHARTS)
      .then(r => r.json())
      .then((d: string[]) => { if (Array.isArray(d)) setCharts(d); })
      .catch(() => {});
  }, []);

  if (charts.length === 0) {
    return (
      <div className="card" style={{ minHeight: 380, display: 'flex',
        flexDirection: 'column', alignItems: 'center',
        justifyContent: 'center', gap: 12 }}>
        <div style={{ fontSize: 48 }}>📊</div>
        <h3 style={{ color: '#94A3B8' }}>Evaluation Graphs</h3>
        <p style={{ fontSize: 13, color: '#64748B', textAlign: 'center' }}>
          Run a <strong>Test Detection</strong> to generate evaluation charts.
        </p>
      </div>
    );
  }

  const chart = charts[idx];
  const label = LABELS[chart] ?? chart.replace('.png', '').replace(/_/g, ' ');

  return (
    <div className="card" style={{ minHeight: 380 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between',
        alignItems: 'center', marginBottom: 14 }}>
        <h3>Evaluation Graphs</h3>
        <span style={{ fontSize: 13, color: 'var(--primary)', fontWeight: 600 }}>
          {label}
        </span>
      </div>

      <img
        src={`${ENDPOINTS.PLOTS_BASE}/${chart}`}
        alt={label}
        style={{ width: '100%', borderRadius: 12,
          objectFit: 'contain', maxHeight: 290,
          background: '#111827' }}
      />

      {/* Navigation */}
      <div style={{ display: 'flex', justifyContent: 'space-between',
        alignItems: 'center', marginTop: 14 }}>
        <button onClick={() => setIdx(i => Math.max(0, i - 1))}
          disabled={idx === 0}
          style={{ background: '#252B34', border: '1px solid #434C59',
            borderRadius: 8, padding: '6px 16px', color: '#fff',
            cursor: idx === 0 ? 'not-allowed' : 'pointer',
            opacity: idx === 0 ? 0.4 : 1 }}>←</button>
        <span style={{ fontSize: 12, color: '#64748B' }}>
          Chart {idx + 1} of {charts.length}
        </span>
        <button onClick={() => setIdx(i => Math.min(charts.length - 1, i + 1))}
          disabled={idx === charts.length - 1}
          style={{ background: '#252B34', border: '1px solid #434C59',
            borderRadius: 8, padding: '6px 16px', color: '#fff',
            cursor: idx === charts.length - 1 ? 'not-allowed' : 'pointer',
            opacity: idx === charts.length - 1 ? 0.4 : 1 }}>→</button>
      </div>
    </div>
  );
}