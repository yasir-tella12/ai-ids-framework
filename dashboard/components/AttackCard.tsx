'use client';
import { useEffect, useState } from 'react';
import { ENDPOINTS } from '@/lib/endpoint';

const DESCRIPTIONS: Record<string, { desc: string; action: string }> = {
  'DDoS':                             { desc: 'Floods a target with traffic from multiple compromised devices, causing service disruption.', action: 'Block source IPs and enable rate limiting immediately.' },
  'DoS Hulk':                         { desc: 'High-volume HTTP GET flood that overwhelms web server resources rapidly.', action: 'Enable HTTP request throttling and web application firewall rules.' },
  'DoS Slowloris':                    { desc: 'Keeps many connections open to exhaust server connection limits slowly.', action: 'Reduce connection timeout thresholds and limit concurrent connections per IP.' },
  'DoS GoldenEye':                    { desc: 'HTTP DoS attack targeting keep-alive and no-cache headers.', action: 'Configure server to reject excessive keep-alive connections.' },
  'DoS Slowhttptest':                 { desc: 'Slow-rate HTTP attack exploiting server timeout configurations.', action: 'Lower minimum transfer rate thresholds for incoming connections.' },
  'FTP-Patator':                      { desc: 'Brute-force attack against FTP authentication credentials.', action: 'Enforce account lockout policies and consider disabling FTP.' },
  'PortScan':                         { desc: 'Systematic scan of ports to discover open services on the host.', action: 'Investigate scanning source and review exposed service list.' },
  'Bot':                              { desc: 'Compromised host running automated malicious tasks under remote control.', action: 'Isolate the host and investigate for malware infection.' },
  'Heartbleed':                       { desc: 'Exploits OpenSSL vulnerability to read server memory and extract secrets.', action: 'Patch OpenSSL immediately and rotate all certificates and keys.' },
  'Infiltration':                     { desc: 'Attacker penetrates network perimeter and moves laterally inside.', action: 'Isolate affected segments and conduct immediate incident response.' },
  'Web Attack - Brute Force':         { desc: 'Repeated login attempts to guess valid web application credentials.', action: 'Enable MFA and implement CAPTCHA on login endpoints.' },
  'Rare Attack (XSS / SQLi / Command Injection)': { desc: 'Web attacks injecting malicious scripts or SQL into application inputs.', action: 'Review and sanitise all user inputs. Apply WAF rules.' },
};

const SEV_COLOR: Record<string, string> = {
  CRITICAL: 'var(--danger)', HIGH: 'var(--warning)',
  MEDIUM: '#f97316', LOW: 'var(--success)',
};

export default function AttackCard() {
  const [attacks, setAttacks] = useState<{ name: string; count: number; severity: string }[]>([]);
  const [idx,     setIdx]     = useState(0);

  useEffect(() => {
    const id = setInterval(async () => {
      try {
        const { results } = await fetch(ENDPOINTS.DETECT_RESULTS).then(r => r.json());
        if (!results?.length) return;
        const counts: Record<string, { count: number; severity: string }> = {};
        for (const r of results) {
          if (r.severity === 'BENIGN') continue;
          if (!counts[r.prediction]) counts[r.prediction] = { count: 0, severity: r.severity };
          counts[r.prediction].count++;
        }
        setAttacks(Object.entries(counts)
          .map(([name, { count, severity }]) => ({ name, count, severity }))
          .sort((a, b) => b.count - a.count));
      } catch { /* ignore */ }
    }, 3000);
    return () => clearInterval(id);
  }, []);

  if (attacks.length === 0) {
    return (
      <div className="card" style={{ display: 'flex', flexDirection: 'column',
        gap: 16, minHeight: 160 }}>
        <h3>Severity Guide</h3>
        {[
          { sev: 'MEDIUM',   title: 'Suspicious activity observed',    desc: 'Unusual activity; monitor closely and review logs.' },
          { sev: 'HIGH',     title: 'Potential compromise detected',   desc: 'Likely attack signs; investigate and respond quickly.' },
          { sev: 'CRITICAL', title: 'Immediate action required',       desc: 'Severe threat detected; contain the system immediately.' },
        ].map(({ sev, title, desc }) => (
          <div key={sev} style={{ background: '#1a1f29', border: `1px solid ${SEV_COLOR[sev]}33`,
            borderRadius: 10, padding: '12px 14px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
              <strong style={{ color: SEV_COLOR[sev], fontSize: 14 }}>{title}</strong>
              <span style={{ background: SEV_COLOR[sev], color: '#fff', fontSize: 11,
                padding: '2px 8px', borderRadius: 9, fontWeight: 600 }}>{sev}</span>
            </div>
            <p style={{ fontSize: 12, color: '#94A3B8' }}>{desc}</p>
          </div>
        ))}
      </div>
    );
  }

  const current = attacks[idx % attacks.length];
  const info    = DESCRIPTIONS[current.name] ?? {
    desc:   'Unknown attack pattern detected.',
    action: 'Investigate the source IP and review network logs.',
  };

  return (
    <div className="card" style={{ display: 'flex', flexDirection: 'column',
      gap: 16, minHeight: 260 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <h3>Attack Types</h3>
        <span style={{ fontSize: 12, color: '#64748B' }}>{attacks.length} detected</span>
      </div>

      {/* Attack detail */}
      <div style={{ background: '#1a1f29', border: `1px solid ${SEV_COLOR[current.severity]}44`,
        borderRadius: 14, padding: '16px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between',
          alignItems: 'flex-start', marginBottom: 10 }}>
          <strong style={{ color: SEV_COLOR[current.severity], fontSize: 16 }}>
            {current.name}
          </strong>
          <span style={{ background: SEV_COLOR[current.severity], color: '#fff',
            fontSize: 11, padding: '1px 1px', borderRadius: 999,
            fontWeight: 600, whiteSpace: 'nowrap', marginLeft: 8 }}>
            {current.severity}
          </span>
        </div>
        <p style={{ fontSize: 13, color: '#CBD5E1', lineHeight: 1.6, marginBottom: 10 }}>
          {info.desc}
        </p>
        <div style={{ background: '#0f1623', borderRadius: 8, padding: '10px 12px',
          borderLeft: `3px solid ${SEV_COLOR[current.severity]}` }}>
          <div style={{ fontSize: 11, color: '#64748B', marginBottom: 4 }}>RECOMMENDED ACTION</div>
          <p style={{ fontSize: 12, color: '#94A3B8' }}>{info.action}</p>
        </div>
        <div style={{ marginTop: 10, fontSize: 12, color: '#64748B' }}>
          Detected <strong style={{ color: '#fff' }}>{current.count}</strong> time{current.count !== 1 ? 's' : ''} in this run
        </div>
      </div>

      {/* Navigation */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <button onClick={() => setIdx(i => Math.max(0, i - 1))}
          disabled={idx === 0}
          style={{ background: '#252B34', border: '1px solid #434C59',
            borderRadius: 8, padding: '6px 14px', color: '#fff',
            cursor: idx === 0 ? 'not-allowed' : 'pointer', opacity: idx === 0 ? 0.4 : 1 }}>←</button>
        <span style={{ fontSize: 12, color: '#64748B' }}>
          {idx + 1} / {attacks.length}
        </span>
        <button onClick={() => setIdx(i => Math.min(attacks.length - 1, i + 1))}
          disabled={idx >= attacks.length - 1}
          style={{ background: '#252B34', border: '1px solid #434C59',
            borderRadius: 8, padding: '6px 14px', color: '#fff',
            cursor: idx >= attacks.length - 1 ? 'not-allowed' : 'pointer',
            opacity: idx >= attacks.length - 1 ? 0.4 : 1 }}>→</button>
      </div>
    </div>
  );
}