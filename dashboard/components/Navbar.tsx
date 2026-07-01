'use client';
import { useEffect, useState } from 'react';
import { Bell, User } from 'lucide-react';
import { ENDPOINTS } from '@/lib/endpoint';

export default function Navbar() {
  const [ready, setReady] = useState<boolean | null>(null);

  useEffect(() => {
    fetch(ENDPOINTS.STATUS)
      .then(r => r.json())
      .then(d => setReady(d.model_ready))
      .catch(() => setReady(false));
  }, []);

  const dot = ready === null ? '#888'
            : ready ? 'var(--success)'
            : 'var(--danger)';
  const label = ready === null ? 'Checking...'
              : ready ? 'Model Ready'
              : 'Model Not Found';

  return (
    <div className="navbar">
      <div className="navbar-left">
        <h1>Dashboard</h1>
        <div className="model-status">
          <span style={{ width: 9, height: 9, borderRadius: '50%',
            background: dot, display: 'inline-block',
            boxShadow: ready ? `0 0 6px ${dot}` : 'none' }} />
          <span style={{ fontSize: 13 }}>{label}</span>
        </div>
      </div>
      <div className="navbar-right">
        <button className="notification-btn"><Bell size={20} /></button>
        <button className="profile-btn">
          <div className="profile-avatar">A</div>
          Admin
        </button>
      </div>
    </div>
  );
}