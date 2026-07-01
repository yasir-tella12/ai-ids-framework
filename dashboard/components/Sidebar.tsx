'use client';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { LayoutDashboard, History, Settings, HelpCircle, LogOut } from 'lucide-react';

const NAV = [
  { href: '/',        label: 'Dashboard', icon: LayoutDashboard },
  { href: '/history', label: 'History',   icon: History },
];

const BOTTOM = [
  { href: '/settings', label: 'Settings', icon: Settings },
  { href: '/help',     label: 'Help',     icon: HelpCircle },
];

export default function Sidebar() {
  const path = usePathname();
  return (
    <aside className="sidebar">
      <div>
        <div className="logo-section">
          <span style={{ fontSize: 26, fontWeight: 900, color: 'var(--primary)',
            letterSpacing: '-1px' }}>AI.IDS</span>
        </div>
        <nav className="sidebar-nav">
          {NAV.map(({ href, label, icon: Icon }) => (
            <Link key={href} href={href}
              className={`nav-item ${path === href ? 'active' : ''}`}>
              <Icon size={20} />{label}
            </Link>
          ))}
        </nav>
      </div>
      <div className="sidebar-bottom">
        {BOTTOM.map(({ href, label, icon: Icon }) => (
          <Link key={href} href={href} className="nav-item">
            <Icon size={18} />{label}
          </Link>
        ))}
        <div className="logout">
          <a href="#" className="logout-btn">
            <LogOut size={18} />Log-out
          </a>
        </div>
      </div>
    </aside>
  );
}