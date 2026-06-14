import React, { useState, useEffect } from 'react';
import { Outlet, NavLink, useLocation, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  LayoutDashboard, ShieldAlert, Bell, Bot, Globe, CheckSquare,
  BookOpen, FileText, ScrollText, Settings, Users, LogOut,
  ChevronLeft, ChevronRight, Menu, X, Search, User,
  ClipboardList, AlertTriangle, UserCheck, Monitor, Crosshair, BarChart2,
  HelpCircle, FlaskConical, Plug, Sparkles, Mail,
} from 'lucide-react';
import { useAuthStore } from '../../store/authStore';
import { useSocketStore } from '../../store/socketStore';
import toast from 'react-hot-toast';
import api from '../../utils/api';

const NAV_ITEMS = [
  { icon: LayoutDashboard, label: 'Dashboard',      path: '/dashboard' },
  { icon: ShieldAlert,    label: 'Incidents',       path: '/incidents' },
  { icon: Bell,           label: 'Alerts',          path: '/alerts' },
  { icon: Bot,            label: 'AI Agents',       path: '/agents' },
  { icon: Sparkles,       label: 'AI Assistant',    path: '/ai-assistant' },
  { icon: Globe,          label: 'Threat Intel',    path: '/threat-intel' },
  { icon: CheckSquare,    label: 'Approvals',       path: '/approvals' },
  { icon: BookOpen,       label: 'Playbooks',       path: '/playbooks' },
  { icon: FileText,       label: 'Reports',         path: '/reports' },
  { icon: ScrollText,     label: 'Log Explorer',    path: '/logs' },
  { icon: UserCheck,      label: 'UEBA',            path: '/ueba' },
  { icon: Monitor,        label: 'XDR',             path: '/xdr' },
  { icon: Crosshair,      label: 'MITRE ATT&CK',    path: '/mitre' },
  { icon: BarChart2,      label: 'Executive',        path: '/executive' },
  { divider: true },
  { icon: Plug,           label: 'Connectors',      path: '/connectors' },
  { icon: ClipboardList,  label: 'Audit Trail',     path: '/audit',         roles: ['super_admin','admin','auditor'] },
  { icon: Users,          label: 'Admin',           path: '/admin',         roles: ['super_admin','admin'] },
  { icon: Settings,       label: 'Settings',        path: '/settings' },
  { icon: HelpCircle,     label: 'Documentation',   path: '/docs' },
];

export default function AppLayout() {
  const [collapsed, setCollapsed]   = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const { user, logout } = useAuthStore();
  const navigate = useNavigate();
  const location = useLocation();

  useEffect(() => { setMobileOpen(false); }, [location.pathname]);

  const handleLogout = async () => {
    await logout();
    navigate('/login');
    toast.success('Logged out successfully');
  };

  const canAccess = (item) => {
    if (item.roles && !item.roles.includes(user?.role)) return false;
    return true;
  };

  return (
    <div style={{ display: 'flex', height: '100vh', overflow: 'hidden', background: 'var(--bg-base)' }}>
      {/* Mobile overlay */}
      {mobileOpen && (
        <div
          onClick={() => setMobileOpen(false)}
          style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.6)', zIndex: 40 }}
        />
      )}

      {/* Sidebar */}
      <aside style={{
        width: collapsed ? '64px' : '240px',
        minWidth: collapsed ? '64px' : '240px',
        background: 'var(--bg-surface)',
        borderRight: '1px solid var(--border)',
        display: 'flex',
        flexDirection: 'column',
        transition: 'width 200ms ease, min-width 200ms ease',
        overflow: 'hidden',
        zIndex: 50,
        position: 'relative',
      }}>
        {/* Logo */}
        <div style={{
          height: '60px',
          display: 'flex',
          alignItems: 'center',
          padding: '0 14px',
          gap: '10px',
          borderBottom: '1px solid var(--border)',
          flexShrink: 0,
        }}>
          <img
            src="/dravon-logo.png"
            alt="DravonSOC"
            style={{ width: 32, height: 32, objectFit: 'contain', flexShrink: 0 }}
            onError={(e) => { e.target.style.display = 'none'; }}
          />
          {!collapsed && (
            <div>
              <div style={{ fontWeight: 700, fontSize: 14, color: 'var(--text-primary)', letterSpacing: '-0.02em' }}>
                DravonSOC
              </div>
              <div style={{ fontSize: 9, color: 'var(--accent)', fontFamily: 'var(--font-mono)', textTransform: 'uppercase', letterSpacing: '0.1em' }}>
                by WBMAUK
              </div>
            </div>
          )}
        </div>

        {/* Nav items */}
        <nav style={{ flex: 1, overflowY: 'auto', overflowX: 'hidden', padding: '12px 8px' }}>
          {NAV_ITEMS.map((item, i) => {
            if (item.divider) return <div key={i} style={{ height: 1, background: 'var(--border)', margin: '8px 8px' }} />;
            if (!canAccess(item)) return null;

            return (
              <NavLink
                key={item.path}
                to={item.path}
                title={collapsed ? item.label : undefined}
                style={({ isActive }) => ({
                  display: 'flex',
                  alignItems: 'center',
                  gap: '10px',
                  padding: '9px 12px',
                  borderRadius: 'var(--radius-md)',
                  marginBottom: 2,
                  color: isActive ? 'var(--accent)' : 'var(--text-secondary)',
                  background: isActive ? 'var(--accent-dim)' : 'transparent',
                  fontWeight: isActive ? 600 : 400,
                  fontSize: 13,
                  transition: 'all var(--transition)',
                  textDecoration: 'none',
                  whiteSpace: 'nowrap',
                  overflow: 'hidden',
                })}
                className={({ isActive }) => isActive ? '' : 'nav-item'}
              >
                {({ isActive }) => (
                  <>
                    <item.icon
                      size={17}
                      style={{ flexShrink: 0, color: isActive ? 'var(--accent)' : 'var(--text-muted)' }}
                    />
                    {!collapsed && <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>{item.label}</span>}
                  </>
                )}
              </NavLink>
            );
          })}
        </nav>

        {/* User section */}
        <div style={{ padding: '12px 8px', borderTop: '1px solid var(--border)', flexShrink: 0 }}>
          <div style={{
            display: 'flex', alignItems: 'center', gap: 10,
            padding: '8px 12px', borderRadius: 'var(--radius-md)',
            overflow: 'hidden',
          }}>
            <div style={{
              width: 30, height: 30, borderRadius: '50%',
              background: 'linear-gradient(135deg, var(--accent), #0284c7)',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              fontSize: 12, fontWeight: 700, color: '#fff', flexShrink: 0,
            }}>
              {user?.firstName?.[0]}{user?.lastName?.[0]}
            </div>
            {!collapsed && (
              <div style={{ flex: 1, overflow: 'hidden' }}>
                <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-primary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {user?.firstName} {user?.lastName}
                </div>
                <div style={{ fontSize: 11, color: 'var(--text-muted)', textTransform: 'capitalize' }}>{user?.role}</div>
              </div>
            )}
            {!collapsed && (
              <button onClick={handleLogout} title="Logout" style={{
                background: 'none', border: 'none', cursor: 'pointer',
                color: 'var(--text-muted)', padding: 4, borderRadius: 6,
                display: 'flex', alignItems: 'center',
              }}>
                <LogOut size={15} />
              </button>
            )}
          </div>
        </div>

        {/* Collapse toggle */}
        <button
          onClick={() => setCollapsed(!collapsed)}
          style={{
            position: 'absolute', bottom: 80, right: -12,
            width: 24, height: 24, borderRadius: '50%',
            background: 'var(--bg-elevated)', border: '1px solid var(--border)',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            cursor: 'pointer', color: 'var(--text-secondary)', zIndex: 10,
          }}
        >
          {collapsed ? <ChevronRight size={12} /> : <ChevronLeft size={12} />}
        </button>
      </aside>

      {/* Main content */}
      <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
        {/* Topbar */}
        <header style={{
          height: '60px',
          background: 'var(--bg-surface)',
          borderBottom: '1px solid var(--border)',
          display: 'flex',
          alignItems: 'center',
          padding: '0 24px',
          gap: 16,
          flexShrink: 0,
        }}>
          {/* Search */}
          <div style={{ flex: 1, maxWidth: 400, position: 'relative' }}>
            <Search size={14} style={{ position: 'absolute', left: 10, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
            <input
              placeholder="Search incidents, alerts, IPs…"
              style={{
                width: '100%',
                background: 'var(--bg-raised)',
                border: '1px solid var(--border)',
                borderRadius: 'var(--radius-md)',
                padding: '7px 12px 7px 32px',
                color: 'var(--text-primary)',
                fontSize: 13,
                outline: 'none',
                fontFamily: 'var(--font-sans)',
              }}
              onFocus={(e) => e.target.style.borderColor = 'var(--accent)'}
              onBlur={(e) => e.target.style.borderColor = 'var(--border)'}
            />
          </div>

          {/* Right side */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginLeft: 'auto' }}>
            <LiveIndicator />
            <AIStatusBadge />
            {['super_admin','admin'].includes(user?.role) && <DemoButton />}
            {['super_admin','admin'].includes(user?.role) && (
              <a href="http://localhost:8025" target="_blank" rel="noopener noreferrer"
                title="Email Inbox (Mailhog) — view sent alert notifications"
                style={{
                  display: 'flex', alignItems: 'center', gap: 5,
                  padding: '5px 10px', borderRadius: 8,
                  background: 'var(--bg-raised)', border: '1px solid var(--border)',
                  color: 'var(--text-secondary)', fontSize: 11,
                  textDecoration: 'none', cursor: 'pointer',
                }}>
                <Mail size={13} /> Inbox
              </a>
            )}
            <OrgBadge orgName={user?.orgName} />
          </div>
        </header>

        {/* Page content */}
        <main style={{ flex: 1, overflowY: 'auto', padding: '24px' }} className="animate-fade-in">
          <Outlet />
        </main>
      </div>

      <style>{`
        .nav-item:hover {
          background: var(--bg-raised) !important;
          color: var(--text-primary) !important;
        }
      `}</style>
    </div>
  );
}

function AIStatusBadge() {
  const { data } = useQuery({
    queryKey: ['ai-status'],
    queryFn: () => api.get('/ai/status').then(r => r.data),
    staleTime: 60_000,
    refetchInterval: 60_000,
    retry: false,
  });

  const available = data?.available;
  const ok = data?.ok !== false; // undefined (not pinged) counts as ok
  const label = !available
    ? 'AI: Not Configured'
    : `AI: ${data.provider?.charAt(0).toUpperCase()}${data.provider?.slice(1)}`;
  const color = available && ok ? 'var(--success)' : available ? 'var(--warning)' : 'var(--text-muted)';

  return (
    <div
      title={available ? `Model: ${data.model}${data.latency_ms ? ` · ${data.latency_ms}ms` : ''}` : 'No AI provider configured — agents run in rule-based mode'}
      style={{
        display: 'flex', alignItems: 'center', gap: 6,
        padding: '4px 10px', borderRadius: 'var(--radius-md)',
        background: 'var(--bg-raised)', border: '1px solid var(--border)',
        fontSize: 11, fontFamily: 'var(--font-mono)', color,
      }}
    >
      <Sparkles size={12} />
      {label}
    </div>
  );
}

function DemoButton() {
  const [open, setOpen]       = useState(false);
  const [loading, setLoading] = useState(false);
  const [result, setResult]   = useState(null);

  const ATTACKS = [
    { id: 'brute_force',       label: 'Brute Force Attack' },
    { id: 'ransomware',        label: 'Ransomware' },
    { id: 'lateral_movement',  label: 'Lateral Movement' },
    { id: 'c2_beacon',         label: 'C2 Beacon' },
    { id: 'insider_threat',    label: 'Insider Threat' },
  ];

  const run = async (action, attackType = null) => {
    setLoading(true);
    setResult(null);
    try {
      let res;
      if (action === 'simulate') {
        res = await api.post('/demo/simulate', { attack_type: attackType });
        setResult(`✓ Simulated ${attackType.replace(/_/g,' ')}: ${res.data.alerts_created} alerts, 1 incident`);
      } else if (action === 'seed') {
        res = await api.post('/demo/seed');
        setResult(`✓ Seeded: ${res.data.alerts} alerts, ${res.data.incidents} incidents, ${res.data.iocs} IOCs`);
      } else if (action === 'reset') {
        res = await api.delete('/demo/reset');
        setResult(`✓ Cleared ${res.data.alerts_deleted} demo alerts`);
      }
    } catch (e) {
      setResult('✗ ' + (e.response?.data?.error || e.message));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ position: 'relative' }}>
      <button
        onClick={() => setOpen(!open)}
        style={{
          display: 'flex', alignItems: 'center', gap: 6,
          padding: '5px 12px', borderRadius: '8px',
          background: open ? 'rgba(168,85,247,0.2)' : 'rgba(168,85,247,0.1)',
          border: '1px solid rgba(168,85,247,0.3)',
          color: '#c084fc', fontSize: 12, fontWeight: 600,
          cursor: 'pointer', transition: 'all 0.15s',
        }}
      >
        <FlaskConical size={13} />
        Demo
      </button>

      {open && (
        <div style={{
          position: 'absolute', right: 0, top: '100%', marginTop: 8,
          width: 280, background: '#0f172a', border: '1px solid rgba(255,255,255,0.1)',
          borderRadius: 12, padding: 16, zIndex: 100,
          boxShadow: '0 20px 40px rgba(0,0,0,0.5)',
        }}>
          <div style={{ fontSize: 12, fontWeight: 700, color: '#c084fc', marginBottom: 12, display: 'flex', alignItems: 'center', gap: 6 }}>
            <FlaskConical size={13} /> Demo Controls
          </div>

          <div style={{ fontSize: 11, color: '#94a3b8', marginBottom: 8, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.05em' }}>
            Simulate Attack
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4, marginBottom: 12 }}>
            {ATTACKS.map(a => (
              <button
                key={a.id}
                disabled={loading}
                onClick={() => run('simulate', a.id)}
                style={{
                  textAlign: 'left', padding: '6px 10px', borderRadius: 6,
                  background: 'rgba(255,255,255,0.05)', border: '1px solid rgba(255,255,255,0.08)',
                  color: '#cbd5e1', fontSize: 12, cursor: 'pointer', transition: 'all 0.1s',
                  opacity: loading ? 0.5 : 1,
                }}
                onMouseEnter={e => e.target.style.background = 'rgba(168,85,247,0.15)'}
                onMouseLeave={e => e.target.style.background = 'rgba(255,255,255,0.05)'}
              >
                {a.label}
              </button>
            ))}
          </div>

          <div style={{ display: 'flex', gap: 6 }}>
            <button
              disabled={loading}
              onClick={() => run('seed')}
              style={{
                flex: 1, padding: '7px', borderRadius: 6,
                background: 'rgba(16,185,129,0.1)', border: '1px solid rgba(16,185,129,0.2)',
                color: '#34d399', fontSize: 11, fontWeight: 600, cursor: 'pointer',
                opacity: loading ? 0.5 : 1,
              }}
            >
              Seed 30d Data
            </button>
            <button
              disabled={loading}
              onClick={() => run('reset')}
              style={{
                flex: 1, padding: '7px', borderRadius: 6,
                background: 'rgba(239,68,68,0.1)', border: '1px solid rgba(239,68,68,0.2)',
                color: '#f87171', fontSize: 11, fontWeight: 600, cursor: 'pointer',
                opacity: loading ? 0.5 : 1,
              }}
            >
              Reset Demo
            </button>
          </div>

          {result && (
            <div style={{
              marginTop: 10, padding: '6px 10px', borderRadius: 6,
              background: result.startsWith('✓') ? 'rgba(16,185,129,0.1)' : 'rgba(239,68,68,0.1)',
              color: result.startsWith('✓') ? '#34d399' : '#f87171',
              fontSize: 11,
            }}>
              {result}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function LiveIndicator() {
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11, color: 'var(--success)', fontFamily: 'var(--font-mono)' }}>
      <div className="live-dot" />
      LIVE
    </div>
  );
}

function OrgBadge({ orgName }) {
  return (
    <div style={{
      padding: '4px 10px', borderRadius: 'var(--radius-md)',
      background: 'var(--bg-raised)', border: '1px solid var(--border)',
      fontSize: 12, color: 'var(--text-secondary)', fontWeight: 500,
      maxWidth: 180, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
    }}>
      {orgName}
    </div>
  );
}
