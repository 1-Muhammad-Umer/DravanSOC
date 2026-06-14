import React from 'react';
import { Navigate } from 'react-router-dom';
import { useAuthStore } from '../../store/authStore';
import { Shield, Activity, Lock } from 'lucide-react';

export default function AuthLayout({ children }) {
  const { isAuthenticated } = useAuthStore();
  if (isAuthenticated) return <Navigate to="/dashboard" replace />;

  return (
    <div style={{ minHeight: '100vh', display: 'flex', background: 'var(--bg-base)' }}>
      {/* Left panel — branding */}
      <div style={{
        flex: 1, display: 'none',
        flexDirection: 'column',
        justifyContent: 'center',
        padding: '60px 80px',
        background: 'linear-gradient(160deg, #071428 0%, #0c1f3a 100%)',
        borderRight: '1px solid var(--border)',
        position: 'relative',
        overflow: 'hidden',
      }} className="auth-left">
        {/* Decorative grid */}
        <div style={{
          position: 'absolute', inset: 0,
          backgroundImage: `linear-gradient(var(--border) 1px, transparent 1px), linear-gradient(90deg, var(--border) 1px, transparent 1px)`,
          backgroundSize: '40px 40px',
          opacity: 0.4,
        }} />

        <div style={{ position: 'relative', zIndex: 1 }}>
          {/* Logo */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 14, marginBottom: 60 }}>
            <img
              src="/dravon-logo.png"
              alt="DravonSOC"
              style={{ width: 48, height: 48, objectFit: 'contain', flexShrink: 0 }}
              onError={(e) => { e.target.style.display = 'none'; }}
            />
            <div>
              <div style={{ fontSize: 22, fontWeight: 800, color: '#e2e8f0', letterSpacing: '-0.03em' }}>DravonSOC</div>
              <div style={{ fontSize: 11, color: 'var(--accent)', fontFamily: 'var(--font-mono)', textTransform: 'uppercase', letterSpacing: '0.12em' }}>Autonomous AI SOC Platform</div>
            </div>
          </div>

          <h1 style={{ fontSize: 38, fontWeight: 800, color: '#e2e8f0', lineHeight: 1.2, marginBottom: 20, letterSpacing: '-0.03em' }}>
            Enterprise-grade<br />
            <span style={{ color: 'var(--accent)' }}>AI-Powered</span><br />
            Security Operations
          </h1>
          <p style={{ fontSize: 16, color: 'var(--text-secondary)', lineHeight: 1.7, marginBottom: 48 }}>
            Detect, analyze, and respond to threats autonomously with
            multi-agent AI that never sleeps.
          </p>

          {/* Feature bullets */}
          {[
            { icon: Shield,   label: 'Real-time threat detection across all log sources' },
            { icon: Activity, label: 'AI agents analyze and correlate incidents 24/7' },
            { icon: Lock,     label: 'SOAR automation with human approval workflow' },
          ].map(({ icon: Icon, label }, i) => (
            <div key={i} style={{ display: 'flex', alignItems: 'flex-start', gap: 12, marginBottom: 20 }}>
              <div style={{
                width: 32, height: 32, borderRadius: 8, flexShrink: 0,
                background: 'var(--accent-dim)', border: '1px solid var(--border-hover)',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
              }}>
                <Icon size={16} color="var(--accent)" />
              </div>
              <span style={{ color: 'var(--text-secondary)', fontSize: 14, lineHeight: 1.5, paddingTop: 6 }}>{label}</span>
            </div>
          ))}

          {/* Stats row */}
          <div style={{ display: 'flex', gap: 32, marginTop: 48, paddingTop: 32, borderTop: '1px solid var(--border)' }}>
            {[['99.9%', 'Uptime SLA'], ['<2min', 'Alert MTTD'], ['500M+', 'Daily Events']].map(([val, lbl]) => (
              <div key={lbl}>
                <div style={{ fontSize: 22, fontWeight: 800, color: 'var(--accent)', fontFamily: 'var(--font-mono)' }}>{val}</div>
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{lbl}</div>
              </div>
            ))}
          </div>

          {/* Company */}
          <div style={{ marginTop: 40, fontSize: 12, color: 'var(--text-muted)' }}>
            A product by <span style={{ color: 'var(--text-secondary)', fontWeight: 600 }}>WBMAUK</span>
          </div>
        </div>
      </div>

      {/* Right panel — auth form */}
      <div style={{
        width: '100%', maxWidth: 480,
        display: 'flex', flexDirection: 'column', justifyContent: 'center',
        padding: '40px 48px',
      }}>
        {/* Mobile logo */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 40 }} className="mobile-logo">
          <img
            src="/dravon-logo.png"
            alt="DravonSOC"
            style={{ width: 34, height: 34, objectFit: 'contain' }}
            onError={(e) => { e.target.style.display = 'none'; }}
          />
          <div>
            <div style={{ fontSize: 15, fontWeight: 700, color: 'var(--text-primary)', letterSpacing: '-0.02em' }}>DravonSOC</div>
            <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>by WBMAUK</div>
          </div>
        </div>

        {children}
      </div>

      <style>{`
        @media (min-width: 900px) {
          .auth-left { display: flex !important; }
          .mobile-logo { display: none !important; }
        }
      `}</style>
    </div>
  );
}
