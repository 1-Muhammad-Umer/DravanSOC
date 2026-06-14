import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  AreaChart, Area, BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid,
} from 'recharts';
import {
  Shield, AlertTriangle, Clock, TrendingUp, Download, FileText,
  RefreshCw, ChevronRight, CheckCircle, XCircle, Bot,
} from 'lucide-react';
import { format, parseISO } from 'date-fns';
import api from '../utils/api';
import toast from 'react-hot-toast';

const SEVERITY_COLOR = { critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#3b82f6' };

const GRADE_CONFIG = {
  A: { color: '#10b981', bg: 'rgba(16,185,129,0.12)', label: 'Excellent' },
  B: { color: '#22d3ee', bg: 'rgba(34,211,238,0.12)', label: 'Good' },
  C: { color: '#f59e0b', bg: 'rgba(245,158,11,0.12)', label: 'Fair' },
  D: { color: '#f97316', bg: 'rgba(249,115,22,0.12)', label: 'Poor' },
  F: { color: '#ef4444', bg: 'rgba(239,68,68,0.12)',  label: 'Critical' },
};

const PERIOD_OPTIONS = [
  { label: '7d',  value: 7  },
  { label: '30d', value: 30 },
  { label: '90d', value: 90 },
];

function formatMinutes(mins) {
  if (mins == null) return 'N/A';
  if (mins < 60) return `${mins}m`;
  const h = Math.floor(mins / 60);
  const m = mins % 60;
  return m > 0 ? `${h}h ${m}m` : `${h}h`;
}

const CustomTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null;
  return (
    <div style={{
      background: 'var(--bg-elevated)', border: '1px solid var(--border)',
      borderRadius: 8, padding: '10px 14px', fontSize: 11,
    }}>
      <div style={{ color: 'var(--text-muted)', marginBottom: 6 }}>{label}</div>
      {payload.map(p => (
        <div key={p.name} style={{ color: p.color, fontFamily: 'var(--font-mono)', fontWeight: 600 }}>
          {p.name}: {p.value}
        </div>
      ))}
    </div>
  );
};

// ── Posture Score Ring ────────────────────────────────────────────────────────
function PostureRing({ score, grade, label }) {
  const gc    = GRADE_CONFIG[grade] || GRADE_CONFIG.F;
  const angle = (score / 100) * 283;    // SVG circle circumference ≈ 283 (r=45)
  return (
    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 8 }}>
      <svg width={130} height={130} viewBox="0 0 130 130">
        {/* Track */}
        <circle cx={65} cy={65} r={45} fill="none" stroke="var(--bg-elevated)" strokeWidth={10} />
        {/* Progress */}
        <circle
          cx={65} cy={65} r={45} fill="none"
          stroke={gc.color} strokeWidth={10}
          strokeDasharray={`${angle} 283`}
          strokeLinecap="round"
          transform="rotate(-90 65 65)"
          style={{ transition: 'stroke-dasharray 0.6s ease' }}
        />
        {/* Grade */}
        <text x={65} y={60} textAnchor="middle" fill={gc.color} fontSize={30} fontFamily="sans-serif" fontWeight="bold">
          {grade}
        </text>
        {/* Score */}
        <text x={65} y={78} textAnchor="middle" fill="#94a3b8" fontSize={12} fontFamily="sans-serif">
          {score}/100
        </text>
      </svg>
      <div style={{ textAlign: 'center' }}>
        <div style={{ fontWeight: 700, fontSize: 14, color: gc.color }}>{label}</div>
        <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Security Posture</div>
      </div>
    </div>
  );
}

// ── Deduction Bar ─────────────────────────────────────────────────────────────
function DeductionRow({ label, value, max }) {
  if (value === 0) return null;
  const pct = Math.min(100, (value / max) * 100);
  return (
    <div style={{ marginBottom: 8 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, marginBottom: 3 }}>
        <span style={{ color: 'var(--text-secondary)' }}>{label}</span>
        <span style={{ color: 'var(--danger)', fontFamily: 'var(--font-mono)', fontWeight: 700 }}>-{value}pts</span>
      </div>
      <div style={{ height: 4, background: 'var(--bg-elevated)', borderRadius: 2, overflow: 'hidden' }}>
        <div style={{ height: '100%', width: `${pct}%`, background: 'var(--danger)', borderRadius: 2, transition: 'width 0.4s ease' }} />
      </div>
    </div>
  );
}

export default function ExecutivePage() {
  const [period,      setPeriod]      = useState(30);
  const [downloading, setDownloading] = useState(false);
  const [soc2Loading, setSoc2Loading] = useState(false);

  const { data: kpis,    isLoading: kpiLoading, refetch: refetchKPIs } = useQuery({
    queryKey: ['executive-kpis', period],
    queryFn:  () => api.get(`/executive/kpis?days=${period}`).then(r => r.data),
    refetchInterval: 120_000,
  });

  const { data: posture, isLoading: postureLoading, refetch: refetchPosture } = useQuery({
    queryKey: ['executive-posture'],
    queryFn:  () => api.get('/executive/posture').then(r => r.data),
    refetchInterval: 60_000,
  });

  const { data: risks } = useQuery({
    queryKey: ['executive-risks'],
    queryFn:  () => api.get('/executive/risks').then(r => r.data),
    refetchInterval: 60_000,
  });

  const { data: autonomy } = useQuery({
    queryKey: ['executive-autonomy'],
    queryFn:  () => api.get('/executive/autonomy').then(r => r.data),
    refetchInterval: 120_000,
  });

  const handleRefresh = () => {
    refetchKPIs();
    refetchPosture();
    toast.success('Dashboard refreshed');
  };

  const handleDownloadPDF = async () => {
    setDownloading(true);
    try {
      const response = await api.get(`/executive/report/pdf?days=${period}`, {
        responseType: 'blob',
      });
      const url      = URL.createObjectURL(new Blob([response.data], { type: 'application/pdf' }));
      const link     = document.createElement('a');
      link.href      = url;
      link.download  = `security_report_${new Date().toISOString().slice(0,10)}.pdf`;
      link.click();
      URL.revokeObjectURL(url);
      toast.success('PDF downloaded');
    } catch {
      toast.error('Failed to generate PDF');
    } finally {
      setDownloading(false);
    }
  };

  const handleSOC2Export = async () => {
    setSoc2Loading(true);
    try {
      const response = await api.get('/executive/soc2/export?days=90', {
        responseType: 'blob',
      });
      const url  = URL.createObjectURL(new Blob([response.data], { type: 'application/json' }));
      const link = document.createElement('a');
      link.href  = url;
      link.download = `soc2_evidence_${new Date().toISOString().slice(0,10)}.json`;
      link.click();
      URL.revokeObjectURL(url);
      toast.success('SOC2 evidence exported');
    } catch {
      toast.error('Failed to export SOC2 evidence');
    } finally {
      setSoc2Loading(false);
    }
  };

  const vol     = kpis?.volume || {};
  const slaOk   = kpis?.sla_compliance_pct >= 90;
  const slaWarn = kpis?.sla_compliance_pct >= 70;

  const deductionLabels = {
    critical_incidents: 'Critical open incidents',
    high_incidents:     'High severity open incidents',
    sla_breaches:       'SLA breached incidents',
    stale_alerts:       'Stale critical alerts (>1h)',
    agent_errors:       'AI agents in error state',
    ueba_risk:          'High-risk UEBA users',
    ioc_hits:           'IOC matches (24h)',
    high_fp_rate:       'High false-positive rate',
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>

      {/* Header */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <div>
          <h1 style={{ fontSize: 22, fontWeight: 700, marginBottom: 4 }}>Executive Dashboard</h1>
          <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
            Live security KPIs — real data, no estimates
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          {PERIOD_OPTIONS.map(opt => (
            <button key={opt.value} onClick={() => setPeriod(opt.value)}
              className={`btn btn-sm ${period === opt.value ? 'btn-primary' : 'btn-ghost'}`}>
              {opt.label}
            </button>
          ))}
          <button onClick={handleRefresh} className="btn btn-ghost btn-sm">
            <RefreshCw size={14} /> Refresh
          </button>
          <button onClick={handleDownloadPDF} className="btn btn-ghost btn-sm" disabled={downloading}>
            <FileText size={14} /> {downloading ? 'Generating…' : 'PDF Report'}
          </button>
          <button onClick={handleSOC2Export} className="btn btn-ghost btn-sm" disabled={soc2Loading}>
            <Download size={14} /> {soc2Loading ? 'Exporting…' : 'SOC2 Export'}
          </button>
        </div>
      </div>

      {/* Top row: posture + KPIs */}
      <div style={{ display: 'grid', gridTemplateColumns: '200px 1fr', gap: 16 }}>

        {/* Posture score */}
        <div className="card" style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', padding: '28px 20px', gap: 12 }}>
          {postureLoading ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 12 }}>Calculating…</div>
          ) : posture ? (
            <PostureRing score={posture.score} grade={posture.grade} label={posture.label} />
          ) : null}
        </div>

        {/* KPI grid */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 14 }}>
          {[
            {
              label: 'MTTD',
              value: kpiLoading ? '…' : formatMinutes(kpis?.mttd_minutes),
              sub:   'Mean Time to Detect',
              icon:  Clock,
              color: 'var(--accent)',
            },
            {
              label: 'MTTR',
              value: kpiLoading ? '…' : formatMinutes(kpis?.mttr_minutes),
              sub:   `${kpis?.resolved_count ?? 0} incidents resolved`,
              icon:  TrendingUp,
              color: 'var(--success)',
            },
            {
              label: 'SLA Compliance',
              value: kpiLoading ? '…' : `${kpis?.sla_compliance_pct ?? 0}%`,
              sub:   kpis ? `${kpis.sla_on_time} on-time · ${kpis.sla_breached} breached` : '',
              icon:  slaOk ? CheckCircle : XCircle,
              color: slaOk ? 'var(--success)' : slaWarn ? 'var(--warning)' : 'var(--danger)',
            },
            {
              label: 'Alert Volume',
              value: kpiLoading ? '…' : String(vol.total || 0),
              sub:   kpis ? `${vol.critical || 0} critical · ${vol.fp_rate_pct || 0}% FP` : '',
              icon:  AlertTriangle,
              color: parseInt(vol.critical) > 0 ? 'var(--danger)' : 'var(--warning)',
            },
          ].map(({ label, value, sub, icon: Icon, color }) => (
            <div key={label} className="stat-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 10 }}>
                <span style={{ fontSize: 11, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em', fontWeight: 600 }}>{label}</span>
                <div style={{ width: 28, height: 28, borderRadius: 7, background: `${color}20`, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                  <Icon size={14} style={{ color }} />
                </div>
              </div>
              <div style={{ fontSize: 26, fontWeight: 800, fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>{value}</div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 6 }}>{sub}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Trend chart */}
      <div className="card" style={{ padding: '20px 24px' }}>
        <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 16 }}>
          {period}-Day Incident & Alert Trend
        </div>
        {kpis?.trend?.length > 0 ? (
          <ResponsiveContainer width="100%" height={200}>
            <AreaChart data={kpis.trend} margin={{ top: 4, right: 8, bottom: 0, left: -16 }}>
              <defs>
                <linearGradient id="incGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%"  stopColor="var(--danger)"  stopOpacity={0.25} />
                  <stop offset="95%" stopColor="var(--danger)"  stopOpacity={0.02} />
                </linearGradient>
                <linearGradient id="alertGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%"  stopColor="var(--accent)" stopOpacity={0.25} />
                  <stop offset="95%" stopColor="var(--accent)" stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
              <XAxis dataKey="date" tick={{ fontSize: 10, fill: 'var(--text-muted)' }} tickLine={false}
                tickFormatter={d => d ? format(parseISO(d), 'M/d') : ''} />
              <YAxis tick={{ fontSize: 10, fill: 'var(--text-muted)' }} tickLine={false} axisLine={false} />
              <Tooltip content={<CustomTooltip />} />
              <Area type="monotone" dataKey="incidents" name="Incidents" stroke="var(--danger)"  strokeWidth={1.5} fill="url(#incGrad)"   dot={false} />
              <Area type="monotone" dataKey="alerts"    name="Alerts"    stroke="var(--accent)" strokeWidth={1.5} fill="url(#alertGrad)" dot={false} />
            </AreaChart>
          </ResponsiveContainer>
        ) : (
          <div style={{ height: 200, display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--text-muted)', fontSize: 12 }}>
            No trend data for this period
          </div>
        )}
      </div>

      {/* Bottom row */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 340px', gap: 16 }}>

        {/* Alert severity breakdown */}
        <div className="card" style={{ padding: '20px 24px' }}>
          <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 16 }}>Alert Severity Breakdown</div>
          {['critical', 'high', 'medium', 'low'].map(sev => {
            const count  = parseInt(vol[sev]) || 0;
            const total  = parseInt(vol.total) || 1;
            const pct    = Math.round((count / total) * 100);
            return (
              <div key={sev} style={{ marginBottom: 12 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, marginBottom: 4 }}>
                  <span style={{ color: SEVERITY_COLOR[sev], textTransform: 'capitalize', fontWeight: 600 }}>{sev}</span>
                  <span style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>{count} ({pct}%)</span>
                </div>
                <div style={{ height: 6, background: 'var(--bg-elevated)', borderRadius: 3, overflow: 'hidden' }}>
                  <div style={{
                    height: '100%', width: `${pct}%`,
                    background: SEVERITY_COLOR[sev], borderRadius: 3,
                    transition: 'width 0.4s ease',
                  }} />
                </div>
              </div>
            );
          })}
          <div style={{ marginTop: 12, paddingTop: 12, borderTop: '1px solid var(--border)', fontSize: 11, color: 'var(--text-muted)' }}>
            False-positive rate: <span style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{vol.fp_rate_pct || 0}%</span>
          </div>
        </div>

        {/* Top open incidents */}
        <div className="card" style={{ padding: '20px 24px' }}>
          <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 16 }}>Top Open Incidents</div>
          {(risks?.incidents || []).slice(0, 6).map(inc => (
            <div key={inc.id} style={{ display: 'flex', alignItems: 'flex-start', gap: 10, marginBottom: 12 }}>
              <div style={{
                width: 6, height: 6, borderRadius: '50%', flexShrink: 0, marginTop: 5,
                background: SEVERITY_COLOR[inc.severity] || 'var(--text-muted)',
              }} />
              <div style={{ flex: 1, overflow: 'hidden' }}>
                <div style={{ fontSize: 12, color: 'var(--text-primary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {inc.title}
                </div>
                <div style={{ fontSize: 10, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', marginTop: 2 }}>
                  Risk: {inc.risk_score ?? '—'}
                  {inc.sla_due_at && new Date(inc.sla_due_at) < new Date() && (
                    <span style={{ color: 'var(--danger)', marginLeft: 8 }}>SLA BREACHED</span>
                  )}
                </div>
              </div>
            </div>
          ))}
          {!risks?.incidents?.length && (
            <div style={{ color: 'var(--text-muted)', fontSize: 12 }}>No open incidents</div>
          )}
        </div>

        {/* Posture deductions */}
        <div className="card" style={{ padding: '20px 24px' }}>
          <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 16 }}>Posture Deductions</div>
          {posture ? (
            <>
              {Object.entries(posture.deductions).map(([key, val]) => (
                <DeductionRow key={key} label={deductionLabels[key] || key} value={val} max={32} />
              ))}
              {Object.values(posture.deductions).every(v => v === 0) && (
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: 'var(--success)', fontSize: 12 }}>
                  <CheckCircle size={14} /> No active deductions — excellent posture
                </div>
              )}
              <div style={{ marginTop: 16, paddingTop: 12, borderTop: '1px solid var(--border)', fontSize: 11, color: 'var(--text-muted)' }}>
                Score updates in real-time as incidents and alerts change
              </div>
            </>
          ) : (
            <div style={{ color: 'var(--text-muted)', fontSize: 12 }}>Loading posture data…</div>
          )}
        </div>
      </div>

      {/* SLA detail */}
      {kpis && (
        <div className="card" style={{ padding: '16px 24px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 24, flexWrap: 'wrap' }}>
            <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--text-primary)' }}>SLA Summary ({period}d)</div>
            {[
              { label: 'Total Incidents', value: kpis.sla_total, color: 'var(--text-primary)' },
              { label: 'Resolved On-Time', value: kpis.sla_on_time, color: 'var(--success)' },
              { label: 'Resolved Late', value: kpis.sla_late, color: 'var(--warning)' },
              { label: 'Currently Breached', value: kpis.sla_breached, color: 'var(--danger)' },
              { label: 'Compliance Rate', value: `${kpis.sla_compliance_pct}%`, color: slaOk ? 'var(--success)' : 'var(--danger)' },
            ].map(({ label, value, color }) => (
              <div key={label} style={{ textAlign: 'center' }}>
                <div style={{ fontSize: 20, fontWeight: 800, fontFamily: 'var(--font-mono)', color }}>{value}</div>
                <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 2 }}>{label}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* AI Autonomy Score */}
      {autonomy && (
        <div className="card" style={{ padding: '20px 24px' }}>
          <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', marginBottom: 18 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <div style={{ width: 30, height: 30, borderRadius: 8, background: 'rgba(99,102,241,0.15)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                <Bot size={15} style={{ color: '#818cf8' }} />
              </div>
              <div>
                <div style={{ fontSize: 13, fontWeight: 600 }}>AI Autonomy Score</div>
                <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>How independently the AI agents operate</div>
              </div>
            </div>
            <div style={{ display: 'flex', alignItems: 'baseline', gap: 6 }}>
              <span style={{
                fontFamily: 'var(--font-mono)', fontSize: 36, fontWeight: 800, lineHeight: 1,
                color: autonomy.score >= 85 ? 'var(--success)' : autonomy.score >= 65 ? '#818cf8' : autonomy.score >= 45 ? 'var(--warning)' : 'var(--danger)',
              }}>{autonomy.score}</span>
              <div>
                <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--text-primary)' }}>{autonomy.label}</div>
                <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>/ 100</div>
              </div>
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 14 }}>
            {autonomy.components && Object.entries(autonomy.components).map(([key, comp]) => {
              const pct = Math.round((comp.score / comp.max) * 100);
              return (
                <div key={key} style={{ background: 'var(--bg-elevated)', borderRadius: 8, padding: '12px 14px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
                    <span style={{ fontSize: 11, color: 'var(--text-secondary)', textTransform: 'capitalize' }}>
                      {key.replace(/_/g, ' ')}
                    </span>
                    <span style={{ fontSize: 11, fontFamily: 'var(--font-mono)', fontWeight: 700, color: '#818cf8' }}>
                      {comp.score}/{comp.max}
                    </span>
                  </div>
                  <div style={{ height: 5, background: 'var(--bg-surface)', borderRadius: 3, overflow: 'hidden', marginBottom: 8 }}>
                    <div style={{
                      height: '100%', width: `${pct}%`, borderRadius: 3,
                      background: pct >= 80 ? 'var(--success)' : pct >= 50 ? '#818cf8' : 'var(--warning)',
                      transition: 'width 0.5s ease',
                    }} />
                  </div>
                  {comp.factors?.slice(0, 2).map((f, i) => (
                    <div key={i} style={{ fontSize: 10, color: 'var(--text-muted)', marginBottom: 2 }}>· {f}</div>
                  ))}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
