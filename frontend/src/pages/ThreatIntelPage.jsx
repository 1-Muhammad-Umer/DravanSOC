import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, Cell, ResponsiveContainer,
} from 'recharts';
import {
  Globe, AlertTriangle, ShieldCheck, Database, Search,
  RefreshCw, Plus, Trash2, ExternalLink, ChevronDown, ChevronRight,
  Wifi, CheckCircle2, Clock, X,
} from 'lucide-react';
import toast from 'react-hot-toast';
import api from '../utils/api';

// ── helpers ──────────────────────────────────────────────────────────────────

const SEV_COLOR = {
  critical:      '#ef4444',
  high:          '#f97316',
  medium:        '#eab308',
  low:           '#3b82f6',
  informational: '#6b7280',
};

const TYPE_COLOR = {
  ip:     '#0ea5e9',
  domain: '#8b5cf6',
  url:    '#f97316',
  hash:   '#10b981',
  email:  '#eab308',
};

function fmtDate(ts) {
  if (!ts) return '—';
  return new Date(ts).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}
function fmtAgo(ts) {
  if (!ts) return 'never';
  const s = Math.floor((Date.now() - new Date(ts)) / 1000);
  if (s < 60)   return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

// ── API calls ─────────────────────────────────────────────────────────────────

const fetchStats  = ()                  => api.get('/threat-intel/stats').then(r => r.data);
const fetchIOCs   = (params)            => api.get('/threat-intel/iocs', { params }).then(r => r.data);
const fetchHits   = ()                  => api.get('/threat-intel/hits', { params: { limit: 30 } }).then(r => r.data);
const addIOC      = (body)              => api.post('/threat-intel/iocs', body).then(r => r.data);
const deleteIOC   = (id)               => api.delete(`/threat-intel/iocs/${id}`).then(r => r.data);
const enrichValue = (body)             => api.post('/threat-intel/enrich', body).then(r => r.data);
const syncFeed    = ()                  => api.post('/threat-intel/feed/sync').then(r => r.data);

// ── KPI card ──────────────────────────────────────────────────────────────────

function StatCard({ icon: Icon, label, value, sub, color = 'var(--accent)' }) {
  return (
    <div style={{
      background: 'var(--bg-surface)', border: '1px solid var(--border)',
      borderRadius: 'var(--radius-lg)', padding: '20px 24px',
      display: 'flex', alignItems: 'center', gap: 16,
    }}>
      <div style={{
        width: 44, height: 44, borderRadius: 'var(--radius-md)',
        background: `${color}18`, display: 'flex', alignItems: 'center', justifyContent: 'center',
        flexShrink: 0,
      }}>
        <Icon size={20} color={color} />
      </div>
      <div>
        <div style={{ fontSize: 24, fontWeight: 700, color: 'var(--text-primary)', lineHeight: 1.1 }}>
          {value ?? '—'}
        </div>
        <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>{label}</div>
        {sub && <div style={{ fontSize: 11, color, marginTop: 2, fontWeight: 600 }}>{sub}</div>}
      </div>
    </div>
  );
}

// ── Manual enrichment lookup ──────────────────────────────────────────────────

function EnrichLookup() {
  const [value, setValue]   = useState('');
  const [type, setType]     = useState('ip');
  const [result, setResult] = useState(null);

  const mut = useMutation({
    mutationFn: () => enrichValue({ value, type }),
    onSuccess: (data) => setResult(data),
    onError:   (err)  => toast.error(err.response?.data?.error || 'Enrichment failed'),
  });

  const sev = result?.severity;
  const isMalicious = result?.isMalicious || result?.vt?.malicious > 0 || result?.otx?.pulseCount > 0;

  return (
    <div style={{
      background: 'var(--bg-surface)', border: '1px solid var(--border)',
      borderRadius: 'var(--radius-lg)', padding: 20,
    }}>
      <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 12 }}>
        MANUAL ENRICHMENT LOOKUP
      </div>
      <div style={{ display: 'flex', gap: 8 }}>
        <select
          value={type}
          onChange={e => setType(e.target.value)}
          style={{
            padding: '8px 10px', background: 'var(--bg-raised)',
            border: '1px solid var(--border)', borderRadius: 'var(--radius-md)',
            color: 'var(--text-primary)', fontSize: 12, cursor: 'pointer',
          }}
        >
          {['ip', 'domain', 'url', 'hash'].map(t => (
            <option key={t} value={t}>{t.toUpperCase()}</option>
          ))}
        </select>
        <input
          value={value}
          onChange={e => setValue(e.target.value)}
          placeholder={type === 'ip' ? '1.2.3.4' : type === 'hash' ? 'sha256...' : 'example.com'}
          onKeyDown={e => e.key === 'Enter' && value && mut.mutate()}
          style={{
            flex: 1, padding: '8px 12px', background: 'var(--bg-raised)',
            border: '1px solid var(--border)', borderRadius: 'var(--radius-md)',
            color: 'var(--text-primary)', fontSize: 13,
          }}
        />
        <button
          onClick={() => mut.mutate()}
          disabled={!value || mut.isPending}
          style={{
            padding: '8px 16px', background: 'var(--accent)', border: 'none',
            borderRadius: 'var(--radius-md)', color: '#fff',
            fontWeight: 600, fontSize: 13, cursor: 'pointer',
            display: 'flex', alignItems: 'center', gap: 6,
          }}
        >
          <Search size={14} /> {mut.isPending ? 'Looking up…' : 'Look up'}
        </button>
      </div>

      {result && (
        <div style={{
          marginTop: 16, padding: 14,
          background: isMalicious ? '#ef444410' : '#10b98110',
          border: `1px solid ${isMalicious ? '#ef444440' : '#10b98140'}`,
          borderRadius: 'var(--radius-md)',
        }}>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 10 }}>
            {isMalicious
              ? <AlertTriangle size={16} color="#ef4444" />
              : <ShieldCheck size={16} color="#10b981" />
            }
            <span style={{ fontSize: 13, fontWeight: 700, color: isMalicious ? '#ef4444' : '#10b981' }}>
              {isMalicious ? 'Malicious' : 'Clean'}
            </span>
            {sev && (
              <span style={{
                fontSize: 10, padding: '2px 8px', borderRadius: '99px',
                background: `${SEV_COLOR[sev]}20`, color: SEV_COLOR[sev], fontWeight: 700,
                textTransform: 'uppercase',
              }}>
                {sev}
              </span>
            )}
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
            {result.vt && (
              <div style={{ background: 'var(--bg-raised)', borderRadius: 'var(--radius-md)', padding: 10 }}>
                <div style={{ fontSize: 10, color: 'var(--text-muted)', fontWeight: 600, marginBottom: 6 }}>VIRUSTOTAL</div>
                <div style={{ display: 'flex', gap: 12 }}>
                  <div style={{ textAlign: 'center' }}>
                    <div style={{ fontSize: 20, fontWeight: 700, color: result.vt.malicious > 0 ? '#ef4444' : '#10b981' }}>
                      {result.vt.malicious}
                    </div>
                    <div style={{ fontSize: 9, color: 'var(--text-muted)' }}>malicious</div>
                  </div>
                  <div style={{ textAlign: 'center' }}>
                    <div style={{ fontSize: 20, fontWeight: 700, color: 'var(--text-primary)' }}>{result.vt.score}</div>
                    <div style={{ fontSize: 9, color: 'var(--text-muted)' }}>score</div>
                  </div>
                  {result.vt.country && (
                    <div style={{ textAlign: 'center' }}>
                      <div style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-primary)' }}>{result.vt.country}</div>
                      <div style={{ fontSize: 9, color: 'var(--text-muted)' }}>country</div>
                    </div>
                  )}
                </div>
              </div>
            )}
            {result.otx && (
              <div style={{ background: 'var(--bg-raised)', borderRadius: 'var(--radius-md)', padding: 10 }}>
                <div style={{ fontSize: 10, color: 'var(--text-muted)', fontWeight: 600, marginBottom: 6 }}>ALIENVAULT OTX</div>
                <div style={{ fontSize: 20, fontWeight: 700, color: result.otx.pulseCount > 0 ? '#f97316' : '#10b981' }}>
                  {result.otx.pulseCount}
                </div>
                <div style={{ fontSize: 9, color: 'var(--text-muted)' }}>pulse matches</div>
                {result.otx.threatTypes?.length > 0 && (
                  <div style={{ marginTop: 6 }}>
                    {result.otx.threatTypes.slice(0, 2).map(t => (
                      <div key={t} style={{ fontSize: 10, color: 'var(--text-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{t}</div>
                    ))}
                  </div>
                )}
              </div>
            )}
            {result.isPrivate && (
              <div style={{ gridColumn: '1/-1', fontSize: 12, color: 'var(--text-muted)' }}>
                Private/RFC-1918 address — not enriched externally.
              </div>
            )}
            {result.cached && (
              <div style={{ gridColumn: '1/-1', fontSize: 12, color: '#eab308' }}>
                Matched local IOC database.
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

// ── Add IOC modal ─────────────────────────────────────────────────────────────

function AddIOCModal({ onClose }) {
  const [form, setForm] = useState({ ioc_type: 'ip', value: '', threat_type: '', severity: 'medium', confidence: 80, description: '' });
  const qc = useQueryClient();

  const mut = useMutation({
    mutationFn: () => addIOC(form),
    onSuccess: () => {
      qc.invalidateQueries(['ti-iocs']);
      qc.invalidateQueries(['ti-stats']);
      toast.success('IOC added');
      onClose();
    },
    onError: (err) => toast.error(err.response?.data?.error || 'Failed to add IOC'),
  });

  const set = (k, v) => setForm(f => ({ ...f, [k]: v }));

  return (
    <div style={{
      position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.7)',
      display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000,
    }}>
      <div style={{
        background: 'var(--bg-surface)', border: '1px solid var(--border)',
        borderRadius: 'var(--radius-lg)', width: 460, padding: 28,
      }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
          <h3 style={{ margin: 0, fontSize: 16, color: 'var(--text-primary)' }}>Add IOC</h3>
          <button onClick={onClose} style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text-muted)' }}>
            <X size={18} />
          </button>
        </div>

        {[
          { key: 'ioc_type',    label: 'Type',   type: 'select', options: ['ip', 'domain', 'url', 'hash', 'email'] },
          { key: 'value',       label: 'Value',  type: 'text',   placeholder: '1.2.3.4 / evil.com / sha256…' },
          { key: 'threat_type', label: 'Threat Type', type: 'text', placeholder: 'e.g. C2, Ransomware' },
          { key: 'severity',    label: 'Severity', type: 'select', options: ['critical','high','medium','low'] },
          { key: 'description', label: 'Notes',  type: 'text',   placeholder: 'Optional' },
        ].map(({ key, label, type, options, placeholder }) => (
          <div key={key} style={{ marginBottom: 14 }}>
            <label style={{ display: 'block', fontSize: 11, color: 'var(--text-muted)', marginBottom: 4 }}>{label}</label>
            {type === 'select' ? (
              <select
                value={form[key]}
                onChange={e => set(key, e.target.value)}
                style={{
                  width: '100%', padding: '7px 10px', background: 'var(--bg-raised)',
                  border: '1px solid var(--border)', borderRadius: 'var(--radius-md)',
                  color: 'var(--text-primary)', fontSize: 13,
                }}
              >
                {options.map(o => <option key={o} value={o}>{o}</option>)}
              </select>
            ) : (
              <input
                value={form[key]}
                onChange={e => set(key, e.target.value)}
                placeholder={placeholder}
                style={{
                  width: '100%', padding: '7px 10px', background: 'var(--bg-raised)',
                  border: '1px solid var(--border)', borderRadius: 'var(--radius-md)',
                  color: 'var(--text-primary)', fontSize: 13, boxSizing: 'border-box',
                }}
              />
            )}
          </div>
        ))}

        <button
          onClick={() => mut.mutate()}
          disabled={!form.value || mut.isPending}
          style={{
            width: '100%', padding: '9px', background: 'var(--accent)',
            border: 'none', borderRadius: 'var(--radius-md)', color: '#fff',
            fontWeight: 600, fontSize: 13, cursor: 'pointer', marginTop: 4,
          }}
        >
          {mut.isPending ? 'Adding…' : 'Add IOC'}
        </button>
      </div>
    </div>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────

export default function ThreatIntelPage() {
  const [tab,        setTab]        = useState('iocs');    // 'iocs' | 'hits'
  const [showAdd,    setShowAdd]    = useState(false);
  const [iocSearch,  setIocSearch]  = useState('');
  const [iocType,    setIocType]    = useState('');
  const [iocSev,     setIocSev]     = useState('');
  const [page,       setPage]       = useState(1);
  const qc = useQueryClient();

  const { data: stats, isLoading: statsLoading } = useQuery({
    queryKey: ['ti-stats'],
    queryFn:  fetchStats,
    refetchInterval: 60_000,
  });

  const { data: iocData, isLoading: iocsLoading } = useQuery({
    queryKey: ['ti-iocs', iocSearch, iocType, iocSev, page],
    queryFn:  () => fetchIOCs({ search: iocSearch || undefined, ioc_type: iocType || undefined, severity: iocSev || undefined, page, limit: 50 }),
    keepPreviousData: true,
  });

  const { data: hits = [], isLoading: hitsLoading } = useQuery({
    queryKey: ['ti-hits'],
    queryFn:  fetchHits,
    refetchInterval: 30_000,
    enabled:  tab === 'hits',
  });

  const syncMut = useMutation({
    mutationFn: syncFeed,
    onSuccess: () => {
      toast.success('Feed sync triggered — IOCs updating in background');
      setTimeout(() => qc.invalidateQueries(['ti-stats']), 5000);
    },
    onError: () => toast.error('Sync failed'),
  });

  const deleteMut = useMutation({
    mutationFn: deleteIOC,
    onSuccess: () => {
      qc.invalidateQueries(['ti-iocs']);
      qc.invalidateQueries(['ti-stats']);
      toast.success('IOC deactivated');
    },
    onError: () => toast.error('Failed to deactivate IOC'),
  });

  const iocs       = iocData?.data || [];
  const pagination = iocData?.pagination;

  // Feed status — derive from by-source data
  const otxFeed = stats?.feed_status?.find(f => f.source === 'OTX');
  const vtFeed  = stats?.feed_status?.find(f => f.source === 'auto-enrichment');

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 22, fontWeight: 700, color: 'var(--text-primary)' }}>
            Threat Intelligence
          </h1>
          <p style={{ margin: '4px 0 0', fontSize: 13, color: 'var(--text-muted)' }}>
            IOC feeds, enrichment, and real-time indicator matching
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button
            onClick={() => syncMut.mutate()}
            disabled={syncMut.isPending}
            style={{
              display: 'flex', alignItems: 'center', gap: 6, padding: '8px 14px',
              background: 'var(--bg-surface)', border: '1px solid var(--border)',
              borderRadius: 'var(--radius-md)', color: 'var(--text-secondary)',
              fontSize: 13, cursor: 'pointer',
            }}
          >
            <RefreshCw size={14} style={{ animation: syncMut.isPending ? 'spin 1s linear infinite' : 'none' }} />
            Sync Feeds
          </button>
          <button
            onClick={() => setShowAdd(true)}
            style={{
              display: 'flex', alignItems: 'center', gap: 6, padding: '8px 14px',
              background: 'var(--accent)', border: 'none',
              borderRadius: 'var(--radius-md)', color: '#fff',
              fontSize: 13, fontWeight: 600, cursor: 'pointer',
            }}
          >
            <Plus size={14} /> Add IOC
          </button>
        </div>
      </div>

      {/* KPI row */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 16 }}>
        <StatCard icon={Database}    label="Total IOCs"        value={stats?.total}        color="var(--accent)" />
        <StatCard icon={ShieldCheck} label="Active IOCs"       value={stats?.active}       color="#10b981" />
        <StatCard icon={AlertTriangle} label="IOC Hits Today"  value={stats?.recent_hits?.length ?? '—'} color="#ef4444" />
        <StatCard icon={Globe}       label="Added Today"       value={stats?.added_today}  sub={`${stats?.from_otx ?? 0} from OTX`} color="#8b5cf6" />
      </div>

      {/* Charts + Feed status row */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 300px', gap: 16 }}>
        {/* IOC by type */}
        <div style={{
          background: 'var(--bg-surface)', border: '1px solid var(--border)',
          borderRadius: 'var(--radius-lg)', padding: 20,
        }}>
          <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 12 }}>IOCs BY TYPE</div>
          <ResponsiveContainer width="100%" height={160}>
            <BarChart data={stats?.by_type || []} layout="vertical" margin={{ left: 40 }}>
              <XAxis type="number" tick={{ fontSize: 10, fill: 'var(--text-muted)' }} />
              <YAxis type="category" dataKey="ioc_type" tick={{ fontSize: 11, fill: 'var(--text-muted)' }} />
              <Tooltip
                contentStyle={{ background: 'var(--bg-elevated)', border: '1px solid var(--border)', borderRadius: 8, fontSize: 12 }}
                cursor={{ fill: 'rgba(255,255,255,0.05)' }}
              />
              <Bar dataKey="count" radius={[0, 4, 4, 0]}>
                {(stats?.by_type || []).map((entry, i) => (
                  <Cell key={i} fill={TYPE_COLOR[entry.ioc_type] || 'var(--accent)'} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* IOC by severity */}
        <div style={{
          background: 'var(--bg-surface)', border: '1px solid var(--border)',
          borderRadius: 'var(--radius-lg)', padding: 20,
        }}>
          <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 12 }}>IOCs BY SEVERITY</div>
          <ResponsiveContainer width="100%" height={160}>
            <BarChart data={stats?.by_severity || []} layout="vertical" margin={{ left: 60 }}>
              <XAxis type="number" tick={{ fontSize: 10, fill: 'var(--text-muted)' }} />
              <YAxis type="category" dataKey="severity" tick={{ fontSize: 11, fill: 'var(--text-muted)' }} />
              <Tooltip
                contentStyle={{ background: 'var(--bg-elevated)', border: '1px solid var(--border)', borderRadius: 8, fontSize: 12 }}
                cursor={{ fill: 'rgba(255,255,255,0.05)' }}
              />
              <Bar dataKey="count" radius={[0, 4, 4, 0]}>
                {(stats?.by_severity || []).map((entry, i) => (
                  <Cell key={i} fill={SEV_COLOR[entry.severity] || '#6b7280'} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* Feed status */}
        <div style={{
          background: 'var(--bg-surface)', border: '1px solid var(--border)',
          borderRadius: 'var(--radius-lg)', padding: 20,
        }}>
          <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 14 }}>FEED STATUS</div>
          {[
            { name: 'AlienVault OTX', icon: Globe,  feed: otxFeed, color: '#10b981' },
            { name: 'VirusTotal',     icon: ShieldCheck, feed: vtFeed, color: '#0ea5e9' },
          ].map(({ name, icon: Icon, feed, color }) => (
            <div key={name} style={{
              display: 'flex', alignItems: 'flex-start', gap: 10, marginBottom: 14,
            }}>
              <div style={{
                width: 32, height: 32, borderRadius: 'var(--radius-md)',
                background: `${color}18`, display: 'flex', alignItems: 'center', justifyContent: 'center',
                flexShrink: 0,
              }}>
                <Icon size={16} color={color} />
              </div>
              <div>
                <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-primary)' }}>{name}</div>
                <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  {feed ? `${feed.total_iocs} IOCs · ${fmtAgo(feed.last_import)}` : 'No data yet'}
                </div>
                <div style={{
                  display: 'inline-block', marginTop: 3, fontSize: 9, padding: '1px 6px',
                  borderRadius: '99px', background: `${color}20`, color, fontWeight: 700,
                }}>
                  {process.env.NODE_ENV !== 'production' || !feed ? 'CONFIGURED' : 'ACTIVE'}
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Manual lookup */}
      <EnrichLookup />

      {/* Tabs: IOC table | Recent hits */}
      <div style={{
        background: 'var(--bg-surface)', border: '1px solid var(--border)',
        borderRadius: 'var(--radius-lg)', overflow: 'hidden',
      }}>
        <div style={{ display: 'flex', borderBottom: '1px solid var(--border)' }}>
          {[
            { key: 'iocs', label: `IOC Database (${pagination?.total ?? '…'})` },
            { key: 'hits', label: `Recent IOC Hits (${hits.length ?? '…'})` },
          ].map(({ key, label }) => (
            <button
              key={key}
              onClick={() => setTab(key)}
              style={{
                padding: '11px 18px', background: 'none', border: 'none',
                borderBottom: tab === key ? '2px solid var(--accent)' : '2px solid transparent',
                color: tab === key ? 'var(--accent)' : 'var(--text-muted)',
                fontWeight: tab === key ? 600 : 400, fontSize: 13, cursor: 'pointer',
              }}
            >
              {label}
            </button>
          ))}
        </div>

        {/* IOC Table */}
        {tab === 'iocs' && (
          <div>
            {/* Filters */}
            <div style={{ display: 'flex', gap: 8, padding: '12px 16px', borderBottom: '1px solid var(--border)' }}>
              <div style={{ position: 'relative', flex: 1, maxWidth: 280 }}>
                <Search size={13} style={{ position: 'absolute', left: 9, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
                <input
                  value={iocSearch}
                  onChange={e => { setIocSearch(e.target.value); setPage(1); }}
                  placeholder="Search IOC value…"
                  style={{
                    width: '100%', paddingLeft: 28, padding: '7px 10px 7px 28px',
                    background: 'var(--bg-raised)', border: '1px solid var(--border)',
                    borderRadius: 'var(--radius-md)', color: 'var(--text-primary)', fontSize: 12,
                    boxSizing: 'border-box',
                  }}
                />
              </div>
              {[
                { state: iocType, set: v => { setIocType(v); setPage(1); }, options: [['', 'All types'], ['ip','IP'], ['domain','Domain'], ['url','URL'], ['hash','Hash'], ['email','Email']] },
                { state: iocSev,  set: v => { setIocSev(v);  setPage(1); }, options: [['', 'All severities'], ['critical','Critical'], ['high','High'], ['medium','Medium'], ['low','Low']] },
              ].map(({ state, set, options }, i) => (
                <select
                  key={i}
                  value={state}
                  onChange={e => set(e.target.value)}
                  style={{
                    padding: '7px 10px', background: 'var(--bg-raised)',
                    border: '1px solid var(--border)', borderRadius: 'var(--radius-md)',
                    color: 'var(--text-primary)', fontSize: 12, cursor: 'pointer',
                  }}
                >
                  {options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                </select>
              ))}
            </div>

            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
                <thead>
                  <tr style={{ background: 'var(--bg-raised)' }}>
                    {['Type', 'Value', 'Threat', 'Severity', 'Confidence', 'Source', 'VT Score', 'OTX Pulses', 'Last Seen', ''].map(h => (
                      <th key={h} style={{
                        padding: '8px 12px', textAlign: 'left', fontWeight: 600,
                        color: 'var(--text-muted)', fontSize: 11, borderBottom: '1px solid var(--border)',
                        whiteSpace: 'nowrap',
                      }}>
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {iocsLoading ? (
                    <tr><td colSpan={10} style={{ padding: 40, textAlign: 'center', color: 'var(--text-muted)' }}>Loading…</td></tr>
                  ) : iocs.length === 0 ? (
                    <tr><td colSpan={10} style={{ padding: 40, textAlign: 'center', color: 'var(--text-muted)' }}>No IOCs found. Sync feeds or add manually.</td></tr>
                  ) : iocs.map(ioc => (
                    <tr key={ioc.id} style={{ borderBottom: '1px solid var(--border)' }}>
                      <td style={{ padding: '8px 12px' }}>
                        <span style={{
                          fontSize: 10, padding: '2px 7px', borderRadius: '99px',
                          background: `${TYPE_COLOR[ioc.ioc_type] || 'var(--accent)'}20`,
                          color: TYPE_COLOR[ioc.ioc_type] || 'var(--accent)', fontWeight: 700,
                        }}>
                          {ioc.ioc_type}
                        </span>
                      </td>
                      <td style={{ padding: '8px 12px', fontFamily: 'var(--font-mono)', color: 'var(--text-primary)', maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {ioc.value}
                      </td>
                      <td style={{ padding: '8px 12px', color: 'var(--text-muted)' }}>{ioc.threat_type || '—'}</td>
                      <td style={{ padding: '8px 12px' }}>
                        {ioc.severity && (
                          <span style={{ fontSize: 10, padding: '2px 7px', borderRadius: '99px', background: `${SEV_COLOR[ioc.severity]}20`, color: SEV_COLOR[ioc.severity], fontWeight: 700, textTransform: 'uppercase' }}>
                            {ioc.severity}
                          </span>
                        )}
                      </td>
                      <td style={{ padding: '8px 12px', color: 'var(--text-muted)' }}>{ioc.confidence ? `${ioc.confidence}%` : '—'}</td>
                      <td style={{ padding: '8px 12px', color: 'var(--text-muted)', textTransform: 'capitalize' }}>{ioc.source}</td>
                      <td style={{ padding: '8px 12px', color: ioc.vt_score > 0 ? '#ef4444' : 'var(--text-muted)' }}>{ioc.vt_score ?? '—'}</td>
                      <td style={{ padding: '8px 12px', color: ioc.otx_pulse_count > 0 ? '#f97316' : 'var(--text-muted)' }}>{ioc.otx_pulse_count ?? '—'}</td>
                      <td style={{ padding: '8px 12px', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>{fmtAgo(ioc.last_seen)}</td>
                      <td style={{ padding: '8px 12px' }}>
                        <button
                          onClick={() => deleteMut.mutate(ioc.id)}
                          style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text-muted)', padding: 2 }}
                        >
                          <Trash2 size={13} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Pagination */}
            {pagination && pagination.total > 50 && (
              <div style={{ display: 'flex', justifyContent: 'center', gap: 8, padding: 12, borderTop: '1px solid var(--border)' }}>
                <button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1}
                  style={{ padding: '5px 12px', background: 'var(--bg-raised)', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', cursor: 'pointer', color: 'var(--text-secondary)', fontSize: 12 }}>
                  Prev
                </button>
                <span style={{ padding: '5px 8px', fontSize: 12, color: 'var(--text-muted)' }}>
                  Page {page} of {Math.ceil(pagination.total / 50)}
                </span>
                <button onClick={() => setPage(p => p + 1)} disabled={page >= Math.ceil(pagination.total / 50)}
                  style={{ padding: '5px 12px', background: 'var(--bg-raised)', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', cursor: 'pointer', color: 'var(--text-secondary)', fontSize: 12 }}>
                  Next
                </button>
              </div>
            )}
          </div>
        )}

        {/* IOC Hits */}
        {tab === 'hits' && (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
              <thead>
                <tr style={{ background: 'var(--bg-raised)' }}>
                  {['Alert', 'Severity', 'Source IP', 'IOC Source', 'Threat Type', 'Confidence', 'Detected'].map(h => (
                    <th key={h} style={{ padding: '8px 12px', textAlign: 'left', fontWeight: 600, color: 'var(--text-muted)', fontSize: 11, borderBottom: '1px solid var(--border)' }}>
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {hitsLoading ? (
                  <tr><td colSpan={7} style={{ padding: 40, textAlign: 'center', color: 'var(--text-muted)' }}>Loading…</td></tr>
                ) : hits.length === 0 ? (
                  <tr><td colSpan={7} style={{ padding: 40, textAlign: 'center', color: 'var(--text-muted)' }}>No IOC hits yet. Matches appear here when incoming logs match known IOCs.</td></tr>
                ) : hits.map(hit => {
                  const iocMatch = hit.ioc_match || {};
                  const sev = hit.severity;
                  return (
                    <tr key={hit.id} style={{ borderBottom: '1px solid var(--border)', background: '#ef444406' }}>
                      <td style={{ padding: '8px 12px', color: 'var(--text-primary)', maxWidth: 220, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{hit.title}</td>
                      <td style={{ padding: '8px 12px' }}>
                        <span style={{ fontSize: 10, padding: '2px 7px', borderRadius: '99px', background: `${SEV_COLOR[sev]}20`, color: SEV_COLOR[sev], fontWeight: 700, textTransform: 'uppercase' }}>
                          {sev}
                        </span>
                      </td>
                      <td style={{ padding: '8px 12px', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>{hit.source_ip || '—'}</td>
                      <td style={{ padding: '8px 12px', color: 'var(--text-muted)', textTransform: 'capitalize' }}>{iocMatch.source || '—'}</td>
                      <td style={{ padding: '8px 12px', color: 'var(--text-muted)' }}>{iocMatch.threat_type || '—'}</td>
                      <td style={{ padding: '8px 12px', color: 'var(--text-muted)' }}>{iocMatch.confidence ? `${iocMatch.confidence}%` : '—'}</td>
                      <td style={{ padding: '8px 12px', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>{fmtAgo(hit.created_at)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {showAdd && <AddIOCModal onClose={() => setShowAdd(false)} />}

      <style>{`
        @keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
      `}</style>
    </div>
  );
}
