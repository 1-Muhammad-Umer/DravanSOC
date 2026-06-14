import React from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useParams, Link, useNavigate } from 'react-router-dom';
import { Bell, Globe, BookOpen, FileText, ScrollText, Settings, ClipboardList, Users,
         AlertTriangle, Search, RefreshCw, Plus, Filter, Download, ChevronLeft,
         CheckCircle, XCircle, Play, Pause, Trash2, Edit, Eye, Loader2,
         BarChart2, Shield, Clock, Activity, User, Lock, Mail, Key, Sparkles } from 'lucide-react';
import { format, parseISO } from 'date-fns';
import api from '../../utils/api';
import { useAuthStore } from '../../store/authStore';
import toast from 'react-hot-toast';

// ─── Alerts Page ───────────────────────────────────────────────────────────────
export function AlertsPage() {
  const [search, setSearch] = React.useState('');
  const [severity, setSeverity] = React.useState('');
  const [page, setPage] = React.useState(1);
  const [expanded, setExpanded] = React.useState(null);
  const [triageResults, setTriageResults] = React.useState({});

  const { data, isLoading } = useQuery({
    queryKey: ['alerts', { search, severity, page }],
    queryFn: () => api.get('/alerts', { params: { search: search || undefined, severity: severity || undefined, page, limit: 25 } }).then(r => r.data),
    refetchInterval: 20_000,
  });

  const alerts = data?.data || [];
  const qc = useQueryClient();

  const ackMutation = useMutation({
    mutationFn: (id) => api.patch(`/alerts/${id}`, { status: 'acknowledged' }),
    onSuccess: () => { qc.invalidateQueries(['alerts']); toast.success('Alert acknowledged'); },
  });

  const triageMutation = useMutation({
    mutationFn: (id) => api.post(`/ai/triage/alert/${id}`).then(r => r.data),
    onSuccess: (data, id) => setTriageResults(r => ({ ...r, [id]: data.triage })),
    onError: (err) => toast.error(err.response?.data?.error || 'AI triage failed'),
  });

  const handleTriage = (id) => {
    setExpanded(expanded === id ? null : id);
    if (expanded !== id && !triageResults[id]) triageMutation.mutate(id);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <div>
          <h1 style={{ fontSize: 22, fontWeight: 700, marginBottom: 4 }}>Alerts</h1>
          <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>{data?.pagination?.total ?? 0} total alerts</div>
        </div>
        <button onClick={() => qc.invalidateQueries(['alerts'])} className="btn btn-ghost btn-sm"><RefreshCw size={14} /> Refresh</button>
      </div>

      <div style={{ display: 'flex', gap: 10 }}>
        <div style={{ position: 'relative', flex: 1, maxWidth: 300 }}>
          <Search size={14} style={{ position: 'absolute', left: 10, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
          <input type="text" value={search} onChange={e => setSearch(e.target.value)} placeholder="Search alerts…" className="input" style={{ paddingLeft: 32 }} />
        </div>
        <select value={severity} onChange={e => setSeverity(e.target.value)} className="input" style={{ width: 140 }}>
          <option value="">All Severities</option>
          {['critical','high','medium','low'].map(s => <option key={s} value={s}>{s.charAt(0).toUpperCase()+s.slice(1)}</option>)}
        </select>
      </div>

      <div className="card" style={{ padding: 0 }}>
        {isLoading ? <div style={{ padding: 60, textAlign: 'center' }}><Loader2 size={20} className="spin" /></div> :
        alerts.length === 0 ? <div style={{ padding: 60, textAlign: 'center', color: 'var(--text-muted)' }}><Bell size={28} style={{ marginBottom: 12, opacity: 0.3 }} /><div>No alerts</div></div> : (
          <table style={{ width: '100%' }}>
            <thead><tr style={{ borderBottom: '1px solid var(--border)' }}>
              {['Type', 'Title', 'Severity', 'Status', 'Source IP', 'Time', ''].map(h => (
                <th key={h} style={{ textAlign: 'left', padding: '10px 14px', fontSize: 11, fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>{h}</th>
              ))}
            </tr></thead>
            <tbody>{alerts.map(alert => (
              <React.Fragment key={alert.id}>
              <tr style={{ borderBottom: expanded === alert.id ? 'none' : '1px solid var(--border)' }}
                onMouseEnter={e => e.currentTarget.style.background = 'var(--bg-raised)'}
                onMouseLeave={e => e.currentTarget.style.background = 'transparent'}>
                <td style={{ padding: '10px 14px', fontSize: 11, fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>{alert.alert_type}</td>
                <td style={{ padding: '10px 14px', fontSize: 13, fontWeight: 500, maxWidth: 260 }}>
                  <div className="truncate">{alert.title}</div>
                </td>
                <td style={{ padding: '10px 14px' }}><span className={`badge badge-${alert.severity}`}>{alert.severity}</span></td>
                <td style={{ padding: '10px 14px' }}><span className={`badge status-${alert.status}`}>{alert.status}</span></td>
                <td style={{ padding: '10px 14px', fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-secondary)' }}>{alert.source_ip || '—'}</td>
                <td style={{ padding: '10px 14px', fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-muted)' }}>
                  {alert.created_at ? format(parseISO(alert.created_at), 'HH:mm:ss') : '—'}
                </td>
                <td style={{ padding: '10px 14px', whiteSpace: 'nowrap' }}>
                  <div style={{ display: 'flex', gap: 6 }}>
                    {alert.status === 'new' && (
                      <button onClick={() => ackMutation.mutate(alert.id)} className="btn btn-ghost btn-sm">Ack</button>
                    )}
                    <button onClick={() => handleTriage(alert.id)} className="btn btn-ghost btn-sm">
                      <Sparkles size={12} /> AI Triage
                    </button>
                  </div>
                </td>
              </tr>
              {expanded === alert.id && (
                <tr style={{ borderBottom: '1px solid var(--border)' }}>
                  <td colSpan={7} style={{ padding: '0 14px 14px', background: 'var(--bg-raised)' }}>
                    <AITriagePanel result={triageResults[alert.id]} loading={triageMutation.isPending && triageMutation.variables === alert.id} />
                  </td>
                </tr>
              )}
              </React.Fragment>
            ))}</tbody>
          </table>
        )}
      </div>
    </div>
  );
}

function AITriagePanel({ result, loading }) {
  if (loading) {
    return (
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '14px 4px', color: 'var(--text-muted)', fontSize: 13 }}>
        <Loader2 size={14} className="spin" /> AI is analyzing this alert…
      </div>
    );
  }
  if (!result) {
    return (
      <div style={{ padding: '14px 4px', color: 'var(--text-muted)', fontSize: 13 }}>
        No AI provider configured — set ANTHROPIC_API_KEY, DEEPSEEK_API_KEY, or OPENAI_API_KEY on the backend to enable AI triage.
      </div>
    );
  }
  const verdictColor = result.verdict === 'true_positive' ? 'var(--danger)' : result.verdict === 'false_positive' ? 'var(--success)' : 'var(--warning)';
  return (
    <div style={{ padding: '14px 4px', display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 20 }}>
      <div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 10 }}>
          <span style={{ fontSize: 11, fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em', color: verdictColor }}>
            {(result.verdict || 'unknown').replace(/_/g, ' ')}
          </span>
          {result.fp_probability != null && (
            <span style={{ fontSize: 11, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
              FP probability: {result.fp_probability}%
            </span>
          )}
          {result.escalate && <span className="badge badge-critical">Escalate</span>}
        </div>
        <div style={{ fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.6, marginBottom: 8 }}>{result.likely_cause}</div>
        {result.escalation_reason && (
          <div style={{ fontSize: 12, color: 'var(--warning)', lineHeight: 1.6 }}>Why escalate: {result.escalation_reason}</div>
        )}
      </div>
      <div>
        <div style={{ fontSize: 11, fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: 8 }}>
          Recommended Triage Steps
        </div>
        <ol style={{ margin: 0, paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 4 }}>
          {(result.triage_steps || []).map((s, i) => (
            <li key={i} style={{ fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.5 }}>{s}</li>
          ))}
        </ol>
      </div>
    </div>
  );
}


export function IncidentDetailPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [comment, setComment] = React.useState('');

  const { data: incident, isLoading } = useQuery({
    queryKey: ['incident', id],
    queryFn: () => api.get(`/incidents/${id}`).then(r => r.data),
  });

  const commentMutation = useMutation({
    mutationFn: () => api.post(`/incidents/${id}/comments`, { content: comment }),
    onSuccess: () => { qc.invalidateQueries(['incident', id]); setComment(''); toast.success('Comment added'); },
  });

  const analyzeMutation = useMutation({
    mutationFn: () => api.post(`/incidents/${id}/analyze`),
    onSuccess: () => { qc.invalidateQueries(['incident', id]); toast.success('AI analysis complete'); },
    onError: () => toast.error('AI analysis failed'),
  });

  if (isLoading) return <div style={{ textAlign: 'center', padding: 80 }}><Loader2 size={24} className="spin" /></div>;
  if (!incident) return <div style={{ textAlign: 'center', padding: 80, color: 'var(--text-muted)' }}>Incident not found</div>;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      {/* Back + header */}
      <div>
        <button onClick={() => navigate('/incidents')} className="btn btn-ghost btn-sm" style={{ marginBottom: 16 }}>
          <ChevronLeft size={14} /> Incidents
        </button>
        <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 16 }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--text-muted)' }}>#{incident.incident_number}</span>
              <span className={`badge badge-${incident.severity}`}>{incident.severity}</span>
              <span className={`badge status-${incident.status}`}>{incident.status}</span>
            </div>
            <h1 style={{ fontSize: 20, fontWeight: 700, lineHeight: 1.3 }}>{incident.title}</h1>
          </div>
          <div style={{ display: 'flex', gap: 8, flexShrink: 0 }}>
            <button onClick={() => analyzeMutation.mutate()} className="btn btn-primary btn-sm" disabled={analyzeMutation.isPending}>
              {analyzeMutation.isPending ? <Loader2 size={13} className="spin" /> : <Activity size={13} />}
              AI Analyze
            </button>
          </div>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 20 }}>
        {/* Main panel */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {/* AI Summary */}
          {incident.ai_summary && (
            <div className="card" style={{ borderColor: 'rgba(14,165,233,0.3)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12, fontSize: 12, fontWeight: 700, color: 'var(--accent)', textTransform: 'uppercase', letterSpacing: '0.08em' }}>
                <Activity size={14} /> AI Analysis
              </div>
              <div style={{ fontSize: 14, color: 'var(--text-secondary)', lineHeight: 1.7 }}>{incident.ai_summary}</div>
            </div>
          )}

          {/* Attack chain */}
          {incident.attack_chain && Array.isArray(incident.attack_chain) && incident.attack_chain.length > 0 && (
            <div className="card">
              <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 16 }}>Attack Chain</div>
              {incident.attack_chain.map((step, i) => (
                <div key={i} style={{ display: 'flex', gap: 12, marginBottom: i < incident.attack_chain.length - 1 ? 16 : 0 }}>
                  <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
                    <div style={{ width: 28, height: 28, borderRadius: '50%', background: 'var(--accent-dim)', border: '1px solid var(--border-active)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 11, fontWeight: 700, color: 'var(--accent)', flexShrink: 0 }}>{i + 1}</div>
                    {i < incident.attack_chain.length - 1 && <div style={{ width: 1, flex: 1, background: 'var(--border)', marginTop: 4 }} />}
                  </div>
                  <div style={{ paddingBottom: 8 }}>
                    <div style={{ fontWeight: 600, fontSize: 13, color: 'var(--text-primary)', marginBottom: 4 }}>{step.stage}</div>
                    <div style={{ fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.5 }}>{step.description}</div>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Description */}
          {incident.description && (
            <div className="card">
              <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 10 }}>Description</div>
              <div style={{ fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.7, whiteSpace: 'pre-wrap' }}>{incident.description}</div>
            </div>
          )}

          {/* Comments */}
          <div className="card">
            <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 16 }}>Comments ({(incident.comments || []).length})</div>
            {(incident.comments || []).map((c, i) => (
              <div key={i} style={{ display: 'flex', gap: 10, marginBottom: 16 }}>
                <div style={{ width: 28, height: 28, borderRadius: '50%', background: 'var(--bg-elevated)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 11, fontWeight: 700, color: 'var(--text-secondary)', flexShrink: 0 }}>
                  {c.user_id ? 'A' : 'AI'}
                </div>
                <div>
                  <div style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 4 }}>{c.created_at ? format(parseISO(c.created_at), 'MMM d, HH:mm') : ''}</div>
                  <div style={{ fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.6 }}>{c.content}</div>
                </div>
              </div>
            ))}
            <div style={{ marginTop: 12 }}>
              <textarea value={comment} onChange={e => setComment(e.target.value)} placeholder="Add a comment…" rows={3} className="input" style={{ marginBottom: 8, resize: 'vertical' }} />
              <button onClick={() => commentMutation.mutate()} className="btn btn-primary btn-sm" disabled={!comment.trim() || commentMutation.isPending}>
                {commentMutation.isPending ? <Loader2 size={13} className="spin" /> : null} Add Comment
              </button>
            </div>
          </div>
        </div>

        {/* Sidebar */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div className="card">
            <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 16 }}>Details</div>
            {[
              ['Risk Score', incident.risk_score != null ? `${incident.risk_score}%` : '—'],
              ['Assigned To', incident.assigned_name || 'Unassigned'],
              ['Source IP', incident.source_ip || '—'],
              ['Dest IP', incident.destination_ip || '—'],
              ['Created', incident.created_at ? format(parseISO(incident.created_at), 'MMM d, yyyy HH:mm') : '—'],
              ['SLA Due', incident.sla_due_at ? format(parseISO(incident.sla_due_at), 'MMM d HH:mm') : '—'],
            ].map(([label, value]) => (
              <div key={label} style={{ display: 'flex', justifyContent: 'space-between', padding: '7px 0', borderBottom: '1px solid var(--border)' }}>
                <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>{label}</span>
                <span style={{ fontSize: 12, color: 'var(--text-primary)', fontWeight: 500, textAlign: 'right', maxWidth: 160, overflow: 'hidden', textOverflow: 'ellipsis', fontFamily: value?.includes('.') || value?.includes(':') ? 'var(--font-mono)' : 'inherit' }}>{value}</span>
              </div>
            ))}
          </div>

          {/* MITRE */}
          {(incident.mitre_techniques || []).length > 0 && (
            <div className="card">
              <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 12 }}>MITRE ATT&CK</div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                {incident.mitre_techniques.map(t => (
                  <span key={t} style={{ padding: '3px 8px', borderRadius: 4, background: 'var(--bg-elevated)', border: '1px solid var(--border)', fontSize: 11, fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>{t}</span>
                ))}
              </div>
            </div>
          )}

          {/* IOCs */}
          {(incident.iocs || []).length > 0 && (
            <div className="card">
              <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 12 }}>IOCs ({incident.iocs.length})</div>
              {incident.iocs.slice(0, 8).map((ioc, i) => (
                <div key={i} style={{ marginBottom: 8 }}>
                  <div style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>{ioc.type}</div>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-secondary)', wordBreak: 'break-all' }}>{ioc.value}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ─── Threat Intel Page ──────────────────────────────────────────────────────────
export function ThreatIntelPage() {
  const [search, setSearch] = React.useState('');
  const [iocType, setIocType] = React.useState('');

  const { data, isLoading } = useQuery({
    queryKey: ['threat-intel', { search, iocType }],
    queryFn: () => api.get('/threat-intel/iocs', { params: { search: search || undefined, ioc_type: iocType || undefined, limit: 50 } }).then(r => r.data),
  });

  const iocs = data?.data || [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div>
        <h1 style={{ fontSize: 22, fontWeight: 700, marginBottom: 4 }}>Threat Intelligence</h1>
        <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>IOC database, threat feeds, and enrichment</div>
      </div>
      <div style={{ display: 'flex', gap: 10 }}>
        <div style={{ position: 'relative', flex: 1, maxWidth: 340 }}>
          <Search size={14} style={{ position: 'absolute', left: 10, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
          <input type="text" value={search} onChange={e => setSearch(e.target.value)} placeholder="Search IPs, domains, hashes…" className="input" style={{ paddingLeft: 32 }} />
        </div>
        <select value={iocType} onChange={e => setIocType(e.target.value)} className="input" style={{ width: 140 }}>
          <option value="">All Types</option>
          {['ip','domain','hash','url','email'].map(t => <option key={t} value={t}>{t.toUpperCase()}</option>)}
        </select>
      </div>
      <div className="card" style={{ padding: 0 }}>
        {isLoading ? <div style={{ padding: 60, textAlign: 'center' }}><Loader2 size={20} className="spin" /></div> :
        iocs.length === 0 ? <div style={{ padding: 60, textAlign: 'center', color: 'var(--text-muted)' }}>No IOCs found</div> : (
          <table style={{ width: '100%' }}>
            <thead><tr style={{ borderBottom: '1px solid var(--border)' }}>
              {['Type','Value','Threat','Severity','Source','Confidence','Last Seen'].map(h => (
                <th key={h} style={{ textAlign: 'left', padding: '10px 14px', fontSize: 11, fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>{h}</th>
              ))}
            </tr></thead>
            <tbody>{iocs.map(ioc => (
              <tr key={ioc.id} style={{ borderBottom: '1px solid var(--border)' }}
                onMouseEnter={e => e.currentTarget.style.background = 'var(--bg-raised)'}
                onMouseLeave={e => e.currentTarget.style.background = 'transparent'}>
                <td style={{ padding: '10px 14px' }}><span style={{ padding: '2px 7px', borderRadius: 4, background: 'var(--bg-elevated)', fontSize: 10, fontFamily: 'var(--font-mono)', color: 'var(--accent)', fontWeight: 700 }}>{ioc.ioc_type?.toUpperCase()}</span></td>
                <td style={{ padding: '10px 14px', fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--text-secondary)', maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{ioc.value}</td>
                <td style={{ padding: '10px 14px', fontSize: 12, color: 'var(--text-secondary)' }}>{ioc.threat_type || '—'}</td>
                <td style={{ padding: '10px 14px' }}>{ioc.severity ? <span className={`badge badge-${ioc.severity}`}>{ioc.severity}</span> : '—'}</td>
                <td style={{ padding: '10px 14px', fontSize: 12, color: 'var(--text-muted)' }}>{ioc.source || '—'}</td>
                <td style={{ padding: '10px 14px', fontSize: 12, fontFamily: 'var(--font-mono)', color: ioc.confidence >= 80 ? 'var(--success)' : ioc.confidence >= 50 ? 'var(--warning)' : 'var(--text-muted)' }}>
                  {ioc.confidence != null ? `${ioc.confidence}%` : '—'}
                </td>
                <td style={{ padding: '10px 14px', fontSize: 11, fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                  {ioc.last_seen ? format(parseISO(ioc.last_seen), 'MMM d') : '—'}
                </td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </div>
    </div>
  );
}

// ─── Playbooks Page ─────────────────────────────────────────────────────────────
export function PlaybooksPage() {
  const qc = useQueryClient();
  const { data: playbooks = [], isLoading } = useQuery({
    queryKey: ['playbooks'],
    queryFn: () => api.get('/playbooks').then(r => r.data),
  });

  const toggleMutation = useMutation({
    mutationFn: ({ id, is_active }) => api.patch(`/playbooks/${id}`, { is_active }),
    onSuccess: () => qc.invalidateQueries(['playbooks']),
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <div><h1 style={{ fontSize: 22, fontWeight: 700, marginBottom: 4 }}>Playbooks</h1><div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>Automated response workflows</div></div>
        <button className="btn btn-primary"><Plus size={15} /> New Playbook</button>
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(320px, 1fr))', gap: 16 }}>
        {isLoading ? [1,2,3].map(i => <div key={i} style={{ height: 160, background: 'var(--bg-raised)', borderRadius: 12 }} />) :
        playbooks.map(pb => (
          <div key={pb.id} className="card">
            <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', marginBottom: 12 }}>
              <div>
                <div style={{ fontWeight: 700, fontSize: 14, marginBottom: 4 }}>{pb.name}</div>
                <div style={{ fontSize: 11, padding: '2px 7px', borderRadius: 4, background: 'var(--bg-elevated)', color: 'var(--text-muted)', display: 'inline-block' }}>{pb.category || 'General'}</div>
              </div>
              <div style={{ width: 8, height: 8, borderRadius: '50%', background: pb.is_active ? 'var(--success)' : 'var(--text-muted)', marginTop: 4 }} />
            </div>
            <div style={{ fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.5, marginBottom: 16 }}>{pb.description || 'No description'}</div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 11, color: 'var(--text-muted)' }}>
              <span>{pb.run_count || 0} runs · {pb.success_count || 0} successful</span>
              <div style={{ display: 'flex', gap: 6 }}>
                <button className="btn btn-ghost btn-sm"><Edit size={12} /></button>
                <button onClick={() => toggleMutation.mutate({ id: pb.id, is_active: !pb.is_active })} className={`btn btn-sm ${pb.is_active ? 'btn-ghost' : 'btn-success'}`}>
                  {pb.is_active ? <><Pause size={12} /> Disable</> : <><Play size={12} /> Enable</>}
                </button>
              </div>
            </div>
          </div>
        ))}
        {!isLoading && playbooks.length === 0 && (
          <div style={{ gridColumn: '1/-1', textAlign: 'center', padding: '60px 20px', color: 'var(--text-muted)' }}>
            <BookOpen size={32} style={{ marginBottom: 12, opacity: 0.3 }} /><div>No playbooks configured</div>
          </div>
        )}
      </div>
    </div>
  );
}

// ─── Reports Page ───────────────────────────────────────────────────────────────
export function ReportsPage() {
  const qc = useQueryClient();
  const [downloading, setDownloading] = React.useState(null);

  const { data: reports = [], isLoading } = useQuery({
    queryKey: ['reports'],
    queryFn: () => api.get('/reports').then(r => r.data),
    refetchInterval: 8_000,
  });

  const generateMutation = useMutation({
    mutationFn: (type) => api.post('/reports', { report_type: type, parameters: {} }),
    onSuccess: () => { toast.success('Generating report…'); qc.invalidateQueries(['reports']); },
  });

  const handleDownload = async (r) => {
    setDownloading(r.id);
    try {
      const resp = await api.get(`/reports/${r.id}/download`, { responseType: 'blob' });
      const url  = URL.createObjectURL(new Blob([resp.data], { type: 'application/pdf' }));
      const a    = document.createElement('a');
      a.href     = url;
      a.download = `${r.title.replace(/[^a-z0-9]/gi, '_')}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      toast.error('Download failed');
    } finally {
      setDownloading(null);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      <div><h1 style={{ fontSize: 22, fontWeight: 700, marginBottom: 4 }}>Reports</h1><div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>Generate and schedule security reports</div></div>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(240px, 1fr))', gap: 14 }}>
        {[
          { type: 'executive_summary', label: 'Executive Summary', Icon: BarChart2, color: 'var(--accent)', desc: 'High-level overview for leadership' },
          { type: 'incident_report', label: 'Incident Report', Icon: Shield, color: 'var(--danger)', desc: 'Detailed incident timeline and findings' },
          { type: 'threat_landscape', label: 'Threat Landscape', Icon: Globe, color: 'var(--warning)', desc: 'Threat trends and attack patterns' },
          { type: 'compliance', label: 'Compliance Report', Icon: CheckCircle, color: 'var(--success)', desc: 'SOC 2 / ISO 27001 evidence' },
        ].map(({ type, label, Icon, color, desc }) => (
          <button key={type} onClick={() => generateMutation.mutate(type)} disabled={generateMutation.isPending}
            className="card" style={{ textAlign: 'left', cursor: 'pointer', border: '1px solid var(--border)' }}>
            <div style={{ width: 44, height: 44, borderRadius: 10, background: `${color}18`, border: `1px solid ${color}30`, display: 'flex', alignItems: 'center', justifyContent: 'center', marginBottom: 12 }}>
              <Icon size={22} style={{ color }} />
            </div>
            <div style={{ fontWeight: 700, fontSize: 14, marginBottom: 4 }}>{label}</div>
            <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 14 }}>{desc}</div>
            <div style={{ fontSize: 12, color: 'var(--accent)', fontWeight: 600 }}>Generate →</div>
          </button>
        ))}
      </div>
      <div>
        <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 14 }}>Recent Reports</div>
        <div className="card" style={{ padding: 0 }}>
          {isLoading ? <div style={{ padding: 40, textAlign: 'center' }}><Loader2 size={20} className="spin" /></div> :
          reports.length === 0 ? <div style={{ padding: 40, textAlign: 'center', color: 'var(--text-muted)' }}>No reports generated yet</div> : (
            <table style={{ width: '100%' }}>
              <thead><tr style={{ borderBottom: '1px solid var(--border)' }}>
                {['Title','Type','Status','Generated',''].map(h => <th key={h} style={{ textAlign: 'left', padding: '10px 14px', fontSize: 11, fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>{h}</th>)}
              </tr></thead>
              <tbody>{reports.map(r => (
                <tr key={r.id} style={{ borderBottom: '1px solid var(--border)' }}>
                  <td style={{ padding: '10px 14px', fontWeight: 500, fontSize: 13 }}>{r.title}</td>
                  <td style={{ padding: '10px 14px', fontSize: 12, color: 'var(--text-muted)' }}>{r.report_type}</td>
                  <td style={{ padding: '10px 14px' }}><span className={`badge ${r.status === 'completed' ? 'badge-low' : r.status === 'failed' ? 'badge-critical' : 'badge-medium'}`}>{r.status}</span></td>
                  <td style={{ padding: '10px 14px', fontSize: 11, fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>{r.created_at ? format(parseISO(r.created_at), 'MMM d, HH:mm') : '—'}</td>
                  <td style={{ padding: '10px 14px' }}>
                    {r.status === 'completed' && r.file_url && (
                      <button
                        onClick={() => handleDownload(r)}
                        disabled={downloading === r.id}
                        className="btn btn-ghost btn-sm"
                      >
                        {downloading === r.id ? <Loader2 size={12} className="spin" /> : <Download size={12} />} Download
                      </button>
                    )}
                  </td>
                </tr>
              ))}</tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}

// ─── Settings Page ──────────────────────────────────────────────────────────────
export function SettingsPage() {
  const { user, updateUser, logout } = useAuthStore();
  const navigate = useNavigate();
  const [form, setForm] = React.useState({ firstName: user?.firstName || '', lastName: user?.lastName || '', phone: user?.phone || '' });
  const [showPwForm, setShowPwForm] = React.useState(false);
  const [pwForm, setPwForm] = React.useState({ currentPassword: '', newPassword: '', confirmPassword: '' });
  const updateMutation = useMutation({
    mutationFn: (data) => api.patch('/users/me', data),
    onSuccess: (res) => { updateUser(res.data); toast.success('Profile updated'); },
    onError: () => toast.error('Update failed'),
  });
  const notifMutation = useMutation({
    mutationFn: (prefs) => api.patch('/users/me', { notification_prefs: prefs }),
    onSuccess: (res) => { updateUser(res.data); },
    onError: () => toast.error('Failed to save preference'),
  });
  const changePwMutation = useMutation({
    mutationFn: ({ currentPassword, newPassword }) => api.post('/auth/change-password', { currentPassword, newPassword }),
    onSuccess: async () => {
      toast.success('Password changed. Please log in again.');
      setShowPwForm(false);
      setPwForm({ currentPassword: '', newPassword: '', confirmPassword: '' });
      await logout();
      navigate('/login');
    },
    onError: (err) => toast.error(err.response?.data?.error || 'Failed to change password'),
  });

  const submitPasswordChange = (e) => {
    e.preventDefault();
    if (pwForm.newPassword.length < 8) return toast.error('New password must be at least 8 characters');
    if (pwForm.newPassword !== pwForm.confirmPassword) return toast.error('Passwords do not match');
    changePwMutation.mutate(pwForm);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24, maxWidth: 700 }}>
      <div><h1 style={{ fontSize: 22, fontWeight: 700, marginBottom: 4 }}>Settings</h1><div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>Manage your account and preferences</div></div>
      <div className="card">
        <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 20, display: 'flex', alignItems: 'center', gap: 8 }}><User size={15} color="var(--accent)" /> Profile</div>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16, marginBottom: 16 }}>
          <div className="input-group"><label className="input-label">First Name</label><input className="input" value={form.firstName} onChange={e => setForm(f => ({ ...f, firstName: e.target.value }))} /></div>
          <div className="input-group"><label className="input-label">Last Name</label><input className="input" value={form.lastName} onChange={e => setForm(f => ({ ...f, lastName: e.target.value }))} /></div>
        </div>
        <div className="input-group" style={{ marginBottom: 20 }}>
          <label className="input-label">Email</label>
          <input className="input" value={user?.email || ''} disabled style={{ opacity: 0.6 }} />
        </div>
        <button onClick={() => updateMutation.mutate(form)} className="btn btn-primary" disabled={updateMutation.isPending}>
          {updateMutation.isPending ? <Loader2 size={14} className="spin" /> : null} Save Changes
        </button>
      </div>
      <div className="card">
        <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 20, display: 'flex', alignItems: 'center', gap: 8 }}><Lock size={15} color="var(--accent)" /> Security</div>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '12px 0', borderBottom: '1px solid var(--border)' }}>
          <div><div style={{ fontWeight: 500, fontSize: 13 }}>Two-Factor Authentication</div><div style={{ fontSize: 12, color: 'var(--text-muted)' }}>Add an extra layer of security</div></div>
          <span style={{ fontSize: 12, color: user?.two_factor_enabled ? 'var(--success)' : 'var(--text-muted)' }}>{user?.two_factor_enabled ? 'Enabled' : 'Disabled'}</span>
        </div>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '12px 0', borderBottom: showPwForm ? 'none' : undefined }}>
          <div><div style={{ fontWeight: 500, fontSize: 13 }}>Password</div><div style={{ fontSize: 12, color: 'var(--text-muted)' }}>Change your account password</div></div>
          <button className="btn btn-ghost btn-sm" onClick={() => setShowPwForm(s => !s)}><Key size={13} /> {showPwForm ? 'Cancel' : 'Change'}</button>
        </div>
        {showPwForm && (
          <form onSubmit={submitPasswordChange} style={{ display: 'flex', flexDirection: 'column', gap: 12, paddingBottom: 16 }}>
            <div className="input-group">
              <label className="input-label">Current Password</label>
              <input type="password" className="input" value={pwForm.currentPassword} onChange={e => setPwForm(f => ({ ...f, currentPassword: e.target.value }))} required />
            </div>
            <div className="input-group">
              <label className="input-label">New Password</label>
              <input type="password" className="input" value={pwForm.newPassword} onChange={e => setPwForm(f => ({ ...f, newPassword: e.target.value }))} required minLength={8} />
            </div>
            <div className="input-group">
              <label className="input-label">Confirm New Password</label>
              <input type="password" className="input" value={pwForm.confirmPassword} onChange={e => setPwForm(f => ({ ...f, confirmPassword: e.target.value }))} required minLength={8} />
            </div>
            <button type="submit" className="btn btn-primary btn-sm" style={{ alignSelf: 'flex-start' }} disabled={changePwMutation.isPending}>
              {changePwMutation.isPending ? <Loader2 size={13} className="spin" /> : null} Update Password
            </button>
          </form>
        )}
      </div>
      <div className="card">
        <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 20, display: 'flex', alignItems: 'center', gap: 8 }}><Bell size={15} color="var(--accent)" /> Notifications</div>
        {[
          { key: 'email', label: 'Email alerts', desc: 'Receive critical alerts via email' },
          { key: 'in_app', label: 'In-app notifications', desc: 'Show notifications in the dashboard' },
          { key: 'telegram', label: 'Telegram alerts', desc: 'Send alerts to your Telegram' },
        ].map(({ key, label, desc }) => (
          <div key={key} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 0', borderBottom: '1px solid var(--border)' }}>
            <div><div style={{ fontWeight: 500, fontSize: 13 }}>{label}</div><div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{desc}</div></div>
            <div
              onClick={() => {
                const current = user?.notification_prefs || {};
                notifMutation.mutate({ ...current, [key]: !current[key] });
              }}
              style={{ width: 36, height: 20, borderRadius: 10, background: user?.notification_prefs?.[key] ? 'var(--accent)' : 'var(--bg-elevated)', border: '1px solid var(--border)', cursor: 'pointer', transition: 'background 0.2s', flexShrink: 0 }}
            />
          </div>
        ))}
      </div>
    </div>
  );
}

// ─── Logs Page ──────────────────────────────────────────────────────────────────
export function LogsPage() {
  const [query, setQuery] = React.useState('');
  const { data, isLoading } = useQuery({
    queryKey: ['logs', query],
    queryFn: () => api.get('/logs', { params: { q: query || undefined, limit: 100 } }).then(r => r.data),
    enabled: true,
  });
  const logs = data?.hits || [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div><h1 style={{ fontSize: 22, fontWeight: 700, marginBottom: 4 }}>Log Explorer</h1><div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>Search and analyze raw security logs</div></div>
      <div style={{ position: 'relative' }}>
        <Search size={14} style={{ position: 'absolute', left: 12, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
        <input type="text" value={query} onChange={e => setQuery(e.target.value)} placeholder='Search logs… (e.g. src_ip:192.168.1.1 OR action:block)' className="input" style={{ paddingLeft: 36, fontFamily: 'var(--font-mono)' }} />
      </div>
      <div style={{ background: 'var(--bg-surface)', border: '1px solid var(--border)', borderRadius: 'var(--radius-lg)', overflow: 'hidden' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '10px 16px', borderBottom: '1px solid var(--border)', background: 'var(--bg-raised)' }}>
          <div className="live-dot" /><span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-muted)' }}>LIVE LOG STREAM</span>
          <span style={{ marginLeft: 'auto', fontSize: 11, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>{logs.length} results</span>
        </div>
        <div style={{ fontFamily: 'var(--font-mono)', fontSize: 11, overflowY: 'auto', maxHeight: 520 }}>
          {isLoading ? <div style={{ padding: 40, textAlign: 'center' }}><Loader2 size={16} className="spin" /></div> :
          logs.length === 0 ? <div style={{ padding: 40, textAlign: 'center', color: 'var(--text-muted)' }}>No logs found</div> :
          logs.map((log, i) => (
            <div key={i} style={{ display: 'flex', gap: 16, padding: '6px 16px', borderBottom: '1px solid rgba(56,139,253,0.05)',
              background: i % 2 === 0 ? 'transparent' : 'rgba(255,255,255,0.01)' }}>
              <span style={{ color: 'var(--text-muted)', flexShrink: 0, minWidth: 80 }}>{log.timestamp ? format(parseISO(log.timestamp), 'HH:mm:ss') : ''}</span>
              <span style={{ color: log.severity === 'critical' ? 'var(--danger)' : log.severity === 'high' ? 'var(--warning)' : 'var(--text-muted)', flexShrink: 0, width: 60, textTransform: 'uppercase', fontSize: 10 }}>{log.severity || 'info'}</span>
              <span style={{ color: 'var(--text-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{log.message || JSON.stringify(log._source)}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// ─── Audit Page ─────────────────────────────────────────────────────────────────
export function AuditPage() {
  const { data, isLoading } = useQuery({
    queryKey: ['audit'],
    queryFn: () => api.get('/audit?limit=100').then(r => r.data),
  });
  const logs = data?.data || [];
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div><h1 style={{ fontSize: 22, fontWeight: 700, marginBottom: 4 }}>Audit Trail</h1><div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>Complete user activity and system change log</div></div>
      <div className="card" style={{ padding: 0 }}>
        {isLoading ? <div style={{ padding: 40, textAlign: 'center' }}><Loader2 size={20} className="spin" /></div> :
        logs.length === 0 ? <div style={{ padding: 40, textAlign: 'center', color: 'var(--text-muted)' }}>No audit records</div> : (
          <table style={{ width: '100%' }}>
            <thead><tr style={{ borderBottom: '1px solid var(--border)' }}>
              {['Time','User','Action','Resource','IP'].map(h => <th key={h} style={{ textAlign: 'left', padding: '10px 14px', fontSize: 11, fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>{h}</th>)}
            </tr></thead>
            <tbody>{logs.map(l => (
              <tr key={l.id} style={{ borderBottom: '1px solid var(--border)' }}>
                <td style={{ padding: '9px 14px', fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-muted)' }}>{l.created_at ? format(parseISO(l.created_at), 'MMM d HH:mm:ss') : '—'}</td>
                <td style={{ padding: '9px 14px', fontSize: 12, color: 'var(--text-secondary)' }}>{l.user_email || 'System'}</td>
                <td style={{ padding: '9px 14px' }}><span style={{ padding: '2px 7px', borderRadius: 4, background: 'var(--bg-elevated)', fontSize: 11, fontFamily: 'var(--font-mono)', color: 'var(--accent)' }}>{l.action}</span></td>
                <td style={{ padding: '9px 14px', fontSize: 12, color: 'var(--text-muted)' }}>{l.resource_type}{l.resource_id ? ` #${l.resource_id.slice(0,8)}` : ''}</td>
                <td style={{ padding: '9px 14px', fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-muted)' }}>{l.ip_address || '—'}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </div>
    </div>
  );
}

// ─── Admin Page ─────────────────────────────────────────────────────────────────
export function AdminPage() {
  const qc = useQueryClient();
  const { data: users = [], isLoading } = useQuery({ queryKey: ['admin-users'], queryFn: () => api.get('/admin/users').then(r => r.data) });

  const toggleMutation = useMutation({
    mutationFn: ({ id, is_active }) => api.patch(`/admin/users/${id}`, { is_active }),
    onSuccess: () => { qc.invalidateQueries(['admin-users']); toast.success('User updated'); },
    onError:   () => toast.error('Failed to update user'),
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <div><h1 style={{ fontSize: 22, fontWeight: 700, marginBottom: 4 }}>Admin Panel</h1><div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>User management and organization settings</div></div>
        <button className="btn btn-primary"><Plus size={15} /> Invite User</button>
      </div>
      <div className="card" style={{ padding: 0 }}>
        {isLoading ? <div style={{ padding: 40, textAlign: 'center' }}><Loader2 size={20} className="spin" /></div> : (
          <table style={{ width: '100%' }}>
            <thead><tr style={{ borderBottom: '1px solid var(--border)' }}>
              {['User','Role','Status','Last Login','Actions'].map(h => <th key={h} style={{ textAlign: 'left', padding: '10px 14px', fontSize: 11, fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>{h}</th>)}
            </tr></thead>
            <tbody>{users.map(u => (
              <tr key={u.id} style={{ borderBottom: '1px solid var(--border)' }}>
                <td style={{ padding: '10px 14px' }}>
                  <div style={{ fontWeight: 500, fontSize: 13 }}>{u.first_name} {u.last_name}</div>
                  <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{u.email}</div>
                </td>
                <td style={{ padding: '10px 14px' }}><span style={{ padding: '2px 8px', borderRadius: 4, background: 'var(--bg-elevated)', fontSize: 11, color: 'var(--text-secondary)', textTransform: 'capitalize' }}>{u.role}</span></td>
                <td style={{ padding: '10px 14px' }}><span style={{ fontSize: 12, color: u.is_active ? 'var(--success)' : 'var(--danger)' }}>{u.is_active ? 'Active' : 'Disabled'}</span></td>
                <td style={{ padding: '10px 14px', fontSize: 11, fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>{u.last_login_at ? format(parseISO(u.last_login_at), 'MMM d HH:mm') : 'Never'}</td>
                <td style={{ padding: '10px 14px' }}>
                  <div style={{ display: 'flex', gap: 6 }}>
                    <button className="btn btn-ghost btn-sm"><Edit size={12} /></button>
                    <button
                      className="btn btn-ghost btn-sm"
                      style={{ color: u.is_active ? 'var(--danger)' : 'var(--success)' }}
                      disabled={toggleMutation.isPending}
                      onClick={() => toggleMutation.mutate({ id: u.id, is_active: !u.is_active })}
                    >
                      {u.is_active ? 'Disable' : 'Enable'}
                    </button>
                  </div>
                </td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </div>
    </div>
  );
}

// ─── Not Found ──────────────────────────────────────────────────────────────────
export function NotFoundPage() {
  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', background: 'var(--bg-base)', textAlign: 'center', padding: 40 }}>
      <div style={{ fontSize: 80, fontFamily: 'var(--font-mono)', fontWeight: 900, color: 'var(--border-hover)', marginBottom: 16 }}>404</div>
      <h1 style={{ fontSize: 24, fontWeight: 700, marginBottom: 8 }}>Page Not Found</h1>
      <p style={{ color: 'var(--text-secondary)', marginBottom: 24 }}>The page you're looking for doesn't exist.</p>
      <Link to="/dashboard" className="btn btn-primary">← Back to Dashboard</Link>
    </div>
  );
}

// ─── Forgot Password ────────────────────────────────────────────────────────────
export function ForgotPasswordPage() {
  const [email, setEmail] = React.useState('');
  const [sent, setSent] = React.useState(false);
  const mutation = useMutation({
    mutationFn: () => api.post('/auth/forgot-password', { email }),
    onSuccess: () => setSent(true),
  });
  return (
    <div className="animate-fade-in">
      <div style={{ marginBottom: 28 }}>
        <h2 style={{ fontSize: 24, fontWeight: 700, marginBottom: 8 }}>Reset password</h2>
        <p style={{ fontSize: 14, color: 'var(--text-secondary)' }}>Enter your email and we'll send a reset link.</p>
      </div>
      {sent ? (
        <div style={{ padding: 16, borderRadius: 8, background: 'rgba(16,185,129,0.1)', border: '1px solid rgba(16,185,129,0.3)', color: 'var(--success)', fontSize: 13 }}>
          ✓ Reset link sent. Check your email.
        </div>
      ) : (
        <form onSubmit={e => { e.preventDefault(); mutation.mutate(); }} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="input-group"><label className="input-label">Email</label><input type="email" value={email} onChange={e => setEmail(e.target.value)} className="input" required /></div>
          <button type="submit" className="btn btn-primary" disabled={mutation.isPending}>{mutation.isPending ? 'Sending…' : 'Send Reset Link'}</button>
          <Link to="/login" style={{ fontSize: 13, color: 'var(--text-secondary)', textAlign: 'center' }}>← Back to login</Link>
        </form>
      )}
    </div>
  );
}

// ─── Reset Password ─────────────────────────────────────────────────────────────
export function ResetPasswordPage() {
  const [password, setPassword] = React.useState('');
  const [done, setDone] = React.useState(false);
  const navigate = useNavigate();
  const token = new URLSearchParams(window.location.search).get('token');
  const mutation = useMutation({
    mutationFn: () => api.post('/auth/reset-password', { token, password }),
    onSuccess: () => { setDone(true); setTimeout(() => navigate('/login'), 2000); },
    onError: () => toast.error('Reset failed. Link may be expired.'),
  });
  return (
    <div className="animate-fade-in">
      <div style={{ marginBottom: 28 }}><h2 style={{ fontSize: 24, fontWeight: 700, marginBottom: 8 }}>Set new password</h2></div>
      {done ? <div style={{ padding: 16, borderRadius: 8, background: 'rgba(16,185,129,0.1)', border: '1px solid rgba(16,185,129,0.3)', color: 'var(--success)', fontSize: 13 }}>✓ Password reset. Redirecting to login…</div> : (
        <form onSubmit={e => { e.preventDefault(); mutation.mutate(); }} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="input-group"><label className="input-label">New Password</label><input type="password" value={password} onChange={e => setPassword(e.target.value)} className="input" required minLength={8} /></div>
          <button type="submit" className="btn btn-primary" disabled={mutation.isPending}>{mutation.isPending ? 'Resetting…' : 'Reset Password'}</button>
        </form>
      )}
    </div>
  );
}

// ─── Verify Email ───────────────────────────────────────────────────────────────
export function VerifyEmailPage() {
  const token = new URLSearchParams(window.location.search).get('token');
  const { data, isLoading, error } = useQuery({
    queryKey: ['verify-email', token],
    queryFn: () => api.get(`/auth/verify-email?token=${token}`),
    enabled: !!token,
    retry: false,
  });
  return (
    <div className="animate-fade-in" style={{ textAlign: 'center' }}>
      {isLoading ? <div><Loader2 size={24} className="spin" style={{ marginBottom: 12 }} /><p>Verifying…</p></div> :
       error ? <div style={{ color: 'var(--danger)' }}>Verification failed. Link may be expired.</div> :
       <div><div style={{ fontSize: 32, marginBottom: 12 }}>✅</div><h2 style={{ fontSize: 20, fontWeight: 700, marginBottom: 8 }}>Email verified!</h2><Link to="/dashboard" className="btn btn-primary">Go to Dashboard</Link></div>}
    </div>
  );
}

export function LoadingScreen() {
  return (
    <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', background: 'var(--bg-base)' }}>
      <div style={{ textAlign: 'center' }}>
        <div style={{ width: 40, height: 40, borderRadius: 10, background: 'linear-gradient(135deg, #0ea5e9, #0284c7)', display: 'flex', alignItems: 'center', justifyContent: 'center', margin: '0 auto 16px' }}>
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="white" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2" /></svg>
        </div>
        <div style={{ fontSize: 13, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>Loading…</div>
      </div>
    </div>
  );
}
