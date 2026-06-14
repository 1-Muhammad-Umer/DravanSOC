import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Plug, Search, CheckCircle, Copy, ChevronDown, ChevronRight,
  Wifi, Globe, Shield, Terminal, Cloud, Server, Activity, Eye,
  AlertTriangle, BookOpen,
} from 'lucide-react';
import api from '../utils/api';
import toast from 'react-hot-toast';

const CATEGORY_ICONS = {
  'Firewall/NGFW':       Shield,
  'IDS/IPS':             Eye,
  'EDR/XDR':             Activity,
  'Endpoint Telemetry':  Terminal,
  'SIEM/Log Management': Server,
  'Log Management':      Server,
  'Cloud Logging':       Cloud,
  'NDR':                 Wifi,
  'NDR/OT':              Wifi,
  'Threat Intel':        Globe,
};

const TRANSPORT_COLORS = {
  'Syslog UDP/TCP': '#3b82f6',
  'Syslog UDP':     '#3b82f6',
  'Syslog TCP':     '#3b82f6',
  'HTTP (POST)':    '#10b981',
  'Kafka':          '#f59e0b',
  'HTTP GELF':      '#8b5cf6',
};

function CopyButton({ text }) {
  const [copied, setCopied] = useState(false);
  const handle = () => {
    navigator.clipboard.writeText(text).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    });
  };
  return (
    <button onClick={handle} style={{ background: 'none', border: 'none', cursor: 'pointer', padding: '2px 6px', color: copied ? '#10b981' : '#64748b', display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 11 }}>
      {copied ? <CheckCircle size={12} /> : <Copy size={12} />}
      {copied ? 'Copied' : 'Copy'}
    </button>
  );
}

function ConnectorCard({ connector, syslogHost, httpBase }) {
  const [open, setOpen] = useState(false);
  const tColor = TRANSPORT_COLORS[connector.transport] || '#64748b';
  const endpoint = connector.endpoint ? `${httpBase}${connector.endpoint.replace('/api/ingest', '')}` : `${syslogHost}:${connector.port}`;

  const setupText = connector.setup
    .replace('<IP>', syslogHost || '<platform-ip>')
    .replace('<platform>', syslogHost || '<platform-host>')
    .replace('/api/ingest', httpBase || '/api/ingest');

  return (
    <div style={{ background: '#0f172a', border: '1px solid #1e293b', borderRadius: 8, overflow: 'hidden', marginBottom: 8 }}>
      <div
        onClick={() => setOpen(o => !o)}
        style={{ padding: '12px 16px', display: 'flex', alignItems: 'center', gap: 12, cursor: 'pointer' }}
      >
        <div style={{ flex: 1 }}>
          <div style={{ fontSize: 14, fontWeight: 600, color: '#e2e8f0' }}>{connector.name}</div>
          <div style={{ fontSize: 11, color: '#64748b', marginTop: 2 }}>{connector.format}</div>
        </div>
        <span style={{ fontSize: 10, padding: '2px 8px', borderRadius: 4, background: tColor + '22', color: tColor, border: `1px solid ${tColor}44` }}>
          {connector.transport}
        </span>
        {open ? <ChevronDown size={14} color="#64748b" /> : <ChevronRight size={14} color="#64748b" />}
      </div>

      {open && (
        <div style={{ borderTop: '1px solid #1e293b', padding: '12px 16px', background: '#080f1a' }}>
          <div style={{ fontSize: 11, color: '#94a3b8', marginBottom: 8, display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{ color: '#64748b' }}>Endpoint:</span>
            <code style={{ background: '#1e293b', padding: '2px 8px', borderRadius: 4, color: '#7dd3fc', fontSize: 11 }}>
              {endpoint}
            </code>
            <CopyButton text={endpoint} />
          </div>
          <div style={{ fontSize: 11, color: '#94a3b8', marginBottom: 6 }}>Setup:</div>
          <div style={{ position: 'relative' }}>
            <pre style={{
              background: '#1e293b', borderRadius: 6, padding: '10px 12px',
              fontSize: 11, color: '#94a3b8', overflowX: 'auto', margin: 0,
              fontFamily: 'JetBrains Mono, monospace', lineHeight: 1.6,
              whiteSpace: 'pre-wrap', wordBreak: 'break-all',
            }}>
              {setupText}
            </pre>
            <div style={{ position: 'absolute', top: 6, right: 8 }}>
              <CopyButton text={setupText} />
            </div>
          </div>
          {connector.vendor && (
            <div style={{ marginTop: 8, fontSize: 10, color: '#475569' }}>
              Vendor hint header: <code style={{ color: '#7dd3fc' }}>X-Vendor: {connector.vendor}</code>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function ConnectorsPage() {
  const [search, setSearch] = useState('');
  const [activeCategory, setActiveCategory] = useState('All');

  const { data, isLoading, error } = useQuery({
    queryKey: ['connector-sources'],
    queryFn: () => api.get('/ingest/sources').then(r => r.data),
    staleTime: 300_000,
  });

  const allConnectors = data
    ? Object.values(data.connectors).flat()
    : [];

  const categories = ['All', ...Object.keys(data?.connectors || {})];

  const filtered = allConnectors.filter(c => {
    const matchesCat = activeCategory === 'All' || c.category === activeCategory;
    const q = search.toLowerCase();
    const matchesSearch = !q || c.name.toLowerCase().includes(q) || c.format.toLowerCase().includes(q) || c.category.toLowerCase().includes(q);
    return matchesCat && matchesSearch;
  });

  const grouped = {};
  for (const c of filtered) {
    if (!grouped[c.category]) grouped[c.category] = [];
    grouped[c.category].push(c);
  }

  return (
    <div style={{ padding: '24px', maxWidth: 1100, margin: '0 auto' }}>
      {/* Header */}
      <div style={{ marginBottom: 24 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 6 }}>
          <Plug size={22} color="#3b82f6" />
          <h1 style={{ fontSize: 22, fontWeight: 700, color: '#e2e8f0', margin: 0 }}>Universal Connectors</h1>
          {data && (
            <span style={{ fontSize: 11, background: '#1e293b', color: '#94a3b8', padding: '2px 10px', borderRadius: 12 }}>
              {data.total} tools supported
            </span>
          )}
        </div>
        <p style={{ color: '#64748b', fontSize: 13, margin: 0 }}>
          Connect any security tool — firewalls, EDR, IDS/IPS, SIEM, cloud logging, NDR, and more.
        </p>
      </div>

      {/* Ingestion endpoints banner */}
      {data && (
        <div style={{ background: '#0f172a', border: '1px solid #1e3a5f', borderRadius: 10, padding: '14px 18px', marginBottom: 20, display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12 }}>
          {[
            { label: 'Syslog (UDP/TCP)', value: `${data.syslog_endpoint?.host}:${data.syslog_endpoint?.udp_port}`, color: '#3b82f6' },
            { label: 'HTTP Ingest', value: data.http_base, color: '#10b981' },
            { label: 'Splunk HEC', value: `${data.http_base}/hec`, color: '#f59e0b' },
            { label: 'GELF HTTP', value: `${data.http_base}/gelf`, color: '#8b5cf6' },
            { label: 'Kafka Topic', value: data.kafka_topic, color: '#ec4899' },
          ].map(ep => (
            <div key={ep.label}>
              <div style={{ fontSize: 10, color: '#64748b', marginBottom: 3 }}>{ep.label}</div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <code style={{ fontSize: 11, color: ep.color, background: ep.color + '11', padding: '3px 8px', borderRadius: 4, flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {ep.value}
                </code>
                <CopyButton text={ep.value} />
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Filters */}
      <div style={{ display: 'flex', gap: 12, marginBottom: 20, flexWrap: 'wrap' }}>
        <div style={{ position: 'relative', flex: '1 1 220px', minWidth: 220 }}>
          <Search size={14} color="#64748b" style={{ position: 'absolute', left: 10, top: '50%', transform: 'translateY(-50%)' }} />
          <input
            value={search}
            onChange={e => setSearch(e.target.value)}
            placeholder="Search connectors..."
            style={{
              width: '100%', boxSizing: 'border-box',
              background: '#0f172a', border: '1px solid #1e293b', borderRadius: 6,
              padding: '8px 10px 8px 32px', color: '#e2e8f0', fontSize: 13,
              fontFamily: 'JetBrains Mono, monospace', outline: 'none',
            }}
          />
        </div>
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
          {categories.map(cat => {
            const Icon = CATEGORY_ICONS[cat] || Plug;
            return (
              <button
                key={cat}
                onClick={() => setActiveCategory(cat)}
                style={{
                  background: activeCategory === cat ? '#1e3a5f' : '#0f172a',
                  border: `1px solid ${activeCategory === cat ? '#3b82f6' : '#1e293b'}`,
                  borderRadius: 6, padding: '6px 12px', cursor: 'pointer',
                  color: activeCategory === cat ? '#3b82f6' : '#64748b',
                  fontSize: 12, display: 'flex', alignItems: 'center', gap: 5,
                  fontFamily: 'JetBrains Mono, monospace',
                }}
              >
                <Icon size={12} />
                {cat}
              </button>
            );
          })}
        </div>
      </div>

      {/* Connector list */}
      {isLoading && (
        <div style={{ textAlign: 'center', color: '#64748b', padding: 48, fontSize: 13 }}>
          Loading connector catalog...
        </div>
      )}
      {error && (
        <div style={{ textAlign: 'center', color: '#ef4444', padding: 48, fontSize: 13 }}>
          <AlertTriangle size={20} style={{ marginBottom: 8, display: 'block', margin: '0 auto 8px' }} />
          Failed to load connectors. Is the backend running?
        </div>
      )}

      {!isLoading && !error && Object.entries(grouped).map(([category, connectors]) => {
        const Icon = CATEGORY_ICONS[category] || Plug;
        return (
          <div key={category} style={{ marginBottom: 28 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12, paddingBottom: 6, borderBottom: '1px solid #1e293b' }}>
              <Icon size={15} color="#3b82f6" />
              <span style={{ fontSize: 13, fontWeight: 600, color: '#94a3b8' }}>{category}</span>
              <span style={{ fontSize: 10, color: '#475569' }}>({connectors.length})</span>
            </div>
            {connectors.map(c => (
              <ConnectorCard
                key={c.id}
                connector={c}
                syslogHost={data?.syslog_endpoint?.host}
                httpBase={data?.http_base}
              />
            ))}
          </div>
        );
      })}

      {!isLoading && !error && filtered.length === 0 && (
        <div style={{ textAlign: 'center', color: '#64748b', padding: 48 }}>
          <BookOpen size={32} style={{ marginBottom: 12, display: 'block', margin: '0 auto 12px', opacity: 0.3 }} />
          No connectors match your search.
        </div>
      )}
    </div>
  );
}
