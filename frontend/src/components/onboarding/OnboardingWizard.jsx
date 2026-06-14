import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Shield, Database, Users, CheckCircle2, ChevronRight,
  Server, Globe, Wifi, Loader2, Zap, FileText, X,
} from 'lucide-react';
import api from '../../utils/api';

const STEPS = [
  { id: 'welcome',     label: 'Welcome',      icon: Shield },
  { id: 'datasources', label: 'Data Sources', icon: Database },
  { id: 'team',        label: 'Team',         icon: Users },
  { id: 'complete',    label: 'Complete',     icon: CheckCircle2 },
];

const INDUSTRIES = [
  'Financial Services', 'Healthcare', 'Technology', 'Government',
  'Retail', 'Manufacturing', 'Education', 'Energy', 'Other',
];

const TEAM_SIZES = ['1–5', '6–20', '21–100', '101–500', '500+'];

const SOURCE_CARDS = [
  { icon: Server,   label: 'Linux / Unix',   desc: 'rsyslog / syslog-ng forwarding' },
  { icon: Globe,    label: 'Web Servers',     desc: 'nginx, Apache, IIS logs' },
  { icon: Shield,   label: 'Firewall / EDR',  desc: 'Palo Alto, CrowdStrike, SentinelOne' },
  { icon: Wifi,     label: 'Network Devices', desc: 'Cisco, Juniper via syslog UDP 514' },
  { icon: FileText, label: 'Cloud (AWS/GCP)', desc: 'CloudTrail, VPC Flow Logs, GCS' },
  { icon: Database, label: 'Databases',       desc: 'Postgres, MySQL audit logs' },
];

function StepIndicator({ current }) {
  const currentIdx = STEPS.findIndex(s => s.id === current);
  return (
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6, marginBottom: 32 }}>
      {STEPS.map((step, i) => {
        const Icon = step.icon;
        const done   = i < currentIdx;
        const active = i === currentIdx;
        return (
          <div key={step.id} style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <div style={{
              display: 'flex', alignItems: 'center', gap: 6,
              padding: '5px 12px', borderRadius: 999, fontSize: 12, fontWeight: 500,
              background: done   ? 'rgba(16,185,129,0.15)'  : active ? 'var(--accent-dim)' : 'rgba(255,255,255,0.05)',
              color:      done   ? 'var(--success)'          : active ? 'var(--accent)'     : 'var(--text-muted)',
              border:     active ? '1px solid var(--border-active)' : '1px solid transparent',
              transition: 'all var(--transition)',
            }}>
              {done ? <CheckCircle2 size={13} /> : <Icon size={13} />}
              {step.label}
            </div>
            {i < STEPS.length - 1 && (
              <ChevronRight size={13} style={{ color: 'var(--text-muted)' }} />
            )}
          </div>
        );
      })}
    </div>
  );
}

function WelcomeStep({ status, onNext }) {
  const [industry, setIndustry] = useState(status?.industry || '');
  const [teamSize, setTeamSize] = useState(status?.team_size || '');

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      <div style={{ textAlign: 'center' }}>
        <div style={{
          display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
          width: 64, height: 64, borderRadius: 16,
          background: 'var(--accent-dim)', marginBottom: 16,
        }}>
          <Shield size={32} style={{ color: 'var(--accent)' }} />
        </div>
        <h2 style={{ fontSize: 22, fontWeight: 700, color: 'var(--text-primary)', marginBottom: 8 }}>
          Welcome to DravonSOC
        </h2>
        <p style={{ color: 'var(--text-secondary)', fontSize: 13, maxWidth: 400, margin: '0 auto' }}>
          Let's get your security operations center configured in under 5 minutes.
          Tell us a bit about your organization.
        </p>
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <div>
          <label style={{ display: 'block', fontSize: 12, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 8, textTransform: 'uppercase', letterSpacing: '0.05em' }}>
            Industry
          </label>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8 }}>
            {INDUSTRIES.map(ind => (
              <button
                key={ind}
                onClick={() => setIndustry(ind)}
                style={{
                  padding: '8px 10px', borderRadius: 'var(--radius-md)', fontSize: 12, fontWeight: 500,
                  border: `1px solid ${industry === ind ? 'var(--accent)' : 'var(--border)'}`,
                  background: industry === ind ? 'var(--accent-dim)' : 'rgba(255,255,255,0.03)',
                  color: industry === ind ? 'var(--accent)' : 'var(--text-secondary)',
                  cursor: 'pointer', transition: 'all var(--transition)',
                }}
              >
                {ind}
              </button>
            ))}
          </div>
        </div>

        <div>
          <label style={{ display: 'block', fontSize: 12, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 8, textTransform: 'uppercase', letterSpacing: '0.05em' }}>
            Team Size
          </label>
          <div style={{ display: 'flex', gap: 8 }}>
            {TEAM_SIZES.map(sz => (
              <button
                key={sz}
                onClick={() => setTeamSize(sz)}
                style={{
                  flex: 1, padding: '8px 0', borderRadius: 'var(--radius-md)', fontSize: 12, fontWeight: 500,
                  border: `1px solid ${teamSize === sz ? 'var(--accent)' : 'var(--border)'}`,
                  background: teamSize === sz ? 'var(--accent-dim)' : 'rgba(255,255,255,0.03)',
                  color: teamSize === sz ? 'var(--accent)' : 'var(--text-secondary)',
                  cursor: 'pointer', transition: 'all var(--transition)',
                }}
              >
                {sz}
              </button>
            ))}
          </div>
        </div>
      </div>

      <button
        disabled={!industry || !teamSize}
        onClick={() => onNext({ industry, team_size: teamSize })}
        style={{
          width: '100%', padding: '12px', borderRadius: 'var(--radius-lg)',
          background: (!industry || !teamSize) ? 'rgba(14,165,233,0.3)' : 'var(--accent)',
          border: 'none', color: '#fff', fontSize: 14, fontWeight: 600,
          cursor: (!industry || !teamSize) ? 'not-allowed' : 'pointer',
          display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8,
          transition: 'all var(--transition)',
          opacity: (!industry || !teamSize) ? 0.5 : 1,
        }}
      >
        Continue <ChevronRight size={16} />
      </button>
    </div>
  );
}

function DataSourcesStep({ status, onNext, onBack }) {
  const [selected, setSelected] = useState([]);
  const toggle = (label) =>
    setSelected(prev => prev.includes(label) ? prev.filter(l => l !== label) : [...prev, label]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div>
        <h2 style={{ fontSize: 18, fontWeight: 700, color: 'var(--text-primary)', marginBottom: 6 }}>
          Connect Data Sources
        </h2>
        <p style={{ color: 'var(--text-secondary)', fontSize: 13 }}>
          Select the log sources you plan to integrate. We'll show you how to configure each.
        </p>
      </div>

      {status?.detected?.has_datasource && (
        <div style={{
          display: 'flex', alignItems: 'center', gap: 8,
          padding: '10px 14px', borderRadius: 'var(--radius-md)',
          background: 'rgba(16,185,129,0.1)', border: '1px solid rgba(16,185,129,0.25)',
          color: 'var(--success)', fontSize: 13,
        }}>
          <CheckCircle2 size={15} />
          We detected an active data source in your account already.
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
        {SOURCE_CARDS.map(({ icon: Icon, label, desc }) => (
          <button
            key={label}
            onClick={() => toggle(label)}
            style={{
              display: 'flex', alignItems: 'flex-start', gap: 12,
              padding: '14px', borderRadius: 'var(--radius-md)', textAlign: 'left',
              border: `1px solid ${selected.includes(label) ? 'var(--accent)' : 'var(--border)'}`,
              background: selected.includes(label) ? 'var(--accent-dim)' : 'rgba(255,255,255,0.03)',
              cursor: 'pointer', transition: 'all var(--transition)',
            }}
          >
            <Icon size={18} style={{ color: selected.includes(label) ? 'var(--accent)' : 'var(--text-muted)', marginTop: 2, flexShrink: 0 }} />
            <div>
              <div style={{ fontSize: 13, fontWeight: 500, color: selected.includes(label) ? 'var(--accent)' : 'var(--text-primary)', marginBottom: 2 }}>
                {label}
              </div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{desc}</div>
            </div>
          </button>
        ))}
      </div>

      <div style={{ display: 'flex', gap: 10 }}>
        <button
          onClick={onBack}
          style={{
            flex: 1, padding: '11px', borderRadius: 'var(--radius-lg)',
            background: 'transparent', border: '1px solid var(--border)',
            color: 'var(--text-secondary)', fontSize: 13, fontWeight: 500, cursor: 'pointer',
            transition: 'all var(--transition)',
          }}
        >
          Back
        </button>
        <button
          onClick={() => onNext({ data_sources: selected })}
          style={{
            flex: 1, padding: '11px', borderRadius: 'var(--radius-lg)',
            background: 'var(--accent)', border: 'none',
            color: '#fff', fontSize: 13, fontWeight: 600, cursor: 'pointer',
            display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8,
            transition: 'all var(--transition)',
          }}
        >
          Continue <ChevronRight size={15} />
        </button>
      </div>
    </div>
  );
}

function TeamStep({ status, onNext, onBack }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div>
        <h2 style={{ fontSize: 18, fontWeight: 700, color: 'var(--text-primary)', marginBottom: 6 }}>
          Invite Your Team
        </h2>
        <p style={{ color: 'var(--text-secondary)', fontSize: 13 }}>
          Add analysts, engineers, and managers. You can also do this later from Settings → Users.
        </p>
      </div>

      {status?.detected?.has_team ? (
        <div style={{
          display: 'flex', alignItems: 'center', gap: 8,
          padding: '10px 14px', borderRadius: 'var(--radius-md)',
          background: 'rgba(16,185,129,0.1)', border: '1px solid rgba(16,185,129,0.25)',
          color: 'var(--success)', fontSize: 13,
        }}>
          <CheckCircle2 size={15} />
          Team members detected — your team is already set up.
        </div>
      ) : (
        <div style={{
          padding: '16px', borderRadius: 'var(--radius-md)',
          background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border)',
          fontSize: 13, color: 'var(--text-secondary)',
        }}>
          <p style={{ fontWeight: 600, color: 'var(--text-primary)', marginBottom: 10 }}>How to invite team members:</p>
          <ol style={{ paddingLeft: 20, display: 'flex', flexDirection: 'column', gap: 6 }}>
            <li>Go to <span style={{ color: 'var(--accent)' }}>Settings → Users</span> after finishing setup</li>
            <li>Click <strong style={{ color: 'var(--text-primary)' }}>Invite User</strong> and enter their email</li>
            <li>Assign a role: Analyst, Engineer, Manager, or Admin</li>
            <li>They'll receive an email with a temporary password</li>
          </ol>
        </div>
      )}

      <div style={{ display: 'flex', gap: 10 }}>
        <button
          onClick={onBack}
          style={{
            flex: 1, padding: '11px', borderRadius: 'var(--radius-lg)',
            background: 'transparent', border: '1px solid var(--border)',
            color: 'var(--text-secondary)', fontSize: 13, fontWeight: 500, cursor: 'pointer',
            transition: 'all var(--transition)',
          }}
        >
          Back
        </button>
        <button
          onClick={() => onNext({})}
          style={{
            flex: 1, padding: '11px', borderRadius: 'var(--radius-lg)',
            background: 'var(--accent)', border: 'none',
            color: '#fff', fontSize: 13, fontWeight: 600, cursor: 'pointer',
            display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8,
            transition: 'all var(--transition)',
          }}
        >
          Continue <ChevronRight size={15} />
        </button>
      </div>
    </div>
  );
}

function CompleteStep({ onFinish, isLoading }) {
  const HIGHLIGHTS = [
    'Real-time alert detection and correlation',
    'MITRE ATT&CK coverage mapping',
    'Automated SOAR playbook execution',
    'Executive KPI dashboard and PDF reports',
    'XDR endpoint agent integration',
    'Threat intelligence enrichment',
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24, textAlign: 'center' }}>
      <div>
        <div style={{
          display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
          width: 72, height: 72, borderRadius: 18,
          background: 'rgba(16,185,129,0.15)', marginBottom: 16,
        }}>
          <CheckCircle2 size={38} style={{ color: 'var(--success)' }} />
        </div>
        <h2 style={{ fontSize: 22, fontWeight: 700, color: 'var(--text-primary)', marginBottom: 8 }}>
          You're All Set!
        </h2>
        <p style={{ color: 'var(--text-secondary)', fontSize: 13, maxWidth: 380, margin: '0 auto' }}>
          Your SOC platform is ready. Here's what you have access to:
        </p>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, textAlign: 'left' }}>
        {HIGHLIGHTS.map(h => (
          <div key={h} style={{
            display: 'flex', alignItems: 'flex-start', gap: 8,
            padding: '10px 12px', borderRadius: 'var(--radius-md)',
            background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border)',
          }}>
            <Zap size={13} style={{ color: 'var(--accent)', marginTop: 2, flexShrink: 0 }} />
            <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{h}</span>
          </div>
        ))}
      </div>

      <button
        onClick={onFinish}
        disabled={isLoading}
        style={{
          width: '100%', padding: '12px', borderRadius: 'var(--radius-lg)',
          background: 'var(--success)', border: 'none',
          color: '#fff', fontSize: 14, fontWeight: 600,
          cursor: isLoading ? 'not-allowed' : 'pointer',
          display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8,
          opacity: isLoading ? 0.7 : 1, transition: 'all var(--transition)',
        }}
      >
        {isLoading ? <Loader2 size={17} style={{ animation: 'spin 1s linear infinite' }} /> : <CheckCircle2 size={17} />}
        Go to Dashboard
      </button>
    </div>
  );
}

export default function OnboardingWizard({ onComplete, onSkip }) {
  const qc = useQueryClient();

  const { data: status, isLoading } = useQuery({
    queryKey: ['onboarding-status'],
    queryFn:  () => api.get('/onboarding/status').then(r => r.data),
  });

  const stepMutation = useMutation({
    mutationFn: ({ step, data }) => api.post('/onboarding/step', { step, data }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['onboarding-status'] }),
  });

  const [localStep, setLocalStep] = useState(null);
  const currentStep = localStep || status?.current_step || 'welcome';

  const advance = async (step, data = {}) => {
    await stepMutation.mutateAsync({ step, data });
    const idx  = STEPS.findIndex(s => s.id === step);
    const next = STEPS[idx + 1];
    if (next) setLocalStep(next.id);
  };

  const back = () => {
    const idx = STEPS.findIndex(s => s.id === currentStep);
    if (idx > 0) setLocalStep(STEPS[idx - 1].id);
  };

  const finish = async () => {
    await stepMutation.mutateAsync({ step: 'complete', data: {} });
    onComplete?.();
  };

  const skip = async () => {
    try {
      await stepMutation.mutateAsync({ step: 'complete', data: { skipped: true } });
    } catch (_) {
      // even if persisting fails, don't trap the user behind the modal
    }
    onSkip?.();
  };

  if (isLoading) {
    return (
      <div style={{
        position: 'fixed', inset: 0,
        background: 'rgba(0,0,0,0.75)',
        backdropFilter: 'blur(4px)',
        zIndex: 200,
        display: 'flex', alignItems: 'center', justifyContent: 'center',
      }}>
        <Loader2 size={32} style={{ color: 'var(--accent)', animation: 'spin 1s linear infinite' }} />
      </div>
    );
  }

  return (
    <>
      <style>{`@keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }`}</style>
      <div style={{
        position: 'fixed', inset: 0,
        background: 'rgba(0,0,0,0.75)',
        backdropFilter: 'blur(4px)',
        zIndex: 200,
        display: 'flex', alignItems: 'center', justifyContent: 'center',
        padding: 16,
      }}>
        <div style={{
          background: 'var(--bg-surface)',
          border: '1px solid var(--border)',
          borderRadius: 20,
          width: '100%',
          maxWidth: 580,
          maxHeight: '90vh',
          overflowY: 'auto',
          boxShadow: '0 25px 60px rgba(0,0,0,0.6)',
          position: 'relative',
        }}>
          <div style={{ padding: 32 }}>
            {/* Skip / close button */}
            <button
              onClick={skip}
              title="Skip setup"
              style={{
                position: 'absolute', top: 16, right: 16,
                background: 'rgba(255,255,255,0.06)', border: '1px solid var(--border)',
                borderRadius: 'var(--radius-md)', padding: '6px 10px',
                color: 'var(--text-muted)', cursor: 'pointer',
                display: 'flex', alignItems: 'center', gap: 5, fontSize: 12,
                transition: 'all var(--transition)',
              }}
            >
              <X size={13} /> Skip
            </button>

            <StepIndicator current={currentStep} />

            {currentStep === 'welcome' && (
              <WelcomeStep status={status} onNext={(data) => advance('welcome', data)} />
            )}
            {currentStep === 'datasources' && (
              <DataSourcesStep status={status} onNext={(data) => advance('datasources', data)} onBack={back} />
            )}
            {currentStep === 'team' && (
              <TeamStep status={status} onNext={(data) => advance('team', data)} onBack={back} />
            )}
            {currentStep === 'complete' && (
              <CompleteStep onFinish={finish} isLoading={stepMutation.isPending} />
            )}
          </div>
        </div>
      </div>
    </>
  );
}
