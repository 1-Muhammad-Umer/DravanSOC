import React, { useState, useCallback, useRef, useEffect } from 'react';
import {
  ReactFlow, Background, Controls, MiniMap, useNodesState, useEdgesState,
  addEdge, Handle, Position, MarkerType, Panel,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Zap, Clock, Hand, ShieldOff, WifiOff, KeyRound, Search,
  Brain, Tag, FolderPlus, Send, Globe, UserCheck, GitBranch, Timer,
  Variable as VariableIcon, ArrowLeft, Play, FlaskConical, Save, Plus, Trash2,
  ChevronDown, ChevronRight, X, CheckCircle2, AlertCircle, Loader2,
  Settings, Power, Pause,
} from 'lucide-react';
import { useSocketStore } from '../store/socketStore';
import api from '../utils/api';
import toast from 'react-hot-toast';

// ── Icon map ──────────────────────────────────────────────────────────────────
const ICON_MAP = {
  zap: Zap, clock: Clock, hand: Hand,
  'shield-off': ShieldOff, 'wifi-off': WifiOff, 'key-round': KeyRound,
  search: Search, brain: Brain, tag: Tag, 'folder-plus': FolderPlus,
  send: Send, globe: Globe, 'user-check': UserCheck,
  'git-branch': GitBranch, timer: Timer, variable: VariableIcon,
};
const NodeIcon = ({ name, size = 14, color }) => {
  const C = ICON_MAP[name] || Zap;
  return <C size={size} color={color || 'currentColor'} />;
};

const STATUS_COLORS = {
  success: '#10b981', error: '#ef4444', running: '#f59e0b',
  skipped: '#64748b', dry_run: '#3b82f6', awaiting_approval: '#f59e0b',
};

// ── Custom Nodes ──────────────────────────────────────────────────────────────
function TriggerNode({ data, selected }) {
  return (
    <div style={{
      background: selected ? '#1e3a5f' : '#0f172a',
      border: `2px solid ${selected ? '#3b82f6' : '#1d4ed8'}`,
      borderRadius: 10, minWidth: 200, fontFamily: 'JetBrains Mono, monospace',
      boxShadow: selected ? '0 0 0 3px #3b82f622' : '0 2px 8px #0006',
    }}>
      <div style={{ background: '#1d4ed8', padding: '8px 12px', borderRadius: '8px 8px 0 0', display: 'flex', alignItems: 'center', gap: 8 }}>
        <NodeIcon name={data.icon || 'zap'} size={12} color="#fff" />
        <span style={{ fontSize: 10, fontWeight: 700, color: '#fff', textTransform: 'uppercase', letterSpacing: '0.08em' }}>Trigger</span>
        {data._status && <span style={{ marginLeft: 'auto', width: 7, height: 7, borderRadius: '50%', background: STATUS_COLORS[data._status] || '#64748b' }} />}
      </div>
      <div style={{ padding: '10px 12px' }}>
        <div style={{ fontSize: 13, fontWeight: 600, color: '#e2e8f0', marginBottom: 3 }}>{data.label}</div>
        <div style={{ fontSize: 11, color: '#64748b' }}>
          {data.action === 'alert_trigger' && `${data.params?.conditions?.length || 0} condition(s)`}
          {data.action === 'schedule' && (data.params?.cron || 'No schedule')}
          {data.action === 'manual' && 'Manual execution'}
        </div>
      </div>
      <Handle type="source" position={Position.Bottom} style={{ background: '#3b82f6', width: 10, height: 10, border: '2px solid #1e293b' }} />
    </div>
  );
}

function ActionNode({ data, selected }) {
  const color = data.color || '#64748b';
  return (
    <div style={{
      background: selected ? '#131929' : '#0f172a',
      border: `2px solid ${selected ? color : color + '55'}`,
      borderRadius: 10, minWidth: 200, fontFamily: 'JetBrains Mono, monospace',
      boxShadow: selected ? `0 0 0 3px ${color}22` : '0 2px 8px #0006',
    }}>
      <div style={{ background: color + '1a', borderBottom: `1px solid ${color}33`, padding: '7px 12px', borderRadius: '8px 8px 0 0', display: 'flex', alignItems: 'center', gap: 7 }}>
        <NodeIcon name={data.icon || 'zap'} size={12} color={color} />
        <span style={{ fontSize: 10, fontWeight: 700, color, textTransform: 'uppercase', letterSpacing: '0.06em', flex: 1 }}>{data.category || 'Action'}</span>
        {data._status === 'running' && <Loader2 size={10} color={STATUS_COLORS.running} style={{ animation: 'spin 1s linear infinite' }} />}
        {data._status === 'success' && <CheckCircle2 size={10} color={STATUS_COLORS.success} />}
        {data._status === 'error'   && <AlertCircle  size={10} color={STATUS_COLORS.error} />}
        {data._status === 'skipped' && <span style={{ width: 7, height: 7, borderRadius: '50%', background: STATUS_COLORS.skipped }} />}
        {data._status === 'dry_run' && <FlaskConical size={10} color={STATUS_COLORS.dry_run} />}
      </div>
      <div style={{ padding: '10px 12px' }}>
        <div style={{ fontSize: 13, fontWeight: 600, color: '#e2e8f0', marginBottom: 3 }}>{data.label}</div>
        <div style={{ fontSize: 11, color: '#64748b', lineHeight: 1.4 }}>
          {data.action === 'block_ip'         && `IP: ${data.params?.ip || '{{alert.source_ip}}'}`}
          {data.action === 'isolate_host'      && `Host: ${data.params?.host || '{{alert.hostname}}'}`}
          {data.action === 'reset_credentials' && `User: ${data.params?.username || '{{alert.username}}'}`}
          {data.action === 'send_notification' && `Via: ${(data.params?.channels || ['email']).join(', ')}`}
          {data.action === 'webhook'           && `${data.params?.method || 'POST'} ${(data.params?.url || '').slice(0, 25)}…`}
          {data.action === 'create_incident'   && `Severity: ${data.params?.severity || '{{alert.severity}}'}`}
          {data.action === 'ai_analysis'       && 'Claude AI triage'}
          {data.action === 'enrich_indicator'  && `IP: ${data.params?.ip || '{{alert.source_ip}}'}`}
          {data.action === 'tag_alert'         && `→ ${data.params?.status || 'acknowledged'}`}
          {data.action === 'require_approval'  && `Risk: ${data.params?.risk_level || 'high'}`}
          {data.action === 'delay'             && `Wait ${data.params?.seconds || 5}s`}
          {data.action === 'condition'         && `${data.params?.conditions?.length || 0} condition(s)`}
          {data.action === 'set_variable'      && `${data.params?.key} = ${data.params?.value}`}
        </div>
        {data._result && (
          <div style={{ marginTop: 5, fontSize: 10, color: STATUS_COLORS[data._status] || '#64748b', background: '#060c18', borderRadius: 4, padding: '3px 6px', maxWidth: 176, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {data._result}
          </div>
        )}
      </div>
      <Handle type="target" position={Position.Top} style={{ background: '#334155', width: 10, height: 10, border: '2px solid #0f172a' }} />
      {data.action === 'condition' ? (
        <>
          <Handle type="source" id="true"  position={Position.Bottom} style={{ left: '28%', background: '#10b981', width: 10, height: 10, border: '2px solid #0f172a' }} />
          <Handle type="source" id="false" position={Position.Bottom} style={{ left: '72%', background: '#ef4444', width: 10, height: 10, border: '2px solid #0f172a' }} />
          <div style={{ display: 'flex', justifyContent: 'space-around', padding: '2px 14px 8px', fontSize: 9, color: '#475569' }}>
            <span style={{ color: '#10b981' }}>✓ true</span>
            <span style={{ color: '#ef4444' }}>✗ false</span>
          </div>
        </>
      ) : (
        <Handle type="source" position={Position.Bottom} style={{ background: '#334155', width: 10, height: 10, border: '2px solid #0f172a' }} />
      )}
    </div>
  );
}

const NODE_TYPES = { triggerNode: TriggerNode, actionNode: ActionNode };
const EDGE_DEFAULTS = {
  style: { stroke: '#334155', strokeWidth: 2 },
  markerEnd: { type: MarkerType.ArrowClosed, color: '#334155' },
};

// ── Left Palette ──────────────────────────────────────────────────────────────
function Palette({ catalog, onDragStart }) {
  const [openCats, setOpenCats] = useState({
    Triggers: true, 'Security Response': true, Investigation: true,
    'Case Management': false, Communication: false, 'Control Flow': false,
  });
  const grouped = {};
  catalog.forEach(item => { if (!grouped[item.category]) grouped[item.category] = []; grouped[item.category].push(item); });

  return (
    <div style={{ width: 210, flexShrink: 0, background: '#080f1a', borderRight: '1px solid #1e293b', overflowY: 'auto', display: 'flex', flexDirection: 'column' }}>
      <div style={{ padding: '10px 12px 8px', borderBottom: '1px solid #1e293b' }}>
        <div style={{ fontSize: 10, fontWeight: 700, color: '#475569', textTransform: 'uppercase', letterSpacing: '0.1em' }}>Nodes</div>
        <div style={{ fontSize: 10, color: '#334155', marginTop: 2 }}>Drag onto canvas →</div>
      </div>
      {Object.entries(grouped).map(([cat, items]) => (
        <div key={cat}>
          <button onClick={() => setOpenCats(o => ({ ...o, [cat]: !o[cat] }))}
            style={{ width: '100%', display: 'flex', alignItems: 'center', padding: '7px 12px', background: 'none', border: 'none', cursor: 'pointer', color: '#64748b', fontSize: 11, fontWeight: 600, gap: 5 }}>
            {openCats[cat] ? <ChevronDown size={10} /> : <ChevronRight size={10} />}
            {cat}
          </button>
          {openCats[cat] && items.map(item => (
            <div key={item.action} draggable onDragStart={e => onDragStart(e, item)}
              style={{ margin: '2px 7px', padding: '7px 9px', background: '#0a1020', borderRadius: 7, border: `1px solid ${item.color}33`, cursor: 'grab', display: 'flex', alignItems: 'center', gap: 7, userSelect: 'none' }}>
              <div style={{ width: 22, height: 22, borderRadius: 5, background: item.color + '1a', display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
                <NodeIcon name={item.icon} size={11} color={item.color} />
              </div>
              <div style={{ minWidth: 0 }}>
                <div style={{ fontSize: 11, fontWeight: 600, color: '#cbd5e1', lineHeight: 1.2, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{item.label}</div>
                <div style={{ fontSize: 9, color: '#475569', marginTop: 1, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{item.description.slice(0, 32)}</div>
              </div>
            </div>
          ))}
        </div>
      ))}
    </div>
  );
}

// ── Right Config Panel ────────────────────────────────────────────────────────
const inputStyle = {
  width: '100%', boxSizing: 'border-box', background: '#0a1020', border: '1px solid #1e293b',
  borderRadius: 6, padding: '7px 10px', color: '#e2e8f0', fontSize: 12, outline: 'none',
  fontFamily: 'JetBrains Mono, monospace', display: 'block',
};

function Field({ label, children }) {
  return (
    <div style={{ marginBottom: 12 }}>
      <div style={{ fontSize: 10, fontWeight: 600, color: '#475569', textTransform: 'uppercase', letterSpacing: '0.07em', marginBottom: 5 }}>{label}</div>
      {children}
    </div>
  );
}

const COND_FIELDS = ['alert.severity','alert.source_ip','alert.destination_ip','alert.hostname','alert.username','alert.rule_name','alert.risk_score','alert.event_type','alert.threat_name'];
const COND_OPS = { eq:'equals', neq:'≠ not equals', gt:'> greater than', gte:'≥ >=', lt:'< less than', lte:'≤ <=', contains:'contains', in:'is one of', matches:'regex', exists:'exists', not_exists:'not exists' };

function ConditionBuilder({ conditions, logic, onChange }) {
  return (
    <div>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8 }}>
        <div style={{ fontSize: 10, fontWeight: 600, color: '#475569', textTransform: 'uppercase', letterSpacing: '0.07em' }}>Conditions</div>
        <select value={logic} onChange={e => onChange(conditions, e.target.value)} style={{ ...inputStyle, width: 'auto', padding: '3px 7px', fontSize: 10 }}>
          <option value="any">Match ANY</option>
          <option value="all">Match ALL</option>
        </select>
      </div>
      {conditions.map((c, i) => (
        <div key={i} style={{ background: '#060c18', border: '1px solid #1e293b', borderRadius: 7, padding: 8, marginBottom: 6 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 5 }}>
            <span style={{ fontSize: 9, color: '#334155' }}>#{i + 1}</span>
            <button onClick={() => onChange(conditions.filter((_, j) => j !== i), logic)} style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#475569', padding: 0 }}><X size={10} /></button>
          </div>
          <select value={c.field} onChange={e => onChange(conditions.map((x, j) => j === i ? { ...x, field: e.target.value } : x), logic)} style={{ ...inputStyle, marginBottom: 5, fontSize: 11 }}>
            {COND_FIELDS.map(f => <option key={f}>{f}</option>)}
          </select>
          <select value={c.op} onChange={e => onChange(conditions.map((x, j) => j === i ? { ...x, op: e.target.value } : x), logic)} style={{ ...inputStyle, marginBottom: 5, fontSize: 11 }}>
            {Object.entries(COND_OPS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
          {!['exists','not_exists'].includes(c.op) && (
            <input value={c.value || ''} onChange={e => onChange(conditions.map((x, j) => j === i ? { ...x, value: e.target.value } : x), logic)} style={{ ...inputStyle, fontSize: 11 }} placeholder="value…" />
          )}
        </div>
      ))}
      <button onClick={() => onChange([...conditions, { field: 'alert.severity', op: 'eq', value: 'critical' }], logic)}
        style={{ width: '100%', background: '#060c18', border: '1px dashed #1e293b', borderRadius: 6, padding: '7px 0', cursor: 'pointer', color: '#334155', fontSize: 11, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 5 }}>
        <Plus size={11} /> Add Condition
      </button>
    </div>
  );
}

function ConfigPanel({ selectedNode, onChange, onDelete, playbook, onPlaybookChange }) {
  if (!selectedNode) {
    return (
      <div style={{ width: 280, background: '#080f1a', borderLeft: '1px solid #1e293b', padding: 14, overflowY: 'auto', flexShrink: 0 }}>
        <div style={{ fontSize: 10, fontWeight: 700, color: '#475569', textTransform: 'uppercase', letterSpacing: '0.1em', marginBottom: 14 }}>Playbook Settings</div>
        <Field label="Name">
          <input value={playbook?.name || ''} onChange={e => onPlaybookChange('name', e.target.value)} style={inputStyle} />
        </Field>
        <Field label="Description">
          <textarea value={playbook?.description || ''} onChange={e => onPlaybookChange('description', e.target.value)} rows={3} style={{ ...inputStyle, resize: 'vertical' }} />
        </Field>
        <Field label="Category">
          <select value={playbook?.category || 'General'} onChange={e => onPlaybookChange('category', e.target.value)} style={inputStyle}>
            {['General','Network','Endpoint','Identity','Cloud','Data Protection','Malware','Compliance'].map(c => <option key={c}>{c}</option>)}
          </select>
        </Field>
        <div style={{ marginTop: 16, padding: '10px 12px', background: '#060c18', borderRadius: 8, border: '1px solid #1e293b', fontSize: 11, color: '#334155', lineHeight: 1.6 }}>
          Click a node to configure it. Connect nodes by dragging from a bottom handle to a top handle.
        </div>
      </div>
    );
  }

  const d      = selectedNode.data;
  const params = d.params || {};
  const upP    = (k, v) => onChange(selectedNode.id, 'params', { ...params, [k]: v });
  const upD    = (k, v) => onChange(selectedNode.id, k, v);

  return (
    <div style={{ width: 280, background: '#080f1a', borderLeft: '1px solid #1e293b', flexShrink: 0, display: 'flex', flexDirection: 'column' }}>
      <div style={{ padding: '10px 14px', borderBottom: '1px solid #1e293b', display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
        <div style={{ flex: 1, fontSize: 12, fontWeight: 600, color: '#e2e8f0' }}>{d.label}</div>
        <button onClick={onDelete} style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#475569', padding: 3 }}><Trash2 size={13} /></button>
      </div>
      <div style={{ padding: '12px 14px', overflowY: 'auto', flex: 1 }}>
        <Field label="Label">
          <input value={d.label || ''} onChange={e => upD('label', e.target.value)} style={inputStyle} />
        </Field>

        {/* Trigger configs */}
        {selectedNode.type === 'triggerNode' && d.action === 'alert_trigger' && (
          <ConditionBuilder conditions={params.conditions || []} logic={params.logic || 'any'}
            onChange={(conds, logic) => onChange(selectedNode.id, 'params', { ...params, conditions: conds, logic })} />
        )}
        {selectedNode.type === 'triggerNode' && d.action === 'schedule' && (
          <Field label="Cron">
            <input value={params.cron || ''} onChange={e => upP('cron', e.target.value)} placeholder="0 9 * * 1" style={inputStyle} />
            <div style={{ fontSize: 10, color: '#475569', marginTop: 4 }}>min  hour  day  month  weekday</div>
          </Field>
        )}

        {/* Action configs */}
        {d.action === 'block_ip' && <>
          <Field label="IP Address"><input value={params.ip||''} onChange={e=>upP('ip',e.target.value)} placeholder="{{alert.source_ip}}" style={inputStyle}/></Field>
          <Field label="Duration">
            <select value={params.duration||'24h'} onChange={e=>upP('duration',e.target.value)} style={inputStyle}>
              {['1h','6h','24h','72h','7d','permanent'].map(d=><option key={d}>{d}</option>)}
            </select>
          </Field>
          <Field label="Reason"><input value={params.reason||''} onChange={e=>upP('reason',e.target.value)} style={inputStyle}/></Field>
        </>}

        {d.action === 'isolate_host' && <>
          <Field label="Hostname"><input value={params.host||''} onChange={e=>upP('host',e.target.value)} placeholder="{{alert.hostname}}" style={inputStyle}/></Field>
          <Field label="Reason"><input value={params.reason||''} onChange={e=>upP('reason',e.target.value)} style={inputStyle}/></Field>
        </>}

        {d.action === 'reset_credentials' && <>
          <Field label="Username"><input value={params.username||''} onChange={e=>upP('username',e.target.value)} placeholder="{{alert.username}}" style={inputStyle}/></Field>
          <Field label="Reason"><input value={params.reason||''} onChange={e=>upP('reason',e.target.value)} style={inputStyle}/></Field>
        </>}

        {d.action === 'send_notification' && <>
          <Field label="Subject"><input value={params.subject||''} onChange={e=>upP('subject',e.target.value)} style={inputStyle}/></Field>
          <Field label="Message"><textarea value={params.message||''} onChange={e=>upP('message',e.target.value)} rows={4} style={{...inputStyle,resize:'vertical'}}/></Field>
          <Field label="Channels">
            {['email','telegram','slack'].map(ch=>(
              <label key={ch} style={{display:'flex',alignItems:'center',gap:6,fontSize:12,color:'#94a3b8',marginBottom:4,cursor:'pointer'}}>
                <input type="checkbox" checked={(params.channels||[]).includes(ch)} onChange={e=>{const cur=params.channels||[];upP('channels',e.target.checked?[...cur,ch]:cur.filter(x=>x!==ch));}}/>
                {ch}
              </label>
            ))}
          </Field>
        </>}

        {d.action === 'webhook' && <>
          <Field label="URL"><input value={params.url||''} onChange={e=>upP('url',e.target.value)} placeholder="https://..." style={inputStyle}/></Field>
          <Field label="Method">
            <select value={params.method||'POST'} onChange={e=>upP('method',e.target.value)} style={inputStyle}>
              {['GET','POST','PUT','PATCH','DELETE'].map(m=><option key={m}>{m}</option>)}
            </select>
          </Field>
          <Field label="Headers (JSON)">
            <textarea value={params.headers ? JSON.stringify(params.headers,null,2) : '{}'} onChange={e=>{try{upP('headers',JSON.parse(e.target.value))}catch{}}} rows={3} style={{...inputStyle,resize:'vertical',fontSize:11}}/>
          </Field>
          <Field label="Body (JSON)">
            <textarea value={params.body ? (typeof params.body==='object'?JSON.stringify(params.body,null,2):params.body) : '{}'} onChange={e=>{try{upP('body',JSON.parse(e.target.value))}catch{upP('body',e.target.value)}}} rows={4} style={{...inputStyle,resize:'vertical',fontSize:11}}/>
          </Field>
        </>}

        {d.action === 'create_incident' && <>
          <Field label="Title"><input value={params.title||''} onChange={e=>upP('title',e.target.value)} style={inputStyle}/></Field>
          <Field label="Severity">
            <select value={params.severity||'high'} onChange={e=>upP('severity',e.target.value)} style={inputStyle}>
              {['critical','high','medium','low'].map(s=><option key={s}>{s}</option>)}
            </select>
          </Field>
          <Field label="Description"><textarea value={params.description||''} onChange={e=>upP('description',e.target.value)} rows={3} style={{...inputStyle,resize:'vertical'}}/></Field>
        </>}

        {d.action === 'enrich_indicator' && (
          <Field label="IP / Indicator"><input value={params.ip||''} onChange={e=>upP('ip',e.target.value)} placeholder="{{alert.source_ip}}" style={inputStyle}/></Field>
        )}

        {d.action === 'ai_analysis' && (
          <Field label="AI Prompt">
            <textarea value={params.prompt||''} onChange={e=>upP('prompt',e.target.value)} rows={5} style={{...inputStyle,resize:'vertical',fontSize:11}}/>
            <div style={{fontSize:10,color:'#475569',marginTop:4}}>Use {'{{alert.field}}'} for context</div>
          </Field>
        )}

        {d.action === 'tag_alert' && (
          <Field label="New Status">
            <select value={params.status||'acknowledged'} onChange={e=>upP('status',e.target.value)} style={inputStyle}>
              {['acknowledged','investigating','resolved','false_positive','escalated'].map(s=><option key={s}>{s}</option>)}
            </select>
          </Field>
        )}

        {d.action === 'require_approval' && <>
          <Field label="Description"><textarea value={params.description||''} onChange={e=>upP('description',e.target.value)} rows={3} style={{...inputStyle,resize:'vertical'}}/></Field>
          <Field label="Risk Level">
            <select value={params.risk_level||'high'} onChange={e=>upP('risk_level',e.target.value)} style={inputStyle}>
              {['low','medium','high','critical'].map(r=><option key={r}>{r}</option>)}
            </select>
          </Field>
        </>}

        {d.action === 'condition' && (
          <ConditionBuilder conditions={params.conditions||[]} logic={params.logic||'all'}
            onChange={(conds,logic)=>onChange(selectedNode.id,'params',{...params,conditions:conds,logic})}/>
        )}

        {d.action === 'delay' && (
          <Field label="Seconds">
            <input type="number" value={params.seconds||5} onChange={e=>upP('seconds',parseInt(e.target.value)||1)} min={1} max={300} style={inputStyle}/>
          </Field>
        )}

        {d.action === 'set_variable' && <>
          <Field label="Variable Name"><input value={params.key||''} onChange={e=>upP('key',e.target.value)} style={inputStyle}/></Field>
          <Field label="Value"><input value={params.value||''} onChange={e=>upP('value',e.target.value)} style={inputStyle}/></Field>
        </>}

        {selectedNode.type !== 'triggerNode' && (
          <Field label="On Failure">
            <select value={d.on_failure||'continue'} onChange={e=>upD('on_failure',e.target.value)} style={inputStyle}>
              <option value="continue">Continue</option>
              <option value="abort">Abort playbook</option>
            </select>
          </Field>
        )}
      </div>
    </div>
  );
}

// ── Live Execution Log (floats above canvas) ──────────────────────────────────
function ExecLog({ steps, onClear }) {
  if (!steps?.length) return null;
  return (
    <div style={{ position: 'absolute', bottom: 70, right: 20, background: '#080f1a', border: '1px solid #1e293b', borderRadius: 10, padding: '10px 14px', width: 340, maxHeight: 300, overflowY: 'auto', boxShadow: '0 8px 32px #0009', zIndex: 100 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8 }}>
        <div style={{ fontSize: 10, fontWeight: 700, color: '#475569', textTransform: 'uppercase', letterSpacing: '0.1em' }}>Execution Log</div>
        <button onClick={onClear} style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#334155', padding: 2 }}><X size={10} /></button>
      </div>
      {steps.map((s, i) => (
        <div key={i} style={{ display: 'flex', alignItems: 'flex-start', gap: 8, padding: '5px 0', borderBottom: i < steps.length - 1 ? '1px solid #0f172a' : 'none' }}>
          <div style={{ marginTop: 1, flexShrink: 0 }}>
            {s.status === 'success'  && <CheckCircle2 size={12} color={STATUS_COLORS.success} />}
            {s.status === 'error'    && <AlertCircle  size={12} color={STATUS_COLORS.error} />}
            {s.status === 'dry_run'  && <FlaskConical size={12} color={STATUS_COLORS.dry_run} />}
            {s.status === 'skipped'  && <span style={{ display: 'block', width: 10, height: 10, borderRadius: '50%', background: '#334155' }} />}
            {s.status === 'awaiting_approval' && <UserCheck size={12} color={STATUS_COLORS.awaiting_approval} />}
          </div>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ fontSize: 11, color: '#cbd5e1', fontWeight: 500 }}>{s.name}</div>
            <div style={{ fontSize: 10, color: '#475569', marginTop: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {s.result?.message || s.error || s.status}
              {s.duration_ms ? ` · ${s.duration_ms}ms` : ''}
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}

// ── Main Page ─────────────────────────────────────────────────────────────────
let _nid = 1;
const newId = () => `n_${Date.now()}_${_nid++}`;

export default function PlaybooksPage() {
  const qc = useQueryClient();
  const [view, setView] = useState('list');
  const [editingId, setEditingId] = useState(null);
  const [pbMeta, setPbMeta] = useState({ name: 'New Playbook', description: '', category: 'General', is_active: true });

  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const [selectedNodeId, setSelectedNodeId] = useState(null);
  const [execSteps, setExecSteps] = useState([]);
  const [isRunning, setIsRunning] = useState(false);
  const rfWrapper = useRef(null);
  const [rfInst, setRfInst] = useState(null);
  const { socket } = useSocketStore();

  // ── Data ──────────────────────────────────────────────────────────────────
  const { data: playbooks = [], isLoading } = useQuery({
    queryKey: ['playbooks'],
    queryFn: () => api.get('/playbooks').then(r => r.data),
    enabled: view === 'list',
  });
  const { data: catalog = [] } = useQuery({
    queryKey: ['pb-catalog'],
    queryFn: () => api.get('/playbooks/action-types').then(r => r.data),
    staleTime: Infinity,
  });
  const { data: templates = [] } = useQuery({
    queryKey: ['pb-templates'],
    queryFn: () => api.get('/playbooks/templates').then(r => r.data),
    staleTime: Infinity,
  });

  // ── Socket ────────────────────────────────────────────────────────────────
  useEffect(() => {
    if (!socket) return;
    const onStep = ({ step }) => {
      setExecSteps(prev => {
        const idx = prev.findIndex(s => s.stepId === step.stepId || s.name === step.name);
        return idx >= 0 ? prev.map((s, i) => i === idx ? step : s) : [...prev, step];
      });
      setNodes(nds => nds.map(n => n.id === step.stepId
        ? { ...n, data: { ...n.data, _status: step.status === 'dry_run' ? 'dry_run' : step.status, _result: step.result?.message || step.error } }
        : n));
    };
    const onDone = ({ status }) => {
      setIsRunning(false);
      if (status === 'completed') toast.success('Playbook completed');
      else if (status === 'partial') toast('Completed with errors', { icon: '⚠️' });
      else if (status === 'failed') toast.error('Playbook failed');
    };
    const onStart = () => {
      setIsRunning(true);
      setExecSteps([]);
      setNodes(nds => nds.map(n => ({ ...n, data: { ...n.data, _status: null, _result: null } })));
    };
    socket.on('playbook:step', onStep);
    socket.on('playbook:completed', onDone);
    socket.on('playbook:test_complete', onDone);
    socket.on('playbook:started', onStart);
    return () => {
      socket.off('playbook:step', onStep);
      socket.off('playbook:completed', onDone);
      socket.off('playbook:test_complete', onDone);
      socket.off('playbook:started', onStart);
    };
  }, [socket]);

  // ── Mutations ─────────────────────────────────────────────────────────────
  const saveMut = useMutation({
    mutationFn: d => editingId ? api.patch(`/playbooks/${editingId}`, d) : api.post('/playbooks', d),
    onSuccess: res => {
      toast.success('Saved');
      if (!editingId) setEditingId(res.data.id);
      qc.invalidateQueries(['playbooks']);
    },
    onError: () => toast.error('Save failed'),
  });
  const toggleMut = useMutation({
    mutationFn: ({ id, is_active }) => api.patch(`/playbooks/${id}`, { is_active }),
    onSuccess: () => qc.invalidateQueries(['playbooks']),
  });
  const deleteMut = useMutation({
    mutationFn: id => api.delete(`/playbooks/${id}`),
    onSuccess: () => { toast.success('Deleted'); qc.invalidateQueries(['playbooks']); },
  });
  const installTpl = useMutation({
    mutationFn: idx => api.post('/playbooks/from-template', { templateIndex: idx }),
    onSuccess: () => { toast.success('Template installed'); qc.invalidateQueries(['playbooks']); },
  });

  // ── Open builder ──────────────────────────────────────────────────────────
  const openNew = () => {
    setEditingId(null);
    setPbMeta({ name: 'New Playbook', description: '', category: 'General', is_active: true });
    setNodes([{
      id: 'trigger_start', type: 'triggerNode', position: { x: 260, y: 60 },
      data: { action: 'alert_trigger', label: 'Alert Trigger', icon: 'zap', category: 'Triggers', params: { conditions: [], logic: 'any' } },
    }]);
    setEdges([]); setExecSteps([]); setSelectedNodeId(null); setView('builder');
  };

  const openEdit = (pb) => {
    setEditingId(pb.id);
    setPbMeta({ name: pb.name, description: pb.description || '', category: pb.category || 'General', is_active: pb.is_active });
    const g = pb.graph && typeof pb.graph === 'object' ? pb.graph : null;
    if (g?.nodes?.length) {
      setNodes(g.nodes.map(n => ({ ...n, data: { ...n.data, _status: null, _result: null } })));
      setEdges(g.edges || []);
    } else {
      const steps = Array.isArray(pb.steps) ? pb.steps : [];
      const trig = { id: 'trigger_start', type: 'triggerNode', position: { x: 260, y: 40 },
        data: { action: 'alert_trigger', label: 'Alert Trigger', icon: 'zap', category: 'Triggers',
          params: typeof pb.trigger_conditions === 'object' ? pb.trigger_conditions : { conditions: [], logic: 'any' } } };
      const ns = [trig, ...steps.map((s, i) => {
        const cat = catalog.find(c => c.action === s.action);
        return { id: s.id || `s_${i}`, type: 'actionNode', position: { x: 260, y: 180 + i * 140 },
          data: { action: s.action, label: s.name || s.action, params: s.params || {}, on_failure: s.on_failure || 'continue',
            color: cat?.color || '#64748b', icon: cat?.icon || 'zap', category: cat?.category || 'Action' } };
      })];
      setNodes(ns);
      setEdges(ns.slice(0, -1).map((n, i) => ({ id: `e${i}`, source: n.id, target: ns[i + 1].id, ...EDGE_DEFAULTS })));
    }
    setExecSteps([]); setSelectedNodeId(null); setView('builder');
  };

  const handleSave = () => {
    const trig = nodes.find(n => n.type === 'triggerNode');
    saveMut.mutate({
      ...pbMeta,
      graph: { nodes: nodes.map(n => ({ ...n, data: { ...n.data, _status: undefined, _result: undefined } })), edges },
      trigger_conditions: trig?.data?.params || { logic: 'any', conditions: [] },
    });
  };

  const handleTest = () => {
    if (!editingId) { toast.error('Save first'); return; }
    api.post(`/playbooks/${editingId}/test`, {}).then(() => toast('Dry run started 🧪')).catch(() => toast.error('Failed'));
  };

  const handleRun = () => {
    if (!editingId) { toast.error('Save first'); return; }
    api.post(`/playbooks/${editingId}/execute`, {}).then(() => toast('Running ▶️')).catch(() => toast.error('Failed'));
  };

  // ── React Flow ────────────────────────────────────────────────────────────
  const onConnect = useCallback(params => {
    setEdges(eds => addEdge({
      ...params, ...EDGE_DEFAULTS,
      label: params.sourceHandle === 'true' ? '✓ true' : params.sourceHandle === 'false' ? '✗ false' : undefined,
      style: { ...EDGE_DEFAULTS.style, stroke: params.sourceHandle === 'true' ? '#10b981' : params.sourceHandle === 'false' ? '#ef4444' : '#334155' },
      markerEnd: { type: MarkerType.ArrowClosed, color: params.sourceHandle === 'true' ? '#10b981' : params.sourceHandle === 'false' ? '#ef4444' : '#334155' },
    }, eds));
  }, []);

  const onDragOver = useCallback(e => { e.preventDefault(); e.dataTransfer.dropEffect = 'move'; }, []);

  const onDrop = useCallback(e => {
    e.preventDefault();
    const raw = e.dataTransfer.getData('application/soc-node');
    if (!raw || !rfWrapper.current || !rfInst) return;
    const item = JSON.parse(raw);
    const rect = rfWrapper.current.getBoundingClientRect();
    const pos  = rfInst.screenToFlowPosition({ x: e.clientX - rect.left, y: e.clientY - rect.top });
    const id   = newId();
    setNodes(nds => [...nds, {
      id, type: item.type === 'trigger' ? 'triggerNode' : 'actionNode', position: pos,
      data: { action: item.action, label: item.label, icon: item.icon, color: item.color, category: item.category, params: { ...item.params }, on_failure: 'continue' },
    }]);
    setSelectedNodeId(id);
  }, [rfInst]);

  const onDragStart = (e, item) => e.dataTransfer.setData('application/soc-node', JSON.stringify(item));
  const onNodeClick = useCallback((_, n) => setSelectedNodeId(n.id), []);
  const onPaneClick = useCallback(() => setSelectedNodeId(null), []);
  const selectedNode = nodes.find(n => n.id === selectedNodeId);

  const handleCfgChange = useCallback((nodeId, key, val) => {
    setNodes(nds => nds.map(n => n.id === nodeId ? { ...n, data: { ...n.data, [key]: val } } : n));
  }, []);

  const handleDeleteNode = useCallback(() => {
    if (!selectedNodeId) return;
    setNodes(nds => nds.filter(n => n.id !== selectedNodeId));
    setEdges(eds => eds.filter(e => e.source !== selectedNodeId && e.target !== selectedNodeId));
    setSelectedNodeId(null);
  }, [selectedNodeId]);

  // ═══════════════════════════════════════════════════════════════════════
  // LIST VIEW
  // ═══════════════════════════════════════════════════════════════════════
  if (view === 'list') return (
    <div style={{ padding: 24, maxWidth: 1100, margin: '0 auto' }}>
      {/* Header */}
      <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', marginBottom: 24 }}>
        <div>
          <h1 style={{ fontSize: 22, fontWeight: 700, color: '#e2e8f0', margin: 0 }}>Playbooks</h1>
          <p style={{ color: '#64748b', fontSize: 13, margin: '4px 0 0' }}>Visual automation workflows — n8n-style drag-and-drop SOAR</p>
        </div>
        <button onClick={openNew} style={{ display: 'flex', alignItems: 'center', gap: 7, background: '#3b82f6', border: 'none', borderRadius: 8, padding: '9px 18px', cursor: 'pointer', color: '#fff', fontSize: 13, fontWeight: 600 }}>
          <Plus size={14} /> New Playbook
        </button>
      </div>

      {/* Templates */}
      {templates.length > 0 && (
        <div style={{ marginBottom: 28 }}>
          <div style={{ fontSize: 11, fontWeight: 600, color: '#64748b', textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 10 }}>Start from a Template</div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(190px, 1fr))', gap: 8 }}>
            {templates.map((t, i) => (
              <button key={i} onClick={() => installTpl.mutate(i)} disabled={installTpl.isPending}
                style={{ background: '#0a1020', border: '1px solid #1e293b', borderRadius: 8, padding: '11px 13px', textAlign: 'left', cursor: 'pointer', transition: 'border-color 0.15s' }}
                onMouseEnter={e => e.currentTarget.style.borderColor = '#3b82f655'}
                onMouseLeave={e => e.currentTarget.style.borderColor = '#1e293b'}>
                <div style={{ fontSize: 11, fontWeight: 600, color: '#e2e8f0', marginBottom: 4 }}>{t.name}</div>
                <div style={{ fontSize: 10, color: '#64748b', lineHeight: 1.4, marginBottom: 8 }}>{t.description.slice(0, 55)}</div>
                <div style={{ fontSize: 10, color: '#3b82f6' }}>{t.steps?.length} steps · {t.category}</div>
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Playbook cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(300px, 1fr))', gap: 12 }}>
        {isLoading ? [1,2,3].map(i => <div key={i} style={{ height: 160, background: '#0a1020', borderRadius: 12, animation: 'pulse 2s ease-in-out infinite' }} />) :
        playbooks.map(pb => (
          <div key={pb.id} style={{ background: '#0a1020', border: '1px solid #1e293b', borderRadius: 12, padding: 16 }}>
            <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', marginBottom: 10 }}>
              <div style={{ flex: 1, minWidth: 0, paddingRight: 10 }}>
                <div style={{ fontWeight: 700, fontSize: 14, color: '#e2e8f0', marginBottom: 6, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{pb.name}</div>
                <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
                  <span style={{ fontSize: 10, padding: '2px 7px', borderRadius: 4, background: '#1e293b', color: '#94a3b8' }}>{pb.category || 'General'}</span>
                  {pb.graph && <span style={{ fontSize: 10, padding: '2px 7px', borderRadius: 4, background: '#1e3a5f', color: '#3b82f6' }}>Visual</span>}
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 5, flexShrink: 0 }}>
                <div style={{ width: 7, height: 7, borderRadius: '50%', background: pb.is_active ? '#10b981' : '#475569' }} />
                <span style={{ fontSize: 10, color: pb.is_active ? '#10b981' : '#475569' }}>{pb.is_active ? 'Active' : 'Off'}</span>
              </div>
            </div>
            <div style={{ fontSize: 12, color: '#64748b', marginBottom: 14, lineHeight: 1.5, minHeight: 34 }}>{pb.description || 'No description'}</div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 11, borderTop: '1px solid #1e293b', paddingTop: 10 }}>
              <span style={{ color: '#475569' }}>{pb.run_count || 0} runs · {pb.success_count || 0} ok{pb.last_run_at ? ' · ran recently' : ''}</span>
              <div style={{ display: 'flex', gap: 5 }}>
                <button onClick={() => openEdit(pb)} style={{ background: '#1e293b', border: 'none', borderRadius: 6, padding: '5px 10px', cursor: 'pointer', color: '#94a3b8', fontSize: 11, display: 'flex', alignItems: 'center', gap: 4 }}>
                  <Settings size={11} /> Edit
                </button>
                <button onClick={() => toggleMut.mutate({ id: pb.id, is_active: !pb.is_active })}
                  style={{ background: pb.is_active ? '#1e293b' : '#0d2010', border: `1px solid ${pb.is_active ? '#334155' : '#166534'}`, borderRadius: 6, padding: '5px 9px', cursor: 'pointer', color: pb.is_active ? '#64748b' : '#10b981', fontSize: 11, display: 'flex', alignItems: 'center', gap: 4 }}>
                  {pb.is_active ? <><Pause size={10} /> Off</> : <><Power size={10} /> On</>}
                </button>
                <button onClick={() => { if (confirm('Delete this playbook?')) deleteMut.mutate(pb.id); }}
                  style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#334155', padding: '5px 6px' }}>
                  <Trash2 size={12} />
                </button>
              </div>
            </div>
          </div>
        ))}
        {!isLoading && playbooks.length === 0 && (
          <div style={{ gridColumn: '1/-1', textAlign: 'center', padding: '60px 20px', color: '#334155' }}>
            <GitBranch size={36} style={{ marginBottom: 12, opacity: 0.2 }} />
            <div style={{ fontSize: 14, marginBottom: 6 }}>No playbooks yet</div>
            <div style={{ fontSize: 12 }}>Use a template above or click New Playbook to build one visually</div>
          </div>
        )}
      </div>
    </div>
  );

  // ═══════════════════════════════════════════════════════════════════════
  // BUILDER VIEW
  // ═══════════════════════════════════════════════════════════════════════
  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: 'calc(100vh - 56px)', background: '#040810', overflow: 'hidden' }}>
      {/* Top toolbar */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '7px 14px', background: '#060c18', borderBottom: '1px solid #1e293b', flexShrink: 0, zIndex: 10 }}>
        <button onClick={() => setView('list')} style={{ display: 'flex', alignItems: 'center', gap: 5, background: 'none', border: 'none', cursor: 'pointer', color: '#475569', padding: '5px 8px', fontSize: 12, borderRadius: 6 }}>
          <ArrowLeft size={14} /> Playbooks
        </button>
        <span style={{ color: '#1e293b' }}>|</span>
        <input value={pbMeta.name} onChange={e => setPbMeta(m => ({ ...m, name: e.target.value }))}
          style={{ background: 'none', border: 'none', color: '#e2e8f0', fontSize: 15, fontWeight: 700, outline: 'none', fontFamily: 'JetBrains Mono, monospace', minWidth: 160, maxWidth: 280 }} />
        <div style={{ flex: 1 }} />

        {/* Active toggle */}
        <div onClick={() => setPbMeta(m => ({ ...m, is_active: !m.is_active }))}
          style={{ display: 'flex', alignItems: 'center', gap: 7, cursor: 'pointer', padding: '4px 10px', background: '#0a1020', border: `1px solid ${pbMeta.is_active ? '#166534' : '#334155'}`, borderRadius: 20 }}>
          <div style={{ width: 28, height: 16, borderRadius: 8, background: pbMeta.is_active ? '#10b981' : '#334155', position: 'relative', transition: 'background 0.2s', flexShrink: 0 }}>
            <div style={{ width: 10, height: 10, borderRadius: '50%', background: '#fff', position: 'absolute', top: 3, left: pbMeta.is_active ? 15 : 3, transition: 'left 0.15s' }} />
          </div>
          <span style={{ fontSize: 11, color: pbMeta.is_active ? '#10b981' : '#475569' }}>{pbMeta.is_active ? 'Active' : 'Inactive'}</span>
        </div>

        <span style={{ color: '#1e293b' }}>|</span>

        <button onClick={handleTest} disabled={isRunning || !editingId}
          style={{ display: 'flex', alignItems: 'center', gap: 6, background: '#0a1020', border: '1px solid #334155', borderRadius: 7, padding: '6px 12px', cursor: isRunning || !editingId ? 'not-allowed' : 'pointer', color: '#64748b', fontSize: 12, opacity: !editingId ? 0.5 : 1 }}>
          <FlaskConical size={13} /> Dry Run
        </button>
        <button onClick={handleRun} disabled={isRunning || !editingId}
          style={{ display: 'flex', alignItems: 'center', gap: 6, background: isRunning ? '#0d2010' : '#0d2010', border: '1px solid #166534', borderRadius: 7, padding: '6px 12px', cursor: isRunning || !editingId ? 'not-allowed' : 'pointer', color: '#10b981', fontSize: 12, opacity: !editingId ? 0.5 : 1 }}>
          {isRunning ? <><Loader2 size={13} style={{ animation: 'spin 1s linear infinite' }} /> Running…</> : <><Play size={13} /> Run</>}
        </button>
        <button onClick={handleSave} disabled={saveMut.isPending}
          style={{ display: 'flex', alignItems: 'center', gap: 6, background: '#1d4ed8', border: 'none', borderRadius: 7, padding: '6px 16px', cursor: 'pointer', color: '#fff', fontSize: 12, fontWeight: 600 }}>
          {saveMut.isPending ? <Loader2 size={13} style={{ animation: 'spin 1s linear infinite' }} /> : <Save size={13} />}
          Save
        </button>
      </div>

      {/* Body */}
      <div style={{ display: 'flex', flex: 1, overflow: 'hidden' }}>
        <Palette catalog={catalog} onDragStart={onDragStart} />

        {/* Canvas */}
        <div ref={rfWrapper} style={{ flex: 1, position: 'relative', overflow: 'hidden' }}>
          <ReactFlow
            nodes={nodes} edges={edges}
            onNodesChange={onNodesChange} onEdgesChange={onEdgesChange}
            onConnect={onConnect} onDrop={onDrop} onDragOver={onDragOver}
            onNodeClick={onNodeClick} onPaneClick={onPaneClick}
            onInit={setRfInst}
            nodeTypes={NODE_TYPES}
            fitView snapToGrid snapGrid={[16, 16]}
            style={{ background: '#040810' }}
            deleteKeyCode="Delete"
            edgesReconnectable={false}
          >
            <Background color="#0f172a" gap={24} size={1} variant="dots" />
            <Controls showInteractive={false} style={{ background: '#060c18', border: '1px solid #1e293b', borderRadius: 8 }} />
            <MiniMap
              nodeColor={n => n.type === 'triggerNode' ? '#3b82f6' : (n.data?.color || '#334155') + 'aa'}
              maskColor="#04081099"
              style={{ background: '#060c18', border: '1px solid #1e293b', borderRadius: 8 }}
            />
            {nodes.length <= 1 && (
              <Panel position="top-center">
                <div style={{ marginTop: 120, textAlign: 'center', color: '#1e293b', pointerEvents: 'none', userSelect: 'none' }}>
                  <GitBranch size={48} style={{ marginBottom: 12, opacity: 0.15, display: 'block', margin: '0 auto 12px' }} />
                  <div style={{ fontSize: 13, color: '#334155' }}>Drag nodes from the left panel onto the canvas</div>
                  <div style={{ fontSize: 11, color: '#1e293b', marginTop: 5 }}>Connect them by dragging from handle to handle</div>
                </div>
              </Panel>
            )}
          </ReactFlow>
          <ExecLog steps={execSteps} onClear={() => setExecSteps([])} />
        </div>

        <ConfigPanel
          selectedNode={selectedNode}
          onChange={handleCfgChange}
          onDelete={handleDeleteNode}
          playbook={pbMeta}
          onPlaybookChange={(k, v) => setPbMeta(m => ({ ...m, [k]: v }))}
        />
      </div>

      <style>{`
        @keyframes spin { to { transform: rotate(360deg); } }
        .react-flow__edge-path { stroke-width: 2 !important; }
        .react-flow__handle:hover { transform: scale(1.5); transition: transform 0.1s; }
        .react-flow__attribution { display: none; }
      `}</style>
    </div>
  );
}
