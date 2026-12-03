import React from 'react';
import { SecurityStatus, SecurityEvent, ApprovalChallenge } from '../types';
import { ShieldCheck, ShieldAlert, Activity, Clock } from 'lucide-react';

interface OverviewProps {
  status: SecurityStatus | null;
  events: SecurityEvent[];
  approvals: ApprovalChallenge[];
  onSelectEvent: (event: SecurityEvent) => void;
  onNavigateToApprovals: () => void;
}

export const Overview: React.FC<OverviewProps> = ({
  status,
  events,
  approvals,
  onSelectEvent,
  onNavigateToApprovals,
}) => {
  const decisions = events.filter((e) => e.event_type === 'AUTH_DECISION');
  const allowedEvents = decisions.filter((e) => e.allowed);
  const blockedEvents = decisions.filter((e) => !e.allowed);
  const pendingApprovals = approvals.filter((a) => a.status === 'pending');

  return (
    <div className="p-6 space-y-6">
      {/* Metric Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-navy-900 border border-charcoal-700 p-4 rounded">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Recent Authorization Decisions</span>
            <Activity className="w-4 h-4 text-blue-400" />
          </div>
          <div className="text-2xl font-mono font-bold mt-2 text-slate-100">{status ? decisions.length : 'Unavailable'}</div>
          <div className="text-[11px] text-slate-400 mt-1 font-mono">Durable Hash-Chained Events</div>
        </div>

        <div className="bg-navy-900 border border-charcoal-700 p-4 rounded">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Allowed Decisions</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-mono font-bold mt-2 text-emerald-400">
            {allowedEvents.length}
          </div>
          <div className="text-[11px] text-emerald-500/80 mt-1 font-mono">Policy Verified</div>
        </div>

        <div className="bg-navy-900 border border-charcoal-700 p-4 rounded">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Blocked Operations</span>
            <ShieldAlert className="w-4 h-4 text-red-400" />
          </div>
          <div className="text-2xl font-mono font-bold mt-2 text-red-400">{blockedEvents.length}</div>
          <div className="text-[11px] text-red-400/80 mt-1 font-mono">Fail-Closed Enforcement</div>
        </div>

        <div
          onClick={onNavigateToApprovals}
          className="bg-navy-900 border border-charcoal-700 p-4 rounded cursor-pointer hover:border-amber-600/60 transition-colors"
        >
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Pending Approvals</span>
            <Clock className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-mono font-bold mt-2 text-amber-400">
            {pendingApprovals.length}
          </div>
          <div className="text-[11px] text-amber-400/80 mt-1 font-mono">Human Action Required</div>
        </div>
      </div>

      {/* Security Runtime Invariant Banner */}
      <div className="bg-charcoal-900 border border-charcoal-700 p-4 rounded flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="text-sm font-bold text-slate-100 flex items-center gap-2">
            <span className={`w-2 h-2 rounded-full ${status ? 'bg-emerald-400' : 'bg-amber-400'}`}></span>
            {status ? 'AegisMCP Runtime Connected' : 'AegisMCP Runtime Unavailable'}
          </div>
          <div className="text-xs text-slate-400">
            Policy Version: <span className="font-mono text-blue-300">{status ? `v${status.policy_version}` : 'Unavailable'}</span> |
            Live Provenance Objects: <span className="font-mono text-cyan-300">{status?.objects ?? 'Unavailable'}</span> |
            Credential Storage: <span className="font-mono text-emerald-300">{status?.vault_storage || 'Unavailable'}</span>
          </div>
        </div>
        <div className="text-xs font-mono text-slate-400 bg-navy-950 px-3 py-1.5 rounded border border-charcoal-700">
          Enforce Ready: <span className={status?.enforce_ready ? 'text-emerald-400' : 'text-amber-400 font-bold'}>
            {status?.enforce_ready ? 'YES' : 'NO (Fail-Closed)'}
          </span>
        </div>
      </div>

      {/* Recent Security Decisions Table */}
      <div className="bg-navy-900 border border-charcoal-700 rounded overflow-hidden">
        <div className="px-4 py-3 border-b border-charcoal-700 flex justify-between items-center">
          <h2 className="text-xs font-bold uppercase tracking-wider text-slate-200">
            Recent Security Decisions
          </h2>
          <span className="text-[11px] font-mono text-slate-400">Latest {Math.min(events.length, 10)}</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-navy-950 border-b border-charcoal-700 text-slate-400 text-[11px]">
              <tr>
                <th className="py-2.5 px-3">Timestamp</th>
                <th className="py-2.5 px-3">Decision</th>
                <th className="py-2.5 px-3">Tool</th>
                <th className="py-2.5 px-3">Action</th>
                <th className="py-2.5 px-3">Resource</th>
                <th className="py-2.5 px-3">Code / Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-charcoal-800">
              {events.slice(0, 8).map((ev) => (
                <tr
                  key={ev.id}
                  onClick={() => onSelectEvent(ev)}
                  className="hover:bg-charcoal-800/60 cursor-pointer transition-colors"
                >
                  <td className="py-2 px-3 text-slate-400">
                    {new Date(ev.timestamp).toLocaleTimeString()}
                  </td>
                  <td className="py-2 px-3">
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                        ev.allowed
                          ? 'bg-emerald-950 text-emerald-400 border border-emerald-800/60'
                          : 'bg-red-950 text-red-400 border border-red-800/60'
                      }`}
                    >
                      {ev.decision || (ev.allowed ? 'ALLOWED' : 'DENIED')}
                    </span>
                  </td>
                  <td className="py-2 px-3 text-slate-300 font-semibold">{ev.tool || '—'}</td>
                  <td className="py-2 px-3 text-slate-400">{ev.action || '—'}</td>
                  <td className="py-2 px-3 text-slate-300 truncate max-w-[180px]">
                    {ev.resource || '—'}
                  </td>
                  <td className="py-2 px-3 text-slate-400 truncate max-w-[240px]">
                    <span className="text-slate-300 font-bold">{ev.decision_code || '—'}</span>{' '}
                    {ev.redacted_reason && (
                      <span className="text-slate-500 text-[10px]">({ev.redacted_reason})</span>
                    )}
                  </td>
                </tr>
              ))}
              {events.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500 font-sans text-xs">
                    No security events recorded yet. Connect an MCP client or run tool operations to see live telemetry.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
