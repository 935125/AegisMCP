import React, { useState } from 'react';
import { SecurityEvent } from '../types';
import { Search, ChevronDown, ChevronRight, Hash } from 'lucide-react';

interface LiveEventsProps {
  events: SecurityEvent[];
}

export const LiveEvents: React.FC<LiveEventsProps> = ({ events }) => {
  const [filterQuery, setFilterQuery] = useState('');
  const [filterDecision, setFilterDecision] = useState<'all' | 'allowed' | 'denied'>('all');
  const [expandedId, setExpandedId] = useState<number | null>(null);

  const filtered = events.filter((ev) => {
    if (filterDecision === 'allowed' && !ev.allowed) return false;
    if (filterDecision === 'denied' && ev.allowed) return false;
    if (!filterQuery) return true;
    const q = filterQuery.toLowerCase();
    return (
      (ev.tool && ev.tool.toLowerCase().includes(q)) ||
      (ev.action && ev.action.toLowerCase().includes(q)) ||
      (ev.resource && ev.resource.toLowerCase().includes(q)) ||
      (ev.decision_code && ev.decision_code.toLowerCase().includes(q)) ||
      (ev.principal && ev.principal.toLowerCase().includes(q))
    );
  });

  return (
    <div className="p-6 space-y-4">
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-3">
        <div>
          <h1 className="text-sm font-bold uppercase tracking-wider text-slate-100">
            Live Security Audit Trail
          </h1>
          <p className="text-xs text-slate-400">
            Recent SHA-256 hash-chained audit records. Authorization decisions and execution outcomes are separate events.
          </p>
        </div>

        <div className="flex items-center gap-2 w-full md:w-auto">
          <div className="relative flex-1 md:w-64">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2.5" />
            <input
              type="text"
              placeholder="Search by tool, action, code..."
              value={filterQuery}
              onChange={(e) => setFilterQuery(e.target.value)}
              className="bg-navy-900 border border-charcoal-700 rounded pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 w-full focus:outline-none focus:border-blue-500 font-mono"
            />
          </div>

          <select
            value={filterDecision}
            onChange={(e) => setFilterDecision(e.target.value as any)}
            className="bg-navy-900 border border-charcoal-700 rounded px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-blue-500 font-mono"
          >
            <option value="all">All Outcomes</option>
            <option value="allowed">Allowed Only</option>
            <option value="denied">Denied Only</option>
          </select>
        </div>
      </div>

      <div className="bg-navy-900 border border-charcoal-700 rounded overflow-hidden">
        <div className="divide-y divide-charcoal-800">
          {filtered.map((ev) => {
            const isExpanded = expandedId === ev.id;
            return (
              <div key={ev.id} className="transition-colors hover:bg-charcoal-900/40">
                <div
                  onClick={() => setExpandedId(isExpanded ? null : ev.id)}
                  className="p-3 flex items-center justify-between cursor-pointer text-xs font-mono"
                >
                  <div className="flex items-center gap-3 flex-1 min-w-0">
                    <span className="text-slate-500 w-5">
                      {isExpanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                    </span>

                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-bold shrink-0 ${
                        ev.allowed
                          ? 'bg-emerald-950 text-emerald-400 border border-emerald-800/60'
                          : 'bg-red-950 text-red-400 border border-red-800/60'
                      }`}
                    >
                      {ev.decision_code || (ev.allowed ? 'ALLOWED' : 'DENIED')}
                    </span>

                    <span className="text-slate-200 font-bold">{ev.tool || 'gateway'}</span>
                    <span className="text-slate-400 truncate">{ev.action || '—'}</span>
                    <span className="text-slate-500 text-[11px] truncate">{ev.resource || '—'}</span>
                  </div>

                  <div className="flex items-center gap-4 shrink-0 text-slate-400 text-[11px]">
                    {ev.latency_ms !== undefined && (
                      <span className="text-slate-500">{ev.latency_ms}ms</span>
                    )}
                    <span>{new Date(ev.timestamp).toLocaleTimeString()}</span>
                  </div>
                </div>

                {isExpanded && (
                  <div className="bg-charcoal-900 p-4 border-t border-charcoal-800 text-xs font-mono space-y-2">
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-[11px] text-slate-400">
                      <div>Principal: <span className="text-slate-200">{ev.principal}</span></div>
                      <div>Context ID: <span className="text-slate-200 truncate">{ev.context_id || 'none'}</span></div>
                      <div>Policy Version: <span className="text-blue-300">{ev.policy_version ? `v${ev.policy_version}` : 'Not recorded'}</span></div>
                      <div>Mode: <span className="text-slate-200 uppercase">{ev.execution_mode || 'Not recorded'}</span></div>
                    </div>

                    {ev.redacted_reason && (
                      <div className="bg-navy-950 p-2.5 rounded border border-charcoal-700 text-slate-300">
                        <span className="text-slate-400 font-bold">Reason:</span> {ev.redacted_reason}
                      </div>
                    )}

                    <div className="space-y-1 text-[10px] text-slate-500 pt-1 border-t border-charcoal-800">
                      <div className="flex items-center gap-2 truncate">
                        <Hash className="w-3 h-3 text-slate-600 shrink-0" />
                        <span>Prev Hash: {ev.prev_hash}</span>
                      </div>
                      <div className="flex items-center gap-2 truncate">
                        <Hash className="w-3 h-3 text-emerald-600 shrink-0" />
                        <span>Record Hash: {ev.event_hash}</span>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })}

          {filtered.length === 0 && (
            <div className="p-8 text-center text-slate-500 text-xs">
              No matching events found.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
