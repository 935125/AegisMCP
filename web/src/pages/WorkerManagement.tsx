import React, { useEffect, useState } from 'react';
import { Boxes, ShieldAlert, Cpu, HardDrive, Terminal } from 'lucide-react';
import { SecurityStatus } from '../types';
import { api } from '../services/api';

interface WorkerManagementProps {
  status: SecurityStatus | null;
}

export const WorkerManagement: React.FC<WorkerManagementProps> = ({ status }) => {
  const [inventory, setInventory] = useState<Awaited<ReturnType<typeof api.getMCPInventory>> | null>(null);
  const [error, setError] = useState('');
  useEffect(() => { api.getMCPInventory().then(setInventory).catch(err => setError(err instanceof Error ? err.message : 'Inventory unavailable')); }, []);
  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-sm font-bold uppercase tracking-wider text-slate-100 flex items-center gap-2">
          <Boxes className="w-4 h-4 text-purple-400" />
          Managed tools and isolation status
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Registry entries below were loaded and validated by the running daemon. Cooperative execution does not provide native network isolation.
        </p>
      </div>

      <section className="bg-navy-900 border border-charcoal-700 rounded p-4 space-y-3 text-xs" aria-label="Active MCP inventory">
        <h2 className="font-bold">Active MCP inventory</h2>
        {error && <p role="alert" className="text-red-300">{error}</p>}
        {inventory?.servers.map(server => <div key={server.name} className="border border-charcoal-700 rounded p-3 space-y-1">
          <p className="text-blue-300 font-bold">{server.name}</p><p>Workspace: {server.workspace_id} · {server.transport} · {server.isolation_requirement}</p>
          <p>Tools: {server.tool_manifest.map(tool => tool.name).join(', ')}</p><p className="font-mono break-all">Schema: {server.schema_fingerprint}</p>
        </div>)}
        {inventory?.providers.map(provider => <p key={provider.name}>{provider.name}: {provider.tool} · {provider.origin} · credential authority required</p>)}
        {inventory?.servers.length === 0 && <p>No persisted local worker registrations are active.</p>}
      </section>

      {/* Isolation Status Banner */}
      <div className="bg-navy-900 border border-charcoal-700 rounded p-5 space-y-3">
        <h2 className="text-xs font-bold uppercase tracking-wider text-slate-200">
          Runtime Isolation Capability Matrix
        </h2>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 font-mono text-xs">
          <div className="bg-charcoal-900 border border-charcoal-700 p-3 rounded space-y-1">
            <div className="text-slate-400 text-[11px]">Docker Container Engine</div>
            <div className="text-lg font-bold">
              {status?.docker ? (
                <span className="text-emerald-400">Available</span>
              ) : (
                <span className="text-red-400">Not detected</span>
              )}
            </div>
          </div>

          <div className="bg-charcoal-900 border border-charcoal-700 p-3 rounded space-y-1">
            <div className="text-slate-400 text-[11px]">WSL 2 Runtime</div>
            <div className="text-lg font-bold">
              {status?.wsl ? (
                <span className="text-emerald-400">Available</span>
              ) : (
                <span className="text-red-400">Not detected</span>
              )}
            </div>
          </div>

          <div className="bg-charcoal-900 border border-charcoal-700 p-3 rounded space-y-1">
            <div className="text-slate-400 text-[11px]">Enforce Mode (Mode C)</div>
            <div className="text-lg font-bold">
              {status?.enforce_ready ? (
                <span className="text-emerald-400">Ready</span>
              ) : (
                <span className="text-amber-400">Refused (Fail-Closed)</span>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Isolation Guard Details */}
      <div className="bg-charcoal-900 border border-charcoal-700 rounded p-4 font-mono text-xs space-y-3">
        <div className="text-slate-200 font-bold uppercase text-[11px]">
          Container isolation specification (not activated)
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-slate-400 text-[11px]">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-slate-500 shrink-0" />
            <span>Network: <code className="text-red-400">--network none</code> (No host egress)</span>
          </div>
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-slate-500 shrink-0" />
            <span>Filesystem: <code className="text-blue-300">--read-only</code> (Root read-only)</span>
          </div>
          <div className="flex items-center gap-2">
            <Cpu className="w-4 h-4 text-slate-500 shrink-0" />
            <span>Quotas: <code className="text-emerald-300">--cpus 0.5 --memory 256m</code></span>
          </div>
          <div className="flex items-center gap-2">
            <HardDrive className="w-4 h-4 text-slate-500 shrink-0" />
            <span>Capabilities: <code className="text-amber-300">--cap-drop ALL</code> (Non-root)</span>
          </div>
        </div>

        <div className="text-[11px] text-amber-300/80 bg-amber-950/30 p-2.5 rounded border border-amber-900/60 font-sans">
          <strong>Non-Negotiable Invariant:</strong> When Mode C is requested on this host, AegisMCP
          refuses activation with <code className="font-mono text-amber-200">ISOLATION_UNAVAILABLE</code> rather
          than silently degrading to native execution.
        </div>
      </div>
    </div>
  );
};
