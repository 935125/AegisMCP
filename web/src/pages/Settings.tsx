import React from 'react';
import { Sliders, Terminal } from 'lucide-react';
import { SecurityStatus } from '../types';

interface SettingsProps {
  status: SecurityStatus | null;
}

export const Settings: React.FC<SettingsProps> = ({ status }) => {
  return (
    <div className="p-6 space-y-6 max-w-4xl">
      <div>
        <h1 className="text-sm font-bold uppercase tracking-wider text-slate-100 flex items-center gap-2">
          <Sliders className="w-4 h-4 text-blue-400" />
          Runtime Diagnostics & Configuration
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Host environment details, database status, and MCP client integration instructions.
        </p>
      </div>

      {/* Diagnostics Grid */}
      <div className="bg-navy-900 border border-charcoal-700 rounded p-5 space-y-4 font-mono text-xs">
        <h2 className="text-xs font-bold uppercase text-slate-200">System Diagnostics</h2>

        <div className="grid grid-cols-2 md:grid-cols-3 gap-3 text-slate-400 text-[11px]">
          <div>Version: <span className="text-slate-100">{status?.version || 'Unavailable'}</span></div>
          <div>Platform: <span className="text-slate-100">{status?.platform || 'Unavailable'}</span></div>
          <div>Execution Mode: <span className="text-emerald-400 uppercase font-bold">{status?.mode || 'Unavailable'}</span></div>
          <div>Audit DB: <span className="text-slate-100">SQLite (modernc.org/sqlite)</span></div>
          <div>Audit Persistence: <span className={status?.audit_available ? 'text-slate-100' : 'text-amber-400'}>{status?.audit_available ? 'Store attached; integrity is a separate check' : 'Unavailable'}</span></div>
          <div>Management Port: <span className="text-slate-100">{status?.management_port || 'Unavailable'}</span></div>
        </div>
      </div>

      {/* Antigravity MCP Config Reference */}
      <div className="bg-navy-900 border border-charcoal-700 rounded p-5 space-y-3 font-mono text-xs">
        <div className="flex justify-between items-center">
          <h2 className="text-xs font-bold uppercase text-slate-200 flex items-center gap-2">
            <Terminal className="w-4 h-4 text-blue-400" />
            Antigravity / MCP Client Integration Config
          </h2>
          <span className="text-[10px] text-slate-500">integrations/antigravity/mcp-config.json</span>
        </div>

        <pre className="bg-charcoal-900 p-4 rounded border border-charcoal-700 text-slate-300 text-[11px] overflow-x-auto">
{`{
  "mcpServers": {
    "aegismcp": {
      "command": "D:\\\\AegisMCP\\\\bin\\\\aegis.exe",
      "args": [
        "serve",
        "--transport",
        "stdio",
        "--mode",
        "${status?.mode || 'broker'}"
      ]
    }
  }
}`}
        </pre>
      </div>
    </div>
  );
};
