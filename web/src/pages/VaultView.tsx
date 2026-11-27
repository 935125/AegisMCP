import React, { useEffect, useState } from 'react';
import { KeyRound, Lock } from 'lucide-react';
import { api } from '../services/api';
import { CredentialMetadata } from '../types';

export const VaultView: React.FC = () => {
  const [credentials, setCredentials] = useState<CredentialMetadata[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    setLoading(true);
    api
      .getVaultMetadata()
      .then((res) => setCredentials(res.credentials || []))
      .catch((err) => console.error(err))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-sm font-bold uppercase tracking-wider text-slate-100 flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-emerald-400" />
          Windows Credential Vault
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Operating system-backed encrypted secret storage (Windows DPAPI / CURRENT_USER).
          Secret values are never returned to the UI or MCP tools.
        </p>
      </div>

      {/* Security Invariant Notice */}
      <div className="bg-charcoal-900 border border-charcoal-700 p-4 rounded text-xs space-y-2">
        <div className="flex items-center gap-2 text-emerald-400 font-bold text-xs uppercase">
          <Lock className="w-4 h-4" />
          Zero Credential Leakage Architecture
        </div>
        <p className="text-slate-400 text-[11px] leading-relaxed">
          Credentials stored in the AegisMCP vault are resolved exclusively by the{' '}
          <strong className="text-slate-200">Trusted Broker</strong> inside verified upstream TLS
          connections. MCP clients, LLM contexts, worker process environments, and browser dashboards
          only ever inspect alias metadata.
        </p>
      </div>

      {/* Credentials Table */}
      <div className="bg-navy-900 border border-charcoal-700 rounded overflow-hidden">
        <div className="px-4 py-3 border-b border-charcoal-700 flex justify-between items-center">
          <h2 className="text-xs font-bold uppercase text-slate-200">
            Registered Credential Aliases ({credentials.length})
          </h2>
          <span className="text-[10px] font-mono text-slate-500">Metadata Only</span>
        </div>

        <table className="w-full text-left text-xs font-mono">
          <thead className="bg-navy-950 border-b border-charcoal-700 text-slate-400 text-[11px]">
            <tr>
              <th className="py-2.5 px-3">Alias</th>
              <th className="py-2.5 px-3">Provider</th>
              <th className="py-2.5 px-3">Configured Scope</th>
              <th className="py-2.5 px-3">Created</th>
              <th className="py-2.5 px-3">Last Broker Usage</th>
              <th className="py-2.5 px-3">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-charcoal-800">
            {credentials.map((c) => (
              <tr key={c.alias} className="hover:bg-charcoal-900/60">
                <td className="py-3 px-3 text-slate-200 font-bold">{c.alias}</td>
                <td className="py-3 px-3 text-blue-400">{c.provider}</td>
                <td className="py-3 px-3 text-slate-400 truncate max-w-[200px]">{c.scope || '—'}</td>
                <td className="py-3 px-3 text-slate-500">
                  {new Date(c.created_at).toLocaleDateString()}
                </td>
                <td className="py-3 px-3 text-slate-500">
                  {c.last_used_at ? new Date(c.last_used_at).toLocaleTimeString() : 'Never'}
                </td>
                <td className="py-3 px-3">
                  <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-950 text-emerald-400 border border-emerald-800">
                    Active
                  </span>
                </td>
              </tr>
            ))}
            {credentials.length === 0 && (
              <tr>
                <td colSpan={6} className="py-8 text-center text-slate-500 text-xs">
                  {loading ? 'Loading credentials...' : 'No credentials configured in vault.'}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
