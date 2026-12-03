import React from 'react';
import { SecurityStatus } from '../types';

export const SecurityCoverage: React.FC<{ status: SecurityStatus | null }> = ({ status }) => {
  const rows = [
    ['MCP gateway and broker', status ? 'Cooperative' : 'Unavailable', 'Applies to operations routed through this daemon. Other IDE tools and shell commands remain outside this boundary.'],
    ['Policy configuration', status ? `Loaded version ${status.policy_version}` : 'Unavailable', 'A loaded policy does not certify complete execution-path coverage.'],
    ['Audit persistence', status?.audit_available ? 'Store attached' : 'Unavailable', 'Local hash-chain integrity is separate from availability and cannot resist replacement of all local state.'],
    ['Credential storage', status?.vault_storage || 'Unavailable', 'DPAPI protects at rest within the Windows user boundary. Equivalent-user memory isolation is unverified.'],
    ['Native network isolation', 'Unavailable', 'Enforce activation is refused. Job Object supervision is component-tested; production worker assignment is unverified. No verified WFP boundary is installed.'],
    ['Arbitrary encrypted traffic inspection', 'Unsupported', 'AegisMCP inspects supported application payloads at mediated interfaces. Other TLS traffic is not decrypted.'],
    ['Actual Antigravity IDE workflow', 'Unverified', 'Official MCP SDK fixtures do not establish that an installed IDE routes its operations through AegisMCP.'],
  ];
  return <div className="p-6 space-y-4">
    <h1 className="text-sm font-bold uppercase tracking-wider">Security Coverage</h1>
    <p className="text-xs text-slate-400">Runtime configuration and declared protection boundaries. Active or cooperative status is not an independent security certification.</p>
    <table className="w-full text-left text-xs" aria-label="Declared security coverage">
      <thead className="bg-navy-900 text-slate-400"><tr><th className="p-3">Mechanism</th><th className="p-3">Status</th><th className="p-3">Scope and limitations</th></tr></thead>
      <tbody>{rows.map(([name, state, detail]) => <tr key={name} className="border-t border-charcoal-700 align-top"><td className="p-3">{name}</td><td className="p-3 text-amber-300">{state}</td><td className="p-3 text-slate-400">{detail}</td></tr>)}</tbody>
    </table>
  </div>;
};
