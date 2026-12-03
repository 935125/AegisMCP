import React, { useEffect, useState } from 'react';
import { KeyRound, Lock, RefreshCw } from 'lucide-react';
import { api } from '../services/api';
import { CredentialMetadata, ExecutionAuthority, CredentialGrant } from '../types';

export const VaultView: React.FC = () => {
  const [credentials, setCredentials] = useState<CredentialMetadata[]>([]);
  const [loading, setLoading] = useState(true);
  const [storage,setStorage] = useState('Unavailable');
  const [authorities,setAuthorities] = useState<ExecutionAuthority[]>([]);
  const [grants,setGrants]=useState<CredentialGrant[]>([]);
  const [error, setError] = useState('');
  const reload = async () => {
    setLoading(true); setError('');
    try { const [response,activity,grantData] = await Promise.all([api.getVaultMetadata(),api.getExecutionAuthorities(),api.getCredentialGrants()]); setCredentials(response.credentials || []);setAuthorities(activity.authorities || []);setGrants(grantData.grants || []);setStorage(response.storage || 'Unreported'); }
    catch { setCredentials([]);setAuthorities([]);setGrants([]);setStorage('Unavailable'); setError('Credential inventory unavailable. Check management authentication and daemon health.'); }
    finally { setLoading(false); }
  };
  useEffect(() => { void reload(); }, []);
  const state = (c: CredentialMetadata) => c.revoked ? 'Locally revoked' : !c.authority_expires_at ? 'Authority not configured' : Date.parse(c.authority_expires_at) <= Date.now() ? 'Authority expired' : 'Authority configured';
  const count = (predicate: (c: CredentialMetadata) => boolean) => error || loading ? 'Unavailable' : credentials.filter(predicate).length;
  const revoke=async(id:string)=>{try{await api.revokeCredentialGrant(id);await reload()}catch{setError('Grant revocation not confirmed. Refresh inventory before retrying.')}};
  return <div className="p-6 space-y-6">
    <div className="flex justify-between items-start"><div>
      <h1 className="text-sm font-bold uppercase tracking-wider flex items-center gap-2"><KeyRound className="w-4 h-4 text-emerald-400" />AgentVault</h1>
      <p className="text-xs text-slate-400 mt-2">Integrated credential authority and secretless provider execution within AegisMCP.</p>
    </div><button onClick={() => void reload()} disabled={loading} className="text-xs border border-charcoal-700 rounded px-3 py-2 flex gap-2"><RefreshCw size={13}/>Refresh inventory</button></div>
    {error && <p role="alert" className="text-xs text-red-300">{error}</p>}
    <div className="grid grid-cols-4 gap-4">
      {[['Stored records', count(() => true)], ['Configured authority', count(c => state(c) === 'Authority configured')], ['Active grants', error || loading ? 'Unavailable' : grants.filter(g=>g.active).length], ['Locally revoked', count(c => c.revoked)]].map(([label, value]) => <div key={label} className="border border-charcoal-700 bg-navy-900 rounded p-4"><p className="text-[11px] text-slate-400">{label}</p><p className="text-xl mt-2">{value}</p></div>)}
    </div>
    <section className="space-y-3"><h2 className="text-xs uppercase font-bold">Credential-use grants</h2>
      <p className="text-xs text-slate-400">Up to 100 current workspace grants are shown. Finite budgets use the existing durable reservation rows as their only counter. Failed or indeterminate admitted work remains consumed. Local rotation does not reset an exhausted grant. Revoking a grant retains encrypted credential storage.</p>
      <div className="overflow-x-auto"><table className="w-full text-left text-xs" aria-label="AgentVault credential grants"><thead className="bg-navy-900"><tr>{['Grant / credential','Scope / resources','Used / limit','Remaining / state','Control'].map(label=><th key={label} className="p-3">{label}</th>)}</tr></thead><tbody>{grants.map(g=><tr key={g.grant_id} className="border-t border-charcoal-700 align-top"><td className="p-3 font-mono">{g.grant_id}<div>{g.alias} / v{g.version}</div><div>{g.principal} / {g.workspace_id}</div><div>{g.tool}</div><div>Policy: {g.grant_policy_version || 'Legacy binding'}</div><div>Capability: {g.capability_id || 'Selected by current policy'}</div></td><td className="p-3">{g.scope}<div>{g.resources?.join(', ')}</div><div>{g.origin}</div></td><td className="p-3">{g.used} / {g.max_uses || 'Unlimited until expiry'}</td><td className="p-3">{g.remaining ?? 'Unlimited'} / {g.active ? 'Active' : 'Expired, exhausted or obsolete policy'}</td><td className="p-3"><button disabled={loading} className="border border-red-800 rounded px-2 py-1 text-red-300" onClick={()=>void revoke(g.grant_id!)}>Revoke grant</button></td></tr>)}</tbody></table></div>
      {!grants.length && <p className="text-xs text-slate-400">{error ? 'Grant inventory unavailable.' : loading ? 'Loading grants...' : 'No identified credential-use grants. Legacy authority may require human rebinding.'}</p>}
    </section>
    <section className="space-y-3">
      <h2 className="text-xs uppercase font-bold">Durable single-dispatch authority</h2>
      <p className="text-xs text-slate-400">These reservations were atomically consumed before credential resolution. Remaining uses are zero even when execution failed. The most recent 100 global records are examined; this workspace's matching records are shown. Approval revocation prevents later admission and cannot recall dispatched work.</p>
      <div className="overflow-x-auto"><table className="w-full text-left text-xs" aria-label="AgentVault execution authority">
        <thead className="bg-navy-900"><tr>{['Execution / principal','Credential / version','Operation / destination','Policy','Outcome / remaining uses'].map(label=><th className="p-3" key={label}>{label}</th>)}</tr></thead>
        <tbody>{authorities.map(a=><tr key={a.execution_id} className="border-t border-charcoal-700 align-top"><td className="p-3 font-mono">{a.execution_id}<div>{a.principal}</div></td><td className="p-3">{a.credential_alias || 'No credential'} / {a.credential_version}</td><td className="p-3">{a.provider} / {a.action}<div>{a.resource}</div><div>{a.origin}</div></td><td className="p-3">{a.policy_version}<div>{a.capability_id || 'Not recorded'}</div></td><td className="p-3">{a.outcome} / {a.remaining_uses}</td></tr>)}</tbody>
      </table></div>
      {!authorities.length && <p className="text-xs text-slate-400">{error ? 'Authority inventory unavailable.' : loading ? 'Loading authorities...' : 'No recent durable execution reservations.'}</p>}
    </section>
    <div className="border border-charcoal-700 rounded p-4 text-xs space-y-2">
      <p className="flex gap-2 items-center"><Lock size={14}/>Credential-use authority does not grant credential possession.</p>
      <p className="text-slate-400">The broker independently checks policy, information flow, inspection, exact approval and credential version before resolution. Windows DPAPI protects storage within the current user's boundary; it does not isolate against malicious equivalent-user processes.</p>
      <p>Observed storage backend: <strong>{storage}</strong></p>
      <p className="text-amber-300">Configured authority alone does not authorize dispatch. Information-flow denial takes precedence. Local revocation does not revoke a provider token remotely.</p>
    </div>
    <div className="border border-charcoal-700 rounded overflow-x-auto">
      <table className="w-full text-left text-xs" aria-label="AgentVault credential inventory">
        <thead className="bg-navy-900 text-slate-400"><tr>{['Alias / provider', 'Version', 'Workspace / origin', 'Action scope / resources', 'Authority expiry', 'Last resolution', 'State'].map(label => <th key={label} className="p-3">{label}</th>)}</tr></thead>
        <tbody>{credentials.map(c => <tr key={c.alias} className="border-t border-charcoal-700 align-top">
          <td className="p-3 font-mono">{c.alias}<div className="text-slate-400 mt-1">{c.provider}</div></td>
          <td className="p-3">{c.version ?? 'Not recorded'}</td>
          <td className="p-3">{c.workspace_id || 'Unbound'}<div className="text-slate-400 mt-1">{c.origin || 'Unbound'}</div></td>
          <td className="p-3">{c.scope || 'Not recorded'}<div className="text-slate-400 mt-1">{c.resources?.join(', ') || 'No resource authority'}</div></td>
          <td className="p-3">{c.authority_expires_at ? new Date(c.authority_expires_at).toLocaleString() : 'Not configured'}</td>
          <td className="p-3">{c.last_used_at ? new Date(c.last_used_at).toLocaleString() : 'Not recorded'}</td>
          <td className="p-3 text-amber-300">{state(c)}</td>
        </tr>)}</tbody>
      </table>
      {!credentials.length && <p className="p-6 text-xs text-slate-400">{loading ? 'Loading inventory...' : error ? 'Inventory is unavailable.' : 'No credential records configured.'}</p>}
    </div>
    <div className="text-xs text-slate-400 space-y-2"><p>Provision or rotate with the human CLI: <code>aegis agentvault set --config &lt;file&gt; &lt;alias&gt; &lt;provider&gt; &lt;scope&gt;</code>. Console input is hidden; redirected stdin remains available for controlled automation.</p>
      <p>Use Approval Center for exact human decisions, Network Inspector for confirmed acquisition/transmission, and Flow Graph for causal evidence. Pending rotation counts are not recorded. Legacy authority without a grant ID requires human rebinding for finite budgets.</p></div>
  </div>;
};
