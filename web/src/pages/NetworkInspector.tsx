import React, { useEffect, useState } from 'react';
import { api } from '../services/api';
import { CausalGraph } from '../types';

export const NetworkInspector: React.FC = () => {
  const [graph, setGraph] = useState<CausalGraph>({ nodes: [], edges: [] });
  const [error, setError] = useState('');
  const load = async () => {
    try { setGraph(await api.getGraph()); setError(''); }
    catch (err) { setGraph({ nodes: [], edges: [] }); setError(err instanceof Error ? err.message : 'Network evidence unavailable'); }
  };
  useEffect(() => { void load(); }, []);
  const operations = graph.nodes.filter(node => node.type === 'TOOL' && node.metadata?.requested_destination);
  return <div className="p-6 space-y-4">
    <div className="flex justify-between items-center">
      <h1 className="text-sm font-bold uppercase tracking-wider">Network Inspector</h1>
      <button onClick={load} className="text-xs border border-charcoal-700 rounded p-2">Reload evidence</button>
    </div>
    <p className="text-xs text-slate-400">Recent workspace graph records with requested destinations. A denied or attempted request does not establish transmission. The graph is bounded and may omit older operations.</p>
    <p className="text-xs text-amber-300">HTTP method, wire request/response sizes and negotiated protocol are not recorded by this view. Argument bytes below measure canonical tool arguments. Synthetic operations perform no external transmission.</p>
    {error && <p role="alert" className="text-xs text-red-300">{error}</p>}
    <div className="overflow-x-auto border border-charcoal-700 rounded">
      <table className="w-full text-xs text-left" aria-label="Observed destination operations">
        <thead className="bg-navy-900 text-slate-400"><tr>{['Time / Source', 'Tool / Provider', 'Destination / Workspace', 'Classification / Arguments', 'Decision / Outcome', 'Credential / Transmission', 'Latency'].map(label => <th key={label} className="p-3">{label}</th>)}</tr></thead>
        <tbody>{operations.map(node => {
          const decisionId = graph.edges.find(edge => edge.from === node.id && edge.relation === 'EVALUATED_AS')?.to;
          const decision = graph.nodes.find(item => item.id === decisionId)?.metadata;
          return <tr key={node.id} className="border-t border-charcoal-700 align-top">
            <td className="p-3">{new Date(node.timestamp).toLocaleTimeString()}<div className="text-slate-400">{node.metadata?.principal || 'Not recorded'}</div></td>
            <td className="p-3">{node.metadata?.tool || node.label}<div className="text-slate-400">{node.metadata?.provider} / {node.metadata?.action}</div></td>
            <td className="p-3 break-all">{node.metadata?.requested_destination}<div className="text-slate-400">{node.workspace_id || 'Not recorded'}</div></td>
            <td className="p-3">{node.metadata?.classification || 'Not recorded'}<div className="text-slate-400">{node.metadata?.argument_bytes ?? 'Not recorded'} bytes</div></td>
            <td className="p-3">{decision?.code || 'Decision unavailable'}<div className="text-slate-400">{decision?.execution_state || 'Outcome unavailable'}</div></td>
            <td className="p-3">{decision?.credential_access_confirmed ? 'Acquired' : 'No confirmed acquisition'}<div className="text-slate-400">{decision?.transmission_confirmed ? 'Transmission confirmed' : 'No confirmed transmission'}</div></td>
            <td className="p-3">{decision?.processing_latency_ms === undefined ? 'Not recorded' : `${decision.processing_latency_ms} ms`}</td>
          </tr>;
        })}</tbody>
      </table>
      {!error && operations.length === 0 && <p className="p-5 text-xs text-slate-400">No destination operations in the current graph window.</p>}
    </div>
  </div>;
};
