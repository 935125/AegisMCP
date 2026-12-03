import React, { useEffect, useState } from 'react';
import { GitBranch, Shield, Database } from 'lucide-react';
import { api } from '../services/api';
import { CausalGraph, IncidentTrace, ProvenanceObject } from '../types';

export const FlowGraph: React.FC = () => {
  const [handleInput, setHandleInput] = useState('');
  const [objects, setObjects] = useState<ProvenanceObject[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [causal, setCausal] = useState<CausalGraph>({ nodes: [], edges: [] });
  const [graphError, setGraphError] = useState<string | null>(null);
  const [incident, setIncident] = useState<IncidentTrace | null>(null);
  const [graphLoading, setGraphLoading] = useState(false);

  const refreshGraph = async () => {
    setGraphLoading(true);
    setGraphError(null);
    try { setCausal(await api.getGraph()); }
    catch (err) { setCausal({ nodes: [], edges: [] }); setGraphError(err instanceof Error ? err.message : 'Graph unavailable'); }
    finally { setGraphLoading(false); }
  };
  useEffect(() => { void refreshGraph(); }, []);
  const inspectIncident = async (id: string) => {
    setIncident(null);
    try { setIncident(await api.getIncident(id)); setGraphError(null); }
    catch (err) { setGraphError(err instanceof Error ? err.message : 'Incident unavailable'); }
  };
  const graphNodes = (causal.nodes || []).slice(0, 30);
  const columns: Record<string, number> = { AGENT: 0, CONTEXT: 1, DATA_OBJECT: 1, TOOL: 2, DESTINATION: 3, DECISION: 4 };
  const rows: Record<number, number> = {};
  const positions = new Map(graphNodes.map(node => {
    const column = columns[node.type] ?? 0;
    const row = rows[column] ?? 0; rows[column] = row + 1;
    return [node.id, { x: 110 + column * 220, y: 45 + row * 65 }];
  }));
  const graphHeight = Math.max(160, ...Object.values(rows).map(count => count * 65 + 30));

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!handleInput.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.getProvenance(handleInput.trim());
      setObjects(res.objects || []);
    } catch (err: any) {
      setError(err.message || 'Lookup failed');
      setObjects([]);
    } finally {
      setLoading(false);
    }
  };

  const getClassificationLabel = (val: number) => {
    switch (val) {
      case 0:
        return { name: 'Public', bg: 'bg-emerald-950 text-emerald-400 border-emerald-800' };
      case 1:
        return { name: 'Internal', bg: 'bg-blue-950 text-blue-400 border-blue-800' };
      case 2:
        return { name: 'Confidential', bg: 'bg-amber-950 text-amber-400 border-amber-800' };
      case 3:
        return { name: 'Restricted', bg: 'bg-red-950 text-red-400 border-red-800' };
      case 4:
        return { name: 'Secret (Credential)', bg: 'bg-purple-950 text-purple-400 border-purple-800' };
      default:
        return { name: 'Unknown', bg: 'bg-charcoal-800 text-slate-400 border-charcoal-700' };
    }
  };

  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-sm font-bold uppercase tracking-wider text-slate-100 flex items-center gap-2">
          <GitBranch className="w-4 h-4 text-blue-400" />
          Information Flow Control (IFC) DAG Viewer
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Trace cryptographically opaque data handles (<code className="text-blue-300">data_*</code>),
          ancestor transformations, and classification inheritance across tools.
        </p>
      </div>

      <section className="bg-navy-900 border border-charcoal-700 rounded p-4 space-y-3" aria-label="Persistent causal graph">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-bold text-slate-200">Observed security operations</h2>
          <button className="text-xs text-blue-300 disabled:opacity-50" disabled={graphLoading} onClick={() => void refreshGraph()}>
            {graphLoading ? 'Loading graph...' : 'Refresh graph'}
          </button>
        </div>
        <p className="text-xs text-slate-400">Persisted runtime relationships. A requested destination does not prove transmission. Showing up to 30 of {causal.nodes?.length || 0} retrieved nodes.</p>
        {graphError && <p role="alert" className="text-xs text-red-300">{graphError}</p>}
        {graphNodes.length > 0 ? <div className="overflow-auto">
          <svg viewBox={`0 0 1100 ${graphHeight}`} className="min-w-[800px] w-full" role="img" aria-label="Observed causal relationships">
            <defs><marker id="causal-arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0 L8 4 L0 8" fill="#64748b" /></marker></defs>
            {(causal.edges || []).map((edge, index) => {
              const from = positions.get(edge.from), to = positions.get(edge.to);
              return from && to ? <line key={index} x1={from.x + 90} y1={from.y} x2={to.x - 95} y2={to.y} stroke="#64748b" strokeDasharray={edge.type === 'INFERRED' ? '4 4' : undefined} markerEnd="url(#causal-arrow)"><title>{edge.relation} ({edge.type})</title></line> : null;
            })}
            {graphNodes.map(node => {
              const position = positions.get(node.id)!;
              return <g key={node.id} transform={`translate(${position.x},${position.y})`}>
                <title>{node.label} — {node.metadata?.execution_state || node.type}</title>
                <rect x="-95" y="-21" width="190" height="42" rx="5" fill="#0f172a" stroke={node.metadata?.allowed === false ? '#f87171' : '#60a5fa'} />
                <text y="-3" textAnchor="middle" fill="#94a3b8" fontSize="9">{node.type}</text>
                <text y="11" textAnchor="middle" fill="#e2e8f0" fontSize="10">{node.label.length > 27 ? node.label.slice(0, 24) + '...' : node.label}</text>
              </g>;
            })}
          </svg>
        </div> : !graphLoading && <p className="text-xs text-slate-500">No runtime graph records are available.</p>}
        <div className="flex flex-wrap gap-2">
          {graphNodes.filter(node => node.type === 'DECISION' && node.metadata?.execution_state === 'DENIED').map(node => (
            <button key={node.id} className="text-xs text-red-300 border border-red-900 rounded px-2 py-1"
              onClick={() => void inspectIncident(node.id.slice(4))}>Inspect {node.metadata?.code || 'denial'}</button>
          ))}
        </div>
        {incident && <div className="text-xs text-slate-300 space-y-1" aria-label="Incident reconstruction">
          <p className="font-mono break-all">{incident.operation_id}</p>
          <p>{incident.explanation}</p>
          <p>Requested destination: {incident.requested_destination || 'None recorded'}</p>
          <p>Credential use: {incident.credential_accessed ? 'Confirmed' : 'No confirmed use'} · Transmission: {incident.request_transmitted ? 'Confirmed' : 'No confirmed transmission'}</p>
        </div>}
      </section>

      {/* Handle Search Bar */}
      <form onSubmit={handleLookup} className="flex gap-2 max-w-xl">
        <input
          type="text"
          placeholder="Enter opaque handle, e.g. data_2fa7f2b3cfdae103e8c3783654a0e946"
          value={handleInput}
          onChange={(e) => setHandleInput(e.target.value)}
          className="flex-1 bg-navy-900 border border-charcoal-700 rounded px-3 py-2 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-blue-500"
        />
        <button
          type="submit"
          disabled={loading}
          className="bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white px-4 py-2 rounded text-xs font-medium"
        >
          {loading ? 'Inspecting...' : 'Trace Lineage'}
        </button>
      </form>

      {error && (
        <div className="p-3 bg-red-950/40 border border-red-800/60 text-red-300 text-xs rounded font-mono">
          {error}
        </div>
      )}

      {/* DAG Visualization Container */}
      <div className="bg-navy-900 border border-charcoal-700 rounded p-6 min-h-[300px]">
        {objects.length > 0 ? (
          <div className="space-y-4">
            <div className="text-xs font-bold text-slate-300 uppercase tracking-wider">
              Lineage Graph ({objects.length} node{objects.length > 1 ? 's' : ''})
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {objects.map((obj, idx) => {
                const c = getClassificationLabel(obj.classification);
                return (
                  <div
                    key={obj.id}
                    className="bg-charcoal-900 border border-charcoal-700 rounded p-4 font-mono text-xs space-y-2 relative"
                  >
                    <div className="flex justify-between items-center">
                      <span className="text-[10px] text-slate-500">Node #{idx + 1}</span>
                      <span className={`text-[10px] px-2 py-0.5 rounded border font-bold ${c.bg}`}>
                        {c.name}
                      </span>
                    </div>

                    <div className="text-slate-200 font-bold truncate" title={obj.id}>
                      {obj.id}
                    </div>

                    <div className="text-[11px] text-slate-400 space-y-0.5">
                      <div>Source: <span className="text-blue-300">{obj.source}</span></div>
                      <div>Context: <span className="text-slate-300">{obj.context_id}</span></div>
                      <div>Parents: <span className="text-slate-300">{obj.parents?.length || 0}</span></div>
                      <div className="text-[10px] text-slate-500 truncate">
                        Hash: {obj.content_hash}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        ) : (
          <div className="flex flex-col items-center justify-center h-64 text-slate-500 text-xs space-y-3">
            <Database className="w-10 h-10 text-charcoal-700" />
            <p>Enter an opaque data handle above to trace its ancestor DAG lineage.</p>
            <p className="text-[11px] text-slate-600">
              Handles are issued when calling tools like <code className="text-blue-400">aegis_read_document</code>.
            </p>
          </div>
        )}
      </div>

      {/* Information Flow Security Model Explainer */}
      <div className="bg-charcoal-900 border border-charcoal-700 p-4 rounded text-xs space-y-2">
        <h3 className="font-bold text-slate-200 uppercase tracking-wider text-[11px]">
          AegisMCP IFC Invariants
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-slate-400 text-[11px]">
          <div className="flex items-start gap-2">
            <Shield className="w-3.5 h-3.5 text-blue-400 shrink-0 mt-0.5" />
            <span>
              <strong>Classification Monotonicity:</strong> Combining multiple objects inherits the most restrictive classification (<code className="text-blue-300">max(parents)</code>).
            </span>
          </div>
          <div className="flex items-start gap-2">
            <Shield className="w-3.5 h-3.5 text-red-400 shrink-0 mt-0.5" />
            <span>
              <strong>Sink Confinement:</strong> Exporting confidential or restricted objects to public destinations is blocked before credential retrieval.
            </span>
          </div>
        </div>
      </div>
    </div>
  );
};
