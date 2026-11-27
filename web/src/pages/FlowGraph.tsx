import React, { useState } from 'react';
import { GitBranch, Shield, Database } from 'lucide-react';
import { api } from '../services/api';
import { ProvenanceObject } from '../types';

export const FlowGraph: React.FC = () => {
  const [handleInput, setHandleInput] = useState('');
  const [objects, setObjects] = useState<ProvenanceObject[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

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
