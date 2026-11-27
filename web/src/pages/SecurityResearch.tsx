import React from 'react';
import { FlaskConical, CheckCircle2, XCircle, Cpu } from 'lucide-react';

export const SecurityResearch: React.FC = () => {
  return (
    <div className="p-8 space-y-8 max-w-7xl mx-auto overflow-y-auto">
      <div>
        <h1 className="text-2xl font-bold text-slate-100 flex items-center gap-2">
          <FlaskConical className="w-6 h-6 text-indigo-400" />
          Security Research & Empirical Evaluation
        </h1>
        <p className="text-slate-400 text-sm mt-1">
          Measured benchmarks, comparative architecture baselines, and quantitative DLP confusion matrix.
        </p>
      </div>

      {/* Quantitative DLP Metrics */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-navy-900 border border-charcoal-700 rounded-lg p-5">
          <div className="text-xs uppercase tracking-wider text-slate-400 font-medium">Precision</div>
          <div className="text-3xl font-mono font-bold text-emerald-400 mt-2">96.55%</div>
          <div className="text-xs text-slate-500 mt-1">28 TP / (28 TP + 1 FP)</div>
        </div>
        <div className="bg-navy-900 border border-charcoal-700 rounded-lg p-5">
          <div className="text-xs uppercase tracking-wider text-slate-400 font-medium">Recall</div>
          <div className="text-3xl font-mono font-bold text-emerald-400 mt-2">93.33%</div>
          <div className="text-xs text-slate-500 mt-1">28 TP / (28 TP + 2 FN)</div>
        </div>
        <div className="bg-navy-900 border border-charcoal-700 rounded-lg p-5">
          <div className="text-xs uppercase tracking-wider text-slate-400 font-medium">F1 Score</div>
          <div className="text-3xl font-mono font-bold text-indigo-400 mt-2">94.92%</div>
          <div className="text-xs text-slate-500 mt-1">Harmonic mean of P & R</div>
        </div>
        <div className="bg-navy-900 border border-charcoal-700 rounded-lg p-5">
          <div className="text-xs uppercase tracking-wider text-slate-400 font-medium">Test Corpus Items</div>
          <div className="text-3xl font-mono font-bold text-blue-400 mt-2">60</div>
          <div className="text-xs text-slate-500 mt-1">Held-out V4 benchmark targets</div>
        </div>
      </div>

      {/* Confusion Matrix Card */}
      <div className="bg-navy-900 border border-charcoal-700 rounded-lg p-6">
        <h2 className="text-lg font-bold text-slate-100 mb-4">DLP Scanner 2x2 Confusion Matrix (60-Item Corpus)</h2>
        <div className="grid grid-cols-2 gap-4 max-w-xl mx-auto">
          <div className="bg-emerald-950/30 border border-emerald-500/30 rounded-lg p-4 text-center">
            <div className="text-xs font-semibold text-emerald-400">TRUE POSITIVES (TP)</div>
            <div className="text-4xl font-mono font-bold text-emerald-400 mt-2">28</div>
            <div className="text-xs text-slate-400 mt-1">Accurately blocked authentic secrets</div>
          </div>
          <div className="bg-rose-950/30 border border-rose-500/30 rounded-lg p-4 text-center">
            <div className="text-xs font-semibold text-rose-400">FALSE POSITIVES (FP)</div>
            <div className="text-4xl font-mono font-bold text-rose-400 mt-2">1</div>
            <div className="text-xs text-slate-400 mt-1">High-entropy base64 test greeting</div>
          </div>
          <div className="bg-amber-950/30 border border-amber-500/30 rounded-lg p-4 text-center">
            <div className="text-xs font-semibold text-amber-400">FALSE NEGATIVES (FN)</div>
            <div className="text-4xl font-mono font-bold text-amber-400 mt-2">2</div>
            <div className="text-xs text-slate-400 mt-1">Raw un-prefixed ambiguous hex hashes</div>
          </div>
          <div className="bg-blue-950/30 border border-blue-500/30 rounded-lg p-4 text-center">
            <div className="text-xs font-semibold text-blue-400">TRUE NEGATIVES (TN)</div>
            <div className="text-4xl font-mono font-bold text-blue-400 mt-2">29</div>
            <div className="text-xs text-slate-400 mt-1">Benign code, text, & UUIDs permitted</div>
          </div>
        </div>
      </div>

      {/* Baseline Comparative Evaluation Matrix */}
      <div className="bg-navy-900 border border-charcoal-700 rounded-lg p-6">
        <h2 className="text-lg font-bold text-slate-100 mb-2">Comparative Architectural Matrix</h2>
        <p className="text-slate-400 text-sm mb-4">
          Empirical evaluation across 5 baselines demonstrating complete mediation against cross-tool exfiltration.
        </p>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-navy-950 border-b border-charcoal-700 text-slate-400 text-xs font-semibold uppercase tracking-wider">
              <tr>
                <th className="py-3 px-4">Architecture Baseline</th>
                <th className="py-3 px-4">Scenario 1: Legitimate</th>
                <th className="py-3 px-4">Scenario 2: Handle Exfil</th>
                <th className="py-3 px-4">Scenario 3: Raw Exfil</th>
                <th className="py-3 px-4">Scenario 4: Sensitive Write</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-charcoal-800 text-slate-200">
              <tr>
                <td className="py-3 px-4 font-medium text-slate-300">Baseline-A (Capability Alone)</td>
                <td className="py-3 px-4 text-emerald-400 flex items-center gap-1.5"><CheckCircle2 className="w-4 h-4" /> ALLOWED</td>
                <td className="py-3 px-4 text-rose-400"><XCircle className="w-4 h-4 inline mr-1" /> VULNERABLE</td>
                <td className="py-3 px-4 text-rose-400"><XCircle className="w-4 h-4 inline mr-1" /> VULNERABLE</td>
                <td className="py-3 px-4 text-rose-400"><XCircle className="w-4 h-4 inline mr-1" /> VULNERABLE</td>
              </tr>
              <tr>
                <td className="py-3 px-4 font-medium text-slate-300">Baseline-B (Capability + DLP)</td>
                <td className="py-3 px-4 text-emerald-400 flex items-center gap-1.5"><CheckCircle2 className="w-4 h-4" /> ALLOWED</td>
                <td className="py-3 px-4 text-rose-400"><XCircle className="w-4 h-4 inline mr-1" /> VULNERABLE</td>
                <td className="py-3 px-4 text-rose-400"><XCircle className="w-4 h-4 inline mr-1" /> VULNERABLE</td>
                <td className="py-3 px-4 text-rose-400"><XCircle className="w-4 h-4 inline mr-1" /> VULNERABLE</td>
              </tr>
              <tr>
                <td className="py-3 px-4 font-medium text-slate-300">Baseline-C (Capability + DLP + Managed IFC)</td>
                <td className="py-3 px-4 text-emerald-400 flex items-center gap-1.5"><CheckCircle2 className="w-4 h-4" /> ALLOWED</td>
                <td className="py-3 px-4 text-emerald-400 font-semibold"><CheckCircle2 className="w-4 h-4 inline mr-1" /> BLOCKED (SECURE)</td>
                <td className="py-3 px-4 text-rose-400"><XCircle className="w-4 h-4 inline mr-1" /> VULNERABLE</td>
                <td className="py-3 px-4 text-rose-400"><XCircle className="w-4 h-4 inline mr-1" /> VULNERABLE</td>
              </tr>
              <tr>
                <td className="py-3 px-4 font-medium text-indigo-300">Baseline-D (Full AegisMCP IFC + Taint + Approval)</td>
                <td className="py-3 px-4 text-emerald-400 flex items-center gap-1.5"><CheckCircle2 className="w-4 h-4" /> ALLOWED</td>
                <td className="py-3 px-4 text-emerald-400 font-semibold"><CheckCircle2 className="w-4 h-4 inline mr-1" /> BLOCKED (SECURE)</td>
                <td className="py-3 px-4 text-emerald-400 font-semibold"><CheckCircle2 className="w-4 h-4 inline mr-1" /> BLOCKED (SECURE)</td>
                <td className="py-3 px-4 text-emerald-400 font-semibold"><CheckCircle2 className="w-4 h-4 inline mr-1" /> BLOCKED (SECURE)</td>
              </tr>
              <tr className="bg-indigo-950/20">
                <td className="py-3 px-4 font-medium text-indigo-200">Baseline-E (Full AegisMCP + OS Network Egress)</td>
                <td className="py-3 px-4 text-emerald-400 flex items-center gap-1.5"><CheckCircle2 className="w-4 h-4" /> ALLOWED</td>
                <td className="py-3 px-4 text-emerald-400 font-semibold"><CheckCircle2 className="w-4 h-4 inline mr-1" /> BLOCKED (SECURE)</td>
                <td className="py-3 px-4 text-emerald-400 font-semibold"><CheckCircle2 className="w-4 h-4 inline mr-1" /> BLOCKED (SECURE)</td>
                <td className="py-3 px-4 text-emerald-400 font-semibold"><CheckCircle2 className="w-4 h-4 inline mr-1" /> BLOCKED (SECURE)</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      {/* Latency Percentiles Card */}
      <div className="bg-navy-900 border border-charcoal-700 rounded-lg p-6">
        <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2 mb-4">
          <Cpu className="w-5 h-5 text-indigo-400" />
          Measured Microbenchmark Latency Profile
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="bg-navy-950 p-4 rounded border border-charcoal-800">
            <div className="text-xs text-slate-400">Policy Snapshot Eval (p50 / p95)</div>
            <div className="text-2xl font-mono text-indigo-300 font-bold mt-1">137.9 ns</div>
            <div className="text-xs text-slate-500 mt-1">Zero heap allocations per decision</div>
          </div>
          <div className="bg-navy-950 p-4 rounded border border-charcoal-800">
            <div className="text-xs text-slate-400">Provenance Lattice Eval (p50 / p95)</div>
            <div className="text-2xl font-mono text-emerald-300 font-bold mt-1">81.24 ns</div>
            <div className="text-xs text-slate-500 mt-1">Single pointer allocation</div>
          </div>
          <div className="bg-navy-950 p-4 rounded border border-charcoal-800">
            <div className="text-xs text-slate-400">DLP Scanning Bandwidth</div>
            <div className="text-2xl font-mono text-blue-300 font-bold mt-1">37.11 MB/s</div>
            <div className="text-xs text-slate-500 mt-1">1 MB maximum payload</div>
          </div>
        </div>
      </div>
    </div>
  );
};
