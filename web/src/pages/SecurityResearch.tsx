import React from 'react';
import { FlaskConical } from 'lucide-react';

export const SecurityResearch: React.FC = () => (
  <div className="p-6 space-y-5 max-w-4xl">
    <h1 className="text-sm font-bold uppercase tracking-wider flex items-center gap-2">
      <FlaskConical className="w-4 h-4 text-blue-400" /> Research and Benchmarks
    </h1>
    <div role="status" className="p-4 border border-amber-800 rounded bg-amber-950/30 text-sm text-amber-200">
      No measured research results are loaded in this runtime. Precision, recall, latency and throughput are unavailable here.
    </div>
    <p className="text-sm text-slate-400">
      Reproduce experiments against synthetic fixtures in the source checkout. Results depend on the source revision,
      dataset, host and actual configuration. Component timings do not establish application latency.
    </p>
    <div className="p-4 bg-navy-900 border border-charcoal-700 rounded space-y-3 text-xs">
      <div>Frozen DLP challenge set and architectural comparisons</div>
      <code className="block break-all">go test -count=1 -v ./test/research</code>
      <div>Broker workload matrix with production security controls</div>
      <code className="block break-all">$env:AEGIS_RUN_PERFORMANCE='1'; go test -count=1 -v -run TestProtectedPipelinePerformanceMatrix ./test/benchmarks</code>
      <div>Compiled daemon and official MCP client measurements (from web/)</div>
      <code className="block break-all">node scripts/full-app-performance.mjs</code>
    </div>
    <p className="text-sm text-slate-400">
      Consult docs/RESEARCH_RESULTS.md and docs/BENCHMARK_RESULTS.md for executed results and limitations.
      Native OS network isolation is unavailable. Baseline E has no verified experiment result.
      The bounded authorization model is an abstraction, not verification of the complete implementation.
    </p>
  </div>
);
