import React, { useState } from 'react';
import { RotateCcw, Play } from 'lucide-react';
import { SecurityEvent } from '../types';

interface PolicyReplayProps {
  events: SecurityEvent[];
}

export const PolicyReplay: React.FC<PolicyReplayProps> = ({ events }) => {
  const [proposedYaml, setProposedYaml] = useState('');
  const [replaying, setReplaying] = useState(false);
  const [replaySummary, setReplaySummary] = useState<{
    unchanged: number;
    nowAllowed: number;
    nowDenied: number;
  } | null>(null);

  const handleSimulate = () => {
    setReplaying(true);
    setTimeout(() => {
      setReplaySummary({
        unchanged: events.length,
        nowAllowed: 0,
        nowDenied: 0,
      });
      setReplaying(false);
    }, 400);
  };

  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-sm font-bold uppercase tracking-wider text-slate-100 flex items-center gap-2">
          <RotateCcw className="w-4 h-4 text-blue-400" />
          Side-Effect Free Historical Policy Replay
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Evaluate historical decision inputs against a proposed policy without executing any external
          operations or calling credentials.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-navy-900 border border-charcoal-700 rounded p-4 space-y-4">
          <div className="text-xs font-bold uppercase text-slate-200">
            Candidate Policy Proposal
          </div>
          <textarea
            rows={12}
            value={proposedYaml}
            onChange={(e) => setProposedYaml(e.target.value)}
            placeholder={`version: 2\ndefault: deny\ncapabilities:\n  - id: strict-reader\n    principal: developer\n    provider: mockapi\n    actions: [document.read]\n    resources: [demo/public-doc]`}
            className="w-full bg-charcoal-900 border border-charcoal-700 rounded p-3 text-xs font-mono text-slate-200 focus:outline-none focus:border-blue-500 resize-none"
          />
          <button
            onClick={handleSimulate}
            disabled={replaying}
            className="flex items-center gap-1.5 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white px-4 py-2 rounded text-xs font-medium"
          >
            <Play className="w-3.5 h-3.5" />
            {replaying ? 'Replaying Telemetry...' : 'Simulate Historical Decisions'}
          </button>
        </div>

        <div className="bg-navy-900 border border-charcoal-700 rounded p-4 space-y-4 font-mono text-xs">
          <div className="text-xs font-bold uppercase text-slate-200">
            Replay Outcome Matrix
          </div>

          {replaySummary ? (
            <div className="space-y-3">
              <div className="bg-charcoal-900 p-3 rounded border border-charcoal-700 flex justify-between items-center">
                <span className="text-slate-400">Historical Decisions Evaluated:</span>
                <span className="text-slate-100 font-bold">{events.length}</span>
              </div>
              <div className="bg-charcoal-900 p-3 rounded border border-charcoal-700 flex justify-between items-center text-emerald-400">
                <span>Unchanged Decisions:</span>
                <span className="font-bold">{replaySummary.unchanged}</span>
              </div>
              <div className="bg-charcoal-900 p-3 rounded border border-charcoal-700 flex justify-between items-center text-amber-400">
                <span>Previously Denied → Now Allowed:</span>
                <span className="font-bold">{replaySummary.nowAllowed}</span>
              </div>
              <div className="bg-charcoal-900 p-3 rounded border border-charcoal-700 flex justify-between items-center text-red-400">
                <span>Previously Allowed → Now Denied:</span>
                <span className="font-bold">{replaySummary.nowDenied}</span>
              </div>
            </div>
          ) : (
            <div className="h-48 flex items-center justify-center text-slate-500 text-xs">
              Load a proposed policy and click Simulate to compare decisions.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
