import React, { useState } from 'react';
import { CheckCircle2, XCircle, Clock } from 'lucide-react';
import { ApprovalChallenge } from '../types';
import { api } from '../services/api';

interface ApprovalCenterProps {
  approvals: ApprovalChallenge[];
  onRefresh: () => void;
}

export const ApprovalCenter: React.FC<ApprovalCenterProps> = ({ approvals, onRefresh }) => {
  const [actionLoading, setActionLoading] = useState<string | null>(null);
  const [actionResult, setActionResult] = useState<{ id: string; msg: string; err?: boolean } | null>(null);

  const handleApprove = async (id: string) => {
    setActionLoading(id);
    setActionResult(null);
    try {
      await api.approveChallenge(id);
      setActionResult({ id, msg: 'Challenge approved successfully. Ready for one-time execution consumption.' });
      onRefresh();
    } catch (err: any) {
      setActionResult({ id, msg: err.message, err: true });
    } finally {
      setActionLoading(null);
    }
  };

  const handleDeny = async (id: string) => {
    setActionLoading(id);
    setActionResult(null);
    try {
      await api.denyChallenge(id);
      setActionResult({ id, msg: 'Challenge denied.' });
      onRefresh();
    } catch (err: any) {
      setActionResult({ id, msg: err.message, err: true });
    } finally {
      setActionLoading(null);
    }
  };

  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-sm font-bold uppercase tracking-wider text-slate-100 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-amber-400" />
          Request-Bound Human Approval Center
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Cryptographically bound challenges (SHA-256) requiring out-of-band human confirmation.
          AI agents cannot self-approve.
        </p>
      </div>

      {actionResult && (
        <div
          className={`p-3 rounded text-xs font-mono border ${
            actionResult.err
              ? 'bg-red-950/40 border-red-800 text-red-300'
              : 'bg-emerald-950/40 border-emerald-800 text-emerald-300'
          }`}
        >
          {actionResult.msg}
        </div>
      )}

      <div className="space-y-4">
        {approvals.map((apr) => {
          const isPending = apr.status === 'pending';
          const isConsumed = apr.status === 'consumed';
          const isApproved = apr.status === 'approved';

          return (
            <div
              key={apr.id}
              className={`bg-navy-900 border rounded p-5 space-y-4 font-mono text-xs ${
                isPending ? 'border-amber-600/60 shadow-sm' : 'border-charcoal-700 opacity-80'
              }`}
            >
              <div className="flex flex-col md:flex-row justify-between md:items-center gap-2 border-b border-charcoal-800 pb-3">
                <div className="flex items-center gap-2.5">
                  <span className="font-bold text-slate-100 text-sm">{apr.id}</span>
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                      isPending
                        ? 'bg-amber-950 text-amber-400 border border-amber-800'
                        : isConsumed
                        ? 'bg-blue-950 text-blue-400 border border-blue-800'
                        : isApproved
                        ? 'bg-emerald-950 text-emerald-400 border border-emerald-800'
                        : 'bg-red-950 text-red-400 border border-red-800'
                    }`}
                  >
                    {apr.status}
                  </span>
                </div>

                <div className="flex items-center gap-3 text-slate-400 text-[11px]">
                  <Clock className="w-3.5 h-3.5 text-slate-500" />
                  <span>Expires: {new Date(apr.expires_at).toLocaleTimeString()}</span>
                </div>
              </div>

              {/* Binding Information Grid */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-slate-400 text-[11px]">
                <div>Principal: <span className="text-slate-200">{apr.principal}</span></div>
                <div>Tool: <span className="text-blue-300">{apr.tool}</span></div>
                <div>Provider: <span className="text-slate-200">{apr.provider}</span></div>
                <div>Action: <span className="text-amber-300 font-bold">{apr.action}</span></div>
                <div className="col-span-2">Resource: <span className="text-slate-200">{apr.resource}</span></div>
                <div>Policy Version: <span className="text-slate-200">v{apr.policy_version}</span></div>
                <div>Credential: <span className="text-slate-200">{apr.credential_alias || 'None'}{apr.credential_version ? ` (version ${apr.credential_version})` : ''}</span></div>
                <div>Nonce: <span className="text-slate-500">{apr.nonce?.slice(0, 10)}...</span></div>
              </div>

              {/* Canonical Arguments */}
              {apr.canon_args && (
                <div className="space-y-1">
                  <div className="text-[10px] uppercase text-slate-500 font-bold">
                    Canonical Verified Arguments:
                  </div>
                  <pre className="bg-charcoal-900 p-2.5 rounded border border-charcoal-700 text-slate-300 text-[11px] overflow-x-auto">
                    {apr.canon_args}
                  </pre>
                </div>
              )}

              {/* Action Buttons */}
              {isPending && (
                <div className="flex items-center gap-3 pt-2">
                  <button
                    disabled={actionLoading === apr.id}
                    onClick={() => handleApprove(apr.id)}
                    className="flex items-center gap-1.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white px-4 py-2 rounded text-xs font-medium font-sans"
                  >
                    <CheckCircle2 className="w-4 h-4" />
                    Approve Operation
                  </button>
                  <button
                    disabled={actionLoading === apr.id}
                    onClick={() => handleDeny(apr.id)}
                    className="flex items-center gap-1.5 bg-charcoal-800 hover:bg-charcoal-700 disabled:opacity-50 text-red-400 px-4 py-2 rounded text-xs font-medium font-sans border border-charcoal-600"
                  >
                    <XCircle className="w-4 h-4" />
                    Deny
                  </button>
                </div>
              )}
            </div>
          );
        })}

        {approvals.length === 0 && (
          <div className="bg-navy-900 border border-charcoal-700 rounded p-12 text-center text-slate-500 text-xs">
            No approval challenges pending or recorded.
          </div>
        )}
      </div>
    </div>
  );
};
