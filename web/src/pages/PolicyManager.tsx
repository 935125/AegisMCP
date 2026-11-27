import React, { useState, useEffect } from 'react';
import { FileCode2, CheckCircle, AlertTriangle, RefreshCw } from 'lucide-react';
import { api } from '../services/api';
import { PolicyData } from '../types';

export const PolicyManager: React.FC = () => {
  const [policyData, setPolicyData] = useState<PolicyData | null>(null);
  const [yamlText, setYamlText] = useState('');
  const [validationResult, setValidationResult] = useState<{ valid: boolean; error?: string } | null>(null);
  const [loading, setLoading] = useState(false);

  const fetchPolicy = async () => {
    setLoading(true);
    try {
      const data = await api.getPolicies();
      setPolicyData(data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchPolicy();
  }, []);

  const handleValidate = async () => {
    if (!yamlText.trim()) return;
    try {
      const res = await api.validatePolicy(yamlText);
      setValidationResult(res);
    } catch (err: any) {
      setValidationResult({ valid: false, error: err.message });
    }
  };

  return (
    <div className="p-6 space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-sm font-bold uppercase tracking-wider text-slate-100 flex items-center gap-2">
            <FileCode2 className="w-4 h-4 text-blue-400" />
            Capability Policy Manager
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Deterministic, default-deny YAML policy defining principal capabilities, explicit denies, and flow rules.
          </p>
        </div>
        <button
          onClick={fetchPolicy}
          className="flex items-center gap-1.5 text-xs bg-charcoal-800 hover:bg-charcoal-700 text-slate-300 px-3 py-1.5 rounded border border-charcoal-600"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Reload Active Policy
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Active Rules View */}
        <div className="bg-navy-900 border border-charcoal-700 rounded p-4 space-y-4">
          <div className="flex justify-between items-center border-b border-charcoal-700 pb-2">
            <h2 className="text-xs font-bold uppercase text-slate-200">
              Active Policy (v{policyData?.version || 1})
            </h2>
            <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950 px-2 py-0.5 rounded border border-emerald-800">
              DEFAULT: DENY
            </span>
          </div>

          <div className="space-y-3 max-h-[500px] overflow-y-auto pr-2">
            {policyData?.caps?.map((cap) => (
              <div key={cap.id} className="bg-charcoal-900 border border-charcoal-700 rounded p-3 font-mono text-xs space-y-1.5">
                <div className="flex justify-between items-center">
                  <span className="font-bold text-blue-400">{cap.id}</span>
                  {cap.requires_approval && (
                    <span className="text-[10px] bg-amber-950 text-amber-400 border border-amber-800 px-1.5 py-0.2 rounded font-sans">
                      Requires Approval
                    </span>
                  )}
                </div>
                <div className="text-[11px] text-slate-400 grid grid-cols-2 gap-1">
                  <div>Principal: <span className="text-slate-200">{cap.principal}</span></div>
                  <div>Provider: <span className="text-slate-200">{cap.provider}</span></div>
                </div>
                <div className="text-[11px]">
                  <span className="text-slate-500">Actions:</span>{' '}
                  <span className="text-slate-300">{cap.actions?.join(', ')}</span>
                </div>
                <div className="text-[11px]">
                  <span className="text-slate-500">Resources:</span>{' '}
                  <span className="text-slate-300">{cap.resources?.join(', ')}</span>
                </div>
              </div>
            ))}

            {(!policyData || policyData.caps?.length === 0) && (
              <div className="text-slate-500 text-xs py-8 text-center">
                No active capabilities loaded.
              </div>
            )}
          </div>
        </div>

        {/* Policy Syntax Validator */}
        <div className="bg-navy-900 border border-charcoal-700 rounded p-4 space-y-4">
          <div className="border-b border-charcoal-700 pb-2">
            <h2 className="text-xs font-bold uppercase text-slate-200">
              Proposed Policy Simulator & Validator
            </h2>
            <p className="text-[11px] text-slate-400">
              Validate YAML schema before proposing human-authorized activation.
            </p>
          </div>

          <textarea
            rows={14}
            value={yamlText}
            onChange={(e) => setYamlText(e.target.value)}
            placeholder={`version: 1\ndefault: deny\ncapabilities:\n  - id: custom-reader\n    principal: developer\n    provider: mockapi\n    actions:\n      - document.read\n    resources:\n      - demo/*`}
            className="w-full bg-charcoal-900 border border-charcoal-700 rounded p-3 text-xs font-mono text-slate-200 placeholder-slate-600 focus:outline-none focus:border-blue-500 resize-none"
          />

          <div className="flex items-center justify-between">
            <button
              onClick={handleValidate}
              className="bg-blue-600 hover:bg-blue-500 text-white px-4 py-1.5 rounded text-xs font-medium"
            >
              Validate Syntax
            </button>

            {validationResult && (
              <div className="flex items-center gap-1.5 text-xs font-mono">
                {validationResult.valid ? (
                  <span className="text-emerald-400 flex items-center gap-1">
                    <CheckCircle className="w-3.5 h-3.5" /> Schema Valid
                  </span>
                ) : (
                  <span className="text-red-400 flex items-center gap-1">
                    <AlertTriangle className="w-3.5 h-3.5" /> {validationResult.error}
                  </span>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
