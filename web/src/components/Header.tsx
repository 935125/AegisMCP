import React, { useState } from 'react';
import { Key, Shield, AlertTriangle } from 'lucide-react';
import { SecurityStatus } from '../types';
import { getManagementToken, setManagementToken } from '../services/api';

interface HeaderProps {
  status: SecurityStatus | null;
  onRefresh: () => void;
}

export const Header: React.FC<HeaderProps> = ({ status, onRefresh }) => {
  const [tokenInput, setTokenInput] = useState(getManagementToken());
  const [isEditingToken, setIsEditingToken] = useState(false);

  const handleSaveToken = () => {
    setManagementToken(tokenInput.trim());
    setIsEditingToken(false);
    onRefresh();
  };

  const modeColor =
    status?.mode === 'enforce'
      ? 'bg-purple-900/40 text-purple-300 border-purple-700/60'
      : status?.mode === 'broker'
      ? 'bg-emerald-900/40 text-emerald-300 border-emerald-700/60'
      : 'bg-blue-900/40 text-blue-300 border-blue-700/60';

  return (
    <header className="h-14 bg-navy-900 border-b border-charcoal-700 px-6 flex items-center justify-between">
      <div className="flex items-center gap-4">
        <div className="flex items-center gap-2">
          <Shield className="w-4 h-4 text-blue-400" />
          <span className="text-xs uppercase font-mono tracking-wider text-slate-400">Execution Mode:</span>
          <span className={`text-xs px-2.5 py-0.5 rounded border font-mono font-bold uppercase ${modeColor}`}>
            {status ? status.mode : 'CONNECTING...'}
          </span>
        </div>

        {status && !status.enforce_ready && (
          <div className="hidden md:flex items-center gap-1.5 text-xs text-amber-300 bg-amber-950/40 border border-amber-800/60 px-2 py-0.5 rounded">
            <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            <span>Enforce Mode Isolation Unavailable (Docker Missing — Fail-Closed)</span>
          </div>
        )}
      </div>

      <div className="flex items-center gap-3">
        {isEditingToken ? (
          <div className="flex items-center gap-1.5">
            <input
              type="password"
              placeholder="Management Token..."
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              className="bg-charcoal-900 border border-charcoal-600 rounded px-2.5 py-1 text-xs font-mono text-slate-200 focus:outline-none focus:border-blue-500 w-48"
            />
            <button
              onClick={handleSaveToken}
              className="bg-blue-600 hover:bg-blue-500 text-white px-2.5 py-1 rounded text-xs font-medium"
            >
              Save
            </button>
            <button
              onClick={() => setIsEditingToken(false)}
              className="bg-charcoal-700 hover:bg-charcoal-600 text-slate-300 px-2 py-1 rounded text-xs font-medium"
            >
              Cancel
            </button>
          </div>
        ) : (
          <button
            onClick={() => setIsEditingToken(true)}
            className="flex items-center gap-1.5 text-xs text-slate-300 hover:text-white bg-charcoal-800 hover:bg-charcoal-700 px-2.5 py-1 rounded border border-charcoal-600"
            title="Configure Management API Bearer Token"
          >
            <Key className="w-3.5 h-3.5 text-amber-400" />
            <span className="font-mono">
              {getManagementToken() ? 'Token: Configured' : 'Set Token'}
            </span>
          </button>
        )}

        <button
          onClick={onRefresh}
          className="text-xs font-medium bg-charcoal-800 hover:bg-charcoal-700 text-slate-300 px-2.5 py-1 rounded border border-charcoal-600"
        >
          Refresh
        </button>
      </div>
    </header>
  );
};
