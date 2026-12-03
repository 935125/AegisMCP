import React from 'react';
import {
  ShieldAlert,
  Activity,
  GitBranch,
  FileCode2,
  CheckCircle2,
  KeyRound,
  Boxes,
  RotateCcw,
  Sliders,
  FlaskConical,
} from 'lucide-react';

export type PageId =
  | 'overview'
  | 'events'
  | 'network'
  | 'coverage'
  | 'flow'
  | 'policies'
  | 'approvals'
  | 'vault'
  | 'workers'
  | 'replay'
  | 'research'
  | 'settings';

interface SidebarProps {
  currentPage: PageId;
  onSelectPage: (page: PageId) => void;
  pendingApprovalsCount: number;
  version?: string;
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentPage,
  onSelectPage,
  pendingApprovalsCount,
  version,
}) => {
  const items: { id: PageId; label: string; icon: React.ReactNode; badge?: number }[] = [
    { id: 'overview', label: 'Overview', icon: <Activity className="w-4 h-4" /> },
    { id: 'events', label: 'Live Events', icon: <ShieldAlert className="w-4 h-4" /> },
    { id: 'network', label: 'Network Inspector', icon: <Activity className="w-4 h-4" /> },
    { id: 'coverage', label: 'Security Coverage', icon: <ShieldAlert className="w-4 h-4" /> },
    { id: 'flow', label: 'Info Flow Graph', icon: <GitBranch className="w-4 h-4" /> },
    { id: 'policies', label: 'Capability Policies', icon: <FileCode2 className="w-4 h-4" /> },
    {
      id: 'approvals',
      label: 'Approval Center',
      icon: <CheckCircle2 className="w-4 h-4" />,
      badge: pendingApprovalsCount > 0 ? pendingApprovalsCount : undefined,
    },
    { id: 'vault', label: 'Credential Vault', icon: <KeyRound className="w-4 h-4" /> },
    { id: 'workers', label: 'Worker Isolation', icon: <Boxes className="w-4 h-4" /> },
    { id: 'replay', label: 'Policy Replay', icon: <RotateCcw className="w-4 h-4" /> },
    { id: 'research', label: 'Security Research', icon: <FlaskConical className="w-4 h-4" /> },
    { id: 'settings', label: 'Diagnostics & Settings', icon: <Sliders className="w-4 h-4" /> },
  ];

  return (
    <aside className="w-64 bg-navy-900 border-r border-charcoal-700 flex flex-col h-screen select-none">
      <div className="p-4 border-b border-charcoal-700 flex items-center gap-3">
        <div className="w-8 h-8 rounded bg-blue-600/20 border border-blue-500/40 flex items-center justify-center font-mono font-bold text-blue-400">
          Æ
        </div>
        <div>
          <div className="font-bold text-sm tracking-wider text-slate-100 flex items-center gap-1.5">
            AEGISMCP
            <span className="text-[10px] px-1.5 py-0.2 bg-blue-900/60 text-blue-300 border border-blue-700/50 rounded">
              {version || 'Unavailable'}
            </span>
          </div>
          <div className="text-[11px] text-slate-400 font-mono">Security Runtime</div>
        </div>
      </div>

      <nav className="flex-1 overflow-y-auto p-2 space-y-1">
        {items.map((item) => {
          const isActive = currentPage === item.id;
          return (
            <button
              key={item.id}
              onClick={() => onSelectPage(item.id)}
              className={`w-full flex items-center justify-between px-3 py-2 rounded text-xs font-medium transition-colors ${
                isActive
                  ? 'bg-blue-600 text-white shadow-sm'
                  : 'text-slate-300 hover:bg-charcoal-800 hover:text-slate-100'
              }`}
            >
              <div className="flex items-center gap-2.5">
                <span className={isActive ? 'text-white' : 'text-slate-400'}>{item.icon}</span>
                <span>{item.label}</span>
              </div>
              {item.badge !== undefined && (
                <span className="bg-amber-500 text-charcoal-900 text-[10px] font-bold px-1.5 py-0.5 rounded-full">
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="p-3 border-t border-charcoal-700 text-[11px] text-slate-400 font-mono space-y-1">
        <div className="flex justify-between items-center">
          <span>Boundary:</span>
          <span className="text-emerald-400 font-medium">Gateway Mediated</span>
        </div>
        <div className="flex justify-between items-center">
          <span>Default:</span>
          <span className="text-red-400 font-medium">Fail-Closed</span>
        </div>
      </div>
    </aside>
  );
};
