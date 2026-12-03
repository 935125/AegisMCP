import React, { useState, useEffect } from 'react';
import { Sidebar, PageId } from './components/Sidebar';
import { Header } from './components/Header';
import { Overview } from './pages/Overview';
import { LiveEvents } from './pages/LiveEvents';
import { FlowGraph } from './pages/FlowGraph';
import { PolicyManager } from './pages/PolicyManager';
import { ApprovalCenter } from './pages/ApprovalCenter';
import { VaultView } from './pages/VaultView';
import { WorkerManagement } from './pages/WorkerManagement';
import { PolicyReplay } from './pages/PolicyReplay';
import { SecurityResearch } from './pages/SecurityResearch';
import { Settings } from './pages/Settings';
import { NetworkInspector } from './pages/NetworkInspector';
import { SecurityCoverage } from './pages/SecurityCoverage';
import { api } from './services/api';
import { SecurityStatus, SecurityEvent, ApprovalChallenge } from './types';

export const App: React.FC = () => {
  const [currentPage, setCurrentPage] = useState<PageId>('overview');
  const [status, setStatus] = useState<SecurityStatus | null>(null);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [approvals, setApprovals] = useState<ApprovalChallenge[]>([]);
  const [connectionError, setConnectionError] = useState('');

  const loadData = async () => {
    try {
      const s = await api.getStatus();
      setStatus(s);
      setConnectionError('');
    } catch (err) {
      setStatus(null);
      setConnectionError(err instanceof Error ? err.message : 'Backend unavailable');
    }

    try {
      const ev = await api.getEvents();
      setEvents(ev.events || []);
    } catch (err) {
      setEvents([]);
      setConnectionError(err instanceof Error ? err.message : 'Audit events unavailable');
    }

    try {
      const ap = await api.getApprovals();
      setApprovals(ap.approvals || []);
    } catch (err) {
      setApprovals([]);
      setConnectionError(err instanceof Error ? err.message : 'Approvals unavailable');
    }
  };

  useEffect(() => {
    loadData();
    const interval = setInterval(loadData, 5000);
    return () => clearInterval(interval);
  }, []);

  const pendingApprovalsCount = approvals.filter((a) => a.status === 'pending').length;

  return (
    <div className="flex h-screen overflow-hidden bg-navy-950 text-slate-100">
      <Sidebar
        currentPage={currentPage}
        onSelectPage={setCurrentPage}
        pendingApprovalsCount={pendingApprovalsCount}
        version={status?.version}
      />

      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        <Header status={status} onRefresh={loadData} />

        <main className="flex-1 overflow-y-auto">
          {connectionError && <div role="alert" className="p-3 bg-red-950 text-red-300 text-xs">{connectionError}</div>}
          {status?.synthetic_demo && <div className="p-2 bg-amber-950 text-amber-300 text-xs">SYNTHETIC DEMONSTRATION — mock provider operations and test credentials</div>}
          {currentPage === 'overview' && (
            <Overview
              status={status}
              events={events}
              approvals={approvals}
              onSelectEvent={() => setCurrentPage('events')}
              onNavigateToApprovals={() => setCurrentPage('approvals')}
            />
          )}
          {currentPage === 'events' && <LiveEvents events={events} />}
          {currentPage === 'network' && <NetworkInspector />}
          {currentPage === 'coverage' && <SecurityCoverage status={status} />}
          {currentPage === 'flow' && <FlowGraph />}
          {currentPage === 'policies' && <PolicyManager />}
          {currentPage === 'approvals' && (
            <ApprovalCenter approvals={approvals} onRefresh={loadData} />
          )}
          {currentPage === 'vault' && <VaultView />}
          {currentPage === 'workers' && <WorkerManagement status={status} />}
          {currentPage === 'replay' && <PolicyReplay />}
          {currentPage === 'research' && <SecurityResearch />}
          {currentPage === 'settings' && <Settings status={status} />}
        </main>
      </div>
    </div>
  );
};
