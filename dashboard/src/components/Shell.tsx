import type { ReactNode } from 'react';
import type { NavView } from '../state/router';
import type { SseStatusSnapshot } from '../state/sse';
import type { SessionInfo, StatusResponse } from '../types/api';

interface ShellProps {
  activeView: NavView;
  onNavigate: (view: NavView) => void;
  session: SessionInfo;
  status: StatusResponse | null;
  sseStatus: SseStatusSnapshot;
  activeAlertCount: number;
  pendingApprovalCount?: number;
  onSignOut: () => void;
  children: ReactNode;
}

interface NavItem {
  id: NavView;
  label: string;
  description: string;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'fleet', label: 'Live Fleet', description: 'Host & Sandboxes' },
  { id: 'runs', label: 'Flow Runs', description: 'DAG, Consults & Artifacts' },
  { id: 'logs', label: 'Live Logs', description: 'Port 5004 Stream Viewer' },
  { id: 'approvals', label: 'Approvals', description: 'Action Sign-Off Inbox' },
  { id: 'audit', label: 'Audit & DLQ', description: 'Egress, Alerts & Replay' },
  { id: 'metrics', label: 'Metrics', description: '1m / 1h Quantile Rollups' },
];

export function Shell({
  activeView,
  onNavigate,
  session,
  status,
  sseStatus,
  activeAlertCount,
  pendingApprovalCount = 0,
  onSignOut,
  children,
}: ShellProps) {
  const sseColor =
    sseStatus.state === 'connected'
      ? 'text-[#34d399]'
      : sseStatus.state === 'reconnecting' || sseStatus.state === 'connecting'
        ? 'text-[#f59e0b]'
        : 'text-[#8ea0b5]';

  return (
    <div className="flex min-h-screen flex-col bg-[#0c1117] text-[#e6edf5]">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-[#243041] bg-[#131a24] px-4 py-2.5">
        <div className="flex items-center gap-3">
          <div className="flex h-7 w-7 items-center justify-center border border-[#38bdf8]/40 bg-[#0c1117] font-mono text-xs font-bold text-[#38bdf8]">
            MA
          </div>
          <div className="flex items-baseline gap-2.5">
            <span className="text-sm font-semibold tracking-tight text-[#e6edf5]">
              Micro Agents
            </span>
            {status && (
              <span className="font-mono text-xs text-[#8ea0b5]">
                backend={status.backend}
              </span>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs">
          <div
            className="flex items-center gap-2 border border-[#243041] bg-[#0c1117] px-2.5 py-1 font-mono"
            data-testid="sse-status"
          >
            <span className={`h-2 w-2 rounded-full bg-current ${sseColor}`} aria-hidden="true" />
            <span className={sseColor}>SSE {sseStatus.state}</span>
            {sseStatus.lastEventId !== null && (
              <span className="tabular-nums text-[#8ea0b5]">#{sseStatus.lastEventId}</span>
            )}
          </div>

          <div className="font-mono text-[#8ea0b5]" data-testid="session-identity">
            {session.subject}{' '}
            <span className="text-[#38bdf8]">({session.role})</span>
          </div>

          <button
            type="button"
            onClick={onSignOut}
            className="cursor-pointer border border-[#243041] bg-[#192230] px-2.5 py-1 text-xs font-medium text-[#e6edf5] hover:border-[#f87171]/60 hover:text-[#f87171]"
          >
            Sign out
          </button>
        </div>
      </header>

      <div className="flex flex-1 flex-col md:flex-row">
        <nav
          aria-label="Dashboard navigation"
          className="flex shrink-0 flex-row overflow-x-auto border-b border-[#243041] bg-[#131a24] md:w-56 md:flex-col md:border-r md:border-b-0"
        >
          <div className="flex flex-row gap-1 p-2 md:flex-col">
            {NAV_ITEMS.map((item) => {
              const isActive = activeView === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={isActive ? 'page' : undefined}
                  onClick={() => onNavigate(item.id)}
                  className={`flex shrink-0 cursor-pointer flex-col items-start border px-3 py-2 text-left transition-colors ${
                    isActive
                      ? 'border-[#38bdf8]/60 bg-[#192230] text-[#e6edf5]'
                      : 'border-transparent text-[#8ea0b5] hover:border-[#243041] hover:bg-[#192230]/50 hover:text-[#e6edf5]'
                  }`}
                >
                  <div className="flex w-full items-center justify-between gap-2">
                    <span className="text-sm font-medium">{item.label}</span>
                    {item.id === 'approvals' && pendingApprovalCount > 0 && (
                      <span
                        data-testid="nav-approvals-badge"
                        className="tabular-nums rounded bg-[#f59e0b]/20 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-[#f59e0b]"
                      >
                        {pendingApprovalCount}
                      </span>
                    )}
                    {(item.id === 'fleet' || item.id === 'audit') && activeAlertCount > 0 && (
                      <span className="tabular-nums rounded bg-[#f87171]/20 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-[#f87171]">
                        {activeAlertCount}
                      </span>
                    )}
                  </div>
                  <span className="hidden text-xs text-[#6f8299] md:block">{item.description}</span>
                </button>
              );
            })}
          </div>
        </nav>

        <main className="min-w-0 flex-1 overflow-auto p-4 md:p-6">{children}</main>
      </div>
    </div>
  );
}
