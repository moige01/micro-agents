import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, ApiClientError } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type { ActionRecord, ActionStatus } from '../types/api';
import { formatTimestamp } from '../utils/format';

export type ActionFilterTab = 'waiting_approval' | 'all' | 'rejected' | 'timed_out' | 'cancelled' | 'succeeded';

interface FilterTabDef {
  id: ActionFilterTab;
  label: string;
  apiStatus?: ActionStatus;
}

const FILTER_TABS: FilterTabDef[] = [
  { id: 'waiting_approval', label: 'Waiting approval', apiStatus: 'waiting_approval' },
  { id: 'all', label: 'All' },
  { id: 'rejected', label: 'Rejected', apiStatus: 'rejected' },
  { id: 'timed_out', label: 'Timed out', apiStatus: 'timed_out' },
  { id: 'cancelled', label: 'Cancelled', apiStatus: 'cancelled' },
  { id: 'succeeded', label: 'Succeeded', apiStatus: 'succeeded' },
];

export interface ActionSseUpdate {
  nonce: number;
  action: Partial<ActionRecord>;
}

interface ApprovalsViewProps {
  refreshNonce: number;
  latestActionEvent: ActionSseUpdate | null;
  onSelectRun: (runId: string) => void;
  onPendingCountChange?: (count: number) => void;
}

interface TargetSummary {
  repo: string | null;
  prNumber: string | null;
  commitSha: string | null;
  extraEntries: Array<[string, string]>;
}

function parseTarget(raw: unknown): TargetSummary {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { repo: null, prNumber: null, commitSha: null, extraEntries: [] };
  }
  const obj = raw as Record<string, unknown>;
  const repo = typeof obj.repo === 'string' && obj.repo.length > 0 ? obj.repo : null;
  const prVal = obj.pr_number;
  const prNumber =
    typeof prVal === 'number' || typeof prVal === 'string' ? `#${String(prVal)}` : null;
  const commitSha =
    typeof obj.commit_sha === 'string' && obj.commit_sha.length > 0 ? obj.commit_sha : null;

  const extraEntries: Array<[string, string]> = [];
  for (const [k, v] of Object.entries(obj)) {
    if (k === 'repo' || k === 'pr_number' || k === 'commit_sha') continue;
    extraEntries.push([k, typeof v === 'string' ? v : JSON.stringify(v)]);
  }
  return { repo, prNumber, commitSha, extraEntries };
}

function asRecord(raw: unknown): Record<string, unknown> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  return raw as Record<string, unknown>;
}

export function ApprovalsView({
  refreshNonce,
  latestActionEvent,
  onSelectRun,
  onPendingCountChange,
}: ApprovalsViewProps) {
  const [activeTab, setActiveTab] = useState<ActionFilterTab>('waiting_approval');
  const [actions, setActions] = useState<ActionRecord[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [rejectReason, setRejectReason] = useState('');
  const [submitting, setSubmitting] = useState<'approve' | 'reject' | 'resubmit' | null>(null);
  const [conflictDetail, setConflictDetail] = useState<string | null>(null);
  const [supersededNotice, setSupersededNotice] = useState<string | null>(null);
  const [decisionFeedback, setDecisionFeedback] = useState<string | null>(null);

  const tabDef = useMemo(
    () => FILTER_TABS.find((t) => t.id === activeTab) ?? FILTER_TABS[0],
    [activeTab],
  );

  const loadActions = useCallback(
    async (opts?: { preserveNotice?: boolean }) => {
      setLoading(true);
      setError(null);
      if (!opts?.preserveNotice) {
        setDecisionFeedback(null);
      }
      try {
        const page = await api.listActions({
          status: tabDef.apiStatus,
          limit: 50,
        });
        setActions(page.items);
        setNextCursor(page.next_cursor);
        if (tabDef.id === 'waiting_approval') {
          onPendingCountChange?.(page.items.length);
        }
        setSelectedId((prev) => {
          if (prev && page.items.some((a) => a.id === prev)) return prev;
          return page.items[0]?.id ?? null;
        });
      } catch (err) {
        setError(err instanceof ApiClientError ? err.message : 'Failed to load Actions.');
      } finally {
        setLoading(false);
      }
    },
    [tabDef, onPendingCountChange],
  );

  useEffect(() => {
    void loadActions();
  }, [loadActions, refreshNonce]);

  // Apply live SSE `action.updated` events immediately and surface supersession / cancellation notices
  useEffect(() => {
    if (!latestActionEvent?.action?.id) return;
    const incoming = latestActionEvent.action;
    const incomingId = incoming.id as string;

    setActions((prev) => {
      const existing = prev.find((a) => a.id === incomingId);
      if (
        existing &&
        existing.status === 'waiting_approval' &&
        incoming.status === 'cancelled'
      ) {
        setSupersededNotice(
          `Action ${incomingId} transitioned to cancelled (${incoming.error_message ?? 'superseded by a newer event'}).`,
        );
      }

      const updatedList = existing
        ? prev.map((a) => (a.id === incomingId ? { ...a, ...incoming } : a))
        : prev;

      if (tabDef.apiStatus) {
        const filtered = updatedList.filter((a) => a.status === tabDef.apiStatus);
        if (tabDef.id === 'waiting_approval') {
          onPendingCountChange?.(filtered.length);
        }
        return filtered;
      }
      return updatedList;
    });
  }, [latestActionEvent, tabDef, onPendingCountChange]);

  const selectedAction = useMemo(
    () => actions.find((a) => a.id === selectedId) ?? null,
    [actions, selectedId],
  );

  const selectedTarget = useMemo(
    () => (selectedAction ? parseTarget(selectedAction.target_json) : null),
    [selectedAction],
  );

  const selectedParams = useMemo(
    () => (selectedAction ? asRecord(selectedAction.params_json) : null),
    [selectedAction],
  );

  async function handleLoadMore() {
    if (!nextCursor || loadingMore) return;
    setLoadingMore(true);
    try {
      const page = await api.listActions({
        status: tabDef.apiStatus,
        cursor: nextCursor,
        limit: 50,
      });
      setActions((prev) => [...prev, ...page.items]);
      setNextCursor(page.next_cursor);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : 'Failed to load more Actions.');
    } finally {
      setLoadingMore(false);
    }
  }

  async function handleDecision(kind: 'approve' | 'reject' | 'resubmit', action: ActionRecord) {
    setSubmitting(kind);
    setConflictDetail(null);
    setDecisionFeedback(null);
    setError(null);
    try {
      let updated: ActionRecord;
      if (kind === 'approve') {
        updated = await api.approveAction(action.id);
        setDecisionFeedback(`Approved ${updated.id} — status is now ${updated.status}.`);
      } else if (kind === 'reject') {
        updated = await api.rejectAction(action.id, rejectReason);
        setRejectReason('');
        setDecisionFeedback(`Rejected ${updated.id} — status is now ${updated.status}.`);
      } else {
        updated = await api.resubmitAction(action.id);
        setDecisionFeedback(`Resubmitted ${updated.id} — returned to ${updated.status}.`);
      }
      await loadActions({ preserveNotice: true });
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 409) {
        setConflictDetail(
          `HTTP 409 Conflict: ${err.message}`,
        );
        await loadActions({ preserveNotice: true });
      } else {
        setError(err instanceof ApiClientError ? err.message : `Action ${kind} request failed.`);
      }
    } finally {
      setSubmitting(null);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#e6edf5]">
            Action Approval Inbox
          </h1>
          <p className="text-xs text-[#8ea0b5]">
            Explicit per-Action human review for host-bound Connector side effects. Bulk approval is disabled by design.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadActions()}
          className="cursor-pointer border border-[#243041] bg-[#131a24] px-3 py-1.5 text-xs font-medium text-[#e6edf5] hover:border-[#38bdf8]/60"
        >
          Refresh
        </button>
      </div>

      {/* Status filter tabs */}
      <div
        role="tablist"
        aria-label="Action status filters"
        className="flex flex-wrap gap-1.5 border-b border-[#243041] pb-2"
      >
        {FILTER_TABS.map((tab) => {
          const isSelected = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={isSelected}
              onClick={() => {
                setActiveTab(tab.id);
                setConflictDetail(null);
              }}
              className={`cursor-pointer border px-3 py-1.5 text-xs font-medium transition-colors ${
                isSelected
                  ? 'border-[#38bdf8]/60 bg-[#192230] text-[#e6edf5]'
                  : 'border-[#243041] bg-[#131a24] text-[#8ea0b5] hover:text-[#e6edf5]'
              }`}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      {conflictDetail && (
        <div
          role="alert"
          data-testid="approval-conflict-banner"
          className="border border-[#f59e0b]/60 bg-[#f59e0b]/10 px-4 py-3 text-sm text-[#f59e0b]"
        >
          <div className="font-semibold">Approval conflict detected</div>
          <p className="mt-0.5 text-xs text-[#fde68a]">{conflictDetail}</p>
        </div>
      )}

      {supersededNotice && (
        <div
          role="status"
          data-testid="approval-superseded-notice"
          className="flex flex-wrap items-center justify-between gap-2 border border-[#38bdf8]/50 bg-[#38bdf8]/10 px-4 py-2.5 text-xs text-[#e6edf5]"
        >
          <span>{supersededNotice}</span>
          <button
            type="button"
            onClick={() => setSupersededNotice(null)}
            className="cursor-pointer font-mono text-[#8ea0b5] hover:text-[#e6edf5]"
          >
            Dismiss
          </button>
        </div>
      )}

      {decisionFeedback && (
        <div
          role="status"
          className="border border-[#34d399]/50 bg-[#34d399]/10 px-4 py-2.5 text-xs text-[#34d399]"
        >
          {decisionFeedback}
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="border border-[#f87171]/50 bg-[#f87171]/10 px-4 py-3 text-xs text-[#f87171]"
        >
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Left pane: Action queue */}
        <section
          aria-label="Action list"
          className="border border-[#243041] bg-[#131a24] lg:col-span-5"
        >
          <div className="flex items-center justify-between border-b border-[#243041] px-4 py-2.5">
            <h2 className="text-xs font-semibold text-[#e6edf5]">
              {tabDef.label} ({actions.length})
            </h2>
            <span className="font-mono text-[11px] text-[#8ea0b5]">Single-Action review</span>
          </div>

          {loading ? (
            <div className="p-4 font-mono text-xs text-[#8ea0b5]">Loading Actions…</div>
          ) : actions.length === 0 ? (
            <div className="p-6 text-center text-xs text-[#8ea0b5]">
              {activeTab === 'waiting_approval'
                ? 'No Actions waiting for human approval.'
                : `No Actions found in "${tabDef.label}".`}
            </div>
          ) : (
            <ul className="divide-y divide-[#243041]">
              {actions.map((action) => {
                const target = parseTarget(action.target_json);
                const isSelected = action.id === selectedId;
                return (
                  <li key={action.id}>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedId(action.id);
                        setConflictDetail(null);
                      }}
                      className={`flex w-full cursor-pointer flex-col gap-1.5 px-4 py-3 text-left transition-colors ${
                        isSelected
                          ? 'bg-[#192230] border-l-2 border-l-[#38bdf8]'
                          : 'hover:bg-[#192230]/50'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs font-semibold text-[#e6edf5]">
                          {action.id}
                        </span>
                        <StatusBadge status={action.status} />
                      </div>
                      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#38bdf8]">
                        <span>{action.connector}</span>
                        <span className="text-[#5c6f85]">/</span>
                        <span className="text-[#cbd5e1]">{action.capability}</span>
                      </div>
                      {(target.repo || target.prNumber) && (
                        <div className="font-mono text-xs text-[#e6edf5]">
                          {target.repo ?? ''} {target.prNumber ?? ''}
                        </div>
                      )}
                      <div className="flex items-center justify-between text-[11px] text-[#8ea0b5]">
                        <span className="font-mono">run: {action.flow_run_id}</span>
                        <span className="font-mono tabular-nums">
                          {formatTimestamp(action.updated_at)}
                        </span>
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}

          {nextCursor && (
            <div className="border-t border-[#243041] p-3">
              <button
                type="button"
                disabled={loadingMore}
                onClick={() => void handleLoadMore()}
                className="w-full cursor-pointer border border-[#243041] bg-[#192230] py-1.5 text-xs font-medium text-[#e6edf5] hover:border-[#38bdf8]/60 disabled:opacity-50"
              >
                {loadingMore ? 'Loading…' : 'Load more'}
              </button>
            </div>
          )}
        </section>

        {/* Right pane: Exact target, payload, and single-Action decision */}
        <section
          aria-label="Action review detail"
          className="border border-[#243041] bg-[#131a24] p-4 lg:col-span-7"
        >
          {!selectedAction ? (
            <div className="py-12 text-center text-xs text-[#8ea0b5]">
              Select an Action from the inbox to inspect its host-bound target and payload.
            </div>
          ) : (
            <div className="space-y-5">
              {/* Action header */}
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#243041] pb-3">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="font-mono text-sm font-semibold text-[#e6edf5]">
                      {selectedAction.id}
                    </h2>
                    <StatusBadge status={selectedAction.status} />
                  </div>
                  <div className="flex flex-wrap items-center gap-3 text-xs text-[#8ea0b5]">
                    <span className="font-mono">
                      {selectedAction.connector} → {selectedAction.capability}
                    </span>
                    <span className="font-mono">step: {selectedAction.step_id}</span>
                    <button
                      type="button"
                      onClick={() => onSelectRun(selectedAction.flow_run_id)}
                      className="cursor-pointer font-mono text-[#38bdf8] hover:underline"
                    >
                      View run {selectedAction.flow_run_id}
                    </button>
                  </div>
                </div>
                <div className="text-right font-mono text-[11px] tabular-nums text-[#8ea0b5]">
                  <div>Created {formatTimestamp(selectedAction.created_at)}</div>
                  <div>Key {selectedAction.idempotency_key}</div>
                </div>
              </div>

              {/* Exact Host-Bound Target */}
              <div
                data-testid="host-bound-target"
                className="border border-[#38bdf8]/40 bg-[#0c1117] p-3.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold text-[#e6edf5]">Host-bound target</h3>
                  <span className="font-mono text-[11px] text-[#38bdf8]">
                    Pinned from Trigger Event
                  </span>
                </div>
                <dl className="mt-2.5 grid grid-cols-1 gap-2 sm:grid-cols-3">
                  <div className="border border-[#243041] bg-[#131a24] px-2.5 py-2">
                    <dt className="text-[11px] text-[#8ea0b5]">Repository</dt>
                    <dd className="mt-0.5 break-all font-mono text-xs font-semibold text-[#e6edf5]">
                      {selectedTarget?.repo ?? '—'}
                    </dd>
                  </div>
                  <div className="border border-[#243041] bg-[#131a24] px-2.5 py-2">
                    <dt className="text-[11px] text-[#8ea0b5]">PR / MR</dt>
                    <dd className="mt-0.5 font-mono text-xs font-semibold tabular-nums text-[#e6edf5]">
                      {selectedTarget?.prNumber ?? '—'}
                    </dd>
                  </div>
                  <div className="border border-[#243041] bg-[#131a24] px-2.5 py-2">
                    <dt className="text-[11px] text-[#8ea0b5]">Commit SHA</dt>
                    <dd className="mt-0.5 break-all font-mono text-xs font-semibold text-[#e6edf5]">
                      {selectedTarget?.commitSha ?? '—'}
                    </dd>
                  </div>
                </dl>
                {selectedTarget && selectedTarget.extraEntries.length > 0 && (
                  <dl className="mt-2 grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                    {selectedTarget.extraEntries.map(([k, v]) => (
                      <div
                        key={k}
                        className="flex items-center justify-between gap-2 border border-[#243041] bg-[#131a24] px-2.5 py-1.5 font-mono text-xs"
                      >
                        <dt className="text-[#8ea0b5]">{k}</dt>
                        <dd className="truncate text-[#e6edf5]">{v}</dd>
                      </div>
                    ))}
                  </dl>
                )}
              </div>

              {/* Rendered Action Payload */}
              <div className="space-y-2">
                <h3 className="text-xs font-semibold text-[#e6edf5]">Rendered Action payload</h3>
                {selectedParams && (typeof selectedParams.verdict === 'string' || typeof selectedParams.summary === 'string') && (
                  <div className="space-y-2 border border-[#243041] bg-[#0c1117] p-3">
                    {typeof selectedParams.verdict === 'string' && (
                      <div className="flex items-center gap-2 text-xs">
                        <span className="text-[#8ea0b5]">Verdict:</span>
                        <span className="font-mono font-semibold text-[#34d399]">
                          {selectedParams.verdict}
                        </span>
                      </div>
                    )}
                    {typeof selectedParams.summary === 'string' && (
                      <p className="text-sm leading-relaxed text-[#e6edf5]">
                        {selectedParams.summary}
                      </p>
                    )}
                    {Array.isArray(selectedParams.comments) && selectedParams.comments.length > 0 && (
                      <div className="space-y-1.5 border-t border-[#243041] pt-2">
                        <div className="font-mono text-[11px] text-[#8ea0b5]">
                          Inline review comments ({selectedParams.comments.length})
                        </div>
                        {selectedParams.comments.map((comment, idx) => {
                          const c = asRecord(comment);
                          return (
                            <div
                              key={idx}
                              className="border border-[#243041] bg-[#131a24] px-2.5 py-1.5 text-xs"
                            >
                              {typeof c?.path === 'string' && c.path.length > 0 && (
                                <div className="font-mono text-[11px] text-[#38bdf8]">
                                  {c.path}
                                  {c.line !== undefined ? `:${String(c.line)}` : ''}
                                </div>
                              )}
                              <div className="text-[#cbd5e1]">
                                {c?.body ? String(c.body) : JSON.stringify(comment)}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                )}

                <pre className="max-h-60 overflow-auto border border-[#243041] bg-[#0c1117] p-3 font-mono text-xs text-[#cbd5e1]">
                  {JSON.stringify(selectedAction.params_json, null, 2)}
                </pre>
              </div>

              {selectedAction.error_message && (
                <div className="border border-[#f87171]/40 bg-[#f87171]/10 px-3 py-2 text-xs text-[#f87171]">
                  <span className="font-semibold">Recorded status note: </span>
                  {selectedAction.error_message}
                </div>
              )}

              {selectedAction.result_json !== null && (
                <div className="space-y-1.5">
                  <h3 className="text-xs font-semibold text-[#e6edf5]">Execution result</h3>
                  <pre className="max-h-40 overflow-auto border border-[#243041] bg-[#0c1117] p-3 font-mono text-xs text-[#34d399]">
                    {JSON.stringify(selectedAction.result_json, null, 2)}
                  </pre>
                </div>
              )}

              {/* Explicit Single-Action Decision Controls (NO bulk approve-all!) */}
              {selectedAction.status === 'waiting_approval' && (
                <div className="space-y-3 border-t border-[#243041] pt-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-medium text-[#e6edf5]">
                      Decision for <span className="font-mono">{selectedAction.id}</span>
                    </span>
                    <button
                      type="button"
                      disabled={submitting !== null}
                      onClick={() => void handleDecision('approve', selectedAction)}
                      className="cursor-pointer border border-[#34d399]/60 bg-[#34d399]/15 px-4 py-2 text-xs font-semibold text-[#34d399] hover:bg-[#34d399]/25 disabled:opacity-50"
                    >
                      {submitting === 'approve' ? 'Approving…' : 'Approve action'}
                    </button>
                  </div>

                  <div className="flex flex-col gap-2 sm:flex-row">
                    <input
                      type="text"
                      aria-label="Rejection reason"
                      value={rejectReason}
                      onChange={(e) => setRejectReason(e.target.value)}
                      placeholder="Rejection reason (recorded in Action audit state)"
                      className="flex-1 border border-[#243041] bg-[#0c1117] px-3 py-1.5 text-xs text-[#e6edf5] placeholder-[#6f8299]"
                    />
                    <button
                      type="button"
                      disabled={submitting !== null}
                      onClick={() => void handleDecision('reject', selectedAction)}
                      className="cursor-pointer border border-[#f87171]/60 bg-[#f87171]/15 px-4 py-1.5 text-xs font-semibold text-[#f87171] hover:bg-[#f87171]/25 disabled:opacity-50"
                    >
                      {submitting === 'reject' ? 'Rejecting…' : 'Reject action'}
                    </button>
                  </div>
                </div>
              )}

              {(selectedAction.status === 'rejected' || selectedAction.status === 'timed_out') && (
                <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#243041] pt-4">
                  <p className="text-xs text-[#8ea0b5]">
                    Return this {selectedAction.status} Action to the approval queue for fresh sign-off.
                  </p>
                  <button
                    type="button"
                    disabled={submitting !== null}
                    onClick={() => void handleDecision('resubmit', selectedAction)}
                    className="cursor-pointer border border-[#38bdf8]/60 bg-[#38bdf8]/15 px-4 py-2 text-xs font-semibold text-[#38bdf8] hover:bg-[#38bdf8]/25 disabled:opacity-50"
                  >
                    {submitting === 'resubmit' ? 'Resubmitting…' : 'Resubmit action'}
                  </button>
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
