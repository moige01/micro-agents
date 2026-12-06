import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { api, ApiClientError } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type {
  AlertRecord,
  AuditDecision,
  DeadLetterRecord,
  EgressAuditItem,
  IngestOutcome,
} from '../types/api';
import { formatBytes, formatTimestamp } from '../utils/format';

type SubPanelId = 'egress' | 'alerts' | 'dlq';

interface AuditAlertsDlqViewProps {
  alerts: AlertRecord[];
  onAckAlert: (alertId: string) => Promise<void>;
  onSelectRun: (runId: string) => void;
  onInspectLogs: (invocationId: string) => void;
}

const HIGH_SEVERITY_CODES = new Set([
  'sentinel_exfiltration',
  'spawn_breaker_open',
  'host_pressure_brake_active',
  'connector_auth_failed',
  'capacity_rejected_burst',
]);

function isHighSeverityAlert(alert: AlertRecord): boolean {
  const sev = alert.severity.toLowerCase();
  return sev === 'critical' || sev === 'high' || HIGH_SEVERITY_CODES.has(alert.code);
}

export function AuditAlertsDlqView({
  alerts: liveAlerts,
  onAckAlert,
  onSelectRun,
  onInspectLogs,
}: AuditAlertsDlqViewProps) {
  const [subPanel, setSubPanel] = useState<SubPanelId>('egress');

  // --- Sub-panel 1: Egress Audit Search ---
  const [flowRunFilter, setFlowRunFilter] = useState('');
  const [invocationFilter, setInvocationFilter] = useState('');
  const [decisionFilter, setDecisionFilter] = useState<'' | AuditDecision>('');
  const [hostRuleFilter, setHostRuleFilter] = useState('');
  const [auditItems, setAuditItems] = useState<EgressAuditItem[]>([]);
  const [auditCursor, setAuditCursor] = useState<string | null>(null);
  const [auditLoading, setAuditLoading] = useState(true);
  const [auditLoadingMore, setAuditLoadingMore] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);

  // --- Sub-panel 2: Runtime Alerts Triage ---
  const [alertsOnlyActive, setAlertsOnlyActive] = useState(false);
  const [extraAlerts, setExtraAlerts] = useState<AlertRecord[]>([]);
  const [alertsCursor, setAlertsCursor] = useState<string | null>(null);
  const [alertsLoadingMore, setAlertsLoadingMore] = useState(false);
  const [ackingId, setAckingId] = useState<string | null>(null);
  const [alertError, setAlertError] = useState<string | null>(null);

  // --- Sub-panel 3: Dead-Letter Queue ---
  const [deadLetters, setDeadLetters] = useState<DeadLetterRecord[]>([]);
  const [dlqCursor, setDlqCursor] = useState<string | null>(null);
  const [dlqLoading, setDlqLoading] = useState(false);
  const [dlqLoadingMore, setDlqLoadingMore] = useState(false);
  const [dlqError, setDlqError] = useState<string | null>(null);
  const [selectedDlqId, setSelectedDlqId] = useState<string | null>(null);
  const [overrideJsonText, setOverrideJsonText] = useState('');
  const [useOverridePayload, setUseOverridePayload] = useState(false);
  const [replayingId, setReplayingId] = useState<string | null>(null);
  const [replayOutcome, setReplayOutcome] = useState<IngestOutcome | null>(null);

  const loadAudit = useCallback(
    async (opts?: {
      flowRunId?: string;
      invocationId?: string;
      decision?: '' | AuditDecision;
    }) => {
      setAuditLoading(true);
      setAuditError(null);
      const fr = (opts?.flowRunId ?? flowRunFilter).trim();
      const inv = (opts?.invocationId ?? invocationFilter).trim();
      const dec = opts?.decision ?? decisionFilter;
      try {
        const res = await api.listEgressAudit({
          flow_run_id: fr || undefined,
          invocation_id: inv || undefined,
          decision: dec || undefined,
          limit: 50,
        });
        setAuditItems(res.items);
        setAuditCursor(res.next_cursor);
      } catch (err) {
        setAuditError(err instanceof ApiClientError ? err.message : 'Failed to load egress audit logs.');
      } finally {
        setAuditLoading(false);
      }
    },
    [flowRunFilter, invocationFilter, decisionFilter],
  );

  const loadDeadLetters = useCallback(async () => {
    setDlqLoading(true);
    setDlqError(null);
    try {
      const page = await api.listDeadLetters({ limit: 50 });
      setDeadLetters(page.items);
      setDlqCursor(page.next_cursor);
      setSelectedDlqId((prev) =>
        prev && page.items.some((d) => d.id === prev) ? prev : (page.items[0]?.id ?? null),
      );
    } catch (err) {
      setDlqError(err instanceof ApiClientError ? err.message : 'Failed to load dead-letter queue.');
    } finally {
      setDlqLoading(false);
    }
  }, []);

  const loadInitialAlertsCursor = useCallback(async () => {
    try {
      const page = await api.listAlerts(50);
      setAlertsCursor(page.next_cursor);
    } catch {
      // Live alerts are already provided by App.tsx
    }
  }, []);

  useEffect(() => {
    void loadAudit();
    void loadDeadLetters();
    void loadInitialAlertsCursor();
  }, [loadAudit, loadDeadLetters, loadInitialAlertsCursor]);

  async function handleAuditSearch(e: FormEvent) {
    e.preventDefault();
    await loadAudit();
  }

  async function handleAuditReset() {
    setFlowRunFilter('');
    setInvocationFilter('');
    setDecisionFilter('');
    setHostRuleFilter('');
    await loadAudit({ flowRunId: '', invocationId: '', decision: '' });
  }

  async function handleLoadMoreAudit() {
    if (!auditCursor || auditLoadingMore) return;
    setAuditLoadingMore(true);
    setAuditError(null);
    try {
      const res = await api.listEgressAudit({
        flow_run_id: flowRunFilter.trim() || undefined,
        invocation_id: invocationFilter.trim() || undefined,
        decision: decisionFilter || undefined,
        cursor: auditCursor,
        limit: 50,
      });
      setAuditItems((prev) => [...prev, ...res.items]);
      setAuditCursor(res.next_cursor);
    } catch (err) {
      setAuditError(err instanceof ApiClientError ? err.message : 'Failed to load next audit page.');
    } finally {
      setAuditLoadingMore(false);
    }
  }

  const visibleAuditItems = useMemo(() => {
    const q = hostRuleFilter.trim().toLowerCase();
    if (!q) return auditItems;
    return auditItems.filter(
      (item) =>
        item.host.toLowerCase().includes(q) ||
        (item.reason ?? '').toLowerCase().includes(q) ||
        (item.method ?? '').toLowerCase().includes(q),
    );
  }, [auditItems, hostRuleFilter]);

  const mergedAlerts = useMemo(() => {
    const byId = new Map<string, AlertRecord>();
    for (const a of liveAlerts) byId.set(a.id, a);
    for (const a of extraAlerts) {
      if (!byId.has(a.id)) byId.set(a.id, a);
    }
    const list = Array.from(byId.values()).sort((a, b) =>
      b.created_at.localeCompare(a.created_at),
    );
    return alertsOnlyActive ? list.filter((a) => !a.acknowledged) : list;
  }, [liveAlerts, extraAlerts, alertsOnlyActive]);

  const unackedCount = useMemo(
    () => liveAlerts.filter((a) => !a.acknowledged).length,
    [liveAlerts],
  );
  const pendingDlqCount = useMemo(
    () => deadLetters.filter((d) => !d.replayed).length,
    [deadLetters],
  );

  async function handleAck(alertId: string) {
    setAckingId(alertId);
    setAlertError(null);
    try {
      await onAckAlert(alertId);
      setExtraAlerts((prev) =>
        prev.map((a) => (a.id === alertId ? { ...a, acknowledged: true } : a)),
      );
    } catch (err) {
      setAlertError(err instanceof ApiClientError ? err.message : 'Failed to acknowledge alert.');
    } finally {
      setAckingId(null);
    }
  }

  async function handleLoadMoreAlerts() {
    if (!alertsCursor || alertsLoadingMore) return;
    setAlertsLoadingMore(true);
    try {
      const page = await api.listAlerts(50, alertsCursor);
      setExtraAlerts((prev) => [...prev, ...page.items]);
      setAlertsCursor(page.next_cursor);
    } catch (err) {
      setAlertError(err instanceof ApiClientError ? err.message : 'Failed to load older alerts.');
    } finally {
      setAlertsLoadingMore(false);
    }
  }

  const selectedDlq = useMemo(
    () => deadLetters.find((d) => d.id === selectedDlqId) ?? null,
    [deadLetters, selectedDlqId],
  );

  async function handleReplayDlq(record: DeadLetterRecord) {
    setReplayingId(record.id);
    setDlqError(null);
    setReplayOutcome(null);
    try {
      let overridePayload: unknown = undefined;
      if (useOverridePayload && overrideJsonText.trim().length > 0) {
        try {
          overridePayload = JSON.parse(overrideJsonText);
        } catch {
          setDlqError('Override payload must be valid JSON before replaying.');
          setReplayingId(null);
          return;
        }
      }
      const outcome = await api.replayDeadLetter(record.id, overridePayload);
      setReplayOutcome(outcome);
      setDeadLetters((prev) =>
        prev.map((d) => (d.id === record.id ? { ...d, replayed: true } : d)),
      );
    } catch (err) {
      setDlqError(err instanceof ApiClientError ? err.message : 'Failed to replay dead-letter event.');
    } finally {
      setReplayingId(null);
    }
  }

  async function handleLoadMoreDlq() {
    if (!dlqCursor || dlqLoadingMore) return;
    setDlqLoadingMore(true);
    try {
      const page = await api.listDeadLetters({ cursor: dlqCursor, limit: 50 });
      setDeadLetters((prev) => [...prev, ...page.items]);
      setDlqCursor(page.next_cursor);
    } catch (err) {
      setDlqError(err instanceof ApiClientError ? err.message : 'Failed to load more dead letters.');
    } finally {
      setDlqLoadingMore(false);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#e6edf5]">
            Egress Audit, Alerts &amp; Dead-Letter Queue
          </h1>
          <p className="text-xs text-[#8ea0b5]">
            Secret-redacted Credential Proxy audit shards, Runtime security/health alerts, and failed Trigger Event replay
          </p>
        </div>
      </div>

      {/* Sub-panel selector */}
      <div
        role="tablist"
        aria-label="Audit and operations sub-panels"
        className="flex flex-wrap gap-1.5 border-b border-[#243041] pb-2"
      >
        <button
          type="button"
          role="tab"
          aria-selected={subPanel === 'egress'}
          onClick={() => setSubPanel('egress')}
          className={`cursor-pointer border px-3 py-1.5 text-xs font-medium ${
            subPanel === 'egress'
              ? 'border-[#38bdf8]/60 bg-[#192230] text-[#e6edf5]'
              : 'border-[#243041] bg-[#131a24] text-[#8ea0b5] hover:text-[#e6edf5]'
          }`}
        >
          Egress audit ({auditItems.length})
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={subPanel === 'alerts'}
          onClick={() => setSubPanel('alerts')}
          className={`flex cursor-pointer items-center gap-2 border px-3 py-1.5 text-xs font-medium ${
            subPanel === 'alerts'
              ? 'border-[#38bdf8]/60 bg-[#192230] text-[#e6edf5]'
              : 'border-[#243041] bg-[#131a24] text-[#8ea0b5] hover:text-[#e6edf5]'
          }`}
        >
          <span>Runtime alerts</span>
          {unackedCount > 0 && (
            <span className="rounded bg-[#f87171]/20 px-1.5 py-0.5 font-mono text-[11px] font-semibold tabular-nums text-[#f87171]">
              {unackedCount}
            </span>
          )}
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={subPanel === 'dlq'}
          onClick={() => setSubPanel('dlq')}
          className={`flex cursor-pointer items-center gap-2 border px-3 py-1.5 text-xs font-medium ${
            subPanel === 'dlq'
              ? 'border-[#38bdf8]/60 bg-[#192230] text-[#e6edf5]'
              : 'border-[#243041] bg-[#131a24] text-[#8ea0b5] hover:text-[#e6edf5]'
          }`}
        >
          <span>Dead-letter queue</span>
          {pendingDlqCount > 0 && (
            <span className="rounded bg-[#f59e0b]/20 px-1.5 py-0.5 font-mono text-[11px] font-semibold tabular-nums text-[#f59e0b]">
              {pendingDlqCount}
            </span>
          )}
        </button>
      </div>

      {/* Sub-panel 1: Egress Audit Search */}
      {subPanel === 'egress' && (
        <section aria-label="Egress audit search" className="space-y-4">
          <form
            onSubmit={(e) => void handleAuditSearch(e)}
            className="grid grid-cols-1 gap-3 border border-[#243041] bg-[#131a24] p-4 sm:grid-cols-2 lg:grid-cols-5"
          >
            <div>
              <label htmlFor="audit-flow-run" className="block text-[11px] text-[#8ea0b5]">
                Flow run ID
              </label>
              <input
                id="audit-flow-run"
                type="text"
                value={flowRunFilter}
                onChange={(e) => setFlowRunFilter(e.target.value)}
                placeholder="run_01..."
                className="mt-1 w-full border border-[#243041] bg-[#0c1117] px-2.5 py-1.5 font-mono text-xs text-[#e6edf5] placeholder-[#6f8299]"
              />
            </div>

            <div>
              <label htmlFor="audit-invocation" className="block text-[11px] text-[#8ea0b5]">
                Invocation ID
              </label>
              <input
                id="audit-invocation"
                type="text"
                value={invocationFilter}
                onChange={(e) => setInvocationFilter(e.target.value)}
                placeholder="inv_01..."
                className="mt-1 w-full border border-[#243041] bg-[#0c1117] px-2.5 py-1.5 font-mono text-xs text-[#e6edf5] placeholder-[#6f8299]"
              />
            </div>

            <div>
              <label htmlFor="audit-decision" className="block text-[11px] text-[#8ea0b5]">
                Decision
              </label>
              <select
                id="audit-decision"
                value={decisionFilter}
                onChange={(e) => setDecisionFilter(e.target.value as '' | AuditDecision)}
                className="mt-1 w-full border border-[#243041] bg-[#0c1117] px-2.5 py-1.5 font-mono text-xs text-[#e6edf5]"
              >
                <option value="">All decisions</option>
                <option value="allow">allow</option>
                <option value="deny">deny</option>
              </select>
            </div>

            <div>
              <label htmlFor="audit-host-rule" className="block text-[11px] text-[#8ea0b5]">
                Host / rule filter
              </label>
              <input
                id="audit-host-rule"
                type="text"
                value={hostRuleFilter}
                onChange={(e) => setHostRuleFilter(e.target.value)}
                placeholder="api.anthropic.com or sentinel"
                className="mt-1 w-full border border-[#243041] bg-[#0c1117] px-2.5 py-1.5 font-mono text-xs text-[#e6edf5] placeholder-[#6f8299]"
              />
            </div>

            <div className="flex items-end gap-2">
              <button
                type="submit"
                className="flex-1 cursor-pointer border border-[#38bdf8]/60 bg-[#38bdf8]/15 px-3 py-1.5 text-xs font-semibold text-[#38bdf8] hover:bg-[#38bdf8]/25"
              >
                Search
              </button>
              <button
                type="button"
                onClick={() => void handleAuditReset()}
                className="cursor-pointer border border-[#243041] bg-[#192230] px-3 py-1.5 text-xs text-[#8ea0b5] hover:text-[#e6edf5]"
              >
                Reset
              </button>
            </div>
          </form>

          {auditError && (
            <div
              role="alert"
              className="border border-[#f87171]/50 bg-[#f87171]/10 px-4 py-3 text-xs text-[#f87171]"
            >
              {auditError}
            </div>
          )}

          <div className="border border-[#243041] bg-[#131a24]">
            {auditLoading ? (
              <div className="p-5 font-mono text-xs text-[#8ea0b5]">
                Querying weekly egress audit shards…
              </div>
            ) : visibleAuditItems.length === 0 ? (
              <div className="p-6 text-center text-xs text-[#8ea0b5]">
                No egress audit records matched the active filters.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left font-mono text-xs">
                  <thead>
                    <tr className="border-b border-[#243041] bg-[#0c1117] text-[#8ea0b5]">
                      <th className="px-3 py-2 font-medium">Timestamp</th>
                      <th className="px-3 py-2 font-medium">Decision</th>
                      <th className="px-3 py-2 font-medium">Target</th>
                      <th className="px-3 py-2 font-medium">Method</th>
                      <th className="px-3 py-2 font-medium">Policy / Reason</th>
                      <th className="px-3 py-2 font-medium">Bytes (tx / rx)</th>
                      <th className="px-3 py-2 font-medium">Run / Invocation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#243041]/60">
                    {visibleAuditItems.map((item, idx) => (
                      <tr
                        key={`${item.timestamp}-${item.invocation_id}-${item.host}-${idx}`}
                        className="hover:bg-[#192230]/50"
                      >
                        <td className="whitespace-nowrap px-3 py-2 tabular-nums text-[#8ea0b5]">
                          {formatTimestamp(item.timestamp)}
                        </td>
                        <td className="px-3 py-2">
                          <StatusBadge status={item.decision} />
                        </td>
                        <td className="px-3 py-2 text-[#e6edf5]">
                          {item.host}:{item.port}
                        </td>
                        <td className="px-3 py-2 text-[#cbd5e1]">{item.method ?? 'CONNECT'}</td>
                        <td
                          className={`px-3 py-2 ${
                            item.decision === 'deny' ? 'text-[#f87171]' : 'text-[#8ea0b5]'
                          }`}
                        >
                          {item.reason ?? '—'}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2 tabular-nums text-[#cbd5e1]">
                          {formatBytes(item.bytes_sent)} / {formatBytes(item.bytes_received)}
                        </td>
                        <td className="px-3 py-2">
                          <div className="flex flex-col gap-0.5">
                            <button
                              type="button"
                              onClick={() => onSelectRun(item.flow_run_id)}
                              className="cursor-pointer text-left text-[#38bdf8] hover:underline"
                            >
                              {item.flow_run_id}
                            </button>
                            <button
                              type="button"
                              onClick={() => onInspectLogs(item.invocation_id)}
                              className="cursor-pointer text-left text-[#8ea0b5] hover:text-[#e6edf5] hover:underline"
                            >
                              {item.invocation_id}
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {auditCursor && (
              <div className="border-t border-[#243041] p-3 text-center">
                <button
                  type="button"
                  disabled={auditLoadingMore}
                  onClick={() => void handleLoadMoreAudit()}
                  className="cursor-pointer border border-[#243041] bg-[#192230] px-4 py-1.5 text-xs font-medium text-[#e6edf5] hover:border-[#38bdf8]/60 disabled:opacity-50"
                >
                  {auditLoadingMore ? 'Loading next page…' : 'Load more'}
                </button>
              </div>
            )}
          </div>
        </section>
      )}

      {/* Sub-panel 2: Runtime Alerts Triage */}
      {subPanel === 'alerts' && (
        <section aria-label="Runtime alerts triage" className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 border border-[#243041] bg-[#131a24] px-4 py-3">
            <div className="text-xs text-[#8ea0b5]">
              Live Runtime security &amp; safety alerts streamed via multiplexed SSE.
            </div>
            <label className="flex cursor-pointer items-center gap-2 text-xs text-[#cbd5e1]">
              <input
                type="checkbox"
                checked={alertsOnlyActive}
                onChange={(e) => setAlertsOnlyActive(e.target.checked)}
                className="accent-[#38bdf8]"
              />
              Unacknowledged only
            </label>
          </div>

          {alertError && (
            <div
              role="alert"
              className="border border-[#f87171]/50 bg-[#f87171]/10 px-4 py-3 text-xs text-[#f87171]"
            >
              {alertError}
            </div>
          )}

          <div className="border border-[#243041] bg-[#131a24]">
            {mergedAlerts.length === 0 ? (
              <div className="p-6 text-center text-xs text-[#8ea0b5]">
                No Runtime alerts in this view.
              </div>
            ) : (
              <ul className="divide-y divide-[#243041]">
                {mergedAlerts.map((alert) => {
                  const highSev = isHighSeverityAlert(alert);
                  const borderAccent = !alert.acknowledged && highSev
                    ? alert.severity.toLowerCase() === 'critical'
                      ? 'border-l-2 border-l-[#f87171]'
                      : 'border-l-2 border-l-[#f59e0b]'
                    : '';
                  return (
                    <li
                      key={alert.id}
                      className={`flex flex-wrap items-center justify-between gap-3 px-4 py-3 ${borderAccent}`}
                    >
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <StatusBadge status={alert.severity} />
                          <span className="font-mono text-xs font-semibold text-[#e6edf5]">
                            {alert.code}
                          </span>
                          <span className="font-mono text-[11px] text-[#6f8299]">{alert.id}</span>
                          <span className="font-mono text-[11px] tabular-nums text-[#8ea0b5]">
                            {formatTimestamp(alert.created_at)}
                          </span>
                        </div>
                        <p className="text-sm text-[#cbd5e1]">{alert.message}</p>
                      </div>

                      {alert.acknowledged ? (
                        <span className="border border-[#243041] bg-[#0c1117] px-2.5 py-1 font-mono text-[11px] text-[#8ea0b5]">
                          Acknowledged
                        </span>
                      ) : (
                        <button
                          type="button"
                          disabled={ackingId === alert.id}
                          onClick={() => void handleAck(alert.id)}
                          className="cursor-pointer border border-[#243041] bg-[#192230] px-3 py-1.5 text-xs font-medium text-[#e6edf5] hover:border-[#38bdf8]/60 disabled:opacity-50"
                        >
                          {ackingId === alert.id ? 'Acknowledging…' : 'Acknowledge'}
                        </button>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}

            {alertsCursor && (
              <div className="border-t border-[#243041] p-3 text-center">
                <button
                  type="button"
                  disabled={alertsLoadingMore}
                  onClick={() => void handleLoadMoreAlerts()}
                  className="cursor-pointer border border-[#243041] bg-[#192230] px-4 py-1.5 text-xs font-medium text-[#e6edf5] hover:border-[#38bdf8]/60 disabled:opacity-50"
                >
                  {alertsLoadingMore ? 'Loading…' : 'Load more'}
                </button>
              </div>
            )}
          </div>
        </section>
      )}

      {/* Sub-panel 3: Dead-Letter Queue */}
      {subPanel === 'dlq' && (
        <section aria-label="Dead-letter queue" className="space-y-4">
          {dlqError && (
            <div
              role="alert"
              className="border border-[#f87171]/50 bg-[#f87171]/10 px-4 py-3 text-xs text-[#f87171]"
            >
              {dlqError}
            </div>
          )}

          {replayOutcome && (
            <div
              role="status"
              data-testid="dlq-replay-outcome"
              className="border border-[#34d399]/50 bg-[#34d399]/10 px-4 py-2.5 text-xs text-[#34d399]"
            >
              <span className="font-semibold">Replay outcome: {replayOutcome.status}</span>
              {replayOutcome.status === 'accepted' && replayOutcome.flow_run_ids.length > 0 && (
                <span className="ml-2 font-mono">
                  Flow runs:{' '}
                  {replayOutcome.flow_run_ids.map((rid) => (
                    <button
                      key={rid}
                      type="button"
                      onClick={() => onSelectRun(rid)}
                      className="ml-1 cursor-pointer underline hover:text-[#e6edf5]"
                    >
                      {rid}
                    </button>
                  ))}
                </span>
              )}
              {replayOutcome.status === 'deduplicated' && (
                <span className="ml-2 font-mono">
                  (key: {replayOutcome.idempotency_key})
                </span>
              )}
              {(replayOutcome.status === 'ignored' || replayOutcome.status === 'dead_lettered') && (
                <span className="ml-2 font-mono">({replayOutcome.reason})</span>
              )}
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            <div className="border border-[#243041] bg-[#131a24] lg:col-span-5">
              <div className="flex items-center justify-between border-b border-[#243041] px-4 py-2.5">
                <h2 className="text-xs font-semibold text-[#e6edf5]">
                  Dead-letter events ({deadLetters.length})
                </h2>
                <button
                  type="button"
                  onClick={() => void loadDeadLetters()}
                  className="cursor-pointer font-mono text-[11px] text-[#38bdf8] hover:underline"
                >
                  Refresh
                </button>
              </div>

              {dlqLoading ? (
                <div className="p-4 font-mono text-xs text-[#8ea0b5]">Loading dead letters…</div>
              ) : deadLetters.length === 0 ? (
                <div className="p-6 text-center text-xs text-[#8ea0b5]">
                  Dead-letter queue is empty. All Trigger Events parsed cleanly.
                </div>
              ) : (
                <ul className="divide-y divide-[#243041]">
                  {deadLetters.map((entry) => {
                    const isSelected = entry.id === selectedDlqId;
                    return (
                      <li key={entry.id}>
                        <button
                          type="button"
                          onClick={() => {
                            setSelectedDlqId(entry.id);
                            setReplayOutcome(null);
                            setUseOverridePayload(false);
                            setOverrideJsonText(JSON.stringify(entry.payload_json, null, 2));
                          }}
                          className={`flex w-full cursor-pointer flex-col gap-1 px-4 py-3 text-left ${
                            isSelected
                              ? 'bg-[#192230] border-l-2 border-l-[#38bdf8]'
                              : 'hover:bg-[#192230]/50'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-semibold text-[#e6edf5]">
                              {entry.id}
                            </span>
                            <StatusBadge status={entry.replayed ? 'replayed' : 'pending'} />
                          </div>
                          <div className="font-mono text-[11px] text-[#38bdf8]">
                            trigger: {entry.trigger_name}
                          </div>
                          <p className="line-clamp-2 text-xs text-[#cbd5e1]">{entry.reason}</p>
                          <span className="font-mono text-[11px] tabular-nums text-[#8ea0b5]">
                            {formatTimestamp(entry.created_at)}
                          </span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}

              {dlqCursor && (
                <div className="border-t border-[#243041] p-3">
                  <button
                    type="button"
                    disabled={dlqLoadingMore}
                    onClick={() => void handleLoadMoreDlq()}
                    className="w-full cursor-pointer border border-[#243041] bg-[#192230] py-1.5 text-xs text-[#e6edf5] hover:border-[#38bdf8]/60 disabled:opacity-50"
                  >
                    {dlqLoadingMore ? 'Loading…' : 'Load more'}
                  </button>
                </div>
              )}
            </div>

            <div className="border border-[#243041] bg-[#131a24] p-4 lg:col-span-7">
              {!selectedDlq ? (
                <div className="py-12 text-center text-xs text-[#8ea0b5]">
                  Select a dead-letter entry to inspect its raw payload or replay it.
                </div>
              ) : (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#243041] pb-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <h3 className="font-mono text-sm font-semibold text-[#e6edf5]">
                          {selectedDlq.id}
                        </h3>
                        <StatusBadge status={selectedDlq.replayed ? 'replayed' : 'pending'} />
                      </div>
                      <div className="mt-1 font-mono text-xs text-[#8ea0b5]">
                        trigger={selectedDlq.trigger_name} • {formatTimestamp(selectedDlq.created_at)}
                      </div>
                    </div>

                    <button
                      type="button"
                      disabled={replayingId !== null}
                      onClick={() => void handleReplayDlq(selectedDlq)}
                      className="cursor-pointer border border-[#38bdf8]/60 bg-[#38bdf8]/15 px-4 py-1.5 text-xs font-semibold text-[#38bdf8] hover:bg-[#38bdf8]/25 disabled:opacity-50"
                    >
                      {replayingId === selectedDlq.id ? 'Replaying…' : 'Replay event'}
                    </button>
                  </div>

                  <div className="border border-[#f59e0b]/40 bg-[#f59e0b]/10 px-3 py-2 text-xs text-[#fde68a]">
                    <span className="font-semibold text-[#f59e0b]">Failure reason: </span>
                    {selectedDlq.reason}
                  </div>

                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold text-[#e6edf5]">
                        Captured raw payload
                      </span>
                      <label className="flex cursor-pointer items-center gap-1.5 text-xs text-[#8ea0b5]">
                        <input
                          type="checkbox"
                          checked={useOverridePayload}
                          onChange={(e) => {
                            const checked = e.target.checked;
                            setUseOverridePayload(checked);
                            if (checked && !overrideJsonText) {
                              setOverrideJsonText(
                                JSON.stringify(selectedDlq.payload_json, null, 2),
                              );
                            }
                          }}
                          className="accent-[#38bdf8]"
                        />
                        Override payload JSON on replay
                      </label>
                    </div>

                    {useOverridePayload ? (
                      <textarea
                        aria-label="Override replay payload JSON"
                        rows={10}
                        value={overrideJsonText}
                        onChange={(e) => setOverrideJsonText(e.target.value)}
                        className="w-full border border-[#38bdf8]/50 bg-[#0c1117] p-3 font-mono text-xs text-[#e6edf5]"
                      />
                    ) : (
                      <pre className="max-h-72 overflow-auto border border-[#243041] bg-[#0c1117] p-3 font-mono text-xs text-[#cbd5e1]">
                        {JSON.stringify(selectedDlq.payload_json, null, 2)}
                      </pre>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
