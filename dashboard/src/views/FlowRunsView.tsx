import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, ApiClientError } from '../api/client';
import { ArtifactPreviewModal } from '../components/ArtifactPreviewModal';
import { PhaseTimeline } from '../components/PhaseTimeline';
import { StatusBadge } from '../components/StatusBadge';
import type {
  ArtifactRecord,
  DiagnosticBundle,
  FlowManifestSummary,
  FlowRunDetailResponse,
  FlowRunRecord,
  InvocationRecord,
} from '../types/api';
import { extractLlmUsage, formatBytes, formatTimestamp } from '../utils/format';

interface FlowRunsViewProps {
  selectedRunId?: string;
  onSelectRun: (runId: string) => void;
  onInspectLogs: (invocationId: string) => void;
  refreshNonce: number;
}

interface InvocationTreeNode {
  invocation: InvocationRecord;
  depth: number;
  dependsOn: string[];
  children: InvocationTreeNode[];
}

export function FlowRunsView({
  selectedRunId,
  onSelectRun,
  onInspectLogs,
  refreshNonce,
}: FlowRunsViewProps) {
  const [runs, setRuns] = useState<FlowRunRecord[]>([]);
  const [flows, setFlows] = useState<FlowManifestSummary[]>([]);
  const [flowFilter, setFlowFilter] = useState('');
  const [loadingRuns, setLoadingRuns] = useState(true);
  const [runsError, setRunsError] = useState<string | null>(null);

  const [detail, setDetail] = useState<FlowRunDetailResponse | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const [selectedInvocationId, setSelectedInvocationId] = useState<string | null>(null);
  const [diagnosticBundle, setDiagnosticBundle] = useState<DiagnosticBundle | null>(null);
  const [loadingDiag, setLoadingDiag] = useState(false);
  const [previewArtifact, setPreviewArtifact] = useState<ArtifactRecord | null>(null);

  const loadRuns = useCallback(async () => {
    setLoadingRuns(true);
    setRunsError(null);
    try {
      const [runsPage, flowsResp] = await Promise.all([
        api.listFlowRuns({ flow: flowFilter || undefined, limit: 50 }),
        api.listFlows().catch(() => ({ bundle_digest: null, items: [] })),
      ]);
      setRuns(runsPage.items);
      setFlows(flowsResp.items);
      if (!selectedRunId && runsPage.items.length > 0) {
        onSelectRun(runsPage.items[0].id);
      }
    } catch (err) {
      setRunsError(err instanceof ApiClientError ? err.message : 'Failed to load Flow Runs.');
    } finally {
      setLoadingRuns(false);
    }
  }, [flowFilter, onSelectRun, selectedRunId]);

  useEffect(() => {
    void loadRuns();
  }, [loadRuns, refreshNonce]);

  useEffect(() => {
    if (!selectedRunId) {
      setDetail(null);
      return;
    }
    let cancelled = false;
    setLoadingDetail(true);
    setDetailError(null);
    api
      .getFlowRun(selectedRunId)
      .then((res) => {
        if (cancelled) return;
        setDetail(res);
        setSelectedInvocationId((prev) =>
          prev && res.invocations.some((i) => i.id === prev)
            ? prev
            : (res.invocations[0]?.id ?? null),
        );
      })
      .catch((err) => {
        if (cancelled) return;
        setDetailError(err instanceof ApiClientError ? err.message : 'Failed to load Flow Run.');
      })
      .finally(() => {
        if (!cancelled) setLoadingDetail(false);
      });

    return () => {
      cancelled = true;
    };
  }, [selectedRunId, refreshNonce]);

  const selectedInvocation = useMemo(
    () => detail?.invocations.find((i) => i.id === selectedInvocationId) ?? null,
    [detail, selectedInvocationId],
  );

  useEffect(() => {
    if (!selectedInvocation?.diagnostic_bundle_key) {
      setDiagnosticBundle(null);
      return;
    }
    let cancelled = false;
    setLoadingDiag(true);
    api
      .getDiagnosticBundle(selectedInvocation.id)
      .then((bundle) => {
        if (!cancelled) setDiagnosticBundle(bundle);
      })
      .catch(() => {
        if (!cancelled) setDiagnosticBundle(null);
      })
      .finally(() => {
        if (!cancelled) setLoadingDiag(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedInvocation?.id, selectedInvocation?.diagnostic_bundle_key]);

  // Build Step DAG + nested Consultation tree from `parent_invocation_id` and active Flow manifest `depends_on`
  const invocationTree = useMemo<InvocationTreeNode[]>(() => {
    if (!detail) return [];
    const flowDef = flows.find((f) => f.name === detail.flow_run.flow_name);
    const depsByStep = new Map<string, string[]>();
    for (const step of flowDef?.steps ?? []) {
      depsByStep.set(step.id, step.depends_on ?? []);
    }

    const byId = new Map<string, InvocationRecord>();
    const childrenMap = new Map<string, InvocationRecord[]>();
    const roots: InvocationRecord[] = [];

    for (const inv of detail.invocations) {
      byId.set(inv.id, inv);
    }

    for (const inv of detail.invocations) {
      if (inv.parent_invocation_id && byId.has(inv.parent_invocation_id)) {
        const list = childrenMap.get(inv.parent_invocation_id) ?? [];
        list.push(inv);
        childrenMap.set(inv.parent_invocation_id, list);
      } else {
        roots.push(inv);
      }
    }

    const buildNode = (inv: InvocationRecord, depth: number): InvocationTreeNode => {
      const kids = (childrenMap.get(inv.id) ?? []).map((child) => buildNode(child, depth + 1));
      return {
        invocation: inv,
        depth,
        dependsOn: depth === 0 ? (depsByStep.get(inv.step_id) ?? []) : [],
        children: kids,
      };
    };

    return roots.map((root) => buildNode(root, 0));
  }, [detail, flows]);

  const llmSummary = useMemo(() => {
    if (!detail) return null;
    let totalIn = 0;
    let totalOut = 0;
    let totalCost = 0;
    let hasCost = false;
    let found = false;

    for (const inv of detail.invocations) {
      const usage = extractLlmUsage(inv);
      if (usage) {
        found = true;
        totalIn += usage.input_tokens;
        totalOut += usage.output_tokens;
        if (usage.estimated_cost_usd !== undefined) {
          totalCost += usage.estimated_cost_usd;
          hasCost = true;
        }
      }
    }
    if (!found) return null;
    return { totalIn, totalOut, totalCost: hasCost ? totalCost : null };
  }, [detail]);

  const selectedLlmUsage = useMemo(
    () => (selectedInvocation ? extractLlmUsage(selectedInvocation) : null),
    [selectedInvocation],
  );

  async function handleCancelRun(runId: string) {
    try {
      await api.cancelFlowRun(runId);
      await loadRuns();
      const updated = await api.getFlowRun(runId);
      setDetail(updated);
    } catch (err) {
      setDetailError(err instanceof ApiClientError ? err.message : 'Failed to cancel Flow Run.');
    }
  }

  function renderTreeNodes(nodes: InvocationTreeNode[]) {
    return nodes.map((node) => {
      const { invocation, depth, dependsOn, children } = node;
      const isSelected = invocation.id === selectedInvocationId;
      const isConsultation = depth > 0;
      return (
        <div key={invocation.id} className="space-y-1.5">
          <button
            type="button"
            onClick={() => setSelectedInvocationId(invocation.id)}
            style={{ marginLeft: `${depth * 24}px` }}
            className={`flex w-[calc(100%-${depth * 24}px)] max-w-full cursor-pointer flex-wrap items-center justify-between gap-2 border px-3 py-2 text-left transition-colors ${
              isSelected
                ? 'border-[#38bdf8] bg-[#192230]'
                : 'border-[#243041] bg-[#0c1117] hover:border-[#38bdf8]/40'
            }`}
          >
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              {isConsultation && (
                <span className="border border-[#38bdf8]/40 bg-[#38bdf8]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#38bdf8]">
                  Consultation d{depth}
                </span>
              )}
              <span className="font-mono text-xs font-semibold text-[#e6edf5]">
                {invocation.step_id}
              </span>
              <span className="font-mono text-xs text-[#8ea0b5]">
                {invocation.agent_name}@{invocation.agent_version}
              </span>
              {invocation.attempt > 1 && (
                <span className="font-mono text-[11px] text-[#f59e0b]">
                  attempt #{invocation.attempt}
                </span>
              )}
              {dependsOn.length > 0 && (
                <span className="font-mono text-[11px] text-[#6f8299]">
                  after: {dependsOn.join(', ')}
                </span>
              )}
            </div>
            <div className="flex items-center gap-2">
              {invocation.failure_class && invocation.failure_code && (
                <span className="font-mono text-[11px] text-[#f87171]">
                  ({invocation.failure_class}, {invocation.failure_code})
                </span>
              )}
              <StatusBadge status={invocation.status} />
            </div>
          </button>
          {children.length > 0 && (
            <div className="border-l border-[#38bdf8]/30 pl-2">{renderTreeNodes(children)}</div>
          )}
        </div>
      );
    });
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#e6edf5]">
            Flow Run Inspector
          </h1>
          <p className="text-xs text-[#8ea0b5]">
            Step DAG, nested Consultation call trees, 7-phase timings, Diagnostic Bundles, and hardened Artifacts
          </p>
        </div>
        <div className="flex items-center gap-2">
          <input
            type="text"
            value={flowFilter}
            onChange={(e) => setFlowFilter(e.target.value)}
            placeholder="Filter by Flow name"
            aria-label="Filter by Flow name"
            className="border border-[#243041] bg-[#131a24] px-3 py-1.5 font-mono text-xs text-[#e6edf5] placeholder:text-[#5c6f85]"
          />
          <button
            type="button"
            onClick={() => void loadRuns()}
            className="cursor-pointer border border-[#243041] bg-[#131a24] px-3 py-1.5 text-xs font-medium text-[#e6edf5] hover:border-[#38bdf8]/60"
          >
            Refresh
          </button>
        </div>
      </div>

      {runsError && (
        <div role="alert" className="border border-[#f87171]/40 bg-[#f87171]/10 p-3 text-sm text-[#f87171]">
          {runsError}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Flow Run List */}
        <section
          aria-label="Flow Runs list"
          className="border border-[#243041] bg-[#131a24] xl:col-span-4"
        >
          <div className="border-b border-[#243041] px-4 py-2.5 text-xs font-semibold text-[#e6edf5]">
            Recent Flow Runs ({runs.length})
          </div>
          {loadingRuns && runs.length === 0 ? (
            <div className="p-4 font-mono text-xs text-[#8ea0b5]">Loading Flow Runs…</div>
          ) : runs.length === 0 ? (
            <div className="p-4 text-xs text-[#8ea0b5]">No Flow Runs recorded yet.</div>
          ) : (
            <ul className="max-h-[75vh] divide-y divide-[#243041] overflow-y-auto">
              {runs.map((run) => {
                const active = run.id === selectedRunId;
                return (
                  <li key={run.id}>
                    <button
                      type="button"
                      onClick={() => onSelectRun(run.id)}
                      className={`w-full cursor-pointer px-4 py-3 text-left transition-colors ${
                        active ? 'bg-[#192230]' : 'hover:bg-[#192230]/40'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate font-mono text-xs font-semibold text-[#e6edf5]">
                          {run.flow_name}
                        </span>
                        <StatusBadge status={run.status} />
                      </div>
                      <div className="mt-1 flex items-center justify-between font-mono text-[11px] text-[#8ea0b5]">
                        <span>{run.id}</span>
                        <span>{formatTimestamp(run.created_at)}</span>
                      </div>
                      {run.failure_class && run.failure_code && (
                        <div className="mt-1 font-mono text-[11px] text-[#f87171]">
                          ({run.failure_class}, {run.failure_code})
                        </div>
                      )}
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        {/* Flow Run Detail Inspector */}
        <section
          aria-label="Flow Run inspector"
          className="space-y-4 xl:col-span-8"
        >
          {detailError && (
            <div role="alert" className="border border-[#f87171]/40 bg-[#f87171]/10 p-3 text-sm text-[#f87171]">
              {detailError}
            </div>
          )}

          {loadingDetail && !detail ? (
            <div className="border border-[#243041] bg-[#131a24] p-6 font-mono text-xs text-[#8ea0b5]">
              Loading Flow Run details…
            </div>
          ) : !detail ? (
            <div className="border border-[#243041] bg-[#131a24] p-6 text-sm text-[#8ea0b5]">
              Select a Flow Run to inspect its Step DAG, Consultation call tree, 7-phase timings, Diagnostic Bundles, and Artifacts.
            </div>
          ) : (
            <>
              {/* Run Header */}
              <div className="border border-[#243041] bg-[#131a24] p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="font-mono text-base font-semibold text-[#e6edf5]">
                        {detail.flow_run.flow_name}
                      </h2>
                      <StatusBadge status={detail.flow_run.status} />
                    </div>
                    <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-[#8ea0b5]">
                      <span>run={detail.flow_run.id}</span>
                      <span>bundle={detail.flow_run.bundle_digest.slice(0, 19)}</span>
                      <span>trace={detail.flow_run.trace_id.slice(0, 16)}</span>
                    </div>
                  </div>
                  {(detail.flow_run.status === 'queued' ||
                    detail.flow_run.status === 'running' ||
                    detail.flow_run.status === 'waiting_approval') && (
                    <button
                      type="button"
                      onClick={() => void handleCancelRun(detail.flow_run.id)}
                      className="cursor-pointer border border-[#f87171]/50 bg-[#f87171]/10 px-3 py-1.5 text-xs font-medium text-[#f87171] hover:bg-[#f87171]/20"
                    >
                      Cancel Flow Run
                    </button>
                  )}
                </div>

                {detail.flow_run.failure_class && detail.flow_run.failure_code && (
                  <div className="mt-3 border border-[#f87171]/40 bg-[#f87171]/10 px-3 py-2 font-mono text-xs text-[#f87171]">
                    Failure: ({detail.flow_run.failure_class}, {detail.flow_run.failure_code})
                    {detail.flow_run.error_message ? ` — ${detail.flow_run.error_message}` : ''}
                  </div>
                )}

                {llmSummary && (
                  <div
                    className="mt-3 flex flex-wrap gap-4 border-t border-[#243041] pt-3 font-mono text-xs text-[#cbd5e1]"
                    data-testid="flow-run-llm-summary"
                  >
                    <span>
                      LLM Input:{' '}
                      <strong className="tabular-nums text-[#e6edf5]">
                        {llmSummary.totalIn.toLocaleString()}
                      </strong>{' '}
                      tok
                    </span>
                    <span>
                      LLM Output:{' '}
                      <strong className="tabular-nums text-[#e6edf5]">
                        {llmSummary.totalOut.toLocaleString()}
                      </strong>{' '}
                      tok
                    </span>
                    {llmSummary.totalCost !== null && (
                      <span>
                        Est. Cost:{' '}
                        <strong className="tabular-nums text-[#34d399]">
                          ${llmSummary.totalCost.toFixed(4)}
                        </strong>
                      </span>
                    )}
                  </div>
                )}
              </div>

              {/* Step DAG & Nested Consultation Tree */}
              <div className="border border-[#243041] bg-[#131a24] p-4" data-testid="dag-consultation-tree">
                <div className="mb-3 flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-[#e6edf5]">
                    Step DAG &amp; Consultation Tree ({detail.invocations.length} invocation(s))
                  </h3>
                  <span className="font-mono text-xs text-[#8ea0b5]">
                    Click an Invocation to inspect timings &amp; diagnostics
                  </span>
                </div>
                {invocationTree.length === 0 ? (
                  <div className="text-xs text-[#8ea0b5]">No Invocations recorded for this Flow Run.</div>
                ) : (
                  <div className="space-y-2">{renderTreeNodes(invocationTree)}</div>
                )}
              </div>

              {/* Selected Invocation Detail */}
              {selectedInvocation && (
                <div className="space-y-4 border border-[#243041] bg-[#131a24] p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#243041] pb-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <h3 className="font-mono text-sm font-semibold text-[#e6edf5]">
                          {selectedInvocation.step_id} ({selectedInvocation.agent_name}@
                          {selectedInvocation.agent_version})
                        </h3>
                        <StatusBadge status={selectedInvocation.status} />
                      </div>
                      <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-[#8ea0b5]">
                        <span>inv={selectedInvocation.id}</span>
                        {selectedInvocation.sandbox_id && <span>sbx={selectedInvocation.sandbox_id}</span>}
                        {selectedInvocation.parent_invocation_id && (
                          <span>parent={selectedInvocation.parent_invocation_id}</span>
                        )}
                        {selectedInvocation.exit_code !== null && (
                          <span>exit={selectedInvocation.exit_code}</span>
                        )}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => onInspectLogs(selectedInvocation.id)}
                      className="cursor-pointer border border-[#38bdf8]/60 bg-[#38bdf8]/15 px-3 py-1.5 text-xs font-medium text-[#e6edf5] hover:bg-[#38bdf8]/25"
                    >
                      Open Live Logs
                    </button>
                  </div>

                  {selectedInvocation.failure_class && selectedInvocation.failure_code && (
                    <div
                      className="border border-[#f87171]/40 bg-[#f87171]/10 px-3 py-2 font-mono text-xs text-[#f87171]"
                      data-testid="invocation-failure-taxonomy"
                    >
                      Canonical failure: ({selectedInvocation.failure_class},{' '}
                      {selectedInvocation.failure_code})
                      {selectedInvocation.error_message ? ` — ${selectedInvocation.error_message}` : ''}
                    </div>
                  )}

                  <PhaseTimeline timings={selectedInvocation.phase_timings} />

                  {selectedLlmUsage && (
                    <div className="border border-[#243041] bg-[#0c1117] p-3 font-mono text-xs">
                      <div className="mb-1.5 font-semibold text-[#e6edf5]">
                        LLM Token &amp; Cost Summary
                      </div>
                      <div className="flex flex-wrap gap-x-5 gap-y-1 text-[#cbd5e1]">
                        {selectedLlmUsage.model && <span>model={selectedLlmUsage.model}</span>}
                        <span className="tabular-nums">
                          input={selectedLlmUsage.input_tokens.toLocaleString()}
                        </span>
                        <span className="tabular-nums">
                          output={selectedLlmUsage.output_tokens.toLocaleString()}
                        </span>
                        {selectedLlmUsage.estimated_cost_usd !== undefined && (
                          <span className="tabular-nums text-[#34d399]">
                            cost=${selectedLlmUsage.estimated_cost_usd.toFixed(4)}
                          </span>
                        )}
                      </div>
                    </div>
                  )}

                  {/* Diagnostic Bundle */}
                  {selectedInvocation.diagnostic_bundle_key && (
                    <div
                      className="border border-[#f59e0b]/40 bg-[#0c1117] p-3"
                      data-testid="diagnostic-bundle-panel"
                    >
                      <div className="mb-2 flex items-center justify-between">
                        <span className="font-mono text-xs font-semibold text-[#f59e0b]">
                          Diagnostic Bundle
                        </span>
                        <span className="font-mono text-[11px] text-[#8ea0b5]">
                          {selectedInvocation.diagnostic_bundle_key}
                        </span>
                      </div>
                      {loadingDiag ? (
                        <div className="font-mono text-xs text-[#8ea0b5]">
                          Loading Diagnostic Bundle…
                        </div>
                      ) : diagnosticBundle ? (
                        <div className="space-y-2 font-mono text-xs">
                          <div className="flex flex-wrap gap-4 text-[#cbd5e1]">
                            <span>
                              oom_killed:{' '}
                              <strong className={diagnosticBundle.oom_killed ? 'text-[#f87171]' : 'text-[#34d399]'}>
                                {String(diagnosticBundle.oom_killed)}
                              </strong>
                            </span>
                            {diagnosticBundle.cgroup_memory_peak_bytes !== null && (
                              <span className="tabular-nums">
                                peak_mem: {formatBytes(diagnosticBundle.cgroup_memory_peak_bytes)}
                              </span>
                            )}
                            {diagnosticBundle.exit_code !== null && (
                              <span>exit_code: {diagnosticBundle.exit_code}</span>
                            )}
                          </div>
                          {diagnosticBundle.detail && (
                            <p className="text-[#f87171]">{diagnosticBundle.detail}</p>
                          )}
                          {diagnosticBundle.recent_egress_denials.length > 0 && (
                            <div>
                              <div className="text-[#8ea0b5]">Recent egress denials:</div>
                              <ul className="mt-1 list-disc pl-5 text-[#f87171]">
                                {diagnosticBundle.recent_egress_denials.map((d, idx) => (
                                  <li key={idx}>{d}</li>
                                ))}
                              </ul>
                            </div>
                          )}
                          {diagnosticBundle.log_tail && (
                            <div>
                              <div className="text-[#8ea0b5]">Log tail:</div>
                              <pre className="mt-1 max-h-40 overflow-auto border border-[#243041] bg-[#131a24] p-2 text-[11px] text-[#e6edf5]">
                                {diagnosticBundle.log_tail}
                              </pre>
                            </div>
                          )}
                        </div>
                      ) : (
                        <div className="font-mono text-xs text-[#8ea0b5]">
                          Diagnostic Bundle key recorded ({selectedInvocation.diagnostic_bundle_key}).
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

              {/* Artifacts Table */}
              <div className="border border-[#243041] bg-[#131a24] p-4" data-testid="artifacts-section">
                <div className="mb-3 flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-[#e6edf5]">
                    Artifacts ({detail.artifacts.length})
                  </h3>
                  <span className="font-mono text-xs text-[#8ea0b5]">
                    Inline preview capped at 1 MiB (plain-text / JSON / sanitized Markdown)
                  </span>
                </div>
                {detail.artifacts.length === 0 ? (
                  <div className="text-xs text-[#8ea0b5]">No Artifacts harvested for this Flow Run.</div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full border-collapse text-left font-mono text-xs">
                      <thead>
                        <tr className="border-b border-[#243041] text-[#8ea0b5]">
                          <th className="py-1.5 pr-4 font-medium">Path</th>
                          <th className="py-1.5 pr-4 font-medium">Type</th>
                          <th className="py-1.5 pr-4 font-medium">Size</th>
                          <th className="py-1.5 pr-4 font-medium">SHA-256</th>
                          <th className="py-1.5 font-medium">Actions</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#243041]/60">
                        {detail.artifacts.map((art) => (
                          <tr key={art.id} className="hover:bg-[#192230]/40">
                            <td className="py-2 pr-4 text-[#e6edf5]">{art.path}</td>
                            <td className="py-2 pr-4 text-[#8ea0b5]">{art.content_type}</td>
                            <td className="py-2 pr-4 tabular-nums text-[#cbd5e1]">
                              {formatBytes(art.size_bytes)}
                            </td>
                            <td className="py-2 pr-4 text-[#8ea0b5]">{art.sha256.slice(0, 12)}</td>
                            <td className="py-2">
                              <div className="flex items-center gap-3">
                                <button
                                  type="button"
                                  onClick={() => setPreviewArtifact(art)}
                                  className="cursor-pointer text-[#38bdf8] hover:underline"
                                >
                                  Preview
                                </button>
                                <a
                                  href={api.artifactDownloadUrl(art.id)}
                                  download
                                  className="text-[#cbd5e1] hover:text-white hover:underline"
                                >
                                  Download
                                </a>
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </>
          )}
        </section>
      </div>

      {previewArtifact && (
        <ArtifactPreviewModal
          artifact={previewArtifact}
          onClose={() => setPreviewArtifact(null)}
        />
      )}
    </div>
  );
}
