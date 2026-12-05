import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, ApiClientError } from '../api/client';
import {
  MultiLineSvgChart,
  StackedBarSvgChart,
  mergeQuantilePoints,
  type StackedBarBucket,
} from '../components/SvgCharts';
import type { FailureClass, QuantilePoint } from '../types/api';

type WindowPresetId = '1h' | '6h' | '24h' | '7d' | '30d';
type StepSecs = 60 | 3600;

interface WindowPreset {
  id: WindowPresetId;
  hours: number;
  defaultStep: StepSecs;
}

const WINDOW_PRESETS: WindowPreset[] = [
  { id: '1h', hours: 1, defaultStep: 60 },
  { id: '6h', hours: 6, defaultStep: 60 },
  { id: '24h', hours: 24, defaultStep: 60 },
  { id: '7d', hours: 24 * 7, defaultStep: 3600 },
  { id: '30d', hours: 24 * 30, defaultStep: 3600 },
];

interface PhaseMetricDef {
  id: string;
  label: string;
  metric: string;
  color: string;
}

const LIFECYCLE_PHASES: PhaseMetricDef[] = [
  { id: 'queue_wait', label: 'queue_wait', metric: 'sandbox_queue_wait_seconds', color: '#94a3b8' },
  { id: 'image_prep', label: 'image_prep', metric: 'sandbox_image_prep_seconds', color: '#60a5fa' },
  { id: 'workspace_prep', label: 'workspace_prep', metric: 'sandbox_workspace_prep_seconds', color: '#818cf8' },
  { id: 'boot', label: 'boot', metric: 'sandbox_boot_seconds', color: '#38bdf8' },
  { id: 'exec', label: 'exec', metric: 'sandbox_exec_seconds', color: '#34d399' },
  { id: 'harvest', label: 'harvest', metric: 'sandbox_harvest_seconds', color: '#f59e0b' },
  { id: 'teardown', label: 'teardown', metric: 'sandbox_teardown_seconds', color: '#a78bfa' },
];

interface FailureClassMeta {
  id: FailureClass;
  label: string;
  color: string;
}

const FAILURE_CLASSES: FailureClassMeta[] = [
  { id: 'infra', label: 'infra', color: '#f87171' },
  { id: 'resource', label: 'resource', color: '#fb923c' },
  { id: 'agent', label: 'agent', color: '#f59e0b' },
  { id: 'policy', label: 'policy', color: '#e879f9' },
  { id: 'connector', label: 'connector', color: '#818cf8' },
  { id: 'cancelled', label: 'cancelled', color: '#94a3b8' },
];

function formatSeconds(secs: number | null): string {
  if (secs === null || !Number.isFinite(secs)) return '—';
  if (secs < 1) return `${Math.round(secs * 1000)} ms`;
  if (secs < 60) return `${secs.toFixed(2)} s`;
  const mins = Math.floor(secs / 60);
  const rem = (secs % 60).toFixed(1);
  return `${mins}m ${rem}s`;
}

function formatInteger(val: number): string {
  return Math.round(val).toLocaleString('en-US');
}

function formatUsd(val: number): string {
  return `$${val.toFixed(2)}`;
}

function sumPoints(points: QuantilePoint[]): number {
  return points.reduce((acc, p) => acc + (Number.isFinite(p.sum) ? p.sum : 0), 0);
}

export function RollupsView() {
  const [windowId, setWindowId] = useState<WindowPresetId>('24h');
  const [stepSecs, setStepSecs] = useState<StepSecs>(60);
  const [selectedPhaseId, setSelectedPhaseId] = useState<string>('exec');
  const [agentFilter, setAgentFilter] = useState('');
  const [flowFilter, setFlowFilter] = useState('');

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [latencyPoints, setLatencyPoints] = useState<QuantilePoint[]>([]);
  const [throughputPoints, setThroughputPoints] = useState<QuantilePoint[]>([]);
  const [failureSeries, setFailureSeries] = useState<Record<FailureClass, QuantilePoint[]>>({
    infra: [],
    resource: [],
    agent: [],
    policy: [],
    connector: [],
    cancelled: [],
  });
  const [llmInputPoints, setLlmInputPoints] = useState<QuantilePoint[]>([]);
  const [llmOutputPoints, setLlmOutputPoints] = useState<QuantilePoint[]>([]);
  const [llmCostPoints, setLlmCostPoints] = useState<QuantilePoint[]>([]);

  const activePhase = useMemo(
    () => LIFECYCLE_PHASES.find((p) => p.id === selectedPhaseId) ?? LIFECYCLE_PHASES[4],
    [selectedPhaseId],
  );

  const loadRollups = useCallback(async () => {
    setLoading(true);
    setError(null);

    const preset = WINDOW_PRESETS.find((w) => w.id === windowId) ?? WINDOW_PRESETS[2];
    const endDate = new Date();
    const startDate = new Date(endDate.getTime() - preset.hours * 3600 * 1000);
    const baseQuery = {
      start: startDate.toISOString(),
      end: endDate.toISOString(),
      step: stepSecs,
      agent: agentFilter.trim() || undefined,
      flow: flowFilter.trim() || undefined,
    };

    try {
      const [
        latencyRes,
        throughputRes,
        llmInRes,
        llmOutRes,
        llmCostRes,
        ...failureResults
      ] = await Promise.all([
        api.queryTimeseries({ ...baseQuery, metric: activePhase.metric }),
        api.queryTimeseries({ ...baseQuery, metric: 'invocations_total' }),
        api.queryTimeseries({ ...baseQuery, metric: 'llm_input_tokens_total' }),
        api.queryTimeseries({ ...baseQuery, metric: 'llm_output_tokens_total' }),
        api.queryTimeseries({ ...baseQuery, metric: 'llm_estimated_cost_usd_total' }),
        ...FAILURE_CLASSES.map((fc) =>
          api.queryTimeseries({
            ...baseQuery,
            metric: 'invocation_failures_total',
            failure_class: fc.id,
          }),
        ),
      ]);

      setLatencyPoints(latencyRes.points);
      setThroughputPoints(throughputRes.points);
      setLlmInputPoints(llmInRes.points);
      setLlmOutputPoints(llmOutRes.points);
      setLlmCostPoints(llmCostRes.points);

      const nextFailures: Record<FailureClass, QuantilePoint[]> = {
        infra: [],
        resource: [],
        agent: [],
        policy: [],
        connector: [],
        cancelled: [],
      };
      FAILURE_CLASSES.forEach((fc, idx) => {
        nextFailures[fc.id] = failureResults[idx]?.points ?? [];
      });
      setFailureSeries(nextFailures);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : 'Failed to load rollup timeseries.');
    } finally {
      setLoading(false);
    }
  }, [windowId, stepSecs, activePhase.metric, agentFilter, flowFilter]);

  useEffect(() => {
    void loadRollups();
  }, [loadRollups]);

  // Exact merged fixed-bucket quantiles across the selected window
  const mergedP50 = useMemo(() => mergeQuantilePoints(latencyPoints, 0.5), [latencyPoints]);
  const mergedP95 = useMemo(() => mergeQuantilePoints(latencyPoints, 0.95), [latencyPoints]);
  const mergedP99 = useMemo(() => mergeQuantilePoints(latencyPoints, 0.99), [latencyPoints]);
  const totalLatencySamples = useMemo(
    () => latencyPoints.reduce((acc, p) => acc + p.count, 0),
    [latencyPoints],
  );

  // Build aligned throughput + 6 failure-class stacked bar buckets
  const failureTotals = useMemo(() => {
    const out: Record<FailureClass, number> = {
      infra: 0,
      resource: 0,
      agent: 0,
      policy: 0,
      connector: 0,
      cancelled: 0,
    };
    for (const fc of FAILURE_CLASSES) {
      out[fc.id] = Math.round(sumPoints(failureSeries[fc.id]));
    }
    return out;
  }, [failureSeries]);

  const totalInvocations = useMemo(() => Math.round(sumPoints(throughputPoints)), [throughputPoints]);
  const totalFailures = useMemo(
    () => Object.values(failureTotals).reduce((a, b) => a + b, 0),
    [failureTotals],
  );

  const throughputBuckets = useMemo<StackedBarBucket[]>(() => {
    const tsSet = new Set<string>();
    for (const p of throughputPoints) tsSet.add(p.timestamp);
    for (const fc of FAILURE_CLASSES) {
      for (const p of failureSeries[fc.id]) tsSet.add(p.timestamp);
    }
    const timestamps = Array.from(tsSet).sort();
    const totalByTs = new Map(throughputPoints.map((p) => [p.timestamp, p.sum]));
    const failMaps = new Map<FailureClass, Map<string, number>>();
    for (const fc of FAILURE_CLASSES) {
      failMaps.set(fc.id, new Map(failureSeries[fc.id].map((p) => [p.timestamp, p.sum])));
    }

    return timestamps.map((ts) => {
      let failedInBucket = 0;
      const failSegs = FAILURE_CLASSES.map((fc) => {
        const val = failMaps.get(fc.id)?.get(ts) ?? 0;
        failedInBucket += val;
        return { key: fc.id, label: fc.label, color: fc.color, value: val };
      });
      const succeededInBucket = Math.max(0, (totalByTs.get(ts) ?? 0) - failedInBucket);
      return {
        timestamp: ts,
        segments: [
          { key: 'succeeded', label: 'succeeded', color: '#34d399', value: succeededInBucket },
          ...failSegs,
        ],
      };
    });
  }, [throughputPoints, failureSeries]);

  // Build aligned LLM token + cost trend buckets
  const totalInputTokens = useMemo(() => sumPoints(llmInputPoints), [llmInputPoints]);
  const totalOutputTokens = useMemo(() => sumPoints(llmOutputPoints), [llmOutputPoints]);
  const totalCostUsd = useMemo(() => sumPoints(llmCostPoints), [llmCostPoints]);

  const llmBuckets = useMemo<StackedBarBucket[]>(() => {
    const tsSet = new Set<string>();
    for (const p of llmInputPoints) tsSet.add(p.timestamp);
    for (const p of llmOutputPoints) tsSet.add(p.timestamp);
    for (const p of llmCostPoints) tsSet.add(p.timestamp);
    const timestamps = Array.from(tsSet).sort();

    const inMap = new Map(llmInputPoints.map((p) => [p.timestamp, p.sum]));
    const outMap = new Map(llmOutputPoints.map((p) => [p.timestamp, p.sum]));
    const costMap = new Map(llmCostPoints.map((p) => [p.timestamp, p.sum]));

    return timestamps.map((ts) => ({
      timestamp: ts,
      segments: [
        { key: 'input', label: 'Input tokens', color: '#38bdf8', value: inMap.get(ts) ?? 0 },
        { key: 'output', label: 'Output tokens', color: '#a78bfa', value: outMap.get(ts) ?? 0 },
      ],
      overlayValue: costMap.get(ts) ?? 0,
    }));
  }, [llmInputPoints, llmOutputPoints, llmCostPoints]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#e6edf5]">
            Historical 1m / 1h Rollup Charts
          </h1>
          <p className="text-xs text-[#8ea0b5]">
            Local SQLite fixed-bucket rollups ({stepSecs === 60 ? 'telemetry_1m_YYYY-Www.db' : 'telemetry_1h.db'}) — zero external Prometheus required
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadRollups()}
          className="cursor-pointer border border-[#243041] bg-[#131a24] px-3 py-1.5 text-xs font-medium text-[#e6edf5] hover:border-[#38bdf8]/60"
        >
          Refresh
        </button>
      </div>

      {/* Controls Strip: Window, Step, Low-cardinality Agent / Flow filters */}
      <section
        aria-label="Rollup query controls"
        className="flex flex-wrap items-end justify-between gap-3 border border-[#243041] bg-[#131a24] p-4"
      >
        <div className="flex flex-wrap items-center gap-4">
          <div>
            <div className="mb-1 text-[11px] text-[#8ea0b5]">Time window</div>
            <div className="flex flex-wrap gap-1">
              {WINDOW_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => {
                    setWindowId(preset.id);
                    if (preset.id === '30d') {
                      setStepSecs(3600);
                    }
                  }}
                  className={`cursor-pointer border px-2.5 py-1 font-mono text-xs ${
                    windowId === preset.id
                      ? 'border-[#38bdf8]/60 bg-[#192230] font-semibold text-[#38bdf8]'
                      : 'border-[#243041] bg-[#0c1117] text-[#8ea0b5] hover:text-[#e6edf5]'
                  }`}
                >
                  {preset.id}
                </button>
              ))}
            </div>
          </div>

          <div>
            <div className="mb-1 text-[11px] text-[#8ea0b5]">Rollup step</div>
            <div className="flex gap-1">
              <button
                type="button"
                onClick={() => setStepSecs(60)}
                className={`cursor-pointer border px-2.5 py-1 font-mono text-xs ${
                  stepSecs === 60
                    ? 'border-[#38bdf8]/60 bg-[#192230] font-semibold text-[#38bdf8]'
                    : 'border-[#243041] bg-[#0c1117] text-[#8ea0b5] hover:text-[#e6edf5]'
                }`}
              >
                1m step
              </button>
              <button
                type="button"
                onClick={() => setStepSecs(3600)}
                className={`cursor-pointer border px-2.5 py-1 font-mono text-xs ${
                  stepSecs === 3600
                    ? 'border-[#38bdf8]/60 bg-[#192230] font-semibold text-[#38bdf8]'
                    : 'border-[#243041] bg-[#0c1117] text-[#8ea0b5] hover:text-[#e6edf5]'
                }`}
              >
                1h step
              </button>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-end gap-2">
          <div>
            <label htmlFor="rollup-agent-filter" className="block text-[11px] text-[#8ea0b5]">
              Agent filter
            </label>
            <input
              id="rollup-agent-filter"
              type="text"
              value={agentFilter}
              onChange={(e) => setAgentFilter(e.target.value)}
              placeholder="code-reviewer"
              className="mt-1 w-36 border border-[#243041] bg-[#0c1117] px-2.5 py-1 font-mono text-xs text-[#e6edf5] placeholder-[#6f8299]"
            />
          </div>
          <div>
            <label htmlFor="rollup-flow-filter" className="block text-[11px] text-[#8ea0b5]">
              Flow filter
            </label>
            <input
              id="rollup-flow-filter"
              type="text"
              value={flowFilter}
              onChange={(e) => setFlowFilter(e.target.value)}
              placeholder="pr-review"
              className="mt-1 w-36 border border-[#243041] bg-[#0c1117] px-2.5 py-1 font-mono text-xs text-[#e6edf5] placeholder-[#6f8299]"
            />
          </div>
        </div>
      </section>

      {error && (
        <div
          role="alert"
          className="border border-[#f87171]/50 bg-[#f87171]/10 px-4 py-3 text-xs text-[#f87171]"
        >
          {error}
        </div>
      )}

      {/* (a) 7-Phase Latency Quantiles (merged p50 / p95 / p99) */}
      <section aria-label="Lifecycle phase latency quantiles" className="border border-[#243041] bg-[#131a24] p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[#e6edf5]">
              Lifecycle Phase Latency Quantiles ({activePhase.metric})
            </h2>
            <p className="text-xs text-[#8ea0b5]">
              Exact merged fixed-bucket histogram quantiles (p50 / p95 / p99) across the 7 Sandbox lifecycle phases
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 font-mono text-xs tabular-nums">
            <span data-testid="quantile-summary-p50" className="text-[#34d399]">
              p50 {formatSeconds(mergedP50)}
            </span>
            <span data-testid="quantile-summary-p95" className="text-[#f59e0b]">
              p95 {formatSeconds(mergedP95)}
            </span>
            <span data-testid="quantile-summary-p99" className="text-[#f87171]">
              p99 {formatSeconds(mergedP99)}
            </span>
            <span className="text-[#8ea0b5]">{formatInteger(totalLatencySamples)} samples</span>
          </div>
        </div>

        {/* 7 Lifecycle Phase Selector */}
        <div className="flex flex-wrap gap-1.5" role="group" aria-label="Lifecycle phase selector">
          {LIFECYCLE_PHASES.map((phase) => {
            const active = phase.id === selectedPhaseId;
            return (
              <button
                key={phase.id}
                type="button"
                aria-pressed={active}
                onClick={() => setSelectedPhaseId(phase.id)}
                className={`flex cursor-pointer items-center gap-1.5 border px-2.5 py-1 font-mono text-xs ${
                  active
                    ? 'border-[#38bdf8]/60 bg-[#192230] text-[#e6edf5]'
                    : 'border-[#243041] bg-[#0c1117] text-[#8ea0b5] hover:text-[#e6edf5]'
                }`}
              >
                <span
                  className="h-2 w-2 rounded-full"
                  style={{ backgroundColor: phase.color }}
                  aria-hidden="true"
                />
                {phase.label}
              </button>
            );
          })}
        </div>

        {loading && latencyPoints.length === 0 ? (
          <div className="flex h-56 items-center justify-center bg-[#0c1117] font-mono text-xs text-[#8ea0b5]">
            Loading quantile rollups…
          </div>
        ) : (
          <MultiLineSvgChart
            testId="svg-latency-quantiles-chart"
            ariaLabel={`Latency quantiles p50, p95, p99 for ${activePhase.label}`}
            timestamps={latencyPoints.map((p) => p.timestamp)}
            series={[
              {
                id: 'p50',
                label: 'p50',
                color: '#34d399',
                values: latencyPoints.map((p) => p.p50),
              },
              {
                id: 'p95',
                label: 'p95',
                color: '#f59e0b',
                values: latencyPoints.map((p) => p.p95),
              },
              {
                id: 'p99',
                label: 'p99',
                color: '#f87171',
                values: latencyPoints.map((p) => p.p99),
              },
            ]}
            formatY={(v) => formatSeconds(v)}
          />
        )}
      </section>

      {/* (b) Invocation Throughput & Failure-Class Breakdown */}
      <section aria-label="Invocation throughput and failure breakdown" className="border border-[#243041] bg-[#131a24] p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[#e6edf5]">
              Invocation Throughput &amp; Failure-Class Breakdown
            </h2>
            <p className="text-xs text-[#8ea0b5]">
              Succeeded throughput paired with canonical 6-class failure distribution
            </p>
          </div>
          <div className="flex items-center gap-4 font-mono text-xs tabular-nums">
            <span className="text-[#34d399]">Total: {formatInteger(totalInvocations)}</span>
            <span className={totalFailures > 0 ? 'text-[#f87171]' : 'text-[#8ea0b5]'}>
              Failures: {formatInteger(totalFailures)}
            </span>
          </div>
        </div>

        <StackedBarSvgChart
          testId="svg-throughput-failures-chart"
          ariaLabel="Invocation throughput and failure class breakdown chart"
          buckets={throughputBuckets}
          formatY={formatInteger}
        />

        <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
          {FAILURE_CLASSES.map((fc) => (
            <div
              key={fc.id}
              data-testid={`failure-class-${fc.id}`}
              className="border border-[#243041] bg-[#0c1117] px-3 py-2"
            >
              <div className="flex items-center gap-1.5">
                <span
                  className="h-2 w-2 rounded-full"
                  style={{ backgroundColor: fc.color }}
                  aria-hidden="true"
                />
                <span className="font-mono text-[11px] text-[#8ea0b5]">{fc.label}</span>
              </div>
              <div className="mt-1 font-mono text-sm font-semibold tabular-nums text-[#e6edf5]">
                {formatInteger(failureTotals[fc.id])}
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* (c) LLM Token & Estimated USD Cost Trends */}
      <section aria-label="LLM token and cost trends" className="border border-[#243041] bg-[#131a24] p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[#e6edf5]">
              LLM Token Volume &amp; Estimated Cost Trends
            </h2>
            <p className="text-xs text-[#8ea0b5]">
              Input/output tokens (bars) with estimated USD spend overlay (amber line)
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-4 font-mono text-xs tabular-nums">
            <span data-testid="llm-total-input-tokens" className="text-[#38bdf8]">
              In: {formatInteger(totalInputTokens)}
            </span>
            <span data-testid="llm-total-output-tokens" className="text-[#a78bfa]">
              Out: {formatInteger(totalOutputTokens)}
            </span>
            <span data-testid="llm-total-cost-usd" className="font-semibold text-[#f59e0b]">
              Est. cost: {formatUsd(totalCostUsd)}
            </span>
          </div>
        </div>

        <StackedBarSvgChart
          testId="svg-llm-usage-chart"
          ariaLabel="LLM input and output token volume with estimated USD cost trend"
          buckets={llmBuckets}
          formatY={formatInteger}
          overlayLabel="Est. USD"
          overlayColor="#f59e0b"
          formatOverlay={formatUsd}
        />
      </section>
    </div>
  );
}
