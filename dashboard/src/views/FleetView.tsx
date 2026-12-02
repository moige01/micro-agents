import { useMemo } from 'react';
import { StatusBadge } from '../components/StatusBadge';
import type { AlertRecord, LiveFleetResponse, SandboxLiveSample } from '../types/api';
import { formatBytes, formatDurationMs, formatTimestamp } from '../utils/format';

interface FleetViewProps {
  fleet: LiveFleetResponse | null;
  alerts: AlertRecord[];
  loading: boolean;
  error: string | null;
  onAckAlert: (alertId: string) => Promise<void>;
  onRefresh: () => void;
  onInspectLogs: (invocationId: string) => void;
}

interface SandboxGroup {
  flowName: string;
  agentName: string;
  sandboxes: SandboxLiveSample[];
}

export function FleetView({
  fleet,
  alerts,
  loading,
  error,
  onAckAlert,
  onRefresh,
  onInspectLogs,
}: FleetViewProps) {
  const unackedAlerts = useMemo(
    () => alerts.filter((a) => !a.acknowledged),
    [alerts],
  );

  const sandboxGroups = useMemo<SandboxGroup[]>(() => {
    if (!fleet) return [];
    const map = new Map<string, SandboxGroup>();
    for (const sbx of fleet.active_sandboxes) {
      const key = `${sbx.flow_name}::${sbx.agent_name}`;
      const existing = map.get(key);
      if (existing) {
        existing.sandboxes.push(sbx);
      } else {
        map.set(key, {
          flowName: sbx.flow_name,
          agentName: sbx.agent_name,
          sandboxes: [sbx],
        });
      }
    }
    return Array.from(map.values()).sort((a, b) =>
      `${a.flowName}/${a.agentName}`.localeCompare(`${b.flowName}/${b.agentName}`),
    );
  }, [fleet]);

  const memTotal = fleet?.host.total_memory_bytes ?? 0;
  const memAvail = fleet?.host.available_memory_bytes ?? 0;
  const memUsed = Math.max(0, memTotal - memAvail);
  const memPct = memTotal > 0 ? Math.min(100, Math.round((memUsed / memTotal) * 100)) : 0;

  const pressureActive = fleet?.host.pressure_brake_active ?? false;
  const breakerOpen = fleet?.spawn_breaker_open ?? false;
  const queueDepth = fleet?.scheduler_queue_depth ?? 0;
  const maxQueue = fleet?.max_queue_depth ?? 200;
  const consultRatioPct = Math.round((fleet?.consultation_headroom_ratio ?? 0.2) * 100);
  const consultMinRam = fleet?.consultation_min_memory_mib ?? 512;
  const consultMinVcpu = fleet?.consultation_min_vcpus ?? 1;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#e6edf5]">
            Live Host &amp; Sandbox Fleet
          </h1>
          <p className="text-xs text-[#8ea0b5]">
            Real-time host resource utilization, scheduler safety brakes, active alerts, and MicroVM Sandboxes
          </p>
        </div>
        <div className="flex items-center gap-3 text-xs">
          {fleet && (
            <span className="font-mono tabular-nums text-[#8ea0b5]">
              Sampled {formatTimestamp(fleet.sampled_at)}
            </span>
          )}
          <button
            type="button"
            onClick={onRefresh}
            className="cursor-pointer border border-[#243041] bg-[#131a24] px-3 py-1.5 font-medium text-[#e6edf5] hover:border-[#38bdf8]/60"
          >
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="border border-[#f87171]/40 bg-[#f87171]/10 px-4 py-3 text-sm text-[#f87171]"
        >
          {error}
        </div>
      )}

      {loading && !fleet ? (
        <div className="border border-[#243041] bg-[#131a24] p-6 font-mono text-xs text-[#8ea0b5]">
          Loading live host telemetry…
        </div>
      ) : (
        <>
          {/* Host Utilization Strip */}
          <section aria-label="Host utilization" className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="border border-[#243041] bg-[#131a24] p-4">
              <div className="text-xs text-[#8ea0b5]">Host Memory</div>
              <div className="mt-1 flex items-baseline justify-between">
                <span className="font-mono text-lg font-semibold tabular-nums text-[#e6edf5]">
                  {memPct}%
                </span>
                <span className="font-mono text-xs tabular-nums text-[#8ea0b5]">
                  {formatBytes(memUsed)} / {formatBytes(memTotal)}
                </span>
              </div>
              <div className="mt-2 h-1.5 w-full bg-[#0c1117]">
                <div
                  className={`h-full ${memPct >= 85 ? 'bg-[#f87171]' : memPct >= 70 ? 'bg-[#f59e0b]' : 'bg-[#38bdf8]'}`}
                  style={{ width: `${memPct}%` }}
                />
              </div>
            </div>

            <div className="border border-[#243041] bg-[#131a24] p-4">
              <div className="text-xs text-[#8ea0b5]">CPU &amp; Disk Headroom</div>
              <div className="mt-1 flex items-baseline justify-between">
                <span className="font-mono text-lg font-semibold tabular-nums text-[#e6edf5]">
                  {fleet?.host.cpu_cores ?? 0} cores
                </span>
                <span className="font-mono text-xs tabular-nums text-[#8ea0b5]">
                  {formatBytes(fleet?.host.disk_free_bytes ?? 0)} free
                </span>
              </div>
              <div className="mt-2 font-mono text-xs text-[#8ea0b5]">
                Active Sandboxes:{' '}
                <span className="tabular-nums text-[#e6edf5]">
                  {fleet?.active_sandboxes.length ?? 0}
                </span>
              </div>
            </div>

            <div className="border border-[#243041] bg-[#131a24] p-4">
              <div className="text-xs text-[#8ea0b5]">Safety Brakes</div>
              <div className="mt-2 space-y-1.5 text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-[#cbd5e1]">Pressure brake</span>
                  <StatusBadge status={pressureActive ? 'open' : 'closed'} />
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-[#cbd5e1]">Spawn circuit breaker</span>
                  <StatusBadge status={breakerOpen ? 'open' : 'closed'} />
                </div>
              </div>
            </div>

            <div className="border border-[#243041] bg-[#131a24] p-4">
              <div className="text-xs text-[#8ea0b5]">Scheduler &amp; Consultation Headroom</div>
              <div className="mt-2 space-y-1 text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-[#cbd5e1]">Queue depth</span>
                  <span className="font-mono tabular-nums text-[#e6edf5]">
                    {queueDepth} / {maxQueue}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-[#cbd5e1]">Consult reserve</span>
                  <span className="font-mono tabular-nums text-[#38bdf8]">
                    {consultRatioPct}% (min {consultMinRam} MiB / {consultMinVcpu} vCPU)
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-[#cbd5e1]">Proxy reqs (ok/deny)</span>
                  <span className="font-mono tabular-nums text-[#e6edf5]">
                    {fleet?.proxy_totals.requests_allowed ?? 0} /{' '}
                    <span className={(fleet?.proxy_totals.requests_denied ?? 0) > 0 ? 'text-[#f87171]' : ''}>
                      {fleet?.proxy_totals.requests_denied ?? 0}
                    </span>
                  </span>
                </div>
              </div>
            </div>
          </section>

          {/* Active Runtime Alerts */}
          <section aria-label="Active runtime alerts" className="border border-[#243041] bg-[#131a24]">
            <div className="flex items-center justify-between border-b border-[#243041] px-4 py-3">
              <h2 className="text-sm font-semibold text-[#e6edf5]">
                Runtime Alerts ({unackedAlerts.length} active)
              </h2>
              <span className="font-mono text-xs tabular-nums text-[#8ea0b5]">
                {alerts.length} total recorded
              </span>
            </div>
            {unackedAlerts.length === 0 ? (
              <div className="px-4 py-4 text-xs text-[#8ea0b5]">
                No unacknowledged Runtime alerts. All host invariants nominal.
              </div>
            ) : (
              <ul className="divide-y divide-[#243041]">
                {unackedAlerts.map((alert) => (
                  <li
                    key={alert.id}
                    className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex items-center gap-2">
                        <StatusBadge status={alert.severity} />
                        <span className="font-mono text-xs font-semibold text-[#e6edf5]">
                          {alert.code}
                        </span>
                        <span className="font-mono text-xs text-[#8ea0b5]">
                          {formatTimestamp(alert.created_at)}
                        </span>
                      </div>
                      <p className="text-sm text-[#cbd5e1]">{alert.message}</p>
                    </div>
                    <button
                      type="button"
                      onClick={() => void onAckAlert(alert.id)}
                      className="cursor-pointer border border-[#243041] bg-[#192230] px-2.5 py-1 text-xs font-medium text-[#e6edf5] hover:border-[#38bdf8]/60"
                    >
                      Acknowledge
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </section>

          {/* Active Sandboxes Grouped by Flow / Micro Agent */}
          <section aria-label="Active sandboxes" className="border border-[#243041] bg-[#131a24]">
            <div className="flex items-center justify-between border-b border-[#243041] px-4 py-3">
              <h2 className="text-sm font-semibold text-[#e6edf5]">
                Active Sandboxes by Flow &amp; Micro Agent
              </h2>
              <span className="font-mono text-xs tabular-nums text-[#8ea0b5]">
                {sandboxGroups.length} group(s)
              </span>
            </div>

            {sandboxGroups.length === 0 ? (
              <div className="px-4 py-6 text-center text-xs text-[#8ea0b5]">
                No active MicroVM Sandboxes currently executing. Trigger a Flow Run to observe live 1s–2s telemetry here.
              </div>
            ) : (
              <div className="divide-y divide-[#243041]">
                {sandboxGroups.map((group) => (
                  <div key={`${group.flowName}::${group.agentName}`} className="p-4">
                    <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-[#38bdf8]">
                          {group.flowName}
                        </span>
                        <span className="text-xs text-[#5c6f85]">/</span>
                        <span className="font-mono text-xs font-semibold text-[#e6edf5]">
                          {group.agentName}
                        </span>
                      </div>
                      <span className="font-mono text-xs tabular-nums text-[#8ea0b5]">
                        {group.sandboxes.length} active
                      </span>
                    </div>

                    <div className="overflow-x-auto">
                      <table className="w-full border-collapse text-left font-mono text-xs">
                        <thead>
                          <tr className="border-b border-[#243041] text-[#8ea0b5]">
                            <th className="py-1.5 pr-4 font-medium">Sandbox ID</th>
                            <th className="py-1.5 pr-4 font-medium">Invocation</th>
                            <th className="py-1.5 pr-4 font-medium">Memory (cur / peak)</th>
                            <th className="py-1.5 pr-4 font-medium">CPU</th>
                            <th className="py-1.5 pr-4 font-medium">Scratch</th>
                            <th className="py-1.5 pr-4 font-medium">Egress (ok/deny)</th>
                            <th className="py-1.5 font-medium">Logs</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#243041]/60">
                          {group.sandboxes.map((sbx) => (
                            <tr key={sbx.sandbox_id} className="hover:bg-[#192230]/50">
                              <td className="py-2 pr-4 text-[#e6edf5]">
                                {sbx.sandbox_id}
                                {sbx.oom_killed && (
                                  <span className="ml-2 rounded bg-[#f87171]/20 px-1.5 py-0.5 text-[10px] text-[#f87171]">
                                    OOM
                                  </span>
                                )}
                              </td>
                              <td className="py-2 pr-4 text-[#cbd5e1]">{sbx.invocation_id}</td>
                              <td className="py-2 pr-4 tabular-nums text-[#e6edf5]">
                                {formatBytes(sbx.memory_current_bytes)} /{' '}
                                <span className="text-[#8ea0b5]">{formatBytes(sbx.memory_peak_bytes)}</span>
                              </td>
                              <td className="py-2 pr-4 tabular-nums text-[#e6edf5]">
                                {formatDurationMs(sbx.cpu_time_ms)}
                              </td>
                              <td className="py-2 pr-4 tabular-nums text-[#cbd5e1]">
                                {formatBytes(sbx.scratch_bytes)}
                              </td>
                              <td className="py-2 pr-4 tabular-nums">
                                <span className="text-[#34d399]">{sbx.proxy.requests_allowed}</span>
                                {' / '}
                                <span className={sbx.proxy.requests_denied > 0 ? 'text-[#f87171]' : 'text-[#8ea0b5]'}>
                                  {sbx.proxy.requests_denied}
                                </span>
                              </td>
                              <td className="py-2">
                                <button
                                  type="button"
                                  onClick={() => onInspectLogs(sbx.invocation_id)}
                                  className="cursor-pointer text-[#38bdf8] hover:underline"
                                >
                                  Tail logs
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
