import type { PhaseTimings } from '../types/api';
import { formatDurationMs, totalPhaseMs } from '../utils/format';

interface PhaseTimelineProps {
  timings: PhaseTimings;
}

interface PhaseSpec {
  key: keyof PhaseTimings;
  label: string;
  color: string;
}

const PHASES: PhaseSpec[] = [
  { key: 'queue_wait_ms', label: 'queue_wait_ms', color: '#94a3b8' },
  { key: 'image_prep_ms', label: 'image_prep_ms', color: '#60a5fa' },
  { key: 'workspace_prep_ms', label: 'workspace_prep_ms', color: '#818cf8' },
  { key: 'boot_ms', label: 'boot_ms', color: '#38bdf8' },
  { key: 'exec_ms', label: 'exec_ms', color: '#34d399' },
  { key: 'harvest_ms', label: 'harvest_ms', color: '#f59e0b' },
  { key: 'teardown_ms', label: 'teardown_ms', color: '#a78bfa' },
];

export function PhaseTimeline({ timings }: PhaseTimelineProps) {
  const total = totalPhaseMs(timings);

  return (
    <div className="space-y-2.5" data-testid="phase-timeline">
      <div className="flex items-center justify-between text-xs">
        <span className="font-medium text-[#e6edf5]">7-phase lifecycle timings</span>
        <span className="font-mono tabular-nums text-[#8ea0b5]">
          Total: {formatDurationMs(total)}
        </span>
      </div>

      <div
        className="flex h-3 w-full overflow-hidden border border-[#243041] bg-[#0c1117]"
        aria-label="Invocation lifecycle phase bar"
      >
        {total > 0 ? (
          PHASES.map((phase) => {
            const val = timings[phase.key] ?? 0;
            if (val <= 0) return null;
            const pct = Math.max(1.5, (val / total) * 100);
            return (
              <div
                key={phase.key}
                title={`${phase.label}: ${formatDurationMs(val)}`}
                style={{ width: `${pct}%`, backgroundColor: phase.color }}
                className="h-full border-r border-[#0c1117] last:border-r-0"
              />
            );
          })
        ) : (
          <div className="h-full w-full bg-[#192230]" />
        )}
      </div>

      <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4 lg:grid-cols-7">
        {PHASES.map((phase) => {
          const val = timings[phase.key];
          return (
            <div
              key={phase.key}
              className="border border-[#243041] bg-[#0c1117] px-2 py-1.5"
            >
              <div className="flex items-center gap-1.5">
                <span
                  className="h-2 w-2 shrink-0 rounded-full"
                  style={{ backgroundColor: phase.color }}
                  aria-hidden="true"
                />
                <span className="truncate font-mono text-[11px] text-[#8ea0b5]">
                  {phase.label}
                </span>
              </div>
              <div className="mt-0.5 font-mono text-xs font-medium tabular-nums text-[#e6edf5]">
                {formatDurationMs(val)}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
