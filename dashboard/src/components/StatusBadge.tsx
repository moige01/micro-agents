interface StatusBadgeProps {
  status: string;
}

const STYLE_MAP: Record<string, string> = {
  succeeded: 'border-[#34d399]/40 bg-[#34d399]/10 text-[#34d399]',
  approved: 'border-[#34d399]/40 bg-[#34d399]/10 text-[#34d399]',
  allow: 'border-[#34d399]/40 bg-[#34d399]/10 text-[#34d399]',
  replayed: 'border-[#34d399]/40 bg-[#34d399]/10 text-[#34d399]',
  ok: 'border-[#34d399]/40 bg-[#34d399]/10 text-[#34d399]',
  closed: 'border-[#34d399]/40 bg-[#34d399]/10 text-[#34d399]',
  running: 'border-[#38bdf8]/40 bg-[#38bdf8]/10 text-[#38bdf8]',
  executing: 'border-[#38bdf8]/40 bg-[#38bdf8]/10 text-[#38bdf8]',
  preparing: 'border-[#38bdf8]/40 bg-[#38bdf8]/10 text-[#38bdf8]',
  queued: 'border-[#8ea0b5]/40 bg-[#8ea0b5]/10 text-[#cbd5e1]',
  pending: 'border-[#8ea0b5]/40 bg-[#8ea0b5]/10 text-[#cbd5e1]',
  waiting_approval: 'border-[#f59e0b]/40 bg-[#f59e0b]/10 text-[#f59e0b]',
  warning: 'border-[#f59e0b]/40 bg-[#f59e0b]/10 text-[#f59e0b]',
  high: 'border-[#f59e0b]/40 bg-[#f59e0b]/10 text-[#f59e0b]',
  info: 'border-[#38bdf8]/40 bg-[#38bdf8]/10 text-[#38bdf8]',
  failed: 'border-[#f87171]/40 bg-[#f87171]/10 text-[#f87171]',
  rejected: 'border-[#f87171]/40 bg-[#f87171]/10 text-[#f87171]',
  deny: 'border-[#f87171]/40 bg-[#f87171]/10 text-[#f87171]',
  timed_out: 'border-[#f87171]/40 bg-[#f87171]/10 text-[#f87171]',
  critical: 'border-[#f87171]/40 bg-[#f87171]/10 text-[#f87171]',
  open: 'border-[#f87171]/40 bg-[#f87171]/10 text-[#f87171]',
  rejected_capacity: 'border-[#f87171]/40 bg-[#f87171]/10 text-[#f87171]',
  cancelled: 'border-[#8ea0b5]/40 bg-[#192230] text-[#8ea0b5]',
  interrupted: 'border-[#f59e0b]/40 bg-[#f59e0b]/10 text-[#f59e0b]',
};

export function StatusBadge({ status }: StatusBadgeProps) {
  const key = status.toLowerCase();
  const tone = STYLE_MAP[key] ?? 'border-[#243041] bg-[#192230] text-[#cbd5e1]';
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-xs font-medium ${tone}`}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" aria-hidden="true" />
      {status}
    </span>
  );
}
