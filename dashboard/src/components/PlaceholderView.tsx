interface PlaceholderViewProps {
  title: string;
  endpointHint: string;
  summary: string;
}

export function PlaceholderView({ title, endpointHint, summary }: PlaceholderViewProps) {
  return (
    <section className="max-w-2xl border border-[#243041] bg-[#131a24] p-6">
      <div className="flex items-center justify-between gap-3 border-b border-[#243041] pb-3">
        <h1 className="text-base font-semibold text-[#e6edf5]">{title}</h1>
        <span className="border border-[#243041] bg-[#0c1117] px-2 py-0.5 font-mono text-xs text-[#8ea0b5]">
          Scheduled in #31
        </span>
      </div>
      <p className="mt-3 text-sm leading-relaxed text-[#8ea0b5]">{summary}</p>
      <div className="mt-4 border border-[#243041] bg-[#0c1117] px-3 py-2 font-mono text-xs text-[#cbd5e1]">
        API backing route: {endpointHint}
      </div>
    </section>
  );
}
