import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { api, ApiClientError } from '../api/client';
import type { LogEntry, LogStreamKind } from '../types/api';
import { formatLogTime } from '../utils/format';

interface LogsViewProps {
  invocationId?: string;
  onSelectInvocation: (invocationId: string) => void;
}

type LogRow =
  | { kind: 'entry'; id: string; entry: LogEntry }
  | { kind: 'lagged'; id: string; skipped: number };

const ROW_HEIGHT_PX = 24;
const VIEWPORT_HEIGHT_PX = 480;
const OVERSCAN_ROWS = 12;

export function LogsView({ invocationId, onSelectInvocation }: LogsViewProps) {
  const [inputId, setInputId] = useState(invocationId ?? '');
  const [mode, setMode] = useState<'live' | 'archived'>('live');
  const [streamFilter, setStreamFilter] = useState<'all' | LogStreamKind>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [paused, setPaused] = useState(false);

  const [rows, setRows] = useState<LogRow[]>([]);
  const [totalLagged, setTotalLagged] = useState(0);
  const [streamState, setStreamState] = useState<'idle' | 'connecting' | 'streaming' | 'ended' | 'error'>('idle');
  const [error, setError] = useState<string | null>(null);

  const [scrollTop, setScrollTop] = useState(0);
  const viewportRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (invocationId) {
      setInputId(invocationId);
    }
  }, [invocationId]);

  useEffect(() => {
    if (!invocationId) {
      setRows([]);
      setTotalLagged(0);
      setStreamState('idle');
      setError(null);
      return;
    }

    setRows([]);
    setTotalLagged(0);
    setError(null);

    if (mode === 'archived') {
      let cancelled = false;
      setStreamState('connecting');
      api
        .getInvocationLogsSnapshot(invocationId)
        .then((res) => {
          if (cancelled) return;
          const mapped: LogRow[] = res.entries.map((entry) => ({
            kind: 'entry',
            id: `e-${entry.seq}`,
            entry,
          }));
          setRows(mapped);
          setStreamState('ended');
        })
        .catch((err) => {
          if (cancelled) return;
          setError(err instanceof ApiClientError ? err.message : 'Failed to load archived logs.');
          setStreamState('error');
        });
      return () => {
        cancelled = true;
      };
    }

    // Live per-Invocation SSE stream (`/api/v1/invocations/{id}/logs?follow=true`)
    if (typeof EventSource === 'undefined') {
      setError('EventSource is not available in this environment.');
      setStreamState('error');
      return;
    }

    setStreamState('connecting');
    const es = new EventSource(
      `/api/v1/invocations/${encodeURIComponent(invocationId)}/logs?follow=true`,
      { withCredentials: true },
    );

    es.onopen = () => {
      setStreamState('streaming');
    };

    es.addEventListener('log', (ev: Event) => {
      const me = ev as MessageEvent<string>;
      try {
        const entry = JSON.parse(me.data) as LogEntry;
        setStreamState('streaming');
        setRows((prev) => [
          ...prev,
          { kind: 'entry', id: `e-${entry.seq}-${prev.length}`, entry },
        ]);
      } catch {
        // Ignore malformed frame
      }
    });

    es.addEventListener('lagged', (ev: Event) => {
      const me = ev as MessageEvent<string>;
      let skipped = 1;
      try {
        const parsed = JSON.parse(me.data) as { skipped?: number };
        if (typeof parsed.skipped === 'number' && parsed.skipped > 0) {
          skipped = parsed.skipped;
        }
      } catch {
        // Default to 1 skipped frame
      }
      setTotalLagged((prev) => prev + skipped);
      setRows((prev) => [
        ...prev,
        { kind: 'lagged', id: `lag-${prev.length}-${skipped}`, skipped },
      ]);
    });

    es.addEventListener('end', () => {
      setStreamState('ended');
      es.close();
    });

    es.onerror = () => {
      setStreamState((cur) => (cur === 'ended' ? 'ended' : 'error'));
      es.close();
    };

    return () => {
      es.close();
    };
  }, [invocationId, mode]);

  const filteredRows = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return rows.filter((row) => {
      if (row.kind === 'lagged') return true;
      if (streamFilter !== 'all' && row.entry.stream !== streamFilter) return false;
      if (q && !row.entry.text.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [rows, streamFilter, searchQuery]);

  // Auto-scroll to bottom when live entries arrive unless paused
  useEffect(() => {
    if (paused) return;
    const el = viewportRef.current;
    if (!el) return;
    const maxScroll = Math.max(0, filteredRows.length * ROW_HEIGHT_PX - VIEWPORT_HEIGHT_PX);
    el.scrollTop = maxScroll;
    setScrollTop(maxScroll);
  }, [filteredRows.length, paused]);

  const totalHeight = filteredRows.length * ROW_HEIGHT_PX;
  const maxScrollTop = Math.max(0, totalHeight - VIEWPORT_HEIGHT_PX);
  const clampedScrollTop = Math.min(scrollTop, maxScrollTop);
  const visibleCount = Math.ceil(VIEWPORT_HEIGHT_PX / ROW_HEIGHT_PX);
  const startIndex = Math.max(0, Math.floor(clampedScrollTop / ROW_HEIGHT_PX) - OVERSCAN_ROWS);
  const endIndex = Math.min(filteredRows.length, startIndex + visibleCount + OVERSCAN_ROWS * 2);
  const visibleRows = filteredRows.slice(startIndex, endIndex);

  function handleViewportScroll() {
    const el = viewportRef.current;
    if (!el) return;
    const nextTop = el.scrollTop;
    setScrollTop(nextTop);
    const maxScroll = Math.max(0, totalHeight - VIEWPORT_HEIGHT_PX);
    // Pause auto-scroll when the operator scrolls upward away from the live tail
    if (maxScroll - nextTop > ROW_HEIGHT_PX * 2) {
      setPaused(true);
    }
  }

  function handleJumpToBottom() {
    setPaused(false);
    const el = viewportRef.current;
    if (!el) return;
    const maxScroll = Math.max(0, totalHeight - VIEWPORT_HEIGHT_PX);
    el.scrollTop = maxScroll;
    setScrollTop(maxScroll);
  }

  function handleConnectSubmit(ev: FormEvent) {
    ev.preventDefault();
    const trimmed = inputId.trim();
    if (trimmed) {
      onSelectInvocation(trimmed);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#e6edf5]">
            Live &amp; Archived Invocation Logs
          </h1>
          <p className="text-xs text-[#8ea0b5]">
            On-demand Port 5004 SSE log streaming &amp; Object Store archive viewer with virtualized rendering
          </p>
        </div>

        <form onSubmit={handleConnectSubmit} className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={inputId}
            onChange={(e) => setInputId(e.target.value)}
            placeholder="inv_01..."
            aria-label="Invocation ID"
            className="w-60 border border-[#243041] bg-[#131a24] px-3 py-1.5 font-mono text-xs text-[#e6edf5] placeholder:text-[#5c6f85]"
          />
          <button
            type="submit"
            className="cursor-pointer border border-[#38bdf8]/60 bg-[#38bdf8]/15 px-3 py-1.5 text-xs font-medium text-[#e6edf5] hover:bg-[#38bdf8]/25"
          >
            Open logs
          </button>
        </form>
      </div>

      {/* Controls Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border border-[#243041] bg-[#131a24] px-4 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex border border-[#243041]">
            <button
              type="button"
              onClick={() => setMode('live')}
              className={`cursor-pointer px-2.5 py-1 font-medium ${
                mode === 'live' ? 'bg-[#38bdf8]/20 text-[#38bdf8]' : 'bg-[#0c1117] text-[#8ea0b5]'
              }`}
            >
              Live SSE
            </button>
            <button
              type="button"
              onClick={() => setMode('archived')}
              className={`cursor-pointer border-l border-[#243041] px-2.5 py-1 font-medium ${
                mode === 'archived' ? 'bg-[#38bdf8]/20 text-[#38bdf8]' : 'bg-[#0c1117] text-[#8ea0b5]'
              }`}
            >
              Archived snapshot
            </button>
          </div>

          <div className="inline-flex border border-[#243041]" role="group" aria-label="Stream filter">
            {(['all', 'stdout', 'stderr'] as const).map((kind) => (
              <button
                key={kind}
                type="button"
                onClick={() => setStreamFilter(kind)}
                className={`cursor-pointer border-r border-[#243041] px-2.5 py-1 font-mono last:border-r-0 ${
                  streamFilter === kind
                    ? 'bg-[#192230] text-[#e6edf5]'
                    : 'bg-[#0c1117] text-[#8ea0b5] hover:text-[#e6edf5]'
                }`}
              >
                {kind}
              </button>
            ))}
          </div>

          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search logs…"
            aria-label="Search logs"
            className="w-48 border border-[#243041] bg-[#0c1117] px-2.5 py-1 font-mono text-xs text-[#e6edf5] placeholder:text-[#5c6f85]"
          />
        </div>

        <div className="flex items-center gap-3">
          <span className="font-mono tabular-nums text-[#8ea0b5]">
            {filteredRows.length.toLocaleString()} lines • {streamState}
          </span>
          <button
            type="button"
            onClick={() => (paused ? handleJumpToBottom() : setPaused(true))}
            className={`cursor-pointer border px-2.5 py-1 font-medium ${
              paused
                ? 'border-[#f59e0b]/60 bg-[#f59e0b]/15 text-[#f59e0b]'
                : 'border-[#243041] bg-[#0c1117] text-[#cbd5e1]'
            }`}
          >
            {paused ? 'Paused (Resume tail)' : 'Auto-scroll: On'}
          </button>
        </div>
      </div>

      {/* Prominent Lagged(n) Gap Banner */}
      {totalLagged > 0 && (
        <div
          role="alert"
          data-testid="log-lagged-banner"
          className="flex items-center justify-between gap-3 border border-[#f59e0b]/60 bg-[#f59e0b]/15 px-4 py-2.5 text-sm text-[#f59e0b]"
        >
          <span className="font-mono font-semibold">
            Lagged({totalLagged}): {totalLagged} live log frame(s) were skipped because the client fell behind.
          </span>
          <button
            type="button"
            onClick={() => setMode('archived')}
            className="cursor-pointer border border-[#f59e0b]/60 px-2.5 py-1 text-xs font-medium text-[#f59e0b] hover:bg-[#f59e0b]/20"
          >
            Load archived snapshot
          </button>
        </div>
      )}

      {error && (
        <div role="alert" className="border border-[#f87171]/40 bg-[#f87171]/10 px-4 py-3 text-sm text-[#f87171]">
          {error}
        </div>
      )}

      {/* Virtualized Log Viewport */}
      <div className="border border-[#243041] bg-[#0c1117]">
        {!invocationId ? (
          <div className="p-8 text-center text-xs text-[#8ea0b5]">
            Enter an Invocation ID above or click &ldquo;Tail logs&rdquo; / &ldquo;Open Live Logs&rdquo; from the Fleet or Flow Runs views.
          </div>
        ) : (
          <div
            ref={viewportRef}
            onScroll={handleViewportScroll}
            data-testid="virtualized-log-viewport"
            style={{ height: `${VIEWPORT_HEIGHT_PX}px` }}
            className="relative overflow-y-auto font-mono text-xs"
          >
            <div style={{ height: `${Math.max(totalHeight, VIEWPORT_HEIGHT_PX)}px`, position: 'relative' }}>
              <div
                style={{
                  transform: `translateY(${startIndex * ROW_HEIGHT_PX}px)`,
                  position: 'absolute',
                  left: 0,
                  right: 0,
                  top: 0,
                }}
              >
                {visibleRows.map((row) => {
                  if (row.kind === 'lagged') {
                    return (
                      <div
                        key={row.id}
                        style={{ height: `${ROW_HEIGHT_PX}px` }}
                        className="flex items-center border-y border-[#f59e0b]/40 bg-[#f59e0b]/10 px-3 text-[#f59e0b]"
                      >
                        --- Lagged({row.skipped}): missed {row.skipped} live log frame(s) ---
                      </div>
                    );
                  }
                  const { entry } = row;
                  const isErr = entry.stream === 'stderr';
                  return (
                    <div
                      key={row.id}
                      style={{ height: `${ROW_HEIGHT_PX}px` }}
                      className="flex items-center gap-3 overflow-hidden whitespace-pre px-3 hover:bg-[#192230]/50"
                    >
                      <span className="w-12 shrink-0 text-right tabular-nums text-[#5c6f85]">
                        #{entry.seq}
                      </span>
                      <span className="w-24 shrink-0 tabular-nums text-[#6f8299]">
                        {formatLogTime(entry.ts_ms)}
                      </span>
                      <span
                        className={`w-12 shrink-0 ${
                          isErr ? 'text-[#f87171]' : 'text-[#38bdf8]'
                        }`}
                      >
                        {entry.stream}
                      </span>
                      <span className={`truncate ${isErr ? 'text-[#fca5a5]' : 'text-[#e6edf5]'}`}>
                        {entry.text.replace(/\r?\n$/, '')}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
