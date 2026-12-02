import { act, fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { LogsView } from '../views/LogsView';

class MockLogEventSource {
  static latest: MockLogEventSource | null = null;
  readonly url: string;
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  private listeners = new Map<string, Array<(ev: MessageEvent) => void>>();

  constructor(url: string) {
    this.url = url;
    MockLogEventSource.latest = this;
  }

  addEventListener(type: string, cb: (ev: MessageEvent) => void) {
    const list = this.listeners.get(type) ?? [];
    list.push(cb);
    this.listeners.set(type, list);
  }

  emit(type: string, data: unknown) {
    const handlers = this.listeners.get(type) ?? [];
    const ev = { data: JSON.stringify(data) } as MessageEvent;
    for (const h of handlers) {
      h(ev);
    }
  }

  close() {
    // no-op
  }
}

describe('View 3 — Live & Archived Invocation Log Viewer', () => {
  beforeEach(() => {
    MockLogEventSource.latest = null;
    vi.stubGlobal('EventSource', MockLogEventSource);
  });

  it('virtualizes large log streams, filters stdout/stderr + search, toggles pause-on-scroll, and shows prominent Lagged(n) banners', async () => {
    const onSelect = vi.fn();
    render(<LogsView invocationId="inv_01LIVE" onSelectInvocation={onSelect} />);

    expect(MockLogEventSource.latest).not.toBeNull();
    expect(MockLogEventSource.latest?.url).toBe('/api/v1/invocations/inv_01LIVE/logs?follow=true');

    // Emit 250 log frames + a Lagged(17) gap notice
    act(() => {
      MockLogEventSource.latest?.onopen?.();
      for (let seq = 1; seq <= 250; seq += 1) {
        MockLogEventSource.latest?.emit('log', {
          invocation_id: 'inv_01LIVE',
          stream: seq % 10 === 0 ? 'stderr' : 'stdout',
          seq,
          ts_ms: 1_700_000_000_000 + seq * 100,
          text: seq === 240 ? 'CRITICAL: marker line on stderr\n' : `line number ${seq}\n`,
        });
      }
      MockLogEventSource.latest?.emit('lagged', { skipped: 17 });
    });

    // Prominent Lagged(17) gap banner must be visible
    const banner = await screen.findByTestId('log-lagged-banner');
    expect(banner).toHaveTextContent('Lagged(17)');

    // Virtualization check: total count is 251 (250 frames + 1 lagged row),
    // but far fewer than 250 DOM row nodes are rendered inside the viewport
    const viewport = screen.getByTestId('virtualized-log-viewport');
    const renderedSeqSpans = viewport.querySelectorAll('span.w-12.text-right');
    expect(renderedSeqSpans.length).toBeLessThan(80);
    expect(renderedSeqSpans.length).toBeGreaterThan(5);

    // Pause-on-scroll toggle works
    const pauseBtn = screen.getByRole('button', { name: /auto-scroll: on/i });
    fireEvent.click(pauseBtn);
    expect(screen.getByRole('button', { name: /paused \(resume tail\)/i })).toBeInTheDocument();

    // Filter to stderr + search
    fireEvent.click(screen.getByRole('button', { name: /^stderr$/i }));
    fireEvent.change(screen.getByLabelText(/search logs/i), { target: { value: 'CRITICAL' } });
    expect(screen.getByText(/CRITICAL: marker line on stderr/i)).toBeInTheDocument();
  });
});
