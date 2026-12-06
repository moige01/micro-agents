import { act, render, screen, fireEvent } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';

class MockEventSource {
  static instances: MockEventSource[] = [];
  readonly url: string;
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  private listeners = new Map<string, Array<(ev: MessageEvent) => void>>();

  constructor(url: string) {
    this.url = url;
    MockEventSource.instances.push(this);
  }

  addEventListener(type: string, cb: (ev: MessageEvent) => void) {
    const list = this.listeners.get(type) ?? [];
    list.push(cb);
    this.listeners.set(type, list);
  }

  emit(type: string, data: unknown, lastEventId = '1') {
    const handlers = this.listeners.get(type) ?? [];
    const ev = { data: JSON.stringify(data), lastEventId } as MessageEvent;
    for (const h of handlers) {
      h(ev);
    }
  }

  close() {
    // no-op
  }
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('View 1 — Live Host & Sandbox Fleet Overview + Single Multiplexed SSE', () => {
  beforeEach(() => {
    MockEventSource.instances = [];
    window.history.pushState(null, '', '/fleet');
    vi.stubGlobal('EventSource', MockEventSource);
  });

  it('renders host telemetry, safety brakes, sandboxes grouped by Flow/Agent, and receives live SSE alerts over one EventSource', async () => {
    const ackedIds: string[] = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = init?.method ?? 'GET';

        if (url === '/api/v1/auth/session' && method === 'GET') {
          return jsonResponse({ subject: 'sre', role: 'operator' });
        }
        if (url === '/api/v1/status') {
          return jsonResponse({
            status: 'ok',
            backend: 'firecracker',
            runtime_dir: '/var/lib/micro-agents',
            active_bundle_digest: 'sha256:1111222233334444',
            wal_size_bytes: 8192,
            started_at: '2026-12-02T12:00:00Z',
          });
        }
        if (url === '/api/v1/observability/live') {
          return jsonResponse({
            sampled_at: '2026-12-02T12:05:00Z',
            host: {
              total_memory_bytes: 16 * 1024 ** 3,
              available_memory_bytes: 8 * 1024 ** 3,
              cpu_cores: 12,
              disk_free_bytes: 250 * 1024 ** 3,
              pressure_brake_active: false,
            },
            active_sandboxes: [
              {
                sandbox_id: 'sbx_01ALPHA',
                invocation_id: 'inv_01REV',
                agent_name: 'code-reviewer',
                flow_name: 'pr-review',
                memory_current_bytes: 256 * 1024 ** 2,
                memory_peak_bytes: 384 * 1024 ** 2,
                cpu_time_ms: 1420,
                oom_killed: false,
                scratch_bytes: 42 * 1024 ** 2,
                proxy: {
                  active_connections: 1,
                  requests_allowed: 14,
                  requests_denied: 0,
                  bytes_sent: 1024,
                  bytes_received: 8192,
                },
              },
              {
                sandbox_id: 'sbx_01BETA',
                invocation_id: 'inv_01SHERIFF',
                agent_name: 'sheriff',
                flow_name: 'pr-review',
                memory_current_bytes: 128 * 1024 ** 2,
                memory_peak_bytes: 192 * 1024 ** 2,
                cpu_time_ms: 650,
                oom_killed: false,
                scratch_bytes: 16 * 1024 ** 2,
                proxy: {
                  active_connections: 0,
                  requests_allowed: 3,
                  requests_denied: 1,
                  bytes_sent: 512,
                  bytes_received: 1024,
                },
              },
            ],
            proxy_totals: {
              active_connections: 1,
              requests_allowed: 17,
              requests_denied: 1,
              bytes_sent: 1536,
              bytes_received: 9216,
            },
            history_samples: 10,
            ring_buffer_bytes: 4096,
            spawn_breaker_open: false,
            scheduler_queue_depth: 3,
            max_queue_depth: 200,
            consultation_headroom_ratio: 0.2,
            consultation_min_memory_mib: 512,
            consultation_min_vcpus: 1,
          });
        }
        if (url.startsWith('/api/v1/alerts') && method === 'GET') {
          return jsonResponse({ items: [], next_cursor: null });
        }
        if (url.endsWith('/ack') && method === 'POST') {
          const match = /\/alerts\/([^/]+)\/ack/.exec(url);
          if (match) ackedIds.push(match[1]);
          return jsonResponse({ id: match?.[1] ?? '', acknowledged: true });
        }
        return jsonResponse({}, 404);
      }),
    );

    render(<App />);

    // Host metrics & scheduler queue depth + consultation headroom
    expect(await screen.findByText('12 cores')).toBeInTheDocument();
    expect(screen.getByText('50%')).toBeInTheDocument();
    expect(screen.getByText('3 / 200')).toBeInTheDocument();
    expect(screen.getByText(/20% \(min 512 MiB \/ 1 vCPU\)/i)).toBeInTheDocument();

    // Active Sandboxes grouped by Flow / Micro Agent
    expect(screen.getByText('code-reviewer')).toBeInTheDocument();
    expect(screen.getByText('sheriff')).toBeInTheDocument();
    expect(screen.getByText('sbx_01ALPHA')).toBeInTheDocument();
    expect(screen.getByText('sbx_01BETA')).toBeInTheDocument();

    // Exactly ONE multiplexed EventSource connected to /api/v1/events/stream
    expect(MockEventSource.instances).toHaveLength(1);
    expect(MockEventSource.instances[0].url).toBe('/api/v1/events/stream');

    // Push a live `alert.created` SSE event and verify live update + ack
    act(() => {
      MockEventSource.instances[0].onopen?.();
      MockEventSource.instances[0].emit(
        'alert.created',
        {
          id: 42,
          event_type: 'alert.created',
          timestamp: '2026-12-02T12:06:00Z',
          payload: {
            id: 'alt_01EXFIL',
            code: 'sentinel_exfiltration',
            severity: 'critical',
            message: 'Blocked ma_sec token exfiltration to evil.example',
            acknowledged: false,
            created_at: '2026-12-02T12:06:00Z',
          },
        },
        '42',
      );
    });

    expect(await screen.findByText('sentinel_exfiltration')).toBeInTheDocument();
    expect(screen.getByText(/Blocked ma_sec token exfiltration/i)).toBeInTheDocument();
    expect(screen.getByTestId('sse-status')).toHaveTextContent('#42');

    fireEvent.click(screen.getByRole('button', { name: /acknowledge/i }));
    expect(await screen.findByText(/no unacknowledged runtime alerts/i)).toBeInTheDocument();
    expect(ackedIds).toEqual(['alt_01EXFIL']);
  });
});
