import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';

class MockEventSource {
  static instances: MockEventSource[] = [];
  readonly url: string;
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(url: string) {
    this.url = url;
    MockEventSource.instances.push(this);
  }
  addEventListener() {
    // no-op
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

describe('Full 6-View Dashboard E2E — Zero External URLs & Zero LocalStorage Token Persistence', () => {
  beforeEach(() => {
    MockEventSource.instances = [];
    window.localStorage.clear();
    window.sessionStorage.clear();
    window.history.pushState(null, '', '/');
    vi.stubGlobal('EventSource', MockEventSource);
  });

  it('authenticates via cookie exchange, navigates cleanly across all 6 views, emits zero external requests, and leaves localStorage/sessionStorage empty', async () => {
    let authenticated = false;
    const fetchedUrls: string[] = [];

    const setItemLocalSpy = vi.spyOn(Storage.prototype, 'setItem');

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        fetchedUrls.push(url);

        if (url === '/api/v1/auth/session' && method === 'GET') {
          return authenticated
            ? jsonResponse({ subject: 'e2e-admin', role: 'admin' })
            : jsonResponse({ status: 401, detail: 'unauthenticated' }, 401);
        }
        if (url === '/api/v1/auth/session' && method === 'POST') {
          authenticated = true;
          return jsonResponse({
            subject: 'e2e-admin',
            role: 'admin',
            expires_at: '2026-12-03T12:00:00Z',
          });
        }
        if (url === '/api/v1/status') {
          return jsonResponse({
            status: 'ok',
            backend: 'fake',
            runtime_dir: '/var/lib/micro-agents',
            active_bundle_digest: 'sha256:0011223344',
            wal_size_bytes: 2048,
            started_at: '2026-12-02T12:00:00Z',
          });
        }
        if (url === '/api/v1/observability/live') {
          return jsonResponse({
            sampled_at: '2026-12-02T15:00:00Z',
            host: {
              total_memory_bytes: 16 * 1024 ** 3,
              available_memory_bytes: 12 * 1024 ** 3,
              cpu_cores: 8,
              disk_free_bytes: 200 * 1024 ** 3,
              pressure_brake_active: false,
            },
            active_sandboxes: [],
            proxy_totals: {
              active_connections: 0,
              requests_allowed: 4,
              requests_denied: 0,
              bytes_sent: 1024,
              bytes_received: 4096,
            },
            history_samples: 5,
            ring_buffer_bytes: 1024,
            spawn_breaker_open: false,
            scheduler_queue_depth: 0,
            max_queue_depth: 200,
          });
        }
        if (url.startsWith('/api/v1/alerts')) {
          return jsonResponse({ items: [], next_cursor: null });
        }
        if (url.startsWith('/api/v1/flow-runs')) {
          return jsonResponse({ items: [], next_cursor: null });
        }
        if (url === '/api/v1/flows') {
          return jsonResponse({ bundle_digest: 'sha256:0011223344', items: [] });
        }
        if (url.startsWith('/api/v1/actions')) {
          return jsonResponse({ items: [], next_cursor: null });
        }
        if (url.startsWith('/api/v1/audit/egress')) {
          return jsonResponse({ items: [], next_cursor: null });
        }
        if (url.startsWith('/api/v1/dead-letters')) {
          return jsonResponse({ items: [], next_cursor: null });
        }
        if (url.startsWith('/api/v1/observability/timeseries')) {
          const parsed = new URL(url, 'http://localhost');
          return jsonResponse({
            metric: parsed.searchParams.get('metric') ?? 'sandbox_exec_seconds',
            step_secs: Number(parsed.searchParams.get('step') ?? '60'),
            points: [],
          });
        }
        return jsonResponse({}, 404);
      }),
    );

    render(<App />);

    // 1. Cookie sign-in via AuthGate
    const tokenInput = await screen.findByLabelText(/operator bearer token/i);
    fireEvent.change(tokenInput, { target: { value: 'tok-e2e-secret' } });
    fireEvent.click(screen.getByRole('button', { name: /sign in/i }));

    // View 1 — Live Fleet
    expect(await screen.findByRole('heading', { name: /live host & sandbox fleet/i })).toBeInTheDocument();

    // View 2 — Flow Runs
    fireEvent.click(screen.getByRole('button', { name: /flow runs/i }));
    expect(await screen.findByRole('heading', { name: /flow run inspector/i })).toBeInTheDocument();

    // View 3 — Live Logs
    fireEvent.click(screen.getByRole('button', { name: /live logs/i }));
    expect(await screen.findByRole('heading', { name: /live & archived invocation logs/i })).toBeInTheDocument();

    // View 4 — Approvals
    fireEvent.click(screen.getByRole('button', { name: /approvals/i }));
    expect(await screen.findByRole('heading', { name: /action approval inbox/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /approve all/i })).not.toBeInTheDocument();

    // View 5 — Audit & DLQ
    fireEvent.click(screen.getByRole('button', { name: /audit & dlq/i }));
    expect(await screen.findByRole('heading', { name: /egress audit, alerts & dead-letter queue/i })).toBeInTheDocument();

    // View 6 — Rollups
    fireEvent.click(screen.getByRole('button', { name: /metrics/i }));
    expect(await screen.findByRole('heading', { name: /historical 1m \/ 1h rollup charts/i })).toBeInTheDocument();

    await waitFor(() => {
      expect(fetchedUrls.some((u) => u.startsWith('/api/v1/observability/timeseries'))).toBe(true);
    });

    // Strict zero-external-network-URL invariant: every fetch & EventSource URL is relative same-origin
    for (const url of fetchedUrls) {
      expect(url.startsWith('/api/v1/')).toBe(true);
      expect(url).not.toMatch(/^https?:\/\//i);
    }
    expect(MockEventSource.instances).toHaveLength(1);
    expect(MockEventSource.instances[0].url).toBe('/api/v1/events/stream');

    // Strict zero-localStorage / zero-sessionStorage invariant (bearer token never persisted in Web Storage)
    expect(setItemLocalSpy).not.toHaveBeenCalled();
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);

    // No YAML editor or Secret CRUD UI anywhere
    expect(screen.queryByText(/secret/i, { selector: 'button' })).not.toBeInTheDocument();
    expect(screen.queryByText(/edit yaml/i)).not.toBeInTheDocument();
  });
});
