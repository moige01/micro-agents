import { render, screen, fireEvent, waitFor } from '@testing-library/react';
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

describe('Zero-trust cookie authentication & navigation shell', () => {
  beforeEach(() => {
    MockEventSource.instances = [];
    window.history.pushState(null, '', '/');
    localStorage.clear();
    sessionStorage.clear();
    vi.stubGlobal('EventSource', MockEventSource);
  });

  it('exchanges bearer token for HttpOnly cookie without writing to localStorage or sessionStorage, and signs out cleanly', async () => {
    const setLocalSpy = vi.spyOn(Storage.prototype, 'setItem');
    const calls: Array<{ url: string; method: string; credentials?: RequestCredentials }> = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        calls.push({ url, method, credentials: init?.credentials });

        if (url === '/api/v1/auth/session' && method === 'GET') {
          return jsonResponse({ status: 401, detail: 'unauthenticated' }, 401);
        }
        if (url === '/api/v1/auth/session' && method === 'POST') {
          return jsonResponse({
            subject: 'ops-admin',
            role: 'operator',
            expires_at: '2026-12-03T00:00:00Z',
          });
        }
        if (url === '/api/v1/auth/session' && method === 'DELETE') {
          return new Response(null, { status: 204 });
        }
        if (url === '/api/v1/status') {
          return jsonResponse({
            status: 'ok',
            backend: 'firecracker',
            runtime_dir: '/var/lib/micro-agents',
            active_bundle_digest: 'sha256:abcdef0123456789',
            wal_size_bytes: 4096,
            started_at: '2026-12-02T12:00:00Z',
          });
        }
        if (url === '/api/v1/observability/live') {
          return jsonResponse({
            sampled_at: '2026-12-02T12:01:00Z',
            host: {
              total_memory_bytes: 16 * 1024 ** 3,
              available_memory_bytes: 10 * 1024 ** 3,
              cpu_cores: 8,
              disk_free_bytes: 100 * 1024 ** 3,
              pressure_brake_active: false,
            },
            active_sandboxes: [],
            proxy_totals: {
              active_connections: 0,
              requests_allowed: 0,
              requests_denied: 0,
              bytes_sent: 0,
              bytes_received: 0,
            },
            history_samples: 1,
            ring_buffer_bytes: 512,
          });
        }
        if (url.startsWith('/api/v1/alerts')) {
          return jsonResponse({ items: [], next_cursor: null });
        }
        return jsonResponse({}, 404);
      }),
    );

    render(<App />);

    const tokenInput = await screen.findByLabelText(/operator bearer token/i);
    fireEvent.change(tokenInput, { target: { value: 'tok-super-secret-123' } });
    fireEvent.click(screen.getByRole('button', { name: /sign in/i }));

    // Signed-in shell appears with identity and all 6 navigation views
    expect(await screen.findByTestId('session-identity')).toHaveTextContent('ops-admin (operator)');

    // Verify POST /api/v1/auth/session used credentials: 'same-origin'
    const sessionPost = calls.find((c) => c.url === '/api/v1/auth/session' && c.method === 'POST');
    expect(sessionPost).toBeDefined();
    expect(sessionPost?.credentials).toBe('same-origin');

    // Verify zero localStorage or sessionStorage writes!
    expect(setLocalSpy).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);

    // Verify 6 ADR-0009 views exist and ZERO YAML editing or Secret CRUD UI exists
    expect(screen.getByRole('button', { name: /live fleet/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /flow runs/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /live logs/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /approvals/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /audit & dlq/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /metrics/i })).toBeInTheDocument();
    expect(screen.queryByText(/edit yaml/i)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /secrets/i })).not.toBeInTheDocument();

    // Sign out calls DELETE /api/v1/auth/session and returns to sign-in gate
    fireEvent.click(screen.getByRole('button', { name: /sign out/i }));
    expect(await screen.findByLabelText(/operator bearer token/i)).toBeInTheDocument();

    await waitFor(() => {
      expect(calls.some((c) => c.url === '/api/v1/auth/session' && c.method === 'DELETE')).toBe(true);
    });
  });
});
