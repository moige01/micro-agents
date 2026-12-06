import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import type { AlertRecord, DeadLetterRecord, EgressAuditItem } from '../types/api';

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

describe('View 5 — Egress Audit Search, Alert Triage & Dead-Letter Replay', () => {
  beforeEach(() => {
    MockEventSource.instances = [];
    window.history.pushState(null, '', '/audit');
    vi.stubGlobal('EventSource', MockEventSource);
  });

  it('searches egress audit with filters & cursor pagination, triages/acks live alerts, and inspects/replays dead letters', async () => {
    const auditPage1: EgressAuditItem[] = [
      {
        timestamp: '2026-12-02T14:10:00Z',
        flow_run_id: 'run_01AUDIT',
        invocation_id: 'inv_01AUDIT',
        host: 'evil.exfil.invalid',
        port: 443,
        method: 'POST',
        decision: 'deny',
        reason: 'sentinel_exfiltration',
        bytes_sent: 0,
        bytes_received: 0,
      },
    ];
    const auditPage2: EgressAuditItem[] = [
      {
        timestamp: '2026-12-02T14:09:00Z',
        flow_run_id: 'run_01AUDIT',
        invocation_id: 'inv_01AUDIT',
        host: 'api.anthropic.com',
        port: 443,
        method: 'POST',
        decision: 'allow',
        reason: null,
        bytes_sent: 2048,
        bytes_received: 8192,
      },
    ];

    const alertsStore: AlertRecord[] = [
      {
        id: 'alt_01EXFIL',
        code: 'sentinel_exfiltration',
        severity: 'critical',
        message: 'Blocked ma_sec token exfiltration to evil.exfil.invalid',
        acknowledged: false,
        created_at: '2026-12-02T14:10:01Z',
      },
      {
        id: 'alt_01BREAKER',
        code: 'spawn_breaker_open',
        severity: 'high',
        message: 'VMM spawn_breaker tripped after 5 consecutive boot faults',
        acknowledged: true,
        created_at: '2026-12-02T13:55:00Z',
      },
    ];

    const dlqStore: DeadLetterRecord[] = [
      {
        id: '01JDLQ00001',
        trigger_name: 'github-pr',
        reason: 'malformed JSON payload at line 1',
        payload_json: { raw: '{bad-json', repo: 'acme/payments', pr_number: 91 },
        replayed: false,
        created_at: '2026-12-02T14:00:00Z',
      },
    ];

    const auditUrls: string[] = [];
    const ackedAlerts: string[] = [];
    const replayedDlqIds: string[] = [];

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
            backend: 'fake',
            runtime_dir: '/var/lib/micro-agents',
            active_bundle_digest: 'sha256:abcd',
            wal_size_bytes: 1024,
            started_at: '2026-12-02T12:00:00Z',
          });
        }
        if (url === '/api/v1/observability/live') {
          return jsonResponse({
            sampled_at: '2026-12-02T14:10:00Z',
            host: {
              total_memory_bytes: 8 * 1024 ** 3,
              available_memory_bytes: 4 * 1024 ** 3,
              cpu_cores: 8,
              disk_free_bytes: 100 * 1024 ** 3,
              pressure_brake_active: false,
            },
            active_sandboxes: [],
            proxy_totals: {
              active_connections: 0,
              requests_allowed: 1,
              requests_denied: 1,
              bytes_sent: 2048,
              bytes_received: 8192,
            },
            history_samples: 1,
            ring_buffer_bytes: 512,
          });
        }
        if (url.startsWith('/api/v1/audit/egress') && method === 'GET') {
          auditUrls.push(url);
          const parsed = new URL(url, 'http://localhost');
          const cursor = parsed.searchParams.get('cursor');
          const decision = parsed.searchParams.get('decision');
          if (cursor === 'cur_page_2') {
            return jsonResponse({ items: auditPage2, next_cursor: null });
          }
          const filtered = decision
            ? auditPage1.filter((e) => e.decision === decision)
            : auditPage1;
          return jsonResponse({
            items: filtered,
            next_cursor: decision ? null : 'cur_page_2',
          });
        }
        if (url.startsWith('/api/v1/alerts') && method === 'GET') {
          return jsonResponse({ items: alertsStore, next_cursor: null });
        }
        const ackMatch = /^\/api\/v1\/alerts\/([^/]+)\/ack$/.exec(url);
        if (ackMatch && method === 'POST') {
          const id = decodeURIComponent(ackMatch[1]);
          ackedAlerts.push(id);
          const item = alertsStore.find((a) => a.id === id);
          if (item) item.acknowledged = true;
          return jsonResponse({ id, acknowledged: true });
        }
        if (url.startsWith('/api/v1/dead-letters') && method === 'GET') {
          return jsonResponse({ items: dlqStore, next_cursor: null });
        }
        const replayMatch = /^\/api\/v1\/dead-letters\/([^/]+)\/replay$/.exec(url);
        if (replayMatch && method === 'POST') {
          const id = decodeURIComponent(replayMatch[1]);
          replayedDlqIds.push(id);
          const item = dlqStore.find((d) => d.id === id);
          if (item) item.replayed = true;
          return jsonResponse(
            {
              status: 'accepted',
              event_id: 'evt_01REPLAYED',
              flow_run_ids: ['run_01REPLAYED'],
            },
            202,
          );
        }
        return jsonResponse({}, 404);
      }),
    );

    render(<App />);

    // Sub-panel 1: Egress Audit Search loads page 1 and supports cursor pagination
    expect(await screen.findByText('evil.exfil.invalid:443')).toBeInTheDocument();
    expect(screen.getByText('sentinel_exfiltration')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /load more/i }));
    expect(await screen.findByText('api.anthropic.com:443')).toBeInTheDocument();
    expect(auditUrls.some((u) => u.includes('cursor=cur_page_2'))).toBe(true);

    // Filter by flow_run_id + decision=deny and host/rule filter
    fireEvent.change(screen.getByLabelText(/flow run id/i), { target: { value: 'run_01AUDIT' } });
    fireEvent.change(screen.getByLabelText(/decision/i), { target: { value: 'deny' } });
    fireEvent.click(screen.getByRole('button', { name: /search/i }));

    await waitFor(() => {
      expect(
        auditUrls.some((u) => u.includes('flow_run_id=run_01AUDIT') && u.includes('decision=deny')),
      ).toBe(true);
    });

    // Sub-panel 2: Runtime Alerts Triage + live SSE alert + Ack
    fireEvent.click(screen.getByRole('tab', { name: /runtime alerts/i }));
    expect(await screen.findByText('sentinel_exfiltration')).toBeInTheDocument();
    expect(screen.getByText(/Blocked ma_sec token exfiltration/i)).toBeInTheDocument();

    act(() => {
      MockEventSource.instances[0].emit(
        'alert.created',
        {
          id: 55,
          event_type: 'alert.created',
          timestamp: '2026-12-02T14:11:00Z',
          payload: {
            id: 'alt_01PRESSURE',
            code: 'host_pressure_brake_active',
            severity: 'critical',
            message: 'Host available RAM dropped below reserve threshold',
            acknowledged: false,
            created_at: '2026-12-02T14:11:00Z',
          },
        },
        '55',
      );
    });

    expect(await screen.findByText('host_pressure_brake_active')).toBeInTheDocument();

    const ackButtons = screen.getAllByRole('button', { name: /acknowledge/i });
    fireEvent.click(ackButtons[0]);

    await waitFor(() => {
      expect(ackedAlerts.length).toBe(1);
    });

    // Sub-panel 3: Dead-Letter Queue inspect & replay
    fireEvent.click(screen.getByRole('tab', { name: /dead-letter queue/i }));
    expect((await screen.findAllByText('01JDLQ00001')).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/malformed JSON payload/i).length).toBeGreaterThanOrEqual(1);

    // Inspect raw payload preview
    expect(screen.getByText(/acme\/payments/)).toBeInTheDocument();

    // Replay dead-letter entry
    fireEvent.click(screen.getByRole('button', { name: /replay event/i }));

    await waitFor(() => {
      expect(replayedDlqIds).toEqual(['01JDLQ00001']);
    });
    expect(await screen.findByText(/run_01REPLAYED/)).toBeInTheDocument();
  });
});
