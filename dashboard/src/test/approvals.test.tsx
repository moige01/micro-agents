import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import type { ActionRecord } from '../types/api';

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

function makeAction(overrides: Partial<ActionRecord> = {}): ActionRecord {
  return {
    id: 'act_01APPROVAL01',
    flow_run_id: 'run_01PR42',
    step_id: 'post-approval',
    connector: 'github',
    capability: 'vcs.pr.create_review',
    status: 'waiting_approval',
    target_json: {
      repo: 'acme/payments',
      pr_number: 42,
      commit_sha: '9f8e7d6c5b4a3210fedcba9876543210abcdef12',
    },
    params_json: {
      verdict: 'approve',
      summary: 'Idempotency guard verified on checkout handler.',
      comments: [{ path: 'src/checkout.rs', line: 88, body: 'Looks clean.' }],
    },
    idempotency_key: 'idem:run_01PR42:post-approval',
    result_json: null,
    error_message: null,
    created_at: '2026-12-02T14:00:00Z',
    updated_at: '2026-12-02T14:00:00Z',
    ...overrides,
  };
}

function installBaseFetchMock(
  actionsById: Map<string, ActionRecord>,
  options?: {
    onApprove?: (id: string) => Response | Promise<Response>;
    onReject?: (id: string, reason: string | undefined) => Response | Promise<Response>;
    onResubmit?: (id: string) => Response | Promise<Response>;
  },
) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/auth/session' && method === 'GET') {
        return jsonResponse({ subject: 'reviewer', role: 'operator' });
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
          sampled_at: '2026-12-02T14:00:00Z',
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
            requests_allowed: 0,
            requests_denied: 0,
            bytes_sent: 0,
            bytes_received: 0,
          },
          history_samples: 1,
          ring_buffer_bytes: 512,
        });
      }
      if (url.startsWith('/api/v1/alerts') && method === 'GET') {
        return jsonResponse({ items: [], next_cursor: null });
      }
      if (url.startsWith('/api/v1/actions') && method === 'GET') {
        const parsed = new URL(url, 'http://localhost');
        const statusFilter = parsed.searchParams.get('status');
        const items = Array.from(actionsById.values()).filter((a) =>
          statusFilter ? a.status === statusFilter : true,
        );
        return jsonResponse({ items, next_cursor: null });
      }

      const approveMatch = /^\/api\/v1\/actions\/([^/]+)\/approve$/.exec(url);
      if (approveMatch && method === 'POST') {
        const id = decodeURIComponent(approveMatch[1]);
        if (options?.onApprove) {
          return await options.onApprove(id);
        }
        const existing = actionsById.get(id);
        if (!existing) return jsonResponse({ status: 404, detail: 'Not found' }, 404);
        const updated: ActionRecord = { ...existing, status: 'succeeded' };
        actionsById.set(id, updated);
        return jsonResponse(updated);
      }

      const rejectMatch = /^\/api\/v1\/actions\/([^/]+)\/reject$/.exec(url);
      if (rejectMatch && method === 'POST') {
        const id = decodeURIComponent(rejectMatch[1]);
        const body = init?.body ? (JSON.parse(String(init.body)) as { reason?: string }) : {};
        if (options?.onReject) {
          return await options.onReject(id, body.reason);
        }
        const existing = actionsById.get(id);
        if (!existing) return jsonResponse({ status: 404, detail: 'Not found' }, 404);
        const updated: ActionRecord = {
          ...existing,
          status: 'rejected',
          error_message: body.reason ?? 'Rejected by operator',
        };
        actionsById.set(id, updated);
        return jsonResponse(updated);
      }

      const resubmitMatch = /^\/api\/v1\/actions\/([^/]+)\/resubmit$/.exec(url);
      if (resubmitMatch && method === 'POST') {
        const id = decodeURIComponent(resubmitMatch[1]);
        if (options?.onResubmit) {
          return await options.onResubmit(id);
        }
        const existing = actionsById.get(id);
        if (!existing) return jsonResponse({ status: 404, detail: 'Not found' }, 404);
        const updated: ActionRecord = {
          ...existing,
          status: 'waiting_approval',
          error_message: null,
        };
        actionsById.set(id, updated);
        return jsonResponse(updated);
      }

      return jsonResponse({}, 404);
    }),
  );
}

describe('View 4 — Pending Action Approval Inbox', () => {
  beforeEach(() => {
    MockEventSource.instances = [];
    window.history.pushState(null, '', '/approvals');
    vi.stubGlobal('EventSource', MockEventSource);
  });

  it('displays host-bound target and payload, forbids bulk approve-all, and executes single-Action approve, reject with reason, and resubmit', async () => {
    const pending1 = makeAction();
    const rejected1 = makeAction({
      id: 'act_01REJECTED02',
      flow_run_id: 'run_01PR43',
      status: 'rejected',
      target_json: { repo: 'acme/billing', pr_number: 77, commit_sha: 'deadbeef12345678' },
      error_message: 'Need additional migration test',
    });
    const actionsById = new Map<string, ActionRecord>([
      [pending1.id, pending1],
      [rejected1.id, rejected1],
    ]);

    const approvedIds: string[] = [];
    const rejectedCalls: Array<{ id: string; reason?: string }> = [];
    const resubmittedIds: string[] = [];

    installBaseFetchMock(actionsById, {
      onApprove: (id) => {
        approvedIds.push(id);
        const updated: ActionRecord = { ...actionsById.get(id)!, status: 'succeeded' };
        actionsById.set(id, updated);
        return jsonResponse(updated);
      },
      onReject: (id, reason) => {
        rejectedCalls.push({ id, reason });
        const updated: ActionRecord = {
          ...actionsById.get(id)!,
          status: 'rejected',
          error_message: reason ?? null,
        };
        actionsById.set(id, updated);
        return jsonResponse(updated);
      },
      onResubmit: (id) => {
        resubmittedIds.push(id);
        const updated: ActionRecord = {
          ...actionsById.get(id)!,
          status: 'waiting_approval',
          error_message: null,
        };
        actionsById.set(id, updated);
        return jsonResponse(updated);
      },
    });

    render(<App />);

    // Exact host-bound target fields & rendered payload are displayed
    expect(await screen.findByText('acme/payments')).toBeInTheDocument();
    expect(screen.getByText('#42')).toBeInTheDocument();
    expect(screen.getByText('9f8e7d6c5b4a3210fedcba9876543210abcdef12')).toBeInTheDocument();
    expect(
      screen.getAllByText(/Idempotency guard verified on checkout handler/i).length,
    ).toBeGreaterThanOrEqual(1);

    // Must NEVER expose any bulk "approve all" button
    expect(screen.queryByRole('button', { name: /approve all/i })).not.toBeInTheDocument();

    // Single-Action Reject with explicit reason
    fireEvent.change(screen.getByLabelText(/rejection reason/i), {
      target: { value: 'Missing rollback SQL' },
    });
    fireEvent.click(screen.getByRole('button', { name: /reject action/i }));

    await waitFor(() => {
      expect(rejectedCalls).toEqual([
        { id: 'act_01APPROVAL01', reason: 'Missing rollback SQL' },
      ]);
    });

    // Switch filter tab to Rejected and Resubmit rejected1
    fireEvent.click(screen.getByRole('tab', { name: /rejected/i }));
    const rejectedItems = await screen.findAllByText('act_01REJECTED02');
    fireEvent.click(rejectedItems[0]);
    fireEvent.click(await screen.findByRole('button', { name: /resubmit action/i }));

    await waitFor(() => {
      expect(resubmittedIds).toEqual(['act_01REJECTED02']);
    });

    // Switch back to waiting_approval and Approve resubmitted action
    fireEvent.click(screen.getByRole('tab', { name: /waiting approval/i }));
    expect(await screen.findByText('acme/billing')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /approve action/i }));

    await waitFor(() => {
      expect(approvedIds).toEqual(['act_01REJECTED02']);
    });
  });

  it('reacts live to SSE cancel_in_progress invalidation and shows a clear inline banner on HTTP 409 Conflict', async () => {
    const action = makeAction({ id: 'act_01RACE99' });
    const actionsById = new Map<string, ActionRecord>([[action.id, action]]);

    installBaseFetchMock(actionsById, {
      onApprove: (id) => {
        const cancelled: ActionRecord = {
          ...actionsById.get(id)!,
          status: 'cancelled',
          error_message: 'Superseded by newer PR push commit',
        };
        actionsById.set(id, cancelled);
        return jsonResponse(
          {
            status: 409,
            title: 'Conflict',
            detail:
              "action 'act_01RACE99' is in state 'cancelled' (superseded by newer commit) and cannot be approved",
          },
          409,
        );
      },
    });

    render(<App />);

    expect((await screen.findAllByText('act_01RACE99')).length).toBeGreaterThanOrEqual(1);

    // Operator clicks Approve just as a superseding push cancels the Action -> 409 Conflict banner
    fireEvent.click(screen.getByRole('button', { name: /approve action/i }));

    const conflictBanner = await screen.findByTestId('approval-conflict-banner');
    expect(conflictBanner).toHaveTextContent(/409/i);
    expect(conflictBanner).toHaveTextContent(/superseded by newer commit/i);

    // Now seed a second pending Action and cancel it via live multiplexed SSE `action.updated`
    const action2 = makeAction({ id: 'act_01SSE88', flow_run_id: 'run_01SSE88' });
    actionsById.set(action2.id, action2);

    fireEvent.click(screen.getByRole('button', { name: /refresh/i }));
    expect((await screen.findAllByText('act_01SSE88')).length).toBeGreaterThanOrEqual(1);

    act(() => {
      actionsById.set(action2.id, {
        ...action2,
        status: 'cancelled',
        error_message: 'Cancelled by cancel_in_progress',
      });
      MockEventSource.instances[0].emit(
        'action.updated',
        {
          id: 99,
          event_type: 'action.updated',
          timestamp: '2026-12-02T14:05:00Z',
          payload: {
            ...action2,
            status: 'cancelled',
            error_message: 'Cancelled by cancel_in_progress',
          },
        },
        '99',
      );
    });

    // Live SSE invalidation notice appears and pending Approve button disappears for superseded action
    expect(await screen.findByTestId('approval-superseded-notice')).toHaveTextContent(
      /act_01SSE88.*cancelled/i,
    );
  });
});
