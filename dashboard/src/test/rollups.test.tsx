import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import type { QuantilePoint } from '../types/api';

class MockEventSource {
  static instances: MockEventSource[] = [];
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(_url: string) {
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

function makeLatencyPoint(
  timestamp: string,
  p50: number,
  p95: number,
  p99: number,
  count: number,
): QuantilePoint {
  const bounds = [0.1, 0.5, 1.0, 2.5, 5.0, 10.0];
  const counts = [
    Math.floor(count * 0.2),
    Math.floor(count * 0.35),
    Math.floor(count * 0.3),
    Math.floor(count * 0.1),
    Math.max(1, count - Math.floor(count * 0.95)),
    0,
    0,
  ];
  return {
    timestamp,
    count,
    sum: p50 * count,
    avg: p50,
    min: 0.05,
    max: p99,
    p50,
    p95,
    p99,
    histogram: { bounds, counts, sum: p50 * count, total_count: count },
  };
}

function makeSumPoint(timestamp: string, sum: number, count = 1): QuantilePoint {
  return {
    timestamp,
    count,
    sum,
    avg: count > 0 ? sum / count : 0,
    min: sum,
    max: sum,
    p50: sum,
    p95: sum,
    p99: sum,
    histogram: { bounds: [1, 10, 100], counts: [0, count, 0, 0], sum, total_count: count },
  };
}

describe('View 6 — Historical 1m / 1h Rollup Charts', () => {
  beforeEach(() => {
    MockEventSource.instances = [];
    window.history.pushState(null, '', '/rollups');
    vi.stubGlobal('EventSource', MockEventSource);
  });

  it('renders merged p50/p95/p99 phase latency SVG charts, 6-class failure breakdown, and LLM token/cost trends across 1m and 1h steps', async () => {
    const requestedUrls: string[] = [];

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
        if (url.startsWith('/api/v1/observability/timeseries') && method === 'GET') {
          requestedUrls.push(url);
          const parsed = new URL(url, 'http://localhost');
          const metric = parsed.searchParams.get('metric') ?? '';
          const stepSecs = Number(parsed.searchParams.get('step') ?? '60');
          const failureClass = parsed.searchParams.get('failure_class');

          if (metric.startsWith('sandbox_') && metric.endsWith('_seconds')) {
            return jsonResponse({
              metric,
              step_secs: stepSecs,
              points: [
                makeLatencyPoint('2026-12-02T13:00:00Z', 0.42, 1.35, 2.8, 20),
                makeLatencyPoint('2026-12-02T13:30:00Z', 0.55, 1.85, 3.4, 25),
              ],
            });
          }
          if (metric === 'invocations_total') {
            return jsonResponse({
              metric,
              step_secs: stepSecs,
              points: [
                makeSumPoint('2026-12-02T13:00:00Z', 30, 30),
                makeSumPoint('2026-12-02T13:30:00Z', 42, 42),
              ],
            });
          }
          if (metric === 'invocation_failures_total') {
            const counts: Record<string, number> = {
              infra: 1,
              resource: 2,
              agent: 3,
              policy: 1,
              connector: 0,
              cancelled: 2,
            };
            const val = failureClass ? (counts[failureClass] ?? 0) : 9;
            return jsonResponse({
              metric,
              step_secs: stepSecs,
              points:
                val > 0
                  ? [makeSumPoint('2026-12-02T13:30:00Z', val, val)]
                  : [],
            });
          }
          if (metric === 'llm_input_tokens_total') {
            return jsonResponse({
              metric,
              step_secs: stepSecs,
              points: [
                makeSumPoint('2026-12-02T13:00:00Z', 12000, 10),
                makeSumPoint('2026-12-02T13:30:00Z', 18500, 15),
              ],
            });
          }
          if (metric === 'llm_output_tokens_total') {
            return jsonResponse({
              metric,
              step_secs: stepSecs,
              points: [
                makeSumPoint('2026-12-02T13:00:00Z', 3400, 10),
                makeSumPoint('2026-12-02T13:30:00Z', 4600, 15),
              ],
            });
          }
          if (metric === 'llm_estimated_cost_usd_total') {
            return jsonResponse({
              metric,
              step_secs: stepSecs,
              points: [
                makeSumPoint('2026-12-02T13:00:00Z', 0.42, 10),
                makeSumPoint('2026-12-02T13:30:00Z', 0.68, 15),
              ],
            });
          }
          return jsonResponse({ metric, step_secs: stepSecs, points: [] });
        }
        return jsonResponse({}, 404);
      }),
    );

    render(<App />);

    // Self-contained SVG charts for latency quantiles, failure breakdown, and LLM trends
    const latencyChart = await screen.findByTestId('svg-latency-quantiles-chart');
    expect(latencyChart.tagName.toLowerCase()).toBe('svg');
    expect(screen.getByTestId('quantile-summary-p50')).toBeInTheDocument();
    expect(screen.getByTestId('quantile-summary-p95')).toBeInTheDocument();
    expect(screen.getByTestId('quantile-summary-p99')).toBeInTheDocument();

    // All 7 lifecycle phases are selectable
    for (const phase of ['queue_wait', 'image_prep', 'workspace_prep', 'boot', 'exec', 'harvest', 'teardown']) {
      expect(screen.getByRole('button', { name: new RegExp(phase, 'i') })).toBeInTheDocument();
    }

    // Throughput & 6 failure classes rendered
    expect(screen.getByTestId('svg-throughput-failures-chart')).toBeInTheDocument();
    expect(screen.getByTestId('failure-class-infra')).toHaveTextContent('1');
    expect(screen.getByTestId('failure-class-resource')).toHaveTextContent('2');
    expect(screen.getByTestId('failure-class-agent')).toHaveTextContent('3');
    expect(screen.getByTestId('failure-class-policy')).toHaveTextContent('1');
    expect(screen.getByTestId('failure-class-connector')).toHaveTextContent('0');
    expect(screen.getByTestId('failure-class-cancelled')).toHaveTextContent('2');

    // LLM token & estimated USD cost trends rendered
    expect(screen.getByTestId('svg-llm-usage-chart')).toBeInTheDocument();
    expect(screen.getByTestId('llm-total-input-tokens')).toHaveTextContent('30,500');
    expect(screen.getByTestId('llm-total-output-tokens')).toHaveTextContent('8,000');
    expect(screen.getByTestId('llm-total-cost-usd')).toHaveTextContent('$1.10');

    // Switch step to 1h (step=3600) and window to 7d
    fireEvent.click(screen.getByRole('button', { name: '7d' }));
    fireEvent.click(screen.getByRole('button', { name: '1h step' }));

    await waitFor(() => {
      expect(
        requestedUrls.some((u) => u.includes('metric=sandbox_exec_seconds') && u.includes('step=3600')),
      ).toBe(true);
    });

    // Switch active phase to boot and verify query
    fireEvent.click(screen.getByRole('button', { name: /boot/i }));
    await waitFor(() => {
      expect(requestedUrls.some((u) => u.includes('metric=sandbox_boot_seconds'))).toBe(true);
    });
  });
});
