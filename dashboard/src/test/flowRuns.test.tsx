import { render, screen, fireEvent } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { FlowRunsView } from '../views/FlowRunsView';
import type { ArtifactRecord, DiagnosticBundle, FlowRunDetailResponse } from '../types/api';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('View 2 — Flow Run DAG, Consultation Tree, 7-Phase Timings, Diagnostics & Safe Artifact Preview', () => {
  const sampleArtifacts: ArtifactRecord[] = [
    {
      id: 'art_01MD',
      flow_run_id: 'run_01TEST',
      invocation_id: 'inv_01ROOT',
      path: 'artifacts/review.md',
      object_key: 'runs/run_01TEST/inv_01ROOT/review.md',
      content_type: 'text/markdown',
      size_bytes: 256,
      sha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      created_at: '2026-12-02T12:10:00Z',
    },
    {
      id: 'art_01HUGE',
      flow_run_id: 'run_01TEST',
      invocation_id: 'inv_01ROOT',
      path: 'artifacts/large.log',
      object_key: 'runs/run_01TEST/inv_01ROOT/large.log',
      content_type: 'text/plain',
      size_bytes: 2 * 1024 * 1024, // 2 MiB (> 1 MiB safe preview cap)
      sha256: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      created_at: '2026-12-02T12:10:01Z',
    },
    {
      id: 'art_01HTML',
      flow_run_id: 'run_01TEST',
      invocation_id: 'inv_01CHILD',
      path: 'artifacts/exploit.html',
      object_key: 'runs/run_01TEST/inv_01CHILD/exploit.html',
      content_type: 'text/html',
      size_bytes: 128,
      sha256: 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
      created_at: '2026-12-02T12:10:02Z',
    },
  ];

  const sampleDetail: FlowRunDetailResponse = {
    flow_run: {
      id: 'run_01TEST',
      flow_name: 'pr-review',
      bundle_digest: 'sha256:0123456789abcdef0123456789abcdef',
      trigger_event_id: 'evt_01PR',
      status: 'failed',
      concurrency_key: 'pr:acme/repo:42',
      input_json: { pr_number: 42 },
      output_json: null,
      failure_class: 'resource',
      failure_code: 'oom_killed',
      error_message: 'sheriff consultation exceeded memory ceiling',
      trace_id: '0123456789abcdef0123456789abcdef',
      created_at: '2026-12-02T12:09:00Z',
      started_at: '2026-12-02T12:09:01Z',
      finished_at: '2026-12-02T12:10:05Z',
    },
    invocations: [
      {
        id: 'inv_01ROOT',
        flow_run_id: 'run_01TEST',
        parent_invocation_id: null,
        step_id: 'review',
        agent_name: 'code-reviewer',
        agent_version: '1.2.0',
        sandbox_id: 'sbx_01ROOT',
        attempt: 1,
        status: 'succeeded',
        input_json: {},
        output_json: {
          verdict: 'comment',
          llm_usage: {
            model: 'claude-sonnet-4',
            input_tokens: 12500,
            output_tokens: 1850,
            estimated_cost_usd: 0.0652,
          },
        },
        exit_code: 0,
        signal: null,
        failure_class: null,
        failure_code: null,
        error_message: null,
        phase_timings: {
          queue_wait_ms: 12,
          image_prep_ms: 45,
          workspace_prep_ms: 180,
          boot_ms: 210,
          exec_ms: 4200,
          harvest_ms: 35,
          teardown_ms: 28,
        },
        diagnostic_bundle_key: null,
        created_at: '2026-12-02T12:09:01Z',
        started_at: '2026-12-02T12:09:01Z',
        finished_at: '2026-12-02T12:10:00Z',
      },
      {
        id: 'inv_01CHILD',
        flow_run_id: 'run_01TEST',
        parent_invocation_id: 'inv_01ROOT',
        step_id: 'consult-sheriff',
        agent_name: 'sheriff',
        agent_version: '1.0.0',
        sandbox_id: 'sbx_01CHILD',
        attempt: 1,
        status: 'failed',
        input_json: {},
        output_json: null,
        exit_code: 137,
        signal: 9,
        failure_class: 'resource',
        failure_code: 'oom_killed',
        error_message: 'cgroup memory limit reached',
        phase_timings: {
          queue_wait_ms: 5,
          image_prep_ms: 0,
          workspace_prep_ms: 0,
          boot_ms: 190,
          exec_ms: 1100,
          harvest_ms: null,
          teardown_ms: 15,
        },
        diagnostic_bundle_key: 'runs/run_01TEST/inv_01CHILD/diagnostic-bundle.json',
        created_at: '2026-12-02T12:09:10Z',
        started_at: '2026-12-02T12:09:10Z',
        finished_at: '2026-12-02T12:09:12Z',
      },
    ],
    artifacts: sampleArtifacts,
  };

  const sampleDiagnostic: DiagnosticBundle = {
    invocation_id: 'inv_01CHILD',
    flow_run_id: 'run_01TEST',
    failure_class: 'resource',
    failure_code: 'oom_killed',
    exit_code: 137,
    signal: 9,
    oom_killed: true,
    cgroup_memory_peak_bytes: 536_870_912,
    vmm_console_tail: 'Kernel panic - not syncing',
    log_tail: 'Analyzing AST...\nKilled',
    recent_egress_denials: ['DENY https://169.254.169.254/latest/meta-data'],
    phase_timings: sampleDetail.invocations[1].phase_timings,
    detail: 'Sandbox hit cgroup memory.max (512 MiB)',
    captured_at: '2026-12-02T12:09:12Z',
  };

  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.startsWith('/api/v1/flow-runs?')) {
          return jsonResponse({ items: [sampleDetail.flow_run], next_cursor: null });
        }
        if (url === '/api/v1/flows') {
          return jsonResponse({
            bundle_digest: sampleDetail.flow_run.bundle_digest,
            items: [{ name: 'pr-review', steps: [{ id: 'review', depends_on: [] }] }],
          });
        }
        if (url === '/api/v1/flow-runs/run_01TEST') {
          return jsonResponse(sampleDetail);
        }
        if (url === '/api/v1/invocations/inv_01CHILD/diagnostic-bundle') {
          return jsonResponse(sampleDiagnostic);
        }
        if (url === '/api/v1/artifacts/art_01MD/content?preview=1') {
          return new Response(
            '# Security Review\n\nLooks **solid** with `<script>alert(1)</script>` escaped.\n',
            { status: 200, headers: { 'Content-Type': 'text/plain; charset=utf-8' } },
          );
        }
        return jsonResponse({}, 404);
      }),
    );
  });

  it('renders Step DAG, nested Consultation tree, all 7 phase timings, LLM summary, Diagnostic Bundle, and enforces <= 1 MiB & no-raw-HTML Artifact previews', async () => {
    const onSelectRun = vi.fn();
    const onInspectLogs = vi.fn();

    render(
      <FlowRunsView
        selectedRunId="run_01TEST"
        onSelectRun={onSelectRun}
        onInspectLogs={onInspectLogs}
        refreshNonce={0}
      />,
    );

    // Nested Consultation tree renders parent and child with Consultation depth badge
    const tree = await screen.findByTestId('dag-consultation-tree');
    expect(tree).toHaveTextContent('review');
    expect(tree).toHaveTextContent('Consultation d1');
    expect(tree).toHaveTextContent('consult-sheriff');

    // All 7 lifecycle phase timings are rendered
    const timeline = screen.getByTestId('phase-timeline');
    for (const phase of [
      'queue_wait_ms',
      'image_prep_ms',
      'workspace_prep_ms',
      'boot_ms',
      'exec_ms',
      'harvest_ms',
      'teardown_ms',
    ]) {
      expect(timeline).toHaveTextContent(phase);
    }

    // LLM token & cost summary
    const llm = screen.getByTestId('flow-run-llm-summary');
    expect(llm).toHaveTextContent('12,500');
    expect(llm).toHaveTextContent('$0.0652');

    // Clicking the child Consultation node displays canonical (failure_class, failure_code) & Diagnostic Bundle
    fireEvent.click(screen.getByRole('button', { name: /consult-sheriff/i }));
    expect(await screen.findByTestId('invocation-failure-taxonomy')).toHaveTextContent(
      '(resource, oom_killed)',
    );
    const diagPanel = await screen.findByTestId('diagnostic-bundle-panel');
    expect(diagPanel).toHaveTextContent('Sandbox hit cgroup memory.max');
    expect(diagPanel).toHaveTextContent('169.254.169.254');

    // Safe Markdown Artifact preview (<= 1 MiB): renders formatted markdown with zero raw <script> elements
    const previewButtons = screen.getAllByRole('button', { name: /^preview$/i });
    fireEvent.click(previewButtons[0]); // review.md
    const mdPreview = await screen.findByTestId('artifact-markdown-preview');
    expect(mdPreview).toHaveTextContent('Security Review');
    expect(mdPreview.querySelector('script')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /close/i }));

    // > 1 MiB Artifact is refused inline preview with clear cap message
    fireEvent.click(previewButtons[1]); // large.log (2 MiB)
    expect(await screen.findByRole('alert')).toHaveTextContent(/limited to 1 MiB/i);
    fireEvent.click(screen.getByRole('button', { name: /close/i }));

    // Raw HTML Artifact is blocked from inline preview
    fireEvent.click(previewButtons[2]); // exploit.html
    expect(await screen.findByRole('alert')).toHaveTextContent(/raw html and svg artifacts are never rendered inline/i);
  });
});
