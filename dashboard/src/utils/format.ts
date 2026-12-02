import type { ArtifactRecord, InvocationRecord, LlmUsageSummary, PhaseTimings } from '../types/api';

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let value = bytes / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value >= 100 ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`;
}

export function formatDurationMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return '—';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(2)} s`;
  const mins = Math.floor(ms / 60_000);
  const secs = ((ms % 60_000) / 1000).toFixed(1);
  return `${mins}m ${secs}s`;
}

export function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
}

export function formatLogTime(tsMs: number): string {
  if (!Number.isFinite(tsMs) || tsMs <= 0) return '--:--:--.---';
  const d = new Date(tsMs);
  if (Number.isNaN(d.getTime())) return '--:--:--.---';
  return d.toISOString().slice(11, 23);
}

export function totalPhaseMs(timings: PhaseTimings): number {
  return (
    (timings.queue_wait_ms ?? 0) +
    (timings.image_prep_ms ?? 0) +
    (timings.workspace_prep_ms ?? 0) +
    (timings.boot_ms ?? 0) +
    (timings.exec_ms ?? 0) +
    (timings.harvest_ms ?? 0) +
    (timings.teardown_ms ?? 0)
  );
}

/**
 * Extracts best-effort LLM token/cost telemetry from an invocation's structured output
 * or nested metadata (`llm_usage` / `usage`) when present.
 */
export function extractLlmUsage(inv: InvocationRecord): LlmUsageSummary | null {
  const out = inv.output_json;
  if (!out || typeof out !== 'object') return null;
  const record = out as Record<string, unknown>;
  const candidate =
    (record.llm_usage as Record<string, unknown> | undefined) ??
    (record.usage as Record<string, unknown> | undefined);
  if (!candidate || typeof candidate !== 'object') return null;

  const inputTokens = toNonNegInt(
    candidate.input_tokens ?? candidate.prompt_tokens ?? candidate.inputTokens,
  );
  const outputTokens = toNonNegInt(
    candidate.output_tokens ?? candidate.completion_tokens ?? candidate.outputTokens,
  );
  if (inputTokens === null && outputTokens === null) return null;

  return {
    model: typeof candidate.model === 'string' ? candidate.model : undefined,
    input_tokens: inputTokens ?? 0,
    output_tokens: outputTokens ?? 0,
    cache_read_tokens: toNonNegInt(candidate.cache_read_tokens) ?? undefined,
    cache_write_tokens: toNonNegInt(candidate.cache_write_tokens) ?? undefined,
    estimated_cost_usd:
      typeof candidate.estimated_cost_usd === 'number'
        ? candidate.estimated_cost_usd
        : typeof candidate.cost_usd === 'number'
          ? candidate.cost_usd
          : undefined,
    source: typeof candidate.source === 'string' ? candidate.source : undefined,
  };
}

function toNonNegInt(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v) && v >= 0) {
    return Math.round(v);
  }
  return null;
}

const UNSAFE_PREVIEW_TYPES = new Set([
  'text/html',
  'application/xhtml+xml',
  'image/svg+xml',
  'application/javascript',
  'text/javascript',
]);

export type SafePreviewKind = 'json' | 'markdown' | 'text' | 'blocked_html' | 'unsupported';

export function classifyArtifactPreview(art: ArtifactRecord): SafePreviewKind {
  const mime = art.content_type.split(';')[0].trim().toLowerCase();
  const pathLower = art.path.toLowerCase();

  if (UNSAFE_PREVIEW_TYPES.has(mime) || pathLower.endsWith('.html') || pathLower.endsWith('.htm') || pathLower.endsWith('.svg')) {
    return 'blocked_html';
  }
  if (mime === 'application/json' || mime.endsWith('+json') || pathLower.endsWith('.json') || pathLower.endsWith('.jsonl')) {
    return 'json';
  }
  if (mime === 'text/markdown' || mime === 'text/x-markdown' || pathLower.endsWith('.md') || pathLower.endsWith('.markdown')) {
    return 'markdown';
  }
  if (
    mime.startsWith('text/') ||
    mime === 'application/yaml' ||
    mime === 'application/toml' ||
    pathLower.endsWith('.txt') ||
    pathLower.endsWith('.log') ||
    pathLower.endsWith('.diff') ||
    pathLower.endsWith('.patch') ||
    pathLower.endsWith('.yaml') ||
    pathLower.endsWith('.yml')
  ) {
    return 'text';
  }
  return 'unsupported';
}
