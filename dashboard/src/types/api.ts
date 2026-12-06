export type OperatorRole = 'admin' | 'operator' | 'ingest' | 'read_only';

export interface SessionInfo {
  subject: string;
  role: OperatorRole;
  expires_at?: string;
}

export interface StatusResponse {
  status: string;
  backend: string;
  runtime_dir: string;
  active_bundle_digest: string | null;
  wal_size_bytes: number;
  started_at: string;
}

export interface ProxyCountersSnapshot {
  active_connections: number;
  requests_allowed: number;
  requests_denied: number;
  bytes_sent: number;
  bytes_received: number;
}

export interface HostLiveMetrics {
  total_memory_bytes: number;
  available_memory_bytes: number;
  cpu_cores: number;
  disk_free_bytes: number;
  pressure_brake_active: boolean;
}

export interface SandboxLiveSample {
  sandbox_id: string;
  invocation_id: string;
  agent_name: string;
  flow_name: string;
  memory_current_bytes: number;
  memory_peak_bytes: number;
  cpu_time_ms: number;
  oom_killed: boolean;
  scratch_bytes: number;
  proxy: ProxyCountersSnapshot;
}

export interface LiveFleetResponse {
  sampled_at: string;
  host: HostLiveMetrics;
  active_sandboxes: SandboxLiveSample[];
  proxy_totals: ProxyCountersSnapshot;
  history_samples: number;
  ring_buffer_bytes: number;
  spawn_breaker_open?: boolean;
  spawn_breaker_detail?: string | null;
  scheduler_queue_depth?: number;
  max_queue_depth?: number;
  consultation_headroom_ratio?: number;
  consultation_min_memory_mib?: number;
  consultation_min_vcpus?: number;
  vmm_backend?: string;
}

export interface AlertRecord {
  id: string;
  code: string;
  severity: string;
  message: string;
  acknowledged: boolean;
  created_at: string;
}

export interface Page<T> {
  items: T[];
  next_cursor: string | null;
}

export type FailureClass =
  | 'infra'
  | 'resource'
  | 'agent'
  | 'policy'
  | 'connector'
  | 'cancelled';

export type FlowRunStatus =
  | 'queued'
  | 'running'
  | 'waiting_approval'
  | 'succeeded'
  | 'failed'
  | 'cancelled'
  | 'rejected_capacity'
  | 'interrupted';

export type InvocationStatus =
  | 'queued'
  | 'preparing'
  | 'running'
  | 'succeeded'
  | 'failed'
  | 'cancelled'
  | 'timed_out'
  | 'interrupted';

export interface PhaseTimings {
  queue_wait_ms: number | null;
  image_prep_ms: number | null;
  workspace_prep_ms: number | null;
  boot_ms: number | null;
  exec_ms: number | null;
  harvest_ms: number | null;
  teardown_ms: number | null;
}

export interface FlowRunRecord {
  id: string;
  flow_name: string;
  bundle_digest: string;
  trigger_event_id: string | null;
  status: FlowRunStatus;
  concurrency_key: string | null;
  input_json: unknown;
  output_json: unknown | null;
  failure_class: FailureClass | null;
  failure_code: string | null;
  error_message: string | null;
  trace_id: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface InvocationRecord {
  id: string;
  flow_run_id: string;
  parent_invocation_id: string | null;
  step_id: string;
  agent_name: string;
  agent_version: string;
  sandbox_id: string | null;
  attempt: number;
  status: InvocationStatus;
  input_json: unknown;
  output_json: unknown | null;
  exit_code: number | null;
  signal: number | null;
  failure_class: FailureClass | null;
  failure_code: string | null;
  error_message: string | null;
  phase_timings: PhaseTimings;
  diagnostic_bundle_key: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface ArtifactRecord {
  id: string;
  flow_run_id: string;
  invocation_id: string;
  path: string;
  object_key: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  created_at: string;
}

export interface FlowRunDetailResponse {
  flow_run: FlowRunRecord;
  invocations: InvocationRecord[];
  artifacts: ArtifactRecord[];
}

export interface DiagnosticBundle {
  invocation_id: string;
  flow_run_id: string;
  failure_class: FailureClass;
  failure_code: string;
  exit_code: number | null;
  signal: number | null;
  oom_killed: boolean;
  cgroup_memory_peak_bytes: number | null;
  vmm_console_tail: string;
  log_tail: string;
  recent_egress_denials: string[];
  phase_timings: PhaseTimings;
  detail: string;
  captured_at: string;
}

export interface FlowStepManifest {
  id: string;
  depends_on?: string[];
  agent?: string;
}

export interface FlowManifestSummary {
  name: string;
  steps?: FlowStepManifest[];
}

export interface FlowsListResponse {
  bundle_digest: string | null;
  items: FlowManifestSummary[];
}

export type LogStreamKind = 'stdout' | 'stderr';

export interface LogEntry {
  invocation_id: string;
  stream: LogStreamKind;
  seq: number;
  ts_ms: number;
  text: string;
}

export interface InvocationLogsResponse {
  invocation_id: string;
  live: boolean;
  entries: LogEntry[];
}

export interface RuntimeEvent {
  id: number;
  event_type: string;
  timestamp: string;
  payload: unknown;
}

export interface ProblemDetails {
  type?: string;
  title?: string;
  status: number;
  detail: string;
  instance?: string;
}

export interface LlmUsageSummary {
  model?: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
  estimated_cost_usd?: number;
  source?: string;
}

export type ActionStatus =
  | 'pending'
  | 'waiting_approval'
  | 'approved'
  | 'rejected'
  | 'timed_out'
  | 'executing'
  | 'succeeded'
  | 'failed'
  | 'cancelled';

export interface ActionRecord {
  id: string;
  flow_run_id: string;
  step_id: string;
  connector: string;
  capability: string;
  status: ActionStatus;
  target_json: Record<string, unknown> | unknown;
  params_json: Record<string, unknown> | unknown;
  idempotency_key: string;
  result_json: unknown | null;
  error_message: string | null;
  created_at: string;
  updated_at: string;
}

export type AuditDecision = 'allow' | 'deny';

export interface EgressAuditItem {
  timestamp: string;
  flow_run_id: string;
  invocation_id: string;
  host: string;
  port: number;
  method: string | null;
  decision: AuditDecision | string;
  reason: string | null;
  bytes_sent: number;
  bytes_received: number;
}

export interface EgressAuditListResponse {
  items: EgressAuditItem[];
  next_cursor: string | null;
}

export interface DeadLetterRecord {
  id: string;
  trigger_name: string;
  reason: string;
  payload_json: unknown;
  replayed: boolean;
  created_at: string;
}

export type IngestOutcome =
  | { status: 'accepted'; event_id: string; flow_run_ids: string[] }
  | { status: 'deduplicated'; idempotency_key: string }
  | { status: 'ignored'; reason: string }
  | { status: 'dead_lettered'; dead_letter_id: string; reason: string };

export interface FixedHistogram {
  bounds: number[];
  counts: number[];
  sum: number;
  total_count: number;
}

export interface QuantilePoint {
  timestamp: string;
  count: number;
  sum: number;
  avg: number;
  min: number;
  max: number;
  p50: number | null;
  p95: number | null;
  p99: number | null;
  histogram: FixedHistogram;
}

export interface TimeseriesResponse {
  metric: string;
  step_secs: number;
  points: QuantilePoint[];
}
