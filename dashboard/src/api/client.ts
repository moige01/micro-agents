import type {
  ActionRecord,
  ActionStatus,
  AlertRecord,
  AuditDecision,
  DeadLetterRecord,
  DiagnosticBundle,
  EgressAuditListResponse,
  FailureClass,
  FlowRunDetailResponse,
  FlowRunRecord,
  FlowsListResponse,
  IngestOutcome,
  InvocationLogsResponse,
  LiveFleetResponse,
  Page,
  ProblemDetails,
  SessionInfo,
  StatusResponse,
  TimeseriesResponse,
} from '../types/api';

/** Maximum artifact size allowed for safe inline browser preview (1 MiB). */
export const MAX_SAFE_PREVIEW_BYTES = 1024 * 1024;

export class ApiClientError extends Error {
  readonly status: number;
  readonly problem?: ProblemDetails;

  constructor(status: number, message: string, problem?: ProblemDetails) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.problem = problem;
  }
}

async function parseError(response: Response): Promise<ApiClientError> {
  try {
    const data = (await response.json()) as Partial<ProblemDetails>;
    const detail =
      typeof data.detail === 'string' && data.detail.length > 0
        ? data.detail
        : `HTTP ${response.status} ${response.statusText}`;
    return new ApiClientError(response.status, detail, {
      status: data.status ?? response.status,
      detail,
      title: data.title,
      type: data.type,
      instance: data.instance,
    });
  } catch {
    return new ApiClientError(
      response.status,
      `HTTP ${response.status} ${response.statusText || 'Request failed'}`,
    );
  }
}

/**
 * Zero-trust cookie-authenticated HTTP client.
 * Uses `credentials: 'same-origin'` exclusively — never reads or writes `localStorage` or `sessionStorage`.
 */
async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    credentials: 'same-origin',
    headers: {
      Accept: 'application/json',
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init?.headers ?? {}),
    },
  });

  if (!response.ok) {
    throw await parseError(response);
  }
  return (await response.json()) as T;
}

export const api = {
  /** Checks whether the browser holds a valid signed `ma_session` HttpOnly cookie. */
  async getSession(): Promise<SessionInfo | null> {
    const response = await fetch('/api/v1/auth/session', {
      method: 'GET',
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
    });
    if (response.status === 401) {
      return null;
    }
    if (!response.ok) {
      throw await parseError(response);
    }
    return (await response.json()) as SessionInfo;
  },

  /** Exchanges an operator bearer token for a signed `HttpOnly; SameSite=Strict` session cookie. */
  async createSession(token: string): Promise<SessionInfo> {
    return requestJson<SessionInfo>('/api/v1/auth/session', {
      method: 'POST',
      body: JSON.stringify({ token }),
    });
  },

  /** Clears the active `HttpOnly; SameSite=Strict` session cookie. */
  async deleteSession(): Promise<void> {
    const response = await fetch('/api/v1/auth/session', {
      method: 'DELETE',
      credentials: 'same-origin',
    });
    if (!response.ok && response.status !== 204) {
      throw await parseError(response);
    }
  },

  getStatus(): Promise<StatusResponse> {
    return requestJson<StatusResponse>('/api/v1/status');
  },

  getLiveFleet(): Promise<LiveFleetResponse> {
    return requestJson<LiveFleetResponse>('/api/v1/observability/live');
  },

  listAlerts(limit = 50, cursor?: string): Promise<Page<AlertRecord>> {
    const qs = new URLSearchParams();
    qs.set('limit', String(limit));
    if (cursor) qs.set('cursor', cursor);
    return requestJson<Page<AlertRecord>>(`/api/v1/alerts?${qs.toString()}`);
  },

  ackAlert(id: string): Promise<{ id: string; acknowledged: boolean }> {
    return requestJson<{ id: string; acknowledged: boolean }>(
      `/api/v1/alerts/${encodeURIComponent(id)}/ack`,
      { method: 'POST' },
    );
  },

  listActions(params?: {
    status?: ActionStatus;
    flow_run_id?: string;
    cursor?: string;
    limit?: number;
  }): Promise<Page<ActionRecord>> {
    const qs = new URLSearchParams();
    if (params?.status) qs.set('status', params.status);
    if (params?.flow_run_id) qs.set('flow_run_id', params.flow_run_id);
    if (params?.cursor) qs.set('cursor', params.cursor);
    if (params?.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<Page<ActionRecord>>(`/api/v1/actions${suffix}`);
  },

  getAction(id: string): Promise<ActionRecord> {
    return requestJson<ActionRecord>(`/api/v1/actions/${encodeURIComponent(id)}`);
  },

  approveAction(id: string): Promise<ActionRecord> {
    return requestJson<ActionRecord>(`/api/v1/actions/${encodeURIComponent(id)}/approve`, {
      method: 'POST',
    });
  },

  rejectAction(id: string, reason?: string): Promise<ActionRecord> {
    const body = reason && reason.trim().length > 0 ? JSON.stringify({ reason: reason.trim() }) : undefined;
    return requestJson<ActionRecord>(`/api/v1/actions/${encodeURIComponent(id)}/reject`, {
      method: 'POST',
      body,
    });
  },

  resubmitAction(id: string): Promise<ActionRecord> {
    return requestJson<ActionRecord>(`/api/v1/actions/${encodeURIComponent(id)}/resubmit`, {
      method: 'POST',
    });
  },

  listEgressAudit(params?: {
    flow_run_id?: string;
    invocation_id?: string;
    decision?: AuditDecision;
    cursor?: string;
    limit?: number;
  }): Promise<EgressAuditListResponse> {
    const qs = new URLSearchParams();
    if (params?.flow_run_id) qs.set('flow_run_id', params.flow_run_id);
    if (params?.invocation_id) qs.set('invocation_id', params.invocation_id);
    if (params?.decision) qs.set('decision', params.decision);
    if (params?.cursor) qs.set('cursor', params.cursor);
    if (params?.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<EgressAuditListResponse>(`/api/v1/audit/egress${suffix}`);
  },

  listDeadLetters(params?: { cursor?: string; limit?: number }): Promise<Page<DeadLetterRecord>> {
    const qs = new URLSearchParams();
    if (params?.cursor) qs.set('cursor', params.cursor);
    if (params?.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<Page<DeadLetterRecord>>(`/api/v1/dead-letters${suffix}`);
  },

  replayDeadLetter(id: string, payload?: unknown): Promise<IngestOutcome> {
    const body = payload !== undefined ? JSON.stringify({ payload }) : undefined;
    return requestJson<IngestOutcome>(`/api/v1/dead-letters/${encodeURIComponent(id)}/replay`, {
      method: 'POST',
      body,
    });
  },

  queryTimeseries(params: {
    metric: string;
    start?: string;
    end?: string;
    step?: 60 | 3600;
    agent?: string;
    flow?: string;
    failure_class?: FailureClass;
  }): Promise<TimeseriesResponse> {
    const qs = new URLSearchParams();
    qs.set('metric', params.metric);
    if (params.start) qs.set('start', params.start);
    if (params.end) qs.set('end', params.end);
    if (params.step) qs.set('step', String(params.step));
    if (params.agent) qs.set('agent', params.agent);
    if (params.flow) qs.set('flow', params.flow);
    if (params.failure_class) qs.set('failure_class', params.failure_class);
    return requestJson<TimeseriesResponse>(`/api/v1/observability/timeseries?${qs.toString()}`);
  },

  listFlows(): Promise<FlowsListResponse> {
    return requestJson<FlowsListResponse>('/api/v1/flows');
  },

  listFlowRuns(params?: { flow?: string; limit?: number; cursor?: string }): Promise<Page<FlowRunRecord>> {
    const qs = new URLSearchParams();
    if (params?.flow) qs.set('flow', params.flow);
    if (params?.limit) qs.set('limit', String(params.limit));
    if (params?.cursor) qs.set('cursor', params.cursor);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<Page<FlowRunRecord>>(`/api/v1/flow-runs${suffix}`);
  },

  getFlowRun(id: string): Promise<FlowRunDetailResponse> {
    return requestJson<FlowRunDetailResponse>(`/api/v1/flow-runs/${encodeURIComponent(id)}`);
  },

  cancelFlowRun(id: string): Promise<FlowRunRecord> {
    return requestJson<FlowRunRecord>(`/api/v1/flow-runs/${encodeURIComponent(id)}/cancel`, {
      method: 'POST',
    });
  },

  getDiagnosticBundle(invocationId: string): Promise<DiagnosticBundle> {
    return requestJson<DiagnosticBundle>(
      `/api/v1/invocations/${encodeURIComponent(invocationId)}/diagnostic-bundle`,
    );
  },

  getInvocationLogsSnapshot(invocationId: string): Promise<InvocationLogsResponse> {
    return requestJson<InvocationLogsResponse>(
      `/api/v1/invocations/${encodeURIComponent(invocationId)}/logs`,
    );
  },

  /** Fetches a safe inline preview (`<= 1 MiB` plain-text/JSON/Markdown) from the hardened Artifact endpoint. */
  async getArtifactPreview(artifactId: string): Promise<{ text: string; contentType: string }> {
    const response = await fetch(
      `/api/v1/artifacts/${encodeURIComponent(artifactId)}/content?preview=1`,
      {
        method: 'GET',
        credentials: 'same-origin',
        headers: { Accept: 'text/plain, application/json, text/markdown' },
      },
    );
    if (!response.ok) {
      throw await parseError(response);
    }
    const text = await response.text();
    const contentType = response.headers.get('content-type') ?? 'text/plain';
    return { text, contentType };
  },

  artifactDownloadUrl(artifactId: string): string {
    return `/api/v1/artifacts/${encodeURIComponent(artifactId)}/content`;
  },
};
