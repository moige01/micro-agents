import type { RuntimeEvent } from '../types/api';

export type SseConnectionState = 'connecting' | 'connected' | 'reconnecting' | 'disconnected';

export interface SseStatusSnapshot {
  state: SseConnectionState;
  lastEventId: number | null;
  laggedTotal: number;
}

export interface RuntimeEventListener {
  onEvent?: (event: RuntimeEvent) => void;
  onLagged?: (skipped: number) => void;
  onStatusChange?: (status: SseStatusSnapshot) => void;
}

const RUNTIME_TOPICS = [
  'alert.created',
  'alert.acked',
  'flow_run.created',
  'flow_run.updated',
  'invocation.updated',
  'sandbox.updated',
  'telemetry.live',
  'action.updated',
  'message',
] as const;

/**
 * Single multiplexed per-tab SSE transport for `/api/v1/events/stream`.
 * Tracks `Last-Event-ID` across reconnects and notifies subscribers on events and `lagged` gaps.
 */
export class MultiplexedEventStream {
  private source: EventSource | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectAttempt = 0;
  private closed = false;
  private status: SseStatusSnapshot = {
    state: 'disconnected',
    lastEventId: null,
    laggedTotal: 0,
  };
  private listeners = new Set<RuntimeEventListener>();

  subscribe(listener: RuntimeEventListener): () => void {
    this.listeners.add(listener);
    listener.onStatusChange?.({ ...this.status });
    return () => {
      this.listeners.delete(listener);
    };
  }

  getStatus(): SseStatusSnapshot {
    return { ...this.status };
  }

  start(): void {
    if (this.source || this.closed) return;
    this.connect();
  }

  stop(): void {
    this.closed = true;
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.source) {
      this.source.close();
      this.source = null;
    }
    this.updateStatus({ state: 'disconnected' });
  }

  private connect(): void {
    if (this.closed) return;
    if (typeof EventSource === 'undefined') {
      this.updateStatus({ state: 'disconnected' });
      return;
    }

    const url =
      this.status.lastEventId !== null
        ? `/api/v1/events/stream?last_event_id=${this.status.lastEventId}`
        : '/api/v1/events/stream';

    this.updateStatus({
      state: this.reconnectAttempt === 0 ? 'connecting' : 'reconnecting',
    });

    const es = new EventSource(url, { withCredentials: true });
    this.source = es;

    es.onopen = () => {
      this.reconnectAttempt = 0;
      this.updateStatus({ state: 'connected' });
    };

    const handleTopic = (topic: string) => (msg: Event) => {
      const me = msg as MessageEvent<string>;
      this.handleRawEvent(topic, me.data, me.lastEventId);
    };

    for (const topic of RUNTIME_TOPICS) {
      es.addEventListener(topic, handleTopic(topic));
    }

    es.addEventListener('lagged', (msg: Event) => {
      const me = msg as MessageEvent<string>;
      let skipped = 1;
      try {
        const parsed = JSON.parse(me.data) as { skipped?: number };
        if (typeof parsed.skipped === 'number' && parsed.skipped > 0) {
          skipped = parsed.skipped;
        }
      } catch {
        // Use default skipped count if payload is malformed.
      }
      this.updateStatus({ laggedTotal: this.status.laggedTotal + skipped });
      for (const listener of this.listeners) {
        listener.onLagged?.(skipped);
      }
    });

    es.onerror = () => {
      if (this.source === es) {
        es.close();
        this.source = null;
      }
      if (this.closed) return;
      this.reconnectAttempt += 1;
      const delayMs = Math.min(10_000, 1000 * 2 ** Math.min(this.reconnectAttempt - 1, 4));
      this.updateStatus({ state: 'reconnecting' });
      this.reconnectTimer = setTimeout(() => {
        this.reconnectTimer = null;
        this.connect();
      }, delayMs);
    };
  }

  private handleRawEvent(topic: string, rawData: string, sseLastId?: string): void {
    let parsed: Partial<RuntimeEvent> | null = null;
    try {
      parsed = JSON.parse(rawData) as Partial<RuntimeEvent>;
    } catch {
      return;
    }
    const idFromHeader = sseLastId ? Number.parseInt(sseLastId, 10) : Number.NaN;
    const eventId = Number.isFinite(idFromHeader)
      ? idFromHeader
      : typeof parsed.id === 'number'
        ? parsed.id
        : (this.status.lastEventId ?? 0) + 1;

    const event: RuntimeEvent = {
      id: eventId,
      event_type: typeof parsed.event_type === 'string' ? parsed.event_type : topic,
      timestamp: typeof parsed.timestamp === 'string' ? parsed.timestamp : new Date().toISOString(),
      payload: parsed.payload !== undefined ? parsed.payload : parsed,
    };

    if (this.status.lastEventId === null || event.id > this.status.lastEventId) {
      this.updateStatus({ lastEventId: event.id });
    }

    for (const listener of this.listeners) {
      listener.onEvent?.(event);
    }
  }

  private updateStatus(patch: Partial<SseStatusSnapshot>): void {
    this.status = { ...this.status, ...patch };
    const snap = { ...this.status };
    for (const listener of this.listeners) {
      listener.onStatusChange?.(snap);
    }
  }
}
