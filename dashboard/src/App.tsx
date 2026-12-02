import { useCallback, useEffect, useRef, useState } from 'react';
import { api, ApiClientError } from './api/client';
import { AuthGate } from './components/AuthGate';
import { PlaceholderView } from './components/PlaceholderView';
import { Shell } from './components/Shell';
import { parseRoute, routeToPath, type NavView, type RouteState } from './state/router';
import { MultiplexedEventStream, type SseStatusSnapshot } from './state/sse';
import type { AlertRecord, LiveFleetResponse, SessionInfo, StatusResponse } from './types/api';
import { FleetView } from './views/FleetView';
import { FlowRunsView } from './views/FlowRunsView';
import { LogsView } from './views/LogsView';

export function App() {
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [checkingSession, setCheckingSession] = useState(true);

  const [route, setRoute] = useState<RouteState>(() => parseRoute(window.location.pathname));
  const [status, setStatus] = useState<StatusResponse | null>(null);
  const [fleet, setFleet] = useState<LiveFleetResponse | null>(null);
  const [fleetLoading, setFleetLoading] = useState(false);
  const [fleetError, setFleetError] = useState<string | null>(null);
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [runsRefreshNonce, setRunsRefreshNonce] = useState(0);
  const [sseStatus, setSseStatus] = useState<SseStatusSnapshot>({
    state: 'disconnected',
    lastEventId: null,
    laggedTotal: 0,
  });

  const sseRef = useRef<MultiplexedEventStream | null>(null);

  const navigate = useCallback((next: RouteState) => {
    setRoute(next);
    const nextPath = routeToPath(next);
    if (window.location.pathname !== nextPath) {
      window.history.pushState(null, '', nextPath);
    }
  }, []);

  useEffect(() => {
    const onPopState = () => setRoute(parseRoute(window.location.pathname));
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  // Probe existing HttpOnly session cookie on initial load
  useEffect(() => {
    let cancelled = false;
    api
      .getSession()
      .then((info) => {
        if (!cancelled) setSession(info);
      })
      .catch(() => {
        if (!cancelled) setSession(null);
      })
      .finally(() => {
        if (!cancelled) setCheckingSession(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const refreshFleetAndAlerts = useCallback(async () => {
    setFleetLoading(true);
    setFleetError(null);
    try {
      const [statusResp, fleetResp, alertsResp] = await Promise.all([
        api.getStatus(),
        api.getLiveFleet(),
        api.listAlerts(50),
      ]);
      setStatus(statusResp);
      setFleet(fleetResp);
      setAlerts(alertsResp.items);
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 401) {
        setSession(null);
        return;
      }
      setFleetError(err instanceof ApiClientError ? err.message : 'Failed to load Runtime telemetry.');
    } finally {
      setFleetLoading(false);
    }
  }, []);

  // Maintain exactly ONE multiplexed `/api/v1/events/stream` SSE connection per authenticated tab
  useEffect(() => {
    if (!session) {
      sseRef.current?.stop();
      sseRef.current = null;
      return;
    }

    void refreshFleetAndAlerts();

    const stream = new MultiplexedEventStream();
    sseRef.current = stream;

    const unsubscribe = stream.subscribe({
      onStatusChange: (nextStatus) => setSseStatus(nextStatus),
      onEvent: (event) => {
        if (event.event_type === 'alert.created') {
          const payload = event.payload as Partial<AlertRecord>;
          if (payload && typeof payload.id === 'string') {
            setAlerts((prev) => {
              if (prev.some((a) => a.id === payload.id)) return prev;
              return [payload as AlertRecord, ...prev];
            });
          } else {
            void refreshFleetAndAlerts();
          }
          return;
        }
        if (event.event_type === 'alert.acked') {
          const payload = event.payload as { id?: string };
          if (payload?.id) {
            setAlerts((prev) =>
              prev.map((a) => (a.id === payload.id ? { ...a, acknowledged: true } : a)),
            );
          }
          return;
        }
        if (
          event.event_type.startsWith('flow_run.') ||
          event.event_type.startsWith('invocation.')
        ) {
          setRunsRefreshNonce((n) => n + 1);
          void api.getLiveFleet().then(setFleet).catch(() => {});
          return;
        }
        if (event.event_type === 'telemetry.live' || event.event_type.startsWith('sandbox.')) {
          void api.getLiveFleet().then(setFleet).catch(() => {});
        }
      },
      onLagged: () => {
        void refreshFleetAndAlerts();
        setRunsRefreshNonce((n) => n + 1);
      },
    });

    stream.start();

    // Gentle 2s live telemetry refresh while viewing Live Fleet
    const timer = setInterval(() => {
      void api.getLiveFleet().then(setFleet).catch(() => {});
    }, 2000);

    return () => {
      clearInterval(timer);
      unsubscribe();
      stream.stop();
      if (sseRef.current === stream) {
        sseRef.current = null;
      }
    };
  }, [session, refreshFleetAndAlerts]);

  async function handleSignOut() {
    sseRef.current?.stop();
    sseRef.current = null;
    try {
      await api.deleteSession();
    } catch {
      // Clear local session state even if cookie was already expired
    }
    setSession(null);
    setFleet(null);
    setAlerts([]);
    setStatus(null);
  }

  async function handleAckAlert(alertId: string) {
    await api.ackAlert(alertId);
    setAlerts((prev) =>
      prev.map((a) => (a.id === alertId ? { ...a, acknowledged: true } : a)),
    );
  }

  if (checkingSession) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#0c1117] font-mono text-xs text-[#8ea0b5]">
        Checking operator session…
      </div>
    );
  }

  if (!session) {
    return <AuthGate onAuthenticated={(info) => setSession(info)} />;
  }

  const activeAlertCount = alerts.filter((a) => !a.acknowledged).length;

  return (
    <Shell
      activeView={route.view}
      onNavigate={(view: NavView) => navigate({ view })}
      session={session}
      status={status}
      sseStatus={sseStatus}
      activeAlertCount={activeAlertCount}
      onSignOut={() => void handleSignOut()}
    >
      {route.view === 'fleet' && (
        <FleetView
          fleet={fleet}
          alerts={alerts}
          loading={fleetLoading}
          error={fleetError}
          onAckAlert={handleAckAlert}
          onRefresh={() => void refreshFleetAndAlerts()}
          onInspectLogs={(invId) => navigate({ view: 'logs', invocationId: invId })}
        />
      )}

      {route.view === 'runs' && (
        <FlowRunsView
          selectedRunId={route.runId}
          onSelectRun={(runId) => navigate({ view: 'runs', runId })}
          onInspectLogs={(invId) => navigate({ view: 'logs', invocationId: invId })}
          refreshNonce={runsRefreshNonce}
        />
      )}

      {route.view === 'logs' && (
        <LogsView
          invocationId={route.invocationId}
          onSelectInvocation={(invId) => navigate({ view: 'logs', invocationId: invId })}
        />
      )}

      {route.view === 'approvals' && (
        <PlaceholderView
          title="Pending Action Approval Inbox"
          endpointHint="GET /api/v1/actions?status=waiting_approval"
          summary="View 4 provides explicit human sign-off for host-executed Actions (approve/reject with exact target bindings and 409 Conflict supersession feedback)."
        />
      )}

      {route.view === 'audit' && (
        <PlaceholderView
          title="Egress Audit, Alert Triage & Dead-Letter Queue"
          endpointHint="GET /api/v1/audit/egress • GET /api/v1/alerts • GET /api/v1/dead-letters"
          summary="View 5 provides Credential Proxy egress audit search, Runtime alert management, and dead-letter payload inspection & replay."
        />
      )}

      {route.view === 'metrics' && (
        <PlaceholderView
          title="Historical 1m / 1h Rollup Charts"
          endpointHint="GET /api/v1/observability/timeseries"
          summary="View 6 visualizes fixed-bucket p50/p95/p99 latency, throughput, and token/cost rollups from weekly telemetry_1m and telemetry_1h SQLite shards."
        />
      )}
    </Shell>
  );
}
