export type NavView = 'fleet' | 'runs' | 'logs' | 'approvals' | 'audit' | 'metrics';

export interface RouteState {
  view: NavView;
  runId?: string;
  invocationId?: string;
}

export function parseRoute(pathname: string): RouteState {
  const clean = pathname.replace(/\/+$/, '') || '/';
  if (clean === '/' || clean === '/fleet') {
    return { view: 'fleet' };
  }
  if (clean === '/runs') {
    return { view: 'runs' };
  }
  if (clean.startsWith('/runs/')) {
    const runId = decodeURIComponent(clean.slice('/runs/'.length));
    return { view: 'runs', runId: runId || undefined };
  }
  if (clean === '/logs') {
    return { view: 'logs' };
  }
  if (clean.startsWith('/logs/')) {
    const invocationId = decodeURIComponent(clean.slice('/logs/'.length));
    return { view: 'logs', invocationId: invocationId || undefined };
  }
  if (clean === '/approvals') {
    return { view: 'approvals' };
  }
  if (clean === '/audit') {
    return { view: 'audit' };
  }
  if (clean === '/metrics' || clean === '/rollups') {
    return { view: 'metrics' };
  }
  return { view: 'fleet' };
}

export function routeToPath(route: RouteState): string {
  switch (route.view) {
    case 'fleet':
      return '/fleet';
    case 'runs':
      return route.runId ? `/runs/${encodeURIComponent(route.runId)}` : '/runs';
    case 'logs':
      return route.invocationId ? `/logs/${encodeURIComponent(route.invocationId)}` : '/logs';
    case 'approvals':
      return '/approvals';
    case 'audit':
      return '/audit';
    case 'metrics':
      return '/rollups';
  }
}
