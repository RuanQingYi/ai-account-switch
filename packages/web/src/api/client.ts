export type ProviderId = 'claude' | 'codex' | 'antigravity';

export interface QuotaWindow {
  usedPct: number;
  remainingPct: number;
  resetsAt?: string;
  group?: string;
  stale?: boolean;
  expectedPct?: number;
  aheadOfPace?: boolean;
}

export interface QuotaGroupSummary {
  name: string;
  fiveHour?: QuotaWindow;
  weekly?: QuotaWindow;
}

export interface ResetCreditCard {
  id: string;
  status: string;
  expiresAt?: string;
  title?: string;
  resetsLeft?: number;
  usableNow?: boolean;
  clears?: string[];
}

export interface UsageSnapshot {
  provider: ProviderId;
  accountId: string;
  plan?: string;
  seatTier?: string;
  fiveHour?: QuotaWindow;
  weekly?: QuotaWindow;
  groups?: QuotaGroupSummary[];
  resetCredits?: { availableCount?: number; cards?: ResetCreditCard[] };
  creditsBalance?: string;
  fetchedAt: string;
  stale?: boolean;
  error?: string;
  source: 'api' | 'local' | 'headers' | 'cache';
}

export interface AccountRecord {
  id: string;
  provider: ProviderId;
  slot: number;
  email: string;
  alias?: string;
  aliasManual?: boolean;
  displayName?: string;
  authMethod: string;
  externalIds: Record<string, string>;
  plan?: string;
  seatTier?: string;
  planExpiresAt?: string;
  loginExpiresAt?: string;
  disabled?: boolean;
  thresholdPct?: number;
  weeklyThresholdPct?: number;
  priorityTier?: number;
  quarantined?: boolean;
  quarantineReason?: string;
  addedAt: string;
  lastUsedAt?: string;
}

export interface QuotaDecisionSummary {
  schemaVersion: 1;
  status: 'ready' | 'wait' | 'unknown';
  reason: string;
  limitingWindow?: 'fiveHour' | 'weekly' | 'scopedModel' | 'rejected';
  limitingScope?: string;
  usedPct?: number;
  thresholdPct?: number;
  nextResetAt?: string;
  nextResetEstimated?: boolean;
  sampleAgeSeconds?: number;
  source?: UsageSnapshot['source'];
  stale: boolean;
}

export interface AccountWithUsage {
  rowNumber: number;
  account: AccountRecord;
  active: boolean;
  usage: UsageSnapshot | null;
  quotaDecision?: QuotaDecisionSummary;
}

export interface HealthAlert {
  id: string;
  severity: 'warn' | 'critical';
  provider: ProviderId;
  accountId?: string;
  title: string;
  detail: string;
}

export interface ProviderOverview {
  provider: ProviderId;
  displayName: string;
  activeAccountId?: string;
  previousAccountId?: string;
  accounts: AccountWithUsage[];
}

export interface WorkspacePreset {
  name: string;
  description?: string;
  targets: Partial<Record<ProviderId, string>>;
}

export interface RegistrySettings {
  offlineMode: boolean;
  liveIntervalSeconds: number;
  claudeHeaderProbe: boolean;
  claudeFableProbe: boolean;
  claudeShareHistory: boolean;
  agyShareHistory?: boolean;
  autoswitch: {
    threshold: number;
    weeklyThreshold: number;
    strategy: 'best' | 'weekly-first' | 'consume-first' | 'priority-consume-first';
    cooldownSeconds: number;
    hysteresisPct: number;
    pollIntervalSeconds: number;
    model?: string;
    includeApiKeyAccounts?: boolean;
  };
}

export interface AutoSwitchEvent {
  provider: ProviderId;
  event: string;
  ts: string;
  reason?: string;
  details?: Record<string, unknown>;
}

export interface SystemStatePayload {
  providers: Record<ProviderId, ProviderOverview>;
  presets: WorkspacePreset[];
  settings: RegistrySettings;
  alerts: HealthAlert[];
  autoSwitch: {
    running: boolean;
    recentEvents: AutoSwitchEvent[];
  };
}

export interface SwitchResult {
  provider: ProviderId;
  switched: boolean;
  toAccountId: string;
  toLabel: string;
  impact: 'hot' | 'restart_cli' | 'relaunch_desktop';
  reason?: string;
  warnings: string[];
  daemonOutcome?: string;
}

export interface MigrateReport {
  dryRun: boolean;
  items: Array<{
    source: string;
    provider: ProviderId;
    email: string;
    alias?: string;
    status: string;
    reason?: string;
  }>;
  importedCount: number;
  skippedCount: number;
  errorCount: number;
}

export interface DoctorReport {
  schemaVersion?: number;
  timestamp: string;
  platform: string;
  osSecurityKind: string;
  checks: Array<{
    id: string;
    category: string;
    label: string;
    status: 'ok' | 'warn' | 'missing' | 'error';
    detail: string;
  }>;
}

function resolveSessionToken(): string {
  if (typeof window === 'undefined') return '';
  const params = new URLSearchParams(window.location.search);
  const urlToken = params.get('token')?.trim();
  if (urlToken) {
    try {
      sessionStorage.setItem('accsw_token', urlToken);
    } catch {
      // ignore
    }
    params.delete('token');
    const cleanUrl = `${window.location.pathname}${params.toString() ? `?${params.toString()}` : ''}${window.location.hash}`;
    window.history.replaceState({}, '', cleanUrl);
    return urlToken;
  }
  try {
    return sessionStorage.getItem('accsw_token') ?? '';
  } catch {
    return '';
  }
}

const SESSION_TOKEN = resolveSessionToken();

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
    ...(SESSION_TOKEN ? { 'X-Accsw-Token': SESSION_TOKEN } : {}),
    ...((init?.headers as Record<string, string>) ?? {}),
  };

  const resp = await fetch(path, { ...init, headers, credentials: 'same-origin' });
  const data = (await resp.json().catch(() => ({}))) as T & {
    error?: { message?: string; hint?: string };
  };
  if (!resp.ok) {
    const msg = data?.error?.message || `HTTP ${resp.status}`;
    const hint = data?.error?.hint ? ` (${data.error.hint})` : '';
    throw new Error(`${msg}${hint}`);
  }
  return data;
}

export const apiClient = {
  getToken: () => SESSION_TOKEN,
  getState: (params?: { refresh?: boolean; offline?: boolean }) => {
    const q = new URLSearchParams();
    if (params?.refresh) q.set('refresh', '1');
    if (params?.offline !== undefined) q.set('offline', params.offline ? '1' : '0');
    return requestJson<SystemStatePayload>(`/api/v1/state?${q.toString()}`);
  },
  refreshAll: (opts?: { provider?: ProviderId; force?: boolean; offline?: boolean }) =>
    requestJson<SystemStatePayload>('/api/v1/refresh', {
      method: 'POST',
      body: JSON.stringify(opts ?? { force: true }),
    }),
  switchAccount: (body: {
    provider: ProviderId;
    accountId: string;
    relaunch?: boolean;
    force?: boolean;
  }) => requestJson<SwitchResult>('/api/v1/switch', { method: 'POST', body: JSON.stringify(body) }),
  rotateProvider: (body: {
    provider: ProviderId;
    strategy?: string;
    force?: boolean;
    relaunch?: boolean;
  }) => requestJson<SwitchResult>('/api/v1/rotate', { method: 'POST', body: JSON.stringify(body) }),
  captureAccount: (body: {
    provider: ProviderId;
    alias?: string;
    gcpProject?: string;
    gcpRegion?: string;
  }) => requestJson('/api/v1/accounts/capture', { method: 'POST', body: JSON.stringify(body) }),
  addClaudeToken: (body: { token: string; email?: string; alias?: string }) =>
    requestJson('/api/v1/accounts/token', {
      method: 'POST',
      body: JSON.stringify({ provider: 'claude', ...body }),
    }),
  updateAccount: (
    provider: ProviderId,
    id: string,
    patch: {
      alias?: string | null;
      disabled?: boolean;
      thresholdPct?: number | null;
      priorityTier?: number | null;
    },
  ) =>
    requestJson(`/api/v1/accounts/${provider}/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),
  deleteAccount: (provider: ProviderId, id: string) =>
    requestJson(`/api/v1/accounts/${provider}/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  redeemResetCredit: (body: {
    accountId: string;
    creditId: string;
    redeemRequestId: string;
    confirmed: true;
  }) =>
    requestJson<{ outcome: string; creditId: string; statusCode: number }>(
      '/api/v1/codex/reset-credit',
      { method: 'POST', body: JSON.stringify(body) },
    ),
  upsertPreset: (body: { name: string; description?: string; targets: Partial<Record<ProviderId, string>> }) =>
    requestJson<{ presets: WorkspacePreset[] }>('/api/v1/presets', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  deletePreset: (name: string) =>
    requestJson(`/api/v1/presets/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  applyPreset: (name: string, relaunch = false) =>
    requestJson<{ results: SwitchResult[] }>(`/api/v1/presets/${encodeURIComponent(name)}/apply`, {
      method: 'POST',
      body: JSON.stringify({ relaunch }),
    }),
  updateSettings: (patch: Record<string, unknown>) =>
    requestJson<{ settings: RegistrySettings }>('/api/v1/settings', {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),
  toggleAutoSwitch: (running: boolean) =>
    requestJson<{ running: boolean }>('/api/v1/autoswitch/toggle', {
      method: 'POST',
      body: JSON.stringify({ running }),
    }),
  tickAutoSwitch: (dryRun = false) =>
    requestJson<{ events: AutoSwitchEvent[] }>('/api/v1/autoswitch/tick', {
      method: 'POST',
      body: JSON.stringify({ dryRun }),
    }),
  migrate: (source: string, dryRun: boolean) =>
    requestJson<MigrateReport>('/api/v1/migrate', {
      method: 'POST',
      body: JSON.stringify({ source, dryRun }),
    }),
  doctor: () => requestJson<DoctorReport>('/api/v1/doctor'),
};

export function formatCountdown(iso?: string, nowMs = Date.now()): string {
  if (!iso) return '-';
  const ms = Date.parse(iso) - nowMs;
  if (!Number.isFinite(ms)) return '-';
  if (ms <= 0) return 'now';
  const totalSec = Math.floor(ms / 1000);
  const d = Math.floor(totalSec / 86400);
  const h = Math.floor((totalSec % 86400) / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function formatAgeShort(sec?: number): string | undefined {
  if (sec === undefined || !Number.isFinite(sec) || sec < 0) return undefined;
  if (sec < 60) return `${Math.round(sec)}s`;
  const m = Math.floor(sec / 60);
  if (m < 60) return `${m}m`;
  return `${Math.floor(m / 60)}h`;
}

export function describeQuotaDecision(
  decision: QuotaDecisionSummary | undefined,
  nowMs = Date.now(),
): {
  status: QuotaDecisionSummary['status'];
  label: string;
  detail: string;
} | null {
  if (!decision) return null;
  const parts: string[] = [];
  if (decision.limitingScope && decision.usedPct !== undefined && decision.thresholdPct !== undefined) {
    parts.push(`${decision.limitingScope} ${Math.round(decision.usedPct)}/${Math.round(decision.thresholdPct)}%`);
  } else if (decision.limitingScope) {
    parts.push(decision.limitingScope);
  } else if (decision.reason) {
    parts.push(decision.reason);
  }
  if (decision.nextResetAt) {
    const cd = formatCountdown(decision.nextResetAt, nowMs);
    if (cd !== '-') {
      parts.push(`reset ${cd}${decision.nextResetEstimated ? ' est.' : ''}`);
    }
  } else if (decision.status === 'wait') {
    parts.push('reset unknown');
  }
  const age = formatAgeShort(decision.sampleAgeSeconds);
  if (decision.source || decision.stale) {
    parts.push(`${decision.source ?? 'cache'}${decision.stale ? ' stale' : ''}${age ? ` ${age}` : ''}`);
  }
  return {
    status: decision.status,
    label: decision.status,
    detail: parts.join(' · '),
  };
}
