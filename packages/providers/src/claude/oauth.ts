import { execFile } from 'node:child_process';
import {
  AccswError,
  type HttpTransport,
  type ResetCreditCard,
  type ScopedModelWindow,
  type UsageSnapshot,
} from '@accsw/core';
import {
  type ClaudeOAuthPayload,
  extractClaudeOAuthData,
  isClaudeSetupToken,
  looksLikeClaudeApiKey,
} from './credentials.js';

export const CLAUDE_OAUTH_TOKEN_URL = 'https://platform.claude.com/v1/oauth/token';
export const CLAUDE_OAUTH_CLIENT_ID = '9d1c250a-e61b-44d9-88ed-5944d1962f5e';
export const CLAUDE_OAUTH_BETA_HEADER = 'oauth-2025-04-20';
export const CLAUDE_USAGE_URL = 'https://api.anthropic.com/api/oauth/usage?cedar_ember=1';
export const CLAUDE_PROFILE_URL = 'https://api.anthropic.com/api/oauth/profile';
export const CLAUDE_MESSAGES_URL = 'https://api.anthropic.com/v1/messages';

const EXPIRY_BUFFER_MS = 5 * 60 * 1000;

/**
 * The usage endpoint reports reset grants only to the Claude Code CLI of a recent version: another client gets
 * `ineligible_reason: "surface"`, an unversioned one `"cli_version"`. Takes the output of `claude --version`.
 */
export function claudeUsageUserAgent(versionOutput: string | undefined): string {
  const version = versionOutput?.trim().split(/\s+/)[0] ?? '';
  return /^\d+\.\d+/.test(version) ? `claude-cli/${version} (external, cli)` : 'accsw/1.0';
}

let usageUserAgent: Promise<string> | undefined;
function resolveClaudeUsageUserAgent(): Promise<string> {
  usageUserAgent ??= new Promise((resolve) => {
    execFile('claude', ['--version'], { timeout: 4000, windowsHide: true }, (error, stdout) =>
      resolve(claudeUsageUserAgent(error ? undefined : stdout)));
  });
  return usageUserAgent;
}
const refreshGates = new Map<string, Promise<RefreshOutcome>>();

export interface ClaudeProfileInfo {
  uuid: string;
  email?: string;
  organizationUuid?: string;
  planLabel?: string;
  seatTier?: string;
  tier?: string;
  subscriptionStatus?: string;
}

export interface RefreshOutcome {
  credentialsRaw?: string;
  error?: 'invalid_grant' | 'invalid_client' | 'no_refresh_token' | 'transient';
  account?: { uuid: string; email?: string; organizationUuid?: string };
}

export function isClaudeAccessTokenExpired(oauth: ClaudeOAuthPayload, nowMs = Date.now()): boolean {
  if (typeof oauth.expiresAt !== 'number' || !Number.isFinite(oauth.expiresAt)) return false;
  return nowMs + EXPIRY_BUFFER_MS >= oauth.expiresAt;
}

/**
 * Serialized single-use refresh-token consume gate per account ID.
 * Never drops a rotated successor token once received.
 */
export async function refreshClaudeWithGate(
  accountId: string,
  readFreshest: () => Promise<string | null>,
  persistRotated: (newRaw: string) => Promise<void>,
  http: HttpTransport,
): Promise<RefreshOutcome> {
  const inflight = refreshGates.get(accountId);
  if (inflight) return inflight;

  const task = (async (): Promise<RefreshOutcome> => {
    const raw = await readFreshest();
    if (!raw) return { error: 'no_refresh_token' };
    const outcome = await tryRefreshClaudeToken(raw, http);
    if (outcome.credentialsRaw) {
      await persistRotated(outcome.credentialsRaw);
    }
    return outcome;
  })();

  refreshGates.set(accountId, task);
  try {
    return await task;
  } finally {
    refreshGates.delete(accountId);
  }
}

export async function tryRefreshClaudeToken(
  credentialsRaw: string,
  http: HttpTransport,
): Promise<RefreshOutcome> {
  let root: Record<string, unknown>;
  try {
    root = JSON.parse(credentialsRaw) as Record<string, unknown>;
  } catch {
    return { error: 'transient' };
  }
  const oauth = root?.claudeAiOauth as ClaudeOAuthPayload | undefined;
  if (!oauth || typeof oauth !== 'object' || !oauth.refreshToken) {
    return { error: 'no_refresh_token' };
  }

  try {
    const resp = await http.request(CLAUDE_OAUTH_TOKEN_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'accsw/1.0',
      },
      body: JSON.stringify({
        grant_type: 'refresh_token',
        refresh_token: oauth.refreshToken,
        client_id: CLAUDE_OAUTH_CLIENT_ID,
      }),
      timeoutMs: 10_000,
    });

    if (resp.status >= 200 && resp.status < 300) {
      const data = JSON.parse(resp.body) as {
        access_token?: string;
        expires_in?: number;
        refresh_token?: string;
        scope?: string;
        account?: { uuid?: string; email_address?: string };
        organization?: { uuid?: string };
      };
      if (!data.access_token) return { error: 'transient' };
      const nowMs = Date.now();
      const updatedOauth: ClaudeOAuthPayload = {
        ...oauth,
        accessToken: data.access_token,
        expiresAt: nowMs + (data.expires_in ?? 3600) * 1000,
      };
      if (data.refresh_token) updatedOauth.refreshToken = data.refresh_token;
      if (data.scope) updatedOauth.scopes = data.scope.split(/\s+/).filter(Boolean);

      const nextRoot = { ...root, claudeAiOauth: updatedOauth };
      const account =
        data.account?.uuid
          ? {
              uuid: data.account.uuid,
              email: data.account.email_address,
              organizationUuid: data.organization?.uuid,
            }
          : undefined;

      return {
        credentialsRaw: JSON.stringify(nextRoot),
        account,
      };
    }

    if (resp.status === 400 || resp.status === 401 || resp.status === 403) {
      try {
        const errBody = JSON.parse(resp.body) as { error?: string };
        if (errBody.error === 'invalid_grant') return { error: 'invalid_grant' };
        if (errBody.error === 'invalid_client') return { error: 'invalid_client' };
      } catch {
        // non-JSON error body stays transient
      }
    }
    return { error: 'transient' };
  } catch {
    return { error: 'transient' };
  }
}

export async function fetchClaudeProfile(
  accessToken: string,
  http: HttpTransport,
): Promise<ClaudeProfileInfo | null> {
  try {
    const resp = await http.request(CLAUDE_PROFILE_URL, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
        'User-Agent': 'accsw/1.0',
      },
      timeoutMs: 5_000,
    });
    if (resp.status < 200 || resp.status >= 300) return null;
    const data = JSON.parse(resp.body) as {
      account?: { uuid?: string; email?: string; subscription_status?: string };
      organization?: {
        uuid?: string;
        organization_type?: string;
        rate_limit_tier?: string;
        seat_tier?: string;
        billing_type?: string;
      };
    };
    const uuid = data.account?.uuid?.trim();
    if (!uuid) return null;

    const planLabel = mapClaudePlanLabel(
      data.organization?.rate_limit_tier,
      data.organization?.organization_type,
      data.account?.subscription_status,
    );
    const seatTier = mapClaudeSeatTier(
      data.organization?.seat_tier,
      data.organization?.rate_limit_tier,
      data.organization?.organization_type,
    );

    return {
      uuid,
      email: data.account?.email,
      organizationUuid: data.organization?.uuid,
      planLabel,
      seatTier,
      tier: data.organization?.rate_limit_tier,
      subscriptionStatus: data.account?.subscription_status,
    };
  } catch {
    return null;
  }
}

export function mapClaudeSeatTier(
  seatTier?: string,
  rateLimitTier?: string,
  orgType?: string,
): string | undefined {
  const seat = (seatTier ?? '').trim().toLowerCase();
  const org = (orgType ?? '').trim().toLowerCase();
  const rate = (rateLimitTier ?? '').trim().toLowerCase();
  const isOrg =
    org.includes('team') ||
    org.includes('enterprise') ||
    seat.startsWith('team_') ||
    seat.startsWith('enterprise_');
  if (!isOrg) return undefined;

  if (
    seat.includes('premium') ||
    seat.includes('tier_1') ||
    seat.includes('tier_2') ||
    rate.includes('max_5x') ||
    rate.includes('max_20x') ||
    rate.includes('premium')
  ) {
    return 'Premium';
  }
  if (
    seat.includes('standard') ||
    seat.includes('base') ||
    seat.includes('default') ||
    seat.includes('tier_0') ||
    rate === 'default_raven' ||
    (rate.includes('team') && !rate.includes('max'))
  ) {
    return 'Standard';
  }
  return undefined;
}

export function mapClaudePlanLabel(
  tier?: string,
  orgType?: string,
  subscriptionStatus?: string,
): string | undefined {
  if (subscriptionStatus === 'canceled') return 'Free';
  const org = (orgType ?? '').toLowerCase();
  const t = (tier ?? '').toLowerCase();
  // Check organization type BEFORE rate_limit_tier: Claude Team/Enterprise seats often carry
  // high rate-limit tiers like `default_claude_max_5x` while still being Team/Enterprise plans.
  if (org === 'claude_enterprise' || org.includes('enterprise')) return 'Enterprise';
  if (org === 'claude_team' || org.includes('team')) return 'Team';
  if (t.includes('max_20x') || t.includes('ultra')) return 'Ultra';
  if (t.includes('max_5x') || t.includes('max')) return 'Max 5x';
  if (t.includes('pro')) return 'Pro';
  if (t.includes('team')) return 'Team';
  if (t.includes('enterprise')) return 'Enterprise';
  if (t.includes('free')) return 'Free';
  return undefined;
}

export async function fetchClaudeUsage(
  accountId: string,
  credentialsRaw: string,
  http: HttpTransport,
  opts?: { headerProbe?: boolean; fableProbe?: boolean },
): Promise<UsageSnapshot> {
  const nowIso = new Date().toISOString();
  if (looksLikeClaudeApiKey(credentialsRaw)) {
    return {
      provider: 'claude',
      accountId,
      plan: 'API Key',
      fetchedAt: nowIso,
      source: 'local',
    };
  }

  const oauth = extractClaudeOAuthData(credentialsRaw);
  if (!oauth?.accessToken) {
    throw new AccswError('credential_not_found', 'Claude credential missing access token');
  }

  if (isClaudeSetupToken(oauth)) {
    if (!opts?.headerProbe) {
      return {
        provider: 'claude',
        accountId,
        plan: 'Setup Token',
        fetchedAt: nowIso,
        error: 'setup_token_probe_disabled',
        source: 'local',
      };
    }
    return fetchClaudeUsageViaHeaderProbe(accountId, oauth.accessToken, http, Boolean(opts.fableProbe));
  }

  const resp = await http.request(CLAUDE_USAGE_URL, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${oauth.accessToken}`,
      'anthropic-beta': CLAUDE_OAUTH_BETA_HEADER,
      'User-Agent': await resolveClaudeUsageUserAgent(),
    },
    timeoutMs: 6_000,
  });

  if (resp.status < 200 || resp.status >= 300) {
    const retryAfter = resp.headers['retry-after'] ? Number(resp.headers['retry-after']) : undefined;
    throw Object.assign(new Error(`http-${resp.status}`), {
      code: `http-${resp.status}`,
      retryAfterSeconds: Number.isFinite(retryAfter) ? retryAfter : undefined,
    });
  }

  const body = JSON.parse(resp.body) as {
    five_hour?: { utilization?: number | null; resets_at?: string } | null;
    seven_day?: { utilization?: number | null; resets_at?: string } | null;
    limits?: Array<{
      kind?: string;
      scope?: { model?: { display_name?: string } };
      percent?: number;
      resets_at?: string;
    }>;
    cedar_ember?: {
      eligible?: boolean;
      grants?: Array<{
        id?: string;
        label?: string;
        clears?: unknown;
        resets_left?: number | null;
        usable_now?: boolean | null;
        paused?: boolean | null;
        ends_at?: string | null;
      }>;
    } | null;
  };

  const fiveHour =
    body.five_hour && typeof body.five_hour.utilization === 'number'
      ? {
          usedPct: clampPct(body.five_hour.utilization),
          remainingPct: clampPct(100 - body.five_hour.utilization),
          resetsAt: body.five_hour.resets_at,
        }
      : undefined;

  const weekly =
    body.seven_day && typeof body.seven_day.utilization === 'number'
      ? {
          usedPct: clampPct(body.seven_day.utilization),
          remainingPct: clampPct(100 - body.seven_day.utilization),
          resetsAt: body.seven_day.resets_at,
        }
      : undefined;

  const scopedModels: ScopedModelWindow[] = [];
  for (const lim of body.limits ?? []) {
    const name = lim.scope?.model?.display_name;
    if (name && typeof lim.percent === 'number') {
      scopedModels.push({
        name,
        usedPct: clampPct(lim.percent),
        remainingPct: clampPct(100 - lim.percent),
        resetsAt: lim.resets_at,
      });
    }
  }

  const resetCredits = parseClaudeResetCredits(body.cedar_ember);

  return {
    provider: 'claude',
    accountId,
    fiveHour,
    weekly,
    scopedModels: scopedModels.length > 0 ? scopedModels : undefined,
    resetCredits,
    fetchedAt: nowIso,
    source: 'api',
  };
}

interface CedarEmberGrantPayload {
  id?: string;
  label?: string;
  clears?: unknown;
  resets_left?: number | null;
  usable_now?: boolean | null;
  paused?: boolean | null;
  ends_at?: string | null;
}

interface CedarEmberPayload {
  eligible?: boolean;
  ineligible_reason?: string | null;
  grants?: CedarEmberGrantPayload[];
}

/** A label naming a model wins over the windows: a model's weekly bucket has a generic name. */
function resetKind(label: string | undefined, clears: string[] | undefined): string | undefined {
  const names = (clears ?? []).map((c) => c.toLowerCase());
  const fiveHour = names.some((c) => c === 'five_hour' || c === '5h');
  const week = names.some((c) => c === 'seven_day' || c === 'weekly' || c === '7d');
  if (fiveHour && week) return 'full';
  if (/\bfable\b/i.test(label ?? '') || names.some((c) => c.includes('fable'))) return 'fable';
  if (week) return '7d';
  if (fiveHour) return '5h';
  return undefined;
}

export function parseClaudeResetCredits(
  cedarEmber: CedarEmberPayload | null | undefined,
): UsageSnapshot['resetCredits'] {
  if (!cedarEmber || typeof cedarEmber !== 'object') {
    return undefined;
  }
  const grants = Array.isArray(cedarEmber.grants) ? cedarEmber.grants : [];
  // Only "no_grant" is a real zero: any other reason means the endpoint would not say.
  if (cedarEmber.eligible === false && grants.length === 0
    && typeof cedarEmber.ineligible_reason === 'string' && cedarEmber.ineligible_reason !== 'no_grant') {
    return undefined;
  }
  let availableCount = 0;
  const cards: ResetCreditCard[] = [];

  for (let i = 0; i < grants.length; i++) {
    const g = grants[i];
    if (!g || typeof g !== 'object') continue;
    const resetsLeft = typeof g.resets_left === 'number' && Number.isFinite(g.resets_left)
      ? Math.max(0, Math.floor(g.resets_left))
      : undefined;
    const usableNow = typeof g.usable_now === 'boolean' ? g.usable_now : undefined;
    const clears = Array.isArray(g.clears)
      ? g.clears.filter((c): c is string => typeof c === 'string' && c.trim().length > 0)
      : undefined;

    const kind = resetKind(typeof g.label === 'string' ? g.label : undefined, clears);

    let status: string;
    if (g.paused === true) {
      status = 'paused';
    } else if ((resetsLeft ?? 0) <= 0) {
      status = 'used';
    } else if (usableNow === false) {
      status = 'paused';
    } else {
      status = 'available';
      availableCount += resetsLeft!;
    }

    cards.push({
      id: typeof g.id === 'string' && g.id.length > 0 ? g.id : `grant-${i}`,
      status,
      ...(typeof g.ends_at === 'string' && g.ends_at.length > 0 ? { expiresAt: g.ends_at } : {}),
      ...(typeof g.label === 'string' && g.label.length > 0 ? { title: g.label } : {}),
      ...(resetsLeft !== undefined ? { resetsLeft } : {}),
      ...(usableNow !== undefined ? { usableNow } : {}),
      ...(clears && clears.length > 0 ? { clears } : {}),
      ...(kind ? { kind } : {}),
    });
  }

  return { availableCount, cards };
}

async function fetchClaudeUsageViaHeaderProbe(
  accountId: string,
  accessToken: string,
  http: HttpTransport,
  fableProbe: boolean,
): Promise<UsageSnapshot> {
  const probeModel = async (model: string) =>
    http.request(CLAUDE_MESSAGES_URL, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'anthropic-beta': CLAUDE_OAUTH_BETA_HEADER,
        'anthropic-version': '2023-06-01',
        'Content-Type': 'application/json',
        'User-Agent': 'accsw/1.0',
      },
      body: JSON.stringify({
        model,
        max_tokens: 1,
        system: "You are Claude Code, Anthropic's official CLI for Claude.",
        messages: [{ role: 'user', content: 'hi' }],
      }),
      timeoutMs: 10_000,
    });

  const mainResp = await probeModel('claude-haiku-5-5');
  if (mainResp.status !== 200 && mainResp.status !== 429) {
    throw Object.assign(new Error(`http-${mainResp.status}`), { code: `http-${mainResp.status}` });
  }

  const h = mainResp.headers;
  const parseUnified = (prefix: string) => {
    const utilStr = h[`anthropic-ratelimit-unified-${prefix}-utilization`];
    if (utilStr === undefined) return undefined;
    const frac = Number(utilStr);
    if (!Number.isFinite(frac) || frac < 0) return undefined;
    const usedPct = clampPct(frac * 100);
    const resetSec = Number(h[`anthropic-ratelimit-unified-${prefix}-reset`]);
    const resetsAt =
      Number.isFinite(resetSec) && resetSec > 0
        ? new Date(resetSec * 1000).toISOString()
        : undefined;
    return { usedPct, remainingPct: clampPct(100 - usedPct), resetsAt };
  };

  const fiveHour = parseUnified('5h');
  const weekly = parseUnified('7d');
  const rejected =
    h['anthropic-ratelimit-unified-status'] === 'rejected'
      ? {
          retryAfterSeconds: Number.isFinite(Number(h['retry-after']))
            ? Number(h['retry-after'])
            : undefined,
          resetsAt: Number.isFinite(Number(h['anthropic-ratelimit-unified-reset']))
            ? new Date(Number(h['anthropic-ratelimit-unified-reset']) * 1000).toISOString()
            : undefined,
        }
      : undefined;

  const scopedModels: ScopedModelWindow[] = [];
  if (fableProbe && !rejected) {
    const fableResp = await probeModel('claude-fable-5-1').catch(() => null);
    if (fableResp && (fableResp.status === 200 || fableResp.status === 429)) {
      const u = Number(fableResp.headers['anthropic-ratelimit-unified-7d_oi-utilization']);
      if (Number.isFinite(u) && u >= 0) {
        const usedPct = clampPct(u * 100);
        const r = Number(fableResp.headers['anthropic-ratelimit-unified-7d_oi-reset']);
        scopedModels.push({
          name: 'Fable',
          usedPct,
          remainingPct: clampPct(100 - usedPct),
          resetsAt: Number.isFinite(r) && r > 0 ? new Date(r * 1000).toISOString() : undefined,
        });
      }
    }
  }

  return {
    provider: 'claude',
    accountId,
    plan: 'Setup Token',
    fiveHour,
    weekly,
    scopedModels: scopedModels.length > 0 ? scopedModels : undefined,
    rejected,
    fetchedAt: new Date().toISOString(),
    source: 'headers',
  };
}

function clampPct(val: number): number {
  return Math.max(0, Math.min(100, Math.round(val * 100) / 100));
}
