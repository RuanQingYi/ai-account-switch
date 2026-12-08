import crypto from 'node:crypto';
import {
  type HttpTransport,
  type QuotaWindow,
  type ResetCreditCard,
  type UsageSnapshot,
} from '@accsw/core';
import { normalizeCodexPlanLabel, normalizeCodexSeatTier } from './auth.js';

export const CODEX_USAGE_URL = 'https://chatgpt.com/backend-api/wham/usage';
export const CODEX_RESET_CREDITS_URL =
  'https://chatgpt.com/backend-api/wham/rate-limit-reset-credits';
export const CODEX_RESET_CONSUME_URL =
  'https://chatgpt.com/backend-api/wham/rate-limit-reset-credits/consume';
export const CODEX_ACCOUNTS_URL = 'https://chatgpt.com/backend-api/accounts';
export const CODEX_ACCOUNTS_CHECK_URL = 'https://chatgpt.com/backend-api/accounts/check/v4-2023-04-27';
export const CODEX_SUBSCRIPTIONS_URL = 'https://chatgpt.com/backend-api/subscriptions';
export const OPENAI_ME_URL = 'https://api.openai.com/v1/me';

export type ConsumeOutcome =
  | 'reset'
  | 'already_redeemed'
  | 'nothing_to_reset'
  | 'no_credit'
  | 'unexpected_response'
  | 'http_error';

export async function fetchOpenAiMe(
  apiKey: string,
  http: HttpTransport,
): Promise<{ id: string; email?: string }> {
  const resp = await http.request(OPENAI_ME_URL, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'User-Agent': 'accsw/1.0',
    },
    timeoutMs: 6_000,
  });
  if (resp.status < 200 || resp.status >= 300) {
    throw Object.assign(new Error(`http-${resp.status}`), { code: `http-${resp.status}` });
  }
  const data = JSON.parse(resp.body) as { id?: string; email?: string };
  if (!data.id) throw new Error('invalid_me_response');
  return { id: data.id, email: data.email?.toLowerCase() };
}

function parseWhamWindow(raw: unknown): QuotaWindow | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const obj = raw as {
    used_percent?: number;
    reset_at?: number | string;
    reset_after_seconds?: number;
  };
  if (typeof obj.used_percent !== 'number' || !Number.isFinite(obj.used_percent) ||
      obj.used_percent < 0 || obj.used_percent > 100) {
    return undefined;
  }
  const usedPct = obj.used_percent;
  let resetsAt: string | undefined;
  if (typeof obj.reset_at === 'number' && Number.isFinite(obj.reset_at) && obj.reset_at > 0) {
    const ms = obj.reset_at > 10_000_000_000 ? obj.reset_at : obj.reset_at * 1000;
    resetsAt = new Date(ms).toISOString();
  } else if (typeof obj.reset_at === 'string' && obj.reset_at.trim()) {
    const ms = Date.parse(obj.reset_at);
    if (Number.isFinite(ms)) resetsAt = new Date(ms).toISOString();
  } else if (typeof obj.reset_after_seconds === 'number' && Number.isFinite(obj.reset_after_seconds)) {
    resetsAt = new Date(Date.now() + obj.reset_after_seconds * 1000).toISOString();
  }
  return {
    usedPct,
    remainingPct: Math.max(0, Math.min(100, Math.round((100 - usedPct) * 100) / 100)),
    resetsAt,
    ...((obj.reset_at != null || obj.reset_after_seconds != null) && !resetsAt ? { stale: true } : {}),
  };
}

export async function fetchCodexUsageApi(
  accountId: string,
  accessToken: string,
  chatgptAccountId: string,
  http: HttpTransport,
): Promise<UsageSnapshot> {
  const headers = {
    Authorization: `Bearer ${accessToken}`,
    'ChatGPT-Account-Id': chatgptAccountId,
    'User-Agent': 'accsw/1.0',
  };

  const resp = await http.request(CODEX_USAGE_URL, {
    method: 'GET',
    headers,
    timeoutMs: 6_000,
  });

  if (resp.status < 200 || resp.status >= 300) {
    const retryAfter = resp.headers['retry-after'] ? Number(resp.headers['retry-after']) : undefined;
    const retryAfterSeconds = Number.isFinite(retryAfter) ? retryAfter : undefined;
    let bodyCode: string | undefined;
    try {
      const errBody = JSON.parse(resp.body) as { error?: { code?: string }; code?: string };
      bodyCode = errBody?.error?.code ?? errBody?.code;
    } catch {
      // non-JSON error body
    }
    if (resp.status === 401 && (bodyCode === 'token_revoked' || bodyCode === 'invalidated_oauth_token')) {
      throw Object.assign(new Error('token_revoked'), {
        code: 'token_revoked',
        quarantined: 'OpenAI revoked OAuth token (re-login required)',
        retryAfterSeconds,
      });
    }
    throw Object.assign(new Error(`http-${resp.status}`), {
      code: `http-${resp.status}`,
      retryAfterSeconds,
    });
  }

  const data = JSON.parse(resp.body) as {
    account_id?: string;
    plan_type?: string;
    credits?: { has_credits?: boolean; unlimited?: boolean; balance?: string | number | null };
    rate_limit_reset_credits?: { available_count?: number };
    rate_limit?: {
      primary_window?: unknown;
      secondary_window?: unknown;
    };
  };

  if (typeof data.account_id === 'string' && data.account_id.trim() && data.account_id.trim() !== chatgptAccountId) {
    throw Object.assign(new Error('workspace_mismatch'), {
      code: 'workspace_mismatch',
      quarantined: 'Token is pinned to another workspace (re-login to Personal workspace required)',
      discardLastGood: true,
    });
  }

  const fiveHour = parseWhamWindow(data.rate_limit?.primary_window);
  const weekly = parseWhamWindow(data.rate_limit?.secondary_window);
  const malformedWindow = (data.rate_limit?.primary_window != null && !fiveHour) ||
    (data.rate_limit?.secondary_window != null && !weekly);
  const availableCount = data.rate_limit_reset_credits?.available_count;

  let cards: ResetCreditCard[] | undefined;
  if (fiveHour || weekly || typeof availableCount === 'number') {
    const creditsResp = await http
      .request(CODEX_RESET_CREDITS_URL, { method: 'GET', headers, timeoutMs: 5_000 })
      .catch(() => null);
    if (creditsResp && creditsResp.status >= 200 && creditsResp.status < 300) {
      try {
        const parsedCredits = JSON.parse(creditsResp.body) as {
          credits?: Array<{ id?: string; status?: string; expires_at?: string; title?: string }>;
        };
        if (Array.isArray(parsedCredits.credits)) {
          cards = parsedCredits.credits
            .filter((c) => typeof c.id === 'string' && c.id.length > 0)
            .map((c) => ({
              id: c.id!,
              status: c.status ?? 'available',
              expiresAt: c.expires_at,
              title: c.title,
            }));
        }
      } catch {
        // non-fatal
      }
    }
  }

  let creditsBalance: string | undefined;
  if (data.credits?.unlimited) creditsBalance = 'unlimited';
  else if (data.credits?.balance !== undefined && data.credits.balance !== null) {
    creditsBalance = String(data.credits.balance);
  }

  return {
    provider: 'codex',
    accountId,
    plan: normalizeCodexPlanLabel(data.plan_type),
    fiveHour,
    weekly,
    ...(malformedWindow ? { stale: true } : {}),
    creditsBalance,
    resetCredits:
      typeof availableCount === 'number' || cards
        ? { availableCount: availableCount ?? cards?.length ?? 0, cards }
        : undefined,
    fetchedAt: new Date().toISOString(),
    source: 'api',
  };
}

export interface CodexWorkspaceInfo {
  accountId: string;
  name?: string;
  plan: string;
  planExpiresAt?: string;
}

const PAID_CODEX_WORKSPACE_PLANS = new Set(['Business', 'Enterprise', 'Edu']);

export async function fetchCodexPaidWorkspaces(
  accessToken: string,
  chatgptAccountId: string,
  http: HttpTransport,
): Promise<CodexWorkspaceInfo[]> {
  try {
    const resp = await http.request(CODEX_ACCOUNTS_CHECK_URL, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'ChatGPT-Account-Id': chatgptAccountId,
        Accept: 'application/json',
        'User-Agent': 'accsw/1.0',
      },
      timeoutMs: 6_000,
    });
    if (resp.status < 200 || resp.status >= 300) return [];
    const data = JSON.parse(resp.body) as {
      accounts?: Record<
        string,
        {
          account?: {
            account_id?: string;
            name?: string | null;
            plan_type?: string;
            structure?: string;
            is_deactivated?: boolean;
          };
          entitlement?: {
            has_active_subscription?: boolean;
            expires_at?: string | null;
          };
        }
      >;
    };
    if (!data?.accounts || typeof data.accounts !== 'object') return [];

    const seen = new Set<string>();
    const results: CodexWorkspaceInfo[] = [];
    for (const [key, entry] of Object.entries(data.accounts)) {
      if (key.trim().toLowerCase() === 'default') continue;
      const acct = entry?.account;
      const ent = entry?.entitlement;
      if (!acct || acct.is_deactivated === true || acct.structure !== 'workspace') continue;
      if (ent?.has_active_subscription === false) continue;

      const accountId = (acct.account_id?.trim() || key).trim();
      if (!accountId || accountId.toLowerCase() === 'default' || seen.has(accountId)) continue;

      const plan = normalizeCodexPlanLabel(acct.plan_type);
      if (!plan || !PAID_CODEX_WORKSPACE_PLANS.has(plan)) continue;

      const name = typeof acct.name === 'string' && acct.name.trim() ? acct.name.trim() : undefined;
      let planExpiresAt: string | undefined;
      if (typeof ent?.expires_at === 'string' && ent.expires_at.trim()) {
        const ms = Date.parse(ent.expires_at.trim());
        if (Number.isFinite(ms)) planExpiresAt = new Date(ms).toISOString();
      }

      seen.add(accountId);
      results.push({ accountId, name, plan, planExpiresAt });
    }
    return results;
  } catch {
    return [];
  }
}

export async function fetchCodexAccountNames(
  accessToken: string,
  chatgptAccountId: string,
  http: HttpTransport,
): Promise<Map<string, string | null>> {
  const result = new Map<string, string | null>();
  try {
    const resp = await http.request(CODEX_ACCOUNTS_URL, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'ChatGPT-Account-Id': chatgptAccountId,
        'User-Agent': 'accsw/1.0',
      },
      timeoutMs: 5_000,
    });
    if (resp.status < 200 || resp.status >= 300) return result;
    const data = JSON.parse(resp.body) as { items?: Array<{ id?: string; name?: string | null }> };
    if (!Array.isArray(data.items)) return result;
    for (const item of data.items) {
      if (typeof item.id === 'string' && item.id.trim()) {
        const name = typeof item.name === 'string' && item.name.trim() ? item.name.trim() : null;
        result.set(item.id.trim(), name);
      }
    }
  } catch {
    // non-fatal
  }
  return result;
}

export async function fetchCodexWorkspaceSeatTier(
  accessToken: string,
  chatgptAccountId: string,
  chatgptUserId: string,
  http: HttpTransport,
): Promise<string | undefined> {
  const headers = {
    Authorization: `Bearer ${accessToken}`,
    'ChatGPT-Account-Id': chatgptAccountId,
    'User-Agent': 'accsw/1.0',
  };
  try {
    const usersResp = await http.request(
      `${CODEX_ACCOUNTS_URL}/${encodeURIComponent(chatgptAccountId)}/users?offset=0&limit=100`,
      { method: 'GET', headers, timeoutMs: 5_000 },
    );
    if (usersResp.status >= 200 && usersResp.status < 300) {
      const usersData = JSON.parse(usersResp.body) as {
        items?: Array<{ id?: string; account_user_id?: string; seat_type?: string }>;
      };
      if (Array.isArray(usersData.items)) {
        const match = usersData.items.find(
          (u) => u.id === chatgptUserId || Boolean(u.account_user_id?.startsWith(`${chatgptUserId}__`)),
        );
        const mapped = normalizeCodexSeatTier(match?.seat_type);
        if (mapped) return mapped;
      }
    }
  } catch {
    // non-fatal; fall back to subscription seat summary
  }

  try {
    const subResp = await http.request(
      `${CODEX_SUBSCRIPTIONS_URL}?account_id=${encodeURIComponent(chatgptAccountId)}`,
      { method: 'GET', headers, timeoutMs: 5_000 },
    );
    if (subResp.status >= 200 && subResp.status < 300) {
      const subData = JSON.parse(subResp.body) as {
        assigned?: { default?: number; prolite?: number };
      };
      const defCount = subData.assigned?.default ?? 0;
      const proCount = subData.assigned?.prolite ?? 0;
      if (defCount > 0 && proCount === 0) return 'Standard';
      if (proCount > 0 && defCount === 0) return 'Premium';
    }
  } catch {
    // non-fatal
  }

  return undefined;
}

export async function consumeCodexResetCredit(
  accessToken: string,
  chatgptAccountId: string,
  creditId: string,
  redeemRequestId: string | undefined,
  http: HttpTransport,
): Promise<{
  outcome: ConsumeOutcome;
  statusCode: number;
  redeemRequestId: string;
}> {
  const idempotencyKey = redeemRequestId || crypto.randomUUID();
  const resp = await http.request(CODEX_RESET_CONSUME_URL, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'ChatGPT-Account-Id': chatgptAccountId,
      'User-Agent': 'accsw/1.0',
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      redeem_request_id: idempotencyKey,
      credit_id: creditId,
    }),
    timeoutMs: 8_000,
  });

  if (resp.status < 200 || resp.status >= 300) {
    return { outcome: 'http_error', statusCode: resp.status, redeemRequestId: idempotencyKey };
  }

  try {
    const data = JSON.parse(resp.body) as { code?: string };
    switch (data.code) {
      case 'reset':
      case 'already_redeemed':
      case 'nothing_to_reset':
      case 'no_credit':
        return { outcome: data.code, statusCode: resp.status, redeemRequestId: idempotencyKey };
      default:
        return {
          outcome: 'unexpected_response',
          statusCode: resp.status,
          redeemRequestId: idempotencyKey,
        };
    }
  } catch {
    return {
      outcome: 'unexpected_response',
      statusCode: resp.status,
      redeemRequestId: idempotencyKey,
    };
  }
}
