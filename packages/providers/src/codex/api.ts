import crypto from 'node:crypto';
import {
  type HttpTransport,
  type QuotaWindow,
  type ResetCreditCard,
  type UsageSnapshot,
} from '@accsw/core';
import { normalizeCodexPlanLabel } from './auth.js';

export const CODEX_USAGE_URL = 'https://chatgpt.com/backend-api/wham/usage';
export const CODEX_RESET_CREDITS_URL =
  'https://chatgpt.com/backend-api/wham/rate-limit-reset-credits';
export const CODEX_RESET_CONSUME_URL =
  'https://chatgpt.com/backend-api/wham/rate-limit-reset-credits/consume';
export const CODEX_ACCOUNTS_URL = 'https://chatgpt.com/backend-api/accounts';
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
  if (typeof obj.used_percent !== 'number' || !Number.isFinite(obj.used_percent)) {
    return undefined;
  }
  const usedPct = Math.max(0, Math.min(100, Math.round(obj.used_percent * 100) / 100));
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
    throw Object.assign(new Error(`http-${resp.status}`), {
      code: `http-${resp.status}`,
      retryAfterSeconds: Number.isFinite(retryAfter) ? retryAfter : undefined,
    });
  }

  const data = JSON.parse(resp.body) as {
    plan_type?: string;
    credits?: { has_credits?: boolean; unlimited?: boolean; balance?: string | number | null };
    rate_limit_reset_credits?: { available_count?: number };
    rate_limit?: {
      primary_window?: unknown;
      secondary_window?: unknown;
    };
  };

  const fiveHour = parseWhamWindow(data.rate_limit?.primary_window);
  const weekly = parseWhamWindow(data.rate_limit?.secondary_window);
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
    creditsBalance,
    resetCredits:
      typeof availableCount === 'number' || cards
        ? { availableCount: availableCount ?? cards?.length ?? 0, cards }
        : undefined,
    fetchedAt: new Date().toISOString(),
    source: 'api',
  };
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
