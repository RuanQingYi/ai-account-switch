import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type {
  HttpTransport,
  QuotaGroupSummary,
  QuotaWindow,
  ScopedModelWindow,
  UsageSnapshot,
} from '@accsw/core';
import { refreshAgyAccessToken } from './oauth.js';
import type { ParsedAgyCredential } from './storage.js';

export const AGY_CODE_ASSIST_ENDPOINT = 'https://daily-cloudcode-pa.googleapis.com/v1internal';
export const AGY_FALLBACK_PROJECT_ID = 'default-cli-project';

export function buildAgyUserAgent(): string {
  const arch = os.arch() === 'x64' ? 'amd64' : os.arch();
  const osType = process.platform === 'win32' ? 'windows' : process.platform;
  return `antigravity/cli/1.5.16 (accsw/1.2.0-rc.1; os_type=${osType}; arch=${arch}; auth_method=consumer)`;
}

export async function resolveDefaultAgyProjectId(): Promise<string> {
  for (const envKey of ['AGY_AUTH_PROJECT_ID', 'ANTIGRAVITY_PROJECT_ID', 'GEMINI_DEFAULT_PROJECT']) {
    const val = process.env[envKey]?.trim();
    if (val) return val;
  }
  const cachedPath = path.join(
    os.homedir(),
    '.gemini',
    'antigravity-cli',
    'cache',
    'default_project_id.txt',
  );
  const raw = await fsp.readFile(cachedPath, 'utf8').catch(() => null);
  if (raw?.trim()) return raw.trim();
  return AGY_FALLBACK_PROJECT_ID;
}

export function mapAgyPlanLabel(tierId?: string, tierName?: string): string | undefined {
  const id = (tierId ?? '').trim().toLowerCase();
  if (id === 'free-tier') return 'Free';
  if (id === 'standard-tier') return 'Standard';
  if (id === 'g1-pro-tier') return 'Pro';
  if (id === 'g1-ultra-tier') return 'Ultra';
  return tierName?.trim() || tierId?.trim() || undefined;
}

interface SummaryBucketRaw {
  id?: string;
  name?: string;
  window?: string;
  remainingFraction?: number;
  remaining_fraction?: number;
  resetTime?: string;
  reset_time?: string;
}

interface SummaryGroupRaw {
  name?: string;
  displayName?: string;
  description?: string;
  buckets?: SummaryBucketRaw[];
}

export async function fetchAgyUsage(
  accountId: string,
  cred: ParsedAgyCredential,
  http: HttpTransport,
  onTokenRefreshed?: (refreshed: { accessToken: string; refreshToken: string; expiryIso: string }) => void,
): Promise<UsageSnapshot> {
  let accessToken = cred.tokenFile.token.access_token?.trim() || '';
  if (!accessToken || cred.accessTokenExpired) {
    const rt = cred.tokenFile.token.refresh_token?.trim();
    if (!rt) {
      throw Object.assign(new Error('missing_auth'), { code: 'missing_auth' });
    }
    const refreshed = await refreshAgyAccessToken({
      refreshToken: rt,
      authMethod: cred.authMethod,
      http,
    });
    accessToken = refreshed.accessToken;
    onTokenRefreshed?.(refreshed);
  }

  const project = cred.projectId || (await resolveDefaultAgyProjectId());
  const headers = {
    Authorization: `Bearer ${accessToken}`,
    'Content-Type': 'application/json',
    Accept: 'application/json',
    'User-Agent': buildAgyUserAgent(),
  };

  const assistResp = await http.request(`${AGY_CODE_ASSIST_ENDPOINT}:loadCodeAssist`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      cloudaicompanionProject: project,
      metadata: {
        ideType: 'IDE_UNSPECIFIED',
        platform: 'PLATFORM_UNSPECIFIED',
        pluginType: 'GEMINI',
        duetProject: project,
      },
    }),
    timeoutMs: 12_000,
  });

  if (assistResp.status < 200 || assistResp.status >= 300) {
    throw Object.assign(new Error(`http-${assistResp.status}`), {
      code: `http-${assistResp.status}`,
    });
  }

  const assist = JSON.parse(assistResp.body) as {
    paidTier?: { id?: string; name?: string };
    currentTier?: { id?: string; name?: string };
  };
  const plan =
    mapAgyPlanLabel(assist.paidTier?.id, assist.paidTier?.name) ??
    mapAgyPlanLabel(assist.currentTier?.id, assist.currentTier?.name) ??
    (cred.authMethod === 'gcp' ? 'GCP PayGo' : undefined);

  const summaryResp = await http.request(`${AGY_CODE_ASSIST_ENDPOINT}:retrieveUserQuotaSummary`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ project }),
    timeoutMs: 12_000,
  });

  if (summaryResp.status === 403 && plan?.toLowerCase() === 'free') {
    return {
      provider: 'antigravity',
      accountId,
      plan: 'Free',
      fetchedAt: new Date().toISOString(),
      source: 'api',
    };
  }

  if (summaryResp.status < 200 || summaryResp.status >= 300) {
    throw Object.assign(new Error(`http-${summaryResp.status}`), {
      code: `http-${summaryResp.status}`,
      detectedPlan: plan,
    });
  }

  const summary = JSON.parse(summaryResp.body) as { groups?: SummaryGroupRaw[] };
  const groups: QuotaGroupSummary[] = [];
  let limitingFiveHour: QuotaWindow | undefined;
  let limitingWeekly: QuotaWindow | undefined;

  for (const grp of summary.groups ?? []) {
    const groupName = grp.displayName || grp.name || 'Default';
    let fiveHour: QuotaWindow | undefined;
    let weekly: QuotaWindow | undefined;

    for (const b of grp.buckets ?? []) {
      const frac = b.remainingFraction ?? b.remaining_fraction;
      if (typeof frac !== 'number' || !Number.isFinite(frac)) continue;
      const remainingPct = Math.max(0, Math.min(100, Math.round(frac * 10000) / 100));
      const usedPct = Math.max(0, Math.min(100, Math.round((100 - remainingPct) * 100) / 100));
      const resetsAt = b.resetTime || b.reset_time;
      const win: QuotaWindow = {
        usedPct,
        remainingPct,
        resetsAt,
        group: groupName,
      };
      const wType = (b.window || b.id || b.name || '').toLowerCase();
      if (wType.includes('week') || wType.includes('7d')) {
        weekly = win;
        if (!limitingWeekly || win.remainingPct < limitingWeekly.remainingPct) {
          limitingWeekly = win;
        }
      } else {
        fiveHour = win;
        if (!limitingFiveHour || win.remainingPct < limitingFiveHour.remainingPct) {
          limitingFiveHour = win;
        }
      }
    }

    groups.push({
      name: groupName,
      description: grp.description,
      fiveHour,
      weekly,
    });
  }

  // Optional per-model quota detail
  const scopedModels: ScopedModelWindow[] = [];
  const detailResp = await http
    .request(`${AGY_CODE_ASSIST_ENDPOINT}:retrieveUserQuota`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ project }),
      timeoutMs: 10_000,
    })
    .catch(() => null);
  if (detailResp && detailResp.status >= 200 && detailResp.status < 300) {
    try {
      const detail = JSON.parse(detailResp.body) as {
        buckets?: Array<{ modelId?: string; remainingFraction?: number; resetTime?: string }>;
      };
      for (const b of detail.buckets ?? []) {
        if (b.modelId && typeof b.remainingFraction === 'number') {
          const remainingPct = Math.max(0, Math.min(100, Math.round(b.remainingFraction * 10000) / 100));
          scopedModels.push({
            name: b.modelId,
            usedPct: Math.max(0, Math.min(100, Math.round((100 - remainingPct) * 100) / 100)),
            remainingPct,
            resetsAt: b.resetTime,
          });
        }
      }
    } catch {
      // non-fatal
    }
  }

  return {
    provider: 'antigravity',
    accountId,
    plan,
    fiveHour: limitingFiveHour,
    weekly: limitingWeekly,
    groups: groups.length > 0 ? groups : undefined,
    scopedModels: scopedModels.length > 0 ? scopedModels : undefined,
    fetchedAt: new Date().toISOString(),
    source: 'api',
  };
}
