import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { AccswError } from '@accsw/core';

export function getCodexHome(): string {
  const env = process.env.CODEX_HOME?.trim();
  if (env) return path.resolve(env);
  return path.join(os.homedir(), '.codex');
}

export function getCodexAuthPath(codexHome = getCodexHome()): string {
  return path.join(codexHome, 'auth.json');
}

export interface ParsedCodexAuth {
  authMode: 'chatgpt' | 'apikey';
  email?: string;
  apiKey?: string;
  accessToken?: string;
  refreshToken?: string;
  idToken?: string;
  sessionId?: string;
  chatgptUserId?: string;
  chatgptAccountId?: string;
  idTokenAccountId?: string;
  accessTokenAccountId?: string;
  accessTokenPlan?: string;
  recordKey?: string;
  plan?: string;
  planExpiresAt?: string;
  accessTokenExpiresAt?: string;
  lastRefresh?: string;
  rawJson: string;
}

export function decodeJwtPayload(jwt: string): Record<string, unknown> {
  const parts = jwt.split('.');
  if (parts.length < 2 || !parts[1]) {
    throw new AccswError('credential_error', 'Invalid JWT structure');
  }
  const b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const decoded = Buffer.from(padded, 'base64').toString('utf8');
  const obj = JSON.parse(decoded) as Record<string, unknown>;
  if (!obj || typeof obj !== 'object') {
    throw new AccswError('credential_error', 'JWT payload is not an object');
  }
  return obj;
}

export function normalizeCodexPlanLabel(raw?: string): string | undefined {
  if (!raw) return undefined;
  const v = raw.trim().toLowerCase();
  if (!v) return undefined;
  if (v === 'free') return 'Free';
  if (v === 'plus') return 'Plus';
  if (v === 'pro') return 'Pro';
  if (v === 'team' || v === 'business') return 'Business';
  if (v === 'enterprise') return 'Enterprise';
  if (v === 'edu') return 'Edu';
  return raw.trim();
}

function parseTimestampClaim(val: unknown): string | undefined {
  if (typeof val === 'string' && val.trim()) {
    const ms = Date.parse(val.trim());
    return Number.isFinite(ms) ? new Date(ms).toISOString() : undefined;
  }
  if (typeof val === 'number' && Number.isFinite(val) && val > 0) {
    const ms = val > 10_000_000_000 ? val : val * 1000;
    return new Date(ms).toISOString();
  }
  return undefined;
}

export function parseCodexAuthJson(rawJson: string): ParsedCodexAuth {
  let obj: Record<string, unknown>;
  try {
    obj = JSON.parse(rawJson) as Record<string, unknown>;
  } catch (err) {
    throw new AccswError('credential_error', 'Invalid Codex auth.json', { cause: err });
  }
  if (!obj || typeof obj !== 'object') {
    throw new AccswError('credential_error', 'Codex auth.json must be a JSON object');
  }

  const apiKey = typeof obj.OPENAI_API_KEY === 'string' ? obj.OPENAI_API_KEY.trim() : '';
  if (apiKey) {
    return {
      authMode: 'apikey',
      apiKey,
      rawJson,
    };
  }

  const tokens = obj.tokens as Record<string, unknown> | undefined;
  if (!tokens || typeof tokens !== 'object') {
    throw new AccswError('credential_error', 'Codex auth.json missing tokens object');
  }

  const accessToken = typeof tokens.access_token === 'string' ? tokens.access_token.trim() : '';
  const idToken = typeof tokens.id_token === 'string' ? tokens.id_token.trim() : '';
  const refreshToken =
    typeof tokens.refresh_token === 'string' ? tokens.refresh_token.trim() : undefined;
  const tokenAccountId =
    typeof tokens.account_id === 'string' ? tokens.account_id.trim() : '';

  if (!accessToken || !idToken) {
    throw new AccswError('credential_error', 'Codex auth.json missing access_token or id_token');
  }

  const claims = decodeJwtPayload(idToken);
  const email =
    typeof claims.email === 'string' && claims.email.trim()
      ? claims.email.trim().toLowerCase()
      : undefined;

  const authClaims = (claims['https://api.openai.com/auth'] ?? {}) as Record<string, unknown>;
  const userIdRaw = authClaims.chatgpt_user_id ?? authClaims.user_id;
  const chatgptUserId = typeof userIdRaw === 'string' ? userIdRaw.trim() : '';
  if (!chatgptUserId) {
    throw new AccswError('credential_error', 'Codex id_token missing chatgpt_user_id');
  }

  const idTokenAccountId =
    typeof authClaims.chatgpt_account_id === 'string' && authClaims.chatgpt_account_id.trim()
      ? authClaims.chatgpt_account_id.trim()
      : undefined;
  let chatgptAccountId = tokenAccountId;
  if (!chatgptAccountId && idTokenAccountId) {
    chatgptAccountId = idTokenAccountId;
  }
  if (!chatgptAccountId && Array.isArray(authClaims.organizations)) {
    const orgs = authClaims.organizations as Array<{ id?: string; is_default?: boolean }>;
    const defOrg = orgs.find((o) => o?.is_default && typeof o.id === 'string' && o.id.trim());
    const firstOrg = orgs.find((o) => typeof o?.id === 'string' && o.id.trim());
    chatgptAccountId = (defOrg?.id ?? firstOrg?.id ?? '').trim();
  }
  if (!chatgptAccountId) {
    throw new AccswError('credential_error', 'Codex auth missing chatgpt_account_id');
  }

  let accessTokenExpiresAt: string | undefined;
  let sessionId: string | undefined;
  let accessTokenAccountId: string | undefined;
  let accessTokenPlan: string | undefined;
  try {
    const atClaims = decodeJwtPayload(accessToken);
    accessTokenExpiresAt = parseTimestampClaim(atClaims.exp);
    if (typeof atClaims.session_id === 'string' && atClaims.session_id.trim()) {
      sessionId = atClaims.session_id.trim();
    }
    const atAuth = atClaims['https://api.openai.com/auth'] as Record<string, unknown> | undefined;
    if (atAuth && typeof atAuth === 'object') {
      if (typeof atAuth.chatgpt_account_id === 'string' && atAuth.chatgpt_account_id.trim()) {
        accessTokenAccountId = atAuth.chatgpt_account_id.trim();
      }
      if (typeof atAuth.chatgpt_plan_type === 'string') {
        accessTokenPlan = normalizeCodexPlanLabel(atAuth.chatgpt_plan_type);
      }
    }
  } catch {
    accessTokenExpiresAt = undefined;
  }

  return {
    authMode: 'chatgpt',
    email,
    accessToken,
    refreshToken,
    idToken,
    sessionId,
    chatgptUserId,
    chatgptAccountId,
    idTokenAccountId,
    accessTokenAccountId,
    accessTokenPlan,
    recordKey: `${chatgptUserId}::${chatgptAccountId}`,
    plan: normalizeCodexPlanLabel(
      typeof authClaims.chatgpt_plan_type === 'string' ? authClaims.chatgpt_plan_type : undefined,
    ),
    planExpiresAt: parseTimestampClaim(authClaims.chatgpt_subscription_active_until),
    accessTokenExpiresAt,
    lastRefresh: typeof obj.last_refresh === 'string' ? obj.last_refresh : undefined,
    rawJson,
  };
}

export function codexAccountIdFromRecordKey(recordKey: string): string {
  return `cx_${crypto.createHash('sha256').update(recordKey).digest('hex').slice(0, 12)}`;
}

export function convertCpaJsonToStandardCodexAuth(cpaRaw: string): string {
  const obj = JSON.parse(cpaRaw) as Record<string, unknown>;
  const idToken = typeof obj.id_token === 'string' ? obj.id_token.trim() : '';
  const accessToken = typeof obj.access_token === 'string' ? obj.access_token.trim() : '';
  if (!idToken || !accessToken) {
    throw new AccswError('usage', 'CPA JSON missing id_token or access_token');
  }

  let accountId = typeof obj.account_id === 'string' ? obj.account_id.trim() : '';
  if (!accountId) {
    const claims = decodeJwtPayload(idToken);
    const authClaims = (claims['https://api.openai.com/auth'] ?? {}) as Record<string, unknown>;
    if (typeof authClaims.chatgpt_account_id === 'string') {
      accountId = authClaims.chatgpt_account_id.trim();
    } else if (Array.isArray(authClaims.organizations)) {
      const orgs = authClaims.organizations as Array<{ id?: string; is_default?: boolean }>;
      accountId = (
        orgs.find((o) => o?.is_default && o.id)?.id ??
        orgs.find((o) => o?.id)?.id ??
        ''
      ).trim();
    }
  }
  if (!accountId) {
    throw new AccswError('usage', 'CPA JSON missing account_id');
  }

  const standard = {
    auth_mode: 'chatgpt',
    OPENAI_API_KEY: null,
    tokens: {
      id_token: idToken,
      access_token: accessToken,
      ...(typeof obj.refresh_token === 'string' && obj.refresh_token.trim()
        ? { refresh_token: obj.refresh_token.trim() }
        : {}),
      account_id: accountId,
    },
    ...(typeof obj.last_refresh === 'string' && obj.last_refresh.trim()
      ? { last_refresh: obj.last_refresh.trim() }
      : {}),
  };

  return `${JSON.stringify(standard, null, 2)}\n`;
}

export function convertStandardCodexAuthToCpaJson(authRaw: string): string {
  const parsed = parseCodexAuthJson(authRaw);
  if (parsed.authMode !== 'chatgpt') {
    throw new AccswError('usage', 'CPA export only supports ChatGPT OAuth accounts');
  }
  const obj = JSON.parse(authRaw) as {
    tokens: { id_token: string; access_token: string; refresh_token?: string; account_id?: string };
    last_refresh?: string;
  };
  const cpa = {
    type: 'codex',
    email: parsed.email,
    id_token: obj.tokens.id_token,
    access_token: obj.tokens.access_token,
    ...(obj.tokens.refresh_token ? { refresh_token: obj.tokens.refresh_token } : {}),
    account_id: obj.tokens.account_id || parsed.chatgptAccountId,
    ...(obj.last_refresh ? { last_refresh: obj.last_refresh } : {}),
  };
  return `${JSON.stringify(cpa, null, 2)}\n`;
}

export function isCodexBusinessPinnedToken(parsed: ParsedCodexAuth): boolean {
  return parsed.plan === 'Business' || parsed.accessTokenPlan === 'Business' ||
    parsed.plan === 'Enterprise' || parsed.accessTokenPlan === 'Enterprise';
}

// A workspace header alone cannot change the signed plan that Codex uses to expose tools.
export function hasDirectCodexWorkspaceLogin(parsed: ParsedCodexAuth): boolean {
  return parsed.authMode === 'chatgpt' && Boolean(parsed.chatgptAccountId) &&
    (parsed.plan === 'Business' || parsed.plan === 'Enterprise') &&
    parsed.idTokenAccountId === parsed.chatgptAccountId &&
    (!parsed.accessTokenAccountId || parsed.accessTokenAccountId === parsed.chatgptAccountId);
}

export function normalizeCodexSeatTier(raw?: string): string | undefined {
  const v = raw?.trim().toLowerCase();
  if (!v) return undefined;
  if (v === 'default' || v === 'standard') return 'Standard';
  if (v === 'prolite' || v === 'premium' || v === 'pro') return 'Premium';
  return undefined;
}

export function retargetCodexAuthWorkspace(sourceAuthRaw: string, targetChatgptAccountId: string): string {
  const targetId = targetChatgptAccountId.trim();
  if (!targetId) {
    throw new AccswError('credential_error', 'Target chatgpt_account_id is empty');
  }
  const parsed = parseCodexAuthJson(sourceAuthRaw);
  if (parsed.authMode !== 'chatgpt') {
    throw new AccswError('credential_error', 'Only ChatGPT OAuth tokens can be retargeted across workspaces');
  }
  const obj = JSON.parse(sourceAuthRaw) as Record<string, unknown>;
  const rawTokens = obj.tokens as Record<string, unknown>;
  return `${JSON.stringify(
    {
      ...obj,
      tokens: {
        ...rawTokens,
        account_id: targetId,
      },
    },
    null,
    2,
  )}\n`;
}

export interface CodexLiveReconcileResult {
  payloadSerialized: string;
  retargetedLive: boolean;
}

export function reconcileRefreshedCodexLiveAuth(opts: {
  expectedUserId?: string;
  expectedAccountId?: string;
  expectedRecordKey?: string;
  vaultPayloadSerialized: string;
  livePayloadSerialized: string;
}): CodexLiveReconcileResult | null {
  const {
    expectedUserId,
    expectedAccountId,
    expectedRecordKey,
    vaultPayloadSerialized,
    livePayloadSerialized,
  } = opts;
  if (!livePayloadSerialized || livePayloadSerialized === vaultPayloadSerialized) return null;

  let liveParsed: ParsedCodexAuth;
  let vaultParsed: ParsedCodexAuth;
  try {
    liveParsed = parseCodexAuthJson(livePayloadSerialized);
    vaultParsed = parseCodexAuthJson(vaultPayloadSerialized);
  } catch {
    return null;
  }

  if (liveParsed.authMode !== 'chatgpt' || vaultParsed.authMode !== 'chatgpt') return null;
  if (hasDirectCodexWorkspaceLogin(vaultParsed) && !hasDirectCodexWorkspaceLogin(liveParsed)) return null;

  const liveExp = liveParsed.accessTokenExpiresAt ? Date.parse(liveParsed.accessTokenExpiresAt) : 0;
  const vaultExp = vaultParsed.accessTokenExpiresAt ? Date.parse(vaultParsed.accessTokenExpiresAt) : 0;
  if (vaultExp > 0 && liveExp > 0 && liveExp < vaultExp) return null;

  if (expectedRecordKey && liveParsed.recordKey === expectedRecordKey) {
    return { payloadSerialized: livePayloadSerialized, retargetedLive: false };
  }

  const tokenRefreshed =
    liveExp > vaultExp || (liveExp === vaultExp && liveParsed.accessToken !== vaultParsed.accessToken);
  if (
    expectedUserId &&
    expectedAccountId &&
    liveParsed.chatgptUserId === expectedUserId &&
    liveParsed.chatgptAccountId !== expectedAccountId &&
    !isCodexBusinessPinnedToken(liveParsed) &&
    !isCodexBusinessPinnedToken(vaultParsed) &&
    Boolean(liveParsed.sessionId) &&
    liveParsed.sessionId === vaultParsed.sessionId &&
    tokenRefreshed
  ) {
    return {
      payloadSerialized: retargetCodexAuthWorkspace(livePayloadSerialized, expectedAccountId),
      retargetedLive: true,
    };
  }

  return null;
}
