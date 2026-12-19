import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import { type OsSecurityBackend, atomicWriteFile, withDirectoryLock } from '@accsw/core';
import {
  getClaudeCredentialsPath,
  getClaudeGlobalConfigPath,
  getClaudeOAuthKeychainService,
  getSiblingClaudeGlobalConfigPath,
} from './paths.js';

export const SHARED_CREDENTIAL_KEYS = new Set([
  'mcpOAuth',
  'mcpOAuthClientConfig',
  'mcpXaaIdp',
  'mcpXaaIdpConfig',
  'pluginSecrets',
]);

export const CLAUDE_MANAGED_KEYCHAIN_SERVICE = 'Claude Code';
const OAUTH_TOKEN_PREFIXES = ['sk-ant-oat', 'sk-ant-ort'];

export interface ClaudeOAuthPayload {
  accessToken?: string;
  refreshToken?: string;
  expiresAt?: number;
  refreshTokenExpiresAt?: number;
  scopes?: string[];
  subscriptionType?: string;
  accountUuid?: string;
}

export interface ClaudeOAuthAccountSection {
  emailAddress?: string;
  accountUuid?: string;
  organizationUuid?: string;
  organizationName?: string;
  organizationRole?: string;
  displayName?: string;
  [key: string]: unknown;
}

export interface ClaudeSlotPayload {
  credentialsRaw: string;
  oauthAccount?: ClaudeOAuthAccountSection | null;
  primaryApiKey?: string;
}

export function looksLikeClaudeApiKey(credentials: string | null | undefined): boolean {
  if (!credentials) return false;
  const trimmed = credentials.trim();
  if (!trimmed || trimmed.startsWith('{')) return false;
  return (
    trimmed.startsWith('sk-ant-') &&
    !OAUTH_TOKEN_PREFIXES.some((prefix) => trimmed.startsWith(prefix))
  );
}

export function extractClaudeOAuthData(credentialsRaw: string): ClaudeOAuthPayload | null {
  if (looksLikeClaudeApiKey(credentialsRaw)) return null;
  try {
    const parsed = JSON.parse(credentialsRaw) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object') return null;
    const oauth = parsed.claudeAiOauth;
    if (!oauth || typeof oauth !== 'object') return null;
    return oauth as ClaudeOAuthPayload;
  } catch {
    return null;
  }
}

export function isClaudeSetupToken(oauth: ClaudeOAuthPayload | null): boolean {
  if (!oauth || oauth.refreshToken) return false;
  if (!Array.isArray(oauth.scopes)) return false;
  return oauth.scopes.length === 1 && oauth.scopes[0] === 'user:inference';
}

/**
 * True when `candidateRaw` holds a usable login newer than the one in `currentRaw`. Refresh tokens are single-use, so of
 * two copies of one login only the copy refreshed last still works, and every refresh moves `expiresAt` forward.
 */
export function isFresherClaudeLogin(
  candidateRaw: string | null | undefined,
  currentRaw: string | null | undefined,
): boolean {
  const candidate = candidateRaw ? extractClaudeOAuthData(candidateRaw) : null;
  if (!candidate?.accessToken || !candidate.refreshToken || typeof candidate.expiresAt !== 'number') {
    return false;
  }
  if (looksLikeClaudeApiKey(currentRaw)) return false;
  const current = currentRaw ? extractClaudeOAuthData(currentRaw) : null;
  if (isClaudeSetupToken(current)) return false;
  if (!current?.accessToken || !current.refreshToken) return true;
  if (current.accessToken === candidate.accessToken && current.refreshToken === candidate.refreshToken) {
    return false;
  }
  return typeof current.expiresAt !== 'number' || candidate.expiresAt > current.expiresAt;
}

/** `baseRaw` with its Claude login replaced by the one in `sourceRaw`; every other key of `baseRaw` is kept. */
export function withClaudeOAuthFrom(baseRaw: string, sourceRaw: string): string {
  const oauth = extractClaudeOAuthData(sourceRaw);
  if (!oauth) return baseRaw;
  let base: Record<string, unknown> = {};
  try {
    const parsed = JSON.parse(baseRaw) as unknown;
    if (parsed && typeof parsed === 'object') base = parsed as Record<string, unknown>;
  } catch {
    // A corrupt copy holds nothing worth keeping
  }
  return JSON.stringify({ ...base, claudeAiOauth: oauth });
}

export function claudeCredentialFingerprint(credentialsRaw: string): string | null {
  if (!credentialsRaw) return null;
  const oauth = extractClaudeOAuthData(credentialsRaw);
  if (oauth?.refreshToken) {
    return `sha256:${crypto.createHash('sha256').update(oauth.refreshToken).digest('hex')}`;
  }
  return `sha256-full:${crypto.createHash('sha256').update(credentialsRaw).digest('hex')}`;
}

export function claudeLoginExpiresAtIso(credentialsRaw: string): string | undefined {
  const oauth = extractClaudeOAuthData(credentialsRaw);
  const ms = oauth?.refreshTokenExpiresAt;
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms <= 0) return undefined;
  return new Date(ms).toISOString();
}

export function mergeSharedCredentialFields(
  targetCredentialsRaw: string,
  liveCredentialsRaw: string | null,
): string {
  if (looksLikeClaudeApiKey(targetCredentialsRaw)) return targetCredentialsRaw;
  let targetObj: Record<string, unknown>;
  try {
    targetObj = JSON.parse(targetCredentialsRaw) as Record<string, unknown>;
  } catch {
    return targetCredentialsRaw;
  }
  if (!targetObj || typeof targetObj !== 'object') return targetCredentialsRaw;

  let liveObj: Record<string, unknown> | null = null;
  if (liveCredentialsRaw && !looksLikeClaudeApiKey(liveCredentialsRaw)) {
    try {
      const parsed = JSON.parse(liveCredentialsRaw) as Record<string, unknown>;
      if (parsed && typeof parsed === 'object') liveObj = parsed;
    } catch {
      liveObj = null;
    }
  }

  for (const key of SHARED_CREDENTIAL_KEYS) {
    delete targetObj[key];
    if (liveObj && key in liveObj) {
      targetObj[key] = liveObj[key];
    }
  }
  return JSON.stringify(targetObj);
}

export async function readLiveClaudeCredentials(
  osSecurity: OsSecurityBackend,
): Promise<{ raw: string | null; source: 'keychain' | 'file' | 'none' }> {
  if (process.platform === 'darwin') {
    const service = getClaudeOAuthKeychainService();
    const user = process.env.USER || 'claude';
    const kc = await osSecurity.readCredential(service, user).catch(() => null);
    if (kc) return { raw: kc, source: 'keychain' };
    const managedKey = await osSecurity
      .readCredential(CLAUDE_MANAGED_KEYCHAIN_SERVICE, user)
      .catch(() => null);
    if (managedKey) return { raw: managedKey, source: 'keychain' };
  }

  const credPath = getClaudeCredentialsPath();
  const fileRaw = await fsp.readFile(credPath, 'utf8').catch(() => null);
  if (fileRaw && fileRaw.trim()) {
    return { raw: fileRaw, source: 'file' };
  }

  // On non-macOS, managed API key can live in ~/.claude.json primaryApiKey
  const globalCfg = await readClaudeGlobalConfig();
  if (typeof globalCfg?.primaryApiKey === 'string' && globalCfg.primaryApiKey.trim()) {
    return { raw: globalCfg.primaryApiKey.trim(), source: 'file' };
  }

  return { raw: null, source: 'none' };
}

export async function writeLiveClaudeCredentials(
  osSecurity: OsSecurityBackend,
  credentialsRaw: string,
): Promise<void> {
  if (looksLikeClaudeApiKey(credentialsRaw)) {
    if (process.platform === 'darwin') {
      const user = process.env.USER || 'claude';
      await osSecurity.writeCredential(CLAUDE_MANAGED_KEYCHAIN_SERVICE, user, credentialsRaw.trim());
    }
    return;
  }

  const credPath = getClaudeCredentialsPath();
  await atomicWriteFile(credPath, `${credentialsRaw.trim()}\n`, 0o600);

  if (process.platform === 'darwin') {
    const service = getClaudeOAuthKeychainService();
    const user = process.env.USER || 'claude';
    await osSecurity.writeCredential(service, user, credentialsRaw.trim());
  }
}

export async function readClaudeGlobalConfig(
  cfgPath: string = getClaudeGlobalConfigPath(),
): Promise<Record<string, unknown> | null> {
  const raw = await fsp.readFile(cfgPath, 'utf8').catch(() => null);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

export async function patchClaudeGlobalConfig(
  oauthAccount: ClaudeOAuthAccountSection | null | undefined,
  primaryApiKey?: string,
): Promise<void> {
  const cfgPath = getClaudeGlobalConfigPath();
  await patchClaudeConfigFile(cfgPath, oauthAccount, primaryApiKey);
  const sibling = getSiblingClaudeGlobalConfigPath(cfgPath);
  if (!sibling) return;
  // Best effort: the sibling only caches the account, and Claude Code rewrites it when it next starts there.
  await withDirectoryLock(
    `${sibling}.lock`,
    () => patchClaudeConfigFile(sibling, oauthAccount, primaryApiKey),
    { timeoutMs: 3000, stalenessMs: 10_000, touchIntervalMs: 3000 },
  ).catch(() => {});
}

async function patchClaudeConfigFile(
  cfgPath: string,
  oauthAccount: ClaudeOAuthAccountSection | null | undefined,
  primaryApiKey: string | undefined,
): Promise<void> {
  const current = (await readClaudeGlobalConfig(cfgPath)) ?? {};
  const next: Record<string, unknown> = { ...current };

  if (oauthAccount !== undefined) {
    if (oauthAccount === null) {
      delete next.oauthAccount;
    } else {
      next.oauthAccount = oauthAccount;
    }
  }

  if (primaryApiKey !== undefined) {
    if (primaryApiKey === '') {
      delete next.primaryApiKey;
    } else {
      next.primaryApiKey = primaryApiKey;
    }
  }

  await atomicWriteFile(cfgPath, `${JSON.stringify(next, null, 2)}\n`, 0o600);
}
