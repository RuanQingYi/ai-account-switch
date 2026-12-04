import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  AccswError,
  type OsSecurityBackend,
  atomicWriteFile,
} from '@accsw/core';
import { decodeJwtPayload } from '../codex/auth.js';

export const AGY_KEYRING_SERVICE = 'gemini';
export const AGY_KEYRING_USER = 'antigravity';

export interface AgyTokenInner {
  access_token?: string;
  token_type?: string;
  refresh_token?: string;
  expiry?: string;
}

export interface AgyTokenFile {
  token: AgyTokenInner;
  auth_method?: string;
  id_token?: string;
  id_token_email?: string;
  project_id?: string;
  region?: string;
  user_tier?: string;
  tier_display_name?: string;
  wif_provider?: string;
  saved_wif_provider?: string;
  writer_id?: string;
}

export interface ParsedAgyCredential {
  rawJson: string;
  tokenFile: AgyTokenFile;
  email?: string;
  sub?: string;
  authMethod: 'consumer' | 'gcp';
  projectId?: string;
  region?: string;
  accountId: string;
  fingerprint: string;
  accessTokenExpired: boolean;
}

export function getAgyCliDir(): string {
  const tokenOverride = process.env.AGY_AUTH_AGY_TOKEN_FILE?.trim();
  if (tokenOverride) return path.dirname(path.resolve(tokenOverride));
  return path.join(os.homedir(), '.gemini', 'antigravity-cli');
}

export function getAgyCliTokenFilePath(): string {
  const override = process.env.AGY_AUTH_AGY_TOKEN_FILE?.trim();
  if (override) return path.resolve(override);
  return path.join(getAgyCliDir(), 'antigravity-oauth-token');
}

export function getAgyDesktopTokenFilePath(): string {
  const override = process.env.AGY_AUTH_DESKTOP_TOKEN_FILE?.trim();
  if (override) return path.resolve(override);
  if (process.env.AGY_AUTH_AGY_TOKEN_FILE?.trim()) return '';
  return path.join(os.homedir(), '.gemini', 'jetski-standalone-oauth-token');
}

export function getAgySettingsPath(): string {
  return path.join(getAgyCliDir(), 'settings.json');
}

export function getAgyGoogleAccountsCachePath(): string {
  if (process.env.AGY_AUTH_AGY_TOKEN_FILE?.trim()) {
    return path.join(path.dirname(getAgyCliDir()), 'google_accounts.json');
  }
  return path.join(os.homedir(), '.gemini', 'google_accounts.json');
}

export function isAgyKeyringEnabled(): boolean {
  if (process.env.AGY_AUTH_STORAGE === 'file') return false;
  const forceFile = process.env.AGY_CLI_FORCE_FILE_TOKEN_STORAGE?.trim().toLowerCase();
  if (forceFile === '1' || forceFile === 'true') return false;
  if (
    process.platform === 'linux' &&
    !process.env.DBUS_SESSION_BUS_ADDRESS &&
    !process.env.XDG_RUNTIME_DIR
  ) {
    return false;
  }
  return true;
}

export function normalizeAgySecret(rawSecret: string): string {
  const trimmed = rawSecret.trim();
  if (trimmed.startsWith('go-keyring-base64:')) {
    const b64 = trimmed.slice('go-keyring-base64:'.length).trim();
    return Buffer.from(b64, 'base64').toString('utf8');
  }
  return trimmed;
}

export function encodeAgyMacKeyringSecret(rawJson: string): string {
  return `go-keyring-base64:${Buffer.from(rawJson, 'utf8').toString('base64')}`;
}

export function parseAgyCredential(rawSecret: string, gcpOverrides?: { projectId?: string; region?: string }): ParsedAgyCredential {
  const normalized = normalizeAgySecret(rawSecret);
  let parsed: AgyTokenFile;
  try {
    parsed = JSON.parse(normalized) as AgyTokenFile;
  } catch (err) {
    throw new AccswError('credential_error', 'Invalid Antigravity credential JSON', { cause: err });
  }
  if (!parsed || typeof parsed !== 'object' || !parsed.token || typeof parsed.token !== 'object') {
    throw new AccswError('credential_error', 'Antigravity credential missing token object');
  }
  const access = parsed.token.access_token?.trim();
  const refresh = parsed.token.refresh_token?.trim();
  if (!access && !refresh) {
    throw new AccswError('credential_error', 'Antigravity credential missing access_token and refresh_token');
  }

  let email = parsed.id_token_email?.trim().toLowerCase() || undefined;
  let sub: string | undefined;
  if (parsed.id_token?.trim()) {
    try {
      const claims = decodeJwtPayload(parsed.id_token);
      if (typeof claims.sub === 'string' && claims.sub.trim()) sub = claims.sub.trim();
      if (!email && typeof claims.email === 'string' && claims.email.trim()) {
        email = claims.email.trim().toLowerCase();
      }
    } catch {
      // ignore unparseable id_token
    }
  }

  const projectId = (gcpOverrides?.projectId ?? parsed.project_id)?.trim() || undefined;
  const region = (gcpOverrides?.region ?? parsed.region)?.trim() || undefined;
  const isGcp =
    parsed.auth_method?.trim().toLowerCase() === 'gcp' || Boolean(gcpOverrides?.projectId);
  const authMethod: 'consumer' | 'gcp' = isGcp ? 'gcp' : 'consumer';

  if (isGcp) {
    parsed = {
      ...parsed,
      auth_method: 'gcp',
      ...(projectId ? { project_id: projectId } : {}),
      ...(region ? { region } : {}),
    };
  }

  const fpSeed = refresh || access || normalized;
  const fingerprint = crypto.createHash('sha256').update(fpSeed).digest('hex');

  const identityBase = sub || email || fingerprint;
  const identitySeed =
    authMethod === 'gcp' && projectId
      ? `${identityBase}:gcp:${projectId}`
      : identityBase;
  const accountId = `acct_${crypto.createHash('sha256').update(identitySeed).digest('hex').slice(0, 10)}`;

  let accessTokenExpired = false;
  if (parsed.token.expiry) {
    const expMs = Date.parse(parsed.token.expiry);
    if (Number.isFinite(expMs) && expMs <= Date.now() + 30_000) {
      accessTokenExpired = true;
    }
  } else if (!access) {
    accessTokenExpired = true;
  }

  return {
    rawJson: JSON.stringify(parsed, null, 2),
    tokenFile: parsed,
    email,
    sub,
    authMethod,
    projectId,
    region,
    accountId,
    fingerprint,
    accessTokenExpired,
  };
}

export async function readLiveAgyCredential(osSecurity: OsSecurityBackend): Promise<{
  parsed: ParsedAgyCredential;
  source: 'keyring' | 'file';
  driftDetected: boolean;
}> {
  let keyringRaw: string | null = null;
  if (isAgyKeyringEnabled()) {
    keyringRaw = await osSecurity
      .readCredential(AGY_KEYRING_SERVICE, AGY_KEYRING_USER)
      .catch(() => null);
  }
  const fileRaw = await fsp.readFile(getAgyCliTokenFilePath(), 'utf8').catch(() => null);

  let keyringParsed: ParsedAgyCredential | null = null;
  let fileParsed: ParsedAgyCredential | null = null;
  if (keyringRaw) {
    try {
      keyringParsed = parseAgyCredential(keyringRaw);
    } catch {
      keyringParsed = null;
    }
  }
  if (fileRaw) {
    try {
      fileParsed = parseAgyCredential(fileRaw);
    } catch {
      fileParsed = null;
    }
  }

  const driftDetected = Boolean(
    keyringParsed && fileParsed && keyringParsed.accountId !== fileParsed.accountId,
  );

  if (keyringParsed) {
    return { parsed: keyringParsed, source: 'keyring', driftDetected };
  }
  if (fileParsed) {
    return { parsed: fileParsed, source: 'file', driftDetected: false };
  }

  throw new AccswError(
    'credential_not_found',
    'No active Antigravity credentials found in keyring or token file',
  );
}

export async function writeLiveAgyCredential(
  osSecurity: OsSecurityBackend,
  rawJson: string,
  target: 'all' | 'cli' | 'desktop',
): Promise<{ warnings: string[] }> {
  const warnings: string[] = [];
  const parsed = parseAgyCredential(rawJson);
  const payload = `${parsed.rawJson}\n`;

  if (isAgyKeyringEnabled()) {
    const secretToWrite =
      process.platform === 'darwin' ? encodeAgyMacKeyringSecret(payload) : payload;
    await osSecurity
      .writeCredential(AGY_KEYRING_SERVICE, AGY_KEYRING_USER, secretToWrite)
      .catch((err: unknown) => {
        warnings.push(`Keyring write failed (${String((err as Error)?.message ?? err)}); file mirror updated.`);
      });
  }

  await atomicWriteFile(getAgyCliTokenFilePath(), payload, 0o600);

  if (target !== 'cli') {
    const desktopTokenPath = getAgyDesktopTokenFilePath();
    if (desktopTokenPath) {
      await atomicWriteFile(desktopTokenPath, payload, 0o600);
    }
  }

  await syncAgySettings(parsed.authMethod, parsed.projectId, parsed.region);
  if (parsed.email) {
    await syncGoogleAccountsCache(parsed.email).catch(() => {});
  }

  return { warnings };
}

export async function syncAgySettings(
  authMethod: 'consumer' | 'gcp',
  projectId?: string,
  region?: string,
): Promise<void> {
  const settingsPath = getAgySettingsPath();
  const raw = await fsp.readFile(settingsPath, 'utf8').catch(() => null);
  let doc: Record<string, unknown> = {};
  if (raw) {
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      if (parsed && typeof parsed === 'object') doc = parsed;
    } catch {
      doc = {};
    }
  }

  if (authMethod === 'gcp' && projectId) {
    doc.gcp = {
      project: projectId,
      location: region || 'global',
    };
  } else {
    delete doc.gcp;
  }

  await atomicWriteFile(settingsPath, `${JSON.stringify(doc, null, 2)}\n`, 0o600);
}

export async function syncGoogleAccountsCache(email: string): Promise<void> {
  const cachePath = getAgyGoogleAccountsCachePath();
  const raw = await fsp.readFile(cachePath, 'utf8').catch(() => null);
  if (raw === null) return;

  let doc: { active?: string | null; old?: unknown[]; [key: string]: unknown };
  try {
    doc = JSON.parse(raw) as { active?: string | null; old?: unknown[] };
  } catch {
    return; // Never overwrite corrupt google_accounts.json
  }
  if (!doc || typeof doc !== 'object') return;

  const cleanEmail = email.trim();
  const prevActive = typeof doc.active === 'string' ? doc.active.trim() : '';
  const oldList: string[] = [];
  if (Array.isArray(doc.old)) {
    for (const item of doc.old) {
      if (typeof item === 'string') {
        const t = item.trim();
        if (
          t &&
          t.toLowerCase() !== cleanEmail.toLowerCase() &&
          !oldList.some((x) => x.toLowerCase() === t.toLowerCase())
        ) {
          oldList.push(t);
        }
      }
    }
  }
  if (
    prevActive &&
    prevActive.toLowerCase() !== cleanEmail.toLowerCase() &&
    !oldList.some((x) => x.toLowerCase() === prevActive.toLowerCase())
  ) {
    oldList.push(prevActive);
  }

  doc.active = cleanEmail;
  doc.old = oldList;
  await atomicWriteFile(cachePath, `${JSON.stringify(doc, null, 2)}\n`, 0o600);
}
