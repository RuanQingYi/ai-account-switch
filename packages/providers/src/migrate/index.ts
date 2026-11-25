import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  type AccountRecord,
  type EncryptedVault,
  type ProviderId,
  type RegistryStore,
  atomicWriteFile,
  ensurePrivateDir,
  getDesktopSnapshotsDir,
  getIdentityDir,
} from '@accsw/core';
import { parseAgyCredential } from '../antigravity/storage.js';
import type { ClaudeSlotPayload } from '../claude/credentials.js';
import { claudeLoginExpiresAtIso, extractClaudeOAuthData } from '../claude/credentials.js';
import { codexAccountIdFromRecordKey, parseCodexAuthJson } from '../codex/auth.js';

export type MigrateSource = 'cswap' | 'codex-auth' | 'agy-auth' | 'all';

export interface MigrateItemResult {
  source: Exclude<MigrateSource, 'all'>;
  provider: ProviderId;
  email: string;
  alias?: string;
  status: 'imported' | 'skipped' | 'error';
  reason?: string;
}

export interface MigrateReport {
  dryRun: boolean;
  items: MigrateItemResult[];
  importedCount: number;
  skippedCount: number;
  errorCount: number;
}

const AGY_ENCRYPTED_PREFIX = 'agy-auth-encrypted:v1:';

export function resolveCswapBackupRoot(): string {
  const override = process.env.ACCSW_MIGRATE_CSWAP_DIR?.trim();
  if (override) return path.resolve(override);
  if (process.platform === 'linux') {
    const xdg = process.env.XDG_DATA_HOME?.trim();
    if (xdg && path.isAbsolute(xdg)) return path.join(xdg, 'claude-swap');
    return path.join(os.homedir(), '.local', 'share', 'claude-swap');
  }
  return path.join(os.homedir(), '.claude-swap-backup');
}

export function resolveCodexAuthAccountsRoot(): string {
  const override = process.env.ACCSW_MIGRATE_CODEX_AUTH_DIR?.trim();
  if (override) return path.resolve(override);
  const codexHome = process.env.CODEX_HOME?.trim() || path.join(os.homedir(), '.codex');
  return path.join(codexHome, 'accounts');
}

export function resolveAgyAuthRoot(): string {
  const override = process.env.ACCSW_MIGRATE_AGY_AUTH_DIR?.trim() || process.env.AGY_AUTH_HOME?.trim();
  if (override) return path.resolve(override);
  if (process.platform === 'win32') {
    const appData = process.env.APPDATA?.trim() || path.join(os.homedir(), 'AppData', 'Roaming');
    return path.join(appData, 'agy-auth');
  }
  return path.join(os.homedir(), '.config', 'agy-auth');
}

export function decryptAgyAuthSnapshot(raw: string, keyBase64: string): string {
  const trimmed = raw.trim();
  if (!trimmed.startsWith(AGY_ENCRYPTED_PREFIX)) {
    return raw;
  }
  const key = Buffer.from(keyBase64.trim(), 'base64');
  if (key.length !== 32) {
    throw new Error('Invalid agy-auth encryption.key length');
  }
  const payload = Buffer.from(trimmed.slice(AGY_ENCRYPTED_PREFIX.length), 'base64');
  // Go AES-GCM standard 12-byte nonce + 16-byte tag at end
  if (payload.length < 12 + 16) {
    throw new Error('Truncated agy-auth encrypted snapshot');
  }
  const nonce = payload.subarray(0, 12);
  const tag = payload.subarray(payload.length - 16);
  const ciphertext = payload.subarray(12, payload.length - 16);

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(Buffer.from(AGY_ENCRYPTED_PREFIX, 'ascii'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

export async function runLegacyMigration(opts: {
  source: MigrateSource;
  dryRun: boolean;
  registryStore: RegistryStore;
  vault: EncryptedVault;
}): Promise<MigrateReport> {
  const sources: Array<Exclude<MigrateSource, 'all'>> =
    opts.source === 'all' ? ['cswap', 'codex-auth', 'agy-auth'] : [opts.source];
  const items: MigrateItemResult[] = [];

  const reg = await opts.registryStore.load();

  for (const src of sources) {
    if (src === 'cswap') {
      await migrateFromCswap(opts.dryRun, reg, opts.registryStore, opts.vault, items);
    } else if (src === 'codex-auth') {
      await migrateFromCodexAuth(opts.dryRun, reg, opts.registryStore, opts.vault, items);
    } else if (src === 'agy-auth') {
      await migrateFromAgyAuth(opts.dryRun, reg, opts.registryStore, opts.vault, items);
    }
  }

  if (!opts.dryRun) {
    await opts.registryStore.save(reg);
  }

  return {
    dryRun: opts.dryRun,
    items,
    importedCount: items.filter((i) => i.status === 'imported').length,
    skippedCount: items.filter((i) => i.status === 'skipped').length,
    errorCount: items.filter((i) => i.status === 'error').length,
  };
}

interface CswapSequenceAccount {
  number: number;
  email?: string;
  uuid?: string;
  organizationUuid?: string;
  organizationName?: string;
  alias?: string;
  disabled?: boolean;
  threshold?: number;
  priority?: number;
}

function normalizeCswapSequenceAccounts(seq: {
  sequence?: Array<number | string>;
  accounts?:
    | Array<Partial<CswapSequenceAccount>>
    | Record<string, Partial<CswapSequenceAccount>>;
}): CswapSequenceAccount[] {
  if (!seq.accounts) return [];
  if (Array.isArray(seq.accounts)) {
    return seq.accounts.map((acc, idx) => ({
      ...acc,
      number: typeof acc.number === 'number' && Number.isFinite(acc.number) ? acc.number : idx + 1,
    }));
  }
  if (typeof seq.accounts === 'object') {
    const entries = seq.accounts;
    const orderedKeys: string[] = [];
    const seen = new Set<string>();
    if (Array.isArray(seq.sequence)) {
      for (const n of seq.sequence) {
        const k = String(n);
        if (Object.prototype.hasOwnProperty.call(entries, k) && !seen.has(k)) {
          orderedKeys.push(k);
          seen.add(k);
        }
      }
    }
    const rest = Object.keys(entries)
      .filter((k) => !seen.has(k))
      .sort((a, b) => Number(a) - Number(b));
    orderedKeys.push(...rest);

    return orderedKeys.map((k, idx) => {
      const acc = entries[k] ?? {};
      const parsedNum = Number(k);
      const num =
        typeof acc.number === 'number' && Number.isFinite(acc.number)
          ? acc.number
          : Number.isFinite(parsedNum)
            ? parsedNum
            : idx + 1;
      return { ...acc, number: num };
    });
  }
  return [];
}

export function decodeCswapCredentialRaw(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  try {
    const parsed = JSON.parse(trimmed);
    if (parsed && typeof parsed === 'object') return trimmed;
  } catch {
    // Try base64-encoded JSON used by cswap .creds-<N>-<email>.enc snapshots
  }

  try {
    const decoded = Buffer.from(trimmed, 'base64').toString('utf8').trim();
    if (!decoded.startsWith('{')) return null;
    const parsed = JSON.parse(decoded);
    if (parsed && typeof parsed === 'object') return decoded;
  } catch {
    return null;
  }
  return null;
}

async function migrateFromCswap(
  dryRun: boolean,
  reg: Awaited<ReturnType<RegistryStore['load']>>,
  registryStore: RegistryStore,
  vault: EncryptedVault,
  items: MigrateItemResult[],
): Promise<void> {
  const root = resolveCswapBackupRoot();
  const seqPath = path.join(root, 'sequence.json');
  const rawSeq = await fsp.readFile(seqPath, 'utf8').catch(() => null);
  if (!rawSeq) return;

  let seq: {
    activeAccountNumber?: number;
    sequence?: Array<number | string>;
    accounts?:
      | Array<Partial<CswapSequenceAccount>>
      | Record<string, Partial<CswapSequenceAccount>>;
  };
  try {
    seq = JSON.parse(rawSeq) as typeof seq;
  } catch {
    items.push({
      source: 'cswap',
      provider: 'claude',
      email: 'sequence.json',
      status: 'error',
      reason: 'Corrupt sequence.json',
    });
    return;
  }

  const accounts = normalizeCswapSequenceAccounts(seq);

  for (const acc of accounts) {
    const email = (acc.email || `slot-${acc.number}@claude.local`).toLowerCase();
    const encCredPath = path.join(root, 'credentials', `.creds-${acc.number}-${acc.email ?? ''}.enc`);
    const credPath = path.join(root, 'credentials', `.claude-credentials-${acc.number}-${acc.email ?? ''}.json`);
    const altCredPath = path.join(root, 'credentials', `${acc.number}.json`);
    const cfgPath = path.join(root, 'configs', `.claude-config-${acc.number}-${acc.email ?? ''}.json`);
    const altCfgPath = path.join(root, 'configs', `${acc.number}.json`);

    const rawFile =
      (await fsp.readFile(encCredPath, 'utf8').catch(() => null)) ??
      (await fsp.readFile(credPath, 'utf8').catch(() => null)) ??
      (await fsp.readFile(altCredPath, 'utf8').catch(() => null));
    if (!rawFile) {
      items.push({
        source: 'cswap',
        provider: 'claude',
        email,
        alias: acc.alias,
        status: 'skipped',
        reason: 'Missing credential snapshot file',
      });
      continue;
    }

    const credRaw = decodeCswapCredentialRaw(rawFile);
    if (!credRaw) {
      items.push({
        source: 'cswap',
        provider: 'claude',
        email,
        alias: acc.alias,
        status: 'error',
        reason: 'Unreadable or encrypted cswap credential snapshot',
      });
      continue;
    }

    const cfgRaw =
      (await fsp.readFile(cfgPath, 'utf8').catch(() => null)) ??
      (await fsp.readFile(altCfgPath, 'utf8').catch(() => null));
    let oauthAccount: ClaudeSlotPayload['oauthAccount'] = null;
    if (cfgRaw) {
      try {
        const parsedCfg = JSON.parse(cfgRaw) as { oauthAccount?: ClaudeSlotPayload['oauthAccount'] };
        oauthAccount = parsedCfg.oauthAccount ?? (parsedCfg as unknown as ClaudeSlotPayload['oauthAccount']);
      } catch {
        oauthAccount = null;
      }
    }

    const uuid = acc.uuid || oauthAccount?.accountUuid;
    const orgUuid = acc.organizationUuid || oauthAccount?.organizationUuid;
    const orgName = acc.organizationName || oauthAccount?.organizationName;
    const seed = uuid ? `${uuid}:${orgUuid ?? ''}` : `${email}:${acc.number}`;
    const id = `cc_${crypto.createHash('sha256').update(seed).digest('hex').slice(0, 10)}`;

    if (reg.accounts.some((a) => a.provider === 'claude' && a.id === id)) {
      items.push({
        source: 'cswap',
        provider: 'claude',
        email,
        alias: acc.alias,
        status: 'skipped',
        reason: 'Already exists in accsw',
      });
      continue;
    }

    if (!dryRun) {
      const oauth = extractClaudeOAuthData(credRaw);
      const record: AccountRecord = {
        id,
        provider: 'claude',
        slot: registryStore.nextSlot(reg, 'claude'),
        email,
        alias: acc.alias,
        displayName: orgName,
        authMethod: 'oauth',
        externalIds: {
          ...(uuid ? { accountUuid: uuid } : {}),
          ...(orgUuid ? { organizationUuid: orgUuid } : {}),
        },
        plan: oauth?.subscriptionType,
        disabled: acc.disabled,
        thresholdPct: acc.threshold,
        priorityTier: acc.priority,
        loginExpiresAt: claudeLoginExpiresAtIso(credRaw),
        addedAt: new Date().toISOString(),
      };
      registryStore.upsertAccount(reg, record);
      if (seq.activeAccountNumber === acc.number && !reg.providers.claude.activeAccountId) {
        reg.providers.claude.activeAccountId = id;
      }
      const payload: ClaudeSlotPayload = { credentialsRaw: credRaw, oauthAccount };
      await vault.saveSecret('claude', id, JSON.stringify(payload));
    }

    items.push({ source: 'cswap', provider: 'claude', email, alias: acc.alias, status: 'imported' });
  }
}

async function migrateFromCodexAuth(
  dryRun: boolean,
  reg: Awaited<ReturnType<RegistryStore['load']>>,
  registryStore: RegistryStore,
  vault: EncryptedVault,
  items: MigrateItemResult[],
): Promise<void> {
  const root = resolveCodexAuthAccountsRoot();
  const regPath = path.join(root, 'registry.json');
  const raw = await fsp.readFile(regPath, 'utf8').catch(() => null);
  if (!raw) return;

  let oldReg: {
    active_account_key?: string;
    accounts?: Array<{
      account_key?: string;
      email?: string;
      alias?: string;
      account_name?: string;
      plan?: string;
      plan_expires_at?: number;
    }>;
  };
  try {
    oldReg = JSON.parse(raw) as typeof oldReg;
  } catch {
    items.push({
      source: 'codex-auth',
      provider: 'codex',
      email: 'registry.json',
      status: 'error',
      reason: 'Corrupt codex-auth registry.json',
    });
    return;
  }

  for (const acc of oldReg.accounts ?? []) {
    const key = acc.account_key?.trim();
    const email = (acc.email || 'unknown@chatgpt.local').toLowerCase();
    if (!key) continue;

    const encodedName = `${Buffer.from(key, 'utf8').toString('base64url')}.auth.json`;
    const directName = `${key.replace(/[^a-zA-Z0-9._-]/g, '_')}.auth.json`;
    const authRaw =
      (await fsp.readFile(path.join(root, encodedName), 'utf8').catch(() => null)) ??
      (await fsp.readFile(path.join(root, directName), 'utf8').catch(() => null));

    if (!authRaw) {
      items.push({
        source: 'codex-auth',
        provider: 'codex',
        email,
        alias: acc.alias || undefined,
        status: 'skipped',
        reason: 'Missing .auth.json snapshot',
      });
      continue;
    }

    const id = codexAccountIdFromRecordKey(key);
    if (reg.accounts.some((a) => a.provider === 'codex' && a.id === id)) {
      items.push({
        source: 'codex-auth',
        provider: 'codex',
        email,
        alias: acc.alias || undefined,
        status: 'skipped',
        reason: 'Already exists in accsw',
      });
      continue;
    }

    if (!dryRun) {
      let parsedPlan = acc.plan;
      let planExp = acc.plan_expires_at ? new Date(acc.plan_expires_at * 1000).toISOString() : undefined;
      let extIds: Record<string, string> = { recordKey: key };
      try {
        const parsed = parseCodexAuthJson(authRaw);
        parsedPlan = parsed.plan ?? parsedPlan;
        planExp = parsed.planExpiresAt ?? planExp;
        if (parsed.chatgptUserId) extIds.chatgptUserId = parsed.chatgptUserId;
        if (parsed.chatgptAccountId) extIds.chatgptAccountId = parsed.chatgptAccountId;
      } catch {
        // keep registry metadata
      }

      registryStore.upsertAccount(reg, {
        id,
        provider: 'codex',
        slot: registryStore.nextSlot(reg, 'codex'),
        email,
        alias: acc.alias || undefined,
        displayName: acc.account_name || undefined,
        authMethod: key.startsWith('apikey::') ? 'apikey' : 'chatgpt',
        externalIds: extIds,
        plan: parsedPlan,
        planExpiresAt: planExp,
        addedAt: new Date().toISOString(),
      });
      if (oldReg.active_account_key === key && !reg.providers.codex.activeAccountId) {
        reg.providers.codex.activeAccountId = id;
      }
      await vault.saveSecret('codex', id, authRaw);
    }

    items.push({
      source: 'codex-auth',
      provider: 'codex',
      email,
      alias: acc.alias || undefined,
      status: 'imported',
    });
  }
}

async function migrateFromAgyAuth(
  dryRun: boolean,
  reg: Awaited<ReturnType<RegistryStore['load']>>,
  registryStore: RegistryStore,
  vault: EncryptedVault,
  items: MigrateItemResult[],
): Promise<void> {
  const root = resolveAgyAuthRoot();
  const regPath = path.join(root, 'registry.json');
  const raw = await fsp.readFile(regPath, 'utf8').catch(() => null);
  if (!raw) return;

  const keyRaw = await fsp.readFile(path.join(root, 'encryption.key'), 'utf8').catch(() => null);
  let oldReg: {
    active?: string;
    accounts?: Array<{
      id: string;
      email?: string;
      sub?: string;
      alias?: string;
      auth_method?: string;
      project_id?: string;
      region?: string;
    }>;
  };
  try {
    oldReg = JSON.parse(raw) as typeof oldReg;
  } catch {
    items.push({
      source: 'agy-auth',
      provider: 'antigravity',
      email: 'registry.json',
      status: 'error',
      reason: 'Corrupt agy-auth registry.json',
    });
    return;
  }

  for (const acc of oldReg.accounts ?? []) {
    const email = (acc.email || `${acc.id}@google.local`).toLowerCase();
    const snapPath = path.join(root, 'accounts', `${acc.id}.json`);
    const snapRaw = await fsp.readFile(snapPath, 'utf8').catch(() => null);
    if (!snapRaw) {
      items.push({
        source: 'agy-auth',
        provider: 'antigravity',
        email,
        alias: acc.alias,
        status: 'skipped',
        reason: 'Missing account snapshot',
      });
      continue;
    }

    let plainJson: string;
    try {
      if (snapRaw.trim().startsWith(AGY_ENCRYPTED_PREFIX)) {
        if (!keyRaw) throw new Error('Missing agy-auth encryption.key');
        plainJson = decryptAgyAuthSnapshot(snapRaw, keyRaw);
      } else {
        plainJson = snapRaw;
      }
      parseAgyCredential(plainJson);
    } catch (err) {
      items.push({
        source: 'agy-auth',
        provider: 'antigravity',
        email,
        alias: acc.alias,
        status: 'error',
        reason: (err as Error).message,
      });
      continue;
    }

    if (reg.accounts.some((a) => a.provider === 'antigravity' && a.id === acc.id)) {
      items.push({
        source: 'agy-auth',
        provider: 'antigravity',
        email,
        alias: acc.alias,
        status: 'skipped',
        reason: 'Already exists in accsw',
      });
      continue;
    }

    if (!dryRun) {
      registryStore.upsertAccount(reg, {
        id: acc.id,
        provider: 'antigravity',
        slot: registryStore.nextSlot(reg, 'antigravity'),
        email,
        alias: acc.alias,
        authMethod: acc.auth_method === 'gcp' ? 'gcp' : 'consumer',
        externalIds: {
          ...(acc.sub ? { sub: acc.sub } : {}),
          ...(acc.project_id ? { projectId: acc.project_id } : {}),
          ...(acc.region ? { region: acc.region } : {}),
        },
        plan: acc.auth_method === 'gcp' ? 'GCP PayGo' : undefined,
        addedAt: new Date().toISOString(),
      });
      if (oldReg.active === acc.id && !reg.providers.antigravity.activeAccountId) {
        reg.providers.antigravity.activeAccountId = acc.id;
      }
      await vault.saveSecret('antigravity', acc.id, plainJson);

      // Copy installation_id sidecar if present
      const installIdSrc = path.join(root, 'accounts', `${acc.id}.installation_id`);
      const installId = await fsp.readFile(installIdSrc, 'utf8').catch(() => null);
      if (installId?.trim()) {
        await atomicWriteFile(
          path.join(getIdentityDir(registryStore.home), 'antigravity', `${acc.id}.cli-install`),
          `${installId.trim()}\n`,
          0o600,
        );
      }

      // Copy desktop snapshot dir if present
      const desktopSrc = path.join(root, 'desktop', acc.id);
      if (fs.existsSync(desktopSrc)) {
        const desktopDst = path.join(getDesktopSnapshotsDir(registryStore.home), 'antigravity', acc.id);
        await ensurePrivateDir(desktopDst);
        await fsp.cp(desktopSrc, desktopDst, { recursive: true, force: true }).catch(() => {});
      }
    }

    items.push({
      source: 'agy-auth',
      provider: 'antigravity',
      email,
      alias: acc.alias,
      status: 'imported',
    });
  }
}
