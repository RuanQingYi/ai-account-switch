import fsp from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { RollingBackupStore, atomicWriteFile, withFileLock } from './fs-atomic.js';
import { getAccswHome, getBackupsDir, getRegistryPath } from './paths.js';
import {
  ALL_PROVIDERS,
  AccswError,
  type AccountRecord,
  type DirMapping,
  type ProviderId,
  type RegistryData,
  type RegistrySettings,
  type WorkspacePreset,
} from './types.js';

export const CURRENT_REGISTRY_SCHEMA_VERSION = 1;

const ProviderIdSchema = z.enum(['claude', 'codex', 'antigravity']);

export const AccountRecordSchema = z.object({
  id: z.string().min(1),
  provider: ProviderIdSchema,
  slot: z.number().int().positive(),
  email: z.string().min(1),
  alias: z.string().optional(),
  aliasManual: z.boolean().optional(),
  displayName: z.string().optional(),
  authMethod: z.string().min(1),
  externalIds: z.record(z.string(), z.string()).default({}),
  plan: z.string().optional(),
  seatTier: z.string().optional(),
  planExpiresAt: z.string().optional(),
  loginExpiresAt: z.string().optional(),
  disabled: z.boolean().optional(),
  thresholdPct: z.number().min(50).max(99.9).optional(),
  weeklyThresholdPct: z.number().min(50).max(99.9).optional(),
  priorityTier: z.number().int().min(0).max(1000).optional(),
  quarantined: z.boolean().optional(),
  quarantineReason: z.string().optional(),
  quarantinedFingerprint: z.string().optional(),
  addedAt: z.string(),
  lastUsedAt: z.string().optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});

const PresetSchema = z.object({
  name: z.string().min(1),
  description: z.string().optional(),
  targets: z.record(z.string(), z.string()),
  mappedDirs: z.array(z.string()).optional(),
});

const DirMappingSchema = z.object({
  provider: ProviderIdSchema,
  accountId: z.string().min(1),
  dir: z.string().min(1),
});

const AutoSwitchSettingsSchema = z.object({
  threshold: z.number().min(50).max(99.9).default(90),
  weeklyThreshold: z.number().min(50).max(99.9).default(97),
  strategy: z
    .enum(['best', 'weekly-first', 'consume-first', 'priority-consume-first'])
    .default('best'),
  cooldownSeconds: z.number().int().min(0).max(86400).default(300),
  hysteresisPct: z.number().min(0).max(50).default(10),
  pollIntervalSeconds: z.number().int().min(15).max(3600).default(60),
  model: z.string().optional(),
  includeApiKeyAccounts: z.boolean().optional(),
});

const RegistrySettingsSchema = z.object({
  codexPriorityFile: z.string().optional(),
  offlineMode: z.boolean().default(false),
  liveIntervalSeconds: z.number().int().min(5).max(3600).default(30),
  autoswitch: AutoSwitchSettingsSchema.default({
    threshold: 90,
    weeklyThreshold: 97,
    strategy: 'best',
    cooldownSeconds: 300,
    hysteresisPct: 10,
    pollIntervalSeconds: 60,
  }),
  claudeHeaderProbe: z.boolean().default(false),
  claudeFableProbe: z.boolean().default(false),
  claudeShareHistory: z.boolean().default(true),
  agyShareHistory: z.boolean().default(true),
});

const ProviderStateSchema = z.object({
  manualGlobalAccountId: z.string().optional(),
  activeAccountId: z.string().optional(),
  previousAccountId: z.string().optional(),
});

const RegistryDataSchema = z.object({
  schemaVersion: z.number().int().positive(),
  providers: z
    .object({
      claude: ProviderStateSchema.default({}),
      codex: ProviderStateSchema.default({}),
      antigravity: ProviderStateSchema.default({}),
    })
    .default({ claude: {}, codex: {}, antigravity: {} }),
  accounts: z.array(AccountRecordSchema).default([]),
  presets: z.array(PresetSchema).default([]),
  dirMappings: z.array(DirMappingSchema).default([]),
  settings: RegistrySettingsSchema.default({
    offlineMode: false,
    liveIntervalSeconds: 30,
    autoswitch: {
      threshold: 90,
      weeklyThreshold: 97,
      strategy: 'best',
      cooldownSeconds: 300,
      hysteresisPct: 10,
      pollIntervalSeconds: 60,
    },
    claudeHeaderProbe: false,
    claudeFableProbe: false,
    claudeShareHistory: true,
    agyShareHistory: true,
  }),
});

export function createDefaultRegistry(): RegistryData {
  return {
    schemaVersion: CURRENT_REGISTRY_SCHEMA_VERSION,
    providers: {
      claude: {},
      codex: {},
      antigravity: {},
    },
    accounts: [],
    presets: [],
    dirMappings: [],
    settings: {
      offlineMode: false,
      liveIntervalSeconds: 30,
      autoswitch: {
        threshold: 90,
        weeklyThreshold: 97,
        strategy: 'best',
        cooldownSeconds: 300,
        hysteresisPct: 10,
        pollIntervalSeconds: 60,
      },
      claudeHeaderProbe: false,
      claudeFableProbe: false,
      claudeShareHistory: false,
      agyShareHistory: false,
    },
  };
}

export function displayAlias(acc: Pick<AccountRecord, 'alias' | 'aliasManual'>): string | undefined {
  const clean = acc.alias?.trim();
  if (!clean || acc.aliasManual !== true) return undefined;
  return clean;
}

export function accountDisplayLabel(acc: AccountRecord): string {
  const alias = displayAlias(acc);
  const base = alias ? `${alias} (${acc.email})` : acc.email;
  const projectId = acc.externalIds.projectId;
  if (projectId) return `${base} [${projectId}]`;
  return base;
}

export function sortProviderAccounts(
  accounts: AccountRecord[],
  activeAccountId?: string,
): AccountRecord[] {
  return [...accounts].sort((a, b) => {
    const aActive = a.id === activeAccountId ? 0 : 1;
    const bActive = b.id === activeAccountId ? 0 : 1;
    if (aActive !== bActive) return aActive - bActive;
    if (a.slot !== b.slot) return a.slot - b.slot;
    return a.email.localeCompare(b.email);
  });
}

export class RegistryStore {
  public readonly filePath: string;
  private readonly backups: RollingBackupStore;

  constructor(public readonly home: string = getAccswHome()) {
    this.filePath = getRegistryPath(home);
    this.backups = new RollingBackupStore(getBackupsDir(home), 5);
  }

  public async load(): Promise<RegistryData> {
    const raw = await fsp.readFile(this.filePath, 'utf8').catch((err: NodeJS.ErrnoException) => {
      if (err.code === 'ENOENT') return null;
      throw err;
    });
    if (raw === null) {
      return createDefaultRegistry();
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(raw);
    } catch (err) {
      throw new AccswError('internal_error', `Corrupt registry JSON at ${this.filePath}`, {
        hint: 'Restore from backups/ or rebuild accounts.',
        cause: err,
      });
    }

    const versionCheck = z.object({ schemaVersion: z.number().int() }).safeParse(parsedJson);
    if (!versionCheck.success) {
      throw new AccswError('unsupported_registry_version', 'Registry missing valid schemaVersion');
    }
    if (versionCheck.data.schemaVersion > CURRENT_REGISTRY_SCHEMA_VERSION) {
      throw new AccswError(
        'unsupported_registry_version',
        `Registry schemaVersion ${versionCheck.data.schemaVersion} is newer than supported version ${CURRENT_REGISTRY_SCHEMA_VERSION}`,
        { hint: 'Upgrade accsw before reading this registry.' },
      );
    }

    const validated = RegistryDataSchema.parse(parsedJson);
    // Clean dangling active/previous references
    for (const pid of ALL_PROVIDERS) {
      const pAccounts = validated.accounts.filter((a) => a.provider === pid);
      const state = validated.providers[pid];
      if (state.activeAccountId && !pAccounts.some((a) => a.id === state.activeAccountId)) {
        state.activeAccountId = undefined;
      }
      if (
        state.previousAccountId &&
        (!pAccounts.some((a) => a.id === state.previousAccountId) ||
          state.previousAccountId === state.activeAccountId)
      ) {
        state.previousAccountId = undefined;
      }
    }
    return validated as RegistryData;
  }

  public async save(data: RegistryData): Promise<void> {
    const payload = `${JSON.stringify({ ...data, schemaVersion: CURRENT_REGISTRY_SCHEMA_VERSION }, null, 2)}\n`;
    const existing = await fsp.readFile(this.filePath, 'utf8').catch(() => null);
    if (existing === payload) return;
    if (existing !== null) {
      await this.backups.snapshot('registry', existing);
    }
    await atomicWriteFile(this.filePath, payload, 0o600);
  }

  public async mutate<T>(fn: (reg: RegistryData) => Promise<T> | T): Promise<T> {
    return withFileLock(`${this.filePath}.lock`, async () => {
      const reg = await this.load();
      const result = await fn(reg);
      await this.save(reg);
      return result;
    });
  }

  public listAccounts(reg: RegistryData, provider?: ProviderId): AccountRecord[] {
    if (!provider) {
      return ALL_PROVIDERS.flatMap((pid) =>
        sortProviderAccounts(
          reg.accounts.filter((a) => a.provider === pid),
          reg.providers[pid].activeAccountId,
        ),
      );
    }
    return sortProviderAccounts(
      reg.accounts.filter((a) => a.provider === provider),
      reg.providers[provider].activeAccountId,
    );
  }

  public nextSlot(reg: RegistryData, provider: ProviderId): number {
    const used = new Set(
      reg.accounts.filter((a) => a.provider === provider).map((a) => a.slot),
    );
    let slot = 1;
    while (used.has(slot)) slot += 1;
    return slot;
  }

  public upsertAccount(reg: RegistryData, account: AccountRecord): AccountRecord {
    const idx = reg.accounts.findIndex(
      (a) => a.provider === account.provider && a.id === account.id,
    );
    if (idx >= 0) {
      const existing = reg.accounts[idx]!;
      const merged: AccountRecord = {
        ...existing,
        ...account,
        slot: existing.slot,
        alias: account.alias ?? existing.alias,
        aliasManual: account.alias !== undefined ? account.aliasManual : existing.aliasManual,
        disabled: account.disabled ?? existing.disabled,
        plan: account.plan ?? existing.plan,
        externalIds: { ...existing.externalIds, ...account.externalIds },
        thresholdPct: account.thresholdPct ?? existing.thresholdPct,
        weeklyThresholdPct: account.weeklyThresholdPct ?? existing.weeklyThresholdPct,
        priorityTier: account.priorityTier ?? existing.priorityTier,
        addedAt: existing.addedAt,
      };
      if (account.quarantined === false) {
        merged.quarantined = false;
        delete merged.quarantineReason;
        delete merged.quarantinedFingerprint;
      }
      reg.accounts[idx] = merged;
      return merged;
    }
    reg.accounts.push(account);
    return account;
  }

  public setActiveAccount(reg: RegistryData, provider: ProviderId, accountId: string): void {
    const state = reg.providers[provider];
    if (state.activeAccountId && state.activeAccountId !== accountId) {
      state.previousAccountId = state.activeAccountId;
    }
    state.activeAccountId = accountId;
    if (state.previousAccountId === accountId) {
      state.previousAccountId = undefined;
    }
    const rec = reg.accounts.find((a) => a.provider === provider && a.id === accountId);
    if (rec) {
      rec.lastUsedAt = new Date().toISOString();
    }
  }

  public resolveAccount(
    reg: RegistryData,
    provider: ProviderId,
    query: string,
  ): AccountRecord {
    const trimmed = query.trim();
    if (!trimmed) {
      throw new AccswError('usage', 'Account selector cannot be empty');
    }

    if (trimmed === '-') {
      const prevId = reg.providers[provider].previousAccountId;
      if (!prevId) {
        throw new AccswError(
          'previous_not_found',
          `No previous active account recorded for ${provider}`,
        );
      }
      const prev = reg.accounts.find((a) => a.provider === provider && a.id === prevId);
      if (!prev) {
        throw new AccswError('previous_not_found', 'Previous account is no longer stored');
      }
      return prev;
    }

    const ordered = this.listAccounts(reg, provider);
    if (ordered.length === 0) {
      throw new AccswError('account_not_found', `No stored accounts for ${provider}`);
    }

    // 1. Row number (1-based display order or explicit slot)
    if (/^\d+$/.test(trimmed)) {
      const num = Number.parseInt(trimmed, 10);
      if (num >= 1 && num <= ordered.length) {
        return ordered[num - 1]!;
      }
      const bySlot = ordered.find((a) => a.slot === num);
      if (bySlot) return bySlot;
    }

    const lower = trimmed.toLowerCase();

    // 2. Exact account ID
    const exactId = ordered.find((a) => a.id.toLowerCase() === lower);
    if (exactId) return exactId;

    // 3. Exact alias
    const exactAlias = ordered.filter((a) => a.alias?.toLowerCase() === lower);
    if (exactAlias.length === 1) return exactAlias[0]!;
    if (exactAlias.length > 1) return this.throwAmbiguous(trimmed, exactAlias);

    // 4. Exact external ID (GCP projectId, workspaceId, chatgptAccountId)
    const exactExt = ordered.filter((a) =>
      Object.values(a.externalIds).some((v) => v.toLowerCase() === lower),
    );
    if (exactExt.length === 1) return exactExt[0]!;
    if (exactExt.length > 1) return this.throwAmbiguous(trimmed, exactExt);

    // 5. Exact email
    const exactEmail = ordered.filter((a) => a.email.toLowerCase() === lower);
    if (exactEmail.length === 1) return exactEmail[0]!;
    if (exactEmail.length > 1) return this.throwAmbiguous(trimmed, exactEmail);

    // 6. Account ID prefix
    const idPrefix = ordered.filter((a) => a.id.toLowerCase().startsWith(lower));
    if (idPrefix.length === 1) return idPrefix[0]!;
    if (idPrefix.length > 1) return this.throwAmbiguous(trimmed, idPrefix);

    // 7. Substring match on email, alias, displayName, id, externalIds
    const substr = ordered.filter((a) => {
      const fields = [
        a.id,
        a.email,
        a.alias ?? '',
        a.displayName ?? '',
        ...Object.values(a.externalIds),
      ];
      return fields.some((f) => f.toLowerCase().includes(lower));
    });
    if (substr.length === 1) return substr[0]!;
    if (substr.length > 1) return this.throwAmbiguous(trimmed, substr);

    throw new AccswError(
      'account_not_found',
      `No ${provider} account matching "${query}"`,
      { hint: `Run "accsw list ${provider}" to inspect available accounts.` },
    );
  }

  private throwAmbiguous(query: string, matches: AccountRecord[]): never {
    throw new AccswError(
      'ambiguous_query',
      `Query "${query}" matched ${matches.length} accounts`,
      {
        hint: 'Use a more specific alias, account ID, or row number.',
        candidates: matches.map((m) => ({
          id: m.id,
          label: accountDisplayLabel(m),
          email: m.email,
          alias: m.alias,
        })),
      },
    );
  }

  public setAlias(reg: RegistryData, provider: ProviderId, query: string, alias?: string): AccountRecord {
    const target = this.resolveAccount(reg, provider, query);
    if (alias !== undefined) {
      const clean = alias.trim();
      if (!clean) throw new AccswError('usage', 'Alias cannot be empty');
      const conflict = reg.accounts.find(
        (a) =>
          a.provider === provider &&
          a.id !== target.id &&
          a.alias?.toLowerCase() === clean.toLowerCase(),
      );
      if (conflict) {
        throw new AccswError(
          'state_conflict',
          `Alias "${clean}" is already assigned to ${conflict.email}`,
        );
      }
      target.alias = clean;
      target.aliasManual = true;
    } else {
      delete target.alias;
      delete target.aliasManual;
    }
    return target;
  }

  public upsertPreset(reg: RegistryData, preset: WorkspacePreset): void {
    const idx = reg.presets.findIndex((p) => p.name.toLowerCase() === preset.name.toLowerCase());
    if (idx >= 0) reg.presets[idx] = preset;
    else reg.presets.push(preset);
  }

  public removePreset(reg: RegistryData, name: string): boolean {
    const before = reg.presets.length;
    reg.presets = reg.presets.filter((p) => p.name.toLowerCase() !== name.toLowerCase());
    return reg.presets.length < before;
  }

  public upsertDirMapping(reg: RegistryData, mapping: DirMapping): void {
    const resolvedDir = path.resolve(mapping.dir);
    const norm = process.platform === 'win32' ? resolvedDir.toLowerCase() : resolvedDir;
    const idx = reg.dirMappings.findIndex((m) => {
      const mNorm = process.platform === 'win32' ? path.resolve(m.dir).toLowerCase() : path.resolve(m.dir);
      return m.provider === mapping.provider && mNorm === norm;
    });
    const entry = { ...mapping, dir: resolvedDir };
    if (idx >= 0) reg.dirMappings[idx] = entry;
    else reg.dirMappings.push(entry);
  }

  public resolveDirMapping(reg: RegistryData, provider: ProviderId, cwd: string): DirMapping | null {
    const resolvedCwd = path.resolve(cwd);
    const normCwd = process.platform === 'win32' ? resolvedCwd.toLowerCase() : resolvedCwd;
    const candidates = reg.dirMappings
      .filter((m) => m.provider === provider)
      .map((m) => ({
        mapping: m,
        normDir: process.platform === 'win32' ? path.resolve(m.dir).toLowerCase() : path.resolve(m.dir),
      }))
      .filter(({ normDir }) => {
        if (normCwd === normDir) return true;
        const withSep = normDir.endsWith(path.sep) ? normDir : `${normDir}${path.sep}`;
        return normCwd.startsWith(withSep);
      })
      .sort((a, b) => b.normDir.length - a.normDir.length);

    return candidates[0]?.mapping ?? null;
  }

  public updateSettings(reg: RegistryData, keyPath: string, rawValue: string | undefined): RegistrySettings {
    const s = reg.settings;
    const parseBool = (v: string) => {
      if (v === 'true' || v === '1') return true;
      if (v === 'false' || v === '0') return false;
      throw new AccswError('usage', `Expected boolean (true|false), got "${v}"`);
    };
    const parseNum = (v: string, min: number, max: number) => {
      const n = Number(v);
      if (!Number.isFinite(n) || n < min || n > max) {
        throw new AccswError('usage', `Expected number between ${min} and ${max}, got "${v}"`);
      }
      return n;
    };

    switch (keyPath) {
        case 'codexPriorityFile':
          if (rawValue !== undefined && !path.isAbsolute(rawValue)) {
            throw new AccswError('usage', 'Expected an absolute account priority file path');
          }
          s.codexPriorityFile = rawValue;
          break;
      case 'offlineMode':
        s.offlineMode = rawValue === undefined ? false : parseBool(rawValue);
        break;
      case 'liveIntervalSeconds':
        s.liveIntervalSeconds = rawValue === undefined ? 30 : Math.round(parseNum(rawValue, 5, 3600));
        break;
      case 'claudeHeaderProbe':
        s.claudeHeaderProbe = rawValue === undefined ? false : parseBool(rawValue);
        break;
      case 'claudeFableProbe':
        s.claudeFableProbe = rawValue === undefined ? false : parseBool(rawValue);
        break;
      case 'claudeShareHistory':
        s.claudeShareHistory = rawValue === undefined ? true : parseBool(rawValue);
        break;
      case 'agyShareHistory':
        s.agyShareHistory = rawValue === undefined ? true : parseBool(rawValue);
        break;
      case 'autoswitch.threshold':
        s.autoswitch.threshold = rawValue === undefined ? 90 : parseNum(rawValue, 50, 99.9);
        break;
      case 'autoswitch.weeklyThreshold':
        s.autoswitch.weeklyThreshold = rawValue === undefined ? 97 : parseNum(rawValue, 50, 99.9);
        break;
      case 'autoswitch.strategy': {
        const val = rawValue ?? 'best';
        if (!['best', 'weekly-first', 'consume-first', 'priority-consume-first'].includes(val)) {
          throw new AccswError('usage', `Invalid autoswitch strategy: "${val}"`);
        }
        s.autoswitch.strategy = val as RegistrySettings['autoswitch']['strategy'];
        break;
      }
      case 'autoswitch.cooldownSeconds':
        s.autoswitch.cooldownSeconds =
          rawValue === undefined ? 300 : Math.round(parseNum(rawValue, 0, 86400));
        break;
      case 'autoswitch.hysteresisPct':
        s.autoswitch.hysteresisPct = rawValue === undefined ? 10 : parseNum(rawValue, 0, 50);
        break;
      case 'autoswitch.pollIntervalSeconds':
        s.autoswitch.pollIntervalSeconds =
          rawValue === undefined ? 60 : Math.round(parseNum(rawValue, 15, 3600));
        break;
      case 'autoswitch.model':
        s.autoswitch.model = rawValue?.trim() || undefined;
        break;
      case 'autoswitch.includeApiKeyAccounts':
        s.autoswitch.includeApiKeyAccounts = rawValue === undefined ? false : parseBool(rawValue);
        break;
      default:
        throw new AccswError('usage', `Unknown config key: "${keyPath}"`);
    }
    return s;
  }
}
