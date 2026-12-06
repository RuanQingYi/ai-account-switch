import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import {
  ALL_PROVIDERS,
  AccswError,
  type AccountRecord,
  AccountRecordSchema,
  type AutoSwitchEvent,
  AutoSwitchStateStore,
  EncryptedVault,
  type HttpTransport,
  type OsSecurityBackend,
  type ProviderId,
  ProxyAwareHttpClient,
  type RegistryData,
  type RegistrySettings,
  RegistryStore,
  type SwitchImpact,
  type SwitchResult,
  type SwitchStrategy,
  type UsageSnapshot,
  UsageStore,
  accountDisplayLabel,
  atomicWriteFile,
  createOsSecurityBackend,
  evaluateAutoSwitch,
  getAccswHome,
  getDesktopSnapshotsDir,
  getLocksDir,
  legacyVaultV1Filename,
  redactSecrets,
  selectManualSwitchTarget,
  withFileLock,
} from '@accsw/core';
import { z } from 'zod';
import {
  inspectDesktopSnapshotState,
  migrateLegacyDesktopSnapshot,
} from './antigravity/desktop.js';
import {
  AntigravityAdapter,
  findMatchingAntigravityAccount,
  verifyAntigravityCredentialMatchesAccount,
} from './antigravity/index.js';
import { parseAgyCredential, readLiveAgyCredential } from './antigravity/storage.js';
import {
  extractClaudeOAuthData,
  looksLikeClaudeApiKey,
  readLiveClaudeCredentials,
} from './claude/credentials.js';
import { ClaudeAdapter } from './claude/index.js';
import {
  codexAccountIdFromRecordKey,
  getCodexAuthPath,
  getCodexHome,
  isCodexBusinessPinnedToken,
  parseCodexAuthJson,
  retargetCodexAuthWorkspace,
} from './codex/auth.js';
import { fetchCodexPaidWorkspaces, fetchCodexWorkspaceSeatTier } from './codex/api.js';
import { coordinateCodexDaemon } from './codex/daemon.js';
import { CodexAdapter } from './codex/index.js';
import type { CaptureOptions, ProviderAdapter, SwitchOptions } from './index-types.js';
import { type DoctorReport, runDoctor } from './migrate/doctor.js';
import { type MigrateReport, type MigrateSource, runLegacyMigration } from './migrate/index.js';

export interface AccountWithUsage {
  rowNumber: number;
  account: AccountRecord;
  active: boolean;
  usage: UsageSnapshot | null;
}

export interface HealthAlert {
  id: string;
  severity: 'warn' | 'critical';
  provider: ProviderId;
  accountId?: string;
  title: string;
  detail: string;
}

export interface LiveDriftInfo {
  kind: 'storage_mismatch' | 'account_mismatch' | 'missing_live';
  source?: 'keyring' | 'file';
  expectedAccountId?: string;
  expectedEmail?: string;
  liveAccountId?: string;
  liveEmail?: string;
}

export interface ProviderOverview {
  provider: ProviderId;
  displayName: string;
  activeAccountId?: string;
  previousAccountId?: string;
  accounts: AccountWithUsage[];
  liveDrift?: LiveDriftInfo;
}

export interface SystemStateSnapshot {
  providers: Record<ProviderId, ProviderOverview>;
  presets: RegistryData['presets'];
  dirMappings: RegistryData['dirMappings'];
  settings: RegistrySettings;
  alerts: HealthAlert[];
}

export interface SwitchTxJournal {
  txId: string;
  provider: ProviderId | 'import';
  fromAccountId?: string;
  toAccountId?: string;
  phase: 'prepared' | 'applying' | 'committing' | 'needs_recovery';
  startedAt: string;
  error?: string;
}

export function getSwitchTxJournalPath(home: string, provider: ProviderId | 'import'): string {
  return path.join(getLocksDir(home), `tx-${provider}.json`);
}

export async function readPendingTxJournal(
  home: string,
  provider: ProviderId | 'import',
): Promise<SwitchTxJournal | null> {
  const txPath = getSwitchTxJournalPath(home, provider);
  const raw = await fsp.readFile(txPath, 'utf8').catch((err: NodeJS.ErrnoException) => {
    if (err?.code === 'ENOENT') return null;
    throw err;
  });
  if (raw === null) return null;
  try {
    return JSON.parse(raw) as SwitchTxJournal;
  } catch {
    return {
      txId: 'corrupt',
      provider,
      phase: 'needs_recovery',
      startedAt: new Date(0).toISOString(),
      error: 'Corrupt transaction journal JSON',
    };
  }
}

export interface RepairAction {
  kind: 'migrate_vault_v1' | 'migrate_desktop_snapshot' | 'reconcile_tx';
  target: string;
  status: 'planned' | 'applied' | 'skipped' | 'failed';
  detail: string;
}

export interface RepairReport {
  schemaVersion: 1;
  dryRun: boolean;
  actions: RepairAction[];
  summary: {
    planned: number;
    applied: number;
    skipped: number;
    failed: number;
  };
}

const MAX_IMPORT_BYTES = 10 * 1024 * 1024;
const MAX_IMPORT_ENTRIES = 1000;

const ImportBundleSchema = z.object({
  version: z.literal(1).optional(),
  entries: z.array(
    z.object({
      account: AccountRecordSchema,
      secret: z.string().min(1),
    }),
  ),
});

function validateProviderSecretForImport(account: AccountRecord, secret: string): void {
  if (account.provider === 'codex') {
    parseCodexAuthJson(secret);
    return;
  }
  if (account.provider === 'antigravity') {
    const parsed = parseAgyCredential(secret);
    const match = verifyAntigravityCredentialMatchesAccount(parsed, account);
    if (!match.ok) {
      throw new AccswError(
        'state_conflict',
        `Imported Antigravity secret for ${account.email} does not match account identity (${match.reason})`,
      );
    }
    return;
  }
  if (account.provider === 'claude') {
    let doc: Record<string, unknown>;
    try {
      doc = JSON.parse(secret) as Record<string, unknown>;
    } catch (err) {
      throw new AccswError(
        'usage',
        `Imported Claude secret for ${account.email} is not valid JSON`,
        { cause: err },
      );
    }
    if (!doc || typeof doc !== 'object') {
      throw new AccswError('usage', `Imported Claude secret for ${account.email} must be a JSON object`);
    }
    const credsRaw = typeof doc.credentialsRaw === 'string' ? doc.credentialsRaw.trim() : '';
    const apiKey = typeof doc.primaryApiKey === 'string' ? doc.primaryApiKey.trim() : '';
    const validCreds =
      Boolean(credsRaw) &&
      (looksLikeClaudeApiKey(credsRaw) || extractClaudeOAuthData(credsRaw) !== null);
    if (!validCreds && !apiKey) {
      throw new AccswError(
        'usage',
        `Imported Claude secret for ${account.email} is missing valid credentialsRaw or primaryApiKey`,
      );
    }
  }
}

export class AccountSwitchManager {
  public readonly home: string;
  public readonly osSecurity: OsSecurityBackend;
  public readonly http: HttpTransport;
  public readonly vault: EncryptedVault;
  public readonly registry: RegistryStore;
  public readonly usageStore: UsageStore;
  public readonly autoState: AutoSwitchStateStore;
  public readonly claude: ClaudeAdapter;
  public readonly codex: CodexAdapter;
  public readonly antigravity: AntigravityAdapter;

  constructor(opts?: {
    home?: string;
    osSecurity?: OsSecurityBackend;
    http?: HttpTransport;
  }) {
    this.home = opts?.home ?? getAccswHome();
    this.osSecurity = opts?.osSecurity ?? createOsSecurityBackend();
    this.http = opts?.http ?? new ProxyAwareHttpClient(this.osSecurity);
    this.vault = new EncryptedVault(this.home, this.osSecurity);
    this.registry = new RegistryStore(this.home);
    this.usageStore = new UsageStore(this.home);
    this.autoState = new AutoSwitchStateStore(this.home);
    this.claude = new ClaudeAdapter(this.home, this.osSecurity, this.http);
    this.codex = new CodexAdapter(this.home, this.http);
    this.antigravity = new AntigravityAdapter(this.home, this.osSecurity, this.http);
  }

  public getAdapter(provider: ProviderId) {
    if (provider === 'claude') return this.claude;
    if (provider === 'codex') return this.codex;
    return this.antigravity;
  }

  public async getState(opts?: { refresh?: boolean; forceRefresh?: boolean; offline?: boolean; provider?: ProviderId }): Promise<SystemStateSnapshot> {
    let reg = await this.registry.load();
    const offline = opts?.offline ?? reg.settings.offlineMode;
    const targetProviders = opts?.provider ? [opts.provider] : ALL_PROVIDERS;

    if (opts?.refresh) {
      await Promise.all(
        targetProviders.map((pid) => this.refreshProviderUsage(pid, reg, { force: opts.forceRefresh, offline })),
      );
      reg = await this.registry.load();
    }

    const providers = {} as Record<ProviderId, ProviderOverview>;
    const alerts: HealthAlert[] = [];

    for (const pid of ALL_PROVIDERS) {
      const ordered = this.registry.listAccounts(reg, pid);
      const activeId = reg.providers[pid].activeAccountId;
      const rows: AccountWithUsage[] = await Promise.all(
        ordered.map(async (account, index) => {
          const usage = await this.usageStore.getCached(pid, account.id);
          this.collectAccountAlerts(account, usage, alerts);
          return {
            rowNumber: index + 1,
            account,
            active: account.id === activeId,
            usage,
          };
        }),
      );

      providers[pid] = {
        provider: pid,
        displayName: this.getAdapter(pid).displayName,
        activeAccountId: activeId,
        previousAccountId: reg.providers[pid].previousAccountId,
        accounts: rows,
      };
    }

    // Check Antigravity live credential vs registry and keyring/file drift
    const activeAgyAccount = providers.antigravity.accounts.find((r) => r.active)?.account;
    const drift = await this.antigravity.checkDrift(activeAgyAccount);
    if (drift.driftDetected) {
      const kind = drift.kind ?? 'storage_mismatch';
      providers.antigravity.liveDrift = {
        kind,
        ...(drift.source ? { source: drift.source } : {}),
        ...(drift.expectedAccountId ? { expectedAccountId: drift.expectedAccountId } : {}),
        ...(drift.expectedEmail ? { expectedEmail: drift.expectedEmail } : {}),
        ...(drift.liveAccountId ? { liveAccountId: drift.liveAccountId } : {}),
        ...(drift.liveEmail ? { liveEmail: drift.liveEmail } : {}),
      };
      const expectedRef = drift.expectedEmail ?? drift.expectedAccountId ?? 'active account';
      const liveRef = drift.liveEmail ?? drift.liveAccountId ?? 'unknown';
      const alertInfo =
        kind === 'account_mismatch'
          ? {
              title: 'Antigravity Live Keyring Drift',
              detail: `Active account in accsw is ${expectedRef}, but live ${drift.source ?? 'keyring'} holds ${liveRef}. Run \`accsw switch agy ${expectedRef} --target cli\` to resync.`,
            }
          : kind === 'missing_live'
            ? {
                title: 'Antigravity Live Credential Missing',
                detail: `Active account in accsw is ${expectedRef}, but no live Antigravity credential was found. Run \`accsw switch agy ${expectedRef} --target cli\` to resync.`,
              }
            : {
                title: 'Antigravity Keyring/File Drift',
                detail: 'OS keyring and fallback token file hold different accounts. Run switch to resynchronize.',
              };
      alerts.push({
        id: 'agy-drift',
        severity: 'warn',
        provider: 'antigravity',
        ...(activeAgyAccount ? { accountId: activeAgyAccount.id } : {}),
        title: alertInfo.title,
        detail: alertInfo.detail,
      });
    }

    return {
      providers,
      presets: reg.presets,
      dirMappings: reg.dirMappings,
      settings: reg.settings,
      alerts,
    };
  }

  private collectAccountAlerts(
    acc: AccountRecord,
    usage: UsageSnapshot | null,
    alerts: HealthAlert[],
  ): void {
    const label = accountDisplayLabel(acc);
    if (acc.quarantined) {
      alerts.push({
        id: `quarantine-${acc.provider}-${acc.id}`,
        severity: 'critical',
        provider: acc.provider,
        accountId: acc.id,
        title: `Re-login required (${acc.provider})`,
        detail: `${label}: ${acc.quarantineReason ?? 'Refresh token rejected'}.`,
      });
    }

    const nowMs = Date.now();
    const sevenDaysMs = 7 * 86_400_000;
    if (acc.loginExpiresAt) {
      const expMs = Date.parse(acc.loginExpiresAt);
      if (Number.isFinite(expMs) && expMs - nowMs <= sevenDaysMs) {
        const expired = expMs <= nowMs;
        alerts.push({
          id: `login-exp-${acc.provider}-${acc.id}`,
          severity: expired ? 'critical' : 'warn',
          provider: acc.provider,
          accountId: acc.id,
          title: expired ? `Login expired (${acc.provider})` : `Login expiring soon (${acc.provider})`,
          detail: `${label}: refresh login ${expired ? 'already expired' : `expires ${acc.loginExpiresAt}`}.`,
        });
      }
    }
    if (acc.planExpiresAt) {
      const expMs = Date.parse(acc.planExpiresAt);
      if (Number.isFinite(expMs) && expMs - nowMs <= sevenDaysMs) {
        alerts.push({
          id: `plan-exp-${acc.provider}-${acc.id}`,
          severity: 'warn',
          provider: acc.provider,
          accountId: acc.id,
          title: `Subscription ending (${acc.provider})`,
          detail: `${label}: plan expires ${acc.planExpiresAt}.`,
        });
      }
    }
    if (usage?.weekly?.aheadOfPace) {
      alerts.push({
        id: `pace-${acc.provider}-${acc.id}`,
        severity: 'warn',
        provider: acc.provider,
        accountId: acc.id,
        title: `Weekly usage ahead of pace (${acc.provider})`,
        detail: `${label}: ${usage.weekly.usedPct}% used vs ${usage.weekly.expectedPct}% expected.`,
      });
    }
  }

  private findCodexPersonalSibling(reg: RegistryData, target: AccountRecord): AccountRecord | undefined {
    const userId = target.externalIds.chatgptUserId;
    const targetAcctId = target.externalIds.chatgptAccountId;
    if (
      target.provider !== 'codex' ||
      target.authMethod !== 'chatgpt' ||
      target.plan !== 'Business' ||
      !userId ||
      !targetAcctId
    ) {
      return undefined;
    }
    return reg.accounts.find(
      (a) =>
        a.provider === 'codex' &&
        a.authMethod === 'chatgpt' &&
        a.id !== target.id &&
        !a.quarantined &&
        a.plan !== 'Business' &&
        a.externalIds.chatgptUserId === userId &&
        Boolean(a.externalIds.chatgptAccountId) &&
        a.externalIds.chatgptAccountId !== targetAcctId,
    );
  }

  private async loadRetargetedCodexSiblingPayload(
    reg: RegistryData,
    target: AccountRecord,
  ): Promise<string | null> {
    const sibling = this.findCodexPersonalSibling(reg, target);
    const targetAcctId = target.externalIds.chatgptAccountId;
    if (!sibling || !targetAcctId) return null;
    const sibRaw = await this.vault.loadSecret('codex', sibling.id);
    if (!sibRaw) return null;
    try {
      const parsed = parseCodexAuthJson(sibRaw);
      if (parsed.authMode !== 'chatgpt' || isCodexBusinessPinnedToken(parsed)) return null;
      return retargetCodexAuthWorkspace(sibRaw, targetAcctId);
    } catch {
      return null;
    }
  }

  private async propagateCodexTokenToSiblings(
    reg: RegistryData,
    sourceAccount: AccountRecord,
    sourcePayloadSerialized: string,
    draftToMutate?: RegistryData,
  ): Promise<void> {
    const userId = sourceAccount.externalIds.chatgptUserId;
    if (sourceAccount.provider !== 'codex' || sourceAccount.authMethod !== 'chatgpt' || !userId) {
      return;
    }
    let parsed;
    try {
      parsed = parseCodexAuthJson(sourcePayloadSerialized);
    } catch {
      return;
    }
    if (parsed.authMode !== 'chatgpt' || isCodexBusinessPinnedToken(parsed)) {
      return;
    }

    const siblings = reg.accounts.filter(
      (a) =>
        a.provider === 'codex' &&
        a.authMethod === 'chatgpt' &&
        a.id !== sourceAccount.id &&
        a.externalIds.chatgptUserId === userId &&
        Boolean(a.externalIds.chatgptAccountId) &&
        a.externalIds.chatgptAccountId !== sourceAccount.externalIds.chatgptAccountId,
    );
    if (siblings.length === 0) return;

    const updatedIds: string[] = [];
    for (const sib of siblings) {
      const targetAcctId = sib.externalIds.chatgptAccountId!;
      const retargeted = retargetCodexAuthWorkspace(sourcePayloadSerialized, targetAcctId);
      await this.vault.saveSecret('codex', sib.id, retargeted);
      await this.usageStore.clearError('codex', sib.id);
      updatedIds.push(sib.id);
    }

    if (draftToMutate) {
      for (const acc of draftToMutate.accounts) {
        if (acc.provider === 'codex' && updatedIds.includes(acc.id)) {
          acc.quarantined = false;
          delete acc.quarantineReason;
        }
      }
      return;
    }

    await this.registry.mutate((draft) => {
      for (const acc of draft.accounts) {
        if (acc.provider === 'codex' && updatedIds.includes(acc.id)) {
          acc.quarantined = false;
          delete acc.quarantineReason;
        }
      }
    });
  }

  private async discoverCodexSiblingWorkspaces(
    reg: RegistryData,
    sourceAccount: AccountRecord,
    sourcePayloadSerialized: string,
  ): Promise<void> {
    if (sourceAccount.provider !== 'codex' || sourceAccount.authMethod !== 'chatgpt') return;

    let parsed;
    try {
      parsed = parseCodexAuthJson(sourcePayloadSerialized);
    } catch {
      return;
    }
    if (
      parsed.authMode !== 'chatgpt' ||
      isCodexBusinessPinnedToken(parsed) ||
      !parsed.accessToken ||
      !parsed.chatgptUserId ||
      !parsed.chatgptAccountId
    ) {
      return;
    }

    const workspaces = await fetchCodexPaidWorkspaces(
      parsed.accessToken,
      parsed.chatgptAccountId,
      this.http,
    );
    if (workspaces.length === 0) return;

    const nowIso = new Date().toISOString();
    for (const ws of workspaces) {
      if (ws.accountId === sourceAccount.externalIds.chatgptAccountId) continue;

      const recordKey = `${parsed.chatgptUserId}::${ws.accountId}`;
      const siblingId = codexAccountIdFromRecordKey(recordKey);
      const existing = reg.accounts.find((a) => a.provider === 'codex' && a.id === siblingId);

      let seatTier = existing?.seatTier;
      if ((ws.plan === 'Business' || ws.plan === 'Enterprise') && !seatTier) {
        seatTier = await fetchCodexWorkspaceSeatTier(
          parsed.accessToken,
          ws.accountId,
          parsed.chatgptUserId,
          this.http,
        );
      }

      if (existing) {
        if (!existing.displayName && ws.name) existing.displayName = ws.name;
        if (ws.plan && existing.plan !== ws.plan) existing.plan = ws.plan;
        if (ws.planExpiresAt) existing.planExpiresAt = ws.planExpiresAt;
        if (sourceAccount.loginExpiresAt) existing.loginExpiresAt = sourceAccount.loginExpiresAt;
        if (seatTier) {
          existing.seatTier = seatTier;
          existing.metadata = { ...existing.metadata, seatCheckedAt: nowIso };
        }
        continue;
      }

      const siblingRecord: AccountRecord = {
        id: siblingId,
        provider: 'codex',
        slot: this.registry.nextSlot(reg, 'codex'),
        email: sourceAccount.email,
        ...(ws.name ? { displayName: ws.name } : {}),
        authMethod: 'chatgpt',
        externalIds: {
          recordKey,
          chatgptUserId: parsed.chatgptUserId,
          chatgptAccountId: ws.accountId,
        },
        plan: ws.plan,
        ...(seatTier ? { seatTier } : {}),
        ...(ws.planExpiresAt ? { planExpiresAt: ws.planExpiresAt } : {}),
        ...(sourceAccount.loginExpiresAt ? { loginExpiresAt: sourceAccount.loginExpiresAt } : {}),
        quarantined: false,
        addedAt: nowIso,
        ...(seatTier ? { metadata: { seatCheckedAt: nowIso } } : {}),
      };
      this.registry.upsertAccount(reg, siblingRecord);
    }
  }

  public async refreshProviderUsage(
    provider: ProviderId,
    reg?: RegistryData,
    opts?: { force?: boolean; offline?: boolean },
  ): Promise<void> {
    const r = reg ?? (await this.registry.load());
    const offline = opts?.offline ?? r.settings.offlineMode;
    const accounts = this.registry.listAccounts(r, provider);
    const adapter: ProviderAdapter = this.getAdapter(provider);

    await Promise.all(
      accounts.map(async (acc) => {
        const hasSiblingFallback =
          provider === 'codex' && Boolean(this.findCodexPersonalSibling(r, acc));
        if (acc.quarantined && !opts?.force && !hasSiblingFallback) return;
        const lease = await this.usageStore.reserve(provider, acc.id, {
          force: opts?.force,
          ttlMs: offline ? 10_000 : undefined,
        });
        if (!lease.granted) return;

        let payload = await this.vault.loadSecret(provider, acc.id);
        if (!payload) {
          await this.usageStore.recordFailure(provider, acc.id, 'missing_vault_secret', {
            leaseId: lease.leaseId,
          });
          return;
        }

        let borrowedFromSibling = false;
        if (provider === 'codex' && acc.quarantined && hasSiblingFallback) {
          const retargeted = await this.loadRetargetedCodexSiblingPayload(r, acc);
          if (retargeted) {
            payload = retargeted;
            borrowedFromSibling = true;
          }
        }

        const isActive = r.providers[provider].activeAccountId === acc.id;
        if (!borrowedFromSibling && isActive && adapter.syncLivePayloadIfActive) {
          const synced = await adapter.syncLivePayloadIfActive(acc, payload).catch(() => null);
          if (synced) {
            payload = synced;
            await this.vault.saveSecret(provider, acc.id, synced);
            if (provider === 'codex') {
              await this.propagateCodexTokenToSiblings(r, acc, synced).catch(() => {});
            }
          }
        }

        try {
          const res = await adapter.fetchUsage(acc, payload, {
            offline,
            claudeHeaderProbe: r.settings.claudeHeaderProbe,
            claudeFableProbe: r.settings.claudeFableProbe,
          });
          if (borrowedFromSibling) {
            await this.vault.saveSecret(provider, acc.id, payload);
          }
          if (!res.quarantined && (borrowedFromSibling || acc.quarantined || acc.quarantineReason)) {
            await this.registry.mutate((draft) => {
              const found = draft.accounts.find((a) => a.provider === provider && a.id === acc.id);
              if (found) {
                found.quarantined = false;
                delete found.quarantineReason;
                delete found.quarantinedFingerprint;
              }
            });
          }
          if (res.updatedPayloadSerialized) {
            await this.vault.saveSecret(provider, acc.id, res.updatedPayloadSerialized);
            if (isActive && adapter.persistActivePayload) {
              await adapter.persistActivePayload(acc, res.updatedPayloadSerialized).catch(() => {});
            }
          }
          if (res.quarantined) {
            await this.registry.mutate((draft) => {
              const found = draft.accounts.find((a) => a.provider === provider && a.id === acc.id);
              if (found) {
                found.quarantined = true;
                found.quarantineReason = res.quarantined;
              }
            });
          }
          const resolvedPlan = res.snapshot.plan ?? acc.plan;
          const isOrgPlan = resolvedPlan === 'Team' || resolvedPlan === 'Business' || resolvedPlan === 'Enterprise';
          const resolvedSeatTier = isOrgPlan ? res.snapshot.seatTier ?? acc.seatTier : undefined;
          const seatCheckedAtRaw = acc.metadata?.seatCheckedAt;
          const seatCheckedAtMs = typeof seatCheckedAtRaw === 'string' ? Date.parse(seatCheckedAtRaw) : 0;
          const needSeatMeta =
            Boolean(res.snapshot.seatTier) && (!Number.isFinite(seatCheckedAtMs) || Date.now() - seatCheckedAtMs >= 600_000);
          if (
            (res.snapshot.plan && res.snapshot.plan !== acc.plan) ||
            resolvedSeatTier !== acc.seatTier ||
            needSeatMeta
          ) {
            await this.registry.mutate((draft) => {
              const found = draft.accounts.find((a) => a.provider === provider && a.id === acc.id);
              if (found) {
                if (res.snapshot.plan && res.snapshot.plan !== found.plan) found.plan = res.snapshot.plan;
                if (resolvedSeatTier) found.seatTier = resolvedSeatTier;
                else delete found.seatTier;
                if (res.snapshot.seatTier) {
                  found.metadata = { ...found.metadata, seatCheckedAt: new Date().toISOString() };
                }
              }
            });
          }
          await this.usageStore.recordSuccess(provider, acc.id, res.snapshot, lease.leaseId);
        } catch (err: unknown) {
          // Ignore stale failure if credential was replaced in the vault while this request was in flight.
          const latestPayload = await this.vault.loadSecret(provider, acc.id).catch(() => null);
          if (latestPayload && latestPayload !== payload) {
            await this.usageStore.clearError(provider, acc.id);
            return;
          }
          const e = err as {
            code?: string;
            message?: string;
            retryAfterSeconds?: number;
            detectedPlan?: string;
            quarantined?: string;
            discardLastGood?: boolean;
          };
          if (
            provider === 'codex' &&
            !borrowedFromSibling &&
            hasSiblingFallback &&
            (e.code === 'token_revoked' || e.code === 'http-401')
          ) {
            const retargeted = await this.loadRetargetedCodexSiblingPayload(r, acc);
            if (retargeted) {
              try {
                const retryRes = await adapter.fetchUsage(acc, retargeted, {
                  offline,
                  claudeHeaderProbe: r.settings.claudeHeaderProbe,
                  claudeFableProbe: r.settings.claudeFableProbe,
                });
                await this.vault.saveSecret(provider, acc.id, retargeted);
                await this.registry.mutate((draft) => {
                  const found = draft.accounts.find((a) => a.provider === provider && a.id === acc.id);
                  if (found) {
                    found.quarantined = false;
                    delete found.quarantineReason;
                    if (retryRes.snapshot.plan && retryRes.snapshot.plan !== found.plan) {
                      found.plan = retryRes.snapshot.plan;
                    }
                    if (retryRes.snapshot.seatTier) {
                      found.seatTier = retryRes.snapshot.seatTier;
                      found.metadata = { ...found.metadata, seatCheckedAt: new Date().toISOString() };
                    }
                  }
                });
                await this.usageStore.recordSuccess(provider, acc.id, retryRes.snapshot, lease.leaseId);
                return;
              } catch {
                // fall through to failure recording
              }
            }
          }
          if (e.detectedPlan || e.quarantined) {
            await this.registry.mutate((draft) => {
              const found = draft.accounts.find((a) => a.provider === provider && a.id === acc.id);
              if (found) {
                if (e.detectedPlan && e.detectedPlan !== found.plan) {
                  found.plan = e.detectedPlan;
                  if (e.detectedPlan !== 'Business' && e.detectedPlan !== 'Enterprise' && e.detectedPlan !== 'Team') {
                    delete found.seatTier;
                  }
                }
                if (e.quarantined) {
                  found.quarantined = true;
                  found.quarantineReason = e.quarantined;
                }
              }
            });
          }
          await this.usageStore.recordFailure(provider, acc.id, e.code || e.message || 'fetch_failed', {
            retryAfterSeconds: e.retryAfterSeconds,
            leaseId: lease.leaseId,
            discardLastGood: e.discardLastGood,
          });
        }
      }),
    );
  }

  public async captureCurrentAccount(
    provider: ProviderId,
    opts?: Omit<CaptureOptions, 'slot'>,
  ): Promise<AccountRecord> {
    const adapter = this.getAdapter(provider);
    return await this.registry.mutate(async (reg) => {
      const slot = this.registry.nextSlot(reg, provider);
      const agyAccounts = reg.accounts.filter((a) => a.provider === provider);
      const knownIds = agyAccounts.map((a) => a.id);
      const captured =
        provider === 'antigravity'
          ? await this.antigravity.captureCurrentAccount({
              ...opts,
              slot,
              knownAccountIds: knownIds,
              existingAccounts: agyAccounts,
            })
          : await adapter.captureCurrentAccount({ ...opts, slot });

      return this.commitCapturedCodexOrProvider(reg, provider, captured);
    });
  }

  public async importCodexAuthRaw(
    raw: string,
    opts?: {
      alias?: string;
      emailOverride?: string;
      activateLive?: boolean;
      restartDaemon?: boolean;
    },
  ): Promise<AccountRecord> {
    const saved = await this.registry.mutate(async (reg) => {
      const slot = this.registry.nextSlot(reg, 'codex');
      const captured = await this.codex.buildAccountFromAuthRaw(raw, {
        slot,
        alias: opts?.alias,
        emailOverride: opts?.emailOverride,
      });
      return this.commitCapturedCodexOrProvider(reg, 'codex', captured);
    });

    if (opts?.activateLive !== false) {
      const codexHome = getCodexHome();
      await atomicWriteFile(getCodexAuthPath(codexHome), raw, 0o600);
      await coordinateCodexDaemon({
        codexHome,
        restartDaemon: opts?.restartDaemon,
      }).catch(() => {});
    }

    return saved;
  }

  public async commitAntigravityAccount(captured: {
    account: AccountRecord;
    payloadSerialized: string;
  }): Promise<AccountRecord> {
    return await this.registry.mutate(async (reg) => {
      const slot = this.registry.nextSlot(reg, 'antigravity');
      return this.commitCapturedCodexOrProvider(reg, 'antigravity', {
        account: { ...captured.account, slot },
        payloadSerialized: captured.payloadSerialized,
      });
    });
  }

  private async commitCapturedCodexOrProvider(
    reg: RegistryData,
    provider: ProviderId,
    captured: { account: AccountRecord; payloadSerialized: string },
  ): Promise<AccountRecord> {
    if (provider === 'antigravity') {
      const matched = findMatchingAntigravityAccount(reg.accounts, captured.account);
      if (matched && matched.id !== captured.account.id) {
        captured = {
          ...captured,
          account: { ...captured.account, id: matched.id },
        };
      }
    }
    captured.account.quarantined = false;
    delete captured.account.quarantineReason;

    const saved = this.registry.upsertAccount(reg, captured.account);
    this.registry.setActiveAccount(reg, provider, saved.id);
    await this.vault.saveSecret(provider, saved.id, captured.payloadSerialized);
    await this.usageStore.clearError(provider, saved.id);
    if (provider === 'codex') {
      await this.discoverCodexSiblingWorkspaces(reg, saved, captured.payloadSerialized);
      await this.propagateCodexTokenToSiblings(reg, saved, captured.payloadSerialized, reg);
    }
    return saved;
  }

  public async addClaudeToken(
    rawToken: string,
    opts?: { email?: string; alias?: string },
  ): Promise<AccountRecord> {
    return await this.registry.mutate(async (reg) => {
      const slot = this.registry.nextSlot(reg, 'claude');
      const built = await this.claude.buildAccountFromToken(rawToken, {
        slot,
        email: opts?.email,
        alias: opts?.alias,
      });
      const saved = this.registry.upsertAccount(reg, built.account);
      await this.vault.saveSecret('claude', saved.id, built.payloadSerialized);
      return saved;
    });
  }

  public async switchAccount(
    provider: ProviderId,
    query?: string,
    opts?: SwitchOptions & { strategy?: SwitchStrategy },
  ): Promise<SwitchResult> {
    return withFileLock(path.join(this.home, `switch-${provider}.lock`), async () => {
      const reg = await this.registry.load();
      const activeId = reg.providers[provider].activeAccountId;

      let target: AccountRecord;
      if (query) {
        target = this.registry.resolveAccount(reg, provider, query);
      } else {
        const ordered = this.registry.listAccounts(reg, provider);
        const candidates = await Promise.all(
          ordered.map(async (account) => ({
            account,
            usage: await this.usageStore.getCached(provider, account.id),
          })),
        );
        const picked = selectManualSwitchTarget(
          candidates,
          activeId,
          opts?.strategy ?? 'next-available',
          reg.settings.autoswitch,
        );
        if (!picked) {
          throw new AccswError(
            'account_not_found',
            `No eligible ${provider} account available to switch to`,
          );
        }
        target = picked.account;
      }

      let repairedDriftReason: string | undefined;
      if (target.id === activeId && !opts?.force) {
        if (provider === 'antigravity') {
          const drift = await this.antigravity.checkDrift(target);
          if (drift.driftDetected) {
            repairedDriftReason =
              drift.kind === 'account_mismatch'
                ? `repaired_live_drift (was ${drift.liveEmail ?? drift.liveAccountId ?? 'unknown'})`
                : drift.kind === 'missing_live'
                  ? 'repaired_missing_live'
                  : 'repaired_storage_drift';
          }
        }
        if (!repairedDriftReason) {
          return {
            provider,
            switched: false,
            fromAccountId: activeId,
            toAccountId: target.id,
            toLabel: accountDisplayLabel(target),
            impact: 'hot',
            reason: 'already_active',
            warnings: [],
          };
        }
      }

      if (provider === 'codex' && activeId) {
        const outgoingAcc = reg.accounts.find((a) => a.provider === 'codex' && a.id === activeId);
        if (outgoingAcc) {
          const outgoingVault = await this.vault.loadSecret('codex', activeId);
          if (outgoingVault) {
            const synced = await this.codex
              .syncLivePayloadIfActive(outgoingAcc, outgoingVault)
              .catch(() => null);
            if (synced) {
              await this.vault.saveSecret('codex', activeId, synced);
              await this.propagateCodexTokenToSiblings(reg, outgoingAcc, synced).catch(() => {});
            }
          }
        }
      }

      let payload = await this.vault.loadSecret(provider, target.id);
      if (!payload) {
        throw new AccswError('credential_not_found', `Missing stored secret for ${accountDisplayLabel(target)}`);
      }
      if (provider === 'codex' && target.quarantined) {
        const healed = await this.loadRetargetedCodexSiblingPayload(reg, target);
        if (healed) {
          payload = healed;
          await this.vault.saveSecret('codex', target.id, healed);
          await this.registry.mutate((draft) => {
            const found = draft.accounts.find((a) => a.provider === 'codex' && a.id === target.id);
            if (found) {
              found.quarantined = false;
              delete found.quarantineReason;
            }
          });
        }
      }

      const adapter = this.getAdapter(provider);
      const knownIds = reg.accounts.filter((a) => a.provider === provider).map((a) => a.id);

      const saveOutgoing = async (liveSerialized: string) => {
        if (activeId) {
          await this.vault.saveSecret(provider, activeId, liveSerialized);
          if (provider === 'codex') {
            const activeAcc = reg.accounts.find((a) => a.provider === 'codex' && a.id === activeId);
            if (activeAcc) {
              await this.propagateCodexTokenToSiblings(reg, activeAcc, liveSerialized).catch(() => {});
            }
          }
        }
      };
      const saveRotatedTarget = async (newSerialized: string) => {
        await this.vault.saveSecret(provider, target.id, newSerialized);
      };

      const fromAccount = activeId
        ? reg.accounts.find((a) => a.provider === provider && a.id === activeId)
        : undefined;
      const fromAccountEmail = fromAccount?.email;

      const existingTx = await readPendingTxJournal(this.home, provider);
      if (existingTx && !opts?.force) {
        throw new AccswError(
          'state_conflict',
          `Pending switch transaction (${existingTx.phase}) exists for ${provider}.`,
          {
            hint: `Run "accsw doctor" and "accsw repair --dry-run" to reconcile, or pass --force to recover.`,
          },
        );
      }

      const txPath = getSwitchTxJournalPath(this.home, provider);
      const txJournal: SwitchTxJournal = {
        txId: crypto.randomUUID(),
        provider,
        fromAccountId: activeId,
        toAccountId: target.id,
        phase: 'prepared',
        startedAt: new Date().toISOString(),
      };
      await atomicWriteFile(txPath, `${JSON.stringify(txJournal, null, 2)}\n`, 0o600);

      let enteredApplying = false;
      const markApplying = async () => {
        if (enteredApplying) return;
        enteredApplying = true;
        txJournal.phase = 'applying';
        await atomicWriteFile(txPath, `${JSON.stringify(txJournal, null, 2)}\n`, 0o600);
      };

      let result: SwitchResult;
      try {
        if (provider === 'antigravity') {
          result = await this.antigravity.switchToAccount(target, payload, {
            ...opts,
            fromAccountId: activeId,
            fromAccountEmail,
            fromAccount,
            allKnownAccountIds: knownIds,
            onApplying: markApplying,
            saveOutgoing: repairedDriftReason ? undefined : saveOutgoing,
          });
        } else {
          await markApplying();
          result = await adapter.switchToAccount(target, payload, {
            ...opts,
            fromAccountId: activeId,
            fromAccountEmail,
            saveOutgoing,
            saveRotatedTarget,
          });
        }
      } catch (err) {
        const isCleanPreflight =
          !enteredApplying ||
          (provider !== 'antigravity' &&
            err instanceof AccswError &&
            (err.code === 'state_conflict' ||
              err.code === 'credential_not_found' ||
              err.code === 'account_not_found' ||
              err.code === 'usage'));
        if (!isCleanPreflight) {
          txJournal.phase = 'needs_recovery';
          txJournal.error = redactSecrets(err instanceof Error ? err.message : String(err));
          await atomicWriteFile(txPath, `${JSON.stringify(txJournal, null, 2)}\n`, 0o600).catch(
            () => {},
          );
        } else {
          await fsp.unlink(txPath).catch(() => {});
        }
        throw err;
      }

      if (!result.switched) {
        if (provider === 'antigravity' && enteredApplying) {
          txJournal.phase = 'needs_recovery';
          txJournal.error = `Adapter returned switched=false (${result.reason ?? 'unknown'}) after live mutation started`;
          await atomicWriteFile(txPath, `${JSON.stringify(txJournal, null, 2)}\n`, 0o600).catch(
            () => {},
          );
          throw new AccswError(
            'state_conflict',
            `Switch aborted cleanly-check failed after mutation started (${result.reason ?? 'unknown'}).`,
          );
        }
        await fsp.unlink(txPath).catch(() => {});
        return result;
      }

      txJournal.phase = 'committing';
      await atomicWriteFile(txPath, `${JSON.stringify(txJournal, null, 2)}\n`, 0o600);

      try {
        if (repairedDriftReason) {
          result.reason = repairedDriftReason;
          result.warnings.unshift(
            `Live Antigravity credential had drifted (${repairedDriftReason}); re-synced ${accountDisplayLabel(target)} from vault.`,
          );
        } else {
          await this.registry.mutate((draft) => {
            this.registry.setActiveAccount(draft, provider, target.id);
          });
        }
      } catch (err) {
        txJournal.phase = 'needs_recovery';
        txJournal.error = redactSecrets(err instanceof Error ? err.message : String(err));
        await atomicWriteFile(txPath, `${JSON.stringify(txJournal, null, 2)}\n`, 0o600).catch(
          () => {},
        );
        throw err;
      }

      // Registry + live store are consistent: clear switch tx journal before ancillary telemetry update
      await fsp.unlink(txPath).catch(() => {});

      if (!repairedDriftReason) {
        try {
          await this.autoState.recordSwitch(provider, activeId, target.id);
        } catch (err) {
          result.warnings.push(
            `Switch committed, but updating autoswitch cooldown state failed: ${redactSecrets(err instanceof Error ? err.message : String(err))}`,
          );
        }
      }

      return result;
    });
  }

  public async rotateProvider(
    provider: ProviderId,
    opts?: SwitchOptions & { strategy?: SwitchStrategy; force?: boolean },
  ): Promise<SwitchResult> {
    const reg = await this.registry.load();
    await this.refreshProviderUsage(provider, reg, { offline: reg.settings.offlineMode });
    const ordered = this.registry.listAccounts(reg, provider);
    const activeId = reg.providers[provider].activeAccountId;
    const candidates = await Promise.all(
      ordered.map(async (account) => ({
        account,
        usage: await this.usageStore.getCached(provider, account.id),
      })),
    );
    const active = candidates.find((c) => c.account.id === activeId);
    const activeRemaining = active?.usage?.fiveHour?.remainingPct;
    if (!opts?.force && active && activeRemaining !== undefined && activeRemaining > 10 && !active.usage?.rejected) {
      return {
        provider,
        switched: false,
        fromAccountId: activeId,
        toAccountId: active.account.id,
        toLabel: accountDisplayLabel(active.account),
        impact: 'hot',
        reason: `active_healthy (${activeRemaining}% remaining)`,
        warnings: [],
      };
    }

    const picked = selectManualSwitchTarget(
      candidates,
      activeId,
      opts?.strategy ?? 'best',
      reg.settings.autoswitch,
    );
    if (!picked) {
      throw new AccswError('account_not_found', `No healthy ${provider} candidate to rotate to`);
    }
    return this.switchAccount(provider, picked.account.id, opts);
  }

  public async runAutoSwitchTick(opts?: {
    provider?: ProviderId;
    dryRun?: boolean;
  }): Promise<AutoSwitchEvent[]> {
    return await withFileLock(
      path.join(getLocksDir(this.home), 'autoswitch-tick.lock'),
      async () => {
        const reg = await this.registry.load();
        const targetProviders = opts?.provider ? [opts.provider] : ALL_PROVIDERS;
        const autoState = await this.autoState.load();
        const events: AutoSwitchEvent[] = [];

        for (const pid of targetProviders) {
          const pendingTx = await readPendingTxJournal(this.home, pid);
          if (pendingTx) {
            events.push({
              schemaVersion: 1,
              provider: pid,
              event: 'no-switch',
              ts: new Date().toISOString(),
              reason: 'pending_recovery',
            });
            continue;
          }

          const ordered = this.registry.listAccounts(reg, pid);
          if (ordered.length < 2) continue;

          await this.refreshProviderUsage(pid, reg, { offline: reg.settings.offlineMode });
          const latestReg = await this.registry.load();
          const activeId = latestReg.providers[pid].activeAccountId;

          const candidates = await Promise.all(
            this.registry.listAccounts(latestReg, pid).map(async (account) => ({
              account,
              usage: await this.usageStore.getCached(pid, account.id),
            })),
          );

          const decision = evaluateAutoSwitch(
            pid,
            candidates,
            activeId,
            latestReg.settings.autoswitch,
            autoState.providers[pid],
          );

          if (decision.action === 'switch' && decision.target) {
            if (opts?.dryRun) {
              events.push({
                schemaVersion: 1,
                provider: pid,
                event: 'switch',
                ts: new Date().toISOString(),
                fromAccountId: activeId,
                toAccountId: decision.target.id,
                reason: decision.reason,
                details: {
                  dryRun: true,
                  measuredWindow: decision.measuredWindow,
                  toLabel: accountDisplayLabel(decision.target),
                },
              });
            } else {
              const switchRes = await this.switchAccount(pid, decision.target.id, {
                restartDaemon: true,
              });
              if (switchRes.switched) {
                events.push({
                  schemaVersion: 1,
                  provider: pid,
                  event: 'switch',
                  ts: new Date().toISOString(),
                  fromAccountId: activeId,
                  toAccountId: decision.target.id,
                  reason: decision.reason,
                  details: {
                    dryRun: false,
                    measuredWindow: decision.measuredWindow,
                    toLabel: accountDisplayLabel(decision.target),
                  },
                });
              } else {
                events.push({
                  schemaVersion: 1,
                  provider: pid,
                  event: 'no-switch',
                  ts: new Date().toISOString(),
                  fromAccountId: activeId,
                  toAccountId: decision.target.id,
                  reason: switchRes.reason ?? 'switch_deferred',
                });
              }
            }
          } else if (decision.action === 'all-exhausted') {
            events.push({
              schemaVersion: 1,
              provider: pid,
              event: 'all-exhausted',
              ts: new Date().toISOString(),
              reason: decision.reason,
            });
          } else {
            events.push({
              schemaVersion: 1,
              provider: pid,
              event: 'no-switch',
              ts: new Date().toISOString(),
              reason: decision.reason,
            });
          }
        }

        return events;
      },
      { timeoutMs: 5_000 },
    );
  }

  public async applyPreset(name: string, opts?: SwitchOptions): Promise<SwitchResult[]> {
    const reg = await this.registry.load();
    const preset = reg.presets.find((p) => p.name.toLowerCase() === name.trim().toLowerCase());
    if (!preset) {
      throw new AccswError('account_not_found', `Preset "${name}" not found`);
    }

    // Preflight: validate every provider target & stored secret BEFORE switching any provider
    const plan: Array<{ provider: ProviderId; query: string; previousAccountId?: string }> = [];
    for (const pid of ALL_PROVIDERS) {
      const query = preset.targets[pid];
      if (!query) continue;
      const targetAcc = this.registry.resolveAccount(reg, pid, query);
      const secret = await this.vault.loadSecret(pid, targetAcc.id);
      if (!secret) {
        throw new AccswError(
          'credential_not_found',
          `Preset "${preset.name}" preflight failed: missing stored secret for ${pid} account ${accountDisplayLabel(targetAcc)}`,
        );
      }
      plan.push({
        provider: pid,
        query: targetAcc.id,
        previousAccountId: reg.providers[pid].activeAccountId,
      });
    }

    const results: SwitchResult[] = [];
    const switchedSteps: Array<{ provider: ProviderId; previousAccountId?: string }> = [];

    for (const step of plan) {
      try {
        const res = await this.switchAccount(step.provider, step.query, opts);
        results.push(res);
        if (res.switched) {
          switchedSteps.push({
            provider: step.provider,
            previousAccountId: step.previousAccountId,
          });
        }
      } catch (err) {
        const rollbackNotes: string[] = [];
        for (const prev of [...switchedSteps].reverse()) {
          if (!prev.previousAccountId) {
            rollbackNotes.push(`${prev.provider}: no prior active account to restore`);
            continue;
          }
          try {
            await this.switchAccount(prev.provider, prev.previousAccountId, {
              ...opts,
              force: true,
            });
            rollbackNotes.push(`${prev.provider}: rolled back`);
          } catch (rbErr) {
            rollbackNotes.push(
              `${prev.provider}: rollback failed (${rbErr instanceof Error ? rbErr.message : String(rbErr)})`,
            );
          }
        }
        const detail = err instanceof Error ? err.message : String(err);
        const rbSuffix = rollbackNotes.length > 0 ? ` [rollback: ${rollbackNotes.join('; ')}]` : '';
        throw new AccswError(
          err instanceof AccswError ? err.code : 'state_conflict',
          `Preset "${preset.name}" failed on ${step.provider}: ${detail}${rbSuffix}`,
          { cause: err },
        );
      }
    }

    return results;
  }

  public async removeAccounts(
    provider: ProviderId,
    queries: string[],
    opts?: { all?: boolean },
  ): Promise<AccountRecord[]> {
    return await this.registry.mutate(async (reg) => {
      const targets = opts?.all
        ? this.registry.listAccounts(reg, provider)
        : queries.map((q) => this.registry.resolveAccount(reg, provider, q));

      const unique = Array.from(new Map(targets.map((a) => [a.id, a])).values());
      const removedIds = new Set(unique.map((a) => a.id));

      for (const acc of unique) {
        await this.vault.deleteSecret(provider, acc.id);
      }

      reg.accounts = reg.accounts.filter(
        (a) => !(a.provider === provider && removedIds.has(a.id)),
      );
      reg.dirMappings = reg.dirMappings.filter(
        (m) => !(m.provider === provider && removedIds.has(m.accountId)),
      );

      const state = reg.providers[provider];
      if (state.activeAccountId && removedIds.has(state.activeAccountId)) {
        state.activeAccountId = undefined;
      }
      if (state.previousAccountId && removedIds.has(state.previousAccountId)) {
        state.previousAccountId = undefined;
      }

      return unique;
    });
  }

  public async exportBundle(opts: {
    provider?: ProviderId;
    passphrase?: string;
    cpa?: boolean;
  }): Promise<string> {
    const reg = await this.registry.load();
    const accounts = this.registry.listAccounts(reg, opts.provider);

    if (opts.cpa) {
      const codexAccounts = accounts.filter((a) => a.provider === 'codex' && a.authMethod === 'chatgpt');
      const items: unknown[] = [];
      for (const acc of codexAccounts) {
        const secret = await this.vault.loadSecret('codex', acc.id);
        if (secret) items.push(JSON.parse(this.codex.exportAsCpa(secret)));
      }
      return `${JSON.stringify(items, null, 2)}\n`;
    }

    const entries: Array<{ account: AccountRecord; secret: string }> = [];
    for (const acc of accounts) {
      const secret = await this.vault.loadSecret(acc.provider, acc.id);
      if (secret) entries.push({ account: acc, secret });
    }
    const bundleJson = JSON.stringify({ version: 1, exportedAt: new Date().toISOString(), entries }, null, 2);

    if (opts.passphrase) {
      return EncryptedVault.encryptPassphraseBundle(bundleJson, opts.passphrase);
    }
    return `${bundleJson}\n`;
  }

  public async importBundle(opts: {
    rawContent: string;
    providerHint?: ProviderId;
    passphrase?: string;
    cpa?: boolean;
    force?: boolean;
  }): Promise<{ imported: number; skipped: number }> {
    if (Buffer.byteLength(opts.rawContent, 'utf8') > MAX_IMPORT_BYTES) {
      throw new AccswError(
        'usage',
        `Import bundle exceeds maximum allowed size (${MAX_IMPORT_BYTES / (1024 * 1024)} MB)`,
      );
    }

    let text = opts.rawContent.trim();
    if (text.startsWith('accsw-export:v1:')) {
      if (!opts.passphrase) {
        throw new AccswError('vault_error', 'Passphrase required to decrypt .accsw-vault.enc bundle');
      }
      const decrypted = EncryptedVault.decryptPassphraseBundle(text, opts.passphrase);
      if (decrypted.byteLength > MAX_IMPORT_BYTES) {
        throw new AccswError(
          'usage',
          `Decrypted import bundle exceeds maximum allowed size (${MAX_IMPORT_BYTES / (1024 * 1024)} MB)`,
        );
      }
      text = decrypted.toString('utf8');
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(text);
    } catch (err) {
      throw new AccswError('usage', 'Invalid JSON in import bundle', { cause: err });
    }

    let imported = 0;
    let skipped = 0;

    if (opts.cpa || opts.providerHint === 'codex') {
      const list = Array.isArray(parsedJson) ? parsedJson : [parsedJson];
      if (list.length > MAX_IMPORT_ENTRIES) {
        throw new AccswError(
          'usage',
          `Import bundle exceeds maximum allowed entry count (${MAX_IMPORT_ENTRIES})`,
        );
      }
      // Preflight: parse & validate every Codex entry before mutating registry or vault
      const prepared: Array<{ account: AccountRecord; payloadSerialized: string }> = [];
      const seenIds = new Set<string>();
      for (const item of list) {
        const itemStr = JSON.stringify(item);
        const built = opts.cpa
          ? await this.codex.buildAccountFromCpa(itemStr, { slot: 1 })
          : await this.codex.buildAccountFromAuthRaw(itemStr, { slot: 1 });
        if (seenIds.has(built.account.id)) {
          throw new AccswError(
            'state_conflict',
            `Duplicate Codex account ID "${built.account.id}" in import bundle`,
          );
        }
        seenIds.add(built.account.id);
        prepared.push(built);
      }

      const written: Array<{ provider: ProviderId; id: string; prior: string | null }> = [];
      try {
        await this.registry.mutate(async (reg) => {
          for (const built of prepared) {
            const exists = reg.accounts.some(
              (a) => a.provider === 'codex' && a.id === built.account.id,
            );
            if (exists && !opts.force) {
              skipped += 1;
              continue;
            }
            const slot = exists
              ? (reg.accounts.find((a) => a.provider === 'codex' && a.id === built.account.id)
                  ?.slot ?? this.registry.nextSlot(reg, 'codex'))
              : this.registry.nextSlot(reg, 'codex');
            const prior = await this.vault.loadSecret('codex', built.account.id).catch(() => null);
            await this.vault.saveSecret('codex', built.account.id, built.payloadSerialized);
            written.push({ provider: 'codex', id: built.account.id, prior });
            this.registry.upsertAccount(reg, { ...built.account, slot });
            imported += 1;
          }
        });
      } catch (err) {
        await this.rollbackImportVaultWrites(written, err);
        throw err;
      }
      return { imported, skipped };
    }

    const parsedBundle = ImportBundleSchema.safeParse(parsedJson);
    if (!parsedBundle.success) {
      const firstIssue = parsedBundle.error.issues[0];
      throw new AccswError(
        'usage',
        `Invalid accsw import bundle format: ${firstIssue ? `${firstIssue.path.join('.')} ${firstIssue.message}` : 'schema mismatch'}`,
      );
    }
    if (parsedBundle.data.entries.length > MAX_IMPORT_ENTRIES) {
      throw new AccswError(
        'usage',
        `Import bundle exceeds maximum allowed entry count (${MAX_IMPORT_ENTRIES})`,
      );
    }

    // Preflight: validate duplicates & provider secrets for ALL entries before mutating anything
    const seenKeys = new Set<string>();
    for (const entry of parsedBundle.data.entries) {
      const key = `${entry.account.provider}:${entry.account.id}`;
      if (seenKeys.has(key)) {
        throw new AccswError(
          'state_conflict',
          `Duplicate account entry "${key}" in import bundle`,
        );
      }
      seenKeys.add(key);
      validateProviderSecretForImport(entry.account, entry.secret);
    }

    const written: Array<{ provider: ProviderId; id: string; prior: string | null }> = [];
    try {
      await this.registry.mutate(async (reg) => {
        for (const entry of parsedBundle.data.entries) {
          const exists = reg.accounts.some(
            (a) => a.provider === entry.account.provider && a.id === entry.account.id,
          );
          if (exists && !opts.force) {
            skipped += 1;
            continue;
          }
          const slot = exists
            ? entry.account.slot
            : this.registry.nextSlot(reg, entry.account.provider);
          const prior = await this.vault
            .loadSecret(entry.account.provider, entry.account.id)
            .catch(() => null);
          await this.vault.saveSecret(entry.account.provider, entry.account.id, entry.secret);
          written.push({
            provider: entry.account.provider,
            id: entry.account.id,
            prior,
          });
          this.registry.upsertAccount(reg, { ...entry.account, slot });
          imported += 1;
        }
      });
    } catch (err) {
      await this.rollbackImportVaultWrites(written, err);
      throw err;
    }

    return { imported, skipped };
  }

  private async rollbackImportVaultWrites(
    written: Array<{ provider: ProviderId; id: string; prior: string | null }>,
    cause: unknown,
  ): Promise<void> {
    if (written.length === 0) return;
    const rollbackFailures: string[] = [];
    for (const w of [...written].reverse()) {
      try {
        if (w.prior !== null) {
          await this.vault.saveSecret(w.provider, w.id, w.prior);
        } else {
          await this.vault.deleteSecret(w.provider, w.id);
        }
      } catch (rbErr) {
        rollbackFailures.push(
          `${w.provider}:${w.id} (${redactSecrets(rbErr instanceof Error ? rbErr.message : String(rbErr))})`,
        );
      }
    }
    if (rollbackFailures.length > 0) {
      const txPath = getSwitchTxJournalPath(this.home, 'import');
      const journal: SwitchTxJournal = {
        txId: crypto.randomUUID(),
        provider: 'import',
        phase: 'needs_recovery',
        startedAt: new Date().toISOString(),
        error: `Import rollback incomplete: ${rollbackFailures.join('; ')}`,
      };
      await atomicWriteFile(txPath, `${JSON.stringify(journal, null, 2)}\n`, 0o600).catch(
        () => {},
      );
      throw new AccswError(
        'credential_write_failed',
        `Import failed and vault rollback was incomplete (${rollbackFailures.join('; ')}); cause: ${redactSecrets(cause instanceof Error ? cause.message : String(cause))}`,
        { cause },
      );
    }
  }

  public async redeemCodexResetCredit(opts: {
    query: string;
    creditId?: string;
    redeemRequestId?: string;
    confirmed: boolean;
  }): Promise<{
    accountId: string;
    creditId: string;
    redeemRequestId: string;
    outcome: string;
    statusCode: number;
  }> {
    if (!opts.confirmed) {
      throw new AccswError(
        'confirmation_required',
        'Redeeming a Codex reset credit consumes a paid resource and requires explicit confirmation.',
        { hint: 'Pass --confirm in CLI or confirm in the dialog UI.' },
      );
    }

    const reg = await this.registry.load();
    const account = this.registry.resolveAccount(reg, 'codex', opts.query);
    const payload = await this.vault.loadSecret('codex', account.id);
    if (!payload) {
      throw new AccswError('credential_not_found', 'Missing Codex credential in vault');
    }

    let creditId = opts.creditId?.trim();
    if (!creditId) {
      let cached = await this.usageStore.getCached('codex', account.id);
      const pickSoonest = (cards?: Array<{ id: string; status: string; expiresAt?: string }>) => {
        if (!cards?.length) return undefined;
        const available = cards.filter((c) => c.status === 'available');
        const pool = available.length > 0 ? available : cards;
        const sorted = [...pool].sort((a, b) => {
          const ta = a.expiresAt ? Date.parse(a.expiresAt) : Number.POSITIVE_INFINITY;
          const tb = b.expiresAt ? Date.parse(b.expiresAt) : Number.POSITIVE_INFINITY;
          return (Number.isFinite(ta) ? ta : Number.POSITIVE_INFINITY) -
            (Number.isFinite(tb) ? tb : Number.POSITIVE_INFINITY);
        });
        return sorted[0]?.id;
      };
      creditId = pickSoonest(cached?.resetCredits?.cards);
      if (!creditId) {
        await this.refreshProviderUsage('codex', reg, { force: true, offline: false });
        cached = await this.usageStore.getCached('codex', account.id);
        creditId = pickSoonest(cached?.resetCredits?.cards);
      }
    }
    if (!creditId) {
      throw new AccswError(
        'quota_error',
        'No redeemable reset credit ID found for this account; refresh usage first or pass --credit-id.',
      );
    }

    const reqId = opts.redeemRequestId || crypto.randomUUID();
    const res = await this.codex.redeemResetCredit(payload, creditId, reqId);
    return {
      accountId: account.id,
      creditId,
      redeemRequestId: res.redeemRequestId,
      outcome: res.outcome,
      statusCode: res.statusCode,
    };
  }

  public async migrateFromLegacy(source: MigrateSource, dryRun: boolean): Promise<MigrateReport> {
    return runLegacyMigration({
      source,
      dryRun,
      registryStore: this.registry,
      vault: this.vault,
    });
  }

  public async doctor(): Promise<DoctorReport> {
    return runDoctor(this.home, this.osSecurity);
  }

  public async repair(opts?: {
    dryRun?: boolean;
    migrateVault?: boolean;
    reconcileTx?: boolean;
    provider?: ProviderId;
  }): Promise<RepairReport> {
    const dryRun = opts?.dryRun !== false;
    const migrateVault = opts?.migrateVault !== false;
    const reconcileTx = opts?.reconcileTx !== false;
    const actions: RepairAction[] = [];

    const reg = await this.registry.load();
    const accounts = opts?.provider
      ? reg.accounts.filter((a) => a.provider === opts.provider)
      : reg.accounts;

    if (migrateVault) {
      // Detect any legacy v1 filename collisions within the same provider before migrating
      const v1OwnerMap = new Map<string, string[]>();
      for (const acc of accounts) {
        const key = `${acc.provider}:${legacyVaultV1Filename(acc.id).toLowerCase()}`;
        const list = v1OwnerMap.get(key) ?? [];
        list.push(acc.id);
        v1OwnerMap.set(key, list);
      }

      for (const acc of accounts) {
        const v2Path = this.vault.snapshotPath(acc.provider, acc.id);
        const v1Path = this.vault.legacySnapshotPath(acc.provider, acc.id);
        if (v2Path === v1Path) continue;
        if (fs.existsSync(v2Path) || !fs.existsSync(v1Path)) continue;

        const key = `${acc.provider}:${legacyVaultV1Filename(acc.id).toLowerCase()}`;
        const owners = v1OwnerMap.get(key) ?? [];
        if (owners.length > 1) {
          actions.push({
            kind: 'migrate_vault_v1',
            target: `${acc.provider}:${acc.id}`,
            status: 'failed',
            detail: `Legacy v1 vault filename collision across accounts (${owners.join(', ')}); re-authenticate affected accounts.`,
          });
          continue;
        }

        if (dryRun) {
          actions.push({
            kind: 'migrate_vault_v1',
            target: `${acc.provider}:${acc.id}`,
            status: 'planned',
            detail: `Would encrypt ${accountDisplayLabel(acc)} from legacy v1 vault into v2 per-account AAD format and remove ${path.basename(v1Path)}.`,
          });
          continue;
        }

        try {
          const original = await this.vault.loadSecret(acc.provider, acc.id);
          if (original === null) {
            actions.push({
              kind: 'migrate_vault_v1',
              target: `${acc.provider}:${acc.id}`,
              status: 'failed',
              detail: 'Legacy v1 vault file could not be read.',
            });
            continue;
          }
          await this.vault.saveSecret(acc.provider, acc.id, original);
          const readBack = await this.vault.loadSecret(acc.provider, acc.id);
          if (readBack !== original) {
            throw new AccswError('vault_error', 'Post-migration vault readback mismatch');
          }
          const v1StillExists = fs.existsSync(v1Path);
          actions.push({
            kind: 'migrate_vault_v1',
            target: `${acc.provider}:${acc.id}`,
            status: v1StillExists ? 'failed' : 'applied',
            detail: v1StillExists
              ? `Migrated to v2, but could not remove legacy v1 file ${path.basename(v1Path)}.`
              : `Migrated ${accountDisplayLabel(acc)} to v2 and verified readback.`,
          });
        } catch (err) {
          actions.push({
            kind: 'migrate_vault_v1',
            target: `${acc.provider}:${acc.id}`,
            status: 'failed',
            detail: redactSecrets(err instanceof Error ? err.message : String(err)),
          });
        }
      }

      if (!opts?.provider || opts.provider === 'antigravity') {
        const agySnapBase = path.join(getDesktopSnapshotsDir(this.home), 'antigravity');
        const snapDirs = await fsp.readdir(agySnapBase, { withFileTypes: true }).catch(() => []);
        for (const entry of snapDirs) {
          if (!entry.isDirectory()) continue;
          const snapState = inspectDesktopSnapshotState(this.home, entry.name);
          if (snapState !== 'legacy_plaintext' && snapState !== 'mixed') continue;

          if (dryRun) {
            actions.push({
              kind: 'migrate_desktop_snapshot',
              target: `antigravity:${entry.name}`,
              status: 'planned',
              detail: `Would encrypt legacy plaintext Antigravity Desktop snapshot (${snapState}) into snapshot.enc.`,
            });
            continue;
          }

          try {
            const res = await migrateLegacyDesktopSnapshot(this.home, entry.name, {
              osSecurity: this.osSecurity,
            });
            actions.push({
              kind: 'migrate_desktop_snapshot',
              target: `antigravity:${entry.name}`,
              status: res.cleanedPlaintext ? 'applied' : 'failed',
              detail: res.cleanedPlaintext
                ? 'Encrypted Desktop snapshot into snapshot.enc and removed legacy plaintext artifacts.'
                : res.warnings.join(' '),
            });
          } catch (err) {
            actions.push({
              kind: 'migrate_desktop_snapshot',
              target: `antigravity:${entry.name}`,
              status: 'failed',
              detail: redactSecrets(err instanceof Error ? err.message : String(err)),
            });
          }
        }
      }
    }

    if (reconcileTx) {
      const providersToCheck: ProviderId[] = opts?.provider ? [opts.provider] : [...ALL_PROVIDERS];
      for (const pid of providersToCheck) {
        const tx = await readPendingTxJournal(this.home, pid);
        if (!tx) continue;

        const liveAccId = await this.detectLiveAccountIdReadOnly(pid, reg);
        const matchedAccount =
          liveAccId && (liveAccId === tx.toAccountId || liveAccId === tx.fromAccountId)
            ? reg.accounts.find((a) => a.provider === pid && a.id === liveAccId)
            : undefined;

        if (!matchedAccount) {
          actions.push({
            kind: 'reconcile_tx',
            target: pid,
            status: 'skipped',
            detail: `Pending tx (${tx.phase}) references ${tx.toAccountId ?? 'unknown'}, which does not match live credential (${liveAccId ?? 'none'}). Inspect with "accsw doctor" and run "accsw switch ${pid} <account> --force" or re-authenticate.`,
          });
          continue;
        }

        if (dryRun) {
          actions.push({
            kind: 'reconcile_tx',
            target: pid,
            status: 'planned',
            detail: `Live credential matches ${accountDisplayLabel(matchedAccount)}; would align activeAccountId to ${matchedAccount.id} and clear pending journal.`,
          });
          continue;
        }

        try {
          await withFileLock(path.join(this.home, `switch-${pid}.lock`), async () => {
            await this.registry.mutate((draft) => {
              this.registry.setActiveAccount(draft, pid, matchedAccount.id);
            });
            await fsp.unlink(getSwitchTxJournalPath(this.home, pid));
          });
          actions.push({
            kind: 'reconcile_tx',
            target: pid,
            status: 'applied',
            detail: `Reconciled active ${pid} account to ${accountDisplayLabel(matchedAccount)} and cleared pending tx journal.`,
          });
        } catch (err) {
          actions.push({
            kind: 'reconcile_tx',
            target: pid,
            status: 'failed',
            detail: redactSecrets(err instanceof Error ? err.message : String(err)),
          });
        }
      }
    }

    const summary = {
      planned: actions.filter((a) => a.status === 'planned').length,
      applied: actions.filter((a) => a.status === 'applied').length,
      skipped: actions.filter((a) => a.status === 'skipped').length,
      failed: actions.filter((a) => a.status === 'failed').length,
    };

    return {
      schemaVersion: 1,
      dryRun,
      actions,
      summary,
    };
  }

  private async detectLiveAccountIdReadOnly(
    provider: ProviderId,
    reg: RegistryData,
  ): Promise<string | null> {
    try {
      const pAccounts = reg.accounts.filter((a) => a.provider === provider);
      if (provider === 'antigravity') {
        const live = await readLiveAgyCredential(this.osSecurity).catch(() => null);
        if (!live) return null;
        const matched = pAccounts.find(
          (a) => verifyAntigravityCredentialMatchesAccount(live.parsed, a).ok,
        );
        return matched?.id ?? live.parsed.accountId;
      }
      if (provider === 'codex') {
        const raw = await fsp.readFile(getCodexAuthPath(), 'utf8').catch(() => null);
        if (!raw) return null;
        const parsed = parseCodexAuthJson(raw);
        if (parsed.recordKey) {
          const idFromKey = codexAccountIdFromRecordKey(parsed.recordKey);
          if (pAccounts.some((a) => a.id === idFromKey)) return idFromKey;
        }
        const matched = pAccounts.find(
          (a) =>
            (parsed.chatgptAccountId &&
              a.externalIds.chatgptAccountId === parsed.chatgptAccountId &&
              (!parsed.chatgptUserId ||
                a.externalIds.chatgptUserId === parsed.chatgptUserId)) ||
            (parsed.email && a.email.toLowerCase() === parsed.email.toLowerCase()),
        );
        return matched?.id ?? null;
      }
      if (provider === 'claude') {
        const live = await readLiveClaudeCredentials(this.osSecurity).catch(() => null);
        if (!live?.raw) return null;
        if (looksLikeClaudeApiKey(live.raw)) {
          const matched = pAccounts.find((a) => a.authMethod === 'api_key');
          return matched?.id ?? null;
        }
        const oauth = extractClaudeOAuthData(live.raw);
        if (!oauth) return null;
        const matched = pAccounts.find((a) => a.authMethod === 'oauth');
        if (pAccounts.length === 1 && matched) return matched.id;
        return null;
      }
      return null;
    } catch {
      return null;
    }
  }
}

export async function readTextFileInput(filePath: string): Promise<string> {
  return fsp.readFile(filePath, 'utf8');
}
