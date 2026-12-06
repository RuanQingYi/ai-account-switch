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
  readClaudeGlobalConfig,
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
import {
  type LiveIdentityResolution,
  resolveAntigravityLiveIdentity,
  resolveClaudeLiveIdentity,
  resolveCodexLiveIdentity,
} from './identity-resolver.js';
import { type DoctorReport, runDoctor } from './migrate/doctor.js';
import { type MigrateReport, type MigrateSource, runLegacyMigration } from './migrate/index.js';
import {
  type ImportAffectedKey,
  type ImportTxJournal,
  type JournalReadResult,
  type PresetStepJournalEntry,
  type PresetStepStatus,
  type PresetTxJournal,
  type SwitchProviderTxJournal,
  type SwitchTxJournal,
  type TxJournalScope,
  clearTxJournalIfOwned,
  getImportBeforeImageFilename,
  getImportBeforeImagePath,
  getSwitchTxJournalPath,
  readPendingTxJournal,
  readValidatedTxJournal,
  resolveImportBeforeImagePath,
  writeTxJournal,
} from './tx-journal.js';

export {
  type ImportAffectedKey,
  type ImportTxJournal,
  type JournalReadResult,
  type PresetStepJournalEntry,
  type PresetStepStatus,
  type PresetTxJournal,
  type SwitchProviderTxJournal,
  type SwitchTxJournal,
  type TxJournalScope,
  clearTxJournalIfOwned,
  getImportBeforeImagePath,
  getSwitchTxJournalPath,
  readPendingTxJournal,
  readValidatedTxJournal,
  writeTxJournal,
};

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

export interface RepairAction {
  kind: 'migrate_vault_v1' | 'migrate_desktop_snapshot' | 'reconcile_tx' | 'reconcile_import' | 'reconcile_preset';
  target: string;
  txId?: string;
  status: 'planned' | 'applied' | 'skipped' | 'failed';
  detail: string;
}

interface ImportBeforeImageEntry {
  provider: ProviderId;
  accountId: string;
  priorAccountRecord: AccountRecord | null;
  priorSecret: string | null;
  intendedAccountId: string;
  intendedSecretHash: string;
}

interface ImportBeforeImagePayload {
  schemaVersion: 1;
  txId: string;
  createdAt: string;
  entries: ImportBeforeImageEntry[];
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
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
    return this.switchAccountInternal(provider, query, opts);
  }

  private async switchAccountInternal(
    provider: ProviderId,
    query?: string,
    opts?: SwitchOptions & { strategy?: SwitchStrategy },
    internal?: { allowedPresetTxId?: string },
  ): Promise<SwitchResult> {
    return withFileLock(path.join(this.home, `switch-${provider}.lock`), async () => {
      await this.assertNoBlockingJournal([provider], {
        allowValidPendingForce: Boolean(opts?.force),
        context: `Switch (${provider})`,
        targetProvider: provider,
      });
      await this.assertNoBlockingJournal(['import', 'preset'], {
        allowValidPendingForce: false,
        allowedPresetTxId: internal?.allowedPresetTxId,
        context: `Switch (${provider})`,
        targetProvider: provider,
      });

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

      const txJournal: SwitchProviderTxJournal = {
        schemaVersion: 1,
        txId: crypto.randomUUID(),
        kind: 'switch',
        provider,
        fromAccountId: activeId,
        toAccountId: target.id,
        phase: 'prepared',
        startedAt: new Date().toISOString(),
      };
      await writeTxJournal(this.home, txJournal);

      let enteredApplying = false;
      const markApplying = async () => {
        if (enteredApplying) return;
        enteredApplying = true;
        txJournal.phase = 'applying';
        await writeTxJournal(this.home, txJournal);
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
          await writeTxJournal(this.home, txJournal).catch(() => {});
        } else {
          await clearTxJournalIfOwned(this.home, provider, txJournal.txId).catch(() => {});
        }
        throw err;
      }

      if (!result.switched) {
        if (provider === 'antigravity' && enteredApplying) {
          txJournal.phase = 'needs_recovery';
          txJournal.error = `Adapter returned switched=false (${result.reason ?? 'unknown'}) after live mutation started`;
          await writeTxJournal(this.home, txJournal).catch(() => {});
          throw new AccswError(
            'state_conflict',
            `Switch aborted cleanly-check failed after mutation started (${result.reason ?? 'unknown'}).`,
          );
        }
        await clearTxJournalIfOwned(this.home, provider, txJournal.txId).catch(() => {});
        return result;
      }

      txJournal.phase = 'committing';
      await writeTxJournal(this.home, txJournal);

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
        await writeTxJournal(this.home, txJournal).catch(() => {});
        throw err;
      }

      // Registry + live store are consistent: clear switch tx journal before ancillary telemetry update
      await clearTxJournalIfOwned(this.home, provider, txJournal.txId).catch(() => {});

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
          const [providerTx, importTx, presetTx] = await Promise.all([
            readValidatedTxJournal(this.home, pid),
            readValidatedTxJournal(this.home, 'import'),
            readValidatedTxJournal(this.home, 'preset'),
          ]);
          const blockedReason =
            providerTx.status !== 'absent'
              ? providerTx.status === 'valid'
                ? 'pending_recovery'
                : `journal_${providerTx.status}`
              : importTx.status !== 'absent' && this.journalTouchesProvider(importTx, pid)
                ? importTx.status === 'valid'
                  ? 'pending_import_recovery'
                  : `import_journal_${importTx.status}`
                : presetTx.status !== 'absent' && this.journalTouchesProvider(presetTx, pid)
                  ? presetTx.status === 'valid'
                    ? 'pending_preset_recovery'
                    : `preset_journal_${presetTx.status}`
                  : null;
          if (blockedReason) {
            events.push({
              schemaVersion: 1,
              provider: pid,
              event: 'no-switch',
              ts: new Date().toISOString(),
              reason: blockedReason,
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

  public async applyPreset(
    name: string,
    opts?: SwitchOptions & {
      onStepComplete?: (info: {
        presetTxId: string;
        stepIndex: number;
        provider: ProviderId;
        outcome: PresetStepStatus;
      }) => Promise<void> | void;
    },
  ): Promise<SwitchResult[]> {
    const reg = await this.registry.load();
    const preset = reg.presets.find((p) => p.name.toLowerCase() === name.trim().toLowerCase());
    if (!preset) {
      throw new AccswError('account_not_found', `Preset "${name}" not found`);
    }

    await this.assertNoBlockingJournal(['preset', 'import'], {
      allowValidPendingForce: false,
      context: `Preset "${preset.name}"`,
    });

    // Preflight: validate every provider target & stored secret and capture verified prior live state BEFORE mutating
    const plan: Array<{
      provider: ProviderId;
      target: AccountRecord;
      priorStatus: 'verified' | 'absent' | 'unknown';
      priorAccountId?: string;
    }> = [];
    for (const pid of ALL_PROVIDERS) {
      const query = preset.targets[pid];
      if (!query) continue;
      await this.assertNoBlockingJournal([pid], {
        allowValidPendingForce: Boolean(opts?.force),
        context: `Preset "${preset.name}" (${pid})`,
        targetProvider: pid,
      });
      const targetAcc = this.registry.resolveAccount(reg, pid, query);
      const secret = await this.vault.loadSecret(pid, targetAcc.id);
      if (!secret) {
        throw new AccswError(
          'credential_not_found',
          `Preset "${preset.name}" preflight failed: missing stored secret for ${pid} account ${accountDisplayLabel(targetAcc)}`,
        );
      }

      const livePrior = await this.resolveLiveIdentityReadOnly(pid, reg);
      let priorStatus: 'verified' | 'absent' | 'unknown' = 'unknown';
      let priorAccountId: string | undefined;
      if (livePrior.status === 'matched' && livePrior.assurance === 'verified') {
        priorStatus = 'verified';
        priorAccountId = livePrior.account.id;
      } else if (livePrior.status === 'missing') {
        priorStatus = 'absent';
      }

      plan.push({
        provider: pid,
        target: targetAcc,
        priorStatus,
        priorAccountId,
      });
    }

    const presetTx: PresetTxJournal = {
      schemaVersion: 1,
      txId: crypto.randomUUID(),
      kind: 'preset',
      provider: 'preset',
      presetName: preset.name,
      phase: 'applying',
      startedAt: new Date().toISOString(),
      steps: plan.map((step) => ({
        provider: step.provider,
        targetAccountId: step.target.id,
        priorStatus: step.priorStatus,
        ...(step.priorAccountId ? { priorAccountId: step.priorAccountId } : {}),
        status: 'pending',
      })),
    };
    await writeTxJournal(this.home, presetTx);

    const results: SwitchResult[] = [];
    const appliedSteps: Array<{
      index: number;
      provider: ProviderId;
      targetId: string;
      priorStatus: 'verified' | 'absent' | 'unknown';
      priorAccountId?: string;
    }> = [];

    const runCompensation = async (failedProvider: ProviderId, reasonDetail: string, errCause?: unknown) => {
      presetTx.phase = 'rolling_back';
      presetTx.error = redactSecrets(reasonDetail);
      await writeTxJournal(this.home, presetTx).catch(() => {});

      const rollbackNotes: string[] = [];
      let allVerified = true;

      for (const prev of [...appliedSteps].reverse()) {
        const stepEntry = presetTx.steps[prev.index]!;
        if (prev.priorStatus !== 'verified' || !prev.priorAccountId) {
          allVerified = false;
          stepEntry.status = 'needs_recovery';
          stepEntry.detail = `Prior live state was ${prev.priorStatus}; cannot auto-restore cleanly`;
          rollbackNotes.push(`${prev.provider}: needs_recovery (prior state ${prev.priorStatus})`);
          continue;
        }

        // Guard against overwriting an unrelated concurrent credential update
        const currentReg = await this.registry.load();
        const currentLive = await this.resolveLiveIdentityReadOnly(prev.provider, currentReg);
        if (
          currentLive.status === 'matched' &&
          currentLive.account.id !== prev.targetId &&
          currentLive.account.id !== prev.priorAccountId
        ) {
          allVerified = false;
          stepEntry.status = 'needs_recovery';
          stepEntry.detail = `Concurrent live credential update detected (${currentLive.account.id}); skipped rollback overwrite`;
          rollbackNotes.push(`${prev.provider}: needs_recovery (concurrent live update)`);
          continue;
        }

        try {
          const rbRes = await this.switchAccountInternal(
            prev.provider,
            prev.priorAccountId,
            {
              ...opts,
              force: true,
            },
            { allowedPresetTxId: presetTx.txId },
          );
          if (!rbRes.switched && rbRes.reason !== 'already_active') {
            allVerified = false;
            stepEntry.status = 'needs_recovery';
            stepEntry.detail = `Compensation switch did not apply (${rbRes.reason ?? 'switched=false'})`;
            rollbackNotes.push(
              `${prev.provider}: rollback incomplete (${rbRes.reason ?? 'switched=false'}; needs_recovery)`,
            );
            continue;
          }
          const postRbReg = await this.registry.load();
          const postRbLive = await this.resolveLiveIdentityReadOnly(prev.provider, postRbReg);
          if (
            postRbLive.status === 'matched' &&
            postRbLive.assurance === 'verified' &&
            postRbLive.account.id === prev.priorAccountId
          ) {
            stepEntry.status = 'rolled_back';
            stepEntry.detail = `Verified restored ${prev.priorAccountId}`;
            rollbackNotes.push(`${prev.provider}: rolled back (verified)`);
          } else {
            allVerified = false;
            stepEntry.status = 'needs_recovery';
            stepEntry.detail = `Live readback did not verify ${prev.priorAccountId} (${postRbLive.status})`;
            rollbackNotes.push(
              `${prev.provider}: rollback unverified (${postRbLive.status}; needs_recovery)`,
            );
          }
        } catch (rbErr) {
          allVerified = false;
          const rbMsg = redactSecrets(rbErr instanceof Error ? rbErr.message : String(rbErr));
          stepEntry.status = 'needs_recovery';
          stepEntry.detail = rbMsg;
          rollbackNotes.push(`${prev.provider}: rollback failed (${rbMsg})`);
        }
      }

      if (allVerified) {
        await clearTxJournalIfOwned(this.home, 'preset', presetTx.txId).catch(() => {});
      } else {
        presetTx.phase = 'needs_recovery';
        await writeTxJournal(this.home, presetTx).catch(() => {});
      }

      const rbSuffix =
        rollbackNotes.length > 0 ? ` [rollback: ${rollbackNotes.join('; ')}]` : '';
      throw new AccswError(
        errCause instanceof AccswError ? errCause.code : 'state_conflict',
        `Preset "${preset.name}" failed on ${failedProvider}: ${redactSecrets(reasonDetail)}${rbSuffix}`,
        errCause ? { cause: errCause } : undefined,
      );
    };

    for (let i = 0; i < plan.length; i += 1) {
      const step = plan[i]!;
      const stepEntry = presetTx.steps[i]!;
      let res: SwitchResult;
      try {
        res = await this.switchAccountInternal(step.provider, step.target.id, opts, {
          allowedPresetTxId: presetTx.txId,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        stepEntry.status = 'failed';
        stepEntry.detail = redactSecrets(msg);
        await writeTxJournal(this.home, presetTx).catch(() => {});
        await runCompensation(step.provider, msg, err);
        throw err;
      }

      const latestReg = await this.registry.load();
      const postStepLive = await this.resolveLiveIdentityReadOnly(step.provider, latestReg);
      const liveMatchesTarget =
        postStepLive.status === 'matched' &&
        postStepLive.assurance === 'verified' &&
        postStepLive.account.id === step.target.id;

      if (!res.switched) {
        if (res.reason === 'already_active' && liveMatchesTarget) {
          stepEntry.status = 'already_target_verified';
          stepEntry.detail = `Verified live already active at ${step.target.id}`;
          results.push(res);
          await writeTxJournal(this.home, presetTx);
          await opts?.onStepComplete?.({
            presetTxId: presetTx.txId,
            stepIndex: i,
            provider: step.provider,
            outcome: 'already_target_verified',
          });
          continue;
        }
        const reasonDetail =
          res.reason === 'already_active'
            ? `already_active returned by registry, but live verification reported ${postStepLive.status}`
            : res.reason ?? 'switched=false';
        stepEntry.status = 'deferred';
        stepEntry.detail = reasonDetail;
        await writeTxJournal(this.home, presetTx);
        await runCompensation(step.provider, reasonDetail);
      }

      if (!liveMatchesTarget) {
        const mismatchDetail = `Switch returned switched=true, but live verification did not confirm ${step.target.id} (${postStepLive.status})`;
        stepEntry.status = 'needs_recovery';
        stepEntry.detail = mismatchDetail;
        appliedSteps.push({
          index: i,
          provider: step.provider,
          targetId: step.target.id,
          priorStatus: step.priorStatus,
          priorAccountId: step.priorAccountId,
        });
        await writeTxJournal(this.home, presetTx);
        await runCompensation(step.provider, mismatchDetail);
      }

      stepEntry.status = 'applied_verified';
      stepEntry.detail = `Switched and verified live at ${step.target.id}`;
      results.push(res);
      appliedSteps.push({
        index: i,
        provider: step.provider,
        targetId: step.target.id,
        priorStatus: step.priorStatus,
        priorAccountId: step.priorAccountId,
      });
      await writeTxJournal(this.home, presetTx);
      await opts?.onStepComplete?.({
        presetTxId: presetTx.txId,
        stepIndex: i,
        provider: step.provider,
        outcome: 'applied_verified',
      });
    }

    await clearTxJournalIfOwned(this.home, 'preset', presetTx.txId).catch(() => {});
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
    onCheckpoint?: (
      stage: 'prepared' | 'after_vault_write' | 'before_registry_commit' | 'after_registry_commit',
      info: { txId: string; index?: number; provider?: ProviderId; accountId?: string },
    ) => Promise<void> | void;
    onRollbackWrite?: (
      provider: ProviderId,
      accountId: string,
      action: 'restore' | 'delete',
    ) => Promise<void> | void;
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

    const planned: Array<{ account: AccountRecord; secret: string; preserveSlotOnUpdate: boolean }> =
      [];

    if (opts.cpa || opts.providerHint === 'codex') {
      const list = Array.isArray(parsedJson) ? parsedJson : [parsedJson];
      if (list.length > MAX_IMPORT_ENTRIES) {
        throw new AccswError(
          'usage',
          `Import bundle exceeds maximum allowed entry count (${MAX_IMPORT_ENTRIES})`,
        );
      }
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
        planned.push({
          account: built.account,
          secret: built.payloadSerialized,
          preserveSlotOnUpdate: true,
        });
      }
    } else {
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
        planned.push({
          account: entry.account,
          secret: entry.secret,
          preserveSlotOnUpdate: false,
        });
      }
    }

    return await this.commitImportPlan(planned, opts);
  }

  private async commitImportPlan(
    planned: Array<{ account: AccountRecord; secret: string; preserveSlotOnUpdate: boolean }>,
    opts: {
      force?: boolean;
      onCheckpoint?: (
        stage: 'prepared' | 'after_vault_write' | 'before_registry_commit' | 'after_registry_commit',
        info: { txId: string; index?: number; provider?: ProviderId; accountId?: string },
      ) => Promise<void> | void;
      onRollbackWrite?: (
        provider: ProviderId,
        accountId: string,
        action: 'restore' | 'delete',
      ) => Promise<void> | void;
    },
  ): Promise<{ imported: number; skipped: number }> {
    if (planned.length === 0) return { imported: 0, skipped: 0 };

    const involvedProviders = [...new Set(planned.map((p) => p.account.provider))];
    return await withFileLock(path.join(getLocksDir(this.home), 'import.lock'), async () => {
      await this.assertNoBlockingJournal(['import', ...involvedProviders, 'preset'], {
        allowValidPendingForce: false,
        context: 'Import',
      });

      const reg = await this.registry.load();
      let skipped = 0;

      const ops: Array<{
        account: AccountRecord;
        secret: string;
        priorAccountRecord: AccountRecord | null;
        priorSecret: string | null;
        preserveSlotOnUpdate: boolean;
      }> = [];

      for (const item of planned) {
        const existing =
          reg.accounts.find(
            (a) => a.provider === item.account.provider && a.id === item.account.id,
          ) ?? null;
        if (existing && !opts.force) {
          skipped += 1;
          continue;
        }
        // Strict: loadSecret returns null ONLY on ENOENT; EACCES / EIO / corrupt decrypt aborts immediately
        const priorSecret = await this.vault.loadSecret(item.account.provider, item.account.id);
        ops.push({
          account: item.account,
          secret: item.secret,
          priorAccountRecord: existing ? { ...existing } : null,
          priorSecret,
          preserveSlotOnUpdate: item.preserveSlotOnUpdate,
        });
      }

      if (ops.length === 0) {
        return { imported: 0, skipped };
      }

      const txId = crypto.randomUUID();
      const beforeImageFile = getImportBeforeImageFilename(txId);
      const beforeImagePath = getImportBeforeImagePath(this.home, txId);
      const beforePayload: ImportBeforeImagePayload = {
        schemaVersion: 1,
        txId,
        createdAt: new Date().toISOString(),
        entries: ops.map((op) => ({
          provider: op.account.provider,
          accountId: op.account.id,
          priorAccountRecord: op.priorAccountRecord,
          priorSecret: op.priorSecret,
          intendedAccountId: op.account.id,
          intendedSecretHash: sha256Hex(op.secret),
        })),
      };

      const sealedBefore = await this.vault.sealBuffer(
        'import-before',
        txId,
        Buffer.from(JSON.stringify(beforePayload), 'utf8'),
      );
      await atomicWriteFile(beforeImagePath, `${sealedBefore}\n`, 0o600);

      const journal: ImportTxJournal = {
        schemaVersion: 1,
        txId,
        kind: 'import',
        provider: 'import',
        phase: 'prepared',
        startedAt: beforePayload.createdAt,
        beforeImageFile,
        affectedKeys: ops.map((op) => ({
          provider: op.account.provider,
          accountId: op.account.id,
          hadPrior: op.priorSecret !== null,
        })),
      };
      await writeTxJournal(this.home, journal);
      await opts.onCheckpoint?.('prepared', { txId });

      const writtenCountRef = { count: 0 };
      let imported = 0;

      try {
        journal.phase = 'writing_vault';
        await writeTxJournal(this.home, journal);

        for (let i = 0; i < ops.length; i += 1) {
          const op = ops[i]!;
          await this.vault.saveSecret(op.account.provider, op.account.id, op.secret);
          const readback = await this.vault.loadSecret(op.account.provider, op.account.id);
          if (readback === null || sha256Hex(readback) !== sha256Hex(op.secret)) {
            throw new AccswError(
              'credential_write_failed',
              `Vault readback verification failed for ${op.account.provider}:${op.account.id}`,
            );
          }
          writtenCountRef.count = i + 1;
          await opts.onCheckpoint?.('after_vault_write', {
            txId,
            index: i,
            provider: op.account.provider,
            accountId: op.account.id,
          });
        }

        journal.phase = 'committing_registry';
        await writeTxJournal(this.home, journal);
        await opts.onCheckpoint?.('before_registry_commit', { txId });

        await this.registry.mutate((draft) => {
          for (const op of ops) {
            const existingDraft = draft.accounts.find(
              (a) => a.provider === op.account.provider && a.id === op.account.id,
            );
            const slot = existingDraft
              ? op.preserveSlotOnUpdate
                ? existingDraft.slot
                : op.account.slot
              : this.registry.nextSlot(draft, op.account.provider);
            this.registry.upsertAccount(draft, { ...op.account, slot });
            imported += 1;
          }
        });

        await opts.onCheckpoint?.('after_registry_commit', { txId });

        const verifyOk = await this.verifyImportEntriesMatchPostCommit(beforePayload);
        if (!verifyOk) {
          throw new AccswError(
            'credential_write_failed',
            'Import post-commit verification failed across registry and vault',
          );
        }

        await clearTxJournalIfOwned(this.home, 'import', txId);
        await fsp.unlink(beforeImagePath).catch((err: NodeJS.ErrnoException) => {
          if (err?.code !== 'ENOENT') throw err;
        });

        return { imported, skipped };
      } catch (err) {
        const rbRes = await this.rollbackImportFromBeforeImage(
          journal,
          beforePayload,
          writtenCountRef.count,
          err,
          opts.onRollbackWrite,
        );
        if (rbRes.verified) {
          await clearTxJournalIfOwned(this.home, 'import', txId).catch(() => {});
          await fsp.unlink(beforeImagePath).catch(() => {});
          throw err;
        }
        journal.phase = 'needs_recovery';
        journal.error = redactSecrets(
          `Import rollback incomplete (${rbRes.failures.join('; ')}); cause: ${err instanceof Error ? err.message : String(err)}`,
        );
        await writeTxJournal(this.home, journal).catch(() => {});
        throw new AccswError(
          'credential_write_failed',
          `Import failed and vault rollback was incomplete (${rbRes.failures.join('; ')}); cause: ${redactSecrets(err instanceof Error ? err.message : String(err))}`,
          { cause: err },
        );
      }
    });
  }

  private async verifyImportEntriesMatchPostCommit(
    beforePayload: ImportBeforeImagePayload,
  ): Promise<boolean> {
    const reg = await this.registry.load();
    for (const entry of beforePayload.entries) {
      const found = reg.accounts.find(
        (a) => a.provider === entry.provider && a.id === entry.accountId,
      );
      if (!found) return false;
      const secret = await this.vault.loadSecret(entry.provider, entry.accountId).catch(() => null);
      if (secret === null || sha256Hex(secret) !== entry.intendedSecretHash) {
        return false;
      }
    }
    return true;
  }

  private async rollbackImportFromBeforeImage(
    journal: ImportTxJournal,
    beforePayload: ImportBeforeImagePayload,
    limitCount: number,
    _cause: unknown,
    onRollbackWrite?: (
      provider: ProviderId,
      accountId: string,
      action: 'restore' | 'delete',
    ) => Promise<void> | void,
  ): Promise<{ verified: boolean; failures: string[] }> {
    journal.phase = 'rolling_back';
    await writeTxJournal(this.home, journal).catch(() => {});

    const failures: string[] = [];
    const subset = beforePayload.entries.slice(0, limitCount);

    for (const entry of [...subset].reverse()) {
      try {
        if (entry.priorSecret !== null) {
          await onRollbackWrite?.(entry.provider, entry.accountId, 'restore');
          await this.vault.saveSecret(entry.provider, entry.accountId, entry.priorSecret);
          const readback = await this.vault.loadSecret(entry.provider, entry.accountId);
          if (readback === null || sha256Hex(readback) !== sha256Hex(entry.priorSecret)) {
            failures.push(`${entry.provider}:${entry.accountId} (restore readback mismatch)`);
          }
        } else {
          await onRollbackWrite?.(entry.provider, entry.accountId, 'delete');
          await this.vault.deleteSecret(entry.provider, entry.accountId);
          const readback = await this.vault.loadSecret(entry.provider, entry.accountId);
          if (readback !== null) {
            failures.push(`${entry.provider}:${entry.accountId} (deleted secret still present)`);
          }
        }
      } catch (rbErr) {
        failures.push(
          `${entry.provider}:${entry.accountId} (${redactSecrets(rbErr instanceof Error ? rbErr.message : String(rbErr))})`,
        );
      }
    }

    try {
      await this.registry.mutate((draft) => {
        for (const entry of [...subset].reverse()) {
          if (entry.priorAccountRecord) {
            this.registry.upsertAccount(draft, entry.priorAccountRecord);
          } else {
            draft.accounts = draft.accounts.filter(
              (a) => !(a.provider === entry.provider && a.id === entry.accountId),
            );
          }
        }
      });
    } catch (regErr) {
      failures.push(
        `registry (${redactSecrets(regErr instanceof Error ? regErr.message : String(regErr))})`,
      );
    }

    return {
      verified: failures.length === 0,
      failures,
    };
  }

  private async readImportBeforeImage(
    tx: ImportTxJournal,
  ): Promise<ImportBeforeImagePayload | null> {
    if (!tx.beforeImageFile) return null;
    const beforePath = resolveImportBeforeImagePath(this.home, tx.beforeImageFile);
    const encoded = await fsp.readFile(beforePath, 'utf8');
    const plain = await this.vault.unsealBuffer('import-before', tx.txId, encoded);
    const parsed = JSON.parse(plain.toString('utf8')) as ImportBeforeImagePayload;
    if (!parsed || parsed.schemaVersion !== 1 || parsed.txId !== tx.txId || !Array.isArray(parsed.entries)) {
      throw new AccswError('vault_error', 'Import before-image metadata mismatch or corrupted');
    }
    return parsed;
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
    onBeforeReconcileLock?: (scope: TxJournalScope) => Promise<void> | void;
    onBeforeJournalCleanup?: (scope: TxJournalScope, txId: string) => Promise<void> | void;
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
      const lockFiles = await fsp.readdir(getLocksDir(this.home)).catch(() => []);
      const hasDesktopBeforeImages = lockFiles.some((n) =>
        /^before-desktop-[a-f0-9]+\.enc$/i.test(n),
      );

      for (const pid of providersToCheck) {
        const previewRes = await readValidatedTxJournal(this.home, pid);
        if (previewRes.status === 'absent') continue;

        if (previewRes.status !== 'valid') {
          const reason =
            previewRes.status === 'unsupported_version'
              ? `Unsupported transaction journal schemaVersion ${previewRes.schemaVersion} at ${previewRes.path}`
              : `${previewRes.status} transaction journal at ${previewRes.path}: ${redactSecrets(previewRes.reason)}`;
          actions.push({
            kind: 'reconcile_tx',
            target: pid,
            status: 'failed',
            detail: `${reason}. Leaving journal file untouched for manual inspection.`,
          });
          continue;
        }

        const previewTx = previewRes.journal as SwitchProviderTxJournal;
        const previewLive = await this.resolveLiveIdentityReadOnly(pid, reg);
        const previewMatchedAccount =
          previewLive.status === 'matched' &&
          previewLive.assurance === 'verified' &&
          (previewLive.account.id === previewTx.toAccountId ||
            previewLive.account.id === previewTx.fromAccountId)
            ? reg.accounts.find((a) => a.provider === pid && a.id === previewLive.account.id)
            : undefined;

        if (pid === 'antigravity' && hasDesktopBeforeImages) {
          actions.push({
            kind: 'reconcile_tx',
            target: pid,
            txId: previewTx.txId,
            status: 'skipped',
            detail: `Preserved encrypted Antigravity Desktop before-image(s) found in locks directory; inspect before auto-reconciling ${previewTx.txId}.`,
          });
          continue;
        }

        if (!previewMatchedAccount) {
          const liveDesc =
            previewLive.status === 'matched'
              ? `${previewLive.account.id} (${previewLive.assurance})`
              : previewLive.status === 'ambiguous'
                ? `ambiguous (${previewLive.candidateIds.join(', ')})`
                : previewLive.status === 'conflict' ||
                    previewLive.status === 'unmatched' ||
                    previewLive.status === 'error'
                  ? `${previewLive.status}: ${previewLive.reason}`
                  : previewLive.status;
          actions.push({
            kind: 'reconcile_tx',
            target: pid,
            txId: previewTx.txId,
            status: 'skipped',
            detail: `Pending tx ${previewTx.txId} (${previewTx.phase}) expects ${previewTx.toAccountId ?? 'unknown'}/${previewTx.fromAccountId ?? 'unknown'}, which cannot be verified against live state (${liveDesc}). Run "accsw switch ${pid} <account> --force" or re-authenticate.`,
          });
          continue;
        }

        if (dryRun) {
          actions.push({
            kind: 'reconcile_tx',
            target: pid,
            txId: previewTx.txId,
            status: 'planned',
            detail: `Verified live credential matches ${accountDisplayLabel(previewMatchedAccount)} (${previewLive.status === 'matched' ? previewLive.evidence : 'verified'}); apply would revalidate under lock and align activeAccountId to ${previewMatchedAccount.id} before clearing tx ${previewTx.txId}.`,
          });
          continue;
        }

        await opts?.onBeforeReconcileLock?.(pid);

        try {
          const lockedAction = await withFileLock(
            path.join(this.home, `switch-${pid}.lock`),
            async (): Promise<RepairAction> => {
              const currentRes = await readValidatedTxJournal(this.home, pid);
              if (currentRes.status === 'absent') {
                return {
                  kind: 'reconcile_tx',
                  target: pid,
                  txId: previewTx.txId,
                  status: 'skipped',
                  detail: `Transaction ${previewTx.txId} was already completed/cleared before lock acquisition.`,
                };
              }
              if (currentRes.status !== 'valid') {
                const detail =
                  currentRes.status === 'unsupported_version'
                    ? `Unsupported schemaVersion ${currentRes.schemaVersion}`
                    : redactSecrets(currentRes.reason);
                return {
                  kind: 'reconcile_tx',
                  target: pid,
                  txId: previewTx.txId,
                  status: 'failed',
                  detail: `Transaction journal became ${currentRes.status} (${detail}); left untouched.`,
                };
              }

              const currentTx = currentRes.journal as SwitchProviderTxJournal;
              if (currentTx.txId !== previewTx.txId) {
                return {
                  kind: 'reconcile_tx',
                  target: pid,
                  txId: currentTx.txId,
                  status: 'skipped',
                  detail: `Pending journal ownership changed during lock wait (${previewTx.txId} -> ${currentTx.txId}); aborted to preserve newer transaction.`,
                };
              }

              const currentLockFiles = await fsp.readdir(getLocksDir(this.home)).catch(() => []);
              if (
                pid === 'antigravity' &&
                currentLockFiles.some((n) => /^before-desktop-[a-f0-9]+\.enc$/i.test(n))
              ) {
                return {
                  kind: 'reconcile_tx',
                  target: pid,
                  txId: currentTx.txId,
                  status: 'skipped',
                  detail: `Encrypted Desktop before-image appeared before lock commit; preserved journal ${currentTx.txId}.`,
                };
              }

              const freshReg = await this.registry.load();
              const freshLive = await this.resolveLiveIdentityReadOnly(pid, freshReg);
              const freshMatched =
                freshLive.status === 'matched' &&
                freshLive.assurance === 'verified' &&
                (freshLive.account.id === currentTx.toAccountId ||
                  freshLive.account.id === currentTx.fromAccountId)
                  ? freshReg.accounts.find(
                      (a) => a.provider === pid && a.id === freshLive.account.id,
                    )
                  : undefined;

              if (!freshMatched) {
                const liveDesc =
                  freshLive.status === 'matched'
                    ? `${freshLive.account.id} (${freshLive.assurance})`
                    : 'reason' in freshLive
                      ? `${freshLive.status}: ${freshLive.reason}`
                      : freshLive.status;
                const persistedTx: SwitchProviderTxJournal = {
                  ...currentTx,
                  phase: 'needs_recovery',
                  error: redactSecrets(
                    `Revalidation under lock failed (${liveDesc}); kept journal ${currentTx.txId} untouched.`,
                  ),
                };
                await writeTxJournal(this.home, persistedTx).catch(() => {});
                return {
                  kind: 'reconcile_tx',
                  target: pid,
                  txId: currentTx.txId,
                  status: 'skipped',
                  detail: `Revalidation under lock failed (${liveDesc}); kept journal ${currentTx.txId} untouched.`,
                };
              }

              await this.registry.mutate((draft) => {
                const targetInDraft = draft.accounts.find(
                  (a) => a.provider === pid && a.id === freshMatched.id,
                );
                if (!targetInDraft) {
                  throw new AccswError(
                    'account_not_found',
                    `Target account ${freshMatched.id} was removed before commit`,
                  );
                }
                this.registry.setActiveAccount(draft, pid, freshMatched.id);
              });

              // Verify post-commit readback before deleting the journal
              const postReg = await this.registry.load();
              const postLive = await this.resolveLiveIdentityReadOnly(pid, postReg);
              if (
                postReg.providers[pid].activeAccountId !== freshMatched.id ||
                postLive.status !== 'matched' ||
                postLive.assurance !== 'verified' ||
                postLive.account.id !== freshMatched.id
              ) {
                return {
                  kind: 'reconcile_tx',
                  target: pid,
                  txId: currentTx.txId,
                  status: 'failed',
                  detail: `Post-commit verification failed after aligning ${freshMatched.id}; preserved journal ${currentTx.txId}.`,
                };
              }

              await opts?.onBeforeJournalCleanup?.(pid, currentTx.txId);

              const cleared = await clearTxJournalIfOwned(this.home, pid, currentTx.txId);
              if (!cleared) {
                return {
                  kind: 'reconcile_tx',
                  target: pid,
                  txId: currentTx.txId,
                  status: 'failed',
                  detail: `Journal ${currentTx.txId} ownership changed before cleanup; kept newer journal.`,
                };
              }

              return {
                kind: 'reconcile_tx',
                target: pid,
                txId: currentTx.txId,
                status: 'applied',
                detail: `Revalidated and reconciled active ${pid} account to ${accountDisplayLabel(freshMatched)} and cleared tx ${currentTx.txId}.`,
              };
            },
          );
          actions.push(lockedAction);
        } catch (err) {
          actions.push({
            kind: 'reconcile_tx',
            target: pid,
            txId: previewTx.txId,
            status: 'failed',
            detail: redactSecrets(err instanceof Error ? err.message : String(err)),
          });
        }
      }

      if (!opts?.provider) {
        const importAction = await this.reconcileImportJournal(dryRun, opts);
        if (importAction) actions.push(importAction);

        const presetAction = await this.reconcilePresetJournal(dryRun, opts);
        if (presetAction) actions.push(presetAction);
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

  private async reconcileImportJournal(
    dryRun: boolean,
    opts?: {
      onBeforeReconcileLock?: (scope: TxJournalScope) => Promise<void> | void;
      onBeforeJournalCleanup?: (scope: TxJournalScope, txId: string) => Promise<void> | void;
    },
  ): Promise<RepairAction | null> {
    const previewRes = await readValidatedTxJournal(this.home, 'import');
    if (previewRes.status === 'absent') return null;

    if (previewRes.status !== 'valid') {
      const reason =
        previewRes.status === 'unsupported_version'
          ? `Unsupported schemaVersion ${previewRes.schemaVersion}`
          : redactSecrets(previewRes.reason);
      return {
        kind: 'reconcile_import',
        target: 'import',
        status: 'failed',
        detail: `${previewRes.status} import journal at ${previewRes.path} (${reason}); left untouched.`,
      };
    }

    const previewTx = previewRes.journal as ImportTxJournal;
    if (!previewTx.beforeImageFile) {
      return {
        kind: 'reconcile_import',
        target: 'import',
        txId: previewTx.txId,
        status: 'skipped',
        detail: `Import journal ${previewTx.txId} (${previewTx.phase}) has no encrypted before-image reference; inspect vault entries manually.`,
      };
    }

    let previewBefore: ImportBeforeImagePayload | null;
    try {
      previewBefore = await this.readImportBeforeImage(previewTx);
    } catch (err) {
      return {
        kind: 'reconcile_import',
        target: 'import',
        txId: previewTx.txId,
        status: 'failed',
        detail: `Failed to decrypt import before-image for ${previewTx.txId}: ${redactSecrets(err instanceof Error ? err.message : String(err))}`,
      };
    }
    if (!previewBefore) return null;

    const previewAlreadyCommitted =
      previewTx.phase === 'committing_registry' &&
      (await this.verifyImportEntriesMatchPostCommit(previewBefore));
    if (dryRun) {
      return {
        kind: 'reconcile_import',
        target: 'import',
        txId: previewTx.txId,
        status: 'planned',
        detail: previewAlreadyCommitted
          ? `Import ${previewTx.txId} post-commit registry & vault match intended state; would verify and clear journal + before-image.`
          : `Interrupted import ${previewTx.txId} (${previewTx.phase}) would roll back ${previewBefore.entries.length} entry(s) from encrypted before-image and clear evidence.`,
      };
    }

    await opts?.onBeforeReconcileLock?.('import');

    try {
      return await withFileLock(path.join(getLocksDir(this.home), 'import.lock'), async () => {
        const freshRes = await readValidatedTxJournal(this.home, 'import');
        if (freshRes.status === 'absent') {
          return {
            kind: 'reconcile_import',
            target: 'import',
            txId: previewTx.txId,
            status: 'skipped',
            detail: `Import journal ${previewTx.txId} already cleared before lock acquisition.`,
          };
        }
        if (freshRes.status !== 'valid') {
          return {
            kind: 'reconcile_import',
            target: 'import',
            txId: previewTx.txId,
            status: 'failed',
            detail: `Import journal became ${freshRes.status}; preserved untouched.`,
          };
        }

        const freshTx = freshRes.journal as ImportTxJournal;
        if (freshTx.txId !== previewTx.txId) {
          return {
            kind: 'reconcile_import',
            target: 'import',
            txId: freshTx.txId,
            status: 'skipped',
            detail: `Import journal ownership changed (${previewTx.txId} -> ${freshTx.txId}); aborted recovery.`,
          };
        }

        const beforePayload = await this.readImportBeforeImage(freshTx);
        if (!beforePayload) {
          return {
            kind: 'reconcile_import',
            target: 'import',
            txId: freshTx.txId,
            status: 'failed',
            detail: `Missing before-image for import ${freshTx.txId}.`,
          };
        }

        const beforePath = resolveImportBeforeImagePath(this.home, freshTx.beforeImageFile!);
        const committed =
          freshTx.phase === 'committing_registry' &&
          (await this.verifyImportEntriesMatchPostCommit(beforePayload));
        if (committed) {
          await opts?.onBeforeJournalCleanup?.('import', freshTx.txId);
          const cleared = await clearTxJournalIfOwned(this.home, 'import', freshTx.txId);
          if (!cleared) {
            return {
              kind: 'reconcile_import',
              target: 'import',
              txId: freshTx.txId,
              status: 'failed',
              detail: `Import journal ${freshTx.txId} ownership changed before cleanup.`,
            };
          }
          await fsp.unlink(beforePath).catch((err: NodeJS.ErrnoException) => {
            if (err?.code !== 'ENOENT') throw err;
          });
          return {
            kind: 'reconcile_import',
            target: 'import',
            txId: freshTx.txId,
            status: 'applied',
            detail: `Verified committed import ${freshTx.txId} across vault and registry and cleaned up journal + before-image.`,
          };
        }

        const rb = await this.rollbackImportFromBeforeImage(
          freshTx,
          beforePayload,
          beforePayload.entries.length,
          new Error('repair rollback'),
        );
        if (!rb.verified) {
          freshTx.phase = 'needs_recovery';
          freshTx.error = redactSecrets(`Import repair rollback incomplete: ${rb.failures.join('; ')}`);
          await writeTxJournal(this.home, freshTx).catch(() => {});
          return {
            kind: 'reconcile_import',
            target: 'import',
            txId: freshTx.txId,
            status: 'failed',
            detail: `Import rollback incomplete (${rb.failures.join('; ')}); preserved before-image and journal ${freshTx.txId}.`,
          };
        }

        await opts?.onBeforeJournalCleanup?.('import', freshTx.txId);
        const cleared = await clearTxJournalIfOwned(this.home, 'import', freshTx.txId);
        if (cleared) {
          await fsp.unlink(beforePath).catch((err: NodeJS.ErrnoException) => {
            if (err?.code !== 'ENOENT') throw err;
          });
        }
        return {
          kind: 'reconcile_import',
          target: 'import',
          txId: freshTx.txId,
          status: cleared ? 'applied' : 'failed',
          detail: cleared
            ? `Rolled back interrupted import ${freshTx.txId} to verified before-state and cleared journal + before-image.`
            : `Rolled back import ${freshTx.txId}, but journal ownership changed before cleanup.`,
        };
      });
    } catch (err) {
      return {
        kind: 'reconcile_import',
        target: 'import',
        txId: previewTx.txId,
        status: 'failed',
        detail: redactSecrets(err instanceof Error ? err.message : String(err)),
      };
    }
  }

  private async reconcilePresetJournal(
    dryRun: boolean,
    opts?: {
      onBeforeReconcileLock?: (scope: TxJournalScope) => Promise<void> | void;
      onBeforeJournalCleanup?: (scope: TxJournalScope, txId: string) => Promise<void> | void;
    },
  ): Promise<RepairAction | null> {
    const res = await readValidatedTxJournal(this.home, 'preset');
    if (res.status === 'absent') return null;

    if (res.status !== 'valid') {
      const reason =
        res.status === 'unsupported_version'
          ? `Unsupported schemaVersion ${res.schemaVersion}`
          : redactSecrets(res.reason);
      return {
        kind: 'reconcile_preset',
        target: 'preset',
        status: 'failed',
        detail: `${res.status} preset journal (${reason}); left untouched.`,
      };
    }

    const tx = res.journal as PresetTxJournal;
    const reg = await this.registry.load();

    // Check whether ALL steps actually match their verified targets or prior states
    let allAtTarget = true;
    for (const step of tx.steps) {
      const live = await this.resolveLiveIdentityReadOnly(step.provider, reg);
      if (live.status !== 'matched' || live.assurance !== 'verified' || live.account.id !== step.targetAccountId) {
        allAtTarget = false;
        break;
      }
    }

    const appliedReversibleSteps = tx.steps.filter(
      (s) => s.status === 'applied_verified' && s.priorStatus === 'verified' && Boolean(s.priorAccountId),
    );
    const hasIrreversibleSteps = tx.steps.some(
      (s) =>
        s.status === 'needs_recovery' ||
        (s.status === 'applied_verified' && (s.priorStatus !== 'verified' || !s.priorAccountId)),
    );

    if (dryRun) {
      if (allAtTarget) {
        return {
          kind: 'reconcile_preset',
          target: 'preset',
          txId: tx.txId,
          status: 'planned',
          detail: `All preset "${tx.presetName}" targets verified live; would clear stale tx-preset journal.`,
        };
      }
      if (!hasIrreversibleSteps && appliedReversibleSteps.length > 0) {
        return {
          kind: 'reconcile_preset',
          target: 'preset',
          txId: tx.txId,
          status: 'planned',
          detail: `Interrupted preset "${tx.presetName}" (${tx.phase}) can reverse-compensate ${appliedReversibleSteps.length} verified prior step(s).`,
        };
      }
      return {
        kind: 'reconcile_preset',
        target: 'preset',
        txId: tx.txId,
        status: 'skipped',
        detail: `Interrupted preset "${tx.presetName}" (${tx.phase}) requires manual verification before clearing tx-preset journal.`,
      };
    }

    await opts?.onBeforeReconcileLock?.('preset');

    if (allAtTarget) {
      await opts?.onBeforeJournalCleanup?.('preset', tx.txId);
      const cleared = await clearTxJournalIfOwned(this.home, 'preset', tx.txId);
      return {
        kind: 'reconcile_preset',
        target: 'preset',
        txId: tx.txId,
        status: cleared ? 'applied' : 'failed',
        detail: cleared
          ? `Verified all preset "${tx.presetName}" live accounts and cleared tx-preset journal.`
          : `Preset journal ${tx.txId} ownership changed before cleanup.`,
      };
    }

    if (hasIrreversibleSteps) {
      return {
        kind: 'reconcile_preset',
        target: 'preset',
        txId: tx.txId,
        status: 'skipped',
        detail: `Preset "${tx.presetName}" contains steps without verified prior state or needs_recovery; kept journal untouched.`,
      };
    }

    const failures: string[] = [];
    for (const step of [...appliedReversibleSteps].reverse()) {
      try {
        const rbRes = await this.switchAccountInternal(
          step.provider,
          step.priorAccountId!,
          { force: true },
          { allowedPresetTxId: tx.txId },
        );
        const afterReg = await this.registry.load();
        const afterLive = await this.resolveLiveIdentityReadOnly(step.provider, afterReg);
        if (
          (!rbRes.switched && rbRes.reason !== 'already_active') ||
          afterLive.status !== 'matched' ||
          afterLive.assurance !== 'verified' ||
          afterLive.account.id !== step.priorAccountId
        ) {
          step.status = 'needs_recovery';
          failures.push(`${step.provider}: unverified restore to ${step.priorAccountId}`);
        } else {
          step.status = 'rolled_back';
        }
      } catch (err) {
        step.status = 'needs_recovery';
        failures.push(`${step.provider}: ${redactSecrets(err instanceof Error ? err.message : String(err))}`);
      }
    }

    if (failures.length > 0) {
      tx.phase = 'needs_recovery';
      tx.error = redactSecrets(failures.join('; '));
      await writeTxJournal(this.home, tx).catch(() => {});
      return {
        kind: 'reconcile_preset',
        target: 'preset',
        txId: tx.txId,
        status: 'failed',
        detail: `Preset rollback incomplete (${failures.join('; ')}); kept tx-preset journal.`,
      };
    }

    await opts?.onBeforeJournalCleanup?.('preset', tx.txId);
    const cleared = await clearTxJournalIfOwned(this.home, 'preset', tx.txId);
    return {
      kind: 'reconcile_preset',
      target: 'preset',
      txId: tx.txId,
      status: cleared ? 'applied' : 'failed',
      detail: cleared
        ? `Reverted interrupted preset "${tx.presetName}" to verified prior states and cleared tx-preset journal.`
        : `Preset journal ${tx.txId} changed before cleanup.`,
    };
  }

  private journalTouchesProvider(res: JournalReadResult, provider: ProviderId): boolean {
    if (res.status !== 'valid') return true;
    const j = res.journal;
    if (j.kind === 'switch') return j.provider === provider;
    if (j.kind === 'preset') return j.steps.some((s) => s.provider === provider);
    if (j.affectedKeys.length === 0) return true;
    return j.affectedKeys.some((k) => k.provider === provider);
  }

  private async assertNoBlockingJournal(
    scopes: TxJournalScope[],
    opts: {
      allowValidPendingForce: boolean;
      allowedPresetTxId?: string;
      context: string;
      targetProvider?: ProviderId;
    },
  ): Promise<void> {
    for (const scope of scopes) {
      const res = await readValidatedTxJournal(this.home, scope);
      if (res.status === 'absent') continue;

      if (res.status === 'corrupt' || res.status === 'unreadable' || res.status === 'unsupported_version') {
        const detail =
          res.status === 'unsupported_version'
            ? `unsupported schemaVersion ${res.schemaVersion}`
            : redactSecrets(res.reason);
        throw new AccswError(
          'state_conflict',
          `${opts.context} blocked by ${res.status} ${scope} transaction journal (${detail}).`,
          {
            hint: `Inspect ${res.path} with "accsw doctor" before attempting recovery.`,
          },
        );
      }

      if (scope === 'preset' && opts.allowedPresetTxId && res.journal.txId === opts.allowedPresetTxId) {
        continue;
      }

      if (opts.targetProvider && !this.journalTouchesProvider(res, opts.targetProvider)) {
        continue;
      }

      if (scope === 'import' || scope === 'preset' || !opts.allowValidPendingForce) {
        const txLabel = scope === 'import' || scope === 'preset' ? scope : 'switch';
        throw new AccswError(
          'state_conflict',
          `Pending ${txLabel} transaction (${res.journal.phase}) exists for ${scope} (blocks ${opts.context}).`,
          {
            hint:
              scope === 'import' || scope === 'preset'
                ? 'Run "accsw doctor" and "accsw repair --dry-run" to inspect and recover pending transaction.'
                : 'Run "accsw doctor" and "accsw repair --dry-run" to reconcile, or pass --force to recover.',
          },
        );
      }
    }
  }

  public async resolveLiveIdentityReadOnly(
    provider: ProviderId,
    reg: RegistryData,
  ): Promise<LiveIdentityResolution> {
    const providerAccounts = reg.accounts.filter((a) => a.provider === provider);
    if (provider === 'antigravity') {
      try {
        const live = await readLiveAgyCredential(this.osSecurity);
        if (!live) return { status: 'missing' };
        return resolveAntigravityLiveIdentity(providerAccounts, live.parsed);
      } catch (err) {
        return {
          status: 'error',
          reason: redactSecrets(err instanceof Error ? err.message : String(err)),
        };
      }
    }

    if (provider === 'codex') {
      try {
        const authPath = getCodexAuthPath();
        const raw = await fsp.readFile(authPath, 'utf8');
        return resolveCodexLiveIdentity(providerAccounts, raw);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code === 'ENOENT') return { status: 'missing' };
        return {
          status: 'error',
          reason: redactSecrets(err instanceof Error ? err.message : String(err)),
        };
      }
    }

    if (provider === 'claude') {
      try {
        const live = await readLiveClaudeCredentials(this.osSecurity);
        if (!live?.raw) return { status: 'missing' };
        const globalCfg = await readClaudeGlobalConfig().catch(() => null);
        const oauthAccount = (globalCfg?.oauthAccount as
          | { accountUuid?: string; organizationUuid?: string }
          | undefined) ?? null;
        return await resolveClaudeLiveIdentity({
          accounts: providerAccounts,
          liveRaw: live.raw,
          oauthAccount,
          loadSecret: (accountId) => this.vault.loadSecret('claude', accountId),
        });
      } catch (err) {
        return {
          status: 'error',
          reason: redactSecrets(err instanceof Error ? err.message : String(err)),
        };
      }
    }

    return { status: 'missing' };
  }

  private async detectLiveAccountIdReadOnly(
    provider: ProviderId,
    reg: RegistryData,
  ): Promise<string | null> {
    const res = await this.resolveLiveIdentityReadOnly(provider, reg);
    if (res.status === 'matched' && res.assurance === 'verified') {
      return res.account.id;
    }
    return null;
  }
}

export async function readTextFileInput(filePath: string): Promise<string> {
  return fsp.readFile(filePath, 'utf8');
}
