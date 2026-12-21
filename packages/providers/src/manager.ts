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
  type AutoSwitchDecision,
  type CandidateUsage,
  AutoSwitchStateStore,
  EncryptedVault,
  type HttpTransport,
  type OsSecurityBackend,
  type ProviderId,
  ProxyAwareHttpClient,
  type QuotaDecisionSummary,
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
  getAccountSessionDir,
  getDesktopSnapshotsDir,
  getLocksDir,
  legacyVaultV1Filename,
  redactSecrets,
  selectManualSwitchTarget,
  summarizeQuotaDecision,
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
  type ClaudeSlotPayload,
  extractClaudeOAuthData,
  isFresherClaudeLogin,
  looksLikeClaudeApiKey,
  readClaudeGlobalConfig,
  readLiveClaudeCredentials,
  withClaudeOAuthFrom,
} from './claude/credentials.js';
import { ClaudeAdapter } from './claude/index.js';
import {
  codexAccountIdFromRecordKey,
  getCodexAuthPath,
  getCodexHome,
  hasDirectCodexWorkspaceLogin,
  isCodexBusinessPinnedToken,
  parseCodexAuthJson,
  retargetCodexAuthWorkspace,
} from './codex/auth.js';
import { fetchCodexPaidWorkspaces, fetchCodexWorkspaceSeatTier } from './codex/api.js';
import {
  coordinateCodexDaemon,
  getCodexSessionLockPath,
  isCodexAuthStrictlyNewer,
  readCodexSessionAuthFile,
  readCodexSessionManifest,
  reconcileCodexSessionBeforeLaunch,
  registerCodexSessionPidInDir,
  writeCodexSessionManifest,
} from './codex/daemon.js';
import { CodexAdapter } from './codex/index.js';
import type { CaptureOptions, ProviderAdapter, SwitchOptions } from './index-types.js';
import { evaluateCodexPriority } from './control-center-priority.js';
import {
  MutationCoordinator,
  type MutationGuard,
} from './coordinator.js';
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
  type SessionSyncTxJournal,
  type SwitchProviderTxJournal,
  type SwitchTxJournal,
  type TxJournalScope,
  clearTxJournalIfOwned,
  createTxJournalIfAbsent,
  getImportBeforeImageFilename,
  getImportBeforeImagePath,
  getSwitchTxJournalPath,
  readPendingTxJournal,
  readValidatedTxJournal,
  resolveImportBeforeImagePath,
  updateTxJournalIfOwned,
  writeTxJournal,
} from './tx-journal.js';

export {
  type ImportAffectedKey,
  type ImportTxJournal,
  type JournalReadResult,
  type PresetStepJournalEntry,
  type PresetStepStatus,
  type PresetTxJournal,
  type SessionSyncTxJournal,
  type SwitchProviderTxJournal,
  type SwitchTxJournal,
  type TxJournalScope,
  clearTxJournalIfOwned,
  createTxJournalIfAbsent,
  getImportBeforeImagePath,
  getSwitchTxJournalPath,
  readPendingTxJournal,
  readValidatedTxJournal,
  updateTxJournalIfOwned,
  writeTxJournal,
};

export interface AccountWithUsage {
  rowNumber: number;
  account: AccountRecord;
  active: boolean;
  usage: UsageSnapshot | null;
  quotaDecision?: QuotaDecisionSummary;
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
  manualGlobalAccountId?: string | null;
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
  kind:
    | 'migrate_vault_v1'
    | 'migrate_desktop_snapshot'
    | 'reconcile_tx'
    | 'reconcile_import'
    | 'reconcile_preset'
    | 'reconcile_session';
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
  intendedAccountRecord?: AccountRecord;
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

function accountsLogicallyEqual(a: AccountRecord, b: AccountRecord): boolean {
  return (
    a.id === b.id &&
    a.provider === b.provider &&
    a.slot === b.slot &&
    a.email === b.email &&
    (a.alias ?? undefined) === (b.alias ?? undefined) &&
    a.authMethod === b.authMethod &&
    JSON.stringify(a.externalIds ?? {}) === JSON.stringify(b.externalIds ?? {})
  );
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
  private readonly coordinator: MutationCoordinator;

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
    this.coordinator = new MutationCoordinator(this.home);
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
            quotaDecision: summarizeQuotaDecision(account, usage, reg.settings.autoswitch),
          };
        }),
      );

      providers[pid] = {
        provider: pid,
        displayName: this.getAdapter(pid).displayName,
        activeAccountId: activeId,
        manualGlobalAccountId: reg.providers[pid].manualGlobalAccountId ?? null,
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
      if (!sib.quarantined) {
        const previous = await this.vault.loadSecret('codex', sib.id);
        if (previous && hasDirectCodexWorkspaceLogin(parseCodexAuthJson(previous))) continue;
      }
      const retargeted = retargetCodexAuthWorkspace(sourcePayloadSerialized, targetAcctId);
      await this.vault.saveSecret('codex', sib.id, retargeted);
      await this.usageStore.invalidateCredential('codex', sib.id, sha256Hex(retargeted));
      updatedIds.push(sib.id);
    }

    if (draftToMutate) {
      for (const acc of draftToMutate.accounts) {
        if (acc.provider === 'codex' && updatedIds.includes(acc.id)) {
          if (parsed.accessTokenExpiresAt) acc.loginExpiresAt = parsed.accessTokenExpiresAt;
          acc.quarantined = false;
          delete acc.quarantineReason;
        }
      }
      return;
    }

    await this.registry.mutate((draft) => {
      for (const acc of draft.accounts) {
        if (acc.provider === 'codex' && updatedIds.includes(acc.id)) {
          if (parsed.accessTokenExpiresAt) acc.loginExpiresAt = parsed.accessTokenExpiresAt;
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
        const initialPayload = await this.vault.loadSecret(provider, acc.id).catch(() => null);
        const initialCredGen = initialPayload ? sha256Hex(initialPayload) : undefined;
        const lease = await this.usageStore.reserve(provider, acc.id, {
          force: opts?.force,
          ttlMs: offline ? 10_000 : undefined,
          credentialGeneration: initialCredGen,
        });
        if (!lease.granted) return;

        let payload = initialPayload ?? (await this.vault.loadSecret(provider, acc.id));
        if (!payload) {
          await this.usageStore.recordFailure(provider, acc.id, 'missing_vault_secret', {
            leaseId: lease.leaseId,
            generation: lease.generation,
            credentialGeneration: initialCredGen,
          });
          return;
        }
        let nextCredGen = initialCredGen;

        let borrowedFromSibling = false;
        if (provider === 'codex' && acc.quarantined && hasSiblingFallback) {
          const retargeted = await this.loadRetargetedCodexSiblingPayload(r, acc);
          if (retargeted) {
            payload = retargeted;
            nextCredGen = sha256Hex(retargeted);
            borrowedFromSibling = true;
          }
        }

        const isActive = r.providers[provider].activeAccountId === acc.id;
        if (!borrowedFromSibling && isActive && adapter.syncLivePayloadIfActive) {
          const synced = await adapter.syncLivePayloadIfActive(acc, payload).catch(() => null);
          if (synced) {
            payload = synced;
            nextCredGen = sha256Hex(synced);
            await this.coordinator.runExclusive(async () => {
              if (await this.isProviderFreeOfPendingTx(provider)) {
                await this.vault.saveSecret(provider, acc.id, synced);
                if (provider === 'codex') {
                  await this.propagateCodexTokenToSiblings(r, acc, synced).catch(() => {});
                }
              }
            }).catch(() => {});
          }
        }

        if (provider === 'claude' && !borrowedFromSibling) {
          // An isolated session may hold the only working copy; refreshing the vault one would spend a dead token
          const adopted = await this.claude.adoptFresherSessionLogin(acc, payload).catch(() => null);
          if (adopted) {
            payload = await this.keepNewestClaudeLogin(acc, adopted);
            nextCredGen = sha256Hex(payload);
          }
        }

        try {
          const usageOpts = {
            offline,
            claudeHeaderProbe: r.settings.claudeHeaderProbe,
            claudeFableProbe: r.settings.claudeFableProbe,
          };
          let res = await adapter.fetchUsage(acc, payload, usageOpts);
          if (provider === 'claude' && res.quarantined === 'invalid_grant' && !borrowedFromSibling) {
            // Claude Code may have spent the token first inside the isolated session; the login it wrote there works
            const recovered = await this.claude
              .adoptFresherSessionLogin(acc, payload, { waitForRefresh: true })
              .catch(() => null);
            if (recovered) {
              payload = await this.keepNewestClaudeLogin(acc, recovered);
              nextCredGen = sha256Hex(payload);
              res = await adapter.fetchUsage(acc, payload, usageOpts);
            }
          }
          const usedPayload = payload; // the retry above reassigns payload, so the closure needs a settled copy
          await this.coordinator.runExclusive(async () => {
            if (!(await this.isProviderFreeOfPendingTx(provider))) {
              return;
            }
            if (borrowedFromSibling) {
              await this.vault.saveSecret(provider, acc.id, usedPayload);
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
              nextCredGen = sha256Hex(res.updatedPayloadSerialized);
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
          });
          if (provider === 'claude') {
            // The isolated session may still hold the login this poll replaced, whose refresh token is now spent
            await this.claude
              .pushLoginToSession(acc, res.updatedPayloadSerialized ?? payload)
              .catch(() => false);
          }
          await this.usageStore.recordSuccess(provider, acc.id, res.snapshot, {
            leaseId: lease.leaseId,
            generation: lease.generation,
            credentialGeneration: initialCredGen,
            nextCredentialGeneration: nextCredGen,
            slowPoll: Boolean(acc.disabled || acc.quarantined),
          });
        } catch (err: unknown) {
          // Ignore stale failure if credential was replaced in the vault while this request was in flight.
          const latestPayload = await this.vault.loadSecret(provider, acc.id).catch(() => null);
          if (latestPayload && latestPayload !== payload) {
            await this.usageStore.invalidateCredential(provider, acc.id, sha256Hex(latestPayload));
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
                await this.usageStore.recordSuccess(provider, acc.id, retryRes.snapshot, {
                  leaseId: lease.leaseId,
                  generation: lease.generation,
                  credentialGeneration: initialCredGen,
                  nextCredentialGeneration: sha256Hex(retargeted),
                  slowPoll: Boolean(acc.disabled),
                });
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
            generation: lease.generation,
            credentialGeneration: initialCredGen,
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
    return await this.coordinator.runExclusive(async (guard) => {
      guard.assertActive();
      await this.assertNoBlockingJournal([provider, 'import', 'preset', 'session'], {
        allowValidPendingForce: false,
        context: `Capture (${provider})`,
        targetProvider: provider,
      });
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
    });
  }

  public async importCodexAuthRaw(
    raw: string,
    opts?: {
      workspaceAccount?: string;
      alias?: string;
      emailOverride?: string;
      activateLive?: boolean;
      restartDaemon?: boolean;
    },
  ): Promise<AccountRecord> {
    const saved = await this.coordinator.runExclusive(async (guard) => {
      guard.assertActive();
      await this.assertNoBlockingJournal(['codex', 'import', 'preset', 'session'], {
        allowValidPendingForce: false,
        context: 'Codex auth import',
        targetProvider: 'codex',
      });
      return await this.registry.mutate(async (reg) => {
        const slot = this.registry.nextSlot(reg, 'codex');
        const target = opts?.workspaceAccount === undefined ? undefined :
          reg.accounts.find((a) => a.provider === 'codex' && a.id === opts.workspaceAccount);
        if (opts?.workspaceAccount !== undefined) {
          const login = parseCodexAuthJson(raw);
          if (!target || target.authMethod !== 'chatgpt' ||
              !hasDirectCodexWorkspaceLogin(login) ||
              login.chatgptAccountId !== target.externalIds.chatgptAccountId ||
              login.chatgptUserId !== target.externalIds.chatgptUserId ||
              codexAccountIdFromRecordKey(login.recordKey!) !== target.id) {
            throw new AccswError('credential_error', 'Sign in to the selected Business workspace with the same user. No account was changed.');
          }
        }
        const captured = await this.codex.buildAccountFromAuthRaw(raw, {
          slot,
          alias: target ? undefined : opts?.alias,
          emailOverride: target ? undefined : opts?.emailOverride,
        });
        return this.commitCapturedCodexOrProvider(reg, 'codex', captured, !target);
      });
    });

    if (opts?.workspaceAccount !== undefined) {
      // Keep active processes undisturbed. An idle isolated home can use the new sign-in immediately.
      await reconcileCodexSessionBeforeLaunch({
        home: this.home, accountId: saved.id, authRaw: raw, expectedRecordKey: saved.externalIds.recordKey,
        resolveConflict: 'vault',
      });
    } else if (opts?.activateLive !== false) {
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
    return await this.coordinator.runExclusive(async (guard) => {
      guard.assertActive();
      await this.assertNoBlockingJournal(['antigravity', 'import', 'preset', 'session'], {
        allowValidPendingForce: false,
        context: 'Commit Antigravity account',
        targetProvider: 'antigravity',
      });
      return await this.registry.mutate(async (reg) => {
        const slot = this.registry.nextSlot(reg, 'antigravity');
        return this.commitCapturedCodexOrProvider(reg, 'antigravity', {
          account: { ...captured.account, slot },
          payloadSerialized: captured.payloadSerialized,
        });
      });
    });
  }

  private async commitCapturedCodexOrProvider(
    reg: RegistryData,
    provider: ProviderId,
    captured: { account: AccountRecord; payloadSerialized: string },
    activate = true,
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
    // A stale isolated home can be imported directly, bypassing sibling and live reconciliation.
    if (provider === 'codex' && captured.account.authMethod === 'chatgpt' &&
        !hasDirectCodexWorkspaceLogin(parseCodexAuthJson(captured.payloadSerialized)) &&
        reg.accounts.some((a) => a.provider === provider && a.id === captured.account.id && !a.quarantined)) {
      const existing = await this.vault.loadSecret(provider, captured.account.id);
      if (existing && hasDirectCodexWorkspaceLogin(parseCodexAuthJson(existing))) {
        throw new AccswError('credential_error', 'This import would replace a direct workspace sign-in with a personal login. Sign in to the workspace instead.');
      }
    }
    captured.account.quarantined = false;
    delete captured.account.quarantineReason;

    const saved = this.registry.upsertAccount(reg, captured.account);
    if (activate && (!reg.providers[provider].manualGlobalAccountId || reg.providers[provider].manualGlobalAccountId === saved.id)) {
      this.registry.setActiveAccount(reg, provider, saved.id);
    }
    await this.vault.saveSecret(provider, saved.id, captured.payloadSerialized);
    await this.usageStore.invalidateCredential(
      provider,
      saved.id,
      sha256Hex(captured.payloadSerialized),
    );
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
    return await this.coordinator.runExclusive(async (guard) => {
      guard.assertActive();
      await this.assertNoBlockingJournal(['claude', 'import', 'preset', 'session'], {
        allowValidPendingForce: false,
        context: 'Add Claude token',
        targetProvider: 'claude',
      });
      return await this.registry.mutate(async (reg) => {
        const slot = this.registry.nextSlot(reg, 'claude');
        const built = await this.claude.buildAccountFromToken(rawToken, {
          slot,
          email: opts?.email,
          alias: opts?.alias,
        });
        const saved = this.registry.upsertAccount(reg, built.account);
        await this.vault.saveSecret('claude', saved.id, built.payloadSerialized);
        await this.usageStore.invalidateCredential(
          'claude',
          saved.id,
          sha256Hex(built.payloadSerialized),
        );
        return saved;
      });
    });
  }

  public async unpinGlobal(provider: ProviderId, expectedId: string): Promise<void> {
    await this.coordinator.runExclusive(() => this.registry.mutate(reg => {
      const state = reg.providers[provider];
      if (state.manualGlobalAccountId && state.manualGlobalAccountId !== expectedId) {
        throw new AccswError('usage', 'A different account holds the Global pin');
      }
      delete state.manualGlobalAccountId;
    }));
  }

  private selectionCandidates(reg: RegistryData, provider: ProviderId): Promise<CandidateUsage[]> {
    return Promise.all(this.registry.listAccounts(reg, provider).map(async account => ({
      account, usage: await this.usageStore.getCached(provider, account.id),
    })));
  }

  private async ownerDecision(
    reg: RegistryData, provider: ProviderId, candidates: CandidateUsage[],
  ): Promise<AutoSwitchDecision | null> {
    if (reg.providers[provider].manualGlobalAccountId) {
      return { action: 'no-switch', reason: 'manual_global_pin' };
    }
    return provider === 'codex'
      ? evaluateCodexPriority(reg.settings.codexPriorityFile, candidates, reg.providers.codex.activeAccountId)
      : null;
  }

  public async shouldEvaluateAutoSelection(reg: RegistryData, provider: ProviderId): Promise<boolean> {
    const count = reg.accounts.filter(account => account.provider === provider).length;
    if (count !== 1 || provider !== 'codex' || !reg.settings.codexPriorityFile) return count >= 2;
    // An enabled owner policy can select the sole account even before Global is initialized.
    return (await this.ownerDecision(reg, provider, [])) !== null;
  }

  public async switchAccount(
    provider: ProviderId,
    query?: string,
    opts?: SwitchOptions & { strategy?: SwitchStrategy },
  ): Promise<SwitchResult> {
    return this.coordinator.runExclusive((guard) =>
      this.switchAccountWithGuard(guard, provider, query, opts),
    );
  }

  private async switchAccountWithGuard(
    guard: MutationGuard,
    provider: ProviderId,
    query?: string,
    opts?: SwitchOptions & { strategy?: SwitchStrategy },
  ): Promise<SwitchResult> {
    guard.assertActive();
    return withFileLock(path.join(getLocksDir(this.home), `switch-${provider}.lock`), async () => {
      await this.assertNoBlockingJournal([provider], {
        allowValidPendingForce: Boolean(opts?.force),
        context: `Switch (${provider})`,
        targetProvider: provider,
      });
      await this.assertNoBlockingJournal(['import', 'preset', 'session'], {
        allowValidPendingForce: false,
        allowedPresetTxId: guard.allowedPresetTxId,
        context: `Switch (${provider})`,
        targetProvider: provider,
      });

      const reg = await this.registry.load();
      const activeId = reg.providers[provider].activeAccountId;
      const pinned = reg.providers[provider].manualGlobalAccountId;
      if (opts?.pinGlobal && !query) throw new AccswError('usage', 'Select an account to pin');
      if (opts?.pinGlobal && opts.automatic) throw new AccswError('usage', 'An automatic switch cannot create a manual pin');

      let target: AccountRecord;
      if (query) {
        target = this.registry.resolveAccount(reg, provider, query);
        if (opts?.automatic && provider === 'codex' && reg.settings.codexPriorityFile && !pinned) {
          const policy = await this.ownerDecision(reg, provider, await this.selectionCandidates(reg, provider));
          if (policy && target.id !== (policy.target?.id ?? activeId)) {
            throw new AccswError('state_conflict', 'The priority policy no longer permits this automatic target');
          }
        }
      } else {
        const candidates = await this.selectionCandidates(reg, provider);
        const decision = await this.ownerDecision(reg, provider, candidates);
        const picked = decision ? null : selectManualSwitchTarget(
          candidates,
          activeId,
          opts?.strategy ?? 'next-available',
          reg.settings.autoswitch,
        );
        const selected = decision?.target ?? picked?.account;
        if (decision && !selected && activeId) {
          return { provider, switched: false, fromAccountId: activeId, toAccountId: activeId,
            toLabel: accountDisplayLabel(this.registry.resolveAccount(reg, provider, activeId)),
            impact: 'hot', reason: decision.reason, warnings: [] };
        }
        if (!selected) {
          throw new AccswError(
            'account_not_found',
            `No eligible ${provider} account available to switch to`,
          );
        }
        target = selected;
      }

      if (pinned && pinned !== target.id) throw new AccswError('usage', 'Release the manual Global pin before switching');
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
          if (opts?.pinGlobal && !pinned) {
            await this.registry.mutate(draft => { draft.providers[provider].manualGlobalAccountId = target.id; });
          }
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
      if (provider === 'claude') {
        // A login the target's isolated session refreshed is the only working copy; the live store must get that one
        const adopted = await this.claude.adoptFresherSessionLogin(target, payload).catch(() => null);
        if (adopted) {
          payload = adopted;
          await this.vault.saveSecret('claude', target.id, adopted);
          await this.usageStore.invalidateCredential('claude', target.id, sha256Hex(adopted));
        }
      }
      if (provider === 'codex' && target.quarantined) {
        const healed = await this.loadRetargetedCodexSiblingPayload(reg, target);
        if (healed) {
          payload = healed;
          await this.vault.saveSecret('codex', target.id, healed);
          await this.usageStore.invalidateCredential('codex', target.id, sha256Hex(healed));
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
          if (provider === 'codex' && !hasDirectCodexWorkspaceLogin(parseCodexAuthJson(liveSerialized))) {
            const previous = await this.vault.loadSecret(provider, activeId);
            if (previous && hasDirectCodexWorkspaceLogin(parseCodexAuthJson(previous))) return;
          }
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

      if (opts?.force) {
        const superseded = await readValidatedTxJournal(this.home, provider);
        if (superseded.status === 'valid') {
          await clearTxJournalIfOwned(this.home, provider, superseded.journal.txId);
        }
      }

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
      await createTxJournalIfAbsent(this.home, txJournal);

      let enteredApplying = false;
      const markApplying = async () => {
        if (enteredApplying) return;
        enteredApplying = true;
        txJournal.phase = 'applying';
        await updateTxJournalIfOwned(this.home, provider, txJournal.txId, txJournal);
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
          await updateTxJournalIfOwned(this.home, provider, txJournal.txId, txJournal).catch(() => {});
        } else {
          await clearTxJournalIfOwned(this.home, provider, txJournal.txId).catch(() => {});
        }
        throw err;
      }

      if (!result.switched) {
        if (provider === 'antigravity' && enteredApplying) {
          txJournal.phase = 'needs_recovery';
          txJournal.error = `Adapter returned switched=false (${result.reason ?? 'unknown'}) after live mutation started`;
          await updateTxJournalIfOwned(this.home, provider, txJournal.txId, txJournal).catch(() => {});
          throw new AccswError(
            'state_conflict',
            `Switch aborted cleanly-check failed after mutation started (${result.reason ?? 'unknown'}).`,
          );
        }
        await clearTxJournalIfOwned(this.home, provider, txJournal.txId).catch(() => {});
        return result;
      }

      txJournal.phase = 'committing';
      await updateTxJournalIfOwned(this.home, provider, txJournal.txId, txJournal);

      try {
        if (repairedDriftReason) {
          if (opts?.pinGlobal && !pinned) {
            await this.registry.mutate(draft => { draft.providers[provider].manualGlobalAccountId = target.id; });
          }
          result.reason = repairedDriftReason;
          result.warnings.unshift(
            `Live Antigravity credential had drifted (${repairedDriftReason}); re-synced ${accountDisplayLabel(target)} from vault.`,
          );
        } else {
          await this.registry.mutate((draft) => {
            this.registry.setActiveAccount(draft, provider, target.id);
            if (opts?.pinGlobal) draft.providers[provider].manualGlobalAccountId = target.id;
          });
        }
      } catch (err) {
        txJournal.phase = 'needs_recovery';
        txJournal.error = redactSecrets(err instanceof Error ? err.message : String(err));
        await updateTxJournalIfOwned(this.home, provider, txJournal.txId, txJournal).catch(() => {});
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
    const initial = await this.registry.load();
    await this.refreshProviderUsage(provider, initial, { offline: initial.settings.offlineMode });
    return this.coordinator.runExclusive(() => this.rotateFromCachedUsage(provider, opts));
  }

  private async rotateFromCachedUsage(provider: ProviderId, opts?: SwitchOptions & { strategy?: SwitchStrategy }): Promise<SwitchResult> {
    const reg = await this.registry.load();
    const activeId = reg.providers[provider].activeAccountId;
    const candidates = await this.selectionCandidates(reg, provider);
    const active = candidates.find((c) => c.account.id === activeId);
    const decision = await this.ownerDecision(reg, provider, candidates);
    if (decision) {
      if (decision.target) return this.switchAccount(provider, decision.target.id, { ...opts, automatic: true });
      if (!active) throw new AccswError('account_not_found', decision.reason);
      return { provider, switched: false, fromAccountId: activeId, toAccountId: active.account.id,
        toLabel: accountDisplayLabel(active.account), impact: 'hot' as const, reason: decision.reason, warnings: [] };
    }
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
    return this.switchAccount(provider, picked.account.id, { ...opts, automatic: true });
  }

  public async runAutoSwitchTick(opts?: {
    provider?: ProviderId;
    dryRun?: boolean;
  }): Promise<AutoSwitchEvent[]> {
    const reg = await this.registry.load();
    const targetProviders = opts?.provider ? [opts.provider] : ALL_PROVIDERS;
    const events: AutoSwitchEvent[] = [];

    const computeBlockingReason = async (pid: ProviderId): Promise<string | null> => {
      const [providerTx, importTx, presetTx, sessionTx] = await Promise.all([
        readValidatedTxJournal(this.home, pid),
        readValidatedTxJournal(this.home, 'import'),
        readValidatedTxJournal(this.home, 'preset'),
        readValidatedTxJournal(this.home, 'session'),
      ]);
      return providerTx.status !== 'absent'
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
            : sessionTx.status !== 'absent' && this.journalTouchesProvider(sessionTx, pid)
              ? sessionTx.status === 'valid'
                ? 'pending_session_recovery'
                : `session_journal_${sessionTx.status}`
              : null;
    };

    for (const pid of targetProviders) {
      const blockedReason = await computeBlockingReason(pid);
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

      if (!(await this.shouldEvaluateAutoSelection(reg, pid))) continue;

      await this.refreshProviderUsage(pid, reg, { offline: reg.settings.offlineMode });

      if (opts?.dryRun) {
        const latestReg = await this.registry.load();
        const autoState = await this.autoState.load();
        const activeId = latestReg.providers[pid].activeAccountId;
        const candidates = await this.selectionCandidates(latestReg, pid);
        const decision = await this.ownerDecision(latestReg, pid, candidates) ?? evaluateAutoSwitch(
          pid,
          candidates,
          activeId,
          latestReg.settings.autoswitch,
          autoState.providers[pid],
        );
        if (decision.action === 'switch' && decision.target) {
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
        continue;
      }

      const event = await this.coordinator.runExclusive(
        async (guard): Promise<AutoSwitchEvent> => {
          guard.assertActive();
          const freshBlocked = await computeBlockingReason(pid);
          if (freshBlocked) {
            return {
              schemaVersion: 1,
              provider: pid,
              event: 'no-switch',
              ts: new Date().toISOString(),
              reason: freshBlocked,
            };
          }

          const latestReg = await this.registry.load();
          const autoState = await this.autoState.load();
          const activeId = latestReg.providers[pid].activeAccountId;
          const candidates = await this.selectionCandidates(latestReg, pid);
          const decision = await this.ownerDecision(latestReg, pid, candidates) ?? evaluateAutoSwitch(
            pid,
            candidates,
            activeId,
            latestReg.settings.autoswitch,
            autoState.providers[pid],
          );

          if (decision.action === 'switch' && decision.target) {
            const switchRes = await this.switchAccount(pid, decision.target.id, {
              restartDaemon: true,
              automatic: true,
            });
            if (switchRes.switched) {
              return {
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
              };
            }
            return {
              schemaVersion: 1,
              provider: pid,
              event: 'no-switch',
              ts: new Date().toISOString(),
              fromAccountId: activeId,
              toAccountId: decision.target.id,
              reason: switchRes.reason ?? 'switch_deferred',
            };
          }
          if (decision.action === 'all-exhausted') {
            return {
              schemaVersion: 1,
              provider: pid,
              event: 'all-exhausted',
              ts: new Date().toISOString(),
              reason: decision.reason,
            };
          }
          return {
            schemaVersion: 1,
            provider: pid,
            event: 'no-switch',
            ts: new Date().toISOString(),
            reason: decision.reason,
          };
        },
        { timeoutMs: 5_000 },
      );

      events.push(event);
    }

    return events;
  }

  public async applyPreset(
    name: string,
    opts?: SwitchOptions & {
      onBeforeLock?: () => Promise<void> | void;
      onStepComplete?: (info: {
        presetTxId: string;
        stepIndex: number;
        provider: ProviderId;
        outcome: PresetStepStatus;
      }) => Promise<void> | void;
    },
  ): Promise<SwitchResult[]> {
    await opts?.onBeforeLock?.();
    return await this.coordinator.runExclusive(async (guard) => {
      guard.assertActive();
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
        await this.assertNoBlockingJournal([pid, 'session'], {
          allowValidPendingForce: Boolean(opts?.force),
          context: `Preset "${preset.name}" (${pid})`,
          targetProvider: pid,
        });
        const targetAcc = this.registry.resolveAccount(reg, pid, query);
        const pin = reg.providers[pid].manualGlobalAccountId;
        if (pin && pin !== targetAcc.id) throw new AccswError('usage', 'Release the manual Global pin before applying this preset');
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
      await createTxJournalIfAbsent(this.home, presetTx);

      const childGuard = guard.withPresetTx(presetTx.txId);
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
        await updateTxJournalIfOwned(this.home, 'preset', presetTx.txId, presetTx).catch(() => {});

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

          // Guard against overwriting an unrelated concurrent/external credential update
          const currentReg = await this.registry.load();
          const currentLive = await this.resolveLiveIdentityReadOnly(prev.provider, currentReg);
          const safeToRollback =
            currentLive.status === 'matched' &&
            currentLive.assurance === 'verified' &&
            (currentLive.account.id === prev.targetId || currentLive.account.id === prev.priorAccountId);
          if (!safeToRollback) {
            allVerified = false;
            const liveDesc =
              currentLive.status === 'matched'
                ? `${currentLive.account.id} (${currentLive.assurance})`
                : currentLive.status;
            stepEntry.status = 'needs_recovery';
            stepEntry.detail = `External or unverified live credential state detected (${liveDesc}); skipped rollback overwrite`;
            rollbackNotes.push(`${prev.provider}: needs_recovery (external credential change)`);
            continue;
          }

          try {
            const rbRes = await this.switchAccountWithGuard(
              childGuard,
              prev.provider,
              prev.priorAccountId,
              {
                ...opts,
                force: true,
              },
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
          await updateTxJournalIfOwned(this.home, 'preset', presetTx.txId, presetTx).catch(() => {});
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
        guard.assertActive();
        const step = plan[i]!;
        const stepEntry = presetTx.steps[i]!;
        let res: SwitchResult;
        try {
          res = await this.switchAccountWithGuard(childGuard, step.provider, step.target.id, opts);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          stepEntry.status = 'failed';
          stepEntry.detail = redactSecrets(msg);
          await updateTxJournalIfOwned(this.home, 'preset', presetTx.txId, presetTx).catch(() => {});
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
            await updateTxJournalIfOwned(this.home, 'preset', presetTx.txId, presetTx);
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
          await updateTxJournalIfOwned(this.home, 'preset', presetTx.txId, presetTx);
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
          await updateTxJournalIfOwned(this.home, 'preset', presetTx.txId, presetTx);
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
        await updateTxJournalIfOwned(this.home, 'preset', presetTx.txId, presetTx);
        await opts?.onStepComplete?.({
          presetTxId: presetTx.txId,
          stepIndex: i,
          provider: step.provider,
          outcome: 'applied_verified',
        });
      }

      await clearTxJournalIfOwned(this.home, 'preset', presetTx.txId).catch(() => {});
      return results;
    });
  }

  public async removeAccounts(
    provider: ProviderId,
    queries: string[],
    opts?: { all?: boolean },
  ): Promise<AccountRecord[]> {
    return await this.coordinator.runExclusive(async (guard) => {
      guard.assertActive();
      await this.assertNoBlockingJournal([provider, 'import', 'preset', 'session'], {
        allowValidPendingForce: false,
        context: `Remove accounts (${provider})`,
        targetProvider: provider,
      });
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
        if (state.manualGlobalAccountId && removedIds.has(state.manualGlobalAccountId)) {
          delete state.manualGlobalAccountId;
        }
        if (state.activeAccountId && removedIds.has(state.activeAccountId)) {
          state.activeAccountId = undefined;
        }
        if (state.previousAccountId && removedIds.has(state.previousAccountId)) {
          state.previousAccountId = undefined;
        }

        return unique;
      });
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
    onBeforeCleanup?: (info: { txId: string; step: 'before_image' | 'journal' }) => Promise<void> | void;
  }): Promise<{ imported: number; skipped: number; warnings?: string[] }> {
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

    if (planned.length === 0) return { imported: 0, skipped: 0 };
    return await this.coordinator.runExclusive((guard) =>
      this.commitImportPlanWithGuard(guard, planned, opts),
    );
  }

  private async commitImportPlanWithGuard(
    guard: MutationGuard,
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
      onBeforeCleanup?: (info: { txId: string; step: 'before_image' | 'journal' }) => Promise<void> | void;
    },
  ): Promise<{ imported: number; skipped: number; warnings?: string[] }> {
    guard.assertActive();
    if (planned.length === 0) return { imported: 0, skipped: 0 };

    const involvedProviders = [...new Set(planned.map((p) => p.account.provider))];
    await this.assertNoBlockingJournal(['import', ...involvedProviders, 'preset', 'session'], {
      allowValidPendingForce: false,
      context: 'Import',
    });

    const reg = await this.registry.load();
    let skipped = 0;

    // Simulate deterministic slot allocation across the batch so intendedAccountRecord matches post-commit state.
    const usedSlotsByProvider = new Map<ProviderId, Set<number>>();
    for (const pid of ALL_PROVIDERS) {
      usedSlotsByProvider.set(
        pid,
        new Set(reg.accounts.filter((a) => a.provider === pid).map((a) => a.slot)),
      );
    }

    const ops: Array<{
      intendedAccount: AccountRecord;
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
      // Strict: loadSecret returns null ONLY on ENOENT; EACCES / EIO / corrupt decrypt aborts immediately.
      const priorSecret = await this.vault.loadSecret(item.account.provider, item.account.id);

      let targetSlot: number;
      if (existing) {
        targetSlot = item.preserveSlotOnUpdate ? existing.slot : item.account.slot;
      } else {
        const used = usedSlotsByProvider.get(item.account.provider)!;
        targetSlot = 1;
        while (used.has(targetSlot)) targetSlot += 1;
        used.add(targetSlot);
      }

      ops.push({
        intendedAccount: { ...item.account, slot: targetSlot },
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
        provider: op.intendedAccount.provider,
        accountId: op.intendedAccount.id,
        priorAccountRecord: op.priorAccountRecord,
        priorSecret: op.priorSecret,
        intendedAccountId: op.intendedAccount.id,
        intendedAccountRecord: op.intendedAccount,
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
        provider: op.intendedAccount.provider,
        accountId: op.intendedAccount.id,
        hadPrior: op.priorSecret !== null,
      })),
    };
    await createTxJournalIfAbsent(this.home, journal);
    await opts.onCheckpoint?.('prepared', { txId });

    // Track attempted writes BEFORE saveSecret so failed saves or readback errors never drop a modified entry from rollback.
    let attemptedCount = 0;
    let imported = 0;
    let committedVerified = false;

    try {
      journal.phase = 'writing_vault';
      await updateTxJournalIfOwned(this.home, 'import', txId, journal);

      for (let i = 0; i < ops.length; i += 1) {
        guard.assertActive();
        const op = ops[i]!;
        attemptedCount = i + 1;
        await this.vault.saveSecret(op.intendedAccount.provider, op.intendedAccount.id, op.secret);
        const readback = await this.vault.loadSecret(
          op.intendedAccount.provider,
          op.intendedAccount.id,
        );
        if (readback === null || sha256Hex(readback) !== sha256Hex(op.secret)) {
          throw new AccswError(
            'credential_write_failed',
            `Vault readback verification failed for ${op.intendedAccount.provider}:${op.intendedAccount.id}`,
          );
        }
        await opts.onCheckpoint?.('after_vault_write', {
          txId,
          index: i,
          provider: op.intendedAccount.provider,
          accountId: op.intendedAccount.id,
        });
      }

      journal.phase = 'committing_registry';
      await updateTxJournalIfOwned(this.home, 'import', txId, journal);
      await opts.onCheckpoint?.('before_registry_commit', { txId });

      guard.assertActive();
      await this.registry.mutate((draft) => {
        for (const op of ops) {
          const existingDraft = draft.accounts.find(
            (a) => a.provider === op.intendedAccount.provider && a.id === op.intendedAccount.id,
          );
          const slot = existingDraft
            ? op.preserveSlotOnUpdate
              ? existingDraft.slot
              : op.intendedAccount.slot
            : op.intendedAccount.slot;
          this.registry.upsertAccount(draft, { ...op.intendedAccount, slot });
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

      // Persist terminal verified decision BEFORE exiting rollback block so cleanup failures never reverse committed data.
      journal.phase = 'committed_verified';
      await updateTxJournalIfOwned(this.home, 'import', txId, journal);
      committedVerified = true;
      for (const entry of beforePayload.entries) {
        await this.usageStore
          .invalidateCredential(entry.provider, entry.accountId, entry.intendedSecretHash)
          .catch(() => {});
      }
    } catch (err) {
      if (committedVerified) {
        throw err;
      }
      const rollbackScopeCount = Math.max(attemptedCount, 0);
      const rbRes = await this.rollbackImportFromBeforeImage(
        journal,
        beforePayload,
        rollbackScopeCount,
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
      await updateTxJournalIfOwned(this.home, 'import', txId, journal).catch(async () => {
        await writeTxJournal(this.home, journal).catch(() => {});
      });
      throw new AccswError(
        'credential_write_failed',
        `Import failed and vault rollback was incomplete (${rbRes.failures.join('; ')}); cause: ${redactSecrets(err instanceof Error ? err.message : String(err))}`,
        { cause: err },
      );
    }

    // Cleanup boundary: already committed & verified; cleanup errors retain journal/before-image with warning instead of rolling back.
    const cleanupWarnings: string[] = [];
    try {
      await opts.onBeforeCleanup?.({ txId, step: 'before_image' });
      await fsp.unlink(beforeImagePath).catch((err: NodeJS.ErrnoException) => {
        if (err?.code !== 'ENOENT') throw err;
      });
    } catch (clErr) {
      cleanupWarnings.push(
        `Import committed and verified, but removing before-image failed (${redactSecrets(clErr instanceof Error ? clErr.message : String(clErr))}). Run "accsw repair --apply" to finish cleanup.`,
      );
    }

    try {
      await opts.onBeforeCleanup?.({ txId, step: 'journal' });
      const cleared = await clearTxJournalIfOwned(this.home, 'import', txId);
      if (!cleared) {
        cleanupWarnings.push(
          `Import committed and verified, but journal ${txId} ownership check returned false during cleanup; run "accsw repair --apply" to finish cleanup.`,
        );
      }
    } catch (clErr) {
      cleanupWarnings.push(
        `Import committed and verified, but clearing journal failed (${redactSecrets(clErr instanceof Error ? clErr.message : String(clErr))}). Run "accsw repair --apply" to finish cleanup.`,
      );
    }

    return {
      imported,
      skipped,
      ...(cleanupWarnings.length > 0 ? { warnings: cleanupWarnings } : {}),
    };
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
      if (entry.intendedAccountRecord && !accountsLogicallyEqual(found, entry.intendedAccountRecord)) {
        return false;
      }
      let secret: string | null;
      try {
        secret = await this.vault.loadSecret(entry.provider, entry.accountId);
      } catch {
        return false;
      }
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
    await updateTxJournalIfOwned(this.home, 'import', journal.txId, journal).catch(() => {});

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

      const postReg = await this.registry.load();
      for (const entry of subset) {
        const found = postReg.accounts.find(
          (a) => a.provider === entry.provider && a.id === entry.accountId,
        );
        if (entry.priorAccountRecord) {
          if (!found || !accountsLogicallyEqual(found, entry.priorAccountRecord)) {
            failures.push(`registry (${entry.provider}:${entry.accountId} metadata restore mismatch)`);
          }
        } else if (found) {
          failures.push(`registry (${entry.provider}:${entry.accountId} still present after rollback)`);
        }
      }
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
    if (dryRun) {
      return runLegacyMigration({
        source,
        dryRun: true,
        registryStore: this.registry,
        vault: this.vault,
      });
    }
    return await this.coordinator.runExclusive(async (guard) => {
      guard.assertActive();
      await this.assertNoBlockingJournal([...ALL_PROVIDERS, 'import', 'preset', 'session'], {
        allowValidPendingForce: false,
        context: 'Legacy migration',
      });
      return runLegacyMigration({
        source,
        dryRun: false,
        registryStore: this.registry,
        vault: this.vault,
      });
    });
  }

  public async launchSession(
    provider: ProviderId,
    accountQuery: string | undefined,
    args: string[],
    opts?: {
      cwd?: string;
      shareHistory?: boolean;
      strictIsolation?: boolean;
      resolveConflict?: 'session' | 'vault';
      executable?: string;
      onBeforeAdoptCoordinator?: () => Promise<void> | void;
      onBeforeVaultAdopt?: () => Promise<void> | void;
      onBeforeManifestUpdate?: () => Promise<void> | void;
    },
  ): Promise<number> {
    await this.assertNoBlockingJournal([provider, 'import', 'preset', 'session'], {
      allowValidPendingForce: false,
      context: `Session launch (${provider})`,
      targetProvider: provider,
    });

    const reg = await this.registry.load();
    let targetId = accountQuery;
    if (!targetId) {
      const mapped = this.registry.resolveDirMapping(reg, provider, opts?.cwd ?? process.cwd());
      targetId = mapped?.accountId ?? reg.providers[provider].activeAccountId;
    }
    if (!targetId) {
      throw new AccswError('account_not_found', `No account or dir mapping found for ${provider}`);
    }
    const acc = this.registry.resolveAccount(reg, provider, targetId);
    const payload = await this.vault.loadSecret(provider, acc.id);
    if (!payload) {
      throw new AccswError('credential_not_found', `Missing secret for ${acc.email}`);
    }
    const isDefaultActive = reg.providers[provider].activeAccountId === acc.id;

    if (provider === 'claude') {
      return await this.claude.launchSession(acc, payload, args, {
        isDefaultActive,
        shareHistory: opts?.shareHistory ?? reg.settings.claudeShareHistory,
        strictIsolation: Boolean(opts?.strictIsolation),
        executable: opts?.executable,
        adoptSessionLogin: async (sessionLogin) => {
          await this.saveFresherClaudeLogin(acc, sessionLogin, true);
        },
      });
    }

    if (provider === 'codex') {
      return await this.codex.launchSession(acc, payload, args, {
        executable: opts?.executable,
        resolveConflict: opts?.resolveConflict,
        adoptSessionToVault: async (req) => {
          await opts?.onBeforeAdoptCoordinator?.();
          await this.coordinator.runExclusive(async (guard) => {
            await withFileLock(getCodexSessionLockPath(this.home, acc.id), async () => {
              guard.assertActive();
              await this.assertNoBlockingJournal(['codex', 'import', 'preset', 'session'], {
                allowValidPendingForce: false,
                context: 'Codex session credential sync',
                targetProvider: 'codex',
              });

              const latestReg = await this.registry.load();
              const currentAcc = latestReg.accounts.find(
                (a) => a.provider === 'codex' && a.id === acc.id,
              );
              if (!currentAcc) {
                throw new AccswError(
                  'state_conflict',
                  `Codex account ${acc.id} was removed before session credential sync; kept session copy untouched.`,
                );
              }
              if (
                (req.expectedRecordKey &&
                  currentAcc.externalIds.recordKey !== req.expectedRecordKey) ||
                (req.expectedAccountId &&
                  currentAcc.externalIds.chatgptAccountId !== req.expectedAccountId)
              ) {
                throw new AccswError(
                  'state_conflict',
                  `Codex account ${acc.id} workspace/identity changed before session sync; kept both copies untouched.`,
                );
              }

              const currentVaultRaw = await this.vault.loadSecret('codex', acc.id);
              if (!currentVaultRaw) {
                throw new AccswError(
                  'state_conflict',
                  `Vault credential for ${acc.id} is missing during session sync; kept session copy untouched.`,
                );
              }
              const currentVaultFp = sha256Hex(currentVaultRaw);

              const sessionAuthPath = path.join(req.sessionHome, 'auth.json');
              const latestSessionRead = await readCodexSessionAuthFile(sessionAuthPath);
              if (latestSessionRead.status === 'error') {
                throw new AccswError(
                  'credential_error',
                  `Failed to re-read isolated Codex session auth.json (${latestSessionRead.code ?? 'IO_ERROR'}) during session adopt: ${latestSessionRead.message}`,
                  { cause: latestSessionRead.cause },
                );
              }
              if (
                latestSessionRead.status === 'missing' ||
                sha256Hex(latestSessionRead.raw) !== req.sessionFingerprint
              ) {
                throw new AccswError(
                  'state_conflict',
                  `Isolated Codex session auth.json for ${acc.id} changed before commit; aborted vault adopt.`,
                );
              }

              const sessionParsed = parseCodexAuthJson(req.sessionAuthRaw);
              const targetRecordKey = currentAcc.externalIds.recordKey;
              const sessionMatchesCurrentAcc =
                !targetRecordKey ||
                sessionParsed.authMode === 'apikey' ||
                sessionParsed.recordKey === targetRecordKey;
              if (!sessionMatchesCurrentAcc) {
                throw new AccswError(
                  'state_conflict',
                  `Codex session credential identity does not match current account ${acc.id}; kept both copies untouched.`,
                );
              }

              const writeManifestAndPid = async () => {
                await writeCodexSessionManifest(req.sessionHome, {
                  schemaVersion: 1,
                  provider: 'codex',
                  accountId: acc.id,
                  ...(currentAcc.externalIds.recordKey
                    ? { recordKey: currentAcc.externalIds.recordKey }
                    : {}),
                  ...(sessionParsed.chatgptUserId
                    ? { chatgptUserId: sessionParsed.chatgptUserId }
                    : currentAcc.externalIds.chatgptUserId
                      ? { chatgptUserId: currentAcc.externalIds.chatgptUserId }
                      : {}),
                  ...(sessionParsed.chatgptAccountId
                    ? { chatgptAccountId: sessionParsed.chatgptAccountId }
                    : currentAcc.externalIds.chatgptAccountId
                      ? { chatgptAccountId: currentAcc.externalIds.chatgptAccountId }
                      : {}),
                  lastSyncedFingerprint: req.sessionFingerprint,
                  ...(req.sessionExpMs !== undefined && Number.isFinite(req.sessionExpMs)
                    ? { lastSyncedAccessExpMs: req.sessionExpMs }
                    : {}),
                  updatedAt: new Date().toISOString(),
                });
                if (req.registerOwnerPid !== undefined) {
                  await registerCodexSessionPidInDir(req.sessionHome, req.registerOwnerPid);
                }
              };

              if (currentVaultFp === req.sessionFingerprint) {
                // Concurrent operation already wrote the exact target credential; sync idempotently without rewriting vault.
                await writeManifestAndPid();
                return;
              }

              if (currentVaultFp !== req.expectedVaultFingerprint) {
                throw new AccswError(
                  'state_conflict',
                  `Vault credential for ${acc.id} was updated concurrently before session sync commit; preserved vault and session copies untouched.`,
                  {
                    hint: 'Re-run launch/reconcile to evaluate against the updated vault credential.',
                  },
                );
              }

              const sessionTx: SessionSyncTxJournal = {
                schemaVersion: 1,
                txId: crypto.randomUUID(),
                kind: 'session_sync',
                provider: 'session',
                targetProvider: 'codex',
                accountId: acc.id,
                sessionDir: req.sessionHome,
                targetFingerprint: req.sessionFingerprint,
                expectedVaultFingerprint: currentVaultFp,
                ...(currentAcc.externalIds.recordKey
                  ? { expectedRecordKey: currentAcc.externalIds.recordKey }
                  : {}),
                phase: 'syncing_vault',
                startedAt: new Date().toISOString(),
              };
              await createTxJournalIfAbsent(this.home, sessionTx);

              try {
                await opts?.onBeforeVaultAdopt?.();
                await this.vault.saveSecret('codex', acc.id, req.sessionAuthRaw);
                const readback = await this.vault.loadSecret('codex', acc.id);
                if (!readback || sha256Hex(readback) !== req.sessionFingerprint) {
                  throw new AccswError(
                    'credential_write_failed',
                    `Vault readback verification failed during Codex session sync for ${acc.id}`,
                  );
                }

                sessionTx.phase = 'updating_manifest';
                await updateTxJournalIfOwned(this.home, 'session', sessionTx.txId, sessionTx);
                await opts?.onBeforeManifestUpdate?.();

                await this.usageStore.invalidateCredential(
                  'codex',
                  acc.id,
                  req.sessionFingerprint,
                );
                await this.propagateCodexTokenToSiblings(
                  latestReg,
                  currentAcc,
                  req.sessionAuthRaw,
                ).catch(() => {});

                await writeManifestAndPid();
                await clearTxJournalIfOwned(this.home, 'session', sessionTx.txId);
              } catch (err) {
                sessionTx.phase = 'needs_recovery';
                sessionTx.error = redactSecrets(err instanceof Error ? err.message : String(err));
                await updateTxJournalIfOwned(this.home, 'session', sessionTx.txId, sessionTx).catch(
                  () => {},
                );
                throw err;
              }
            });
          });
        },
      });
    }

    return await this.antigravity.launchSession(acc, payload, args, {
      shareHistory: opts?.shareHistory ?? reg.settings.agyShareHistory,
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
    const providersToCheck: ProviderId[] = opts?.provider ? [opts.provider] : [...ALL_PROVIDERS];

    if (dryRun) {
      return await this.runRepairPreview(migrateVault, reconcileTx, providersToCheck, opts);
    }

    // Capture preview txIds OUTSIDE coordinator strictly to detect ownership drift during lock wait (A03/F02).
    const includeSessionScope = !opts?.provider || opts.provider === 'codex';
    const previewTxIds = new Map<TxJournalScope, string>();
    const scopesToPreview: TxJournalScope[] = opts?.provider
      ? includeSessionScope
        ? [...providersToCheck, 'session']
        : [...providersToCheck]
      : [...providersToCheck, 'import', 'preset', 'session'];
    if (reconcileTx) {
      for (const scope of scopesToPreview) {
        const res = await readValidatedTxJournal(this.home, scope);
        if (res.status === 'valid') {
          previewTxIds.set(scope, res.journal.txId);
          await opts?.onBeforeReconcileLock?.(scope);
        }
      }
    }

    return await this.coordinator.runExclusive(async (guard) => {
      guard.assertActive();
      const actions: RepairAction[] = [];
      const reg = await this.registry.load();
      const accounts = opts?.provider
        ? reg.accounts.filter((a) => a.provider === opts.provider)
        : reg.accounts;

      if (migrateVault) {
        await this.runVaultAndDesktopMigrations(false, accounts, opts?.provider, actions);
      }

      if (reconcileTx) {
        for (const pid of providersToCheck) {
          const act = await this.reconcileProviderTxWithGuard(
            guard,
            pid,
            previewTxIds.get(pid),
            opts,
          );
          if (act) actions.push(act);
        }

        if (!opts?.provider) {
          const importAction = await this.reconcileImportJournalWithGuard(
            guard,
            false,
            previewTxIds.get('import'),
            opts,
          );
          if (importAction) actions.push(importAction);

          const presetAction = await this.reconcilePresetJournalWithGuard(
            guard,
            false,
            previewTxIds.get('preset'),
            opts,
          );
          if (presetAction) actions.push(presetAction);
        }

        if (includeSessionScope) {
          const sessionAction = await this.reconcileSessionSyncJournalWithGuard(
            guard,
            false,
            previewTxIds.get('session'),
            opts,
          );
          if (sessionAction) actions.push(sessionAction);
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
        dryRun: false,
        actions,
        summary,
      };
    });
  }

  private async runRepairPreview(
    migrateVault: boolean,
    reconcileTx: boolean,
    providersToCheck: ProviderId[],
    opts?: { provider?: ProviderId },
  ): Promise<RepairReport> {
    const actions: RepairAction[] = [];
    const reg = await this.registry.load();
    const accounts = opts?.provider
      ? reg.accounts.filter((a) => a.provider === opts.provider)
      : reg.accounts;

    if (migrateVault) {
      await this.runVaultAndDesktopMigrations(true, accounts, opts?.provider, actions);
    }

    if (reconcileTx) {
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

        actions.push({
          kind: 'reconcile_tx',
          target: pid,
          txId: previewTx.txId,
          status: 'planned',
          detail: `Verified live credential matches ${accountDisplayLabel(previewMatchedAccount)} (${previewLive.status === 'matched' ? previewLive.evidence : 'verified'}); apply would revalidate under coordinator + lock and align activeAccountId to ${previewMatchedAccount.id} before clearing tx ${previewTx.txId}.`,
        });
      }

      if (!opts?.provider) {
        const importAction = await this.reconcileImportJournalWithGuard(
          null,
          true,
          undefined,
          undefined,
        );
        if (importAction) actions.push(importAction);

        const presetAction = await this.reconcilePresetJournalWithGuard(
          null,
          true,
          undefined,
          undefined,
        );
        if (presetAction) actions.push(presetAction);
      }

      if (!opts?.provider || opts.provider === 'codex') {
        const sessionAction = await this.reconcileSessionSyncJournalWithGuard(
          null,
          true,
          undefined,
          undefined,
        );
        if (sessionAction) actions.push(sessionAction);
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
      dryRun: true,
      actions,
      summary,
    };
  }

  private async runVaultAndDesktopMigrations(
    dryRun: boolean,
    accounts: AccountRecord[],
    providerFilter: ProviderId | undefined,
    actions: RepairAction[],
  ): Promise<void> {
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

    if (!providerFilter || providerFilter === 'antigravity') {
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

  private async reconcileProviderTxWithGuard(
    guard: MutationGuard,
    pid: ProviderId,
    previewTxId: string | undefined,
    opts?: {
      onBeforeJournalCleanup?: (scope: TxJournalScope, txId: string) => Promise<void> | void;
    },
  ): Promise<RepairAction | null> {
    guard.assertActive();
    const initialCheck = await readValidatedTxJournal(this.home, pid);
    if (initialCheck.status === 'absent') return null;

    if (initialCheck.status !== 'valid') {
      const reason =
        initialCheck.status === 'unsupported_version'
          ? `Unsupported transaction journal schemaVersion ${initialCheck.schemaVersion} at ${initialCheck.path}`
          : `${initialCheck.status} transaction journal at ${initialCheck.path}: ${redactSecrets(initialCheck.reason)}`;
      return {
        kind: 'reconcile_tx',
        target: pid,
        status: 'failed',
        detail: `${reason}. Leaving journal file untouched for manual inspection.`,
      };
    }

    try {
      return await withFileLock(
        path.join(getLocksDir(this.home), `switch-${pid}.lock`),
        async (): Promise<RepairAction> => {
          const currentRes = await readValidatedTxJournal(this.home, pid);
          if (currentRes.status === 'absent') {
            return {
              kind: 'reconcile_tx',
              target: pid,
              txId: previewTxId,
              status: 'skipped',
              detail: `Transaction ${previewTxId ?? 'unknown'} was already completed/cleared before lock acquisition.`,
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
              txId: previewTxId,
              status: 'failed',
              detail: `Transaction journal became ${currentRes.status} (${detail}); left untouched.`,
            };
          }

          const currentTx = currentRes.journal as SwitchProviderTxJournal;
          if (previewTxId && currentTx.txId !== previewTxId) {
            return {
              kind: 'reconcile_tx',
              target: pid,
              txId: currentTx.txId,
              status: 'skipped',
              detail: `Pending journal ownership changed during lock wait (${previewTxId} -> ${currentTx.txId}); aborted to preserve newer transaction.`,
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
              detail: `Preserved encrypted Antigravity Desktop before-image(s) present; keep journal ${currentTx.txId} untouched.`,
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
    } catch (err) {
      return {
        kind: 'reconcile_tx',
        target: pid,
        txId: previewTxId,
        status: 'failed',
        detail: redactSecrets(err instanceof Error ? err.message : String(err)),
      };
    }
  }

  private async reconcileImportJournalWithGuard(
    guard: MutationGuard | null,
    dryRun: boolean,
    previewTxId: string | undefined,
    opts?: {
      onBeforeJournalCleanup?: (scope: TxJournalScope, txId: string) => Promise<void> | void;
    },
  ): Promise<RepairAction | null> {
    if (!dryRun) {
      guard?.assertActive();
    }
    const freshRes = await readValidatedTxJournal(this.home, 'import');
    if (freshRes.status === 'absent') {
      return previewTxId
        ? {
            kind: 'reconcile_import',
            target: 'import',
            txId: previewTxId,
            status: 'skipped',
            detail: `Import journal ${previewTxId} was already cleared before coordinator lock acquisition.`,
          }
        : null;
    }

    if (freshRes.status !== 'valid') {
      const reason =
        freshRes.status === 'unsupported_version'
          ? `Unsupported schemaVersion ${freshRes.schemaVersion}`
          : redactSecrets(freshRes.reason);
      return {
        kind: 'reconcile_import',
        target: 'import',
        status: 'failed',
        detail: `${freshRes.status} import journal at ${freshRes.path} (${reason}); left untouched.`,
      };
    }

    const tx = freshRes.journal as ImportTxJournal;
    if (!dryRun && previewTxId && tx.txId !== previewTxId) {
      return {
        kind: 'reconcile_import',
        target: 'import',
        txId: tx.txId,
        status: 'skipped',
        detail: `Import journal ownership changed during lock wait (${previewTxId} -> ${tx.txId}); aborted recovery.`,
      };
    }

    // Handle terminal committed_verified import even if before-image file was already deleted before crash (T12)
    if (tx.phase === 'committed_verified') {
      const beforePath = tx.beforeImageFile
        ? resolveImportBeforeImagePath(this.home, tx.beforeImageFile)
        : null;
      const hasBeforeFile = beforePath
        ? await fsp
            .stat(beforePath)
            .then(() => true)
            .catch(() => false)
        : false;

      if (hasBeforeFile && beforePath) {
        const beforePayload = await this.readImportBeforeImage(tx);
        if (beforePayload) {
          const verified = await this.verifyImportEntriesMatchPostCommit(beforePayload);
          if (!verified) {
            return {
              kind: 'reconcile_import',
              target: 'import',
              txId: tx.txId,
              status: 'failed',
              detail: `Import ${tx.txId} is marked committed_verified, but state verification failed; kept evidence intact.`,
            };
          }
        }
      } else {
        const currentReg = await this.registry.load();
        for (const k of tx.affectedKeys) {
          const inReg = currentReg.accounts.some(
            (a) => a.provider === k.provider && a.id === k.accountId,
          );
          const sec = await this.vault.loadSecret(k.provider, k.accountId).catch(() => null);
          if (!inReg || sec === null) {
            return {
              kind: 'reconcile_import',
              target: 'import',
              txId: tx.txId,
              status: 'failed',
              detail: `Import ${tx.txId} (committed_verified) missing committed key ${k.provider}:${k.accountId}; kept journal intact.`,
            };
          }
        }
      }

      if (dryRun) {
        return {
          kind: 'reconcile_import',
          target: 'import',
          txId: tx.txId,
          status: 'planned',
          detail: `Import ${tx.txId} is committed_verified; apply would finish idempotent cleanup.`,
        };
      }

      if (beforePath) {
        await fsp.unlink(beforePath).catch((err: NodeJS.ErrnoException) => {
          if (err?.code !== 'ENOENT') throw err;
        });
      }
      await opts?.onBeforeJournalCleanup?.('import', tx.txId);
      const cleared = await clearTxJournalIfOwned(this.home, 'import', tx.txId);
      return {
        kind: 'reconcile_import',
        target: 'import',
        txId: tx.txId,
        status: cleared ? 'applied' : 'failed',
        detail: cleared
          ? `Finalized idempotent cleanup for committed_verified import ${tx.txId}.`
          : `Import journal ${tx.txId} ownership changed before cleanup.`,
      };
    }

    if (!tx.beforeImageFile) {
      return {
        kind: 'reconcile_import',
        target: 'import',
        txId: tx.txId,
        status: 'skipped',
        detail: `Import journal ${tx.txId} (${tx.phase}) has no encrypted before-image reference; inspect vault entries manually.`,
      };
    }

    let beforePayload: ImportBeforeImagePayload | null;
    try {
      beforePayload = await this.readImportBeforeImage(tx);
    } catch (err) {
      return {
        kind: 'reconcile_import',
        target: 'import',
        txId: tx.txId,
        status: 'failed',
        detail: `Failed to decrypt import before-image for ${tx.txId}: ${redactSecrets(err instanceof Error ? err.message : String(err))}`,
      };
    }
    if (!beforePayload) return null;

    const alreadyCommitted =
      tx.phase === 'committing_registry' &&
      (await this.verifyImportEntriesMatchPostCommit(beforePayload));

    if (dryRun) {
      return {
        kind: 'reconcile_import',
        target: 'import',
        txId: tx.txId,
        status: 'planned',
        detail: alreadyCommitted
          ? `Import ${tx.txId} post-commit registry & vault match intended state; would mark committed_verified and clear journal + before-image.`
          : `Interrupted import ${tx.txId} (${tx.phase}) would roll back ${beforePayload.entries.length} entry(s) from encrypted before-image and clear evidence.`,
      };
    }

    const beforePath = resolveImportBeforeImagePath(this.home, tx.beforeImageFile);
    try {
      if (alreadyCommitted) {
        tx.phase = 'committed_verified';
        await updateTxJournalIfOwned(this.home, 'import', tx.txId, tx);
        await fsp.unlink(beforePath).catch((err: NodeJS.ErrnoException) => {
          if (err?.code !== 'ENOENT') throw err;
        });
        await opts?.onBeforeJournalCleanup?.('import', tx.txId);
        const cleared = await clearTxJournalIfOwned(this.home, 'import', tx.txId);
        if (!cleared) {
          return {
            kind: 'reconcile_import',
            target: 'import',
            txId: tx.txId,
            status: 'failed',
            detail: `Import journal ${tx.txId} ownership changed before cleanup.`,
          };
        }
        return {
          kind: 'reconcile_import',
          target: 'import',
          txId: tx.txId,
          status: 'applied',
          detail: `Verified committed import ${tx.txId} across vault and registry and cleaned up journal + before-image.`,
        };
      }

      const rb = await this.rollbackImportFromBeforeImage(
        tx,
        beforePayload,
        beforePayload.entries.length,
        new Error('repair rollback'),
      );
      if (!rb.verified) {
        tx.phase = 'needs_recovery';
        tx.error = redactSecrets(`Import repair rollback incomplete: ${rb.failures.join('; ')}`);
        await updateTxJournalIfOwned(this.home, 'import', tx.txId, tx).catch(async () => {
          await writeTxJournal(this.home, tx).catch(() => {});
        });
        return {
          kind: 'reconcile_import',
          target: 'import',
          txId: tx.txId,
          status: 'failed',
          detail: `Import rollback incomplete (${rb.failures.join('; ')}); preserved before-image and journal ${tx.txId}.`,
        };
      }

      await opts?.onBeforeJournalCleanup?.('import', tx.txId);
      const cleared = await clearTxJournalIfOwned(this.home, 'import', tx.txId);
      if (cleared) {
        await fsp.unlink(beforePath).catch((err: NodeJS.ErrnoException) => {
          if (err?.code !== 'ENOENT') throw err;
        });
      }
      return {
        kind: 'reconcile_import',
        target: 'import',
        txId: tx.txId,
        status: cleared ? 'applied' : 'failed',
        detail: cleared
          ? `Rolled back interrupted import ${tx.txId} to verified before-state and cleared journal + before-image.`
          : `Rolled back import ${tx.txId}, but journal ownership changed before cleanup.`,
      };
    } catch (err) {
      return {
        kind: 'reconcile_import',
        target: 'import',
        txId: tx.txId,
        status: 'failed',
        detail: redactSecrets(err instanceof Error ? err.message : String(err)),
      };
    }
  }

  private async reconcilePresetJournalWithGuard(
    guard: MutationGuard | null,
    dryRun: boolean,
    previewTxId: string | undefined,
    opts?: {
      onBeforeJournalCleanup?: (scope: TxJournalScope, txId: string) => Promise<void> | void;
    },
  ): Promise<RepairAction | null> {
    if (!dryRun) {
      guard?.assertActive();
    }
    const res = await readValidatedTxJournal(this.home, 'preset');
    if (res.status === 'absent') {
      return previewTxId
        ? {
            kind: 'reconcile_preset',
            target: 'preset',
            txId: previewTxId,
            status: 'skipped',
            detail: `Preset journal ${previewTxId} was already cleared before coordinator lock acquisition.`,
          }
        : null;
    }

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
    if (!dryRun && previewTxId && tx.txId !== previewTxId) {
      return {
        kind: 'reconcile_preset',
        target: 'preset',
        txId: tx.txId,
        status: 'skipped',
        detail: `Preset journal ownership changed during lock wait (${previewTxId} -> ${tx.txId}); aborted recovery.`,
      };
    }

    const reg = await this.registry.load();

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

    if (!guard) {
      throw new AccswError('internal_error', 'reconcilePresetJournalWithGuard requires active coordinator guard');
    }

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

    const childGuard = guard.withPresetTx(tx.txId);
    const failures: string[] = [];
    for (const step of [...appliedReversibleSteps].reverse()) {
      try {
        const preRbReg = await this.registry.load();
        const preRbLive = await this.resolveLiveIdentityReadOnly(step.provider, preRbReg);
        const safeToRollback =
          preRbLive.status === 'matched' &&
          preRbLive.assurance === 'verified' &&
          (preRbLive.account.id === step.targetAccountId ||
            preRbLive.account.id === step.priorAccountId);
        if (!safeToRollback) {
          const liveDesc =
            preRbLive.status === 'matched'
              ? `${preRbLive.account.id} (${preRbLive.assurance})`
              : preRbLive.status;
          step.status = 'needs_recovery';
          failures.push(
            `${step.provider}: external or unverified live credential change detected (${liveDesc}); skipped rollback overwrite`,
          );
          continue;
        }
        const rbRes = await this.switchAccountWithGuard(
          childGuard,
          step.provider,
          step.priorAccountId!,
          { force: true },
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
      await updateTxJournalIfOwned(this.home, 'preset', tx.txId, tx).catch(async () => {
        await writeTxJournal(this.home, tx).catch(() => {});
      });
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

  private async reconcileSessionSyncJournalWithGuard(
    guard: MutationGuard | null,
    dryRun: boolean,
    previewTxId: string | undefined,
    opts?: {
      onBeforeJournalCleanup?: (scope: TxJournalScope, txId: string) => Promise<void> | void;
    },
  ): Promise<RepairAction | null> {
    if (!dryRun) {
      guard?.assertActive();
    }
    const res = await readValidatedTxJournal(this.home, 'session');
    if (res.status === 'absent') {
      return previewTxId
        ? {
            kind: 'reconcile_session',
            target: 'session',
            txId: previewTxId,
            status: 'skipped',
            detail: `Session sync journal ${previewTxId} was already cleared before coordinator lock acquisition.`,
          }
        : null;
    }

    if (res.status !== 'valid') {
      const reason =
        res.status === 'unsupported_version'
          ? `Unsupported schemaVersion ${res.schemaVersion}`
          : redactSecrets(res.reason);
      return {
        kind: 'reconcile_session',
        target: 'session',
        status: 'failed',
        detail: `${res.status} session journal (${reason}); left untouched.`,
      };
    }

    const tx = res.journal as SessionSyncTxJournal;
    if (!dryRun && previewTxId && tx.txId !== previewTxId) {
      return {
        kind: 'reconcile_session',
        target: 'session',
        txId: tx.txId,
        status: 'skipped',
        detail: `Session journal ownership changed during lock wait (${previewTxId} -> ${tx.txId}); aborted recovery.`,
      };
    }

    const executeReconcile = async (): Promise<RepairAction> => {
      const reg = await this.registry.load();
      const targetAcc = reg.accounts.find(
        (a) => a.provider === tx.targetProvider && a.id === tx.accountId,
      );
      if (!targetAcc) {
        return {
          kind: 'reconcile_session',
          target: tx.accountId,
          txId: tx.txId,
          status: dryRun ? 'skipped' : 'failed',
          detail: `Target ${tx.targetProvider} account ${tx.accountId} no longer exists in registry; left journal intact.`,
        };
      }
      if (tx.expectedRecordKey && targetAcc.externalIds.recordKey !== tx.expectedRecordKey) {
        return {
          kind: 'reconcile_session',
          target: tx.accountId,
          txId: tx.txId,
          status: dryRun ? 'skipped' : 'failed',
          detail: `Target account ${tx.accountId} recordKey changed; refusing overwrite and keeping journal intact.`,
        };
      }

      let existingVaultRaw: string | null;
      try {
        existingVaultRaw = await this.vault.loadSecret(tx.targetProvider, tx.accountId);
      } catch (vaultErr) {
        return {
          kind: 'reconcile_session',
          target: tx.accountId,
          txId: tx.txId,
          status: 'failed',
          detail: `Vault read failed during session sync recovery (${redactSecrets(vaultErr instanceof Error ? vaultErr.message : String(vaultErr))}); left journal intact.`,
        };
      }

      const currentVaultFp = existingVaultRaw !== null ? sha256Hex(existingVaultRaw) : null;
      const vaultAlreadyMatches = currentVaultFp === tx.targetFingerprint;

      const sessionAuthPath = path.join(tx.sessionDir, 'auth.json');
      const authRead = await readCodexSessionAuthFile(sessionAuthPath);
      const sessionAuthRaw = authRead.status === 'present' ? authRead.raw : null;

      let sessionValidAndMatches = false;
      let sessionExpMs: number | undefined;
      let parsedUserId: string | undefined;
      let parsedWorkspaceId: string | undefined;
      if (sessionAuthRaw && sha256Hex(sessionAuthRaw) === tx.targetFingerprint) {
        try {
          const parsed = parseCodexAuthJson(sessionAuthRaw);
          const idOk =
            !tx.expectedRecordKey ||
            parsed.recordKey === tx.expectedRecordKey ||
            parsed.authMode === 'apikey';
          if (idOk) {
            sessionValidAndMatches = true;
            parsedUserId = parsed.chatgptUserId;
            parsedWorkspaceId = parsed.chatgptAccountId;
            const exp = parsed.accessTokenExpiresAt
              ? Date.parse(parsed.accessTokenExpiresAt)
              : Number.NaN;
            if (Number.isFinite(exp)) sessionExpMs = exp;
          }
        } catch {
          sessionValidAndMatches = false;
        }
      }

      if (!vaultAlreadyMatches && authRead.status === 'error') {
        return {
          kind: 'reconcile_session',
          target: tx.accountId,
          txId: tx.txId,
          status: 'failed',
          detail: `Reading session auth.json failed (${authRead.code ?? 'IO_ERROR'}): ${redactSecrets(authRead.message)}; left journal intact.`,
        };
      }

      if (!vaultAlreadyMatches && !sessionValidAndMatches) {
        return {
          kind: 'reconcile_session',
          target: tx.accountId,
          txId: tx.txId,
          status: 'failed',
          detail: `Interrupted session sync ${tx.txId} for ${tx.accountId} cannot verify source session auth.json; left journal intact.`,
        };
      }

      if (!vaultAlreadyMatches) {
        if (!existingVaultRaw || !currentVaultFp) {
          return {
            kind: 'reconcile_session',
            target: tx.accountId,
            txId: tx.txId,
            status: 'failed',
            detail: `Vault credential missing for ${tx.accountId}; refusing overwrite and keeping journal intact.`,
          };
        }

        if (tx.expectedVaultFingerprint) {
          if (currentVaultFp !== tx.expectedVaultFingerprint) {
            return {
              kind: 'reconcile_session',
              target: tx.accountId,
              txId: tx.txId,
              status: dryRun ? 'skipped' : 'failed',
              detail: `Vault credential for ${tx.accountId} changed after tx-session creation (${tx.expectedVaultFingerprint.slice(0, 8)} -> ${currentVaultFp.slice(0, 8)}); refused overwrite.`,
            };
          }
        } else {
          // Legacy tx-session.json without expectedVaultFingerprint: require manifest baseline match and non-newer vault.
          let manifest;
          try {
            manifest = await readCodexSessionManifest(tx.sessionDir);
          } catch (mErr) {
            return {
              kind: 'reconcile_session',
              target: tx.accountId,
              txId: tx.txId,
              status: 'failed',
              detail: `Reading session manifest failed during legacy session recovery (${redactSecrets(mErr instanceof Error ? mErr.message : String(mErr))}); left journal intact.`,
            };
          }
          if (
            !manifest ||
            manifest.lastSyncedFingerprint !== currentVaultFp ||
            !sessionAuthRaw ||
            isCodexAuthStrictlyNewer(existingVaultRaw, sessionAuthRaw)
          ) {
            return {
              kind: 'reconcile_session',
              target: tx.accountId,
              txId: tx.txId,
              status: dryRun ? 'skipped' : 'failed',
              detail: `Legacy tx-session ${tx.txId} lacks expectedVaultFingerprint and current vault does not match verified session baseline; kept journal intact.`,
            };
          }
        }
      } else if (!parsedUserId && existingVaultRaw) {
        try {
          const parsedVault = parseCodexAuthJson(existingVaultRaw);
          parsedUserId = parsedVault.chatgptUserId;
          parsedWorkspaceId = parsedVault.chatgptAccountId;
          const exp = parsedVault.accessTokenExpiresAt
            ? Date.parse(parsedVault.accessTokenExpiresAt)
            : Number.NaN;
          if (Number.isFinite(exp)) sessionExpMs = exp;
        } catch {
          // keep optional fields unset
        }
      }

      if (dryRun) {
        return {
          kind: 'reconcile_session',
          target: tx.accountId,
          txId: tx.txId,
          status: 'planned',
          detail: vaultAlreadyMatches
            ? `Verified vault already has session credential ${tx.targetFingerprint.slice(0, 8)}; apply would sync manifest and clear tx-session.`
            : `Would finish verified Codex session vault adoption (${tx.targetFingerprint.slice(0, 8)}) for ${tx.accountId} and clear tx-session.`,
        };
      }

      if (!vaultAlreadyMatches && sessionAuthRaw) {
        await this.vault.saveSecret(tx.targetProvider, tx.accountId, sessionAuthRaw);
        const readback = await this.vault.loadSecret(tx.targetProvider, tx.accountId);
        if (!readback || sha256Hex(readback) !== tx.targetFingerprint) {
          return {
            kind: 'reconcile_session',
            target: tx.accountId,
            txId: tx.txId,
            status: 'failed',
            detail: `Vault readback failed while recovering session sync ${tx.txId}; kept journal intact.`,
          };
        }
      }

      await this.usageStore.invalidateCredential(
        tx.targetProvider,
        tx.accountId,
        tx.targetFingerprint,
      );

      await writeCodexSessionManifest(tx.sessionDir, {
        schemaVersion: 1,
        provider: 'codex',
        accountId: tx.accountId,
        ...(tx.expectedRecordKey ? { recordKey: tx.expectedRecordKey } : {}),
        ...(parsedUserId ? { chatgptUserId: parsedUserId } : {}),
        ...(parsedWorkspaceId ? { chatgptAccountId: parsedWorkspaceId } : {}),
        lastSyncedFingerprint: tx.targetFingerprint,
        ...(sessionExpMs !== undefined ? { lastSyncedAccessExpMs: sessionExpMs } : {}),
        updatedAt: new Date().toISOString(),
      });

      await opts?.onBeforeJournalCleanup?.('session', tx.txId);
      const cleared = await clearTxJournalIfOwned(this.home, 'session', tx.txId);
      return {
        kind: 'reconcile_session',
        target: tx.accountId,
        txId: tx.txId,
        status: cleared ? 'applied' : 'failed',
        detail: cleared
          ? `Reconciled interrupted Codex session sync ${tx.txId} for ${tx.accountId} idempotently.`
          : `Session journal ${tx.txId} ownership changed before cleanup.`,
      };
    };

    if (dryRun) {
      return await executeReconcile();
    }
    if (!guard) {
      throw new AccswError(
        'internal_error',
        'reconcileSessionSyncJournalWithGuard requires active coordinator guard',
      );
    }
    guard.assertActive();
    return await withFileLock(
      getCodexSessionLockPath(this.home, tx.accountId),
      executeReconcile,
    );
  }

  /**
   * Saves a newer Claude login, refreshed in an isolated session, into the vault and into the live store when the
   * account is Global. Returns the saved payload, or null when the vault already holds that login or a newer one.
   */
  private async saveFresherClaudeLogin(
    acc: AccountRecord,
    credentialsRaw: string,
    invalidateUsage: boolean,
  ): Promise<string | null> {
    return this.coordinator.runExclusive(async () => {
      if (!(await this.isProviderFreeOfPendingTx('claude'))) return null;
      const vaultRaw = await this.vault.loadSecret('claude', acc.id);
      if (!vaultRaw) return null;
      const vaultPayload = JSON.parse(vaultRaw) as ClaudeSlotPayload;
      if (!isFresherClaudeLogin(credentialsRaw, vaultPayload.credentialsRaw)) return null;
      const next = JSON.stringify({
        ...vaultPayload,
        credentialsRaw: withClaudeOAuthFrom(vaultPayload.credentialsRaw, credentialsRaw),
      });
      await this.vault.saveSecret('claude', acc.id, next);
      if (invalidateUsage) {
        await this.usageStore.invalidateCredential('claude', acc.id, sha256Hex(next));
      }

      const reg = await this.registry.load();
      const current = reg.accounts.find((a) => a.provider === 'claude' && a.id === acc.id);
      if (current?.quarantined && current.quarantineReason === 'invalid_grant') {
        // The spent refresh token that earned the quarantine has just been replaced
        await this.registry.mutate((draft) => {
          const found = draft.accounts.find((a) => a.provider === 'claude' && a.id === acc.id);
          if (found) {
            found.quarantined = false;
            delete found.quarantineReason;
            delete found.quarantinedFingerprint;
          }
        });
      }
      if (reg.providers.claude.activeAccountId === acc.id) {
        await this.claude.persistActivePayload(acc, next).catch(() => {});
      }
      return next;
    });
  }

  /**
   * Saves an adopted session login when it is newer than the vault copy, and returns the newest of the two: another
   * process may have refreshed the vault meanwhile, which spends the login just read from the session.
   */
  private async keepNewestClaudeLogin(acc: AccountRecord, adoptedPayload: string): Promise<string> {
    const adoptedLogin = (JSON.parse(adoptedPayload) as ClaudeSlotPayload).credentialsRaw;
    const saved = await this.saveFresherClaudeLogin(acc, adoptedLogin, false).catch(() => null);
    if (saved) return saved;
    const latest = await this.vault.loadSecret('claude', acc.id).catch(() => null);
    if (!latest) return adoptedPayload;
    const latestLogin = (JSON.parse(latest) as ClaudeSlotPayload).credentialsRaw;
    return isFresherClaudeLogin(adoptedLogin, latestLogin) ? adoptedPayload : latest;
  }

  private async isProviderFreeOfPendingTx(provider: ProviderId): Promise<boolean> {
    const [providerTx, importTx, presetTx, sessionTx] = await Promise.all([
      readValidatedTxJournal(this.home, provider),
      readValidatedTxJournal(this.home, 'import'),
      readValidatedTxJournal(this.home, 'preset'),
      readValidatedTxJournal(this.home, 'session'),
    ]);
    if (providerTx.status !== 'absent') return false;
    if (importTx.status !== 'absent' && this.journalTouchesProvider(importTx, provider)) return false;
    if (presetTx.status !== 'absent' && this.journalTouchesProvider(presetTx, provider)) return false;
    if (sessionTx.status !== 'absent' && this.journalTouchesProvider(sessionTx, provider)) return false;
    return true;
  }

  private journalTouchesProvider(res: JournalReadResult, provider: ProviderId): boolean {
    if (res.status !== 'valid') return true;
    const j = res.journal;
    if (j.kind === 'switch') return j.provider === provider;
    if (j.kind === 'session_sync') return j.targetProvider === provider;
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

      if (
        scope === 'import' ||
        scope === 'preset' ||
        scope === 'session' ||
        !opts.allowValidPendingForce
      ) {
        const txLabel =
          scope === 'import' || scope === 'preset' || scope === 'session' ? scope : 'switch';
        throw new AccswError(
          'state_conflict',
          `Pending ${txLabel} transaction (${res.journal.phase}) exists for ${scope} (blocks ${opts.context}).`,
          {
            hint:
              scope === 'import' || scope === 'preset' || scope === 'session'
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
