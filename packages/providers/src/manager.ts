import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import {
  ALL_PROVIDERS,
  AccswError,
  type AccountRecord,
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
  createOsSecurityBackend,
  evaluateAutoSwitch,
  getAccswHome,
  selectManualSwitchTarget,
} from '@accsw/core';
import { AntigravityAdapter } from './antigravity/index.js';
import { ClaudeAdapter } from './claude/index.js';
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

export interface ProviderOverview {
  provider: ProviderId;
  displayName: string;
  activeAccountId?: string;
  previousAccountId?: string;
  accounts: AccountWithUsage[];
}

export interface SystemStateSnapshot {
  providers: Record<ProviderId, ProviderOverview>;
  presets: RegistryData['presets'];
  dirMappings: RegistryData['dirMappings'];
  settings: RegistrySettings;
  alerts: HealthAlert[];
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
    const reg = await this.registry.load();
    const offline = opts?.offline ?? reg.settings.offlineMode;
    const targetProviders = opts?.provider ? [opts.provider] : ALL_PROVIDERS;

    if (opts?.refresh) {
      await Promise.all(
        targetProviders.map((pid) => this.refreshProviderUsage(pid, reg, { force: opts.forceRefresh, offline })),
      );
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

    // Check Antigravity keyring/file drift
    const drift = await this.antigravity.checkDrift();
    if (drift.driftDetected) {
      alerts.push({
        id: 'agy-drift',
        severity: 'warn',
        provider: 'antigravity',
        title: 'Antigravity Keyring/File Drift',
        detail: 'OS keyring and fallback token file hold different accounts. Run switch to resynchronize.',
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
        if (acc.quarantined && !opts?.force) return;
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

        const isActive = r.providers[provider].activeAccountId === acc.id;
        if (isActive && adapter.syncLivePayloadIfActive) {
          const synced = await adapter.syncLivePayloadIfActive(acc, payload).catch(() => null);
          if (synced) {
            payload = synced;
            await this.vault.saveSecret(provider, acc.id, synced);
          }
        }

        try {
          const res = await adapter.fetchUsage(acc, payload, {
            offline,
            claudeHeaderProbe: r.settings.claudeHeaderProbe,
            claudeFableProbe: r.settings.claudeFableProbe,
          });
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
          if (res.snapshot.plan && res.snapshot.plan !== acc.plan) {
            await this.registry.mutate((draft) => {
              const found = draft.accounts.find((a) => a.provider === provider && a.id === acc.id);
              if (found) found.plan = res.snapshot.plan;
            });
          }
          await this.usageStore.recordSuccess(provider, acc.id, res.snapshot, lease.leaseId);
        } catch (err: unknown) {
          const e = err as { code?: string; message?: string; retryAfterSeconds?: number };
          await this.usageStore.recordFailure(provider, acc.id, e.code || e.message || 'fetch_failed', {
            retryAfterSeconds: e.retryAfterSeconds,
            leaseId: lease.leaseId,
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
      const knownIds = reg.accounts.filter((a) => a.provider === provider).map((a) => a.id);
      const captured =
        provider === 'antigravity'
          ? await this.antigravity.captureCurrentAccount({
              ...opts,
              slot,
              knownAccountIds: knownIds,
            })
          : await adapter.captureCurrentAccount({ ...opts, slot });

      captured.account.quarantined = false;
      delete captured.account.quarantineReason;

      const saved = this.registry.upsertAccount(reg, captured.account);
      this.registry.setActiveAccount(reg, provider, saved.id);
      await this.vault.saveSecret(provider, saved.id, captured.payloadSerialized);
      return saved;
    });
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

    if (target.id === activeId && !opts?.force) {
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

    const payload = await this.vault.loadSecret(provider, target.id);
    if (!payload) {
      throw new AccswError('credential_not_found', `Missing stored secret for ${accountDisplayLabel(target)}`);
    }

    const adapter = this.getAdapter(provider);
    const knownIds = reg.accounts.filter((a) => a.provider === provider).map((a) => a.id);

    const saveOutgoing = async (liveSerialized: string) => {
      if (activeId) {
        await this.vault.saveSecret(provider, activeId, liveSerialized);
      }
    };
    const saveRotatedTarget = async (newSerialized: string) => {
      await this.vault.saveSecret(provider, target.id, newSerialized);
    };

    const result =
      provider === 'antigravity'
        ? await this.antigravity.switchToAccount(target, payload, {
            ...opts,
            fromAccountId: activeId,
            allKnownAccountIds: knownIds,
            saveOutgoing,
          })
        : await adapter.switchToAccount(target, payload, {
            ...opts,
            fromAccountId: activeId,
            saveOutgoing,
            saveRotatedTarget,
          });

    await this.registry.mutate((draft) => {
      this.registry.setActiveAccount(draft, provider, target.id);
    });
    await this.autoState.recordSwitch(provider, activeId, target.id);

    return result;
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
    const reg = await this.registry.load();
    const targetProviders = opts?.provider ? [opts.provider] : ALL_PROVIDERS;
    const autoState = await this.autoState.load();
    const events: AutoSwitchEvent[] = [];

    for (const pid of targetProviders) {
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
        if (!opts?.dryRun) {
          await this.switchAccount(pid, decision.target.id, { restartDaemon: true });
        }
        events.push({
          schemaVersion: 1,
          provider: pid,
          event: 'switch',
          ts: new Date().toISOString(),
          fromAccountId: activeId,
          toAccountId: decision.target.id,
          reason: decision.reason,
          details: {
            dryRun: Boolean(opts?.dryRun),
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
    }

    return events;
  }

  public async applyPreset(name: string, opts?: SwitchOptions): Promise<SwitchResult[]> {
    const reg = await this.registry.load();
    const preset = reg.presets.find((p) => p.name.toLowerCase() === name.trim().toLowerCase());
    if (!preset) {
      throw new AccswError('account_not_found', `Preset "${name}" not found`);
    }
    const results: SwitchResult[] = [];
    for (const pid of ALL_PROVIDERS) {
      const query = preset.targets[pid];
      if (!query) continue;
      results.push(await this.switchAccount(pid, query, opts));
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
    let text = opts.rawContent.trim();
    if (text.startsWith('accsw-export:v1:')) {
      if (!opts.passphrase) {
        throw new AccswError('vault_error', 'Passphrase required to decrypt .accsw-vault.enc bundle');
      }
      text = EncryptedVault.decryptPassphraseBundle(text, opts.passphrase).toString('utf8');
    }

    let imported = 0;
    let skipped = 0;

    if (opts.cpa || opts.providerHint === 'codex') {
      const parsed = JSON.parse(text) as unknown;
      const list = Array.isArray(parsed) ? parsed : [parsed];
      await this.registry.mutate(async (reg) => {
        for (const item of list) {
          const itemStr = JSON.stringify(item);
          const built = opts.cpa
            ? await this.codex.buildAccountFromCpa(itemStr, { slot: this.registry.nextSlot(reg, 'codex') })
            : await this.codex.buildAccountFromAuthRaw(itemStr, { slot: this.registry.nextSlot(reg, 'codex') });
          const exists = reg.accounts.some((a) => a.provider === 'codex' && a.id === built.account.id);
          if (exists && !opts.force) {
            skipped += 1;
            continue;
          }
          this.registry.upsertAccount(reg, built.account);
          await this.vault.saveSecret('codex', built.account.id, built.payloadSerialized);
          imported += 1;
        }
      });
      return { imported, skipped };
    }

    const bundle = JSON.parse(text) as {
      entries?: Array<{ account: AccountRecord; secret: string }>;
    };
    if (!Array.isArray(bundle.entries)) {
      throw new AccswError('usage', 'Invalid accsw import bundle format');
    }

    await this.registry.mutate(async (reg) => {
      for (const entry of bundle.entries!) {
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
        this.registry.upsertAccount(reg, { ...entry.account, slot });
        await this.vault.saveSecret(entry.account.provider, entry.account.id, entry.secret);
        imported += 1;
      }
    });

    return { imported, skipped };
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
}

export async function readTextFileInput(filePath: string): Promise<string> {
  return fsp.readFile(filePath, 'utf8');
}
