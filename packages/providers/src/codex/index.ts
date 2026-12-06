import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import {
  AccswError,
  type AccountRecord,
  type HttpTransport,
  type SwitchResult,
  type UsageSnapshot,
  accountDisplayLabel,
  atomicWriteFile,
} from '@accsw/core';
import type { CaptureOptions, ProviderAdapter, SwitchOptions, UsageFetchOptions } from '../index.js';
import {
  consumeCodexResetCredit,
  fetchCodexAccountNames,
  fetchCodexUsageApi,
  fetchCodexWorkspaceSeatTier,
  fetchOpenAiMe,
} from './api.js';
import {
  codexAccountIdFromRecordKey,
  convertCpaJsonToStandardCodexAuth,
  convertStandardCodexAuthToCpaJson,
  getCodexAuthPath,
  getCodexHome,
  parseCodexAuthJson,
  reconcileRefreshedCodexLiveAuth,
} from './auth.js';
import { type CodexSessionAdoptRequest, coordinateCodexDaemon, launchCodexSession } from './daemon.js';
import { readLocalCodexRolloutUsage } from './rollout.js';

export class CodexAdapter implements ProviderAdapter {
  public readonly id = 'codex' as const;
  public readonly displayName = 'Codex';

  constructor(
    private readonly home: string,
    private readonly http: HttpTransport,
  ) {}

  async captureCurrentAccount(opts: CaptureOptions): Promise<{
    account: AccountRecord;
    payloadSerialized: string;
  }> {
    const authPath = getCodexAuthPath();
    const raw = await fsp.readFile(authPath, 'utf8').catch(() => null);
    if (!raw) {
      throw new AccswError(
        'credential_not_found',
        `No active Codex login found at ${authPath}. Run \`codex login\` first.`,
      );
    }

    return this.buildAccountFromAuthRaw(raw, opts);
  }

  async buildAccountFromAuthRaw(
    raw: string,
    opts: { slot: number; alias?: string; emailOverride?: string },
  ): Promise<{ account: AccountRecord; payloadSerialized: string }> {
    const parsed = parseCodexAuthJson(raw);

    const manualAlias = opts.alias?.trim() || undefined;

    if (parsed.authMode === 'apikey') {
      const me = await fetchOpenAiMe(parsed.apiKey!, this.http).catch(() => null);
      const keyHash = crypto.createHash('sha256').update(parsed.apiKey!).digest('hex').slice(0, 12);
      const recordKey = me ? `apikey::${me.id}::${keyHash}` : `apikey::local::${keyHash}`;
      const accountId = codexAccountIdFromRecordKey(recordKey);
      return {
        account: {
          id: accountId,
          provider: 'codex',
          slot: opts.slot,
          email: (opts.emailOverride || me?.email || `apikey-${keyHash.slice(0, 6)}@openai.local`).toLowerCase(),
          ...(manualAlias ? { alias: manualAlias, aliasManual: true } : {}),
          displayName: `API key ${keyHash.slice(0, 6)}`,
          authMethod: 'apikey',
          externalIds: { recordKey },
          plan: 'API Key',
          addedAt: new Date().toISOString(),
          lastUsedAt: new Date().toISOString(),
        },
        payloadSerialized: raw,
      };
    }

    const accountId = codexAccountIdFromRecordKey(parsed.recordKey!);
    let displayName: string | undefined;
    let seatTier: string | undefined;
    if (parsed.accessToken && parsed.chatgptAccountId) {
      const names = await fetchCodexAccountNames(
        parsed.accessToken,
        parsed.chatgptAccountId,
        this.http,
      );
      displayName = names.get(parsed.chatgptAccountId) ?? undefined;
      if ((parsed.plan === 'Business' || parsed.plan === 'Enterprise') && parsed.chatgptUserId) {
        seatTier = await fetchCodexWorkspaceSeatTier(
          parsed.accessToken,
          parsed.chatgptAccountId,
          parsed.chatgptUserId,
          this.http,
        );
      }
    }

    return {
      account: {
        id: accountId,
        provider: 'codex',
        slot: opts.slot,
        email: (opts.emailOverride || parsed.email || `${accountId}@chatgpt.local`).toLowerCase(),
        ...(manualAlias ? { alias: manualAlias, aliasManual: true } : {}),
        displayName,
        authMethod: 'chatgpt',
        externalIds: {
          recordKey: parsed.recordKey!,
          chatgptUserId: parsed.chatgptUserId!,
          chatgptAccountId: parsed.chatgptAccountId!,
        },
        plan: parsed.plan,
        ...(seatTier ? { seatTier } : {}),
        planExpiresAt: parsed.planExpiresAt,
        loginExpiresAt: parsed.accessTokenExpiresAt,
        addedAt: new Date().toISOString(),
        lastUsedAt: new Date().toISOString(),
      },
      payloadSerialized: raw,
    };
  }

  async buildAccountFromCpa(
    cpaRaw: string,
    opts: { slot: number; alias?: string },
  ): Promise<{ account: AccountRecord; payloadSerialized: string }> {
    const standardRaw = convertCpaJsonToStandardCodexAuth(cpaRaw);
    return this.buildAccountFromAuthRaw(standardRaw, opts);
  }

  exportAsCpa(payloadSerialized: string): string {
    return convertStandardCodexAuthToCpaJson(payloadSerialized);
  }

  async switchToAccount(
    target: AccountRecord,
    targetPayloadSerialized: string,
    opts: SwitchOptions & {
      saveOutgoing?: (livePayloadSerialized: string, fingerprint: string | null) => Promise<void>;
    },
  ): Promise<SwitchResult> {
    const codexHome = getCodexHome();
    const authPath = getCodexAuthPath(codexHome);
    const warnings: string[] = [];

    if (!opts.force && opts.saveOutgoing && opts.fromAccountId) {
      const liveRaw = await fsp.readFile(authPath, 'utf8').catch(() => null);
      if (liveRaw) {
        let parsedLive: ReturnType<typeof parseCodexAuthJson> | null = null;
        try {
          parsedLive = parseCodexAuthJson(liveRaw);
        } catch {
          parsedLive = null;
        }
        const liveId = parsedLive?.recordKey ? codexAccountIdFromRecordKey(parsedLive.recordKey) : null;
        if (liveId === opts.fromAccountId) {
          const fp = crypto.createHash('sha256').update(liveRaw).digest('hex');
          await opts.saveOutgoing(liveRaw, fp);
        } else if (liveId) {
          warnings.push(
            `Live Codex credential (${parsedLive?.email ?? liveId}) did not match outgoing account ${opts.fromAccountId}; skipped overwriting outgoing vault slot.`,
          );
        }
      }
    }

    const { atomicWriteFile } = await import('@accsw/core');
    await atomicWriteFile(authPath, targetPayloadSerialized, 0o600);

    const daemon = await coordinateCodexDaemon({
      codexHome,
      restartDaemon: opts.restartDaemon,
    });
    if (daemon.warning) warnings.push(daemon.warning);

    return {
      provider: 'codex',
      switched: true,
      fromAccountId: opts.fromAccountId,
      toAccountId: target.id,
      toLabel: accountDisplayLabel(target),
      impact: daemon.impact,
      daemonOutcome: daemon.outcome,
      warnings,
    };
  }

  async fetchUsage(
    account: AccountRecord,
    payloadSerialized: string,
    opts: UsageFetchOptions,
  ): Promise<{ snapshot: UsageSnapshot }> {
    if (opts.offline) {
      const local = await readLocalCodexRolloutUsage(getCodexHome(), account.id);
      if (local) return { snapshot: { ...local, plan: local.plan ?? account.plan } };
      return {
        snapshot: {
          provider: 'codex',
          accountId: account.id,
          plan: account.plan,
          fetchedAt: new Date().toISOString(),
          stale: true,
          error: 'no_local_rollout',
          source: 'local',
        },
      };
    }

    const parsed = parseCodexAuthJson(payloadSerialized);
    if (parsed.authMode === 'apikey') {
      return {
        snapshot: {
          provider: 'codex',
          accountId: account.id,
          plan: 'API Key',
          fetchedAt: new Date().toISOString(),
          source: 'local',
        },
      };
    }

    if (!parsed.accessToken || !parsed.chatgptAccountId) {
      throw Object.assign(new Error('missing_auth'), { code: 'missing_auth' });
    }

    let snapshot: UsageSnapshot;
    try {
      snapshot = await fetchCodexUsageApi(
        account.id,
        parsed.accessToken,
        parsed.chatgptAccountId,
        this.http,
      );
    } catch (err: unknown) {
      const e = err as { code?: string; detectedPlan?: string };
      if (
        e?.code === 'workspace_mismatch' &&
        parsed.idTokenAccountId === parsed.chatgptAccountId &&
        parsed.plan &&
        parsed.plan !== 'Business' &&
        parsed.plan !== 'Enterprise'
      ) {
        e.detectedPlan = parsed.plan;
      }
      throw err;
    }
    if (!snapshot.plan && account.plan) snapshot.plan = account.plan;
    if (snapshot.plan === 'Business' || snapshot.plan === 'Enterprise') {
      const seatCheckedAtRaw = account.metadata?.seatCheckedAt;
      const seatCheckedAtMs = typeof seatCheckedAtRaw === 'string' ? Date.parse(seatCheckedAtRaw) : 0;
      const seatStale = !account.seatTier || !Number.isFinite(seatCheckedAtMs) || Date.now() - seatCheckedAtMs >= 600_000;
      if (seatStale && parsed.chatgptUserId) {
        const fetchedSeat = await fetchCodexWorkspaceSeatTier(
          parsed.accessToken,
          parsed.chatgptAccountId,
          parsed.chatgptUserId,
          this.http,
        );
        snapshot.seatTier = fetchedSeat ?? account.seatTier;
      } else {
        snapshot.seatTier = account.seatTier;
      }
    } else {
      snapshot.seatTier = undefined;
    }
    return { snapshot };
  }

  async syncLivePayloadIfActive(
    account: AccountRecord,
    vaultPayloadSerialized: string,
  ): Promise<string | null> {
    const authPath = getCodexAuthPath();
    const liveRaw = await fsp.readFile(authPath, 'utf8').catch(() => null);
    if (!liveRaw || liveRaw === vaultPayloadSerialized) return null;

    const reconciled = reconcileRefreshedCodexLiveAuth({
      expectedUserId: account.externalIds.chatgptUserId,
      expectedAccountId: account.externalIds.chatgptAccountId,
      expectedRecordKey: account.externalIds.recordKey,
      vaultPayloadSerialized,
      livePayloadSerialized: liveRaw,
    });
    if (!reconciled) return null;

    if (reconciled.retargetedLive) {
      await atomicWriteFile(authPath, reconciled.payloadSerialized, 0o600);
    }
    return reconciled.payloadSerialized;
  }

  async redeemResetCredit(
    payloadSerialized: string,
    creditId: string,
    redeemRequestId?: string,
  ) {
    const parsed = parseCodexAuthJson(payloadSerialized);
    if (parsed.authMode !== 'chatgpt' || !parsed.accessToken || !parsed.chatgptAccountId) {
      throw new AccswError('credential_error', 'Reset credits require a ChatGPT OAuth Codex account');
    }
    return consumeCodexResetCredit(
      parsed.accessToken,
      parsed.chatgptAccountId,
      creditId,
      redeemRequestId,
      this.http,
    );
  }

  async launchSession(
    account: AccountRecord,
    payloadSerialized: string,
    args: string[],
    opts?: {
      executable?: string;
      resolveConflict?: 'session' | 'vault';
      adoptSessionToVault?: (req: CodexSessionAdoptRequest) => Promise<void>;
    },
  ): Promise<number> {
    return launchCodexSession({
      home: this.home,
      accountId: account.id,
      authRaw: payloadSerialized,
      args,
      codexHomeDefault: getCodexHome(),
      executable: opts?.executable,
      expectedRecordKey: account.externalIds.recordKey,
      expectedUserId: account.externalIds.chatgptUserId,
      expectedAccountId: account.externalIds.chatgptAccountId,
      resolveConflict: opts?.resolveConflict,
      adoptSessionToVault: opts?.adoptSessionToVault,
    });
  }
}
