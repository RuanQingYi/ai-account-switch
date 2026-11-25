import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import {
  AccswError,
  type AccountRecord,
  type HttpTransport,
  type SwitchResult,
  type UsageSnapshot,
} from '@accsw/core';
import type { CaptureOptions, ProviderAdapter, SwitchOptions, UsageFetchOptions } from '../index.js';
import {
  consumeCodexResetCredit,
  fetchCodexAccountNames,
  fetchCodexUsageApi,
  fetchOpenAiMe,
} from './api.js';
import {
  codexAccountIdFromRecordKey,
  convertCpaJsonToStandardCodexAuth,
  convertStandardCodexAuthToCpaJson,
  getCodexAuthPath,
  getCodexHome,
  parseCodexAuthJson,
} from './auth.js';
import { coordinateCodexDaemon, launchCodexSession } from './daemon.js';
import { readLocalCodexRolloutUsage } from './rollout.js';

export class CodexAdapter implements ProviderAdapter {
  public readonly id = 'codex' as const;
  public readonly displayName = 'Codex / Codext';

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
          alias: opts.alias,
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
    if (parsed.accessToken && parsed.chatgptAccountId) {
      const names = await fetchCodexAccountNames(
        parsed.accessToken,
        parsed.chatgptAccountId,
        this.http,
      );
      displayName = names.get(parsed.chatgptAccountId) ?? undefined;
    }

    return {
      account: {
        id: accountId,
        provider: 'codex',
        slot: opts.slot,
        email: (opts.emailOverride || parsed.email || `${accountId}@chatgpt.local`).toLowerCase(),
        alias: opts.alias,
        displayName,
        authMethod: 'chatgpt',
        externalIds: {
          recordKey: parsed.recordKey!,
          chatgptUserId: parsed.chatgptUserId!,
          chatgptAccountId: parsed.chatgptAccountId!,
        },
        plan: parsed.plan,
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

    if (!opts.force && opts.saveOutgoing) {
      const liveRaw = await fsp.readFile(authPath, 'utf8').catch(() => null);
      if (liveRaw) {
        const fp = crypto.createHash('sha256').update(liveRaw).digest('hex');
        await opts.saveOutgoing(liveRaw, fp);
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
      toLabel: target.alias ? `${target.alias} (${target.email})` : target.email,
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

    const snapshot = await fetchCodexUsageApi(
      account.id,
      parsed.accessToken,
      parsed.chatgptAccountId,
      this.http,
    );
    if (!snapshot.plan && account.plan) snapshot.plan = account.plan;
    return { snapshot };
  }

  async syncLivePayloadIfActive(
    account: AccountRecord,
    vaultPayloadSerialized: string,
  ): Promise<string | null> {
    const expectedKey = account.externalIds.recordKey;
    if (!expectedKey) return null;
    const liveRaw = await fsp.readFile(getCodexAuthPath(), 'utf8').catch(() => null);
    if (!liveRaw || liveRaw === vaultPayloadSerialized) return null;
    try {
      const liveParsed = parseCodexAuthJson(liveRaw);
      if (liveParsed.recordKey !== expectedKey) return null;
      const vaultParsed = parseCodexAuthJson(vaultPayloadSerialized);
      const liveExp = liveParsed.accessTokenExpiresAt ? Date.parse(liveParsed.accessTokenExpiresAt) : 0;
      const vaultExp = vaultParsed.accessTokenExpiresAt ? Date.parse(vaultParsed.accessTokenExpiresAt) : 0;
      if (vaultExp > 0 && liveExp > 0 && liveExp < vaultExp) return null;
      return liveRaw;
    } catch {
      return null;
    }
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

  async launchSession(account: AccountRecord, payloadSerialized: string, args: string[]): Promise<number> {
    return launchCodexSession({
      home: this.home,
      accountId: account.id,
      authRaw: payloadSerialized,
      args,
      codexHomeDefault: getCodexHome(),
    });
  }
}
