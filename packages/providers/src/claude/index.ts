import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  AccswError,
  type AccountRecord,
  type HttpTransport,
  type OsSecurityBackend,
  type SwitchResult,
  type UsageSnapshot,
  accountDisplayLabel,
  getAccountSessionDir,
} from '@accsw/core';
import type { CaptureOptions, ProviderAdapter, SwitchOptions, UsageFetchOptions } from '../index.js';
import {
  type ClaudeSlotPayload,
  claudeCredentialFingerprint,
  claudeLoginExpiresAtIso,
  extractClaudeOAuthData,
  isClaudeSetupToken,
  isFresherClaudeLogin,
  looksLikeClaudeApiKey,
  mergeSharedCredentialFields,
  patchClaudeGlobalConfig,
  readClaudeGlobalConfig,
  readLiveClaudeCredentials,
  withClaudeOAuthFrom,
  writeLiveClaudeCredentials,
} from './credentials.js';
import { withClaudeConfigDirLocks, withClaudeLocks } from './locks.js';
import {
  fetchClaudeProfile,
  fetchClaudeUsage,
  isClaudeAccessTokenExpired,
  mapClaudeSeatTier,
  refreshClaudeWithGate,
} from './oauth.js';
import {
  launchClaudeSession,
  pushClaudeLoginToSession,
  readFresherSessionLogin,
} from './session.js';

export class ClaudeAdapter implements ProviderAdapter {
  public readonly id = 'claude' as const;
  public readonly displayName = 'Claude Code';

  constructor(
    private readonly home: string,
    private readonly osSecurity: OsSecurityBackend,
    private readonly http: HttpTransport,
  ) {}

  async readLiveAccount(): Promise<{
    accountIdHint?: string;
    email?: string;
    payload: ClaudeSlotPayload;
  } | null> {
    const live = await readLiveClaudeCredentials(this.osSecurity);
    if (!live.raw) return null;

    const globalCfg = await readClaudeGlobalConfig();
    const oauthAccount = (globalCfg?.oauthAccount as ClaudeSlotPayload['oauthAccount']) ?? null;

    if (looksLikeClaudeApiKey(live.raw)) {
      const fp = claudeCredentialFingerprint(live.raw) ?? crypto.randomUUID();
      const id = `cc_${fp.replace(/[^a-zA-Z0-9]/g, '').slice(0, 12)}`;
      return {
        accountIdHint: id,
        email: oauthAccount?.emailAddress || `api-key-${id.slice(3, 9)}@token.local`,
        payload: {
          credentialsRaw: live.raw.trim(),
          primaryApiKey: live.raw.trim(),
        },
      };
    }

    const oauth = extractClaudeOAuthData(live.raw);
    let email = oauthAccount?.emailAddress;
    let uuid = oauthAccount?.accountUuid;
    let orgUuid = oauthAccount?.organizationUuid;

    if ((!uuid || !email) && oauth?.accessToken && !isClaudeSetupToken(oauth)) {
      const profile = await fetchClaudeProfile(oauth.accessToken, this.http);
      if (profile) {
        uuid = uuid ?? profile.uuid;
        email = email ?? profile.email;
        orgUuid = orgUuid ?? profile.organizationUuid;
      }
    }

    const fp = claudeCredentialFingerprint(live.raw) ?? '';
    const identitySeed = uuid ? `${uuid}:${orgUuid ?? ''}` : fp;
    const id = `cc_${crypto.createHash('sha256').update(identitySeed).digest('hex').slice(0, 10)}`;

    return {
      accountIdHint: id,
      email: email || `${id}@claude.local`,
      payload: {
        credentialsRaw: live.raw,
        oauthAccount: oauthAccount ?? (uuid ? { accountUuid: uuid, emailAddress: email, organizationUuid: orgUuid } : null),
      },
    };
  }

  async captureCurrentAccount(opts: CaptureOptions): Promise<{
    account: AccountRecord;
    payloadSerialized: string;
  }> {
    const live = await this.readLiveAccount();
    if (!live) {
      throw new AccswError(
        'credential_not_found',
        'No active Claude Code login found. Sign in with `claude` first.',
      );
    }

    const isApiKey = looksLikeClaudeApiKey(live.payload.credentialsRaw);
    const oauth = extractClaudeOAuthData(live.payload.credentialsRaw);
    const isSetup = isClaudeSetupToken(oauth);
    const email = opts.emailOverride?.trim() || live.email || 'unknown@claude.local';
    const accountId = live.accountIdHint!;

    const oa = live.payload.oauthAccount as Record<string, unknown> | null | undefined;
    let plan = oauth?.subscriptionType;
    let seatTier = mapClaudeSeatTier(
      typeof oa?.seatTier === 'string' ? oa.seatTier : undefined,
      typeof oa?.userRateLimitTier === 'string'
        ? oa.userRateLimitTier
        : typeof oa?.organizationRateLimitTier === 'string'
          ? oa.organizationRateLimitTier
          : undefined,
      typeof oa?.organizationType === 'string' ? oa.organizationType : plan,
    );
    if (!isApiKey && !isSetup && oauth?.accessToken) {
      const profile = await fetchClaudeProfile(oauth.accessToken, this.http);
      if (profile?.planLabel) plan = profile.planLabel;
      if (profile?.seatTier) seatTier = profile.seatTier;
    }

    const manualAlias = opts.alias?.trim() || undefined;
    const account: AccountRecord = {
      id: accountId,
      provider: 'claude',
      slot: opts.slot,
      email: email.toLowerCase(),
      ...(manualAlias ? { alias: manualAlias, aliasManual: true } : {}),
      displayName: live.payload.oauthAccount?.organizationName,
      authMethod: isApiKey ? 'apikey' : isSetup ? 'setup-token' : 'oauth',
      externalIds: {
        ...(live.payload.oauthAccount?.accountUuid
          ? { accountUuid: live.payload.oauthAccount.accountUuid }
          : {}),
        ...(live.payload.oauthAccount?.organizationUuid
          ? { organizationUuid: live.payload.oauthAccount.organizationUuid }
          : {}),
      },
      plan,
      ...(seatTier ? { seatTier } : {}),
      loginExpiresAt: claudeLoginExpiresAtIso(live.payload.credentialsRaw),
      addedAt: new Date().toISOString(),
      lastUsedAt: new Date().toISOString(),
    };

    return {
      account,
      payloadSerialized: JSON.stringify(live.payload),
    };
  }

  async buildAccountFromToken(
    rawToken: string,
    opts: { slot: number; email?: string; alias?: string },
  ): Promise<{ account: AccountRecord; payloadSerialized: string }> {
    const trimmed = rawToken.trim();
    if (!trimmed.startsWith('sk-ant-')) {
      throw new AccswError('usage', 'Claude token must start with sk-ant-');
    }

    const manualAlias = opts.alias?.trim() || undefined;
    const isSetup = trimmed.startsWith('sk-ant-oat');
    if (isSetup) {
      const credentialsRaw = JSON.stringify({
        claudeAiOauth: {
          accessToken: trimmed,
          scopes: ['user:inference'],
        },
      });
      const fp = claudeCredentialFingerprint(credentialsRaw)!;
      const id = `cc_${fp.replace(/[^a-zA-Z0-9]/g, '').slice(7, 17)}`;
      const email = opts.email?.trim() || `setup-token-${opts.slot}@token.local`;
      const payload: ClaudeSlotPayload = { credentialsRaw };
      return {
        account: {
          id,
          provider: 'claude',
          slot: opts.slot,
          email: email.toLowerCase(),
          ...(manualAlias ? { alias: manualAlias, aliasManual: true } : {}),
          authMethod: 'setup-token',
          externalIds: {},
          plan: 'Setup Token',
          addedAt: new Date().toISOString(),
        },
        payloadSerialized: JSON.stringify(payload),
      };
    }

    const fp = claudeCredentialFingerprint(trimmed)!;
    const id = `cc_${fp.replace(/[^a-zA-Z0-9]/g, '').slice(12, 22)}`;
    const email = opts.email?.trim() || `api-key-${opts.slot}@token.local`;
    const payload: ClaudeSlotPayload = {
      credentialsRaw: trimmed,
      primaryApiKey: trimmed,
    };
    return {
      account: {
        id,
        provider: 'claude',
        slot: opts.slot,
        email: email.toLowerCase(),
        ...(manualAlias ? { alias: manualAlias, aliasManual: true } : {}),
        authMethod: 'apikey',
        externalIds: {},
        plan: 'API Key',
        addedAt: new Date().toISOString(),
      },
      payloadSerialized: JSON.stringify(payload),
    };
  }

  async switchToAccount(
    target: AccountRecord,
    targetPayloadSerialized: string,
    opts: SwitchOptions & {
      saveOutgoing?: (livePayloadSerialized: string, fp: string | null) => Promise<void>;
      saveRotatedTarget?: (newPayloadSerialized: string) => Promise<void>;
    },
  ): Promise<SwitchResult> {
    const targetPayload = JSON.parse(targetPayloadSerialized) as ClaudeSlotPayload;
    const warnings: string[] = [];

    // Pre-flight refresh outside lock if target OAuth token is expired
    const oauth = extractClaudeOAuthData(targetPayload.credentialsRaw);
    if (oauth?.refreshToken && isClaudeAccessTokenExpired(oauth)) {
      const outcome = await refreshClaudeWithGate(
        target.id,
        async () => targetPayload.credentialsRaw,
        async (newCreds) => {
          targetPayload.credentialsRaw = newCreds;
          if (opts.saveRotatedTarget) {
            await opts.saveRotatedTarget(JSON.stringify(targetPayload));
          }
        },
        this.http,
      );
      if (outcome.error === 'invalid_grant') {
        throw new AccswError(
          'oauth_error',
          `Refresh token for ${target.email} is dead (invalid_grant). Re-login and run "accsw add claude".`,
        );
      }
      if (outcome.error) {
        warnings.push(`Token refresh deferred (${outcome.error}); activating stored credential.`);
      }
    }

    await withClaudeLocks(
      async () => {
        const live = await readLiveClaudeCredentials(this.osSecurity);
        if (!opts.force && live.raw && opts.saveOutgoing && opts.fromAccountId) {
          const liveInfo = await this.readLiveAccount().catch(() => null);
          if (liveInfo?.accountIdHint === opts.fromAccountId) {
            const globalCfg = await readClaudeGlobalConfig();
            const outgoingPayload: ClaudeSlotPayload = {
              credentialsRaw: live.raw,
              oauthAccount: (globalCfg?.oauthAccount as ClaudeSlotPayload['oauthAccount']) ?? null,
              primaryApiKey:
                typeof globalCfg?.primaryApiKey === 'string' ? globalCfg.primaryApiKey : undefined,
            };
            await opts.saveOutgoing(
              JSON.stringify(outgoingPayload),
              claudeCredentialFingerprint(live.raw),
            );
          } else if (liveInfo?.accountIdHint) {
            warnings.push(
              `Live Claude credential (${liveInfo.email}) did not match outgoing account ${opts.fromAccountId}; skipped overwriting outgoing vault slot.`,
            );
          }
        }

        const mergedCredentials = mergeSharedCredentialFields(
          targetPayload.credentialsRaw,
          live.raw,
        );
        await writeLiveClaudeCredentials(this.osSecurity, mergedCredentials);

        if (looksLikeClaudeApiKey(mergedCredentials)) {
          await patchClaudeGlobalConfig(null, mergedCredentials.trim());
        } else {
          await patchClaudeGlobalConfig(targetPayload.oauthAccount ?? null, '');
        }
      },
      { home: this.home, includeConfigLock: true },
    );

    return {
      provider: 'claude',
      switched: true,
      fromAccountId: opts.fromAccountId,
      toAccountId: target.id,
      toLabel: accountDisplayLabel(target),
      impact: 'hot',
      warnings,
    };
  }

  async fetchUsage(
    account: AccountRecord,
    payloadSerialized: string,
    opts: UsageFetchOptions,
  ): Promise<{ snapshot: UsageSnapshot; updatedPayloadSerialized?: string; quarantined?: string }> {
    const payload = JSON.parse(payloadSerialized) as ClaudeSlotPayload;
    if (opts.offline) {
      throw new AccswError('quota_error', 'Offline mode enabled');
    }

    let updatedPayloadSerialized: string | undefined;
    const oauth = extractClaudeOAuthData(payload.credentialsRaw);
    if (oauth?.refreshToken && isClaudeAccessTokenExpired(oauth)) {
      const refreshOutcome = await refreshClaudeWithGate(
        account.id,
        async () => payload.credentialsRaw,
        async (newCreds) => {
          payload.credentialsRaw = newCreds;
          updatedPayloadSerialized = JSON.stringify(payload);
        },
        this.http,
      );
      if (refreshOutcome.error === 'invalid_grant') {
        return {
          snapshot: {
            provider: 'claude',
            accountId: account.id,
            fetchedAt: new Date().toISOString(),
            error: 'relogin_required',
            source: 'cache',
          },
          quarantined: 'invalid_grant',
        };
      }
    }

    const snapshot = await fetchClaudeUsage(account.id, payload.credentialsRaw, this.http, {
      headerProbe: opts.claudeHeaderProbe,
      fableProbe: opts.claudeFableProbe,
    });
    const activeOauth = extractClaudeOAuthData(payload.credentialsRaw);
    const oa = payload.oauthAccount as Record<string, unknown> | null | undefined;
    const localSeatTier = mapClaudeSeatTier(
      typeof oa?.seatTier === 'string' ? oa.seatTier : undefined,
      typeof oa?.userRateLimitTier === 'string'
        ? oa.userRateLimitTier
        : typeof oa?.organizationRateLimitTier === 'string'
          ? oa.organizationRateLimitTier
          : undefined,
      typeof oa?.organizationType === 'string' ? oa.organizationType : account.plan,
    );
    const isOrgPlan = account.plan === 'Team' || account.plan === 'Enterprise';
    // An admin can move a seat between Standard and Premium at any time, and the saved login keeps
    // the seat it had when it was captured: ask the profile again once the last check is 10 minutes old.
    const seatCheckedAtRaw = account.metadata?.seatCheckedAt;
    const seatCheckedAtMs = typeof seatCheckedAtRaw === 'string' ? Date.parse(seatCheckedAtRaw) : NaN;
    const seatStale =
      isOrgPlan && (!account.seatTier || !Number.isFinite(seatCheckedAtMs) || Date.now() - seatCheckedAtMs >= 600_000);
    const needsProfilePlan =
      !account.plan ||
      /^[a-z]+$/.test(account.plan) ||
      (account.plan === 'Max 5x' && Boolean(account.externalIds.organizationUuid)) ||
      seatStale;
    let profileSeatTier: string | undefined;
    if (needsProfilePlan && activeOauth?.accessToken && !isClaudeSetupToken(activeOauth)) {
      const profile = await fetchClaudeProfile(activeOauth.accessToken, this.http);
      if (profile?.planLabel) {
        snapshot.plan = profile.planLabel;
      }
      profileSeatTier = profile?.seatTier;
    }
    if (account.plan && !snapshot.plan) snapshot.plan = account.plan;
    const resolvedPlan = snapshot.plan ?? account.plan;
    if (resolvedPlan === 'Team' || resolvedPlan === 'Enterprise') {
      // The registry holds the last profile answer; the saved login's own fields are only a first guess.
      const seatTier = profileSeatTier ?? account.seatTier ?? localSeatTier;
      if (seatTier) snapshot.seatTier = seatTier;
    }

    return { snapshot, updatedPayloadSerialized };
  }

  async syncLivePayloadIfActive(
    account: AccountRecord,
    vaultPayloadSerialized: string,
  ): Promise<string | null> {
    const live = await readLiveClaudeCredentials(this.osSecurity).catch(() => ({ raw: null }));
    if (!live.raw || looksLikeClaudeApiKey(live.raw)) return null;
    const globalCfg = await readClaudeGlobalConfig().catch(() => null);
    const oauthAccount = (globalCfg?.oauthAccount as ClaudeSlotPayload['oauthAccount']) ?? null;

    // Verify live login matches this active account before syncing
    const expectedUuid = account.externalIds.accountUuid;
    const liveUuid = oauthAccount?.accountUuid;
    if (expectedUuid && liveUuid && liveUuid !== expectedUuid) return null;
    if (!expectedUuid && liveUuid) return null;

    const vaultPayload = JSON.parse(vaultPayloadSerialized) as ClaudeSlotPayload;
    const vaultOauth = extractClaudeOAuthData(vaultPayload.credentialsRaw);
    const liveOauth = extractClaudeOAuthData(live.raw);
    if (!liveOauth?.accessToken) return null;

    const vaultExp = vaultOauth?.expiresAt ?? 0;
    const liveExp = liveOauth.expiresAt ?? 0;
    const changed =
      liveOauth.accessToken !== vaultOauth?.accessToken ||
      liveOauth.refreshToken !== vaultOauth?.refreshToken;
    if (!changed || (vaultExp > 0 && liveExp > 0 && liveExp < vaultExp)) {
      return null;
    }

    const updated: ClaudeSlotPayload = {
      ...vaultPayload,
      credentialsRaw: live.raw,
      oauthAccount: oauthAccount ?? vaultPayload.oauthAccount,
    };
    return JSON.stringify(updated);
  }

  async persistActivePayload(
    account: AccountRecord,
    updatedPayloadSerialized: string,
  ): Promise<void> {
    const updated = JSON.parse(updatedPayloadSerialized) as ClaudeSlotPayload;
    if (looksLikeClaudeApiKey(updated.credentialsRaw)) return;
    await withClaudeLocks(
      async () => {
        const live = await readLiveClaudeCredentials(this.osSecurity);
        const globalCfg = await readClaudeGlobalConfig().catch(() => null);
        const oauthAccount = (globalCfg?.oauthAccount as ClaudeSlotPayload['oauthAccount']) ?? null;
        const expectedUuid = account.externalIds.accountUuid;
        if (expectedUuid && oauthAccount?.accountUuid && oauthAccount.accountUuid !== expectedUuid) {
          return; // Active login changed concurrently; do not overwrite another account
        }
        if (isFresherClaudeLogin(live.raw, updated.credentialsRaw)) {
          return; // Claude Code refreshed the live login meanwhile; the older copy would strand it
        }
        const merged = mergeSharedCredentialFields(updated.credentialsRaw, live.raw);
        await writeLiveClaudeCredentials(this.osSecurity, merged);
      },
      { home: this.home, includeConfigLock: false },
    );
  }

  async launchSession(
    account: AccountRecord,
    payloadSerialized: string,
    args: string[],
    opts: {
      isDefaultActive: boolean;
      shareHistory?: boolean;
      strictIsolation?: boolean;
      executable?: string;
      adoptSessionLogin?: (sessionCredentialsRaw: string) => Promise<void>;
    },
  ): Promise<number> {
    const payload = JSON.parse(payloadSerialized) as ClaudeSlotPayload;
    return launchClaudeSession({
      home: this.home,
      account,
      payload,
      args,
      shareHistory: opts.shareHistory ?? true,
      strictIsolation: Boolean(opts.strictIsolation),
      osSecurity: this.osSecurity,
      isDefaultActive: opts.isDefaultActive,
      executable: opts.executable,
      adoptSessionLogin: opts.adoptSessionLogin,
    });
  }

  /** The vault payload carrying the isolated session's login, when that login is newer and belongs to this account. */
  async adoptFresherSessionLogin(
    account: AccountRecord,
    payloadSerialized: string,
    opts: { waitForRefresh?: boolean } = {},
  ): Promise<string | null> {
    const payload = JSON.parse(payloadSerialized) as ClaudeSlotPayload;
    if (looksLikeClaudeApiKey(payload.credentialsRaw)) return null;
    const sessionDir = getAccountSessionDir(this.home, 'claude', account.id);
    if (!fs.existsSync(path.join(sessionDir, '.credentials.json'))) return null;
    const read = () => readFresherSessionLogin(sessionDir, account, payload.credentialsRaw);
    const sessionLogin = opts.waitForRefresh
      ? // Once Claude Code's refresh lock is ours, a refresh it was making has also been written
        await withClaudeConfigDirLocks(sessionDir, read).catch(read)
      : await read();
    if (!sessionLogin) return null;
    return JSON.stringify({
      ...payload,
      credentialsRaw: withClaudeOAuthFrom(payload.credentialsRaw, sessionLogin),
    });
  }

  /** Brings the account's isolated session folder up to the login in `payloadSerialized` when it holds an older one. */
  async pushLoginToSession(account: AccountRecord, payloadSerialized: string): Promise<boolean> {
    const payload = JSON.parse(payloadSerialized) as ClaudeSlotPayload;
    if (looksLikeClaudeApiKey(payload.credentialsRaw)) return false;
    return pushClaudeLoginToSession(
      getAccountSessionDir(this.home, 'claude', account.id),
      account,
      payload.credentialsRaw,
    );
  }
}
