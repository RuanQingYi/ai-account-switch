import { spawn } from 'node:child_process';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  AccswError,
  type AccountRecord,
  type HttpTransport,
  type OsSecurityBackend,
  type SwitchResult,
  type UsageSnapshot,
  atomicWriteFile,
  ensurePrivateDir,
  getSessionsDir,
} from '@accsw/core';
import type { CaptureOptions, ProviderAdapter, SwitchOptions, UsageFetchOptions } from '../index.js';
import {
  findRunningAgyDesktopPids,
  getAgyDesktopConfigDir,
  launchAgyDesktopDetached,
  readDesktopLastLoginEmail,
  restoreAgyDesktopProfile,
  snapshotAgyDesktopProfile,
  terminateAgyDesktopGracefully,
} from './desktop.js';
import {
  claimOrMintAccountUuid,
  getAgyCliInstallationIdPath,
  restoreAccountUuid,
} from './identity.js';
import {
  buildAgyAuthUrl,
  createPkcePair,
  exchangeAgyAuthCode,
  findAgyBinary,
  loginViaIsolatedAgy,
  normalizeAgyAuthCode,
} from './oauth.js';
import {
  parseAgyCredential,
  readLiveAgyCredential,
  writeLiveAgyCredential,
} from './storage.js';
import { fetchAgyUsage } from './usage.js';

export class AntigravityAdapter implements ProviderAdapter {
  public readonly id = 'antigravity' as const;
  public readonly displayName = 'Antigravity';

  constructor(
    private readonly home: string,
    private readonly osSecurity: OsSecurityBackend,
    private readonly http: HttpTransport,
  ) {}

  async checkDrift(): Promise<{ driftDetected: boolean; source?: 'keyring' | 'file' }> {
    try {
      const live = await readLiveAgyCredential(this.osSecurity);
      return { driftDetected: live.driftDetected, source: live.source };
    } catch {
      return { driftDetected: false };
    }
  }

  async captureCurrentAccount(
    opts: CaptureOptions & { knownAccountIds?: string[] },
  ): Promise<{ account: AccountRecord; payloadSerialized: string }> {
    const live = await readLiveAgyCredential(this.osSecurity);
    const parsed =
      opts.gcpProject || opts.gcpRegion
        ? parseAgyCredential(live.parsed.rawJson, {
            projectId: opts.gcpProject,
            region: opts.gcpRegion,
          })
        : live.parsed;

    const target = opts.target ?? 'all';
    const knownIds = opts.knownAccountIds ?? [];

    if (target !== 'desktop') {
      await claimOrMintAccountUuid(
        this.home,
        parsed.accountId,
        'cli-install',
        getAgyCliInstallationIdPath(),
        knownIds,
      );
    }

    let hasDesktop = false;
    if (target !== 'cli' && fs.existsSync(getAgyDesktopConfigDir())) {
      const desktopEmail = await readDesktopLastLoginEmail();
      if (!desktopEmail || !parsed.email || desktopEmail === parsed.email) {
        hasDesktop = await snapshotAgyDesktopProfile(this.home, parsed.accountId);
        await claimOrMintAccountUuid(
          this.home,
          parsed.accountId,
          'desktop-updater',
          path.join(getAgyDesktopConfigDir(), '.updaterId'),
          knownIds,
        );
      } else if (target === 'desktop') {
        throw new AccswError(
          'state_conflict',
          `Desktop is signed in as ${desktopEmail}, while CLI is ${parsed.email}`,
        );
      }
    }

    const account: AccountRecord = {
      id: parsed.accountId,
      provider: 'antigravity',
      slot: opts.slot,
      email: (opts.emailOverride || parsed.email || `${parsed.accountId}@google.local`).toLowerCase(),
      alias: opts.alias,
      authMethod: parsed.authMethod,
      externalIds: {
        ...(parsed.sub ? { sub: parsed.sub } : {}),
        ...(parsed.projectId ? { projectId: parsed.projectId } : {}),
        ...(parsed.region ? { region: parsed.region } : {}),
      },
      plan: parsed.authMethod === 'gcp' ? 'GCP PayGo' : undefined,
      loginExpiresAt: parsed.tokenFile.token.expiry,
      addedAt: new Date().toISOString(),
      lastUsedAt: new Date().toISOString(),
      metadata: { hasCli: target !== 'desktop', hasDesktop },
    };

    return {
      account,
      payloadSerialized: parsed.rawJson,
    };
  }

  async createLoginSession(opts: {
    authMethod: 'consumer' | 'gcp';
    clientIdOverride?: string;
    agyBinaryOverride?: string;
  }): Promise<{
    url: string;
    state: string;
    verifier: string;
    completeWithCode: (codeOrUrl: string, extra?: { slot: number; alias?: string; projectId?: string; region?: string }) => Promise<{ account: AccountRecord; payloadSerialized: string }>;
  }> {
    const { resolveAgyOAuthClient } = await import('./oauth.js');
    const client = opts.clientIdOverride
      ? { clientId: opts.clientIdOverride }
      : await resolveAgyOAuthClient(opts.authMethod, opts.agyBinaryOverride);
    const { state, verifier, challenge } = createPkcePair();
    const url = buildAgyAuthUrl({
      clientId: client.clientId,
      state,
      challenge,
      authMethod: opts.authMethod,
    });

    return {
      url,
      state,
      verifier,
      completeWithCode: async (codeOrUrl, extra) => {
        const code = normalizeAgyAuthCode(codeOrUrl, state);
        const tokenResp = await exchangeAgyAuthCode({
          code,
          verifier,
          authMethod: opts.authMethod,
          http: this.http,
          agyBinaryOverride: opts.agyBinaryOverride,
        });
        const tokenDoc = {
          token: {
            access_token: tokenResp.access_token,
            token_type: tokenResp.token_type,
            refresh_token: tokenResp.refresh_token,
            expiry: new Date(Date.now() + tokenResp.expires_in * 1000).toISOString(),
          },
          auth_method: opts.authMethod,
          id_token: tokenResp.id_token,
          ...(extra?.projectId ? { project_id: extra.projectId } : {}),
          ...(extra?.region ? { region: extra.region } : {}),
        };
        const parsed = parseAgyCredential(JSON.stringify(tokenDoc));
        const account: AccountRecord = {
          id: parsed.accountId,
          provider: 'antigravity',
          slot: extra?.slot ?? 1,
          email: (parsed.email || `${parsed.accountId}@google.local`).toLowerCase(),
          alias: extra?.alias,
          authMethod: parsed.authMethod,
          externalIds: {
            ...(parsed.sub ? { sub: parsed.sub } : {}),
            ...(parsed.projectId ? { projectId: parsed.projectId } : {}),
            ...(parsed.region ? { region: parsed.region } : {}),
          },
          plan: parsed.authMethod === 'gcp' ? 'GCP PayGo' : undefined,
          addedAt: new Date().toISOString(),
          lastUsedAt: new Date().toISOString(),
        };
        return { account, payloadSerialized: parsed.rawJson };
      },
    };
  }

  async loginViaAgyBinary(opts: {
    slot: number;
    alias?: string;
    gcpProject?: string;
    gcpRegion?: string;
    agyBin?: string;
  }): Promise<{ account: AccountRecord; payloadSerialized: string }> {
    const raw = await loginViaIsolatedAgy(opts.agyBin);
    const parsed = parseAgyCredential(raw, {
      projectId: opts.gcpProject,
      region: opts.gcpRegion,
    });
    return {
      account: {
        id: parsed.accountId,
        provider: 'antigravity',
        slot: opts.slot,
        email: (parsed.email || `${parsed.accountId}@google.local`).toLowerCase(),
        alias: opts.alias,
        authMethod: parsed.authMethod,
        externalIds: {
          ...(parsed.sub ? { sub: parsed.sub } : {}),
          ...(parsed.projectId ? { projectId: parsed.projectId } : {}),
          ...(parsed.region ? { region: parsed.region } : {}),
        },
        addedAt: new Date().toISOString(),
        lastUsedAt: new Date().toISOString(),
      },
      payloadSerialized: parsed.rawJson,
    };
  }

  async switchToAccount(
    target: AccountRecord,
    targetPayloadSerialized: string,
    opts: SwitchOptions & {
      allKnownAccountIds?: string[];
      saveOutgoing?: (livePayloadSerialized: string, fingerprint: string | null) => Promise<void>;
    },
  ): Promise<SwitchResult> {
    const targetMode = opts.target ?? 'all';
    const parsedTarget = parseAgyCredential(targetPayloadSerialized);
    const warnings: string[] = [];
    const knownIds = opts.allKnownAccountIds ?? [target.id];

    if (!opts.force && opts.saveOutgoing) {
      const live = await readLiveAgyCredential(this.osSecurity).catch(() => null);
      if (live) {
        await opts.saveOutgoing(live.parsed.rawJson, live.parsed.fingerprint);
      }
    }

    const writeRes = await writeLiveAgyCredential(
      this.osSecurity,
      parsedTarget.rawJson,
      targetMode,
    );
    warnings.push(...writeRes.warnings);

    if (targetMode !== 'desktop') {
      await restoreAccountUuid(
        this.home,
        target.id,
        'cli-install',
        getAgyCliInstallationIdPath(),
        knownIds,
      );
    }

    let impact: SwitchResult['impact'] = 'restart_cli';
    if (targetMode !== 'cli' && fs.existsSync(getAgyDesktopConfigDir())) {
      const runningPids = await findRunningAgyDesktopPids();
      if (runningPids.length > 0 && !opts.relaunch && !opts.closeDesktop) {
        impact = 'relaunch_desktop';
        warnings.push(
          'Antigravity Desktop is currently running; CLI switched, Desktop profile swap deferred. Re-run with --relaunch to apply safely.',
        );
      } else {
        if (runningPids.length > 0) {
          await terminateAgyDesktopGracefully(runningPids);
        }
        await restoreAgyDesktopProfile({
          home: this.home,
          accountId: target.id,
          email: target.email,
          isGcp: parsedTarget.authMethod === 'gcp',
          allAccountIds: knownIds,
        });
        if (opts.relaunch && !opts.closeDesktop) {
          const relaunched = launchAgyDesktopDetached();
          if (!relaunched) {
            warnings.push('Could not locate Antigravity Desktop binary to relaunch.');
          }
        }
      }
    }

    return {
      provider: 'antigravity',
      switched: true,
      fromAccountId: opts.fromAccountId,
      toAccountId: target.id,
      toLabel: target.alias ? `${target.alias} (${target.email})` : target.email,
      impact,
      warnings,
    };
  }

  async fetchUsage(
    account: AccountRecord,
    payloadSerialized: string,
    opts: UsageFetchOptions,
  ): Promise<{ snapshot: UsageSnapshot; updatedPayloadSerialized?: string }> {
    if (opts.offline) {
      throw Object.assign(new Error('offline'), { code: 'offline' });
    }
    const parsed = parseAgyCredential(payloadSerialized);
    let updatedPayloadSerialized: string | undefined;
    const snapshot = await fetchAgyUsage(account.id, parsed, this.http, (refreshed) => {
      try {
        const doc = JSON.parse(parsed.rawJson) as {
          token?: { access_token?: string; refresh_token?: string; expiry?: string };
        };
        if (doc && typeof doc === 'object' && doc.token) {
          doc.token.access_token = refreshed.accessToken;
          if (refreshed.refreshToken) doc.token.refresh_token = refreshed.refreshToken;
          doc.token.expiry = refreshed.expiryIso;
          updatedPayloadSerialized = JSON.stringify(doc);
        }
      } catch {
        // non-fatal
      }
    });
    if (!snapshot.plan && account.plan) snapshot.plan = account.plan;
    return { snapshot, updatedPayloadSerialized };
  }

  async syncLivePayloadIfActive(
    account: AccountRecord,
    vaultPayloadSerialized: string,
  ): Promise<string | null> {
    const live = await readLiveAgyCredential(this.osSecurity).catch(() => null);
    if (!live || live.parsed.accountId !== account.id) return null;
    const vaultParsed = parseAgyCredential(vaultPayloadSerialized);
    const liveTok = live.parsed.tokenFile.token;
    const vaultTok = vaultParsed.tokenFile.token;
    if (liveTok.access_token === vaultTok.access_token && liveTok.refresh_token === vaultTok.refresh_token) {
      return null;
    }
    const liveExp = liveTok.expiry ? Date.parse(liveTok.expiry) : 0;
    const vaultExp = vaultTok.expiry ? Date.parse(vaultTok.expiry) : 0;
    if (vaultExp > 0 && liveExp > 0 && liveExp < vaultExp) return null;
    return live.parsed.rawJson;
  }

  async launchSession(account: AccountRecord, payloadSerialized: string, args: string[]): Promise<number> {
    const safeId = account.id.replace(/[^a-zA-Z0-9._-]/g, '_');
    const sessionHome = path.join(getSessionsDir(this.home), 'antigravity', safeId);
    const cliDir = path.join(sessionHome, '.gemini', 'antigravity-cli');
    await ensurePrivateDir(cliDir);
    await atomicWriteFile(path.join(cliDir, 'antigravity-oauth-token'), `${payloadSerialized}\n`, 0o600);

    const exe = (await findAgyBinary()) ?? 'agy';
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      HOME: sessionHome,
      USERPROFILE: sessionHome,
      AGY_AUTH_STORAGE: 'file',
    };
    delete env.DBUS_SESSION_BUS_ADDRESS;
    delete env.XDG_RUNTIME_DIR;

    return await new Promise<number>((resolve, reject) => {
      const child = spawn(exe, args, { stdio: 'inherit', env });
      child.on('error', reject);
      child.on('close', (code) => resolve(code ?? 0));
    });
  }
}
