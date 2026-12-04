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
  accountDisplayLabel,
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

export interface AgyDriftInfo {
  driftDetected: boolean;
  source?: 'keyring' | 'file';
  kind?: 'storage_mismatch' | 'account_mismatch' | 'missing_live';
  liveAccountId?: string;
  liveEmail?: string;
  expectedAccountId?: string;
  expectedEmail?: string;
}

export function findMatchingAntigravityAccount(
  existing: AccountRecord[],
  incoming: Pick<AccountRecord, 'id' | 'email' | 'authMethod' | 'externalIds'>,
): AccountRecord | undefined {
  const agyAccounts = existing.filter((a) => a.provider === 'antigravity');
  const byId = agyAccounts.find((a) => a.id === incoming.id);
  if (byId) return byId;

  const incomingProject = (incoming.externalIds.projectId ?? '').trim();
  const incomingSub = incoming.externalIds.sub?.trim();
  const incomingEmail = incoming.email.trim().toLowerCase();
  const hasRealEmail = Boolean(incomingEmail) && !incomingEmail.endsWith('@google.local');

  return agyAccounts.find((a) => {
    if (a.authMethod !== incoming.authMethod) return false;
    if ((a.externalIds.projectId ?? '').trim() !== incomingProject) return false;
    if (incomingSub && a.externalIds.sub?.trim() === incomingSub) return true;
    if (hasRealEmail && a.email.trim().toLowerCase() === incomingEmail) return true;
    return false;
  });
}

export class AntigravityAdapter implements ProviderAdapter {
  public readonly id = 'antigravity' as const;
  public readonly displayName = 'Antigravity';

  constructor(
    private readonly home: string,
    private readonly osSecurity: OsSecurityBackend,
    private readonly http: HttpTransport,
  ) {}

  async checkDrift(expected?: AccountRecord): Promise<AgyDriftInfo> {
    try {
      const live = await readLiveAgyCredential(this.osSecurity);
      if (expected) {
        const emailMatches =
          Boolean(live.parsed.email) &&
          live.parsed.email!.toLowerCase() === expected.email.toLowerCase();
        if (live.parsed.accountId !== expected.id && !emailMatches) {
          return {
            driftDetected: true,
            source: live.source,
            kind: 'account_mismatch',
            liveAccountId: live.parsed.accountId,
            liveEmail: live.parsed.email,
            expectedAccountId: expected.id,
            expectedEmail: expected.email,
          };
        }
      }
      if (live.driftDetected) {
        return {
          driftDetected: true,
          source: live.source,
          kind: 'storage_mismatch',
          liveAccountId: live.parsed.accountId,
          liveEmail: live.parsed.email,
          expectedAccountId: expected?.id,
          expectedEmail: expected?.email,
        };
      }
      return {
        driftDetected: false,
        source: live.source,
        liveAccountId: live.parsed.accountId,
        liveEmail: live.parsed.email,
        expectedAccountId: expected?.id,
        expectedEmail: expected?.email,
      };
    } catch {
      if (expected) {
        return {
          driftDetected: true,
          kind: 'missing_live',
          expectedAccountId: expected.id,
          expectedEmail: expected.email,
        };
      }
      return { driftDetected: false };
    }
  }

  async captureCurrentAccount(
    opts: CaptureOptions & { knownAccountIds?: string[]; existingAccounts?: AccountRecord[] },
  ): Promise<{ account: AccountRecord; payloadSerialized: string }> {
    const live = await readLiveAgyCredential(this.osSecurity);
    const parsed =
      opts.gcpProject || opts.gcpRegion
        ? parseAgyCredential(live.parsed.rawJson, {
            projectId: opts.gcpProject,
            region: opts.gcpRegion,
          })
        : live.parsed;

    const incomingEmail = (opts.emailOverride || parsed.email || '').trim().toLowerCase();
    const incomingExternalIds: AccountRecord['externalIds'] = {
      ...(parsed.sub ? { sub: parsed.sub } : {}),
      ...(parsed.projectId ? { projectId: parsed.projectId } : {}),
      ...(parsed.region ? { region: parsed.region } : {}),
    };
    const matched = findMatchingAntigravityAccount(opts.existingAccounts ?? [], {
      id: parsed.accountId,
      email: incomingEmail,
      authMethod: parsed.authMethod,
      externalIds: incomingExternalIds,
    });
    const canonicalId = matched?.id ?? parsed.accountId;

    const target = opts.target ?? 'all';
    const knownIds = opts.knownAccountIds ?? [];

    if (target !== 'desktop') {
      await claimOrMintAccountUuid(
        this.home,
        canonicalId,
        'cli-install',
        getAgyCliInstallationIdPath(),
        knownIds,
      );
    }

    let hasDesktop = false;
    if (target !== 'cli' && fs.existsSync(getAgyDesktopConfigDir())) {
      const desktopEmail = await readDesktopLastLoginEmail();
      if (!desktopEmail || !parsed.email || desktopEmail === parsed.email) {
        hasDesktop = await snapshotAgyDesktopProfile(this.home, canonicalId);
        await claimOrMintAccountUuid(
          this.home,
          canonicalId,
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

    const manualAlias = opts.alias?.trim() || undefined;
    const account: AccountRecord = {
      id: canonicalId,
      provider: 'antigravity',
      slot: opts.slot,
      email: incomingEmail || `${canonicalId}@google.local`,
      ...(manualAlias ? { alias: manualAlias, aliasManual: true } : {}),
      authMethod: parsed.authMethod,
      externalIds: incomingExternalIds,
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
        const manualAlias = extra?.alias?.trim() || undefined;
        const account: AccountRecord = {
          id: parsed.accountId,
          provider: 'antigravity',
          slot: extra?.slot ?? 1,
          email: (parsed.email || `${parsed.accountId}@google.local`).toLowerCase(),
          ...(manualAlias ? { alias: manualAlias, aliasManual: true } : {}),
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
    const manualAlias = opts.alias?.trim() || undefined;
    return {
      account: {
        id: parsed.accountId,
        provider: 'antigravity',
        slot: opts.slot,
        email: (parsed.email || `${parsed.accountId}@google.local`).toLowerCase(),
        ...(manualAlias ? { alias: manualAlias, aliasManual: true } : {}),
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

    const targetEmailMatches =
      Boolean(parsedTarget.email) &&
      parsedTarget.email!.toLowerCase() === target.email.toLowerCase();
    if (parsedTarget.accountId !== target.id && !targetEmailMatches) {
      warnings.push(
        `Stored vault credential for ${target.email} belongs to ${parsedTarget.email ?? parsedTarget.accountId}; re-login this account to repair.`,
      );
    }

    if (!opts.force && opts.saveOutgoing && opts.fromAccountId) {
      const live = await readLiveAgyCredential(this.osSecurity).catch(() => null);
      const outgoingMatches =
        live &&
        (live.parsed.accountId === opts.fromAccountId ||
          (Boolean(opts.fromAccountEmail) &&
            Boolean(live.parsed.email) &&
            live.parsed.email!.toLowerCase() === opts.fromAccountEmail!.toLowerCase()));
      if (outgoingMatches) {
        await opts.saveOutgoing(live.parsed.rawJson, live.parsed.fingerprint);
      } else if (live) {
        warnings.push(
          `Live Antigravity credential (${live.parsed.email ?? live.parsed.accountId}) did not match outgoing account ${opts.fromAccountEmail ?? opts.fromAccountId}; skipped overwriting outgoing vault slot.`,
        );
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
      toLabel: accountDisplayLabel(target),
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
    const matchesAccount =
      live &&
      (live.parsed.accountId === account.id ||
        (Boolean(live.parsed.email) &&
          live.parsed.email!.toLowerCase() === account.email.toLowerCase()));
    if (!matchesAccount) return null;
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
    const sessionHome = await prepareAgySessionDir({
      home: this.home,
      accountId: account.id,
      payloadSerialized,
    });

    const exe = (await findAgyBinary()) ?? 'agy';
    const env = buildIsolatedAgyEnv(sessionHome);

    return await new Promise<number>((resolve, reject) => {
      const child = spawn(exe, args, { stdio: 'inherit', env });
      child.on('error', reject);
      child.on('close', (code) => resolve(code ?? 0));
    });
  }
}

export function buildIsolatedAgyEnv(
  sessionHome: string,
  baseEnv: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...baseEnv,
    HOME: sessionHome,
    USERPROFILE: sessionHome,
    AGY_AUTH_STORAGE: 'file',
    // Force agy.exe to read <USERPROFILE>\.gemini\antigravity-cli\antigravity-oauth-token instead of OS keyring
    AGY_CLI_FORCE_FILE_TOKEN_STORAGE: '1',
  };
  delete env.DBUS_SESSION_BUS_ADDRESS;
  delete env.XDG_RUNTIME_DIR;
  delete env.AGY_AUTH_AGY_TOKEN_FILE;
  delete env.ANTIGRAVITY_GEMINI_DIR;
  delete env.ANTIGRAVITY_APP_DATA_DIR;
  return env;
}

export async function prepareAgySessionDir(opts: {
  home: string;
  accountId: string;
  payloadSerialized: string;
  realHome?: string;
}): Promise<string> {
  const safeId = opts.accountId.replace(/[^a-zA-Z0-9._-]/g, '_');
  const sessionHome = path.join(getSessionsDir(opts.home), 'antigravity', safeId);
  const geminiDir = path.join(sessionHome, '.gemini');
  const cliDir = path.join(geminiDir, 'antigravity-cli');
  await ensurePrivateDir(cliDir);
  await atomicWriteFile(path.join(cliDir, 'antigravity-oauth-token'), `${opts.payloadSerialized}\n`, 0o600);

  // Preserve global rules/skills/plugins, conversation brain, and conversation DBs while keeping the oauth token strictly isolated.
  const sourceHome = opts.realHome ?? os.homedir();
  const linkType = process.platform === 'win32' ? 'junction' : 'dir';
  const pairs: ReadonlyArray<readonly [string, string]> = [
    [path.join(sourceHome, '.gemini', 'config'), path.join(geminiDir, 'config')],
    [path.join(sourceHome, '.gemini', 'antigravity-cli', 'brain'), path.join(cliDir, 'brain')],
    [path.join(sourceHome, '.gemini', 'antigravity-cli', 'conversations'), path.join(cliDir, 'conversations')],
  ];
  for (const [src, dst] of pairs) {
    if (path.resolve(src) !== path.resolve(dst) && fs.existsSync(src) && !fs.existsSync(dst)) {
      await fsp.symlink(src, dst, linkType).catch(() => {});
    }
  }
  return sessionHome;
}
