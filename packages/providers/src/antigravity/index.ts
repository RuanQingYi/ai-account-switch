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
  getAccountSessionDir,
} from '@accsw/core';
import type { CaptureOptions, ProviderAdapter, SwitchOptions, UsageFetchOptions } from '../index.js';
import {
  getAgyDesktopConfigDir,
  inspectRunningAgyDesktopPids,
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
  type ParsedAgyCredential,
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

function isRealAgyEmail(email?: string): boolean {
  const norm = (email ?? '').trim().toLowerCase();
  return Boolean(norm) && !norm.endsWith('@google.local');
}

function sameAgyScope(
  a: Pick<AccountRecord, 'authMethod' | 'externalIds'>,
  b: Pick<AccountRecord, 'authMethod' | 'externalIds'>,
): boolean {
  return (
    a.authMethod === b.authMethod &&
    (a.externalIds.projectId ?? '').trim() === (b.externalIds.projectId ?? '').trim()
  );
}

export type IdentityAssurance = 'verified' | 'legacy_unverified';

export function verifyAntigravityCredentialMatchesAccount(
  parsed: ParsedAgyCredential,
  account: AccountRecord,
): { ok: true; assurance: IdentityAssurance } | { ok: false; reason: string } {
  if (parsed.authMethod !== account.authMethod) {
    return { ok: false, reason: 'auth_method_mismatch' };
  }

  const parsedProj = (parsed.projectId ?? '').trim();
  const accProj = (account.externalIds.projectId ?? '').trim();
  if (accProj && !parsedProj) {
    return { ok: false, reason: 'missing_project_id' };
  }
  if (parsedProj && accProj && parsedProj !== accProj) {
    return { ok: false, reason: 'project_id_mismatch' };
  }

  const parsedSub = parsed.sub?.trim();
  const accSub = account.externalIds.sub?.trim();
  if (parsedSub && accSub) {
    if (parsedSub !== accSub) {
      return { ok: false, reason: 'sub_mismatch' };
    }
    return { ok: true, assurance: 'verified' };
  }

  if (parsed.accountId === account.id) {
    return { ok: true, assurance: accSub && !parsedSub ? 'legacy_unverified' : 'legacy_unverified' };
  }

  if (
    isRealAgyEmail(parsed.email) &&
    isRealAgyEmail(account.email) &&
    parsed.email!.trim().toLowerCase() === account.email.trim().toLowerCase()
  ) {
    return { ok: true, assurance: 'legacy_unverified' };
  }

  return { ok: false, reason: 'identity_mismatch' };
}

export function findMatchingAntigravityAccount(
  existing: AccountRecord[],
  incoming: Pick<AccountRecord, 'id' | 'email' | 'authMethod' | 'externalIds'>,
): AccountRecord | undefined {
  const agyAccounts = existing.filter((a) => a.provider === 'antigravity');
  const incomingSub = incoming.externalIds.sub?.trim();
  const incomingEmail = incoming.email.trim().toLowerCase();

  // Step A: explicit id match must also match scope and not conflict on Google sub
  const byId = agyAccounts.find((a) => a.id === incoming.id);
  if (byId) {
    if (!sameAgyScope(byId, incoming)) {
      throw new AccswError(
        'state_conflict',
        `Antigravity account ${incoming.id} conflicts on authMethod/projectId scope`,
      );
    }
    const existingSub = byId.externalIds.sub?.trim();
    if (incomingSub && existingSub && incomingSub !== existingSub) {
      throw new AccswError(
        'state_conflict',
        `Antigravity account ${incoming.id} belongs to a different Google subject (sub)`,
      );
    }
    return byId;
  }

  // Pass 1: strong Google subject (sub) match within the same scope
  if (incomingSub) {
    const subMatches = agyAccounts.filter(
      (a) => sameAgyScope(a, incoming) && a.externalIds.sub?.trim() === incomingSub,
    );
    if (subMatches.length > 1) {
      throw new AccswError(
        'state_conflict',
        `Multiple Antigravity accounts share Google subject (${incomingSub}); deduplicate before updating.`,
      );
    }
    if (subMatches.length === 1) {
      return subMatches[0];
    }
  }

  // Pass 2: fallback to non-synthetic email match within the same scope
  if (isRealAgyEmail(incomingEmail)) {
    const emailMatches = agyAccounts.filter(
      (a) =>
        sameAgyScope(a, incoming) &&
        isRealAgyEmail(a.email) &&
        a.email.trim().toLowerCase() === incomingEmail,
    );
    if (incomingSub) {
      const subConflict = emailMatches.find((a) => {
        const sub = a.externalIds.sub?.trim();
        return Boolean(sub) && sub !== incomingSub;
      });
      if (subConflict) {
        throw new AccswError(
          'state_conflict',
          `Email ${incomingEmail} is already linked to a different Google subject (sub) in registry`,
        );
      }
    }
    if (emailMatches.length > 1) {
      throw new AccswError(
        'state_conflict',
        `Multiple Antigravity accounts share email ${incomingEmail}; deduplicate before updating.`,
      );
    }
    if (emailMatches.length === 1) {
      return emailMatches[0];
    }
  }

  return undefined;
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
        const match = verifyAntigravityCredentialMatchesAccount(live.parsed, expected);
        if (!match.ok) {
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
        hasDesktop = await snapshotAgyDesktopProfile(this.home, canonicalId, {
          osSecurity: this.osSecurity,
        });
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
      fromAccount?: AccountRecord;
      inspectDesktopPids?: () => Promise<{ pids: number[]; verified: boolean; error?: string }>;
      onApplying?: () => Promise<void>;
      saveOutgoing?: (livePayloadSerialized: string, fingerprint: string | null) => Promise<void>;
    },
  ): Promise<SwitchResult> {
    const targetMode = opts.target ?? 'all';
    const parsedTarget = parseAgyCredential(targetPayloadSerialized);
    const warnings: string[] = [];
    const knownIds = opts.allKnownAccountIds ?? [target.id];

    // Fail-closed identity verification: never write mismatched payload even with --force
    const targetMatch = verifyAntigravityCredentialMatchesAccount(parsedTarget, target);
    if (!targetMatch.ok) {
      throw new AccswError(
        'state_conflict',
        `Stored Antigravity credential for ${target.email} does not match account identity (${targetMatch.reason}).`,
        {
          hint: 'Re-authenticate this account with "accsw login agy" or remove and re-add it.',
        },
      );
    }
    if (targetMatch.assurance === 'legacy_unverified' && target.externalIds.sub) {
      warnings.push(
        `Antigravity credential for ${target.email} lacks id_token subject; matched via email fallback (legacy_unverified).`,
      );
    }

    // For desktop-only switches, check running Desktop state BEFORE mutating live storage
    const desktopConfigExists = fs.existsSync(getAgyDesktopConfigDir());
    const desktopInspector = opts.inspectDesktopPids ?? inspectRunningAgyDesktopPids;
    let desktopCheck: { pids: number[]; verified: boolean; error?: string } | null = null;
    if (targetMode === 'desktop' && desktopConfigExists) {
      desktopCheck = await desktopInspector();
      if (!desktopCheck.verified) {
        throw new AccswError(
          'state_conflict',
          `Could not verify whether Antigravity Desktop is running (${desktopCheck.error ?? 'process check failed'}); refusing to overwrite Desktop profile.`,
        );
      }
      if (desktopCheck.pids.length > 0 && !opts.relaunch && !opts.closeDesktop) {
        return {
          provider: 'antigravity',
          switched: false,
          fromAccountId: opts.fromAccountId,
          toAccountId: target.id,
          toLabel: accountDisplayLabel(target),
          impact: 'relaunch_desktop',
          reason: 'desktop_running_deferred',
          warnings: [
            'Antigravity Desktop is currently running; close it or re-run with --relaunch / --close-desktop to switch Desktop profile.',
          ],
        };
      }
    }

    if (!opts.force && opts.saveOutgoing && opts.fromAccountId) {
      const live = await readLiveAgyCredential(this.osSecurity).catch(() => null);
      const outgoingMatches =
        live &&
        (opts.fromAccount
          ? verifyAntigravityCredentialMatchesAccount(live.parsed, opts.fromAccount).ok
          : live.parsed.accountId === opts.fromAccountId ||
            (Boolean(opts.fromAccountEmail) &&
              isRealAgyEmail(live.parsed.email) &&
              live.parsed.email!.toLowerCase() === opts.fromAccountEmail!.toLowerCase()));
      if (outgoingMatches) {
        await opts.saveOutgoing(live.parsed.rawJson, live.parsed.fingerprint);
      } else if (live) {
        warnings.push(
          `Live Antigravity credential (${live.parsed.email ?? live.parsed.accountId}) did not match outgoing account ${opts.fromAccountEmail ?? opts.fromAccountId}; skipped overwriting outgoing vault slot.`,
        );
      }
    }

    if (targetMode !== 'desktop') {
      await opts.onApplying?.();
      const writeRes = await writeLiveAgyCredential(
        this.osSecurity,
        parsedTarget.rawJson,
        targetMode,
      );
      warnings.push(...writeRes.warnings);

      // Post-write readback verification (tolerates concurrent upstream refresh for the same verified identity)
      const verifiedLive = await readLiveAgyCredential(this.osSecurity).catch(() => null);
      if (!verifiedLive) {
        throw new AccswError(
          'credential_write_failed',
          'Live Antigravity credential verification failed: credential could not be read back after write.',
        );
      }
      const verifiedMatch = verifyAntigravityCredentialMatchesAccount(verifiedLive.parsed, target);
      const expectedToken = parsedTarget.tokenFile.token.access_token;
      const actualToken = verifiedLive.parsed.tokenFile.token.access_token;
      const expectedExp = parsedTarget.tokenFile.token.expiry
        ? Date.parse(parsedTarget.tokenFile.token.expiry)
        : 0;
      const actualExp = verifiedLive.parsed.tokenFile.token.expiry
        ? Date.parse(verifiedLive.parsed.tokenFile.token.expiry)
        : 0;
      const tokenAcceptable =
        !expectedToken ||
        actualToken === expectedToken ||
        (verifiedMatch.ok && verifiedMatch.assurance === 'verified' && actualExp >= expectedExp);
      if (!verifiedMatch.ok || !tokenAcceptable) {
        throw new AccswError(
          'credential_write_failed',
          `Live Antigravity credential verification failed after write (${verifiedMatch.ok ? 'token_mismatch' : verifiedMatch.reason}).`,
        );
      }

      await restoreAccountUuid(
        this.home,
        target.id,
        'cli-install',
        getAgyCliInstallationIdPath(),
        knownIds,
      );
    }

    let impact: SwitchResult['impact'] = targetMode === 'desktop' ? 'relaunch_desktop' : 'restart_cli';
    if (targetMode !== 'cli' && desktopConfigExists) {
      const procCheck = desktopCheck ?? (await desktopInspector());
      if (!procCheck.verified) {
        if (targetMode === 'desktop') {
          throw new AccswError(
            'state_conflict',
            `Could not verify whether Antigravity Desktop is running (${procCheck.error ?? 'process check failed'}); Desktop profile was not modified.`,
          );
        }
        impact = 'relaunch_desktop';
        warnings.push(
          'Could not verify Antigravity Desktop process state; CLI switched, Desktop profile swap skipped.',
        );
      } else if (procCheck.pids.length > 0 && !opts.relaunch && !opts.closeDesktop) {
        impact = 'relaunch_desktop';
        warnings.push(
          'Antigravity Desktop is currently running; CLI switched, Desktop profile swap deferred. Re-run with --relaunch to apply safely.',
        );
      } else {
        let canModifyDesktop = true;
        if (procCheck.pids.length > 0) {
          const closed = await terminateAgyDesktopGracefully(procCheck.pids);
          if (!closed) {
            if (targetMode === 'desktop') {
              throw new AccswError(
                'state_conflict',
                'Failed to close Antigravity Desktop cleanly; Desktop profile was not modified.',
              );
            }
            canModifyDesktop = false;
            impact = 'relaunch_desktop';
            warnings.push(
              'Failed to close Antigravity Desktop cleanly; CLI switched, Desktop profile swap skipped.',
            );
          }
        }
        if (canModifyDesktop) {
          await opts.onApplying?.();
          await restoreAgyDesktopProfile({
            home: this.home,
            accountId: target.id,
            email: target.email,
            isGcp: parsedTarget.authMethod === 'gcp',
            allAccountIds: knownIds,
            osSecurity: this.osSecurity,
          });
          if (opts.relaunch && !opts.closeDesktop) {
            const relaunched = launchAgyDesktopDetached();
            if (!relaunched) {
              warnings.push('Could not locate Antigravity Desktop binary to relaunch.');
            }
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
    if (!live || !verifyAntigravityCredentialMatchesAccount(live.parsed, account).ok) {
      return null;
    }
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

  async launchSession(
    account: AccountRecord,
    payloadSerialized: string,
    args: string[],
    opts?: { shareHistory?: boolean },
  ): Promise<number> {
    const sessionHome = await prepareAgySessionDir({
      home: this.home,
      accountId: account.id,
      payloadSerialized,
      shareHistory: opts?.shareHistory,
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
  shareHistory?: boolean;
}): Promise<string> {
  const sessionHome = getAccountSessionDir(opts.home, 'antigravity', opts.accountId);
  const geminiDir = path.join(sessionHome, '.gemini');
  const cliDir = path.join(geminiDir, 'antigravity-cli');
  await ensurePrivateDir(cliDir);
  await atomicWriteFile(path.join(cliDir, 'antigravity-oauth-token'), `${opts.payloadSerialized}\n`, 0o600);

  const sourceHome = opts.realHome ?? os.homedir();
  const linkType = process.platform === 'win32' ? 'junction' : 'dir';
  const shareHistory = opts.shareHistory !== false;

  // Always preserve global rules/skills/plugins (.gemini/config) while keeping the oauth token strictly isolated.
  const configSrc = path.join(sourceHome, '.gemini', 'config');
  const configDst = path.join(geminiDir, 'config');
  if (path.resolve(configSrc) !== path.resolve(configDst) && fs.existsSync(configSrc) && !fs.existsSync(configDst)) {
    await fsp.symlink(configSrc, configDst, linkType).catch(() => {});
  }

  const historyPairs: ReadonlyArray<readonly [string, string]> = [
    [path.join(sourceHome, '.gemini', 'antigravity-cli', 'brain'), path.join(cliDir, 'brain')],
    [path.join(sourceHome, '.gemini', 'antigravity-cli', 'conversations'), path.join(cliDir, 'conversations')],
  ];

  for (const [src, dst] of historyPairs) {
    if (shareHistory) {
      if (path.resolve(src) !== path.resolve(dst) && fs.existsSync(src) && !fs.existsSync(dst)) {
        await fsp.symlink(src, dst, linkType).catch(() => {});
      }
    } else {
      // Strictly isolate brain & conversations: safely unlink only an existing symlink/junction (never remove real target data)
      const st = await fsp.lstat(dst).catch(() => null);
      if (st?.isSymbolicLink()) {
        await fsp.unlink(dst);
      }
      await ensurePrivateDir(dst);
    }
  }

  return sessionHome;
}
