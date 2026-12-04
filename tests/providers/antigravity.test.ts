import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { type HttpTransport, MemoryOsSecurityBackend, getAccswHome } from '../../packages/core/src/index.js';
import {
  AGY_OAUTH_HASHES,
  AccountSwitchManager,
  discoverAgyOAuthClientsFromBuffer,
  parseAgyCredential,
} from '../../packages/providers/src/index.js';

function fakeJwt(payload: Record<string, unknown>): string {
  const h = Buffer.from(JSON.stringify({ alg: 'RS256' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${h}.${p}.sig`;
}

function makeAgyTokenJson(opts: {
  email: string;
  sub: string;
  authMethod?: 'consumer' | 'gcp';
  projectId?: string;
  region?: string;
}) {
  return JSON.stringify({
    token: {
      access_token: 'ya29.access',
      token_type: 'Bearer',
      refresh_token: `1//refresh-${opts.sub}-${opts.projectId ?? 'consumer'}`,
      expiry: new Date(Date.now() + 3600_000).toISOString(),
    },
    auth_method: opts.authMethod ?? 'consumer',
    id_token: fakeJwt({ email: opts.email, sub: opts.sub }),
    id_token_email: opts.email,
    ...(opts.projectId ? { project_id: opts.projectId } : {}),
    ...(opts.region ? { region: opts.region } : {}),
  });
}

describe('AntigravityAdapter', () => {
  it('scopes consumer & GCP PayGo profiles separately, syncs settings.json, rotates installation_id, and reads grouped quota', async () => {
    const home = path.join(getAccswHome(), 'agy-test-1');
    const cliDir = path.join(home, 'gemini-cli');
    const tokenFile = path.join(cliDir, 'antigravity-oauth-token');
    process.env.AGY_AUTH_AGY_TOKEN_FILE = tokenFile;
    process.env.AGY_AUTH_DESKTOP_TOKEN_FILE = path.join(home, 'jetski-standalone-oauth-token');
    process.env.AGY_AUTH_STORAGE = 'file';
    process.env.AGY_DESKTOP_HOME = path.join(home, 'desktop-missing');

    await fsp.mkdir(cliDir, { recursive: true });
    await fsp.writeFile(path.join(cliDir, 'installation_id'), '11111111-1111-4111-8111-111111111111');
    await fsp.writeFile(
      tokenFile,
      makeAgyTokenJson({ email: 'user@gmail.com', sub: 'google-sub-1', authMethod: 'consumer' }),
    );

    const mockHttp: HttpTransport = {
      async request(url) {
        if (url.includes('loadCodeAssist')) {
          return { status: 200, headers: {}, body: JSON.stringify({ paidTier: { id: 'g1-pro-tier' } }) };
        }
        if (url.includes('retrieveUserQuotaSummary')) {
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              groups: [
                {
                  name: 'Gemini Models',
                  buckets: [
                    { window: '5h', remainingFraction: 0.85, resetTime: '2026-11-25T18:00:00Z' },
                    { window: 'weekly', remainingFraction: 0.9, resetTime: '2026-12-01T00:00:00Z' },
                  ],
                },
                {
                  name: 'Claude and GPT models',
                  buckets: [
                    { window: '5h', remainingFraction: 0.3, resetTime: '2026-11-25T18:00:00Z' },
                  ],
                },
              ],
            }),
          };
        }
        if (url.includes('retrieveUserQuota')) {
          return { status: 200, headers: {}, body: JSON.stringify({ buckets: [] }) };
        }
        return { status: 404, headers: {}, body: '{}' };
      },
    };

    const mgr = new AccountSwitchManager({
      home: path.join(home, 'accsw'),
      osSecurity: new MemoryOsSecurityBackend(),
      http: mockHttp,
    });

    const consumerAcc = await mgr.captureCurrentAccount('antigravity', { alias: 'personal' });
    expect(consumerAcc.authMethod).toBe('consumer');

    // Same Google sub with GCP PayGo project creates separate account ID
    await fsp.writeFile(
      tokenFile,
      makeAgyTokenJson({
        email: 'user@gmail.com',
        sub: 'google-sub-1',
        authMethod: 'gcp',
        projectId: 'my-gcp-proj',
        region: 'global',
      }),
    );
    const gcpAcc = await mgr.captureCurrentAccount('antigravity', { alias: 'work-gcp' });
    expect(gcpAcc.id).not.toBe(consumerAcc.id);
    expect(gcpAcc.externalIds.projectId).toBe('my-gcp-proj');

    // Switching to GCP sets settings.json gcp block and mints a distinct installation_id
    await mgr.switchAccount('antigravity', 'work-gcp', { force: true });
    const gcpSettings = JSON.parse(await fsp.readFile(path.join(cliDir, 'settings.json'), 'utf8'));
    expect(gcpSettings.gcp).toEqual({ project: 'my-gcp-proj', location: 'global' });
    const gcpInstallId = (await fsp.readFile(path.join(cliDir, 'installation_id'), 'utf8')).trim();
    expect(gcpInstallId).not.toBe('11111111-1111-4111-8111-111111111111');

    // Switching back to consumer removes gcp block and restores original installation_id
    await mgr.switchAccount('antigravity', 'personal');
    const consumerSettings = JSON.parse(await fsp.readFile(path.join(cliDir, 'settings.json'), 'utf8'));
    expect(consumerSettings.gcp).toBeUndefined();
    const restoredInstallId = (await fsp.readFile(path.join(cliDir, 'installation_id'), 'utf8')).trim();
    expect(restoredInstallId).toBe('11111111-1111-4111-8111-111111111111');

    // Usage groups collapse to lowest limiting group (30% remaining on Claude and GPT models)
    const state = await mgr.getState({ refresh: true, forceRefresh: true });
    const row = state.providers.antigravity.accounts.find((r) => r.account.id === consumerAcc.id);
    expect(row?.usage?.plan).toBe('Pro');
    expect(row?.usage?.fiveHour?.remainingPct).toBe(30);
    expect(row?.usage?.fiveHour?.group).toBe('Claude and GPT models');
  });

  it('validates SHA-256 discovery contract, 64-char hash constants, and Go .rodata non-NUL-terminated secrets', () => {
    const fakeCred = parseAgyCredential(
      makeAgyTokenJson({ email: 'a@b.com', sub: 'sub-x', authMethod: 'consumer' }),
    );
    expect(fakeCred.accountId.startsWith('acct_')).toBe(true);
    const emptyDiscover = discoverAgyOAuthClientsFromBuffer(Buffer.from('no clients here'));
    expect(emptyDiscover.consumer).toBeUndefined();
    expect(emptyDiscover.gcp).toBeUndefined();

    for (const digest of Object.values(AGY_OAUTH_HASHES)) {
      expect(digest).toMatch(/^[0-9a-f]{64}$/);
    }

    const sha = (s: string) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
    const fakeConsumerId = '111111111111-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.apps.googleusercontent.com';
    const fakeConsumerSecret = 'GOCSPX-1234567890abcdefghijklmnopqr'; // 7 + 28 = 35 chars
    const fakeGcpId = '222222222222-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.apps.googleusercontent.com';
    const fakeGcpSecret = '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'; // 7 + 28 = 35 chars

    // Simulate Go .rodata where string constants are packed back-to-back with no NUL separator
    const packedBinary = Buffer.from(
      `prefix${fakeConsumerId}nextStr${fakeConsumerSecret}TrailingGoSymbol123` +
        `mid${fakeGcpId}other${fakeGcpSecret}MoreRodataBytes`,
      'latin1',
    );
    const found = discoverAgyOAuthClientsFromBuffer(packedBinary, {
      clientId: sha(fakeConsumerId),
      clientSecretV1: sha(fakeConsumerSecret),
      clientSecretV2: sha('unused-v2'),
      gcpClientId: sha(fakeGcpId),
      gcpClientSecret: sha(fakeGcpSecret),
    });
    expect(found.consumer).toEqual({ clientId: fakeConsumerId, clientSecret: fakeConsumerSecret });
    expect(found.gcp).toEqual({ clientId: fakeGcpId, clientSecret: fakeGcpSecret });
  });

  it('downgrades expired Ultra accounts to Free on 403 summary and marks new Free accounts cleanly', async () => {
    const home = path.join(getAccswHome(), 'agy-test-free-downgrade');
    const cliDir = path.join(home, 'gemini-cli');
    const tokenFile = path.join(cliDir, 'antigravity-oauth-token');
    process.env.AGY_AUTH_AGY_TOKEN_FILE = tokenFile;
    process.env.AGY_AUTH_DESKTOP_TOKEN_FILE = path.join(home, 'jetski-standalone-oauth-token');
    process.env.AGY_AUTH_STORAGE = 'file';
    process.env.AGY_DESKTOP_HOME = path.join(home, 'desktop-missing');

    await fsp.mkdir(cliDir, { recursive: true });
    await fsp.writeFile(
      tokenFile,
      makeAgyTokenJson({ email: 'was-ultra@gmail.com', sub: 'google-sub-ultra-exp', authMethod: 'consumer' }),
    );

    let expired = false;
    const mockHttp: HttpTransport = {
      async request(url) {
        if (url.includes('loadCodeAssist')) {
          return {
            status: 200,
            headers: {},
            body: JSON.stringify(
              expired
                ? { paidTier: { id: 'free-tier' }, currentTier: { id: 'free-tier' } }
                : { paidTier: { id: 'g1-ultra-tier' }, currentTier: { id: 'free-tier' } },
            ),
          };
        }
        if (url.includes('retrieveUserQuotaSummary')) {
          if (expired) {
            return {
              status: 403,
              headers: {},
              body: JSON.stringify({ error: { code: 403, message: 'No valid license' } }),
            };
          }
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              groups: [
                {
                  name: 'Gemini Models',
                  buckets: [
                    { window: '5h', remainingFraction: 0.99, resetTime: '2026-11-26T22:00:00Z' },
                    { window: 'weekly', remainingFraction: 0.93, resetTime: '2026-12-03T17:00:00Z' },
                  ],
                },
              ],
            }),
          };
        }
        if (url.includes('retrieveUserQuota')) {
          return { status: 200, headers: {}, body: JSON.stringify({ buckets: [] }) };
        }
        return { status: 404, headers: {}, body: '{}' };
      },
    };

    const mgr = new AccountSwitchManager({
      home: path.join(home, 'accsw'),
      osSecurity: new MemoryOsSecurityBackend(),
      http: mockHttp,
    });
    const acc = await mgr.captureCurrentAccount('antigravity');

    const before = await mgr.getState({ refresh: true, forceRefresh: true });
    const row1 = before.providers.antigravity.accounts.find((r) => r.account.id === acc.id);
    expect(row1?.account.plan).toBe('Ultra');
    expect(row1?.usage?.plan).toBe('Ultra');
    expect(row1?.usage?.fiveHour?.remainingPct).toBe(99);

    expired = true;
    const after = await mgr.getState({ refresh: true, forceRefresh: true });
    const row2 = after.providers.antigravity.accounts.find((r) => r.account.id === acc.id);
    expect(row2?.account.plan).toBe('Free');
    expect(row2?.usage?.plan).toBe('Free');
    expect(row2?.usage?.stale).toBe(false);
    expect(row2?.usage?.error).toBeUndefined();
    expect(row2?.usage?.fiveHour).toBeUndefined();
    expect(row2?.usage?.weekly).toBeUndefined();
    expect(row2?.usage?.groups).toBeUndefined();

    // Brand-new Free account with 403 on retrieveUserQuotaSummary
    await fsp.writeFile(
      tokenFile,
      makeAgyTokenJson({ email: 'brandnew-free@gmail.com', sub: 'google-sub-free-new', authMethod: 'consumer' }),
    );
    const freeAcc = await mgr.captureCurrentAccount('antigravity');
    const state3 = await mgr.getState({ refresh: true, forceRefresh: true });
    const row3 = state3.providers.antigravity.accounts.find((r) => r.account.id === freeAcc.id);
    expect(row3?.account.plan).toBe('Free');
    expect(row3?.usage?.plan).toBe('Free');
    expect(row3?.usage?.error).toBeUndefined();
  });

  it('refuses to overwrite outgoing vault slot when live credential drifted to another account', async () => {
    const home = path.join(getAccswHome(), 'agy-test-drift-guard');
    const cliDir = path.join(home, 'gemini-cli');
    const tokenFile = path.join(cliDir, 'antigravity-oauth-token');
    process.env.AGY_AUTH_AGY_TOKEN_FILE = tokenFile;
    process.env.AGY_AUTH_DESKTOP_TOKEN_FILE = path.join(home, 'jetski-standalone-oauth-token');
    process.env.AGY_AUTH_STORAGE = 'file';
    process.env.AGY_DESKTOP_HOME = path.join(home, 'desktop-missing');

    await fsp.mkdir(cliDir, { recursive: true });
    await fsp.writeFile(
      tokenFile,
      makeAgyTokenJson({ email: 'acct-a@gmail.com', sub: 'sub-a', authMethod: 'consumer' }),
    );
    const mgr = new AccountSwitchManager({
      home: path.join(home, 'accsw'),
      osSecurity: new MemoryOsSecurityBackend(),
    });
    const accA = await mgr.captureCurrentAccount('antigravity');

    const credB = makeAgyTokenJson({ email: 'acct-b@gmail.com', sub: 'sub-b', authMethod: 'consumer' });
    await fsp.writeFile(tokenFile, credB);
    const accB = await mgr.captureCurrentAccount('antigravity');

    // Switch back to A, then simulate live token drift back onto B before switching from A -> B
    await mgr.switchAccount('antigravity', accA.id, { force: true });
    await fsp.writeFile(tokenFile, credB);

    const res = await mgr.switchAccount('antigravity', accB.id);
    expect(res.switched).toBe(true);
    expect(res.warnings.some((w) => w.includes('did not match outgoing account'))).toBe(true);

    const vaultA = await mgr.vault.loadSecret('antigravity', accA.id);
    expect(vaultA).toBeTruthy();
    expect(parseAgyCredential(vaultA!).email).toBe('acct-a@gmail.com');
  });

  it('detects live-vs-registry drift and re-syncs when switching to already-active account without force', async () => {
    const home = path.join(getAccswHome(), 'agy-test-live-drift-repair');
    const cliDir = path.join(home, 'gemini-cli');
    const tokenFile = path.join(cliDir, 'antigravity-oauth-token');
    process.env.AGY_AUTH_AGY_TOKEN_FILE = tokenFile;
    process.env.AGY_AUTH_DESKTOP_TOKEN_FILE = path.join(home, 'jetski-standalone-oauth-token');
    process.env.AGY_AUTH_STORAGE = 'file';
    process.env.AGY_DESKTOP_HOME = path.join(home, 'desktop-missing');

    await fsp.mkdir(cliDir, { recursive: true });
    await fsp.writeFile(
      tokenFile,
      makeAgyTokenJson({ email: 'acct-a@gmail.com', sub: 'sub-a', authMethod: 'consumer' }),
    );
    const mgr = new AccountSwitchManager({
      home: path.join(home, 'accsw'),
      osSecurity: new MemoryOsSecurityBackend(),
    });
    const accA = await mgr.captureCurrentAccount('antigravity');

    const credB = makeAgyTokenJson({ email: 'acct-b@gmail.com', sub: 'sub-b', authMethod: 'consumer' });
    await fsp.writeFile(tokenFile, credB);
    const accB = await mgr.captureCurrentAccount('antigravity');

    // Switch back to A normally: live credential now matches active A
    await mgr.switchAccount('antigravity', accA.id);
    const cleanState = await mgr.getState({ offline: true });
    expect(cleanState.providers.antigravity.liveDrift).toBeUndefined();
    expect(cleanState.alerts.some((a) => a.id === 'agy-drift')).toBe(false);

    // Switching to A while live already matches A is still a no-op
    const noopRes = await mgr.switchAccount('antigravity', accA.id);
    expect(noopRes.switched).toBe(false);
    expect(noopRes.reason).toBe('already_active');

    // Simulate a long-running stale agy.EXE refreshing and overwriting live credential back to B
    await fsp.writeFile(tokenFile, credB);

    const driftedState = await mgr.getState({ offline: true });
    expect(driftedState.providers.antigravity.liveDrift).toEqual({
      kind: 'account_mismatch',
      source: 'file',
      expectedAccountId: accA.id,
      expectedEmail: 'acct-a@gmail.com',
      liveAccountId: accB.id,
      liveEmail: 'acct-b@gmail.com',
    });
    const driftAlert = driftedState.alerts.find((a) => a.id === 'agy-drift');
    expect(driftAlert?.severity).toBe('warn');
    expect(driftAlert?.detail).toContain('acct-a@gmail.com');
    expect(driftAlert?.detail).toContain('acct-b@gmail.com');

    // Switching to already-active A without --force detects drift, repairs live store, and preserves vault A + previousAccountId
    const repairRes = await mgr.switchAccount('antigravity', accA.id, { target: 'cli' });
    expect(repairRes.switched).toBe(true);
    expect(repairRes.reason).toContain('repaired_live_drift');
    expect(repairRes.warnings.some((w) => w.includes('re-synced'))).toBe(true);

    const liveAfter = await fsp.readFile(tokenFile, 'utf8');
    expect(parseAgyCredential(liveAfter).email).toBe('acct-a@gmail.com');

    const vaultAAfter = await mgr.vault.loadSecret('antigravity', accA.id);
    expect(parseAgyCredential(vaultAAfter!).email).toBe('acct-a@gmail.com');

    const afterState = await mgr.getState({ offline: true });
    expect(afterState.providers.antigravity.liveDrift).toBeUndefined();
    expect(afterState.providers.antigravity.previousAccountId).toBe(accB.id);
    expect(afterState.alerts.some((a) => a.id === 'agy-drift')).toBe(false);

    const postRepairNoop = await mgr.switchAccount('antigravity', accA.id);
    expect(postRepairNoop.switched).toBe(false);
    expect(postRepairNoop.reason).toBe('already_active');
  });

  it('prepareAgySessionDir isolates oauth token while linking config and conversation brain', async () => {
    const { prepareAgySessionDir } = await import('../../packages/providers/src/antigravity/index.js');
    const base = path.join(getAccswHome(), 'agy-isolated-test');
    const fakeRealHome = path.join(base, 'real-home');
    await fsp.mkdir(path.join(fakeRealHome, '.gemini', 'config', 'skills'), { recursive: true });
    await fsp.mkdir(path.join(fakeRealHome, '.gemini', 'antigravity-cli', 'brain', 'conv-1'), { recursive: true });
    await fsp.mkdir(path.join(fakeRealHome, '.gemini', 'antigravity-cli', 'conversations'), { recursive: true });
    await fsp.writeFile(path.join(fakeRealHome, '.gemini', 'config', 'settings.json'), '{"ok":true}');
    await fsp.writeFile(path.join(fakeRealHome, '.gemini', 'antigravity-cli', 'conversations', 'conv-1.db'), 'sqlite-test');
    await fsp.writeFile(path.join(fakeRealHome, '.gemini', 'antigravity-cli', 'antigravity-oauth-token'), '{"live":true}');

    const sessionHome = await prepareAgySessionDir({
      home: path.join(base, 'accsw-home'),
      accountId: 'agy_isolated_1',
      payloadSerialized: '{"isolated":true}',
      realHome: fakeRealHome,
    });

    const isolatedToken = await fsp.readFile(path.join(sessionHome, '.gemini', 'antigravity-cli', 'antigravity-oauth-token'), 'utf8');
    expect(isolatedToken.trim()).toBe('{"isolated":true}');
    const linkedCfg = await fsp.readFile(path.join(sessionHome, '.gemini', 'config', 'settings.json'), 'utf8');
    expect(linkedCfg).toBe('{"ok":true}');
    const linkedStat = await fsp.stat(path.join(sessionHome, '.gemini', 'antigravity-cli', 'brain', 'conv-1'));
    expect(linkedStat.isDirectory()).toBe(true);
    const linkedConv = await fsp.readFile(path.join(sessionHome, '.gemini', 'antigravity-cli', 'conversations', 'conv-1.db'), 'utf8');
    expect(linkedConv).toBe('sqlite-test');
    // Live oauth token stays untouched
    const liveToken = await fsp.readFile(path.join(fakeRealHome, '.gemini', 'antigravity-cli', 'antigravity-oauth-token'), 'utf8');
    expect(liveToken).toBe('{"live":true}');
  });

  it('deduplicates Antigravity accounts without id_token/sub, reuses legacy IDs, preserves plan/sub, and keeps GCP separate', async () => {
    const home = path.join(getAccswHome(), 'agy-dedup-test');
    const cliDir = path.join(home, 'gemini-cli');
    const tokenFile = path.join(cliDir, 'antigravity-oauth-token');
    process.env.AGY_AUTH_AGY_TOKEN_FILE = tokenFile;
    process.env.AGY_AUTH_DESKTOP_TOKEN_FILE = path.join(home, 'jetski-standalone-oauth-token');
    process.env.AGY_AUTH_STORAGE = 'file';
    process.env.AGY_DESKTOP_HOME = path.join(home, 'desktop-missing');
    await fsp.mkdir(cliDir, { recursive: true });

    const makeNoSubToken = (email: string, refreshToken: string) =>
      JSON.stringify({
        token: {
          access_token: 'ya29.access',
          token_type: 'Bearer',
          refresh_token: refreshToken,
          expiry: new Date(Date.now() + 3600_000).toISOString(),
        },
        auth_method: 'consumer',
        id_token_email: email,
      });

    const mgr = new AccountSwitchManager({
      home,
      osSecurity: new MemoryOsSecurityBackend(),
    });

    // 1. Capture no-sub token, set plan, rotate refresh_token, re-capture -> must overwrite same account & preserve alias/plan
    await fsp.writeFile(tokenFile, makeNoSubToken('dup@gmail.com', '1//refresh-v1'));
    const first = await mgr.captureCurrentAccount('antigravity', { alias: 'mydup' });
    await mgr.registry.mutate((reg) => {
      const target = reg.accounts.find((a) => a.provider === 'antigravity' && a.id === first.id);
      if (target) target.plan = 'Pro';
    });

    await fsp.writeFile(tokenFile, makeNoSubToken('dup@gmail.com', '1//refresh-v2'));
    const second = await mgr.captureCurrentAccount('antigravity');
    expect(second.id).toBe(first.id);
    expect(second.slot).toBe(first.slot);
    expect(second.alias).toBe('mydup');
    expect(second.plan).toBe('Pro');

    let reg = await mgr.registry.load();
    expect(reg.accounts.filter((a) => a.provider === 'antigravity')).toHaveLength(1);
    const savedVault = await mgr.vault.loadSecret('antigravity', first.id);
    expect(parseAgyCredential(savedVault!).tokenFile.token.refresh_token).toBe('1//refresh-v2');

    // 2. Pre-existing legacy fingerprint-ID account with sub & plan -> re-capture without sub reuses legacy ID & preserves sub/alias/plan
    await mgr.registry.mutate((draft) => {
      mgr.registry.upsertAccount(draft, {
        id: 'acct_legacy1234',
        provider: 'antigravity',
        slot: mgr.registry.nextSlot(draft, 'antigravity'),
        email: 'legacy@gmail.com',
        alias: 'leg',
        aliasManual: true,
        authMethod: 'consumer',
        externalIds: { sub: 'sub-legacy' },
        plan: 'Pro',
        addedAt: new Date().toISOString(),
      });
    });

    await fsp.writeFile(tokenFile, makeNoSubToken('legacy@gmail.com', '1//refresh-leg-v2'));
    const legacyUpdated = await mgr.captureCurrentAccount('antigravity');
    expect(legacyUpdated.id).toBe('acct_legacy1234');
    expect(legacyUpdated.slot).toBe(2);
    expect(legacyUpdated.alias).toBe('leg');
    expect(legacyUpdated.plan).toBe('Pro');
    expect(legacyUpdated.externalIds.sub).toBe('sub-legacy');
    const legacyVault = await mgr.vault.loadSecret('antigravity', 'acct_legacy1234');
    expect(parseAgyCredential(legacyVault!).tokenFile.token.refresh_token).toBe('1//refresh-leg-v2');

    // 3. GCP account with the same email + projectId stays distinct from consumer
    const gcpAcc = await mgr.captureCurrentAccount('antigravity', {
      gcpProject: 'proj-1',
      gcpRegion: 'us-central1',
    });
    expect(gcpAcc.id).not.toBe('acct_legacy1234');
    expect(gcpAcc.authMethod).toBe('gcp');
    expect(gcpAcc.externalIds.projectId).toBe('proj-1');

    // 4. commitAntigravityAccount (used by `accsw login agy`) also deduplicates by email
    const loginPayload = makeNoSubToken('dup@gmail.com', '1//refresh-v3');
    const committed = await mgr.commitAntigravityAccount({
      account: {
        id: 'acct_different99',
        provider: 'antigravity',
        slot: 99,
        email: 'dup@gmail.com',
        authMethod: 'consumer',
        externalIds: {},
        addedAt: new Date().toISOString(),
      },
      payloadSerialized: loginPayload,
    });
    expect(committed.id).toBe(first.id);
    expect(committed.slot).toBe(first.slot);
    expect(committed.alias).toBe('mydup');
    expect(committed.plan).toBe('Pro');

    reg = await mgr.registry.load();
    expect(reg.accounts.filter((a) => a.provider === 'antigravity')).toHaveLength(3);
    const dupVaultAfterLogin = await mgr.vault.loadSecret('antigravity', first.id);
    expect(parseAgyCredential(dupVaultAfterLogin!).tokenFile.token.refresh_token).toBe('1//refresh-v3');
  });

  it('buildIsolatedAgyEnv forces file token storage and strips outer path/keyring overrides', async () => {
    const { buildIsolatedAgyEnv } = await import('../../packages/providers/src/antigravity/index.js');
    const env = buildIsolatedAgyEnv('C:\\temp\\session-home', {
      PATH: 'C:\\Windows\\System32',
      HOME: 'C:\\Users\\Real',
      USERPROFILE: 'C:\\Users\\Real',
      DBUS_SESSION_BUS_ADDRESS: 'unix:path=/tmp/dbus',
      XDG_RUNTIME_DIR: '/run/user/1000',
      AGY_AUTH_AGY_TOKEN_FILE: 'C:\\Users\\Real\\.gemini\\antigravity-cli\\antigravity-oauth-token',
      ANTIGRAVITY_GEMINI_DIR: 'C:\\Users\\Real\\.gemini',
      ANTIGRAVITY_APP_DATA_DIR: 'C:\\Users\\Real\\.gemini\\antigravity-cli',
    });

    expect(env.HOME).toBe('C:\\temp\\session-home');
    expect(env.USERPROFILE).toBe('C:\\temp\\session-home');
    expect(env.AGY_AUTH_STORAGE).toBe('file');
    expect(env.AGY_CLI_FORCE_FILE_TOKEN_STORAGE).toBe('1');
    expect(env.PATH).toBe('C:\\Windows\\System32');
    expect(env.DBUS_SESSION_BUS_ADDRESS).toBeUndefined();
    expect(env.XDG_RUNTIME_DIR).toBeUndefined();
    expect(env.AGY_AUTH_AGY_TOKEN_FILE).toBeUndefined();
    expect(env.ANTIGRAVITY_GEMINI_DIR).toBeUndefined();
    expect(env.ANTIGRAVITY_APP_DATA_DIR).toBeUndefined();
  });
});
