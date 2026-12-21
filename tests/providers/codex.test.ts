import fsp from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { type HttpTransport, MemoryOsSecurityBackend, getAccswHome } from '../../packages/core/src/index.js';
import {
  AccountSwitchManager,
  convertCpaJsonToStandardCodexAuth,
  convertStandardCodexAuthToCpaJson,
  detectCodexAppBinary,
  isCodexBusinessPinnedToken,
  launchCodexApp,
  normalizeCodexSeatTier,
  parseCodexAuthJson,
  reconcileRefreshedCodexLiveAuth,
  reconcileCodexSessionBeforeLaunch,
  readLocalCodexRolloutUsage,
  retargetCodexAuthWorkspace,
} from '../../packages/providers/src/index.js';

function fakeJwt(payload: Record<string, unknown>): string {
  const h = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${h}.${p}.sig`;
}

function makeCodexAuth(opts: {
  email: string;
  userId: string;
  accountId: string;
  planType?: string;
  sessionTag?: string;
  sessionId?: string;
  expOffsetSec?: number;
}) {
  const idToken = fakeJwt({
    email: opts.email,
    'https://api.openai.com/auth': {
      chatgpt_user_id: opts.userId,
      chatgpt_account_id: opts.accountId,
      chatgpt_plan_type: opts.planType ?? 'plus',
      chatgpt_subscription_active_until: '2026-12-31T00:00:00Z',
    },
  });
  const accessToken = fakeJwt({
    exp: Math.floor(Date.now() / 1000) + (opts.expOffsetSec ?? 3600),
    jti: opts.sessionTag ?? `${opts.userId}:${opts.accountId}:${opts.planType ?? 'plus'}:${opts.expOffsetSec ?? 3600}`,
    ...(opts.sessionId ? { session_id: opts.sessionId } : {}),
  });
  return JSON.stringify({
    auth_mode: 'chatgpt',
    OPENAI_API_KEY: null,
    tokens: {
      id_token: idToken,
      access_token: accessToken,
      refresh_token: 'rt_codex_123',
      account_id: opts.accountId,
    },
  });
}

describe('CodexAdapter & Codex mechanics', () => {
  it('preserves direct workspace login across personal imports, live refresh and stale isolated sessions', async () => {
    const home = path.join(getAccswHome(), 'direct-workspace');
    process.env.CODEX_HOME = path.join(home, 'live');
    const mgr = new AccountSwitchManager({
      home, osSecurity: new MemoryOsSecurityBackend(),
      http: { async request() { return { status: 404, headers: {}, body: '{}' }; } },
    });
    const user = { email: 'dev@example.test', userId: 'dev' };
    const workspace = makeCodexAuth({ ...user, accountId: 'ws', planType: 'team' });
    const free = makeCodexAuth({ ...user, accountId: 'own', planType: 'free', expOffsetSec: 7200 });
    const borrowed = retargetCodexAuthWorkspace(free, 'ws');
    const business = await mgr.importCodexAuthRaw(workspace, { activateLive: false, alias: 'Studio' });
    const personal = await mgr.importCodexAuthRaw(free, { activateLive: false });
    expect(await mgr.vault.loadSecret('codex', business.id) === workspace).toBe(true);
    await expect(mgr.importCodexAuthRaw(borrowed, { activateLive: false })).rejects.toThrow(/workspace/i);
    expect(await mgr.vault.loadSecret('codex', business.id) === workspace).toBe(true);
    expect((await mgr.registry.load()).providers.codex.activeAccountId).toBe(personal.id);
    expect(reconcileRefreshedCodexLiveAuth({
      expectedRecordKey: business.externalIds.recordKey, vaultPayloadSerialized: workspace,
      livePayloadSerialized: borrowed,
    })).toBeNull();
    const opts = { home, accountId: business.id, expectedRecordKey: business.externalIds.recordKey };
    await reconcileCodexSessionBeforeLaunch({ ...opts, authRaw: borrowed });
    const result = await reconcileCodexSessionBeforeLaunch({ ...opts, authRaw: workspace });
    expect(result.action).toBe('synced_vault');
    const session = await fsp.readFile(path.join(result.sessionHome, 'auth.json'), 'utf8');
    expect(parseCodexAuthJson(session).plan).toBe('Business');
    expect(await mgr.vault.loadSecret('codex', personal.id) === free).toBe(true);
  });

  it('repairs only the chosen Business slot, rejects personal and unrelated identities and keeps the active profile', async () => {
    const home = path.join(getAccswHome(), 'scoped-login');
    process.env.CODEX_HOME = path.join(home, 'live');
    const mgr = new AccountSwitchManager({
      home, osSecurity: new MemoryOsSecurityBackend(),
      http: { async request() { return { status: 404, headers: {}, body: '{}' }; } },
    });
    const user = { email: 'test@example.test', userId: 'user' };
    const business = makeCodexAuth({ ...user, accountId: 'ws', planType: 'team' });
    const free = makeCodexAuth({ ...user, accountId: 'own', planType: 'free' });
    const target = await mgr.importCodexAuthRaw(business, { activateLive: false, alias: 'Studio' });
    const active = await mgr.importCodexAuthRaw(free, { activateLive: false });
    const borrowed = retargetCodexAuthWorkspace(free, 'ws');
    await mgr.vault.saveSecret('codex', target.id, borrowed);
    const opts = { workspaceAccount: target.id };
    for (const raw of [free, borrowed, makeCodexAuth({ ...user, accountId: 'other', planType: 'team' }),
      makeCodexAuth({ ...user, userId: 'other', accountId: 'ws', planType: 'team' })]) {
      await expect(mgr.importCodexAuthRaw(raw, opts)).rejects.toThrow(/workspace/i);
    }
    expect(await mgr.vault.loadSecret('codex', target.id) === borrowed).toBe(true);
    const repaired = await mgr.importCodexAuthRaw(business, opts);
    expect(repaired.id).toBe(target.id);
    expect(repaired.alias).toBe('Studio');
    const reg = await mgr.registry.load();
    expect(reg.providers.codex.activeAccountId).toBe(active.id);
    expect(reg.accounts).toHaveLength(2);
    expect(await mgr.vault.loadSecret('codex', target.id) === business).toBe(true);
    await expect(fsp.stat(path.join(process.env.CODEX_HOME, 'auth.json'))).rejects.toMatchObject({ code: 'ENOENT' });
  });

  it('distinguishes multi-workspace accounts under same user and supports CPA + reset credits', async () => {
    const home = path.join(getAccswHome(), 'codex-test-1');
    const codexHome = path.join(home, 'codex-live');
    process.env.CODEX_HOME = codexHome;
    await fsp.mkdir(codexHome, { recursive: true });

    const auth1 = makeCodexAuth({
      email: 'dev@company.com',
      userId: 'user-1',
      accountId: 'ws-alpha',
      planType: 'team',
    });
    const auth2 = makeCodexAuth({
      email: 'dev@company.com',
      userId: 'user-1',
      accountId: 'ws-beta',
      planType: 'business',
    });

    await fsp.writeFile(path.join(codexHome, 'auth.json'), auth1);

    let consumedBody: unknown = null;
    const mockHttp: HttpTransport = {
      async request(url, opts) {
        if (url.includes('/backend-api/accounts')) {
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              items: [
                { id: 'ws-alpha', name: 'Alpha Team' },
                { id: 'ws-beta', name: 'Beta Corp' },
              ],
            }),
          };
        }
        if (url.includes('/wham/usage')) {
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              plan_type: 'business',
              rate_limit: {
                primary_window: { used_percent: 42, reset_after_seconds: 3600 },
                secondary_window: { used_percent: 15, reset_after_seconds: 86400 },
              },
              rate_limit_reset_credits: { available_count: 1 },
            }),
          };
        }
        if (url.endsWith('/rate-limit-reset-credits')) {
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              credits: [
                { id: 'cred-later', status: 'available', expires_at: '2026-12-20T00:00:00Z', title: 'Later' },
                { id: 'cred-999', status: 'available', expires_at: '2026-11-26T00:00:00Z', title: 'Soonest' },
              ],
            }),
          };
        }
        if (url.endsWith('/consume')) {
          consumedBody = JSON.parse(String(opts?.body ?? '{}'));
          return { status: 200, headers: {}, body: JSON.stringify({ code: 'reset' }) };
        }
        return { status: 404, headers: {}, body: '{}' };
      },
    };

    const mgr = new AccountSwitchManager({
      home: path.join(home, 'accsw'),
      osSecurity: new MemoryOsSecurityBackend(),
      http: mockHttp,
    });

    const a1 = await mgr.captureCurrentAccount('codex', { alias: 'alpha' });
    expect(a1.plan).toBe('Business');
    expect(a1.displayName).toBe('Alpha Team');

    await fsp.writeFile(path.join(codexHome, 'auth.json'), auth2);
    const a2 = await mgr.captureCurrentAccount('codex', { alias: 'beta' });
    expect(a2.id).not.toBe(a1.id);
    expect(a2.displayName).toBe('Beta Corp');

    const state = await mgr.getState({ refresh: true, forceRefresh: true });
    expect(state.providers.codex.accounts[0]?.usage?.fiveHour?.usedPct).toBe(42);
    expect(state.providers.codex.accounts[0]?.usage?.resetCredits?.cards?.map((c) => c.id)).toContain('cred-999');

    // Requires explicit confirmation for reset credit consumption
    await expect(
      mgr.redeemCodexResetCredit({ query: 'beta', confirmed: false }),
    ).rejects.toMatchObject({ code: 'confirmation_required' });

    const redeem = await mgr.redeemCodexResetCredit({
      query: 'beta',
      confirmed: true,
      redeemRequestId: '11111111-1111-4111-8111-111111111111',
    });
    expect(redeem.outcome).toBe('reset');
    expect(consumedBody).toEqual({
      redeem_request_id: '11111111-1111-4111-8111-111111111111',
      credit_id: 'cred-999',
    });

    // CPA round-trip
    const cpa = convertStandardCodexAuthToCpaJson(auth1);
    const back = convertCpaJsonToStandardCodexAuth(cpa);
    expect(parseCodexAuthJson(back).chatgptAccountId).toBe('ws-alpha');
  });

  it('reads offline rollout-*.jsonl usage accurately', async () => {
    const codexHome = path.join(getAccswHome(), 'codex-rollout-test');
    const sessDir = path.join(codexHome, 'sessions', '2026', '11');
    await fsp.mkdir(sessDir, { recursive: true });
    const futureReset = Math.floor(Date.now() / 1000) + 7200;
    await fsp.writeFile(
      path.join(sessDir, 'rollout-001.jsonl'),
      [
        JSON.stringify({ type: 'session_meta' }),
        JSON.stringify({
          type: 'event_msg',
          payload: {
            type: 'token_count',
            rate_limits: {
              primary: { window_minutes: 300, used_percent: 61, resets_at: futureReset },
              secondary: { window_minutes: 10080, used_percent: 22, resets_at: futureReset },
            },
          },
        }),
      ].join('\n'),
    );

    const snap = await readLocalCodexRolloutUsage(codexHome, 'cx_1');
    expect(snap?.fiveHour?.usedPct).toBe(61);
    expect(snap?.weekly?.usedPct).toBe(22);
    expect(snap?.source).toBe('local');
  });

  it('detects Codex App and resolves CODEX_CLI_PATH via dry-run', async () => {
    const base = path.join(getAccswHome(), 'codex-app-dry-run');
    await fsp.mkdir(base, { recursive: true });
    const mockApp = path.join(base, 'Codex.exe');
    const mockCli = path.join(base, 'codext.exe');
    await fsp.writeFile(mockApp, 'stub-app');
    await fsp.writeFile(mockCli, 'stub-cli');

    expect(detectCodexAppBinary(mockApp)).toBe(mockApp);
    const res = await launchCodexApp({
      codexHome: base,
      appPath: mockApp,
      codexCliPath: mockCli,
      dryRun: true,
    });
    expect(res).toEqual({
      launched: false,
      appPath: mockApp,
      codexCliPath: mockCli,
      codexHome: base,
    });
  });

  it('quarantines Codex slot on 401 token_revoked, surfaces error without lastGood, and clears on re-capture', async () => {
    const home = path.join(getAccswHome(), 'codex-revoked-test');
    const codexHome = path.join(home, 'codex-live');
    process.env.CODEX_HOME = codexHome;
    await fsp.mkdir(codexHome, { recursive: true });

    const auth = makeCodexAuth({
      email: 'revoked@company.com',
      userId: 'user-rev',
      accountId: 'ws-rev',
      planType: 'business',
    });
    await fsp.writeFile(path.join(codexHome, 'auth.json'), auth);

    let revoked = true;
    const mockHttp: HttpTransport = {
      async request(url) {
        if (url.includes('/backend-api/accounts')) {
          return { status: 200, headers: {}, body: JSON.stringify({ items: [{ id: 'ws-rev', name: 'Revoked WS' }] }) };
        }
        if (url.includes('/wham/usage')) {
          if (revoked) {
            return {
              status: 401,
              headers: {},
              body: JSON.stringify({ error: { message: 'Encountered invalidated oauth token', code: 'token_revoked' }, status: 401 }),
            };
          }
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              plan_type: 'business',
              rate_limit: { primary_window: { used_percent: 5, reset_after_seconds: 3600 } },
            }),
          };
        }
        if (url.endsWith('/rate-limit-reset-credits')) {
          return { status: 200, headers: {}, body: JSON.stringify({ credits: [] }) };
        }
        return { status: 404, headers: {}, body: '{}' };
      },
    };

    const mgr = new AccountSwitchManager({
      home: path.join(home, 'accsw'),
      osSecurity: new MemoryOsSecurityBackend(),
      http: mockHttp,
    });

    await mgr.captureCurrentAccount('codex');
    const failedState = await mgr.getState({ refresh: true, forceRefresh: true });
    const row = failedState.providers.codex.accounts[0]!;
    expect(row.account.quarantined).toBe(true);
    expect(row.usage?.error).toBe('token_revoked');
    expect(row.usage?.stale).toBe(true);

    // Re-login and capture again clears quarantine and error backoff
    revoked = false;
    await mgr.captureCurrentAccount('codex');
    const recoveredState = await mgr.getState({ refresh: true });
    const recovered = recoveredState.providers.codex.accounts[0]!;
    expect(recovered.account.quarantined).toBe(false);
    expect(recovered.usage?.error).toBeUndefined();
    expect(recovered.usage?.fiveHour?.usedPct).toBe(5);
  });

  it('heals quarantined Business workspace via living Personal sibling token and blocks Business->Personal overwrite', async () => {
    const home = path.join(getAccswHome(), 'codex-shared-ws-test');
    const codexHome = path.join(home, 'codex-live');
    process.env.CODEX_HOME = codexHome;
    await fsp.mkdir(codexHome, { recursive: true });

    const personalAuth = makeCodexAuth({
      email: 'shared@company.com',
      userId: 'user-shared',
      accountId: 'ws-personal',
      planType: 'plus',
    });
    const staleBizAuth = makeCodexAuth({
      email: 'shared@company.com',
      userId: 'user-shared',
      accountId: 'ws-biz',
      planType: 'team',
    });

    expect(isCodexBusinessPinnedToken(parseCodexAuthJson(personalAuth))).toBe(false);
    expect(isCodexBusinessPinnedToken(parseCodexAuthJson(staleBizAuth))).toBe(true);
    const retargetedCheck = parseCodexAuthJson(retargetCodexAuthWorkspace(personalAuth, 'ws-biz'));
    expect(retargetedCheck.chatgptAccountId).toBe('ws-biz');

    const personalParsed = parseCodexAuthJson(personalAuth);
    const staleBizParsed = parseCodexAuthJson(staleBizAuth);

    const mockHttp: HttpTransport = {
      async request(url, opts) {
        const headers = opts?.headers ?? {};
        const authHdr = headers.Authorization || headers.authorization || '';
        const acctHdr = headers['ChatGPT-Account-Id'] || '';
        if (url.includes('/backend-api/accounts')) {
          return { status: 200, headers: {}, body: JSON.stringify({ items: [{ id: 'ws-biz', name: 'Acme workspace' }] }) };
        }
        if (url.includes('/wham/usage')) {
          if (authHdr.includes(staleBizParsed.accessToken!)) {
            return {
              status: 401,
              headers: {},
              body: JSON.stringify({ error: { code: 'token_revoked' }, status: 401 }),
            };
          }
          if (authHdr.includes(personalParsed.accessToken!)) {
            return {
              status: 200,
              headers: {},
              body: JSON.stringify({
                plan_type: acctHdr === 'ws-biz' ? 'team' : 'plus',
                rate_limit: { primary_window: { used_percent: acctHdr === 'ws-biz' ? 7 : 19, reset_after_seconds: 3600 } },
              }),
            };
          }
        }
        if (url.endsWith('/rate-limit-reset-credits')) {
          return { status: 200, headers: {}, body: JSON.stringify({ credits: [] }) };
        }
        return { status: 404, headers: {}, body: '{}' };
      },
    };

    const mgr = new AccountSwitchManager({
      home: path.join(home, 'accsw'),
      osSecurity: new MemoryOsSecurityBackend(),
      http: mockHttp,
    });

    await fsp.writeFile(path.join(codexHome, 'auth.json'), staleBizAuth);
    const bizRec = await mgr.captureCurrentAccount('codex');
    // Force quarantine + backoff on Business slot
    const failedOnce = await mgr.getState({ refresh: true, forceRefresh: true });
    expect(failedOnce.providers.codex.accounts[0]?.account.quarantined).toBe(true);

    // Add living Personal Plus slot for the same user -> capture propagates fresh token to Business sibling
    await fsp.writeFile(path.join(codexHome, 'auth.json'), personalAuth);
    const personalRec = await mgr.captureCurrentAccount('codex');
    expect(personalRec.id).not.toBe(bizRec.id);

    const state = await mgr.getState({ refresh: true });
    const bizAfter = state.providers.codex.accounts.find((a) => a.account.id === bizRec.id)!;
    const personalAfter = state.providers.codex.accounts.find((a) => a.account.id === personalRec.id)!;
    expect(bizAfter.account.quarantined).toBe(false);
    expect(bizAfter.usage?.error).toBeUndefined();
    expect(bizAfter.usage?.fiveHour?.usedPct).toBe(7);
    expect(personalAfter.usage?.fiveHour?.usedPct).toBe(19);

    // Manually re-quarantine Business with stale token in vault -> refresh self-heals via Personal sibling
    await mgr.vault.saveSecret('codex', bizRec.id, staleBizAuth);
    await mgr.registry.mutate((draft) => {
      const b = draft.accounts.find((a) => a.id === bizRec.id);
      if (b) {
        b.quarantined = true;
        b.quarantineReason = 'token_revoked';
      }
    });
    const healedState = await mgr.getState({ refresh: true, forceRefresh: true });
    const healedBiz = healedState.providers.codex.accounts.find((a) => a.account.id === bizRec.id)!;
    expect(healedBiz.account.quarantined).toBe(false);
    expect(healedBiz.usage?.fiveHour?.usedPct).toBe(7);

    // Capturing a Business-pinned token does NOT overwrite the Personal sibling's vault
    const personalVaultBefore = await mgr.vault.loadSecret('codex', personalRec.id);
    await fsp.writeFile(path.join(codexHome, 'auth.json'), staleBizAuth);
    await mgr.captureCurrentAccount('codex');
    const personalVaultAfter = await mgr.vault.loadSecret('codex', personalRec.id);
    expect(personalVaultAfter).toBe(personalVaultBefore);
  });

  it('re-anchors active Business live auth after same-session refresh and leaves manual login untouched', async () => {
    const home = path.join(getAccswHome(), 'codex-refresh-anchor-test');
    const codexHome = path.join(home, 'codex-live');
    process.env.CODEX_HOME = codexHome;
    await fsp.mkdir(codexHome, { recursive: true });

    const personalInit = makeCodexAuth({
      email: 'anchor@company.com',
      userId: 'user-anchor',
      accountId: 'ws-personal',
      planType: 'plus',
      sessionId: 'authsess_same',
      expOffsetSec: 3600,
    });
    // A discovered workspace uses the personal session from the start. Independent logins stay separate.
    const staleBizSeed = retargetCodexAuthWorkspace(personalInit, 'ws-biz');

    const mockHttp: HttpTransport = {
      async request(url, opts) {
        const acctHdr = opts?.headers?.['ChatGPT-Account-Id'] || '';
        if (url.includes('/backend-api/accounts')) {
          return { status: 200, headers: {}, body: JSON.stringify({ items: [{ id: 'ws-biz', name: 'Acme workspace' }] }) };
        }
        if (url.includes('/wham/usage')) {
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              plan_type: acctHdr === 'ws-biz' ? 'team' : 'plus',
              rate_limit: { primary_window: { used_percent: acctHdr === 'ws-biz' ? 12 : 4, reset_after_seconds: 3600 } },
            }),
          };
        }
        if (url.endsWith('/rate-limit-reset-credits')) {
          return { status: 200, headers: {}, body: JSON.stringify({ credits: [] }) };
        }
        return { status: 404, headers: {}, body: '{}' };
      },
    };

    const mgr = new AccountSwitchManager({
      home: path.join(home, 'accsw'),
      osSecurity: new MemoryOsSecurityBackend(),
      http: mockHttp,
    });

    await fsp.writeFile(path.join(codexHome, 'auth.json'), staleBizSeed);
    const bizRec = await mgr.captureCurrentAccount('codex');
    await fsp.writeFile(path.join(codexHome, 'auth.json'), personalInit);
    const personalRec = await mgr.captureCurrentAccount('codex');

    // Switch active slot to Business workspace (now backed by shared Personal token + ws-biz account_id)
    await mgr.switchAccount('codex', bizRec.id, { force: true });
    expect(parseCodexAuthJson(await fsp.readFile(path.join(codexHome, 'auth.json'), 'utf8')).chatgptAccountId).toBe('ws-biz');

    // 1. Codex CLI auto-refreshes with SAME session_id, newer exp, and drifts tokens.account_id back to ws-personal
    const driftedRefresh = makeCodexAuth({
      email: 'anchor@company.com',
      userId: 'user-anchor',
      accountId: 'ws-personal',
      planType: 'plus',
      sessionId: 'authsess_same',
      expOffsetSec: 7200,
      sessionTag: 'refreshed-drifted',
    });
    await fsp.writeFile(path.join(codexHome, 'auth.json'), driftedRefresh);

    const stateAfterDrift = await mgr.getState({ refresh: true, forceRefresh: true });
    expect(stateAfterDrift.providers.codex.accounts.find((a) => a.account.id === bizRec.id)?.usage?.fiveHour?.usedPct).toBe(12);
    // Live auth.json is re-anchored back to ws-biz and uses refreshed accessToken
    const repairedLive = parseCodexAuthJson(await fsp.readFile(path.join(codexHome, 'auth.json'), 'utf8'));
    expect(repairedLive.chatgptAccountId).toBe('ws-biz');
    expect(repairedLive.accessToken).toBe(parseCodexAuthJson(driftedRefresh).accessToken);
    // Sibling Personal vault also received the refreshed accessToken while keeping ws-personal account_id
    const syncedPersonalVault = parseCodexAuthJson((await mgr.vault.loadSecret('codex', personalRec.id))!);
    expect(syncedPersonalVault.chatgptAccountId).toBe('ws-personal');
    expect(syncedPersonalVault.accessToken).toBe(repairedLive.accessToken);

    // 2. Normal same-workspace refresh (no drift) syncs and propagates without rewriting live auth.json
    const sameWsRefresh = makeCodexAuth({
      email: 'anchor@company.com',
      userId: 'user-anchor',
      accountId: 'ws-personal',
      planType: 'plus',
      sessionId: 'authsess_same',
      expOffsetSec: 10800,
      sessionTag: 'refreshed-clean',
    });
    const sameWsForBiz = retargetCodexAuthWorkspace(sameWsRefresh, 'ws-biz');
    await fsp.writeFile(path.join(codexHome, 'auth.json'), sameWsForBiz);
    await mgr.getState({ refresh: true, forceRefresh: true });
    const syncedPersonal2 = parseCodexAuthJson((await mgr.vault.loadSecret('codex', personalRec.id))!);
    expect(syncedPersonal2.accessToken).toBe(parseCodexAuthJson(sameWsRefresh).accessToken);

    // 3. Manual `codex login` (different session_id) must NOT be overwritten/re-anchored
    const manualLogin = makeCodexAuth({
      email: 'anchor@company.com',
      userId: 'user-anchor',
      accountId: 'ws-personal',
      planType: 'plus',
      sessionId: 'authsess_new_login',
      expOffsetSec: 14400,
      sessionTag: 'manual-relogin',
    });
    await fsp.writeFile(path.join(codexHome, 'auth.json'), manualLogin);
    const bizVaultBeforeManual = await mgr.vault.loadSecret('codex', bizRec.id);
    const syncResult = await mgr.codex.syncLivePayloadIfActive(bizRec, bizVaultBeforeManual!);
    expect(syncResult).toBeNull();
    const liveAfterManual = parseCodexAuthJson(await fsp.readFile(path.join(codexHome, 'auth.json'), 'utf8'));
    expect(liveAfterManual.chatgptAccountId).toBe('ws-personal');
    expect(liveAfterManual.sessionId).toBe('authsess_new_login');
  });

  it('detects Business-pinned access tokens, fetches Standard/Premium seats, and rejects workspace_mismatch', async () => {
    expect(normalizeCodexSeatTier('default')).toBe('Standard');
    expect(normalizeCodexSeatTier('prolite')).toBe('Premium');
    expect(normalizeCodexSeatTier('unknown')).toBeUndefined();

    // Token whose id_token still says plus/ws-personal, but refreshed access_token claims are pinned to team/ws-biz
    const hiddenTeamPin = JSON.stringify({
      auth_mode: 'chatgpt',
      OPENAI_API_KEY: null,
      tokens: {
        id_token: fakeJwt({
          email: 'mixed@company.com',
          'https://api.openai.com/auth': {
            chatgpt_user_id: 'user-mix',
            chatgpt_account_id: 'ws-personal',
            chatgpt_plan_type: 'plus',
          },
        }),
        access_token: fakeJwt({
          exp: Math.floor(Date.now() / 1000) + 3600,
          jti: 'pinned-at',
          'https://api.openai.com/auth': {
            chatgpt_user_id: 'user-mix',
            chatgpt_account_id: 'ws-biz',
            chatgpt_plan_type: 'team',
          },
        }),
        refresh_token: 'rt_mix',
        account_id: 'ws-personal',
      },
    });
    expect(isCodexBusinessPinnedToken(parseCodexAuthJson(hiddenTeamPin))).toBe(true);

    const bizAuth = makeCodexAuth({
      email: 'mixed@company.com',
      userId: 'user-mix',
      accountId: 'ws-biz',
      planType: 'team',
    });

    const home = path.join(getAccswHome(), 'codex-seat-mismatch-test');
    const codexHome = path.join(home, 'codex-live');
    process.env.CODEX_HOME = codexHome;
    await fsp.mkdir(codexHome, { recursive: true });

    let seatType = 'default';
    const mockHttp: HttpTransport = {
      async request(url, opts) {
        const acctHdr = opts?.headers?.['ChatGPT-Account-Id'] || '';
        const authHdr = opts?.headers?.Authorization || '';
        if (url.includes('/backend-api/accounts/ws-biz/users')) {
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({ items: [{ id: 'user-mix', role: 'standard-user', seat_type: seatType }] }),
          };
        }
        if (url.includes('/backend-api/accounts')) {
          return { status: 200, headers: {}, body: JSON.stringify({ items: [{ id: 'ws-biz', name: 'Acme workspace' }] }) };
        }
        if (url.includes('/wham/usage')) {
          // Simulate server returning ws-biz payload even though caller targeted ws-personal using hiddenTeamPin
          if (acctHdr === 'ws-personal' && authHdr.includes(parseCodexAuthJson(hiddenTeamPin).accessToken!)) {
            return {
              status: 200,
              headers: {},
              body: JSON.stringify({
                account_id: 'ws-biz',
                plan_type: 'team',
                rate_limit: { primary_window: { used_percent: 1, reset_after_seconds: 3600 } },
              }),
            };
          }
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              account_id: 'ws-biz',
              plan_type: 'team',
              rate_limit: { primary_window: { used_percent: 8, reset_after_seconds: 3600 } },
            }),
          };
        }
        if (url.endsWith('/rate-limit-reset-credits')) {
          return { status: 200, headers: {}, body: JSON.stringify({ credits: [] }) };
        }
        return { status: 404, headers: {}, body: '{}' };
      },
    };

    const mgr = new AccountSwitchManager({
      home: path.join(home, 'accsw'),
      osSecurity: new MemoryOsSecurityBackend(),
      http: mockHttp,
    });

    // Business slot captures Standard seat tier, then picks up Premium if upgraded
    await fsp.writeFile(path.join(codexHome, 'auth.json'), bizAuth);
    const bizRec = await mgr.captureCurrentAccount('codex');
    expect(bizRec.seatTier).toBe('Standard');

    seatType = 'prolite';
    await mgr.registry.mutate((draft) => {
      const b = draft.accounts.find((a) => a.id === bizRec.id);
      if (b) b.metadata = { ...b.metadata, seatCheckedAt: '2026-01-01T00:00:00Z' };
    });
    const upgradedState = await mgr.getState({ refresh: true, forceRefresh: true });
    const bizUpgraded = upgradedState.providers.codex.accounts.find((a) => a.account.id === bizRec.id)!;
    expect(bizUpgraded.account.seatTier).toBe('Premium');
    expect(bizUpgraded.usage?.seatTier).toBe('Premium');

    // Personal slot with polluted Business-pinned token previously labeled Business gets rejected & restored to Plus
    await fsp.writeFile(path.join(codexHome, 'auth.json'), hiddenTeamPin);
    const personalRec = await mgr.captureCurrentAccount('codex');
    await mgr.registry.mutate((draft) => {
      const p = draft.accounts.find((a) => a.id === personalRec.id);
      if (p) {
        p.plan = 'Business';
        p.seatTier = 'Standard';
      }
    });
    await mgr.usageStore.recordSuccess('codex', personalRec.id, {
      provider: 'codex',
      accountId: personalRec.id,
      plan: 'Business',
      fetchedAt: '2026-11-29T00:00:00Z',
      source: 'api',
    });

    const mismatchState = await mgr.getState({ refresh: true, forceRefresh: true });
    const repairedPersonal = mismatchState.providers.codex.accounts.find((a) => a.account.id === personalRec.id)!;
    expect(repairedPersonal.account.plan).toBe('Plus');
    expect(repairedPersonal.account.seatTier).toBeUndefined();
    expect(repairedPersonal.account.quarantined).toBe(true);
    expect(repairedPersonal.usage?.error).toBe('workspace_mismatch');
    expect(repairedPersonal.usage?.fiveHour).toBeUndefined();
  });

  it('auto-discovers paid Business workspaces on Personal add and skips free/deactivated/Business-pinned captures', async () => {
    const home = path.join(getAccswHome(), 'codex-auto-discover-test');
    const codexHome = path.join(home, 'codex-live');
    process.env.CODEX_HOME = codexHome;
    await fsp.mkdir(codexHome, { recursive: true });

    const personalAuth = makeCodexAuth({
      email: 'data03@company.com',
      userId: 'user-d03',
      accountId: 'ws-personal',
      planType: 'plus',
    });

    let accountsCheckCalls = 0;
    const mockHttp: HttpTransport = {
      async request(url) {
        if (url.includes('/backend-api/accounts/check/v4-2023-04-27')) {
          accountsCheckCalls += 1;
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              accounts: {
                default: {
                  account: { account_id: 'ws-personal', plan_type: 'plus', structure: 'personal', is_deactivated: false },
                  entitlement: { has_active_subscription: true },
                },
                'ws-personal': {
                  account: { account_id: 'ws-personal', plan_type: 'plus', structure: 'personal', is_deactivated: false },
                  entitlement: { has_active_subscription: true },
                },
                'ws-acme': {
                  account: {
                    account_id: 'ws-acme',
                    name: 'Acme workspace',
                    plan_type: 'team',
                    structure: 'workspace',
                    is_deactivated: false,
                  },
                  entitlement: { has_active_subscription: true, expires_at: '2026-12-28T15:10:57Z' },
                },
                'ws-free': {
                  account: {
                    account_id: 'ws-free',
                    name: 'Free Team',
                    plan_type: 'free',
                    structure: 'workspace',
                    is_deactivated: false,
                  },
                  entitlement: { has_active_subscription: false },
                },
                'ws-old': {
                  account: {
                    account_id: 'ws-old',
                    name: 'Closed Team',
                    plan_type: 'team',
                    structure: 'workspace',
                    is_deactivated: true,
                  },
                  entitlement: { has_active_subscription: true },
                },
              },
            }),
          };
        }
        if (url.includes('/backend-api/accounts/ws-acme/users')) {
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({ items: [{ id: 'user-d03', role: 'standard-user', seat_type: 'default' }] }),
          };
        }
        if (url.includes('/backend-api/accounts')) {
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({ items: [{ id: 'ws-personal', name: null }, { id: 'ws-acme', name: 'Acme workspace' }] }),
          };
        }
        return { status: 404, headers: {}, body: '{}' };
      },
    };

    const mgr = new AccountSwitchManager({
      home: path.join(home, 'accsw'),
      osSecurity: new MemoryOsSecurityBackend(),
      http: mockHttp,
    });

    await fsp.writeFile(path.join(codexHome, 'auth.json'), personalAuth);
    const added = await mgr.captureCurrentAccount('codex');
    expect(accountsCheckCalls).toBe(1);
    expect(added.plan).toBe('Plus');

    const reg1 = await mgr.registry.load();
    expect(reg1.providers.codex.activeAccountId).toBe(added.id);
    const codexAccounts1 = reg1.accounts.filter((a) => a.provider === 'codex');
    expect(codexAccounts1).toHaveLength(2);

    const biz = codexAccounts1.find((a) => a.externalIds.chatgptAccountId === 'ws-acme')!;
    expect(biz).toBeDefined();
    expect(biz.email).toBe('data03@company.com');
    expect(biz.displayName).toBe('Acme workspace');
    expect(biz.plan).toBe('Business');
    expect(biz.seatTier).toBe('Standard');
    expect(biz.quarantined).toBe(false);

    const bizRaw = await mgr.vault.loadSecret('codex', biz.id);
    expect(parseCodexAuthJson(bizRaw!).chatgptAccountId).toBe('ws-acme');

    // Repeating captureCurrentAccount is idempotent (keeps slot and addedAt)
    const addedAgain = await mgr.captureCurrentAccount('codex');
    expect(addedAgain.id).toBe(added.id);
    const reg2 = await mgr.registry.load();
    const codexAccounts2 = reg2.accounts.filter((a) => a.provider === 'codex');
    expect(codexAccounts2).toHaveLength(2);
    const bizAgain = codexAccounts2.find((a) => a.id === biz.id)!;
    expect(bizAgain.slot).toBe(biz.slot);
    expect(bizAgain.addedAt).toBe(biz.addedAt);

    // Business-pinned capture must NOT auto-discover other workspaces
    const pinnedAuth = makeCodexAuth({
      email: 'pinned@company.com',
      userId: 'user-pin',
      accountId: 'ws-pin-biz',
      planType: 'team',
    });
    const prevChecks = accountsCheckCalls;
    await fsp.writeFile(path.join(codexHome, 'auth.json'), pinnedAuth);
    await mgr.captureCurrentAccount('codex');
    expect(accountsCheckCalls).toBe(prevChecks);
  });

  it('imports isolated Codex auth into vault and live path, heals quarantine on success, and ignores stale in-flight 401', async () => {
    const home = path.join(getAccswHome(), 'codex-isolated-import-test');
    const codexHome = path.join(home, 'codex-live');
    process.env.CODEX_HOME = codexHome;
    await fsp.mkdir(codexHome, { recursive: true });

    const acc1Auth = makeCodexAuth({
      email: 'first@company.com',
      userId: 'user-first',
      accountId: 'ws-first',
      planType: 'plus',
      sessionTag: 'token-first',
    });
    const acc2OldAuth = makeCodexAuth({
      email: 'second@company.com',
      userId: 'user-second',
      accountId: 'ws-second',
      planType: 'plus',
      sessionTag: 'token-second-old',
    });
    const acc2FreshAuth = makeCodexAuth({
      email: 'second@company.com',
      userId: 'user-second',
      accountId: 'ws-second',
      planType: 'plus',
      sessionTag: 'token-second-fresh',
    });

    const acc2OldToken = parseCodexAuthJson(acc2OldAuth).accessToken!;
    let releaseStaleFailure!: () => void;
    const staleInFlight = new Promise<void>((resolve) => {
      releaseStaleFailure = resolve;
    });

    const mockHttp: HttpTransport = {
      async request(url, opts) {
        const authHdr = opts?.headers?.Authorization || '';
        if (url.includes('/backend-api/accounts/check/v4-2023-04-27')) {
          if (authHdr.includes(parseCodexAuthJson(acc2FreshAuth).accessToken!)) {
            return {
              status: 200,
              headers: {},
              body: JSON.stringify({
                accounts: {
                  'ws-second-biz': {
                    account: {
                      account_id: 'ws-second-biz',
                      name: 'Second Workspace',
                      plan_type: 'team',
                      structure: 'workspace',
                      is_deactivated: false,
                    },
                    entitlement: { has_active_subscription: true },
                  },
                },
              }),
            };
          }
          return { status: 200, headers: {}, body: JSON.stringify({ accounts: {} }) };
        }
        if (url.includes('/backend-api/accounts')) {
          return { status: 200, headers: {}, body: JSON.stringify({ items: [] }) };
        }
        if (url.includes('/wham/usage')) {
          if (authHdr.includes(acc2OldToken)) {
            await staleInFlight;
            return {
              status: 401,
              headers: {},
              body: JSON.stringify({ error: { code: 'token_revoked' } }),
            };
          }
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              plan_type: 'plus',
              rate_limit: { primary_window: { used_percent: 4, reset_after_seconds: 3600 } },
            }),
          };
        }
        if (url.endsWith('/rate-limit-reset-credits')) {
          return { status: 200, headers: {}, body: JSON.stringify({ credits: [] }) };
        }
        return { status: 404, headers: {}, body: '{}' };
      },
    };

    const mgr = new AccountSwitchManager({
      home: path.join(home, 'accsw'),
      osSecurity: new MemoryOsSecurityBackend(),
      http: mockHttp,
    });

    await fsp.writeFile(path.join(codexHome, 'auth.json'), acc1Auth);
    const first = await mgr.captureCurrentAccount('codex');
    await fsp.writeFile(path.join(codexHome, 'auth.json'), acc2OldAuth);
    const second = await mgr.captureCurrentAccount('codex');

    // Start refresh using acc2OldToken; while it is in flight, import fresh isolated acc2FreshAuth.
    const inflightRefresh = mgr.getState({ refresh: true, forceRefresh: true });
    await new Promise((r) => setTimeout(r, 25));

    const imported = await mgr.importCodexAuthRaw(acc2FreshAuth, { activateLive: true });
    expect(imported.id).toBe(second.id);
    expect(imported.slot).toBe(second.slot);

    // Live auth.json now holds acc2FreshAuth, while first account remains intact and unquarantined in vault
    const liveParsed = parseCodexAuthJson(await fsp.readFile(path.join(codexHome, 'auth.json'), 'utf8'));
    expect(liveParsed.chatgptAccountId).toBe('ws-second');
    expect(await mgr.vault.loadSecret('codex', first.id)).toBe(acc1Auth);

    // Sibling Business workspace was auto-discovered for isolated import too
    const regAfterImport = await mgr.registry.load();
    expect(regAfterImport.accounts.some((a) => a.externalIds.chatgptAccountId === 'ws-second-biz')).toBe(true);

    // Complete stale 401 response: must NOT re-quarantine or overwrite usage error on freshly replaced acc2
    releaseStaleFailure();
    await inflightRefresh;
    const stateAfterStale = await mgr.getState({ refresh: false });
    const acc2AfterStale = stateAfterStale.providers.codex.accounts.find((a) => a.account.id === second.id)!;
    expect(acc2AfterStale.account.quarantined).toBe(false);
    expect(acc2AfterStale.usage?.error).toBeUndefined();

    // Manually stick quarantined=true + stale reason, then verify successful fetch heals both
    await mgr.registry.mutate((draft) => {
      const target = draft.accounts.find((a) => a.id === second.id);
      if (target) {
        target.quarantined = true;
        target.quarantineReason = 'stale quarantine';
      }
    });
    const healedState = await mgr.getState({ refresh: true, forceRefresh: true });
    const healedAcc2 = healedState.providers.codex.accounts.find((a) => a.account.id === second.id)!;
    expect(healedAcc2.account.quarantined).toBe(false);
    expect(healedAcc2.account.quarantineReason).toBeUndefined();
  });
});
