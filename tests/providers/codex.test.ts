import fsp from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { type HttpTransport, MemoryOsSecurityBackend, getAccswHome } from '../../packages/core/src/index.js';
import {
  AccountSwitchManager,
  convertCpaJsonToStandardCodexAuth,
  convertStandardCodexAuthToCpaJson,
  detectCodexAppBinary,
  launchCodexApp,
  parseCodexAuthJson,
  readLocalCodexRolloutUsage,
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
  const accessToken = fakeJwt({ exp: Math.floor(Date.now() / 1000) + 3600 });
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
});
