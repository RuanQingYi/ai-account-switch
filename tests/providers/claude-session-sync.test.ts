import fsp from 'node:fs/promises';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  type HttpTransport,
  MemoryOsSecurityBackend,
  getAccountSessionDir,
  getAccswHome,
} from '../../packages/core/src/index.js';
import {
  AccountSwitchManager,
  isFresherClaudeLogin,
} from '../../packages/providers/src/index.js';

const ENV_KEYS = ['CLAUDE_CONFIG_DIR', 'CLAUDE_SECURESTORAGE_CONFIG_DIR', 'HOME', 'USERPROFILE'] as const;
const savedEnv = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));

afterEach(() => {
  for (const key of ENV_KEYS) {
    const value = savedEnv[key];
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

function creds(
  access: string,
  refresh: string,
  expiresAt: number,
  opts: { accountUuid?: string; extra?: Record<string, unknown> } = {},
): string {
  return JSON.stringify({
    claudeAiOauth: {
      accessToken: access,
      refreshToken: refresh,
      expiresAt,
      refreshTokenExpiresAt: Date.now() + 30 * 86_400_000,
      scopes: ['user:inference', 'user:profile'],
      ...(opts.accountUuid ? { accountUuid: opts.accountUuid } : {}),
    },
    ...opts.extra,
  });
}

interface Fixture {
  mgr: AccountSwitchManager;
  claudeDir: string;
  idA: string;
  sessionA: string;
  refreshTokensSent: string[];
  /** Replies for the next refresh calls, in order; an empty queue rotates to at-rotated/rt-rotated. */
  tokenReplies: Array<() => Promise<{ status: number; body: string }>>;
}

/** Account A (u-a) is captured first; account B (u-b) is captured last and stays the active Global account. */
async function setup(label: string, vaultA: string): Promise<Fixture> {
  const base = path.join(getAccswHome(), `claude-session-sync-${label}`);
  const claudeDir = path.join(base, 'live-claude');
  const userHome = path.join(base, 'user-home');
  await fsp.mkdir(claudeDir, { recursive: true });
  await fsp.mkdir(userHome, { recursive: true });
  process.env.CLAUDE_CONFIG_DIR = claudeDir;
  process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR = claudeDir;
  process.env.HOME = userHome;
  process.env.USERPROFILE = userHome;

  const refreshTokensSent: string[] = [];
  const tokenReplies: Fixture['tokenReplies'] = [];
  const http: HttpTransport = {
    async request(url, opts) {
      if (url.includes('/oauth/token')) {
        const body = JSON.parse(String(opts?.body ?? '{}')) as { refresh_token?: string };
        refreshTokensSent.push(body.refresh_token ?? '');
        const reply = tokenReplies.shift();
        if (reply) return { headers: {}, ...(await reply()) };
        return {
          status: 200,
          headers: {},
          body: JSON.stringify({ access_token: 'at-rotated', refresh_token: 'rt-rotated', expires_in: 3600 }),
        };
      }
      if (url.includes('/profile')) {
        return {
          status: 200,
          headers: {},
          body: JSON.stringify({ account: { uuid: 'u-a' }, organization: { rate_limit_tier: 'default_claude_max_5x' } }),
        };
      }
      return {
        status: 200,
        headers: {},
        body: JSON.stringify({ five_hour: { utilization: 10, resets_at: '2026-12-19T19:00:00Z' } }),
      };
    },
  };
  const mgr = new AccountSwitchManager({
    home: path.join(base, 'accsw'),
    osSecurity: new MemoryOsSecurityBackend(),
    http,
  });

  const capture = async (credentials: string, uuid: string, alias: string) => {
    await fsp.writeFile(path.join(claudeDir, '.credentials.json'), credentials);
    await fsp.writeFile(
      path.join(claudeDir, '.claude.json'),
      JSON.stringify({ oauthAccount: { accountUuid: uuid, emailAddress: `${alias}@example.com` } }),
    );
    return mgr.captureCurrentAccount('claude', { alias });
  };
  const accA = await capture(vaultA, 'u-a', 'alpha');
  await capture(creds('at-b', 'rt-b', Date.now() + 3600_000, { accountUuid: 'u-b' }), 'u-b', 'beta');

  const sessionA = getAccountSessionDir(path.join(base, 'accsw'), 'claude', accA.id);
  await fsp.mkdir(sessionA, { recursive: true });
  return { mgr, claudeDir, idA: accA.id, sessionA, refreshTokensSent, tokenReplies };
}

async function vaultLogin(mgr: AccountSwitchManager, id: string) {
  const raw = await mgr.vault.loadSecret('claude', id);
  const payload = JSON.parse(raw ?? '{}') as { credentialsRaw: string };
  return JSON.parse(payload.credentialsRaw).claudeAiOauth as { accessToken: string; refreshToken: string };
}

async function fileLogin(file: string) {
  return JSON.parse(await fsp.readFile(file, 'utf8')) as {
    claudeAiOauth: { accessToken: string; refreshToken: string };
    [key: string]: unknown;
  };
}

/** Launches account A isolated with a node child that records the refresh token it finds, then optionally writes a new login. */
async function launchA(fx: Fixture, writeOnRun?: string): Promise<string> {
  const marker = path.join(fx.sessionA, '..', `seen-${path.basename(fx.sessionA)}.txt`);
  const script = `
    const fs = require('node:fs');
    const file = require('node:path').join(process.env.CLAUDE_CONFIG_DIR, '.credentials.json');
    fs.writeFileSync(${JSON.stringify(marker)}, JSON.parse(fs.readFileSync(file, 'utf8')).claudeAiOauth.refreshToken);
    ${writeOnRun ? `fs.writeFileSync(file, ${JSON.stringify(writeOnRun)});` : ''}
  `;
  const code = await fx.mgr.launchSession('claude', fx.idA, ['-e', script], {
    strictIsolation: true,
    shareHistory: false,
    executable: process.execPath,
  });
  expect(code).toBe(0);
  return fsp.readFile(marker, 'utf8');
}

describe('isFresherClaudeLogin', () => {
  const now = Date.now();
  const older = creds('at-1', 'rt-1', now + 1000);
  const newer = creds('at-2', 'rt-2', now + 9000);
  it.each([
    ['newer login over an older one', newer, older, true],
    ['older login over a newer one', older, newer, false],
    ['identical login', older, older, false],
    ['any usable login over a cleared one', older, creds('', '', 0), true],
    ['any usable login over a missing copy', older, null, true],
    ['a cleared login over anything', creds('', '', 0), older, false],
    ['an OAuth login over an API key', newer, 'sk-ant-api03-key', false],
    [
      'an OAuth login over a setup token',
      newer,
      JSON.stringify({ claudeAiOauth: { accessToken: 'sk-ant-oat01-x', scopes: ['user:inference'] } }),
      false,
    ],
    ['a login with an expiry over one without', newer, JSON.stringify({ claudeAiOauth: { accessToken: 'at-0', refreshToken: 'rt-0' } }), true],
    ['a login without an expiry over anything', JSON.stringify({ claudeAiOauth: { accessToken: 'at-0', refreshToken: 'rt-0' } }), older, false],
  ])('%s', (_label, candidate, current, expected) => {
    expect(isFresherClaudeLogin(candidate, current)).toBe(expected);
  });
});

describe('Claude isolated session login sync', () => {
  it('keeps a fresher login the isolated session refreshed and adopts it into the vault', async () => {
    const fx = await setup('launch-fresher', creds('at-a1', 'rt-a1', Date.now() + 3600_000, { accountUuid: 'u-a' }));
    await fsp.writeFile(
      path.join(fx.sessionA, '.credentials.json'),
      creds('at-s', 'rt-s', Date.now() + 3 * 3600_000, { accountUuid: 'u-a' }),
    );

    expect(await launchA(fx)).toBe('rt-s');
    expect((await vaultLogin(fx.mgr, fx.idA)).refreshToken).toBe('rt-s');
  });

  it('reseeds a session whose login Claude Code cleared after a failed refresh', async () => {
    const fx = await setup('launch-cleared', creds('at-a1', 'rt-a1', Date.now() + 3600_000, { accountUuid: 'u-a' }));
    await fsp.writeFile(path.join(fx.sessionA, '.credentials.json'), creds('', '', 0, { accountUuid: 'u-a' }));

    expect(await launchA(fx)).toBe('rt-a1');
    expect((await vaultLogin(fx.mgr, fx.idA)).refreshToken).toBe('rt-a1');
  });

  it('reseeds a session holding an older login', async () => {
    const fx = await setup('launch-older', creds('at-a1', 'rt-a1', Date.now() + 3600_000, { accountUuid: 'u-a' }));
    await fsp.writeFile(
      path.join(fx.sessionA, '.credentials.json'),
      creds('at-old', 'rt-old', Date.now() - 3600_000, { accountUuid: 'u-a' }),
    );

    expect(await launchA(fx)).toBe('rt-a1');
  });

  it('never adopts a login of another account found in the session folder', async () => {
    const fx = await setup('launch-other', creds('at-a1', 'rt-a1', Date.now() + 3600_000, { accountUuid: 'u-a' }));
    await fsp.writeFile(
      path.join(fx.sessionA, '.credentials.json'),
      creds('at-x', 'rt-x', Date.now() + 3 * 3600_000, { accountUuid: 'u-other' }),
    );

    expect(await launchA(fx)).toBe('rt-a1');
    expect((await vaultLogin(fx.mgr, fx.idA)).refreshToken).toBe('rt-a1');
  });

  it('never adopts a session login that names no account', async () => {
    const fx = await setup('launch-anonymous', creds('at-a1', 'rt-a1', Date.now() + 3600_000, { accountUuid: 'u-a' }));
    await fsp.writeFile(path.join(fx.sessionA, '.credentials.json'), creds('at-n', 'rt-n', Date.now() + 3 * 3600_000));

    expect(await launchA(fx)).toBe('rt-a1');
    expect((await vaultLogin(fx.mgr, fx.idA)).refreshToken).toBe('rt-a1');
  });

  it('adopts into the vault a login the session refreshed while it ran', async () => {
    const fx = await setup('exit-adopt', creds('at-a1', 'rt-a1', Date.now() + 3600_000, { accountUuid: 'u-a' }));
    const refreshedDuringRun = creds('at-run', 'rt-run', Date.now() + 5 * 3600_000, { accountUuid: 'u-a' });

    expect(await launchA(fx, refreshedDuringRun)).toBe('rt-a1');
    expect((await vaultLogin(fx.mgr, fx.idA)).refreshToken).toBe('rt-run');
  });

  it('refreshes an inactive account with the session refresh token instead of the spent vault one', async () => {
    const fx = await setup('poll-adopt', creds('at-a-old', 'rt-a-old', Date.now() - 120_000, { accountUuid: 'u-a' }));
    await fsp.writeFile(
      path.join(fx.sessionA, '.credentials.json'),
      creds('at-s', 'rt-s-fresher', Date.now() - 10_000, { accountUuid: 'u-a' }),
    );

    await fx.mgr.getState({ refresh: true, forceRefresh: true, provider: 'claude' });

    expect(fx.refreshTokensSent).toEqual(['rt-s-fresher']);
    expect((await vaultLogin(fx.mgr, fx.idA)).refreshToken).toBe('rt-rotated');
    expect((await fileLogin(path.join(fx.sessionA, '.credentials.json'))).claudeAiOauth.refreshToken).toBe('rt-rotated');
  });

  it('writes a vault rotation into an isolated session that still holds the spent refresh token', async () => {
    const spent = creds('at-a-old', 'rt-a-old', Date.now() - 120_000, {
      accountUuid: 'u-a',
      extra: { mcpOAuth: { server: { token: 'session-mcp' } } },
    });
    const fx = await setup('poll-push', spent);
    await fsp.writeFile(path.join(fx.sessionA, '.credentials.json'), spent);

    await fx.mgr.getState({ refresh: true, forceRefresh: true, provider: 'claude' });

    expect(fx.refreshTokensSent).toEqual(['rt-a-old']);
    const session = await fileLogin(path.join(fx.sessionA, '.credentials.json'));
    expect(session.claudeAiOauth.accessToken).toBe('at-rotated');
    expect(session.claudeAiOauth.refreshToken).toBe('rt-rotated');
    expect(session.mcpOAuth).toEqual({ server: { token: 'session-mcp' } });
  });

  it('never writes a vault rotation over another account logged in inside the session folder', async () => {
    const fx = await setup('poll-push-other', creds('at-a-old', 'rt-a-old', Date.now() - 120_000, { accountUuid: 'u-a' }));
    const sessionCreds = path.join(fx.sessionA, '.credentials.json');
    await fsp.writeFile(sessionCreds, creds('at-x', 'rt-x', Date.now() - 200_000, { accountUuid: 'u-other' }));

    await fx.mgr.getState({ refresh: true, forceRefresh: true, provider: 'claude' });

    expect(fx.refreshTokensSent).toEqual(['rt-a-old']);
    expect((await fileLogin(sessionCreds)).claudeAiOauth.refreshToken).toBe('rt-x');
  });

  it('recovers instead of quarantining when Claude Code spends the token inside the session first', async () => {
    const spent = creds('at-a-old', 'rt-a-old', Date.now() - 120_000, { accountUuid: 'u-a' });
    const fx = await setup('poll-race', spent);
    const sessionCreds = path.join(fx.sessionA, '.credentials.json');
    await fsp.writeFile(sessionCreds, spent);
    fx.tokenReplies.push(async () => {
      // Claude Code won the race: its new login is on disk and the token accsw sent is spent
      await fsp.writeFile(sessionCreds, creds('at-s', 'rt-s-race', Date.now() + 3 * 3600_000, { accountUuid: 'u-a' }));
      return { status: 400, body: JSON.stringify({ error: 'invalid_grant' }) };
    });

    await fx.mgr.getState({ refresh: true, forceRefresh: true, provider: 'claude' });

    expect(fx.refreshTokensSent).toEqual(['rt-a-old']);
    expect((await vaultLogin(fx.mgr, fx.idA)).refreshToken).toBe('rt-s-race');
    const acc = (await fx.mgr.registry.load()).accounts.find((a) => a.id === fx.idA);
    expect(acc?.quarantined).toBeFalsy();
  });

  it('lifts an invalid_grant quarantine once a launch adopts the working session login', async () => {
    const fx = await setup('launch-quarantine', creds('at-a1', 'rt-a1', Date.now() + 3600_000, { accountUuid: 'u-a' }));
    await fx.mgr.registry.mutate((draft) => {
      const found = draft.accounts.find((a) => a.id === fx.idA);
      if (found) {
        found.quarantined = true;
        found.quarantineReason = 'invalid_grant';
      }
    });
    await fsp.writeFile(
      path.join(fx.sessionA, '.credentials.json'),
      creds('at-s', 'rt-s', Date.now() + 3 * 3600_000, { accountUuid: 'u-a' }),
    );

    await launchA(fx);

    const acc = (await fx.mgr.registry.load()).accounts.find((a) => a.id === fx.idA);
    expect(acc?.quarantined).toBe(false);
    expect(acc?.quarantineReason).toBeUndefined();
  });

  it('never lets an older login overwrite a newer one Claude Code wrote to the live store', async () => {
    const fx = await setup('persist-guard', creds('at-a1', 'rt-a1', Date.now() + 3600_000, { accountUuid: 'u-a' }));
    const accB = (await fx.mgr.registry.load()).accounts.find(
      (a) => a.provider === 'claude' && a.id !== fx.idA,
    );
    expect(accB).toBeDefined();
    const payloadWith = (credentialsRaw: string) =>
      JSON.stringify({ credentialsRaw, oauthAccount: { accountUuid: 'u-b' } });
    const liveFile = path.join(fx.claudeDir, '.credentials.json');

    await fx.mgr.claude.persistActivePayload(
      accB!,
      payloadWith(creds('at-b-old', 'rt-b-old', Date.now() + 600_000, { accountUuid: 'u-b' })),
    );
    expect((await fileLogin(liveFile)).claudeAiOauth.refreshToken).toBe('rt-b');

    await fx.mgr.claude.persistActivePayload(
      accB!,
      payloadWith(creds('at-b-new', 'rt-b-new', Date.now() + 5 * 3600_000, { accountUuid: 'u-b' })),
    );
    expect((await fileLogin(liveFile)).claudeAiOauth.refreshToken).toBe('rt-b-new');
  });

  it('switching to an account puts its fresher isolated-session login into the live store', async () => {
    const fx = await setup('switch-adopt', creds('at-a1', 'rt-a1', Date.now() + 3600_000, { accountUuid: 'u-a' }));
    await fsp.writeFile(
      path.join(fx.sessionA, '.credentials.json'),
      creds('at-s', 'rt-s', Date.now() + 3 * 3600_000, { accountUuid: 'u-a' }),
    );

    const res = await fx.mgr.switchAccount('claude', fx.idA);
    expect(res.switched).toBe(true);

    expect((await fileLogin(path.join(fx.claudeDir, '.credentials.json'))).claudeAiOauth.refreshToken).toBe('rt-s');
    expect((await vaultLogin(fx.mgr, fx.idA)).refreshToken).toBe('rt-s');
  });
});
