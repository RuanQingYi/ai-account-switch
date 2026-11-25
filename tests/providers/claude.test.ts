import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { type HttpTransport, MemoryOsSecurityBackend, getAccswHome } from '../../packages/core/src/index.js';
import {
  AccountSwitchManager,
  getClaudeOAuthKeychainService,
  mapClaudePlanLabel,
  mergeSharedCredentialFields,
  prepareClaudeSessionDir,
  refreshClaudeWithGate,
} from '../../packages/providers/src/index.js';

function makeClaudeCreds(access: string, refresh: string, extra: Record<string, unknown> = {}) {
  return JSON.stringify({
    claudeAiOauth: {
      accessToken: access,
      refreshToken: refresh,
      expiresAt: Date.now() + 3600_000,
      refreshTokenExpiresAt: Date.now() + 30 * 86_400_000,
      scopes: ['user:inference', 'user:profile'],
    },
    ...extra,
  });
}

describe('ClaudeAdapter & Claude mechanics', () => {
  it('preserves SHARED_CREDENTIAL_KEYS and patches only oauthAccount in .claude.json', async () => {
    const home = path.join(getAccswHome(), 'claude-test-1');
    const claudeDir = path.join(home, 'live-claude');
    process.env.CLAUDE_CONFIG_DIR = claudeDir;
    process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR = claudeDir;

    await fsp.mkdir(claudeDir, { recursive: true });
    await fsp.writeFile(
      path.join(claudeDir, '.credentials.json'),
      makeClaudeCreds('at-1', 'rt-1', {
        mcpOAuth: { serverA: { token: 'keep-me' } },
        pluginSecrets: { p1: 'secret' },
        trustedDeviceToken: 'device-1',
      }),
    );
    await fsp.writeFile(
      path.join(claudeDir, '.claude.json'),
      JSON.stringify({
        numStartups: 42,
        oauthAccount: { accountUuid: 'u1', emailAddress: 'one@example.com' },
      }),
    );

    const mockHttp: HttpTransport = {
      async request(url) {
        if (url.includes('/profile')) {
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              account: { uuid: 'u1', email: 'one@example.com' },
              organization: { rate_limit_tier: 'default_claude_max_5x' },
            }),
          };
        }
        return {
          status: 200,
          headers: {},
          body: JSON.stringify({
            five_hour: { utilization: 25, resets_at: '2026-11-25T19:00:00Z' },
            seven_day: { utilization: 10, resets_at: '2026-11-30T00:00:00Z' },
          }),
        };
      },
    };

    const mgr = new AccountSwitchManager({
      home: path.join(home, 'accsw'),
      osSecurity: new MemoryOsSecurityBackend(),
      http: mockHttp,
    });

    const acc1 = await mgr.captureCurrentAccount('claude', { alias: 'first' });
    expect(acc1.plan).toBe('Max 5x');

    // Simulate signing into account 2
    await fsp.writeFile(
      path.join(claudeDir, '.credentials.json'),
      makeClaudeCreds('at-2', 'rt-2', {
        mcpOAuth: { serverA: { token: 'newer-live-mcp' } },
        trustedDeviceToken: 'device-2',
      }),
    );
    await fsp.writeFile(
      path.join(claudeDir, '.claude.json'),
      JSON.stringify({
        numStartups: 42,
        oauthAccount: { accountUuid: 'u2', emailAddress: 'two@example.com' },
      }),
    );
    const acc2 = await mgr.captureCurrentAccount('claude', { alias: 'second' });
    expect(acc2.email).toBe('two@example.com');

    // Switch back to first account -> keeps live mcpOAuth, restores u1 oauthAccount, keeps numStartups
    const res = await mgr.switchAccount('claude', 'first');
    expect(res.switched).toBe(true);
    expect(res.impact).toBe('hot');

    const liveCreds = JSON.parse(
      await fsp.readFile(path.join(claudeDir, '.credentials.json'), 'utf8'),
    );
    expect(liveCreds.claudeAiOauth.accessToken).toBe('at-1');
    expect(liveCreds.mcpOAuth.serverA.token).toBe('newer-live-mcp');
    expect(liveCreds.trustedDeviceToken).toBe('device-1');

    const liveCfg = JSON.parse(await fsp.readFile(path.join(claudeDir, '.claude.json'), 'utf8'));
    expect(liveCfg.numStartups).toBe(42);
    expect(liveCfg.oauthAccount.emailAddress).toBe('one@example.com');

    // Prepare isolated session dir
    const sessionDir = await prepareClaudeSessionDir({
      home: path.join(home, 'accsw'),
      account: acc2,
      payload: {
        credentialsRaw: makeClaudeCreds('at-2', 'rt-2'),
        oauthAccount: { emailAddress: 'two@example.com', accountUuid: 'u2' },
      },
      shareHistory: false,
      liveCredentialsRaw: JSON.stringify(liveCreds),
    });
    expect(fs.existsSync(path.join(sessionDir, '.credentials.json'))).toBe(true);
  });

  it('serializes refresh consume gate and quarantines on invalid_grant', async () => {
    let postCalls = 0;
    const mockHttp: HttpTransport = {
      async request() {
        postCalls += 1;
        return {
          status: 400,
          headers: {},
          body: JSON.stringify({ error: 'invalid_grant' }),
        };
      },
    };
    const raw = makeClaudeCreds('expired', 'dead-rt');
    const [r1, r2] = await Promise.all([
      refreshClaudeWithGate('same-id', async () => raw, async () => {}, mockHttp),
      refreshClaudeWithGate('same-id', async () => raw, async () => {}, mockHttp),
    ]);
    expect(postCalls).toBe(1);
    expect(r1.error).toBe('invalid_grant');
    expect(r2.error).toBe('invalid_grant');
  });

  it('merges shared credential fields cleanly', () => {
    const merged = JSON.parse(
      mergeSharedCredentialFields(
        makeClaudeCreds('t1', 'r1', { mcpOAuth: { old: true }, trustedDeviceToken: 't-dev' }),
        makeClaudeCreds('t2', 'r2', { mcpOAuth: { fresh: true }, pluginSecrets: { k: 'v' } }),
      ),
    );
    expect(merged.mcpOAuth).toEqual({ fresh: true });
    expect(merged.pluginSecrets).toEqual({ k: 'v' });
    expect(merged.trustedDeviceToken).toBe('t-dev');
  });

  it('computes Claude OAuth keychain service name with pure ESM crypto', () => {
    const prevCfg = process.env.CLAUDE_CONFIG_DIR;
    const prevSec = process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR;
    try {
      delete process.env.CLAUDE_CONFIG_DIR;
      delete process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR;
      expect(getClaudeOAuthKeychainService()).toBe('Claude Code-credentials');

      process.env.CLAUDE_CONFIG_DIR = path.join(getAccswHome(), 'custom-claude-profile');
      expect(getClaudeOAuthKeychainService()).toMatch(/^Claude Code-credentials-[0-9a-f]{8}$/);
    } finally {
      if (prevCfg === undefined) delete process.env.CLAUDE_CONFIG_DIR;
      else process.env.CLAUDE_CONFIG_DIR = prevCfg;
      if (prevSec === undefined) delete process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR;
      else process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR = prevSec;
    }
  });

  it('syncs fresher live Claude token into vault before usage fetch and writes rotated active token back to live store', async () => {
    const home = path.join(getAccswHome(), 'claude-sync-test');
    const claudeDir = path.join(home, 'live-claude');
    process.env.CLAUDE_CONFIG_DIR = claudeDir;
    process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR = claudeDir;

    await fsp.mkdir(claudeDir, { recursive: true });
    // Capture account with an expired access token so fetchUsage will rotate it
    await fsp.writeFile(
      path.join(claudeDir, '.credentials.json'),
      JSON.stringify({
        claudeAiOauth: {
          accessToken: 'at-old',
          refreshToken: 'rt-old',
          expiresAt: Date.now() - 60_000,
          scopes: ['user:inference', 'user:profile'],
        },
        mcpOAuth: { keepServer: { token: 'shared-mcp-secret' } },
      }),
    );
    await fsp.writeFile(
      path.join(claudeDir, '.claude.json'),
      JSON.stringify({
        oauthAccount: { accountUuid: 'u-sync', emailAddress: 'sync@example.com' },
      }),
    );

    const seenRefreshTokens: string[] = [];
    const mockHttp: HttpTransport = {
      async request(url, opts) {
        if (url.includes('/oauth/token')) {
          const body = JSON.parse(String(opts?.body ?? '{}')) as { refresh_token?: string };
          seenRefreshTokens.push(body.refresh_token ?? '');
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              access_token: 'at-rotated',
              refresh_token: 'rt-rotated',
              expires_in: 3600,
            }),
          };
        }
        if (url.includes('/profile')) {
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              account: { uuid: 'u-sync', email: 'sync@example.com' },
              organization: { rate_limit_tier: 'default_claude_max_5x' },
            }),
          };
        }
        return {
          status: 200,
          headers: {},
          body: JSON.stringify({
            five_hour: { utilization: 10, resets_at: '2026-11-25T19:00:00Z' },
          }),
        };
      },
    };

    const mgr = new AccountSwitchManager({
      home: path.join(home, 'accsw'),
      osSecurity: new MemoryOsSecurityBackend(),
      http: mockHttp,
    });

    await mgr.captureCurrentAccount('claude', { alias: 'sync-acc' });

    // Simulate Claude Code refreshing its own live credential independently before accsw polls
    await fsp.writeFile(
      path.join(claudeDir, '.credentials.json'),
      JSON.stringify({
        claudeAiOauth: {
          accessToken: 'at-cli-expired',
          refreshToken: 'rt-cli-fresher',
          expiresAt: Date.now() - 10_000,
          scopes: ['user:inference', 'user:profile'],
        },
        mcpOAuth: { keepServer: { token: 'shared-mcp-secret' } },
      }),
    );

    await mgr.getState({ refresh: true, forceRefresh: true, provider: 'claude' });

    // Must have synced the fresher live refresh token instead of consuming stale 'rt-old'
    expect(seenRefreshTokens).toEqual(['rt-cli-fresher']);

    // And must have written the newly rotated token back to live .credentials.json while preserving mcpOAuth
    const liveAfter = JSON.parse(
      await fsp.readFile(path.join(claudeDir, '.credentials.json'), 'utf8'),
    );
    expect(liveAfter.claudeAiOauth.accessToken).toBe('at-rotated');
    expect(liveAfter.claudeAiOauth.refreshToken).toBe('rt-rotated');
    expect(liveAfter.mcpOAuth).toEqual({ keepServer: { token: 'shared-mcp-secret' } });
  });

  it('classifies Claude Team and Enterprise orgs ahead of default_claude_max_5x rate_limit_tier', () => {
    expect(mapClaudePlanLabel('default_claude_max_5x', 'claude_team', 'active')).toBe('Team');
    expect(mapClaudePlanLabel('default_claude_max_5x', 'claude_enterprise', 'active')).toBe('Enterprise');
    expect(mapClaudePlanLabel('default_claude_max_5x', undefined, 'active')).toBe('Max 5x');
    expect(mapClaudePlanLabel('default_claude_max_20x', undefined, 'active')).toBe('Ultra');
    expect(mapClaudePlanLabel('default_claude_max_5x', 'claude_team', 'canceled')).toBe('Free');
  });
});
