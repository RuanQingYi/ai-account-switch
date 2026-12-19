import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { type HttpTransport, MemoryOsSecurityBackend, getAccswHome } from '../../packages/core/src/index.js';
import {
  AccountSwitchManager,
  CLAUDE_USAGE_URL,
  fetchClaudeUsage,
  getClaudeOAuthKeychainService,
  mapClaudePlanLabel,
  mapClaudeSeatTier,
  mergeSharedCredentialFields,
  claudeUsageUserAgent,
  parseClaudeResetCredits,
  patchClaudeGlobalConfig,
  prepareClaudeSessionDir,
  refreshClaudeWithGate,
  syncClaudeProjectMemory,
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
      sourceHome: claudeDir,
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

  it('requests cedar_ember=1 on /api/oauth/usage and parses available, used, and paused grants', async () => {
    const requestedUrls: string[] = [];
    const transport = {
      async request(url: string) {
        requestedUrls.push(url);
        return {
          status: 200,
          headers: {},
          body: JSON.stringify({
            five_hour: { utilization: 18, resets_at: '2026-11-26T12:00:00Z' },
            seven_day: { utilization: 42, resets_at: '2026-12-01T00:00:00Z' },
            cedar_ember: {
              eligible: true,
              grants: [
                {
                  id: 'launch-2610-fable',
                  label: 'New model launch: one Fable reset',
                  clears: ['fable'],
                  resets_left: 1,
                  usable_now: true,
                  paused: false,
                  ends_at: '2026-12-15T00:00:00Z',
                },
                {
                  id: 'grant-used-7d',
                  label: 'Used 7d reset',
                  clears: ['seven_day'],
                  resets_left: 0,
                  usable_now: false,
                  paused: false,
                  ends_at: '2026-12-10T00:00:00Z',
                },
                {
                  id: 'grant-paused-5h',
                  label: 'Paused 5h reset',
                  clears: ['five_hour'],
                  resets_left: 2,
                  usable_now: false,
                  paused: true,
                  ends_at: '2026-12-20T00:00:00Z',
                },
              ],
            },
          }),
        };
      },
    };

    const credentialsRaw = JSON.stringify({
      claudeAiOauth: {
        accessToken: 'sk-ant-oat01-test-token',
        refreshToken: 'sk-ant-ort01-test-refresh',
        expiresAt: Date.now() + 3_600_000,
      },
    });
    const snapshot = await fetchClaudeUsage('acct-1', credentialsRaw, transport);

    expect(CLAUDE_USAGE_URL).toBe('https://api.anthropic.com/api/oauth/usage?cedar_ember=1');
    expect(requestedUrls).toEqual(['https://api.anthropic.com/api/oauth/usage?cedar_ember=1']);
    expect(snapshot.resetCredits).toEqual({
      availableCount: 1,
      cards: [
        {
          id: 'launch-2610-fable',
          status: 'available',
          expiresAt: '2026-12-15T00:00:00Z',
          title: 'New model launch: one Fable reset',
          resetsLeft: 1,
          usableNow: true,
          clears: ['fable'],
          kind: 'fable',
        },
        {
          id: 'grant-used-7d',
          status: 'used',
          expiresAt: '2026-12-10T00:00:00Z',
          title: 'Used 7d reset',
          resetsLeft: 0,
          usableNow: false,
          clears: ['seven_day'],
          kind: '7d',
        },
        {
          id: 'grant-paused-5h',
          status: 'paused',
          expiresAt: '2026-12-20T00:00:00Z',
          title: 'Paused 5h reset',
          resetsLeft: 2,
          usableNow: false,
          clears: ['five_hour'],
          kind: '5h',
        },
      ],
    });
  });

  it('asks the usage endpoint as the installed Claude Code CLI, which is the only client it reports grants to', () => {
    expect(claudeUsageUserAgent('2.1.353 (Claude Code)\n')).toBe('claude-cli/2.1.353 (external, cli)');
    expect(claudeUsageUserAgent(undefined)).toBe('accsw/1.0');
    expect(claudeUsageUserAgent('command not found')).toBe('accsw/1.0');
  });

  it('reports unknown, not zero, when the endpoint withholds grants, and names what each grant resets', () => {
    expect(parseClaudeResetCredits({ eligible: false, ineligible_reason: 'surface', grants: [] })).toBeUndefined();
    expect(parseClaudeResetCredits({ eligible: false, ineligible_reason: 'cli_version', grants: [] })).toBeUndefined();
    expect(parseClaudeResetCredits({ eligible: false, ineligible_reason: 'no_grant', grants: [] }))
      .toEqual({ availableCount: 0, cards: [] });
    const kinds = parseClaudeResetCredits({
      eligible: true,
      grants: [
        { id: 'a', label: 'New model launch: one Fable reset', clears: ['five_hour', 'seven_day_overage_included'], resets_left: 1, usable_now: true },
        { id: 'b', label: 'Full reset', clears: ['five_hour', 'seven_day'], resets_left: 1, usable_now: true },
        { id: 'c', clears: ['five_hour'], resets_left: 1, usable_now: true },
        { id: 'd', clears: ['seven_day'], resets_left: 1, usable_now: true },
      ],
    });
    expect(kinds?.availableCount).toBe(4);
    expect(kinds?.cards?.map((card) => card.kind)).toEqual(['fable', 'full', '5h', '7d']);
  });

  it('handles empty cedar_ember grants and missing cedar_ember payload', () => {
    expect(parseClaudeResetCredits({ eligible: false, grants: [] })).toEqual({
      availableCount: 0,
      cards: [],
    });
    expect(parseClaudeResetCredits(undefined)).toBeUndefined();
    expect(parseClaudeResetCredits(null)).toBeUndefined();
  });

  it('maps Claude Team/Enterprise seat tier cleanly and captures seatTier from profile', async () => {
    expect(mapClaudeSeatTier('team_tier_1', 'default_claude_max_5x', 'claude_team')).toBe('Premium');
    expect(mapClaudeSeatTier(undefined, 'default_raven', 'claude_team')).toBe('Standard');
    expect(mapClaudeSeatTier('team_tier_0', undefined, 'claude_team')).toBe('Standard');
    expect(mapClaudeSeatTier(undefined, 'default_claude_ai', 'claude_pro')).toBeUndefined();

    const home = path.join(getAccswHome(), 'claude-seat-test');
    const claudeDir = path.join(home, 'live-claude');
    process.env.CLAUDE_CONFIG_DIR = claudeDir;
    process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR = claudeDir;
    await fsp.mkdir(claudeDir, { recursive: true });
    await fsp.writeFile(path.join(claudeDir, '.credentials.json'), makeClaudeCreds('at-team', 'rt-team'));
    await fsp.writeFile(
      path.join(claudeDir, '.claude.json'),
      JSON.stringify({ oauthAccount: { accountUuid: 'u-team', emailAddress: 't@org.test', organizationUuid: 'org-t' } }),
    );

    const mockHttp: HttpTransport = {
      async request(url) {
        if (url.includes('/profile')) {
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              account: { uuid: 'u-team', email: 't@org.test' },
              organization: {
                uuid: 'org-t',
                organization_type: 'claude_team',
                rate_limit_tier: 'default_claude_max_5x',
                seat_tier: 'team_tier_1',
              },
            }),
          };
        }
        return {
          status: 200,
          headers: {},
          body: JSON.stringify({
            five_hour: { utilization: 15, resets_at: '2026-11-30T10:00:00Z' },
            seven_day: { utilization: 40, resets_at: '2026-12-05T00:00:00Z' },
          }),
        };
      },
    };

    const mgr = new AccountSwitchManager({
      home: path.join(home, 'accsw'),
      osSecurity: new MemoryOsSecurityBackend(),
      http: mockHttp,
    });
    const rec = await mgr.captureCurrentAccount('claude');
    expect(rec.plan).toBe('Team');
    expect(rec.seatTier).toBe('Premium');

    const state = await mgr.getState({ refresh: true, forceRefresh: true });
    const row = state.providers.claude.accounts[0]!;
    expect(row.usage?.plan).toBe('Team');
    expect(row.usage?.seatTier).toBe('Premium');
  });

  it('follows a seat moved from Premium to Standard after the login was saved', async () => {
    const home = path.join(getAccswHome(), 'claude-seat-move-test');
    const claudeDir = path.join(home, 'live-claude');
    process.env.CLAUDE_CONFIG_DIR = claudeDir;
    process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR = claudeDir;
    await fsp.mkdir(claudeDir, { recursive: true });
    await fsp.writeFile(path.join(claudeDir, '.credentials.json'), makeClaudeCreds('at-move', 'rt-move'));
    await fsp.writeFile(
      path.join(claudeDir, '.claude.json'),
      JSON.stringify({ oauthAccount: {
        accountUuid: 'u-move', emailAddress: 'm@org.test', organizationUuid: 'org-m', organizationType: 'claude_team',
        seatTier: 'team_tier_1', userRateLimitTier: 'default_claude_max_5x',
      } }),
    );

    let seat = { seat_tier: 'team_tier_1', rate_limit_tier: 'default_claude_max_5x' };
    let profileCalls = 0;
    const mockHttp: HttpTransport = {
      async request(url) {
        if (url.includes('/profile')) {
          profileCalls += 1;
          return { status: 200, headers: {}, body: JSON.stringify({
            account: { uuid: 'u-move', email: 'm@org.test' },
            organization: { uuid: 'org-m', organization_type: 'claude_team', ...seat },
          }) };
        }
        return { status: 200, headers: {}, body: JSON.stringify({
          five_hour: { utilization: 15, resets_at: '2026-11-30T10:00:00Z' },
          seven_day: { utilization: 40, resets_at: '2026-12-05T00:00:00Z' },
        }) };
      },
    };
    const mgr = new AccountSwitchManager({ home: path.join(home, 'accsw'), osSecurity: new MemoryOsSecurityBackend(), http: mockHttp });
    expect((await mgr.captureCurrentAccount('claude')).seatTier).toBe('Premium');
    const seatNow = async () => (await mgr.getState({ refresh: true, forceRefresh: true })).providers.claude.accounts[0]!;
    expect((await seatNow()).usage?.seatTier).toBe('Premium');

    seat = { seat_tier: 'team_standard', rate_limit_tier: 'default_raven' };
    const later = vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 11 * 60_000);
    const moved = await seatNow().finally(() => later.mockRestore());
    expect(moved.usage?.seatTier).toBe('Standard');
    expect(moved.account.seatTier).toBe('Standard');
    // Inside the 10 minutes the profile is not asked again, and the saved login's old seat must not win.
    const calls = profileCalls;
    expect((await seatNow()).usage?.seatTier).toBe('Standard');
    expect(profileCalls).toBe(calls);
  });

  it('SS-01 & SS-02: hashes Claude session dirs against ID collisions and safely unlinks junction when shareHistory=false', async () => {
    const base = path.join(getAccswHome(), 'claude-r07-test');
    const claudeDefaultHome = path.join(base, 'default-claude');
    process.env.CLAUDE_CONFIG_DIR = claudeDefaultHome;
    const realProjectFile = path.join(claudeDefaultHome, 'projects', 'keep-project.jsonl');
    await fsp.mkdir(path.dirname(realProjectFile), { recursive: true });
    await fsp.writeFile(realProjectFile, '{"kept":true}\n', 'utf8');

    const accA = {
      id: 'acct:1',
      provider: 'claude' as const,
      slot: 1,
      email: 'a@example.com',
      authMethod: 'api_key',
      externalIds: {},
      addedAt: '2026-12-01T00:00:00Z',
    };
    const accB = {
      id: 'acct/1',
      provider: 'claude' as const,
      slot: 2,
      email: 'b@example.com',
      authMethod: 'api_key',
      externalIds: {},
      addedAt: '2026-12-01T00:00:00Z',
    };

    const dirA = await prepareClaudeSessionDir({
      home: path.join(base, 'accsw'),
      account: accA,
      payload: { credentialsRaw: 'sk-ant-api03-1111111111' },
      shareHistory: true,
      liveCredentialsRaw: null,
      sourceHome: claudeDefaultHome,
    });
    const dirB = await prepareClaudeSessionDir({
      home: path.join(base, 'accsw'),
      account: accB,
      payload: { credentialsRaw: 'sk-ant-api03-2222222222' },
      shareHistory: false,
      liveCredentialsRaw: null,
      sourceHome: claudeDefaultHome,
    });

    expect(dirA).not.toBe(dirB);
    expect((await fsp.lstat(path.join(dirA, 'projects'))).isSymbolicLink()).toBe(true);

    // Disable sharing on accA -> unlinks junction without touching realProjectFile
    await prepareClaudeSessionDir({
      home: path.join(base, 'accsw'),
      account: accA,
      payload: { credentialsRaw: 'sk-ant-api03-1111111111' },
      shareHistory: false,
      liveCredentialsRaw: null,
      sourceHome: claudeDefaultHome,
    });
    const afterStat = await fsp.lstat(path.join(dirA, 'projects'));
    expect(afterStat.isSymbolicLink()).toBe(false);
    expect(afterStat.isDirectory()).toBe(true);
    expect(await fsp.readFile(realProjectFile, 'utf8')).toBe('{"kept":true}\n');
  });
});

describe('Claude session default instructions (Claude Code >= 2.1.347)', () => {
  const linkType = process.platform === 'win32' ? 'junction' : 'dir';
  let seq = 0;

  async function fixture(opts: { memory?: boolean; rules?: boolean } = {}) {
    const base = path.join(getAccswHome(), `claude-instr-${++seq}`);
    const defaultHome = path.join(base, 'user-home', '.claude');
    await fsp.mkdir(defaultHome, { recursive: true });
    if (opts.memory !== false) {
      await fsp.writeFile(path.join(defaultHome, 'CLAUDE.md'), 'GLOBAL_NOTE\n', 'utf8');
    }
    if (opts.rules !== false) {
      await fsp.mkdir(path.join(defaultHome, 'rules'), { recursive: true });
      await fsp.writeFile(path.join(defaultHome, 'rules', 'a.md'), 'GLOBAL_RULE\n', 'utf8');
    }
    const account = {
      id: `instr-${seq}`,
      provider: 'claude' as const,
      slot: 1,
      email: 'instr@example.com',
      authMethod: 'api_key',
      externalIds: {},
      addedAt: '2026-12-01T00:00:00Z',
    };
    const home = path.join(base, 'accsw');
    const prepare = (sourceHome: string | undefined = defaultHome) =>
      prepareClaudeSessionDir({
        home,
        account,
        payload: { credentialsRaw: 'sk-ant-api03-instr000000' },
        shareHistory: false,
        liveCredentialsRaw: null,
        sourceHome,
      });
    return { base, defaultHome, home, account, prepare };
  }

  it('imports the default CLAUDE.md and links the default rules exactly once', async () => {
    const fx = await fixture();
    const sessionDir = await fx.prepare();

    const memory = path.join(sessionDir, 'CLAUDE.md');
    const expected = `@${path.join(fx.defaultHome, 'CLAUDE.md').replaceAll('\\', '/')}\n`;
    expect(await fsp.readFile(memory, 'utf8')).toBe(expected);
    expect((await fsp.lstat(memory)).isSymbolicLink()).toBe(false);

    const rules = path.join(sessionDir, 'rules');
    expect((await fsp.lstat(rules)).isSymbolicLink()).toBe(true);
    expect(await fsp.readFile(path.join(rules, 'a.md'), 'utf8')).toBe('GLOBAL_RULE\n');

    // Idempotent, and nothing else is shared with the default profile
    await fsp.appendFile(memory, 'USER_EDIT\n', 'utf8');
    await fx.prepare();
    expect(await fsp.readFile(memory, 'utf8')).toBe(`${expected}USER_EDIT\n`);
    expect((await fsp.lstat(path.join(sessionDir, 'projects'))).isSymbolicLink()).toBe(false);
    expect((await fsp.readdir(sessionDir)).sort()).toEqual(
      ['.claude.json', 'CLAUDE.md', 'projects', 'rules'].sort(),
    );
    expect(await fsp.readFile(path.join(fx.defaultHome, 'CLAUDE.md'), 'utf8')).toBe('GLOBAL_NOTE\n');
  });

  it('writes the portable @~/.claude/CLAUDE.md import for the real default home', async () => {
    const fx = await fixture();
    const saved = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
    const fakeUserHome = path.dirname(fx.defaultHome);
    process.env.HOME = fakeUserHome;
    process.env.USERPROFILE = fakeUserHome;
    try {
      const sessionDir = await prepareClaudeSessionDir({
        home: fx.home,
        account: fx.account,
        payload: { credentialsRaw: 'sk-ant-api03-instr000000' },
        shareHistory: false,
        liveCredentialsRaw: null,
      });
      expect(await fsp.readFile(path.join(sessionDir, 'CLAUDE.md'), 'utf8')).toBe(
        '@~/.claude/CLAUDE.md\n',
      );
      expect(await fsp.readFile(path.join(sessionDir, 'rules', 'a.md'), 'utf8')).toBe(
        'GLOBAL_RULE\n',
      );
    } finally {
      for (const [key, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  });

  it('creates nothing when the default instructions do not exist or have the wrong type', async () => {
    const missing = await fixture({ memory: false, rules: false });
    const dirA = await missing.prepare();
    expect(fs.existsSync(path.join(dirA, 'CLAUDE.md'))).toBe(false);
    expect(fs.existsSync(path.join(dirA, 'rules'))).toBe(false);

    const wrong = await fixture({ memory: false, rules: false });
    await fsp.mkdir(path.join(wrong.defaultHome, 'CLAUDE.md'));
    await fsp.writeFile(path.join(wrong.defaultHome, 'rules'), 'not a directory', 'utf8');
    const dirB = await wrong.prepare();
    expect(fs.existsSync(path.join(dirB, 'CLAUDE.md'))).toBe(false);
    expect(fs.existsSync(path.join(dirB, 'rules'))).toBe(false);
  });

  it('keeps existing custom files and directories unchanged', async () => {
    const fx = await fixture();
    const sessionDir = await fx.prepare(path.join(fx.base, 'no-such-default'));
    await fsp.writeFile(path.join(sessionDir, 'CLAUDE.md'), 'PROFILE_ONLY\n', 'utf8');
    await fsp.mkdir(path.join(sessionDir, 'rules'));
    await fsp.writeFile(path.join(sessionDir, 'rules', 'own.md'), 'PROFILE_RULE\n', 'utf8');

    await fx.prepare();
    expect(await fsp.readFile(path.join(sessionDir, 'CLAUDE.md'), 'utf8')).toBe('PROFILE_ONLY\n');
    expect((await fsp.lstat(path.join(sessionDir, 'rules'))).isSymbolicLink()).toBe(false);
    expect(await fsp.readdir(path.join(sessionDir, 'rules'))).toEqual(['own.md']);
  });

  it('keeps existing links unchanged, including dangling ones', async () => {
    const fx = await fixture();
    const sessionDir = await fx.prepare(path.join(fx.base, 'no-such-default'));
    const gone = path.join(fx.base, 'gone');
    await fsp.symlink(path.join(gone, 'memory'), path.join(sessionDir, 'CLAUDE.md'), linkType);
    await fsp.symlink(path.join(gone, 'rules'), path.join(sessionDir, 'rules'), linkType);
    const before = await Promise.all(
      ['CLAUDE.md', 'rules'].map((name) => fsp.readlink(path.join(sessionDir, name))),
    );

    await fx.prepare();
    for (const [i, name] of ['CLAUDE.md', 'rules'].entries()) {
      expect((await fsp.lstat(path.join(sessionDir, name))).isSymbolicLink()).toBe(true);
      expect(await fsp.readlink(path.join(sessionDir, name))).toBe(before[i]);
    }
    expect(fs.existsSync(gone)).toBe(false);
  });

  it('never links the session rules back into the session directory', async () => {
    const fx = await fixture({ rules: false });
    const sessionDir = await fx.prepare();
    expect(fs.existsSync(path.join(sessionDir, 'rules'))).toBe(false);

    // Default rules resolve to the session dir itself, then to one of its ancestors
    await fsp.symlink(sessionDir, path.join(fx.defaultHome, 'rules'), linkType);
    await fx.prepare();
    expect(fs.existsSync(path.join(sessionDir, 'rules'))).toBe(false);

    await fsp.unlink(path.join(fx.defaultHome, 'rules'));
    await fsp.symlink(fx.home, path.join(fx.defaultHome, 'rules'), linkType);
    await fx.prepare();
    expect(fs.existsSync(path.join(sessionDir, 'rules'))).toBe(false);

    // The session dir used as its own source stays untouched
    await fsp.unlink(path.join(fx.defaultHome, 'rules'));
    const names = (await fsp.readdir(sessionDir)).sort();
    await fx.prepare(sessionDir);
    expect((await fsp.readdir(sessionDir)).sort()).toEqual(names);
  });
});

describe('Claude session shared configuration', () => {
  const linkType = process.platform === 'win32' ? 'junction' : 'dir';
  let seq = 0;

  async function fixture() {
    const base = path.join(getAccswHome(), `claude-share-${++seq}`);
    const defaultHome = path.join(base, 'user-home', '.claude');
    await fsp.mkdir(defaultHome, { recursive: true });
    const account = {
      id: `share-${seq}`,
      provider: 'claude' as const,
      slot: 1,
      email: 'share@example.com',
      authMethod: 'api_key',
      externalIds: {},
      addedAt: '2026-12-01T00:00:00Z',
    };
    const home = path.join(base, 'accsw');
    const prepare = (sourceHome: string = defaultHome) =>
      prepareClaudeSessionDir({
        home,
        account,
        payload: { credentialsRaw: 'sk-ant-api03-share000000' },
        shareHistory: false,
        liveCredentialsRaw: null,
        sourceHome,
      });
    // An empty session dir, as a run before any default configuration existed leaves it
    const emptySession = () => prepare(path.join(base, 'no-such-default'));
    const put = async (root: string, file: string, text: string) => {
      await fsp.mkdir(path.dirname(path.join(root, file)), { recursive: true });
      await fsp.writeFile(path.join(root, file), text, 'utf8');
    };
    return { base, defaultHome, home, prepare, emptySession, put };
  }
  const isLink = async (p: string) => (await fsp.lstat(p)).isSymbolicLink();
  const setMtime = (file: string, offsetMs: number) => {
    const when = new Date(Date.now() + offsetMs);
    return fsp.utimes(file, when, when);
  };

  it('copies the default settings and links the default skills, agents and plugins', async () => {
    const fx = await fixture();
    await fx.put(fx.defaultHome, 'settings.json', '{"env":{"A":"1"}}\n');
    await fx.put(fx.defaultHome, 'skills/alpha/SKILL.md', 'ALPHA\n');
    await fx.put(fx.defaultHome, 'agents/reviewer.md', 'REVIEWER\n');
    await fx.put(fx.defaultHome, 'plugins/installed_plugins.json', '{"version":2}\n');

    const sessionDir = await fx.prepare();
    expect(await isLink(path.join(sessionDir, 'settings.json'))).toBe(false);
    expect(await fsp.readFile(path.join(sessionDir, 'settings.json'), 'utf8')).toBe(
      '{"env":{"A":"1"}}\n',
    );
    for (const name of ['skills', 'agents', 'plugins']) {
      expect(await isLink(path.join(sessionDir, name))).toBe(true);
    }
    expect(await fsp.readFile(path.join(sessionDir, 'skills', 'alpha', 'SKILL.md'), 'utf8')).toBe(
      'ALPHA\n',
    );
    expect(
      await fsp.readFile(path.join(sessionDir, 'plugins', 'installed_plugins.json'), 'utf8'),
    ).toBe('{"version":2}\n');
    // Entries the default home lacks are not invented
    for (const name of ['commands', 'output-styles', 'keybindings.json']) {
      expect(fs.existsSync(path.join(sessionDir, name))).toBe(false);
    }

    // A second run changes nothing, and a new default skill shows through the link
    await fx.put(fx.defaultHome, 'skills/beta/SKILL.md', 'BETA\n');
    await fx.prepare();
    expect(await isLink(path.join(sessionDir, 'skills'))).toBe(true);
    expect(await fsp.readFile(path.join(sessionDir, 'skills', 'beta', 'SKILL.md'), 'utf8')).toBe(
      'BETA\n',
    );
  });

  it('keeps its copy of a default file in step and never replaces a file the user made', async () => {
    const fx = await fixture();
    const source = path.join(fx.defaultHome, 'settings.json');
    await fx.put(fx.defaultHome, 'settings.json', 'V1\n');
    const sessionDir = await fx.prepare();
    const copy = path.join(sessionDir, 'settings.json');
    const stamp = path.join(sessionDir, '.settings.json.accsw-shared');
    expect(await fsp.readFile(copy, 'utf8')).toBe('V1\n');
    expect(fs.existsSync(stamp)).toBe(true);

    // An untouched copy follows the default file even when that one is older (a restored backup)
    await fsp.writeFile(source, 'V2\n', 'utf8');
    await setMtime(source, -3_600_000);
    await fx.prepare();
    expect(await fsp.readFile(copy, 'utf8')).toBe('V2\n');

    // A copy changed in the session stays until the default file is newer than it
    await fsp.writeFile(copy, 'SESSION\n', 'utf8');
    await fx.prepare();
    expect(await fsp.readFile(copy, 'utf8')).toBe('SESSION\n');
    await fsp.writeFile(source, 'V3\n', 'utf8');
    await setMtime(source, 3_600_000);
    await fx.prepare();
    expect(await fsp.readFile(copy, 'utf8')).toBe('V3\n');
    expect(await fsp.readFile(source, 'utf8')).toBe('V3\n');

    // A file the user put there has no stamp and is never replaced
    const other = await fixture();
    const ownDir = await other.emptySession();
    await fx.put(ownDir, 'settings.json', 'OWN\n');
    await fx.put(other.defaultHome, 'settings.json', 'V1\n');
    await setMtime(path.join(other.defaultHome, 'settings.json'), 3_600_000);
    await other.prepare();
    expect(await fsp.readFile(path.join(ownDir, 'settings.json'), 'utf8')).toBe('OWN\n');
    expect(fs.existsSync(path.join(ownDir, '.settings.json.accsw-shared'))).toBe(false);
  });

  it('adds a link for each default skill that an existing skills directory lacks', async () => {
    const fx = await fixture();
    const sessionDir = await fx.emptySession();
    const skills = path.join(sessionDir, 'skills');
    await fx.put(sessionDir, 'skills/synced/own.txt', 'SYNCED\n');
    await fx.put(sessionDir, 'skills/alpha/SKILL.md', 'SESSION_ALPHA\n');
    const elsewhere = path.join(fx.base, 'elsewhere');
    await fsp.mkdir(elsewhere, { recursive: true });
    await fsp.symlink(elsewhere, path.join(skills, 'gamma'), linkType);

    await fx.put(fx.defaultHome, 'skills/alpha/SKILL.md', 'DEFAULT_ALPHA\n');
    await fx.put(fx.defaultHome, 'skills/beta/SKILL.md', 'BETA\n');
    await fx.put(fx.defaultHome, 'skills/.trash/old/SKILL.md', 'OLD\n');
    await fx.put(fx.defaultHome, 'skills/NOTE.md', 'NOTE\n');

    await fx.prepare();
    expect(await isLink(skills)).toBe(false);
    expect(await isLink(path.join(skills, 'beta'))).toBe(true);
    expect(await fsp.readFile(path.join(skills, 'beta', 'SKILL.md'), 'utf8')).toBe('BETA\n');
    expect(await fsp.readFile(path.join(skills, 'NOTE.md'), 'utf8')).toBe('NOTE\n');
    expect(await isLink(path.join(skills, 'alpha'))).toBe(false);
    expect(await fsp.readFile(path.join(skills, 'alpha', 'SKILL.md'), 'utf8')).toBe(
      'SESSION_ALPHA\n',
    );
    expect(await fsp.readFile(path.join(skills, 'synced', 'own.txt'), 'utf8')).toBe('SYNCED\n');
    expect(fs.existsSync(path.join(skills, '.trash'))).toBe(false);

    // A default skill that is removed takes its link along; other links and folders stay
    await fsp.rm(path.join(fx.defaultHome, 'skills', 'beta'), { recursive: true });
    await fx.prepare();
    expect((await fsp.readdir(skills)).sort()).toEqual(['NOTE.md', 'alpha', 'gamma', 'synced']);
    expect(await isLink(path.join(skills, 'gamma'))).toBe(true);
    expect(fs.existsSync(elsewhere)).toBe(true);
  });

  it('sets aside a plugins directory without a plugin index and links the default one', async () => {
    const fx = await fixture();
    const sessionDir = await fx.emptySession();
    await fx.put(sessionDir, 'plugins/synced/own.txt', 'SYNCED\n');
    await fx.put(fx.defaultHome, 'plugins/installed_plugins.json', '{"version":2}\n');
    await fx.put(fx.defaultHome, 'plugins/cache/p/1.0.0/plugin.json', '{}\n');

    await fx.prepare();
    const plugins = path.join(sessionDir, 'plugins');
    expect(await isLink(plugins)).toBe(true);
    expect(await fsp.readFile(path.join(plugins, 'installed_plugins.json'), 'utf8')).toBe(
      '{"version":2}\n',
    );
    const aside = (await fsp.readdir(sessionDir)).filter((n) => n.startsWith('plugins.before-shared-'));
    expect(aside).toHaveLength(1);
    expect(await fsp.readFile(path.join(sessionDir, aside[0], 'synced', 'own.txt'), 'utf8')).toBe(
      'SYNCED\n',
    );
    expect(fs.existsSync(path.join(fx.defaultHome, 'plugins', 'synced'))).toBe(false);

    await fx.prepare();
    expect((await fsp.readdir(sessionDir)).filter((n) => n.startsWith('plugins'))).toHaveLength(2);
  });

  it('keeps a plugins directory that has its own plugin index', async () => {
    const fx = await fixture();
    const sessionDir = await fx.emptySession();
    await fx.put(sessionDir, 'plugins/installed_plugins.json', '{"own":true}\n');
    await fx.put(fx.defaultHome, 'plugins/installed_plugins.json', '{"version":2}\n');
    await fx.put(fx.defaultHome, 'plugins/cache/p/1.0.0/plugin.json', '{}\n');

    await fx.prepare();
    const plugins = path.join(sessionDir, 'plugins');
    expect(await isLink(plugins)).toBe(false);
    expect(await fsp.readdir(plugins)).toEqual(['installed_plugins.json']);
    expect(await fsp.readFile(path.join(plugins, 'installed_plugins.json'), 'utf8')).toBe(
      '{"own":true}\n',
    );
  });

  it('shares nothing from entries of the wrong type or that lead back to the session', async () => {
    const fx = await fixture();
    const sessionDir = await fx.emptySession();
    const names = (await fsp.readdir(sessionDir)).sort();

    await fsp.mkdir(path.join(fx.defaultHome, 'settings.json'));
    await fsp.writeFile(path.join(fx.defaultHome, 'skills'), 'not a directory', 'utf8');
    await fsp.symlink(sessionDir, path.join(fx.defaultHome, 'agents'), linkType);
    await fsp.symlink(fx.home, path.join(fx.defaultHome, 'commands'), linkType);
    await fx.prepare();
    expect((await fsp.readdir(sessionDir)).sort()).toEqual(names);

    // An existing link or file in the session is the user's choice
    await fsp.unlink(path.join(fx.defaultHome, 'agents'));
    await fx.put(fx.defaultHome, 'agents/reviewer.md', 'REVIEWER\n');
    await fsp.writeFile(path.join(sessionDir, 'agents'), 'PROFILE_ONLY\n', 'utf8');
    await fx.prepare();
    expect(await fsp.readFile(path.join(sessionDir, 'agents'), 'utf8')).toBe('PROFILE_ONLY\n');
  });
});

describe('Claude session project memory', () => {
  const linkType = process.platform === 'win32' ? 'junction' : 'dir';
  let seq = 0;

  async function fixture() {
    const base = path.join(getAccswHome(), `claude-memory-${++seq}`);
    const main = path.join(base, 'user-home', '.claude');
    const session = path.join(base, 'session');
    const note = (home: string, name: string, project = 'D--work') =>
      path.join(home, 'projects', project, 'memory', name);
    const put = async (file: string, text: string) => {
      await fsp.mkdir(path.dirname(file), { recursive: true });
      await fsp.writeFile(file, text, 'utf8');
    };
    const read = (file: string) => fsp.readFile(file, 'utf8').catch(() => null);
    const sync = (cwd = path.join(base, 'elsewhere')) => syncClaudeProjectMemory(session, main, cwd);
    // the trashed versions of a note, oldest first
    const trashed = async (home: string, name: string, project = 'D--work') => {
      const dir = path.join(home, '.accsw-memory-trash', project);
      const files = (await fsp.readdir(dir).catch(() => [])).filter((f) => f.endsWith(`-${name}`));
      return Promise.all(files.sort().map((f) => fsp.readFile(path.join(dir, f), 'utf8')));
    };
    await fsp.mkdir(path.join(main, 'projects'), { recursive: true });
    await fsp.mkdir(path.join(session, 'projects', 'D--work'), { recursive: true });
    return { base, main, session, note, put, read, sync, trashed };
  }

  it('exchanges the notes of the projects the session dir has opened', async () => {
    const { base, main, session, note, put, read, sync } = await fixture();
    await put(note(main, 'from-default.md'), 'D\n');
    await put(note(session, 'from-session.md'), 'S\n');
    await put(note(main, 'other.md', 'D--never-opened'), 'X\n');
    const repo = path.join(base, 'repo');
    const repoProject = repo.replace(/[^a-zA-Z0-9]/g, '-');
    await put(note(main, 'repo.md', repoProject), 'R\n');

    await sync(path.join(repo, 'packages', 'app'));

    expect(await read(note(session, 'from-default.md'))).toBe('D\n');
    expect(await read(note(main, 'from-session.md'))).toBe('S\n');
    expect(await read(note(session, 'other.md', 'D--never-opened'))).toBeNull();
    // the project of the working directory, named after the repository root above it
    expect(await read(note(session, 'repo.md', repoProject))).toBe('R\n');
  });

  it('passes on an edit and a deletion, and keeps the deleted note in the trash', async () => {
    const { main, session, note, put, read, sync, trashed } = await fixture();
    await put(note(main, 'a.md'), 'A1\n');
    await put(note(main, 'b.md'), 'B1\n');
    await sync();
    expect(await read(note(session, 'b.md'))).toBe('B1\n');

    await put(note(session, 'a.md'), 'A2\n');
    await fsp.rm(note(main, 'b.md'));
    await sync();

    expect(await read(note(main, 'a.md'))).toBe('A2\n');
    expect(await read(note(session, 'b.md'))).toBeNull();
    expect(await trashed(session, 'b.md')).toEqual(['B1\n']);
    // the deleted note does not come back
    await sync();
    expect(await read(note(main, 'b.md'))).toBeNull();
    expect(await read(note(session, 'b.md'))).toBeNull();

    // a deletion in the session dir reaches the default profile the same way
    await fsp.rm(note(session, 'a.md'));
    await sync();
    expect(await read(note(main, 'a.md'))).toBeNull();
    expect(await trashed(main, 'a.md')).toEqual(['A2\n']);
  });

  it('merges MEMORY.md lines added on both sides and drops a line one side removed', async () => {
    const { main, session, note, put, read, sync } = await fixture();
    await put(note(main, 'MEMORY.md'), '- [A](a.md)\n- [B](b.md)\n');
    await sync();

    await put(note(main, 'MEMORY.md'), '- [A](a.md)\n- [B](b.md)\n- [C](c.md)\n');
    await put(note(session, 'MEMORY.md'), '- [A](a.md)\n- [D](d.md)\n');
    await sync();

    const merged = '- [A](a.md)\n- [C](c.md)\n- [D](d.md)\n';
    expect(await read(note(main, 'MEMORY.md'))).toBe(merged);
    expect(await read(note(session, 'MEMORY.md'))).toBe(merged);

    // one side empties the index while the other adds to it
    await put(note(main, 'MEMORY.md'), '');
    await put(note(session, 'MEMORY.md'), `${merged}- [E](e.md)\n`);
    await sync();
    expect(await read(note(main, 'MEMORY.md'))).toBe('- [E](e.md)\n');
    expect(await read(note(session, 'MEMORY.md'))).toBe('- [E](e.md)\n');
  });

  it('keeps the newer text of a note edited on both sides, and an edit over a deletion', async () => {
    const { main, session, note, put, read, sync, trashed } = await fixture();
    await put(note(main, 'both.md'), 'v1\n');
    await put(note(main, 'gone.md'), 'g1\n');
    await sync();

    await put(note(main, 'both.md'), 'older edit\n');
    const before = new Date(Date.now() - 60_000);
    await fsp.utimes(note(main, 'both.md'), before, before);
    await put(note(session, 'both.md'), 'newer edit\n');
    await put(note(main, 'gone.md'), 'g2\n');
    await fsp.rm(note(session, 'gone.md'));
    await sync();

    expect(await read(note(main, 'both.md'))).toBe('newer edit\n');
    // the text that lost is kept
    expect(await trashed(main, 'both.md')).toEqual(['older edit\n']);
    expect(await read(note(session, 'gone.md'))).toBe('g2\n');
    expect(await read(note(main, 'gone.md'))).toBe('g2\n');
  });

  it('restores a memory folder that went missing instead of deleting its notes', async () => {
    const { main, session, note, put, read, sync } = await fixture();
    await put(note(main, 'a.md'), 'A\n');
    await sync();
    await fsp.rm(path.dirname(note(session, 'a.md')), { recursive: true });
    await sync();

    expect(await read(note(main, 'a.md'))).toBe('A\n');
    expect(await read(note(session, 'a.md'))).toBe('A\n');
    expect(fs.existsSync(path.join(main, '.accsw-memory-trash'))).toBe(false);
  });

  it('deletes nothing after its record of the last sync is damaged', async () => {
    const { main, session, note, put, read, sync } = await fixture();
    await put(note(main, 'a.md'), 'A\n');
    await sync();
    await fsp.writeFile(path.join(session, '.accsw-memory-sync.json'), '{"notes":null,"indexes":7}');
    await fsp.rm(note(session, 'a.md'));
    await sync();

    expect(await read(note(main, 'a.md'))).toBe('A\n');
    expect(await read(note(session, 'a.md'))).toBe('A\n');
    expect(fs.existsSync(path.join(main, '.accsw-memory-trash'))).toBe(false);
  });

  it('leaves a projects folder shared with the default profile alone', async () => {
    const { main, session, note, put, sync } = await fixture();
    await fsp.rm(path.join(session, 'projects'), { recursive: true });
    await fsp.symlink(path.join(main, 'projects'), path.join(session, 'projects'), linkType);
    await put(note(main, 'a.md'), 'A\n');
    await sync();

    expect(fs.existsSync(path.join(session, '.accsw-memory-sync.json'))).toBe(false);
  });
});

describe('Claude account metadata when a shell sets CLAUDE_CONFIG_DIR to the default folder', () => {
  let seq = 0;
  const account = { accountUuid: 'uuid-new', emailAddress: 'new@example.com' };
  const readJson = async (file: string) => JSON.parse(await fsp.readFile(file, 'utf8'));

  async function withFakeHome(
    configDir: 'unset' | 'default' | 'custom',
    fn: (home: string) => Promise<void>,
  ) {
    const home = path.join(getAccswHome(), `claude-sibling-${++seq}`);
    await fsp.mkdir(path.join(home, '.claude'), { recursive: true });
    const saved = {
      HOME: process.env.HOME,
      USERPROFILE: process.env.USERPROFILE,
      CLAUDE_CONFIG_DIR: process.env.CLAUDE_CONFIG_DIR,
    };
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    if (configDir === 'unset') delete process.env.CLAUDE_CONFIG_DIR;
    else process.env.CLAUDE_CONFIG_DIR = path.join(home, configDir === 'default' ? '.claude' : 'other');
    try {
      await fn(home);
    } finally {
      for (const [key, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  }

  it('patches both default-profile state files, from either side', async () => {
    for (const mode of ['unset', 'default'] as const) {
      await withFakeHome(mode, async (home) => {
        const files = [path.join(home, '.claude.json'), path.join(home, '.claude', '.claude.json')];
        for (const file of files) {
          await fsp.writeFile(
            file,
            JSON.stringify({ oauthAccount: { accountUuid: 'uuid-old' }, keep: file }),
          );
        }
        await patchClaudeGlobalConfig(account, '');
        for (const file of files) {
          expect(await readJson(file)).toEqual({ oauthAccount: account, keep: file });
        }
      });
    }
  });

  it('never creates the second state file, and leaves the default profile alone for a custom folder', async () => {
    await withFakeHome('unset', async (home) => {
      await fsp.writeFile(path.join(home, '.claude.json'), '{}');
      await patchClaudeGlobalConfig(account, '');
      expect(fs.existsSync(path.join(home, '.claude', '.claude.json'))).toBe(false);
    });
    await withFakeHome('custom', async (home) => {
      const untouched = [path.join(home, '.claude.json'), path.join(home, '.claude', '.claude.json')];
      for (const file of untouched) {
        await fsp.writeFile(file, JSON.stringify({ oauthAccount: { accountUuid: 'uuid-old' } }));
      }
      await fsp.mkdir(path.join(home, 'other'), { recursive: true });
      await patchClaudeGlobalConfig(account, '');
      expect((await readJson(path.join(home, 'other', '.claude.json'))).oauthAccount).toEqual(account);
      for (const file of untouched) {
        expect((await readJson(file)).oauthAccount.accountUuid).toBe('uuid-old');
      }
    });
  });
});
