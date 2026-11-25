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
});
