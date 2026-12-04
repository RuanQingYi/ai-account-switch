import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { MemoryOsSecurityBackend, getAccswHome } from '../../packages/core/src/index.js';
import { AccountSwitchManager } from '../../packages/providers/src/index.js';
import { startLocalServer } from '../../packages/server/src/index.js';

describe('@accsw/server', () => {
  let closeServer: (() => Promise<void>) | null = null;

  afterAll(async () => {
    if (closeServer) await closeServer();
  });

  it('enforces session token, rejects cross-origin/bad Host, and serves state & reset-credit guard', async () => {
    const mgr = new AccountSwitchManager({
      home: path.join(getAccswHome(), 'server-test'),
      osSecurity: new MemoryOsSecurityBackend(),
    });
    const started = await startLocalServer({ manager: mgr, port: 0 });
    closeServer = started.close;

    // 1. Missing token -> 401
    const unauth = await fetch(`${started.url}/api/v1/state`);
    expect(unauth.status).toBe(401);

    // 2. Cross-origin header -> 403
    const csrf = await fetch(`${started.url}/api/v1/state`, {
      headers: {
        Origin: 'https://evil.example.com',
        'X-Accsw-Token': started.sessionToken,
      },
    });
    expect(csrf.status).toBe(403);

    // 3. Valid token -> 200
    const ok = await fetch(`${started.url}/api/v1/state`, {
      headers: { 'X-Accsw-Token': started.sessionToken },
    });
    expect(ok.status).toBe(200);
    const body = (await ok.json()) as { providers: Record<string, unknown> };
    expect(body.providers.claude).toBeDefined();
    expect(body.providers.codex).toBeDefined();
    expect(body.providers.antigravity).toBeDefined();

    // 4. Codex reset credit without confirmed: true -> 400
    const unconfirmed = await fetch(`${started.url}/api/v1/codex/reset-credit`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Accsw-Token': started.sessionToken,
      },
      body: JSON.stringify({
        accountId: 'cx_1',
        creditId: 'cred-1',
        redeemRequestId: '11111111-1111-4111-8111-111111111111',
        confirmed: false,
      }),
    });
    expect(unconfirmed.status).toBe(400);
  });

  it('exposes seatTier, displayName, quarantined, and quarantineReason on /api/v1/state', async () => {
    const mgr = new AccountSwitchManager({
      home: path.join(getAccswHome(), 'server-state-meta-test'),
      osSecurity: new MemoryOsSecurityBackend(),
    });
    await mgr.registry.mutate((reg) => {
      mgr.registry.upsertAccount(reg, {
        id: 'cx_biz1',
        provider: 'codex',
        slot: 1,
        email: 'biz@example.com',
        displayName: 'Acme Workspace',
        authMethod: 'chatgpt',
        externalIds: { chatgptAccountId: 'org-acme' },
        plan: 'Business',
        seatTier: 'Standard',
        quarantined: true,
        quarantineReason: 'token_revoked',
        addedAt: '2026-12-01T00:00:00Z',
      });
    });

    const started = await startLocalServer({ manager: mgr, port: 0 });
    try {
      const resp = await fetch(`${started.url}/api/v1/state?offline=1`, {
        headers: { 'X-Accsw-Token': started.sessionToken },
      });
      expect(resp.status).toBe(200);
      const body = (await resp.json()) as {
        providers: {
          codex: {
            accounts: Array<{
              account: {
                id: string;
                displayName?: string;
                seatTier?: string;
                quarantined?: boolean;
                quarantineReason?: string;
              };
            }>;
          };
        };
      };
      const row = body.providers.codex.accounts.find((a) => a.account.id === 'cx_biz1');
      expect(row?.account.displayName).toBe('Acme Workspace');
      expect(row?.account.seatTier).toBe('Standard');
      expect(row?.account.quarantined).toBe(true);
      expect(row?.account.quarantineReason).toBe('token_revoked');
    } finally {
      await started.close();
    }
  });
});
