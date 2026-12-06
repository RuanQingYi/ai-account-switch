import path from 'node:path';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { MemoryOsSecurityBackend, getAccswHome } from '../../packages/core/src/index.js';
import { AccountSwitchManager } from '../../packages/providers/src/index.js';
import { createAccswApp, startLocalServer } from '../../packages/server/src/index.js';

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

  it('H09 & H10: enforces exact port Origin, safe malformed cookie parsing, single-use bootstrap nonce, cookie CSRF Origin, security headers, and clean shutdown', async () => {
    const mgr = new AccountSwitchManager({
      home: path.join(getAccswHome(), 'server-hardening-test'),
      osSecurity: new MemoryOsSecurityBackend(),
    });
    const started = await startLocalServer({ manager: mgr, port: 0 });
    try {
      const otherPort = started.port === 65535 ? 65534 : started.port + 1;

      // 1. Different port on 127.0.0.1 Origin -> 403
      const wrongPortOrigin = await fetch(`${started.url}/api/v1/state`, {
        headers: {
          Origin: `http://127.0.0.1:${otherPort}`,
          'X-Accsw-Token': started.sessionToken,
        },
      });
      expect(wrongPortOrigin.status).toBe(403);

      // 2. Malformed percent-encoded cookie -> 401 (never 500!)
      const badCookie = await fetch(`${started.url}/api/v1/state`, {
        headers: {
          Cookie: 'accsw_session=%E0%A4%A',
        },
      });
      expect(badCookie.status).toBe(401);

      // 3. Security headers present on API responses
      const okApi = await fetch(`${started.url}/api/v1/state?offline=1`, {
        headers: { 'X-Accsw-Token': started.sessionToken },
      });
      expect(okApi.status).toBe(200);
      expect(okApi.headers.get('x-content-type-options')).toBe('nosniff');
      expect(okApi.headers.get('x-frame-options')).toBe('DENY');
      expect(okApi.headers.get('referrer-policy')).toBe('no-referrer');
      expect(okApi.headers.get('cache-control')).toBe('no-store');

      // 4. Single-use bootstrap URL -> 302 to / + HttpOnly SameSite=Strict cookie; replay -> 401
      const bootResp = await fetch(started.authenticatedUrl, { redirect: 'manual' });
      expect(bootResp.status).toBe(302);
      expect(bootResp.headers.get('location')).toBe('/');
      const setCookie = bootResp.headers.get('set-cookie') ?? '';
      expect(setCookie).toContain('accsw_session=');
      expect(setCookie).toContain('HttpOnly');
      expect(setCookie).toContain('SameSite=Strict');

      const replayResp = await fetch(started.authenticatedUrl, { redirect: 'manual' });
      expect(replayResp.status).toBe(401);

      // Raw permanent sessionToken cannot be passed as /?token=
      const rawSessionUrlResp = await fetch(`${started.url}/?token=${started.sessionToken}`, {
        redirect: 'manual',
      });
      expect(rawSessionUrlResp.status).toBe(401);

      // 5. Cookie-authenticated mutation requires exact Origin header
      const cookiePair = setCookie.split(';')[0]!;
      const cookieMutNoOrigin = await fetch(`${started.url}/api/v1/settings`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookiePair,
        },
        body: JSON.stringify({ offlineMode: false }),
      });
      expect(cookieMutNoOrigin.status).toBe(403);

      const cookieMutExactOrigin = await fetch(`${started.url}/api/v1/settings`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookiePair,
          Origin: started.url,
        },
        body: JSON.stringify({ offlineMode: false, agyShareHistory: true }),
      });
      expect(cookieMutExactOrigin.status).toBe(200);

      // 6. Start & cleanly stop background autoswitch scheduler via API + close()
      const toggleOn = await fetch(`${started.url}/api/v1/autoswitch/toggle`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Accsw-Token': started.sessionToken,
        },
        body: JSON.stringify({ running: true }),
      });
      expect(toggleOn.status).toBe(200);

      // 7. WEB-02: Oversized API body -> 413; error secrets -> redacted
      const tooBig = await fetch(`${started.url}/api/v1/settings`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'X-Accsw-Token': started.sessionToken,
        },
        body: JSON.stringify({ padding: 'x'.repeat(1_100_000) }),
      });
      expect(tooBig.status).toBe(413);

      const errSpy = vi
        .spyOn(mgr, 'switchAccount')
        .mockRejectedValueOnce(new Error('failed with sk-ant-api03-SUPERSECRETKEY999'));
      const redactedResp = await fetch(`${started.url}/api/v1/switch`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Accsw-Token': started.sessionToken,
        },
        body: JSON.stringify({ provider: 'claude', accountId: 'missing' }),
      });
      errSpy.mockRestore();
      expect(redactedResp.status).toBe(500);
      const errText = await redactedResp.text();
      expect(errText).not.toContain('sk-ant-api03-SUPERSECRETKEY999');
      expect(errText).toContain('[REDACTED]');
    } finally {
      await started.close();
    }
  });

  it('SC-01: preserves pending restart when auto-switch toggles start -> stop -> start while a tick is in-flight', async () => {
    const mgr = new AccountSwitchManager({
      home: path.join(getAccswHome(), 'server-sc01-test'),
      osSecurity: new MemoryOsSecurityBackend(),
    });

    let resolveTick1!: () => void;
    let tickCalls = 0;
    const tickSpy = vi.spyOn(mgr, 'runAutoSwitchTick').mockImplementation(async () => {
      tickCalls += 1;
      if (tickCalls === 1) {
        await new Promise<void>((r) => {
          resolveTick1 = r;
        });
      }
      return [];
    });

    const { app, sessionToken, stopBackground } = createAccswApp({ manager: mgr });
    try {
      const postToggle = (running: boolean) =>
        app.request('/api/v1/autoswitch/toggle', {
          method: 'POST',
          headers: {
            Host: '127.0.0.1:47821',
            'Content-Type': 'application/json',
            'X-Accsw-Token': sessionToken,
          },
          body: JSON.stringify({ running }),
        });

      await postToggle(true);
      await new Promise((r) => setTimeout(r, 10));
      expect(tickCalls).toBe(1);

      // Stop and immediately restart while tick #1 is still active
      await postToggle(false);
      await postToggle(true);
      expect(tickCalls).toBe(1);

      resolveTick1();
      await new Promise((r) => setTimeout(r, 25));
      expect(tickCalls).toBe(2);
    } finally {
      tickSpy.mockRestore();
      await stopBackground();
    }
  });
});
