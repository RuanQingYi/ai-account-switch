import fsp from 'node:fs/promises';
import path from 'node:path';
import { expect, it, vi } from 'vitest';
import { getAccswHome, MemoryOsSecurityBackend } from '../../packages/core/src/index.js';
import { AccountSwitchManager } from '../../packages/providers/src/index.js';

it('honors a persistent manual pin at every selection entry point and resumes the ordered queue after release', async () => {
  const home = path.join(getAccswHome(), 'global-choice');
  await fsp.mkdir(home, { recursive: true });
  const policy = path.join(home, 'account_priority.json');
  await fsp.writeFile(policy, JSON.stringify({ codex: { enabled: true, accounts: [{ id: 'biz' }], on_exhausted: 'stop_dispatch' } }));
  const security = new MemoryOsSecurityBackend();
  const mgr = new AccountSwitchManager({ home, osSecurity: security });
  await mgr.registry.mutate(reg => {
    reg.settings.codexPriorityFile = policy;
    for (const [slot, id] of ['plus', 'biz'].entries()) {
      mgr.registry.upsertAccount(reg, {
        id, provider: 'codex', email: 'shared@example.invalid', slot: slot + 1, alias: id,
        plan: id === 'biz' ? 'Business' : 'Plus', authMethod: 'oauth', externalIds: {}, addedAt: new Date().toISOString(),
      });
    }
    mgr.registry.setActiveAccount(reg, 'codex', 'plus');
  });
  await mgr.switchAccount('codex', 'plus', { pinGlobal: true });
  const restarted = new AccountSwitchManager({ home, osSecurity: security });
  vi.spyOn(restarted, 'refreshProviderUsage').mockResolvedValue(undefined);
  vi.spyOn(restarted.usageStore, 'getCached').mockImplementation(async (provider, id) => ({
    provider, accountId: id, fiveHour: { usedPct: 12, remainingPct: 88 }, weekly: { usedPct: 8, remainingPct: 92 },
    fetchedAt: new Date().toISOString(), source: 'api',
  }));
  expect((await restarted.getState({ offline: true })).providers.codex.manualGlobalAccountId).toBe('plus');
  await expect(restarted.switchAccount('codex', 'biz')).rejects.toThrow(/pin/i);
  await expect(restarted.unpinGlobal('codex', 'biz')).rejects.toThrow(/different/i);
  for (const dryRun of [true, false]) {
    const events = await restarted.runAutoSwitchTick({ provider: 'codex', dryRun });
    expect(events[0]).toMatchObject({ event: 'no-switch', reason: 'manual_global_pin' });
  }
  expect(await restarted.rotateProvider('codex', { force: true })).toMatchObject({ switched: false, toAccountId: 'plus' });
  expect(await restarted.switchAccount('codex')).toMatchObject({ switched: false, toAccountId: 'plus' });
  await restarted.unpinGlobal('codex', 'plus');
  expect((await restarted.getState({ offline: true })).providers.codex.manualGlobalAccountId).toBeNull();
  expect((await restarted.runAutoSwitchTick({ provider: 'codex', dryRun: true }))[0])
    .toMatchObject({ event: 'switch', toAccountId: 'biz' });
  await expect(restarted.switchAccount('codex', 'plus', { automatic: true })).rejects.toThrow(/policy/i);
  // The adapter response is the commit boundary. A rejected switch must never create a pin.
  await expect(restarted.switchAccount('codex', 'biz', { pinGlobal: true })).rejects.toThrow();
  expect((await restarted.registry.load()).providers.codex.manualGlobalAccountId).toBeUndefined();
  await restarted.vault.saveSecret('codex', 'biz', '{}');
  await restarted.vault.saveSecret('codex', 'plus', '{}');
  vi.spyOn(restarted.codex, 'syncLivePayloadIfActive').mockResolvedValue(null);
  vi.spyOn(restarted.codex, 'switchToAccount').mockImplementation(async target => ({
    provider: 'codex', switched: true, toAccountId: target.id, toLabel: target.id, impact: 'hot', warnings: [],
  }));
  expect((await restarted.runAutoSwitchTick({ provider: 'codex' }))[0]).toMatchObject({ event: 'switch', toAccountId: 'biz' });
  expect((await restarted.registry.load()).providers.codex.manualGlobalAccountId).toBeUndefined();
  await restarted.switchAccount('codex', 'plus', { pinGlobal: true });
  expect((await restarted.registry.load()).providers.codex).toMatchObject({ activeAccountId: 'plus', manualGlobalAccountId: 'plus' });
});
