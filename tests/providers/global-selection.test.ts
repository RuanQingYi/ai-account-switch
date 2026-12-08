import fsp from 'node:fs/promises';
import path from 'node:path';
import { expect, it, vi } from 'vitest';
import { getAccswHome, MemoryOsSecurityBackend } from '../../packages/core/src/index.js';
import { AccountSwitchManager } from '../../packages/providers/src/index.js';

it.each(['stop_dispatch', 'temporary_plus'])('honors a persistent manual pin and resumes %s after release', async mode => {
  const home = path.join(getAccswHome(), 'global-choice-' + mode);
  await fsp.mkdir(home, { recursive: true });
  const policy = path.join(home, 'account_priority.json');
  await fsp.writeFile(policy, JSON.stringify({ codex: { enabled: true, accounts: [{ id: 'biz' }], on_exhausted: mode } }));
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

async function temporaryPlusManager() {
  await fsp.mkdir(getAccswHome(), { recursive: true });
  const home = await fsp.mkdtemp(path.join(getAccswHome(), 'temporary-plus-'));
  const policy = path.join(home, 'account_priority.json');
  const doc = JSON.stringify({ codex: { enabled: true, accounts: ['cx_business'], on_exhausted: 'temporary_plus' } });
  await fsp.writeFile(policy, doc);
  const mgr = new AccountSwitchManager({ home, osSecurity: new MemoryOsSecurityBackend() });
  const ts = new Date().toISOString();
  await mgr.registry.mutate(reg => {
    reg.settings.codexPriorityFile = policy;
    for (const [index, id] of ['cx_business', 'cx_plus'].entries()) {
      mgr.registry.upsertAccount(reg, {
        id, provider: 'codex', email: id + '@example.invalid', slot: index + 1,
        plan: index ? 'Plus' : 'Business', authMethod: 'oauth', externalIds: {}, addedAt: ts,
      });
    }
    mgr.registry.setActiveAccount(reg, 'codex', 'cx_business');
  });
  for (const id of ['cx_business', 'cx_plus']) await mgr.vault.saveSecret('codex', id, '{}');
  vi.spyOn(mgr, 'refreshProviderUsage').mockResolvedValue(undefined);
  vi.spyOn(mgr.codex, 'syncLivePayloadIfActive').mockResolvedValue(null);
  vi.spyOn(mgr.codex, 'switchToAccount').mockImplementation(async target => ({
    provider: 'codex', switched: true, toAccountId: target.id, toLabel: target.id, impact: 'hot', warnings: [],
  }));
  const used: Record<string, number> = { cx_business: 80, cx_plus: 10 };
  vi.spyOn(mgr.usageStore, 'getCached').mockImplementation(async (provider, id) => {
    const usedPct = used[id]!;
    return { provider, accountId: id, fiveHour: { usedPct, remainingPct: 100 - usedPct }, fetchedAt: ts, source: 'api' };
  });
  return { mgr, policy, doc, used };
}

it('switches the Global account to temporary Plus and back on successive daemon ticks', async () => {
  const { mgr, policy, doc, used } = await temporaryPlusManager();
  expect((await mgr.runAutoSwitchTick({ provider: 'codex' }))[0]).toMatchObject({ event: 'switch', toAccountId: 'cx_plus' });
  expect((await mgr.registry.load()).providers.codex.activeAccountId).toBe('cx_plus');
  expect((await mgr.runAutoSwitchTick({ provider: 'codex' }))[0]).toMatchObject({ event: 'no-switch' });
  used.cx_business = 0;
  expect((await mgr.runAutoSwitchTick({ provider: 'codex' }))[0]).toMatchObject({ event: 'switch', toAccountId: 'cx_business' });
  expect((await mgr.registry.load()).providers.codex.activeAccountId).toBe('cx_business');
  expect(await fsp.readFile(policy, 'utf8')).toBe(doc);
});

it.each(['auto', 'rotate'])('rechecks changed reservations when %s commits an automatic choice', async command => {
  const { mgr } = await temporaryPlusManager();
  const originalSwitch = mgr.switchAccount.bind(mgr);
  vi.spyOn(mgr, 'switchAccount').mockImplementationOnce(async (...args) => {
    await fsp.writeFile(path.join(mgr.home, 'owner_reserved.json'), JSON.stringify({ codex: ['cx_plus'] }));
    return originalSwitch(...args);
  });
  const action = command === 'auto' ? mgr.runAutoSwitchTick({ provider: 'codex' }) : mgr.rotateProvider('codex');
  await expect(action).rejects.toMatchObject({ code: 'state_conflict' });
  expect((await mgr.registry.load()).providers.codex.activeAccountId).toBe('cx_business');
});

it('selects a single eligible configured Business workspace when Global has no active account', async () => {
  const { mgr, used } = await temporaryPlusManager();
  used.cx_business = 20;
  await mgr.registry.mutate(reg => {
    reg.accounts = reg.accounts.filter(account => account.id === 'cx_business');
    delete reg.providers.codex.activeAccountId;
  });
  expect((await mgr.runAutoSwitchTick({ provider: 'codex' }))[0]).toMatchObject({ event: 'switch', toAccountId: 'cx_business' });
  expect((await mgr.registry.load()).providers.codex.activeAccountId).toBe('cx_business');
});
