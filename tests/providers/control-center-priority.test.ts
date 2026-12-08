import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { CandidateUsage } from '@accsw/core';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { evaluateCodexPriority } from '../../packages/providers/src/control-center-priority.js';

function candidate(id: string, primary = 10, weekly = 20): CandidateUsage {
  const timestamp = new Date().toISOString();
  return {
    account: {
      id, email: `${id}@example.invalid`, provider: 'codex', authMethod: 'chatgpt',
      slot: 1, externalIds: {}, addedAt: timestamp, plan: 'Business',
    },
    usage: {
      accountId: id, provider: 'codex', source: 'api', fetchedAt: timestamp,
      fiveHour: { usedPct: primary, remainingPct: 100 - primary },
      weekly: { usedPct: weekly, remainingPct: 100 - weekly },
    },
  };
}

describe('owner-managed Codex priority', () => {
  let dir: string;
  let file: string;

  beforeEach(async () => {
    dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'codex-priority-test-'));
    file = path.join(dir, 'account_priority.json');
  });

  afterEach(async () => {
    await fsp.rm(dir, { recursive: true, force: true });
  });

  async function configure(accounts: unknown[], mode = 'stop_dispatch') {
    const doc = JSON.stringify({ codex: { enabled: true, accounts, on_exhausted: mode } });
    await fsp.writeFile(file, doc);
    return doc;
  }

  it('delegates only when no file is configured or Codex priority is explicitly disabled', async () => {
    expect(await evaluateCodexPriority(undefined, [], undefined)).toBeNull();
    expect(await evaluateCodexPriority(file, [], undefined)).toMatchObject({ action: 'no-switch' });
    for (const invalid of ['{', '{}', '{"codex":{"enabled":true,"accounts":[]}}']) {
      await fsp.writeFile(file, invalid);
      expect(await evaluateCodexPriority(file, [], undefined)).toMatchObject({ action: 'no-switch' });
    }
    await fsp.writeFile(file, '{"codex":{"enabled":false,"accounts":[]}}');
    expect(await evaluateCodexPriority(file, [], undefined)).toBeNull();
  });

  it('returns to the first usable exact workspace despite a shared email and healthier active account', async () => {
    const high = candidate('cx_first', 79.9, 89.9);
    const low = candidate('cx_second', 0, 0);
    high.account.email = low.account.email;
    await configure([{ id: high.account.id, email: low.account.email }, low.account.id]);
    expect(await evaluateCodexPriority(file, [low, high], low.account.id)).toMatchObject({
      action: 'switch', target: { id: high.account.id },
    });
    expect(await evaluateCodexPriority(file, [low, high], high.account.id)).toMatchObject({ action: 'no-switch' });

    await configure([{ id: 'cx_missing', email: low.account.email }], 'clear_and_fallback');
    expect(await evaluateCodexPriority(file, [low], undefined)).toMatchObject({ action: 'no-switch' });
  });

  it('resolves unique legacy identifiers, and skips ambiguous identities without unlocking fallback', async () => {
    const first = candidate('cx_first');
    const twin = candidate('cx_twin');
    first.account.email = twin.account.email;
    const second = candidate('cx_second');
    second.account.alias = 'Older alias';
    for (const entry of [second.account.email.toUpperCase(), { alias: 'older alias' }]) {
      await configure([first.account.email, entry]);
      expect(await evaluateCodexPriority(file, [first, twin, second], undefined)).toMatchObject({ target: { id: 'cx_second' } });
    }
    await configure([first.account.email], 'clear_and_fallback');
    expect(await evaluateCodexPriority(file, [first, twin, second], undefined)).toMatchObject({ action: 'no-switch' });
  });

  it('uses the Multica primary and weekly thresholds, with weekly optional when absent', async () => {
    const primaryRed = candidate('cx_primary', 80);
    const weeklyRed = candidate('cx_weekly', 0, 90);
    delete weeklyRed.usage!.fiveHour;
    const green = candidate('cx_green');
    delete green.usage!.weekly;
    await configure([primaryRed.account.id, weeklyRed.account.id]);
    expect(await evaluateCodexPriority(file, [primaryRed, weeklyRed, green], undefined)).toMatchObject({ action: 'all-exhausted' });
    await configure([primaryRed.account.id, weeklyRed.account.id, green.account.id]);
    expect(await evaluateCodexPriority(file, [primaryRed, weeklyRed, green], undefined)).toMatchObject({ target: { id: 'cx_green' } });
  });

  it('keeps unreadable priority from opening fallback, while allowing a lower confirmed rank', async () => {
    const uncertain = candidate('cx_uncertain');
    const lower = candidate('cx_lower');
    const original = uncertain.usage!;
    for (const sample of [null, { ...original, error: 'timeout' }, { ...original, stale: true },
      { ...original, fiveHour: undefined }, { ...original, weekly: { ...original.weekly!, stale: true } },
      { ...original, fetchedAt: '2000-01-01T12:00:00Z' }, { ...original, accountId: 'different' },
      { ...original, fiveHour: { usedPct: -1, remainingPct: 101 } }]) {
      uncertain.usage = sample;
      await configure([uncertain.account.id], 'clear_and_fallback');
      expect(await evaluateCodexPriority(file, [uncertain, lower], undefined)).toMatchObject({ action: 'no-switch' });
      await configure([uncertain.account.id, lower.account.id], 'clear_and_fallback');
      expect(await evaluateCodexPriority(file, [uncertain, lower], undefined)).toMatchObject({ target: { id: 'cx_lower' } });
    }
  });

  it('uses confirmed fallback only, respects every exclusion and leaves the owner file untouched', async () => {
    const disabled = candidate('cx_disabled');
    disabled.account.disabled = true;
    const quarantined = candidate('cx_quarantined');
    quarantined.account.quarantined = true;
    const free = candidate('cx_free');
    free.usage!.plan = 'Free';
    const rejected = candidate('cx_rejected');
    rejected.usage!.rejected = {};
    const reserved = candidate('cx_reserved');
    reserved.account.alias = 'owner';
    const blocked = [disabled, quarantined, free, rejected, reserved];
    const backup = candidate('cx_backup');
    const other = candidate('cx_other');
    await fsp.writeFile(path.join(dir, 'owner_reserved.json'), JSON.stringify({ codex: ['OWNER'] }));
    const doc = await configure(blocked.map(({ account }) => account.id), 'clear_and_fallback');
    expect(await evaluateCodexPriority(file, blocked, undefined)).toMatchObject({ action: 'no-switch' });
    expect(await evaluateCodexPriority(file, [...blocked, backup], reserved.account.id)).toMatchObject({
      action: 'switch', target: { id: 'cx_backup' },
    });
    expect(await evaluateCodexPriority(file, [...blocked, other, backup], backup.account.id)).toMatchObject({ action: 'no-switch' });
    expect(await fsp.readFile(file, 'utf8')).toBe(doc);
  });

  it('holds on unreadable reservations', async () => {
    const green = candidate('cx_green');
    await configure([green.account.id]);
    for (const raw of ['{', '{"codex":42}', '{"codex":[{}]}']) {
      await fsp.writeFile(path.join(dir, 'owner_reserved.json'), raw);
      expect(await evaluateCodexPriority(file, [green], undefined)).toMatchObject({ action: 'no-switch' });
    }
  });
});
