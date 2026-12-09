import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { UsageStore, type CandidateUsage } from '@accsw/core';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { evaluateCodexPriority } from '../../packages/providers/src/control-center-priority.js';
import { fetchCodexUsageApi } from '../../packages/providers/src/codex/api.js';

function candidate(id: string, primary = 10, weekly = 20, plan = 'Business'): CandidateUsage {
  const timestamp = new Date().toISOString();
  return {
    account: {
      id, email: `${id}@example.invalid`, provider: 'codex', authMethod: 'chatgpt',
      slot: 1, externalIds: {}, addedAt: timestamp, plan,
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

  it('retains ranked Business workspaces through Plus fallback and picks the first recovered rank', async () => {
    const first = candidate('cx_first', 79.9, 89.9, ' Team ');
    const second = candidate('cx_second', 1, 20, 'business');
    const plus = candidate('cx_plus', 5, 10, ' Plus ');
    const pro = candidate('cx_pro', 0, 0, 'Pro');
    const unrelated = candidate('cx_unranked', 0, 0);
    const pool = [unrelated, pro, plus, second, first];
    const doc = await configure([plus.account.id, first.account.id, pro.account.id, second.account.id], 'temporary_plus');
    expect(await evaluateCodexPriority(file, pool, plus.account.id)).toMatchObject({ target: { id: 'cx_first' } });
    first.usage!.fiveHour!.usedPct = 80;
    expect(await evaluateCodexPriority(file, pool, first.account.id)).toMatchObject({ target: { id: 'cx_second' } });
    second.usage!.weekly!.usedPct = 90;
    expect(await evaluateCodexPriority(file, pool, second.account.id)).toMatchObject({ target: { id: 'cx_plus' } });
    delete first.usage!.weekly;
    first.usage!.fiveHour!.usedPct = 79;
    expect(await evaluateCodexPriority(file, pool, plus.account.id)).toMatchObject({ target: { id: 'cx_first' } });
    expect(await fsp.readFile(file, 'utf8')).toBe(doc);
  });

  it('prefers the current eligible Plus, then the least-used Plus with stable tie breaking', async () => {
    const exhausted = candidate('cx_business', 80);
    const current = candidate('cx_current', 50, 20, 'Plus');
    const first = candidate('cx_a', 5, 20, 'Plus');
    const second = candidate('cx_b', 5, 20, 'PLUS');
    const free = candidate('cx_free', 0, 0, 'Free');
    const pro = candidate('cx_pro', 0, 0, 'Pro');
    const unrelated = candidate('cx_unranked', 0, 0);
    const unusable = [candidate('cx_stale', 0, 0, 'Plus'), candidate('cx_conflict', 0, 0, 'Plus')];
    unusable[0]!.usage!.source = 'local';
    unusable[1]!.usage!.plan = 'Enterprise';
    const pool = [unrelated, pro, free, ...unusable, current, second, first, exhausted];
    await configure([exhausted.account.id], 'temporary_plus');
    expect(await evaluateCodexPriority(file, pool, current.account.id)).toMatchObject({ action: 'no-switch' });
    expect(await evaluateCodexPriority(file, pool, exhausted.account.id)).toMatchObject({ target: { id: 'cx_a' } });
    current.usage!.weekly!.usedPct = 90;
    expect(await evaluateCodexPriority(file, pool, current.account.id)).toMatchObject({ target: { id: 'cx_a' } });
    expect(await evaluateCodexPriority(file, [exhausted, unrelated, pro, free, ...unusable], pro.account.id))
      .toMatchObject({ action: 'no-switch' });
  });

  it('holds Plus until every configured Business is ruled out with reliable identity and quota', async () => {
    const exhausted = candidate('cx_exhausted', 80);
    const uncertain = candidate('cx_uncertain');
    const plus = candidate('cx_plus', 10, 10, 'Plus');
    const pool = [exhausted, uncertain, plus];
    const normal = uncertain.usage!;
    await configure([exhausted.account.id, uncertain.account.id], 'temporary_plus');
    for (const sample of [null, { ...normal, source: 'local' as const }, { ...normal, accountId: 'cx_other' },
      { ...normal, fetchedAt: '2000-01-01T00:00:00Z' }, { ...normal, stale: true },
      { ...normal, fetchedAt: new Date(Date.now() + 30_000).toISOString() },
      { ...normal, error: 'timeout', rejected: {} }, { ...normal, weekly: { ...normal.weekly!, stale: true } },
      { ...normal, fiveHour: { ...normal.fiveHour!, resetsAt: '2000-01-01T00:00:00Z' } },
      { ...normal, weekly: { ...normal.weekly!, resetsAt: 'invalid' } },
      { ...normal, rejected: { resetsAt: '2000-01-01T00:00:00Z' } }]) {
      uncertain.usage = sample;
      expect(await evaluateCodexPriority(file, pool, exhausted.account.id)).toMatchObject({ action: 'no-switch' });
    }
    uncertain.usage = normal;
    uncertain.account.plan = 'unknown';
    expect(await evaluateCodexPriority(file, pool, exhausted.account.id)).toMatchObject({ action: 'no-switch' });
    uncertain.account.email = exhausted.account.email;
    await configure([exhausted.account.id, exhausted.account.email], 'temporary_plus');
    expect(await evaluateCodexPriority(file, pool, exhausted.account.id)).toMatchObject({ action: 'no-switch' });
    await configure([{ id: 'cx_missing', email: plus.account.email }, exhausted.account.id], 'temporary_plus');
    expect(await evaluateCodexPriority(file, pool, exhausted.account.id)).toMatchObject({ action: 'no-switch' });
    await configure([plus.account.id], 'temporary_plus');
    expect(await evaluateCodexPriority(file, pool, exhausted.account.id)).toMatchObject({ action: 'no-switch' });
  });

  it('uses a verified plan independently of its quota and allows a lower confirmed Business', async () => {
    const first = candidate('cx_first', 20, 20, 'Plus');
    first.usage!.plan = 'Team';
    first.usage!.weekly!.stale = true;
    const second = candidate('cx_second', 80);
    const plus = candidate('cx_plus', 0, 0, 'Plus');
    const pool = [plus, first, second];
    await configure([first.account.id, second.account.id], 'temporary_plus');
    expect(await evaluateCodexPriority(file, pool, second.account.id)).toMatchObject({ action: 'no-switch' });
    second.usage!.fiveHour!.usedPct = 0;
    expect(await evaluateCodexPriority(file, pool, plus.account.id)).toMatchObject({ target: { id: 'cx_second' } });
    second.usage!.plan = 'Free';
    delete first.usage!.weekly!.stale;
    first.usage!.plan = 'Pro';
    expect(await evaluateCodexPriority(file, pool, first.account.id)).toMatchObject({ action: 'no-switch' });
  });

  it('accepts repeated ranks for one workspace and excludes ambiguous storage IDs', async () => {
    const business = candidate('cx_business', 80);
    business.account.alias = 'rank-one';
    const first = candidate('cx_duplicate', 2, 0, 'Plus');
    const second = candidate('cx_duplicate', 3, 0, 'Plus');
    const unique = candidate('cx_unique', 12, 0, 'Plus');
    await configure([business.account.id, { alias: 'rank-one' }], 'temporary_plus');
    expect(await evaluateCodexPriority(file, [business, first, second, unique], business.account.id))
      .toMatchObject({ target: { id: 'cx_unique' } });
    expect(await evaluateCodexPriority(file, [business, first, second], business.account.id))
      .toMatchObject({ action: 'no-switch' });
    first.account.plan = 'Business';
    first.account.alias = 'ambiguous-storage';
    await configure([{ alias: 'ambiguous-storage' }, business.account.id], 'temporary_plus');
    expect(await evaluateCodexPriority(file, [business, first, second, unique], business.account.id))
      .toMatchObject({ action: 'no-switch' });
  });

  it('can use Plus when ranked Business accounts are excluded by the owner or provider', async () => {
    const disabled = candidate('cx_disabled');
    const quarantined = candidate('cx_quarantined');
    const reserved = candidate('cx_reserved');
    const rejected = candidate('cx_rejected');
    const plus = candidate('cx_plus', 10, 0, 'Plus');
    const blocked = [disabled, quarantined, reserved, rejected];
    disabled.account.disabled = true;
    disabled.usage = null;
    quarantined.account.quarantined = true;
    reserved.account.externalIds.chatgptAccountId = 'workspace';
    rejected.usage!.rejected = {};
    await fsp.writeFile(path.join(dir, 'owner_reserved.json'), JSON.stringify({ codex: ['workspace'] }));
    await configure(blocked.map(({ account }) => account.id), 'temporary_plus');
    expect(await evaluateCodexPriority(file, [...blocked, plus], disabled.account.id)).toMatchObject({ target: { id: 'cx_plus' } });
  });

  it('distinguishes a missing optional weekly window from a malformed window supplied by Codex', async () => {
    const store = new UsageStore(dir);
    const business = candidate('cx_business');
    const plus = candidate('cx_plus', 0, 0, 'Plus');
    await configure([business.account.id], 'temporary_plus');
    for (const rate_limit of [
      { primary_window: { used_percent: -1 } },
      { primary_window: { used_percent: 10 }, secondary_window: {} },
      { primary_window: { used_percent: 10 }, secondary_window: { used_percent: 150 } },
      { primary_window: { used_percent: 10 }, secondary_window: { used_percent: 20, reset_at: 'invalid' } },
    ]) {
      const observation = await fetchCodexUsageApi(business.account.id, 'fixture', 'workspace', {
        request: async () => ({ status: 200, headers: {}, body: JSON.stringify({ rate_limit }) }),
      });
      await store.recordSuccess('codex', business.account.id, observation);
      business.usage = await store.getCached('codex', business.account.id);
      expect(await evaluateCodexPriority(file, [business, plus], undefined)).toMatchObject({ action: 'no-switch' });
    }
  });

  it('in clear_and_fallback mode prefers remaining Business accounts over lower-usage Plus and holds on expired reset cache', async () => {
    const prioBiz = candidate('cx_prio_biz', 85, 20, 'Business');
    const unrankedBiz = candidate('cx_unranked_biz', 45, 30, 'Business');
    const plusFirst = candidate('cx_plus_first', 1, 5, 'Plus');
    await configure([prioBiz.account.id], 'clear_and_fallback');

    // Plus sits first in registry with 1% usage, but unranked Business (45%) must beat it
    expect(await evaluateCodexPriority(file, [plusFirst, prioBiz, unrankedBiz], prioBiz.account.id))
      .toMatchObject({ action: 'switch', target: { id: unrankedBiz.account.id } });

    // If prioritized Business has an expired resetsAt <= now on its over-limit window, treat as unknown (no premature Plus jump)
    prioBiz.usage!.fiveHour!.resetsAt = new Date(Date.now() - 60_000).toISOString();
    expect(await evaluateCodexPriority(file, [plusFirst, prioBiz], prioBiz.account.id))
      .toMatchObject({ action: 'no-switch', reason: 'codex_priority_unreadable' });
  });
});
