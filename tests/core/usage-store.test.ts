import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { UsageStore, enrichWeeklyPace, getAccswHome } from '../../packages/core/src/index.js';

describe('UsageStore & weekly pace', () => {
  it('enforces leases, TTL freshness, and 429 backoff while preserving lastGoodUsage', async () => {
    const store = new UsageStore(path.join(getAccswHome(), 'usage-store-test'));
    const t0 = Date.parse('2026-11-25T10:00:00Z');

    const lease1 = await store.reserve('claude', 'acc-1', { nowMs: t0 });
    expect(lease1.granted).toBe(true);

    // Concurrent caller cannot take another lease while lease1 is active
    const lease2 = await store.reserve('claude', 'acc-1', { nowMs: t0 + 1000 });
    expect(lease2.granted).toBe(false);

    await store.recordSuccess(
      'claude',
      'acc-1',
      {
        provider: 'claude',
        accountId: 'acc-1',
        fiveHour: { usedPct: 35, remainingPct: 65 },
        fetchedAt: new Date(t0).toISOString(),
        source: 'api',
      },
      lease1.leaseId,
      t0 + 1500,
    );

    // Within Claude's 180s TTL, reserve returns cached without granting network fetch
    const withinTtl = await store.reserve('claude', 'acc-1', { nowMs: t0 + 60_000 });
    expect(withinTtl.granted).toBe(false);
    expect(withinTtl.cached?.fiveHour?.usedPct).toBe(35);

    // Forced refresh fails with 429 -> preserves lastGoodUsage marked stale + sets retryAfterAt
    const forced = await store.reserve('claude', 'acc-1', { force: true, nowMs: t0 + 70_000 });
    expect(forced.granted).toBe(true);
    const failed = await store.recordFailure('claude', 'acc-1', 'http-429', {
      retryAfterSeconds: 120,
      leaseId: forced.leaseId,
      nowMs: t0 + 70_500,
    });
    expect(failed?.stale).toBe(true);
    expect(failed?.fiveHour?.usedPct).toBe(35);
    expect(failed?.error).toBe('http-429');

    // Backoff blocks normal polling before retryAfterAt
    const blocked = await store.reserve('claude', 'acc-1', { nowMs: t0 + 100_000 });
    expect(blocked.granted).toBe(false);
  });

  it('computes weekly pace once cycle is >24h old', () => {
    const now = Date.parse('2026-11-25T12:00:00Z');
    // Reset in 3.5 days => halfway through 7-day week => expected ~50%
    const resetsAt = new Date(now + 3.5 * 86_400_000).toISOString();
    const paced = enrichWeeklyPace({ usedPct: 72, remainingPct: 28, resetsAt }, now);
    expect(paced.expectedPct).toBeCloseTo(50, 0);
    expect(paced.aheadOfPace).toBe(true);
    expect(paced.willLastToReset).toBe(false);
  });
});
