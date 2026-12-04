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

  it('surfaces error-only cached snapshots when no lastGood exists and clearError lifts backoff', async () => {
    const store = new UsageStore(path.join(getAccswHome(), 'usage-store-err-test'));
    const t0 = Date.parse('2026-11-28T16:00:00Z');

    const lease1 = await store.reserve('codex', 'acc-err', { nowMs: t0 });
    expect(lease1.granted).toBe(true);

    const failed = await store.recordFailure('codex', 'acc-err', 'token_revoked', {
      leaseId: lease1.leaseId,
      nowMs: t0 + 100,
    });
    expect(failed?.stale).toBe(true);
    expect(failed?.error).toBe('token_revoked');

    const cached = await store.getCached('codex', 'acc-err', t0 + 200);
    expect(cached?.stale).toBe(true);
    expect(cached?.error).toBe('token_revoked');
    expect(cached?.fiveHour).toBeUndefined();

    const blocked = await store.reserve('codex', 'acc-err', { nowMs: t0 + 1000 });
    expect(blocked.granted).toBe(false);

    await store.clearError('codex', 'acc-err');
    expect(await store.getCached('codex', 'acc-err', t0 + 1500)).toBeNull();
    const unblocked = await store.reserve('codex', 'acc-err', { nowMs: t0 + 1500 });
    expect(unblocked.granted).toBe(true);
  });

  it('enforces exponential backoff floor when retry-after is 0 or tiny and respects larger retry-after', async () => {
    const store = new UsageStore(path.join(getAccswHome(), 'usage-store-backoff-test'));
    const t0 = Date.parse('2026-12-03T18:50:00Z');

    // 1st failure with retryAfterSeconds=0 must still wait baseBackoffMs (60s for Claude), not 1s
    const l1 = await store.reserve('claude', 'acc-zero', { nowMs: t0 });
    expect(l1.granted).toBe(true);
    const f1 = await store.recordFailure('claude', 'acc-zero', 'http-429', {
      retryAfterSeconds: 0,
      leaseId: l1.leaseId,
      nowMs: t0 + 100,
    });
    expect(f1?.retryAfterAt).toBe(new Date(t0 + 100 + 60_000).toISOString());

    const stillBlocked = await store.reserve('claude', 'acc-zero', { nowMs: t0 + 30_000 });
    expect(stillBlocked.granted).toBe(false);

    // 2nd consecutive failure with retryAfterSeconds=1 doubles to 120s
    const t2 = t0 + 65_000;
    const l2 = await store.reserve('claude', 'acc-zero', { nowMs: t2 });
    expect(l2.granted).toBe(true);
    const f2 = await store.recordFailure('claude', 'acc-zero', 'http-429', {
      retryAfterSeconds: 1,
      leaseId: l2.leaseId,
      nowMs: t2 + 100,
    });
    expect(f2?.retryAfterAt).toBe(new Date(t2 + 100 + 120_000).toISOString());

    // Many consecutive failures stay safely capped at Claude's maxBackoffMs (600s)
    let curMs = t2 + 130_000;
    let lastCapSnap;
    for (let i = 0; i < 30; i += 1) {
      const lease = await store.reserve('claude', 'acc-zero', { force: true, nowMs: curMs });
      expect(lease.granted).toBe(true);
      lastCapSnap = await store.recordFailure('claude', 'acc-zero', 'http-429', {
        retryAfterSeconds: 0,
        leaseId: lease.leaseId,
        nowMs: curMs + 100,
      });
      curMs += 1_000;
    }
    expect(lastCapSnap?.retryAfterAt).toBe(new Date(curMs - 1_000 + 100 + 600_000).toISOString());

    // Larger explicit retryAfterSeconds (e.g. 180s on 1st failure) is still honored
    const lBig = await store.reserve('claude', 'acc-big-ra', { nowMs: t0 });
    expect(lBig.granted).toBe(true);
    const fBig = await store.recordFailure('claude', 'acc-big-ra', 'http-429', {
      retryAfterSeconds: 180,
      leaseId: lBig.leaseId,
      nowMs: t0 + 100,
    });
    expect(fBig?.retryAfterAt).toBe(new Date(t0 + 100 + 180_000).toISOString());
  });
});
