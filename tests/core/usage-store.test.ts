import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { UsageStore, enrichWeeklyPace, getAccswHome } from '../../packages/core/src/index.js';

describe('UsageStore & weekly pace', () => {
  it('preserves an adapter-reported stale observation or error until a healthy sample replaces it', async () => {
    const store = new UsageStore(path.join(getAccswHome(), 'usage-store-observation'));
    const sample = {
      provider: 'codex' as const, accountId: 'workspace', source: 'api' as const, fetchedAt: new Date().toISOString(),
      fiveHour: { usedPct: 10, remainingPct: 90 },
    };
    for (const flags of [{ stale: true }, { error: 'invalid_quota' }]) {
      await store.recordSuccess('codex', 'workspace', { ...sample, ...flags });
      expect(await store.getCached('codex', 'workspace')).toMatchObject({ ...flags, stale: true });
    }
    await store.recordSuccess('codex', 'workspace', sample);
    const recovered = await store.getCached('codex', 'workspace');
    expect(recovered?.stale).toBe(false);
    expect(recovered?.error).toBeUndefined();
  });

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

  it('ignores superseded delayed success and discardLastGood failure after lease expiry', async () => {
    const store = new UsageStore(path.join(getAccswHome(), 'usage-store-gen-test'));
    const t0 = Date.parse('2026-12-06T10:00:00Z');

    const leaseA = await store.reserve('codex', 'acc-gen', { nowMs: t0 });
    expect(leaseA.granted).toBe(true);
    expect(leaseA.generation).toBe(1);

    // After lease (>30s) expires, Lease B reserves generation 2 and records 68%
    const tB = t0 + 35_000;
    const leaseB = await store.reserve('codex', 'acc-gen', { nowMs: tB });
    expect(leaseB.granted).toBe(true);
    expect(leaseB.generation).toBe(2);

    await store.recordSuccess(
      'codex',
      'acc-gen',
      {
        provider: 'codex',
        accountId: 'acc-gen',
        fiveHour: { usedPct: 68, remainingPct: 32 },
        fetchedAt: new Date(tB + 100).toISOString(),
        source: 'api',
      },
      { leaseId: leaseB.leaseId, generation: leaseB.generation, nowMs: tB + 200 },
    );

    // Delayed Lease A arrives late with 12% and generation 1 -> MUST be ignored without mutating B's snapshot
    const lateSuccess = await store.recordSuccess(
      'codex',
      'acc-gen',
      {
        provider: 'codex',
        accountId: 'acc-gen',
        fiveHour: { usedPct: 12, remainingPct: 88 },
        fetchedAt: new Date(t0 + 500).toISOString(),
        source: 'api',
      },
      { leaseId: leaseA.leaseId, generation: leaseA.generation, nowMs: tB + 500 },
    );
    expect(lateSuccess.ignored).toBe(true);

    const afterLateSuccess = await store.getCached('codex', 'acc-gen', tB + 600);
    expect(afterLateSuccess?.fiveHour?.usedPct).toBe(68);
    expect(afterLateSuccess?.stale).toBe(false);

    // Delayed Lease A failure with discardLastGood: true MUST ALSO be ignored
    const lateFailure = await store.recordFailure('codex', 'acc-gen', 'token_revoked', {
      leaseId: leaseA.leaseId,
      generation: leaseA.generation,
      discardLastGood: true,
      nowMs: tB + 700,
    });
    expect(lateFailure?.ignored).toBe(true);

    const rawCache = await import('node:fs/promises').then((m) => m.readFile(store.cachePath, 'utf8'));
    const parsed = JSON.parse(rawCache) as {
      entries: Record<string, { consecutiveErrors: number; lastGood?: { fiveHour?: { usedPct?: number } }; lastError?: string }>;
    };
    const entry = parsed.entries['codex::acc-gen']!;
    expect(entry.lastGood?.fiveHour?.usedPct).toBe(68);
    expect(entry.consecutiveErrors).toBe(0);
    expect(entry.lastError).toBeUndefined();
  });

  it('rejects stale in-flight commit after invalidateCredential and preserves Provider Retry-After on force', async () => {
    const store = new UsageStore(path.join(getAccswHome(), 'usage-store-credgen-test'));
    const t0 = Date.parse('2026-12-06T11:00:00Z');

    const lease1 = await store.reserve('claude', 'acc-cred', {
      nowMs: t0,
      credentialGeneration: 'cred-v1',
    });
    expect(lease1.granted).toBe(true);

    // Credential rotated externally while poll is in flight
    await store.invalidateCredential('claude', 'acc-cred', 'cred-v2');

    const staleCommit = await store.recordSuccess(
      'claude',
      'acc-cred',
      {
        provider: 'claude',
        accountId: 'acc-cred',
        fiveHour: { usedPct: 90, remainingPct: 10 },
        fetchedAt: new Date(t0).toISOString(),
        source: 'api',
      },
      {
        leaseId: lease1.leaseId,
        generation: lease1.generation,
        credentialGeneration: 'cred-v1',
        nowMs: t0 + 500,
      },
    );
    expect(staleCommit.ignored).toBe(true);
    await expect(store.getCached('claude', 'acc-cred', t0 + 600)).resolves.toBeNull();

    // Provider Retry-After survives reserve({ force: true }) until expiry unless ignoreRetryAfter: true
    const lease2 = await store.reserve('claude', 'acc-cred', {
      nowMs: t0 + 1_000,
      credentialGeneration: 'cred-v2',
    });
    expect(lease2.granted).toBe(true);
    await store.recordFailure('claude', 'acc-cred', 'http-429', {
      retryAfterSeconds: 120,
      leaseId: lease2.leaseId,
      generation: lease2.generation,
      credentialGeneration: 'cred-v2',
      nowMs: t0 + 1_100,
    });

    const forcedDuringRa = await store.reserve('claude', 'acc-cred', {
      force: true,
      nowMs: t0 + 30_000,
    });
    expect(forcedDuringRa.granted).toBe(false);

    const afterRa = await store.reserve('claude', 'acc-cred', {
      force: true,
      nowMs: t0 + 125_000,
    });
    expect(afterRa.granted).toBe(true);
  });

  it('handles backward wall-clock jump cleanly and applies adaptive nextPollAt for imminent resets and slowPoll', async () => {
    const store = new UsageStore(path.join(getAccswHome(), 'usage-store-adaptive-test'));
    const t0 = Date.parse('2026-12-06T12:00:00Z');

    // Imminent 5h reset in 20s -> nextPollAt aligned near reset + 5s (earlier than 60s default TTL)
    const l1 = await store.reserve('codex', 'acc-adapt', { nowMs: t0 });
    expect(l1.granted).toBe(true);
    await store.recordSuccess(
      'codex',
      'acc-adapt',
      {
        provider: 'codex',
        accountId: 'acc-adapt',
        fiveHour: {
          usedPct: 95,
          remainingPct: 5,
          resetsAt: new Date(t0 + 20_000).toISOString(),
        },
        fetchedAt: new Date(t0).toISOString(),
        source: 'api',
      },
      { leaseId: l1.leaseId, generation: l1.generation, nowMs: t0 + 100 },
    );

    const tooEarly = await store.reserve('codex', 'acc-adapt', { nowMs: t0 + 20_000 });
    expect(tooEarly.granted).toBe(false);

    const rightAfterReset = await store.reserve('codex', 'acc-adapt', { nowMs: t0 + 26_000 });
    expect(rightAfterReset.granted).toBe(true);

    // slowPoll extends normal interval to 4 * ttlMs (240s for codex)
    await store.recordSuccess(
      'codex',
      'acc-adapt',
      {
        provider: 'codex',
        accountId: 'acc-adapt',
        fiveHour: { usedPct: 10, remainingPct: 90 },
        fetchedAt: new Date(t0 + 26_100).toISOString(),
        source: 'api',
      },
      { leaseId: rightAfterReset.leaseId, generation: rightAfterReset.generation, slowPoll: true, nowMs: t0 + 26_200 },
    );
    const blockedUnderSlow = await store.reserve('codex', 'acc-adapt', { nowMs: t0 + 150_000 });
    expect(blockedUnderSlow.granted).toBe(false);
    const allowedAfterSlow = await store.reserve('codex', 'acc-adapt', { nowMs: t0 + 26_200 + 245_000 });
    expect(allowedAfterSlow.granted).toBe(true);

    // Backward clock jump (1 hour earlier) does not lock out lease acquisition
    const jumpedBack = await store.reserve('codex', 'acc-adapt', { nowMs: t0 - 3_600_000 });
    expect(jumpedBack.granted).toBe(true);
  });
});
