import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import { atomicWriteFile, withFileLock } from './fs-atomic.js';
import { getAccswHome, getUsageCachePath } from './paths.js';
import type { ProviderId, QuotaWindow, UsageSnapshot } from './types.js';

export interface UsageCacheEntry {
  provider: ProviderId;
  accountId: string;
  lastGood?: UsageSnapshot;
  lastGoodAt?: string;
  lastAttemptAt?: string;
  nextPollAt?: string;
  retryAfterAt?: string;
  providerRetryAfterAt?: string;
  consecutiveErrors: number;
  lastError?: string;
  leaseOwner?: string;
  leaseExpiresAt?: string;
  pollGeneration?: number;
  activeLeaseGeneration?: number;
  credentialGeneration?: string;
  holdUntil?: string;
}

interface UsageCacheFile {
  version: 1;
  entries: Record<string, UsageCacheEntry>;
}

export interface PollPolicy {
  ttlMs: number;
  maxBackoffMs: number;
  baseBackoffMs: number;
}

export const DEFAULT_POLL_POLICIES: Record<ProviderId, PollPolicy> = {
  // Claude's /api/oauth/usage has a strict ~28-30 req/hour sliding window cap.
  claude: { ttlMs: 180_000, baseBackoffMs: 60_000, maxBackoffMs: 600_000 },
  codex: { ttlMs: 60_000, baseBackoffMs: 15_000, maxBackoffMs: 600_000 },
  antigravity: { ttlMs: 60_000, baseBackoffMs: 15_000, maxBackoffMs: 600_000 },
};

const LEASE_DURATION_MS = 30_000;
const MIN_ADAPTIVE_POLL_MS = 15_000;
const WEEK_MS = 7 * 24 * 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;

export function enrichWeeklyPace(window: QuotaWindow, nowMs = Date.now()): QuotaWindow {
  if (!window.resetsAt) return window;
  const resetMs = Date.parse(window.resetsAt);
  if (!Number.isFinite(resetMs)) return window;

  const remainingMs = resetMs - nowMs;
  if (remainingMs <= 0 || remainingMs > WEEK_MS) return window;

  const elapsedMs = WEEK_MS - remainingMs;
  if (elapsedMs < DAY_MS) {
    // Wait until the weekly cycle is at least ~1 day old before computing pace
    return window;
  }

  const expectedPct = Math.round(((elapsedMs / WEEK_MS) * 100) * 10) / 10;
  const aheadOfPace = window.usedPct - expectedPct >= 5;

  let projectedExhaustionAt: string | undefined;
  let willLastToReset: boolean | undefined;
  if (window.usedPct > 0) {
    const ratePerMs = window.usedPct / elapsedMs;
    const msToFull = (100 - window.usedPct) / ratePerMs;
    if (Number.isFinite(msToFull) && msToFull >= 0) {
      const exhaustMs = nowMs + msToFull;
      projectedExhaustionAt = new Date(exhaustMs).toISOString();
      willLastToReset = exhaustMs >= resetMs;
    }
  } else {
    willLastToReset = true;
  }

  return {
    ...window,
    expectedPct,
    aheadOfPace,
    projectedExhaustionAt,
    willLastToReset,
  };
}

function computeAdaptiveNextPollAt(
  snapshot: UsageSnapshot,
  policy: PollPolicy,
  nowMs: number,
  slowPoll?: boolean,
): string {
  const effectiveTtlMs = slowPoll ? policy.ttlMs * 4 : policy.ttlMs;
  let nextMs = nowMs + effectiveTtlMs;

  if (!slowPoll) {
    const resetCandidates = [snapshot.fiveHour?.resetsAt, snapshot.weekly?.resetsAt]
      .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
      .map((s) => Date.parse(s))
      .filter((ms) => Number.isFinite(ms) && ms > nowMs && ms - nowMs <= effectiveTtlMs * 2);

    if (resetCandidates.length > 0) {
      const soonestResetMs = Math.min(...resetCandidates);
      // Schedule cleanly just after reset when approaching an imminent boundary.
      nextMs = Math.min(nextMs, Math.max(nowMs + MIN_ADAPTIVE_POLL_MS, soonestResetMs + 5_000));
    }
  }

  return new Date(nextMs).toISOString();
}

export interface UsageReservationResult {
  granted: boolean;
  leaseId?: string;
  generation?: number;
  credentialGeneration?: string;
  cached: UsageSnapshot | null;
}

export interface RecordSuccessOptions {
  leaseId?: string;
  generation?: number;
  credentialGeneration?: string;
  nextCredentialGeneration?: string;
  slowPoll?: boolean;
  nowMs?: number;
}

export interface RecordFailureOptions {
  retryAfterSeconds?: number;
  leaseId?: string;
  generation?: number;
  credentialGeneration?: string;
  nowMs?: number;
  discardLastGood?: boolean;
}

export class UsageStore {
  public readonly cachePath: string;

  constructor(home: string = getAccswHome()) {
    this.cachePath = getUsageCachePath(home);
  }

  private key(provider: ProviderId, accountId: string): string {
    return `${provider}::${accountId}`;
  }

  private async loadUnlocked(): Promise<UsageCacheFile> {
    const raw = await fsp.readFile(this.cachePath, 'utf8').catch(() => null);
    if (!raw) return { version: 1, entries: {} };
    try {
      const parsed = JSON.parse(raw) as UsageCacheFile;
      if (parsed?.version === 1 && parsed.entries && typeof parsed.entries === 'object') {
        return parsed;
      }
    } catch {
      // Corrupt cache is safe to discard and rebuild
    }
    return { version: 1, entries: {} };
  }

  private async saveUnlocked(data: UsageCacheFile): Promise<void> {
    await atomicWriteFile(this.cachePath, `${JSON.stringify(data, null, 2)}\n`, 0o600);
  }

  private isAuthoritativeLease(
    entry: UsageCacheEntry,
    opts?: { leaseId?: string; generation?: number; credentialGeneration?: string },
  ): boolean {
    if (opts?.leaseId !== undefined) {
      if (!entry.leaseOwner || entry.leaseOwner !== opts.leaseId) {
        return false;
      }
    }
    if (opts?.generation !== undefined) {
      if ((entry.pollGeneration ?? 0) !== opts.generation) {
        return false;
      }
      if (
        entry.activeLeaseGeneration !== undefined &&
        entry.activeLeaseGeneration !== opts.generation
      ) {
        return false;
      }
    }
    if (
      opts?.credentialGeneration !== undefined &&
      entry.credentialGeneration !== undefined &&
      entry.credentialGeneration !== opts.credentialGeneration
    ) {
      return false;
    }
    return true;
  }

  public async getCached(
    provider: ProviderId,
    accountId: string,
    nowMs = Date.now(),
  ): Promise<UsageSnapshot | null> {
    const cache = await this.loadUnlocked();
    const entry = cache.entries[this.key(provider, accountId)];
    if (!entry) return null;
    if (!entry.lastGood) {
      if (!entry.lastError) return null;
      return {
        provider,
        accountId,
        fetchedAt: entry.lastAttemptAt ?? new Date(nowMs).toISOString(),
        source: 'cache',
        stale: true,
        error: entry.lastError,
        retryAfterAt: entry.retryAfterAt ?? entry.providerRetryAfterAt,
      };
    }

    const snap: UsageSnapshot = {
      ...entry.lastGood,
      stale: entry.lastError ? true : entry.lastGood.stale,
      error: entry.lastError ?? entry.lastGood.error,
      retryAfterAt: entry.retryAfterAt ?? entry.providerRetryAfterAt,
    };
    if (snap.weekly) snap.weekly = enrichWeeklyPace(snap.weekly, nowMs);
    if (snap.groups) {
      snap.groups = snap.groups.map((g) => ({
        ...g,
        weekly: g.weekly ? enrichWeeklyPace(g.weekly, nowMs) : undefined,
      }));
    }
    return snap;
  }

  public async reserve(
    provider: ProviderId,
    accountId: string,
    opts?: {
      force?: boolean;
      ttlMs?: number;
      nowMs?: number;
      credentialGeneration?: string;
      ignoreRetryAfter?: boolean;
    },
  ): Promise<UsageReservationResult> {
    const nowMs = opts?.nowMs ?? Date.now();
    const policy = DEFAULT_POLL_POLICIES[provider];
    const ttlMs = opts?.ttlMs ?? policy.ttlMs;

    return withFileLock(`${this.cachePath}.lock`, async () => {
      const cache = await this.loadUnlocked();
      const k = this.key(provider, accountId);
      const entry: UsageCacheEntry = cache.entries[k] ?? {
        provider,
        accountId,
        consecutiveErrors: 0,
      };

      const cached = entry.lastGood
        ? {
            ...entry.lastGood,
            error: entry.lastError ?? entry.lastGood.error,
            retryAfterAt: entry.retryAfterAt ?? entry.providerRetryAfterAt,
          }
        : null;

      const lastAttemptMs = entry.lastAttemptAt ? Date.parse(entry.lastAttemptAt) : Number.NaN;
      const clockJumpedBack = Number.isFinite(lastAttemptMs) && lastAttemptMs > nowMs + 5_000;

      // Active in-flight lease blocks duplicate pollers even on force
      if (
        !clockJumpedBack &&
        entry.leaseOwner &&
        entry.leaseExpiresAt &&
        Date.parse(entry.leaseExpiresAt) > nowMs
      ) {
        return { granted: false, cached };
      }

      // Provider-explicit Retry-After survives forced UI refreshes unless explicitly overridden
      if (
        !opts?.ignoreRetryAfter &&
        entry.providerRetryAfterAt &&
        Date.parse(entry.providerRetryAfterAt) > nowMs
      ) {
        return { granted: false, cached };
      }

      if (!opts?.force && entry.holdUntil && Date.parse(entry.holdUntil) > nowMs) {
        return { granted: false, cached };
      }

      if (!opts?.force && entry.retryAfterAt && Date.parse(entry.retryAfterAt) > nowMs) {
        return { granted: false, cached };
      }

      if (!opts?.force && !clockJumpedBack && entry.lastGoodAt) {
        const ageMs = nowMs - Date.parse(entry.lastGoodAt);
        const nextPollMs = entry.nextPollAt ? Date.parse(entry.nextPollAt) : Number.NaN;
        if (
          opts?.ttlMs === undefined &&
          Number.isFinite(nextPollMs) &&
          nextPollMs > nowMs &&
          nextPollMs - nowMs <= policy.ttlMs * 4 + 60_000
        ) {
          return { granted: false, cached };
        }
        if (Number.isFinite(ageMs) && ageMs >= 0 && ageMs < ttlMs) {
          if (!Number.isFinite(nextPollMs) || nextPollMs > nowMs) {
            return { granted: false, cached };
          }
        }
      }

      const leaseId = crypto.randomUUID();
      const nextGen = (entry.pollGeneration ?? 0) + 1;
      entry.leaseOwner = leaseId;
      entry.leaseExpiresAt = new Date(nowMs + LEASE_DURATION_MS).toISOString();
      entry.pollGeneration = nextGen;
      entry.activeLeaseGeneration = nextGen;
      entry.lastAttemptAt = new Date(nowMs).toISOString();
      if (opts?.credentialGeneration !== undefined) {
        entry.credentialGeneration = opts.credentialGeneration;
      }
      cache.entries[k] = entry;
      await this.saveUnlocked(cache);

      return {
        granted: true,
        leaseId,
        generation: nextGen,
        credentialGeneration: entry.credentialGeneration,
        cached,
      };
    });
  }

  public async recordSuccess(
    provider: ProviderId,
    accountId: string,
    snapshot: UsageSnapshot,
    leaseOrOpts?: string | RecordSuccessOptions,
    legacyNowMs?: number,
  ): Promise<UsageSnapshot> {
    const opts: RecordSuccessOptions =
      typeof leaseOrOpts === 'string' || leaseOrOpts === undefined
        ? { leaseId: leaseOrOpts, nowMs: legacyNowMs }
        : leaseOrOpts;
    const nowMs = opts.nowMs ?? Date.now();
    const policy = DEFAULT_POLL_POLICIES[provider];
    const enriched: UsageSnapshot = {
      ...snapshot,
      weekly: snapshot.weekly ? enrichWeeklyPace(snapshot.weekly, nowMs) : undefined,
      groups: snapshot.groups?.map((g) => ({
        ...g,
        weekly: g.weekly ? enrichWeeklyPace(g.weekly, nowMs) : undefined,
      })),
      stale: Boolean(snapshot.stale || snapshot.error),
      retryAfterAt: undefined,
    };

    return await withFileLock(`${this.cachePath}.lock`, async () => {
      const cache = await this.loadUnlocked();
      const k = this.key(provider, accountId);
      const entry: UsageCacheEntry = cache.entries[k] ?? {
        provider,
        accountId,
        consecutiveErrors: 0,
      };

      if (!this.isAuthoritativeLease(entry, opts)) {
        return {
          ...(entry.lastGood ?? enriched),
          ignored: true,
        };
      }

      // Release lease ownership but preserve pollGeneration monotonically!
      entry.leaseOwner = undefined;
      entry.leaseExpiresAt = undefined;
      entry.activeLeaseGeneration = undefined;
      if (opts.nextCredentialGeneration !== undefined) {
        entry.credentialGeneration = opts.nextCredentialGeneration;
      } else if (opts.credentialGeneration !== undefined) {
        entry.credentialGeneration = opts.credentialGeneration;
      }
      entry.lastGood = enriched;
      entry.lastGoodAt = new Date(nowMs).toISOString();
      entry.nextPollAt = computeAdaptiveNextPollAt(enriched, policy, nowMs, opts.slowPoll);
      entry.retryAfterAt = undefined;
      entry.providerRetryAfterAt = undefined;
      entry.consecutiveErrors = 0;
      entry.lastError = undefined;
      cache.entries[k] = entry;
      await this.saveUnlocked(cache);
      return enriched;
    });
  }

  public async recordFailure(
    provider: ProviderId,
    accountId: string,
    errorCode: string,
    opts?: RecordFailureOptions,
  ): Promise<UsageSnapshot | null> {
    const nowMs = opts?.nowMs ?? Date.now();
    const policy = DEFAULT_POLL_POLICIES[provider];

    return withFileLock(`${this.cachePath}.lock`, async () => {
      const cache = await this.loadUnlocked();
      const k = this.key(provider, accountId);
      const entry: UsageCacheEntry = cache.entries[k] ?? {
        provider,
        accountId,
        consecutiveErrors: 0,
      };

      if (!this.isAuthoritativeLease(entry, opts)) {
        if (entry.lastGood) {
          return {
            ...entry.lastGood,
            stale: Boolean(entry.lastError || entry.lastGood.stale),
            error: entry.lastError ?? entry.lastGood.error,
            retryAfterAt: entry.retryAfterAt ?? entry.providerRetryAfterAt,
            ignored: true,
          };
        }
        return {
          provider,
          accountId,
          fetchedAt: entry.lastAttemptAt ?? new Date(nowMs).toISOString(),
          source: 'cache',
          stale: true,
          error: entry.lastError ?? errorCode,
          retryAfterAt: entry.retryAfterAt ?? entry.providerRetryAfterAt,
          ignored: true,
        };
      }

      // Release active lease while retaining pollGeneration so late responses remain fenced.
      entry.leaseOwner = undefined;
      entry.leaseExpiresAt = undefined;
      entry.activeLeaseGeneration = undefined;

      if (opts?.discardLastGood) {
        entry.lastGood = undefined;
        entry.lastGoodAt = undefined;
      }
      entry.consecutiveErrors += 1;
      entry.lastError = errorCode;

      const expBackoffMs = Math.min(
        policy.maxBackoffMs,
        policy.baseBackoffMs * 2 ** Math.min(Math.max(0, entry.consecutiveErrors - 1), 20),
      );
      const retryAfterMs =
        typeof opts?.retryAfterSeconds === 'number' &&
        Number.isFinite(opts.retryAfterSeconds) &&
        opts.retryAfterSeconds > 0
          ? opts.retryAfterSeconds * 1000
          : 0;
      const backoffMs = Math.max(expBackoffMs, retryAfterMs);
      entry.retryAfterAt = new Date(nowMs + backoffMs).toISOString();
      if (retryAfterMs > 0) {
        entry.providerRetryAfterAt = new Date(nowMs + retryAfterMs).toISOString();
      }
      cache.entries[k] = entry;
      await this.saveUnlocked(cache);

      if (!entry.lastGood) {
        return {
          provider,
          accountId,
          fetchedAt: entry.lastAttemptAt ?? new Date(nowMs).toISOString(),
          source: 'cache',
          stale: true,
          error: errorCode,
          retryAfterAt: entry.retryAfterAt,
        };
      }
      return {
        ...entry.lastGood,
        stale: true,
        error: errorCode,
        retryAfterAt: entry.retryAfterAt,
      };
    });
  }

  public async invalidateCredential(
    provider: ProviderId,
    accountId: string,
    newCredentialGeneration?: string,
    nowMs = Date.now(),
  ): Promise<void> {
    await withFileLock(`${this.cachePath}.lock`, async () => {
      const cache = await this.loadUnlocked();
      const k = this.key(provider, accountId);
      const entry: UsageCacheEntry = cache.entries[k] ?? {
        provider,
        accountId,
        consecutiveErrors: 0,
      };
      entry.pollGeneration = (entry.pollGeneration ?? 0) + 1;
      entry.activeLeaseGeneration = undefined;
      entry.leaseOwner = undefined;
      entry.leaseExpiresAt = undefined;
      entry.lastError = undefined;
      entry.retryAfterAt = undefined;
      entry.providerRetryAfterAt = undefined;
      entry.nextPollAt = undefined;
      entry.consecutiveErrors = 0;
      entry.lastAttemptAt = new Date(nowMs).toISOString();
      if (newCredentialGeneration !== undefined) {
        entry.credentialGeneration = newCredentialGeneration;
      }
      cache.entries[k] = entry;
      await this.saveUnlocked(cache);
    });
  }

  public async setHold(
    provider: ProviderId,
    accountId: string,
    holdSeconds: number,
    nowMs = Date.now(),
  ): Promise<void> {
    await withFileLock(`${this.cachePath}.lock`, async () => {
      const cache = await this.loadUnlocked();
      const k = this.key(provider, accountId);
      const entry: UsageCacheEntry = cache.entries[k] ?? {
        provider,
        accountId,
        consecutiveErrors: 0,
      };
      entry.holdUntil =
        holdSeconds > 0 ? new Date(nowMs + holdSeconds * 1000).toISOString() : undefined;
      cache.entries[k] = entry;
      await this.saveUnlocked(cache);
    });
  }

  public async clearError(provider: ProviderId, accountId: string): Promise<void> {
    await withFileLock(`${this.cachePath}.lock`, async () => {
      const cache = await this.loadUnlocked();
      const k = this.key(provider, accountId);
      const entry = cache.entries[k];
      if (!entry) return;
      entry.lastError = undefined;
      entry.retryAfterAt = undefined;
      entry.providerRetryAfterAt = undefined;
      entry.nextPollAt = undefined;
      entry.consecutiveErrors = 0;
      entry.leaseOwner = undefined;
      entry.leaseExpiresAt = undefined;
      entry.activeLeaseGeneration = undefined;
      entry.pollGeneration = (entry.pollGeneration ?? 0) + 1;
      cache.entries[k] = entry;
      await this.saveUnlocked(cache);
    });
  }
}
