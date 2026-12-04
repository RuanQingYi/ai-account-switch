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
  consecutiveErrors: number;
  lastError?: string;
  leaseOwner?: string;
  leaseExpiresAt?: string;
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

  public async getCached(provider: ProviderId, accountId: string, nowMs = Date.now()): Promise<UsageSnapshot | null> {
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
        retryAfterAt: entry.retryAfterAt,
      };
    }

    const snap: UsageSnapshot = {
      ...entry.lastGood,
      stale: entry.lastError ? true : entry.lastGood.stale,
      error: entry.lastError,
      retryAfterAt: entry.retryAfterAt,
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
    opts?: { force?: boolean; ttlMs?: number; nowMs?: number },
  ): Promise<{ granted: boolean; leaseId?: string; cached: UsageSnapshot | null }> {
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
            error: entry.lastError,
            retryAfterAt: entry.retryAfterAt,
          }
        : null;

      // Respect explicit holds (unless force)
      if (!opts?.force && entry.holdUntil && Date.parse(entry.holdUntil) > nowMs) {
        return { granted: false, cached };
      }

      // Respect active lease held by another worker
      if (entry.leaseOwner && entry.leaseExpiresAt && Date.parse(entry.leaseExpiresAt) > nowMs) {
        return { granted: false, cached };
      }

      // Respect 429 / backoff retry-after even if force=false
      if (!opts?.force && entry.retryAfterAt && Date.parse(entry.retryAfterAt) > nowMs) {
        return { granted: false, cached };
      }

      // Respect freshness TTL
      if (!opts?.force && entry.lastGoodAt) {
        const ageMs = nowMs - Date.parse(entry.lastGoodAt);
        if (Number.isFinite(ageMs) && ageMs >= 0 && ageMs < ttlMs) {
          return { granted: false, cached };
        }
      }

      const leaseId = crypto.randomUUID();
      entry.leaseOwner = leaseId;
      entry.leaseExpiresAt = new Date(nowMs + LEASE_DURATION_MS).toISOString();
      entry.lastAttemptAt = new Date(nowMs).toISOString();
      cache.entries[k] = entry;
      await this.saveUnlocked(cache);

      return { granted: true, leaseId, cached };
    });
  }

  public async recordSuccess(
    provider: ProviderId,
    accountId: string,
    snapshot: UsageSnapshot,
    leaseId?: string,
    nowMs = Date.now(),
  ): Promise<UsageSnapshot> {
    const policy = DEFAULT_POLL_POLICIES[provider];
    const enriched: UsageSnapshot = {
      ...snapshot,
      weekly: snapshot.weekly ? enrichWeeklyPace(snapshot.weekly, nowMs) : undefined,
      groups: snapshot.groups?.map((g) => ({
        ...g,
        weekly: g.weekly ? enrichWeeklyPace(g.weekly, nowMs) : undefined,
      })),
      stale: false,
      error: undefined,
      retryAfterAt: undefined,
    };

    await withFileLock(`${this.cachePath}.lock`, async () => {
      const cache = await this.loadUnlocked();
      const k = this.key(provider, accountId);
      const entry: UsageCacheEntry = cache.entries[k] ?? {
        provider,
        accountId,
        consecutiveErrors: 0,
      };
      if (!leaseId || entry.leaseOwner === leaseId || !entry.leaseOwner) {
        entry.leaseOwner = undefined;
        entry.leaseExpiresAt = undefined;
      }
      entry.lastGood = enriched;
      entry.lastGoodAt = new Date(nowMs).toISOString();
      entry.nextPollAt = new Date(nowMs + policy.ttlMs).toISOString();
      entry.retryAfterAt = undefined;
      entry.consecutiveErrors = 0;
      entry.lastError = undefined;
      cache.entries[k] = entry;
      await this.saveUnlocked(cache);
    });

    return enriched;
  }

  public async recordFailure(
    provider: ProviderId,
    accountId: string,
    errorCode: string,
    opts?: { retryAfterSeconds?: number; leaseId?: string; nowMs?: number; discardLastGood?: boolean },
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
      if (!opts?.leaseId || entry.leaseOwner === opts.leaseId || !entry.leaseOwner) {
        entry.leaseOwner = undefined;
        entry.leaseExpiresAt = undefined;
      }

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

  public async setHold(provider: ProviderId, accountId: string, holdSeconds: number, nowMs = Date.now()): Promise<void> {
    await withFileLock(`${this.cachePath}.lock`, async () => {
      const cache = await this.loadUnlocked();
      const k = this.key(provider, accountId);
      const entry: UsageCacheEntry = cache.entries[k] ?? {
        provider,
        accountId,
        consecutiveErrors: 0,
      };
      entry.holdUntil = holdSeconds > 0 ? new Date(nowMs + holdSeconds * 1000).toISOString() : undefined;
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
      entry.consecutiveErrors = 0;
      entry.leaseOwner = undefined;
      entry.leaseExpiresAt = undefined;
      cache.entries[k] = entry;
      await this.saveUnlocked(cache);
    });
  }
}
