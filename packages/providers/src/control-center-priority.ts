import { readFile } from 'node:fs/promises';
import path from 'node:path';
import type { AccountRecord, AutoSwitchDecision, CandidateUsage } from '@accsw/core';
import { normalizeCodexPlanLabel } from './codex/auth.js';

type Eligibility = 'ready' | 'unavailable' | 'unknown';
const nonBusinessPlans = new Set(['Plus', 'Pro', 'Free', 'Enterprise', 'Edu', 'api key']);

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function key(value: unknown): string {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

async function readJson(file: string): Promise<unknown> {
  return JSON.parse((await readFile(file, 'utf8')).replace(/^\uFEFF/, ''));
}

async function reservedKeys(priorityFile: string): Promise<Set<string>> {
  let doc: unknown;
  try {
    doc = await readJson(path.join(path.dirname(priorityFile), 'owner_reserved.json'));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return new Set();
    throw error;
  }
  if (!record(doc)) throw new Error('Invalid reservations');
  if (doc.codex === undefined) return new Set();
  if (!Array.isArray(doc.codex) || !doc.codex.every((value) => typeof value === 'string')) {
    throw new Error('Invalid Codex reservations');
  }
  return new Set(doc.codex.map(key).filter(Boolean));
}

function matchEntry(entry: unknown, candidates: CandidateUsage[]): CandidateUsage | undefined {
  const fields = record(entry) ? entry : {};
  const id = key(typeof entry === 'string' ? entry : fields.id ?? fields.accountId ?? fields.account_id ?? fields.account_key);
  const email = key(fields.email);
  const alias = key(fields.alias);
  if (id) {
    const byId = candidates.filter(({ account }) =>
      key(account.id) === id || key(account.externalIds.chatgptAccountId) === id);
    if (byId.length) return byId.length === 1 ? byId[0] : undefined;
    // An explicit workspace in a structured entry cannot be replaced by a sibling login.
    if (!id.includes('@') && id !== alias && id !== email && (typeof entry !== 'string' || id.startsWith('cx_'))) {
      return undefined;
    }
  }
  const legacy = candidates.filter(({ account }) => {
    const accountEmail = key(account.email);
    const accountAlias = key(account.alias);
    return Boolean((email && accountEmail === email) || (alias && accountAlias === alias) ||
      (id && (id === accountEmail || id === accountAlias)));
  });
  return legacy.length === 1 ? legacy[0] : undefined;
}

function validPercent(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 100;
}

function currentUsage({ account, usage }: CandidateUsage, now: number, verified: boolean): CandidateUsage['usage'] {
  // Multica allows a quota snapshot to be used for at most 15 minutes.
  const age = usage ? now - Date.parse(usage.fetchedAt) : NaN;
  if (!usage || usage.provider !== 'codex' || usage.accountId !== account.id ||
      usage.error || usage.stale || usage.ignored ||
      !Number.isFinite(age) || age < -60_000 || age > 15 * 60_000) {
    return null;
  }
  // Offline Codex rollouts are not scoped to the requested workspace.
  if (verified && (age < 0 || usage.source !== 'api')) {
    return null;
  }
  return usage;
}

function planOf({ account, usage }: CandidateUsage): string | undefined {
  return normalizeCodexPlanLabel(key(usage?.plan) || key(account.plan));
}

function planTierRank(plan: string | undefined): number {
  if (plan === 'Business') return 3;
  if (plan === 'Pro') return 2;
  if (plan === 'Plus') return 1;
  if (plan === 'Free') return 0;
  return 1;
}

function isWindowExpired(window: { resetsAt?: string } | undefined, now: number): boolean {
  if (!window?.resetsAt) return false;
  const resetMs = Date.parse(window.resetsAt);
  return !Number.isFinite(resetMs) || resetMs <= now;
}

function eligibility(candidate: CandidateUsage, reserved: Set<string>, verified: boolean, now: number): Eligibility {
  const { account, usage } = candidate;
  if (account.disabled || account.quarantined || planOf(candidate) === 'Free' ||
      [account.id, account.externalIds.chatgptAccountId, account.email, account.alias].some(v => reserved.has(key(v)))) {
    return 'unavailable';
  }
  if (!usage || usage.fiveHour?.stale || usage.weekly?.stale) return 'unknown';
  if (verified && [usage.fiveHour, usage.weekly, usage.rejected].some(window =>
    window?.resetsAt != null && !(Date.parse(window.resetsAt) > now))) return 'unknown';
  if (usage.rejected) {
    // An expired rejection timestamp cannot prove the seat is still exhausted — require fresh verification.
    if (isWindowExpired(usage.rejected, now)) return 'unknown';
    return 'unavailable';
  }
  const primary = usage.fiveHour?.usedPct;
  const weekly = usage.weekly?.usedPct;
  const incomplete = !validPercent(primary) || (usage.weekly != null && !validPercent(weekly));
  if (verified && incomplete) return 'unknown';
  const primaryOver = validPercent(primary) && primary >= 80;
  const weeklyOver = validPercent(weekly) && weekly >= 90;
  if (primaryOver || weeklyOver) {
    // Never treat an expired over-limit window as confirmed exhaustion (prevents premature Plus fallback after reset).
    if ((primaryOver && isWindowExpired(usage.fiveHour, now)) || (weeklyOver && isWindowExpired(usage.weekly, now))) {
      return 'unknown';
    }
    return 'unavailable';
  }
  return incomplete ? 'unknown' : 'ready';
}

function select(target: AccountRecord, activeId: string | undefined, reason: string): AutoSwitchDecision {
  return target.id === activeId ? { action: 'no-switch', reason: 'codex_priority_active' } : { action: 'switch', reason, target };
}

export async function evaluateCodexPriority(
  priorityFile: string | undefined,
  candidates: CandidateUsage[],
  activeId: string | undefined,
): Promise<AutoSwitchDecision | null> {
  if (priorityFile === undefined) return null;
  const unreadable: AutoSwitchDecision = { action: 'no-switch', reason: 'codex_priority_unreadable' };
  let config: Record<string, unknown>;
  let reserved: Set<string>;
  try {
    const doc = await readJson(priorityFile);
    if (!record(doc) || !record(doc.codex)) return unreadable;
    config = doc.codex;
    if (config.enabled === false) return null;
    reserved = await reservedKeys(priorityFile);
  } catch {
    return unreadable;
  }
  if (config.enabled !== true || !Array.isArray(config.accounts) || !config.accounts.length) return unreadable;
  const mode = config.on_exhausted ?? config.onExhausted ?? 'stop_dispatch';
  const temporaryPlus = mode === 'temporary_plus';
  if (!temporaryPlus && mode !== 'clear_and_fallback' && mode !== 'stop_dispatch') return unreadable;

  const now = Date.now();
  const codexCandidates = candidates.filter(({ account }) => account.provider === 'codex');
  // A duplicate storage ID cannot address a single account at switch time.
  const ids = new Set<string>();
  const ambiguousIds = new Set<string>();
  for (const { account } of codexCandidates) {
    const id = key(account.id);
    if (ids.has(id)) ambiguousIds.add(id);
    ids.add(id);
  }
  const pool = codexCandidates
    .map(candidate => ({ account: candidate.account, usage: currentUsage(candidate, now, temporaryPlus) }));
  let uncertain = false;
  let hasRankedBusiness = false;
  for (const entry of config.accounts) {
    const candidate = matchEntry(entry, pool);
    if (!candidate || (temporaryPlus && ambiguousIds.has(key(candidate.account.id)))) {
      uncertain = true;
      continue;
    }
    const status = eligibility(candidate, reserved, temporaryPlus, now);
    if (temporaryPlus) {
      const plan = planOf(candidate);
      if (plan !== 'Business') {
        if (!nonBusinessPlans.has(plan ?? '') && status !== 'unavailable') uncertain = true;
        continue;
      }
      hasRankedBusiness = true;
    }
    if (status === 'ready') return select(candidate.account, activeId, 'codex_priority_selected');
    if (status === 'unknown') uncertain = true;
  }
  if (uncertain || (temporaryPlus && !hasRankedBusiness)) return unreadable;
  if (mode === 'stop_dispatch') return { action: 'all-exhausted', reason: 'codex_priority_exhausted' };

  const ready = pool.filter(candidate => (!temporaryPlus || (planOf(candidate) === 'Plus' && !ambiguousIds.has(key(candidate.account.id)))) &&
    eligibility(candidate, reserved, temporaryPlus, now) === 'ready');
  ready.sort((a, b) => {
    const tierDiff = planTierRank(planOf(b)) - planTierRank(planOf(a));
    if (tierDiff !== 0) return tierDiff;
    const primaryDiff = (a.usage?.fiveHour?.usedPct ?? 100) - (b.usage?.fiveHour?.usedPct ?? 100);
    if (primaryDiff !== 0) return primaryDiff;
    const weeklyDiff = (a.usage?.weekly?.usedPct ?? 0) - (b.usage?.weekly?.usedPct ?? 0);
    if (weeklyDiff !== 0) return weeklyDiff;
    return a.account.id.localeCompare(b.account.id);
  });
  const topTier = ready.length > 0 ? planTierRank(planOf(ready[0]!)) : -1;
  const activeSameTopTier = ready.find(
    (candidate) => candidate.account.id === activeId && planTierRank(planOf(candidate)) === topTier,
  );
  const fallback = activeSameTopTier ?? ready[0];
  return fallback ? select(fallback.account, activeId, temporaryPlus ? 'codex_priority_temporary_plus' : 'codex_priority_fallback') :
    { action: 'no-switch', reason: 'codex_priority_no_fallback' };
}
