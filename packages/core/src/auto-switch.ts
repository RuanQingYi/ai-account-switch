import fsp from 'node:fs/promises';
import { atomicWriteFile, withFileLock } from './fs-atomic.js';
import { getAccswHome, getAutoSwitchStatePath } from './paths.js';
import type {
  AccountRecord,
  AutoSwitchEvent,
  AutoSwitchSettings,
  AutoSwitchStrategy,
  ProviderId,
  QuotaDecisionSummary,
  SwitchStrategy,
  UsageSnapshot,
} from './types.js';

export interface CandidateUsage {
  account: AccountRecord;
  usage: UsageSnapshot | null;
}

export interface AutoSwitchProviderState {
  lastSwitchAt?: string;
  lastSwitchFrom?: string;
  lastSwitchTo?: string;
}

export interface AutoSwitchPersistedState {
  version: 1;
  providers: Partial<Record<ProviderId, AutoSwitchProviderState>>;
}

export interface AutoSwitchDecision {
  action: 'switch' | 'no-switch' | 'all-exhausted';
  reason: string;
  target?: AccountRecord;
  measuredWindow?: string;
}

export function getPlanTierRank(
  provider: ProviderId,
  account: AccountRecord,
  usage: UsageSnapshot | null,
): number {
  const rawPlan = ((usage?.plan || account.plan) ?? '').trim().toLowerCase();
  if (!rawPlan || rawPlan === 'unknown') return 1;
  if (rawPlan.includes('free')) return 0;
  if (provider === 'codex') {
    if (rawPlan.includes('business') || rawPlan.includes('team') || rawPlan.includes('enterprise')) return 3;
    if (rawPlan.includes('pro')) return 2;
    if (rawPlan.includes('plus')) return 1;
    return 1;
  }
  if (provider === 'claude') {
    if (rawPlan.includes('enterprise') || rawPlan.includes('team') || rawPlan.includes('ultra') || rawPlan.includes('max')) {
      return 3;
    }
    if (rawPlan.includes('pro')) return 2;
    return 1;
  }
  if (provider === 'antigravity') {
    if (rawPlan.includes('ultra')) return 3;
    if (rawPlan.includes('pro')) return 2;
    return 1;
  }
  return 1;
}

function effectiveWindowUsedPct(
  win: { usedPct?: number; resetsAt?: string } | undefined,
  fetchedMs: number,
  nowMs: number,
): number | undefined {
  if (!win || typeof win.usedPct !== 'number' || !Number.isFinite(win.usedPct)) return undefined;
  if (win.resetsAt) {
    const resetMs = Date.parse(win.resetsAt);
    // Only normalize to 0% when the reset timestamp actually crossed AFTER the sample was fetched
    if (Number.isFinite(resetMs) && Number.isFinite(fetchedMs) && fetchedMs < resetMs && resetMs <= nowMs) {
      return 0;
    }
  }
  return win.usedPct;
}

export function getWindowLimits(
  account: AccountRecord,
  usage: UsageSnapshot | null,
  settings: AutoSwitchSettings,
  nowMs = Date.now(),
): {
  fiveHourUsed?: number;
  weeklyUsed?: number;
  weeklyResetsAt?: number;
  scopedUsed?: number;
  scopedResetsAt?: number;
  scopedModelName?: string;
  worstMarginRemaining: number;
  fiveHourThreshold: number;
  weeklyThreshold: number;
  overLine: boolean;
  atLimit: boolean;
  hasUsableUsage: boolean;
} {
  const fiveHourThreshold = account.thresholdPct ?? settings.threshold;
  const weeklyThreshold = account.weeklyThresholdPct ?? settings.weeklyThreshold;

  if (!usage || usage.stale) {
    return {
      worstMarginRemaining: -Infinity,
      fiveHourThreshold,
      weeklyThreshold,
      overLine: false,
      atLimit: false,
      hasUsableUsage: false,
    };
  }

  const fetchedMs = usage.fetchedAt ? Date.parse(usage.fetchedAt) : Number.NaN;
  const fiveHourUsed = effectiveWindowUsedPct(usage.fiveHour, fetchedMs, nowMs);
  const weeklyUsed = effectiveWindowUsedPct(usage.weekly, fetchedMs, nowMs);
  const weeklyResetsAt = usage.weekly?.resetsAt ? Date.parse(usage.weekly.resetsAt) : undefined;

  let scopedUsed: number | undefined;
  let scopedResetsAt: number | undefined;
  let scopedModelName: string | undefined;
  if (settings.model && usage.scopedModels?.length) {
    const targets = settings.model
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    for (const m of usage.scopedModels) {
      if (targets.includes('all') || targets.includes(m.name.toLowerCase())) {
        const effUsed = effectiveWindowUsedPct(m, fetchedMs, nowMs);
        if (effUsed !== undefined && (scopedUsed === undefined || effUsed > scopedUsed)) {
          scopedUsed = effUsed;
          scopedResetsAt = m.resetsAt ? Date.parse(m.resetsAt) : undefined;
          scopedModelName = m.name;
        }
      }
    }
  }

  const rejectedResetsMs = usage.rejected?.resetsAt ? Date.parse(usage.rejected.resetsAt) : NaN;
  const rejectedActive =
    Boolean(usage.rejected) &&
    !(Number.isFinite(rejectedResetsMs) && Number.isFinite(fetchedMs) && fetchedMs < rejectedResetsMs && rejectedResetsMs <= nowMs);

  const margins: number[] = [];
  let overLine = false;
  let atLimit = rejectedActive;

  if (fiveHourUsed !== undefined) {
    margins.push(fiveHourThreshold - fiveHourUsed);
    if (fiveHourUsed >= fiveHourThreshold) overLine = true;
    if (fiveHourUsed >= 100) atLimit = true;
  }
  if (weeklyUsed !== undefined) {
    margins.push(weeklyThreshold - weeklyUsed);
    if (weeklyUsed >= weeklyThreshold) overLine = true;
    if (weeklyUsed >= 100) atLimit = true;
  }
  if (scopedUsed !== undefined) {
    margins.push(weeklyThreshold - scopedUsed);
    if (scopedUsed >= weeklyThreshold) overLine = true;
    if (scopedUsed >= 100) atLimit = true;
  }

  if (rejectedActive) {
    overLine = true;
    atLimit = true;
  }

  const worstMarginRemaining = margins.length > 0 ? Math.min(...margins) : -Infinity;

  return {
    fiveHourUsed,
    weeklyUsed,
    weeklyResetsAt: Number.isFinite(weeklyResetsAt) ? weeklyResetsAt : undefined,
    scopedUsed,
    scopedResetsAt: Number.isFinite(scopedResetsAt) ? scopedResetsAt : undefined,
    scopedModelName,
    worstMarginRemaining,
    fiveHourThreshold,
    weeklyThreshold,
    overLine,
    atLimit,
    hasUsableUsage: margins.length > 0 || rejectedActive,
  };
}

export function selectManualSwitchTarget(
  orderedAccounts: CandidateUsage[],
  activeAccountId: string | undefined,
  strategy: SwitchStrategy,
  settings: AutoSwitchSettings,
  nowMs = Date.now(),
): CandidateUsage | null {
  const eligible = orderedAccounts.filter(
    (c) =>
      c.account.id !== activeAccountId &&
      !c.account.disabled &&
      !c.account.quarantined &&
      (settings.includeApiKeyAccounts || c.account.authMethod !== 'apikey'),
  );
  if (eligible.length === 0) return null;

  if (strategy === 'next-available') {
    const activeIdx = orderedAccounts.findIndex((c) => c.account.id === activeAccountId);
    const rotated =
      activeIdx >= 0
        ? [...orderedAccounts.slice(activeIdx + 1), ...orderedAccounts.slice(0, activeIdx)]
        : orderedAccounts;
    const valid = rotated.filter(
      (c) =>
        c.account.id !== activeAccountId &&
        !c.account.disabled &&
        !c.account.quarantined &&
        (settings.includeApiKeyAccounts || c.account.authMethod !== 'apikey'),
    );
    const nonLimited = valid.filter((c) => !getWindowLimits(c.account, c.usage, settings, nowMs).atLimit);
    if (nonLimited.length > 0) {
      const bestTier = Math.max(
        ...nonLimited.map((c) => getPlanTierRank(c.account.provider, c.account, c.usage)),
      );
      const topTierMatch = nonLimited.find(
        (c) => getPlanTierRank(c.account.provider, c.account, c.usage) === bestTier,
      );
      return topTierMatch ?? nonLimited[0] ?? null;
    }
    return valid[0] ?? null;
  }

  return rankCandidates(eligible, strategy, settings, nowMs)[0] ?? null;
}

export function rankCandidates(
  candidates: CandidateUsage[],
  strategy: AutoSwitchStrategy,
  settings: AutoSwitchSettings,
  nowMs = Date.now(),
): CandidateUsage[] {
  const scored = candidates.map((c) => {
    const limits = getWindowLimits(c.account, c.usage, settings, nowMs);
    const effectiveReset = limits.weeklyResetsAt ?? limits.scopedResetsAt ?? Infinity;
    const headroom = limits.hasUsableUsage ? limits.worstMarginRemaining : -1000;
    const tier = c.account.priorityTier ?? 0;
    const planTier = getPlanTierRank(c.account.provider, c.account, c.usage);
    return { c, limits, effectiveReset, headroom, tier, planTier };
  });

  scored.sort((a, b) => {
    // Non-at-limit accounts always beat at-limit accounts
    if (a.limits.atLimit !== b.limits.atLimit) {
      return a.limits.atLimit ? 1 : -1;
    }

    // Accounts with usable usage beat missing-usage accounts
    if (a.limits.hasUsableUsage !== b.limits.hasUsableUsage) {
      return a.limits.hasUsableUsage ? -1 : 1;
    }

    // Free accounts always sort behind paid accounts
    const aFree = a.planTier === 0;
    const bFree = b.planTier === 0;
    if (aFree !== bFree) return aFree ? 1 : -1;

    if (strategy === 'priority-consume-first') {
      if (a.tier !== b.tier) return b.tier - a.tier;
      if (a.planTier !== b.planTier) return b.planTier - a.planTier;
      const aUnder = !a.limits.overLine;
      const bUnder = !b.limits.overLine;
      if (aUnder !== bUnder) return aUnder ? -1 : 1;
      if (a.effectiveReset !== b.effectiveReset) return a.effectiveReset - b.effectiveReset;
      return b.headroom - a.headroom;
    }

    // Under-threshold accounts always beat over-threshold accounts before tier/headroom comparison
    const aUnder = !a.limits.overLine;
    const bUnder = !b.limits.overLine;
    if (aUnder !== bUnder) return aUnder ? -1 : 1;

    // Higher explicit priorityTier or paid plan tier (e.g. Codex Business > Plus) always takes precedence
    if (a.tier !== b.tier) return b.tier - a.tier;
    if (a.planTier !== b.planTier) return b.planTier - a.planTier;

    if (strategy === 'weekly-first' || strategy === 'consume-first') {
      // Accounts under threshold with hysteresis landing room first
      const aLandingRoom = a.headroom >= settings.hysteresisPct;
      const bLandingRoom = b.headroom >= settings.hysteresisPct;
      if (aLandingRoom !== bLandingRoom) return aLandingRoom ? -1 : 1;

      if (aUnder && bUnder) {
        if (a.effectiveReset !== b.effectiveReset) {
          // Prefer soonest upcoming weekly reset (> now)
          const aValid = a.effectiveReset > nowMs ? a.effectiveReset : Infinity;
          const bValid = b.effectiveReset > nowMs ? b.effectiveReset : Infinity;
          if (aValid !== bValid) return aValid - bValid;
        }
      }
      return b.headroom - a.headroom;
    }

    // 'best' (default): most headroom remaining within the highest available tier
    return b.headroom - a.headroom;
  });

  return scored.map((s) => s.c);
}

export function evaluateAutoSwitch(
  provider: ProviderId,
  orderedAccounts: CandidateUsage[],
  activeAccountId: string | undefined,
  settings: AutoSwitchSettings,
  persistedState: AutoSwitchProviderState | undefined,
  nowMs = Date.now(),
): AutoSwitchDecision {
  if (orderedAccounts.length === 0) {
    return { action: 'no-switch', reason: 'no_accounts' };
  }

  const active = orderedAccounts.find((c) => c.account.id === activeAccountId);
  if (!active) {
    return { action: 'no-switch', reason: 'no_active_account' };
  }

  const activeLimits = getWindowLimits(active.account, active.usage, settings, nowMs);
  if (!activeLimits.hasUsableUsage && !active.account.quarantined) {
    return { action: 'no-switch', reason: 'active_usage_unavailable' };
  }

  const cooldownMs = settings.cooldownSeconds * 1000;
  const lastSwitchMs = persistedState?.lastSwitchAt ? Date.parse(persistedState.lastSwitchAt) : 0;
  const inCooldown = lastSwitchMs > 0 && nowMs - lastSwitchMs < cooldownMs;

  const eligible = orderedAccounts.filter(
    (c) =>
      c.account.id !== active.account.id &&
      !c.account.disabled &&
      !c.account.quarantined &&
      (settings.includeApiKeyAccounts || c.account.authMethod !== 'apikey'),
  );

  if (eligible.length === 0) {
    if (activeLimits.atLimit) {
      return { action: 'all-exhausted', reason: 'no_eligible_candidates' };
    }
    return { action: 'no-switch', reason: 'no_eligible_candidates' };
  }

  const ranked = rankCandidates(eligible, settings.strategy, settings, nowMs);
  const top = ranked[0]!;
  const topLimits = getWindowLimits(top.account, top.usage, settings, nowMs);
  const activePlanTier = getPlanTierRank(provider, active.account, active.usage);
  const topPlanTier = getPlanTierRank(provider, top.account, top.usage);

  // priority-consume-first never lands on an account over its switch lines
  if (settings.strategy === 'priority-consume-first') {
    const viable = ranked.find((c) => {
      const l = getWindowLimits(c.account, c.usage, settings, nowMs);
      return l.hasUsableUsage && !l.overLine && !l.atLimit;
    });
    if (!viable) {
      return {
        action: activeLimits.atLimit ? 'all-exhausted' : 'no-switch',
        reason: 'priority_holds_no_under_line_target',
      };
    }
    const viableTier = viable.account.priorityTier ?? 0;
    const activeTier = active.account.priorityTier ?? 0;
    const viablePlanTier = getPlanTierRank(provider, viable.account, viable.usage);
    if (
      activeLimits.overLine ||
      activeLimits.atLimit ||
      (!inCooldown && (viableTier > activeTier || (viableTier === activeTier && viablePlanTier > activePlanTier)))
    ) {
      return {
        action: 'switch',
        target: viable.account,
        reason:
          activeLimits.overLine || activeLimits.atLimit
            ? 'active_over_threshold'
            : viableTier > activeTier
              ? `higher_priority_tier_${viableTier}`
              : 'higher_plan_tier_recovered',
      };
    }
    return { action: 'no-switch', reason: 'active_priority_healthy' };
  }

  // Proactively return to a higher plan tier (e.g. Codex Business over Plus) once a healthy higher-tier seat exists
  if (
    !activeLimits.overLine &&
    !activeLimits.atLimit &&
    !inCooldown &&
    topLimits.hasUsableUsage &&
    !topLimits.overLine &&
    !topLimits.atLimit &&
    topPlanTier > activePlanTier
  ) {
    return {
      action: 'switch',
      target: top.account,
      reason: 'higher_plan_tier_recovered',
    };
  }

  // consume-first proactively switches to sooner-resetting weekly account with landing room (same or higher tier only)
  if (settings.strategy === 'consume-first' && !activeLimits.overLine && !inCooldown) {
    const activeReset = activeLimits.weeklyResetsAt ?? Infinity;
    const topReset = topLimits.weeklyResetsAt ?? Infinity;
    if (
      topLimits.hasUsableUsage &&
      !topLimits.overLine &&
      topPlanTier >= activePlanTier &&
      topLimits.worstMarginRemaining >= settings.hysteresisPct &&
      topReset < activeReset
    ) {
      return {
        action: 'switch',
        target: top.account,
        reason: 'consume_first_sooner_weekly_reset',
      };
    }
  }

  // If active is healthy and under its threshold, stay put
  if (!activeLimits.overLine && !activeLimits.atLimit && !active.account.quarantined) {
    return { action: 'no-switch', reason: 'within_threshold' };
  }

  // Active hit limit or threshold!
  if (inCooldown && !activeLimits.atLimit && !active.account.quarantined) {
    return { action: 'no-switch', reason: 'cooldown_active' };
  }

  // Check if all candidates are also at limit
  if (topLimits.atLimit) {
    return { action: 'all-exhausted', reason: 'all_accounts_exhausted' };
  }

  // If active is not yet at 100%, enforce hysteresis margin when both are near line
  if (!activeLimits.atLimit && topLimits.hasUsableUsage) {
    const gain = topLimits.worstMarginRemaining - activeLimits.worstMarginRemaining;
    if (topLimits.overLine && gain < Math.min(3, Math.max(0, activeLimits.worstMarginRemaining))) {
      return { action: 'no-switch', reason: 'hysteresis_hold' };
    }
    if (!topLimits.overLine && activeLimits.overLine && gain < settings.hysteresisPct && topLimits.worstMarginRemaining < settings.hysteresisPct) {
      // Allow switch if active is over line and candidate is under line unless literally hovering within 1%
      if (gain < 1) {
        return { action: 'no-switch', reason: 'hysteresis_hold' };
      }
    }
  }

  if (!topLimits.hasUsableUsage && !activeLimits.atLimit) {
    return { action: 'no-switch', reason: 'candidate_usage_unavailable' };
  }

  return {
    action: 'switch',
    target: top.account,
    reason: activeLimits.atLimit ? 'active_at_limit' : 'active_reached_threshold',
    measuredWindow:
      activeLimits.fiveHourUsed !== undefined && activeLimits.fiveHourUsed >= activeLimits.fiveHourThreshold
        ? `5h ${activeLimits.fiveHourUsed}% >= ${activeLimits.fiveHourThreshold}%`
        : activeLimits.weeklyUsed !== undefined
          ? `7d ${activeLimits.weeklyUsed}% >= ${activeLimits.weeklyThreshold}%`
          : undefined,
  };
}

export function summarizeQuotaDecision(
  account: AccountRecord,
  usage: UsageSnapshot | null,
  settings: AutoSwitchSettings,
  nowMs = Date.now(),
): QuotaDecisionSummary {
  const stale = Boolean(usage?.stale || usage?.error);
  const fetchedMs = usage?.fetchedAt ? Date.parse(usage.fetchedAt) : Number.NaN;
  const ageMs = Number.isFinite(fetchedMs) ? nowMs - fetchedMs : Number.NaN;
  const clockSkewed = !Number.isFinite(ageMs) || ageMs < -60_000;
  const sampleAgeSeconds =
    !clockSkewed && Number.isFinite(ageMs) ? Math.max(0, Math.round(ageMs / 1000)) : undefined;

  if (!usage || clockSkewed) {
    return {
      schemaVersion: 1,
      status: 'unknown',
      reason: !usage ? 'no_usage_sample' : 'clock_skew_or_missing_timestamp',
      stale: true,
      source: usage?.source,
      nextResetAt: usage?.rejected?.resetsAt ?? usage?.fiveHour?.resetsAt ?? usage?.weekly?.resetsAt,
      nextResetEstimated: false,
    };
  }

  const limits = getWindowLimits(account, usage, settings, nowMs);
  if (!limits.hasUsableUsage || usage.stale) {
    return {
      schemaVersion: 1,
      status: 'unknown',
      reason: usage.error ? `stale_cache (${usage.error})` : 'insufficient_usage_evidence',
      stale: true,
      source: usage.source,
      sampleAgeSeconds,
      nextResetAt:
        usage.rejected?.resetsAt ??
        usage.fiveHour?.resetsAt ??
        usage.weekly?.resetsAt ??
        usage.fiveHour?.projectedExhaustionAt ??
        usage.weekly?.projectedExhaustionAt,
      nextResetEstimated:
        !usage.rejected?.resetsAt && !usage.fiveHour?.resetsAt && !usage.weekly?.resetsAt
          ? Boolean(usage.fiveHour?.projectedExhaustionAt || usage.weekly?.projectedExhaustionAt)
          : false,
    };
  }

  type WindowCandidate = {
    window: QuotaDecisionSummary['limitingWindow'];
    scope?: string;
    usedPct: number;
    thresholdPct: number;
    margin: number;
    resetsAt?: string;
  };
  const candidates: WindowCandidate[] = [];
  if (limits.fiveHourUsed !== undefined) {
    candidates.push({
      window: 'fiveHour',
      scope: usage.fiveHour?.label ?? '5h',
      usedPct: limits.fiveHourUsed,
      thresholdPct: limits.fiveHourThreshold,
      margin: limits.fiveHourThreshold - limits.fiveHourUsed,
      resetsAt: usage.fiveHour?.resetsAt,
    });
  }
  if (limits.weeklyUsed !== undefined) {
    candidates.push({
      window: 'weekly',
      scope: usage.weekly?.label ?? '7d',
      usedPct: limits.weeklyUsed,
      thresholdPct: limits.weeklyThreshold,
      margin: limits.weeklyThreshold - limits.weeklyUsed,
      resetsAt: usage.weekly?.resetsAt,
    });
  }
  if (limits.scopedUsed !== undefined) {
    candidates.push({
      window: 'scopedModel',
      scope: limits.scopedModelName ?? settings.model ?? 'scoped-model',
      usedPct: limits.scopedUsed,
      thresholdPct: limits.weeklyThreshold,
      margin: limits.weeklyThreshold - limits.scopedUsed,
      resetsAt:
        limits.scopedResetsAt !== undefined
          ? new Date(limits.scopedResetsAt).toISOString()
          : undefined,
    });
  }
  candidates.sort((a, b) => a.margin - b.margin);
  const tightest = candidates[0];

  if (usage.rejected) {
    return {
      schemaVersion: 1,
      status: 'wait',
      reason: 'provider_rejected',
      limitingWindow: 'rejected',
      limitingScope: tightest?.scope ?? 'account',
      usedPct: tightest?.usedPct,
      thresholdPct: tightest?.thresholdPct,
      nextResetAt: usage.rejected.resetsAt ?? tightest?.resetsAt,
      nextResetEstimated: false,
      sampleAgeSeconds,
      source: usage.source,
      stale,
    };
  }

  if (limits.overLine || limits.atLimit) {
    return {
      schemaVersion: 1,
      status: 'wait',
      reason: limits.atLimit ? 'quota_exhausted' : 'above_threshold',
      limitingWindow: tightest?.window,
      limitingScope: tightest?.scope,
      usedPct: tightest?.usedPct,
      thresholdPct: tightest?.thresholdPct,
      nextResetAt: tightest?.resetsAt ?? usage.fiveHour?.resetsAt ?? usage.weekly?.resetsAt,
      nextResetEstimated: false,
      sampleAgeSeconds,
      source: usage.source,
      stale,
    };
  }

  return {
    schemaVersion: 1,
    status: 'ready',
    reason: 'within_threshold',
    limitingWindow: tightest?.window,
    limitingScope: tightest?.scope,
    usedPct: tightest?.usedPct,
    thresholdPct: tightest?.thresholdPct,
    nextResetAt: tightest?.resetsAt ?? usage.fiveHour?.resetsAt ?? usage.weekly?.resetsAt,
    nextResetEstimated: false,
    sampleAgeSeconds,
    source: usage.source,
    stale,
  };
}

export class AutoSwitchStateStore {
  public readonly statePath: string;

  constructor(home: string = getAccswHome()) {
    this.statePath = getAutoSwitchStatePath(home);
  }

  async load(): Promise<AutoSwitchPersistedState> {
    const raw = await fsp.readFile(this.statePath, 'utf8').catch(() => null);
    if (!raw) return { version: 1, providers: {} };
    try {
      const parsed = JSON.parse(raw) as AutoSwitchPersistedState;
      if (parsed?.version === 1 && parsed.providers) return parsed;
    } catch {
      // ignore corrupt state
    }
    return { version: 1, providers: {} };
  }

  async recordSwitch(
    provider: ProviderId,
    fromId: string | undefined,
    toId: string,
    nowMs = Date.now(),
  ): Promise<void> {
    await withFileLock(`${this.statePath}.lock`, async () => {
      const state = await this.load();
      state.providers[provider] = {
        lastSwitchAt: new Date(nowMs).toISOString(),
        lastSwitchFrom: fromId,
        lastSwitchTo: toId,
      };
      await atomicWriteFile(this.statePath, `${JSON.stringify(state, null, 2)}\n`, 0o600);
    });
  }
}

export function createAutoSwitchEvent(
  provider: ProviderId,
  event: AutoSwitchEvent['event'],
  extra?: Partial<Omit<AutoSwitchEvent, 'schemaVersion' | 'provider' | 'event' | 'ts'>>,
): AutoSwitchEvent {
  return {
    schemaVersion: 1,
    provider,
    event,
    ts: new Date().toISOString(),
    ...extra,
  };
}
