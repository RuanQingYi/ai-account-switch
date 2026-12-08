import { readFile } from 'node:fs/promises';
import path from 'node:path';
import type { AccountRecord, AutoSwitchDecision, CandidateUsage } from '@accsw/core';

type Eligibility = 'ready' | 'unavailable' | 'unknown';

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

function eligibility({ account, usage }: CandidateUsage, reserved: Set<string>, now: number): Eligibility {
  if (account.disabled || account.quarantined ||
      [account.id, account.externalIds.chatgptAccountId, account.email, account.alias].some((v) => reserved.has(key(v)))) {
    return 'unavailable';
  }
  // Multica allows a quota snapshot to be used for at most 15 minutes.
  const age = usage ? now - Date.parse(usage.fetchedAt) : NaN;
  if (!usage || usage.provider !== 'codex' || usage.accountId !== account.id ||
      usage.error || usage.stale || usage.ignored || usage.fiveHour?.stale || usage.weekly?.stale ||
      !Number.isFinite(age) || age < -60_000 || age > 15 * 60_000) {
    return key(account.plan) === 'free' ? 'unavailable' : 'unknown';
  }
  if (key(usage.plan || account.plan) === 'free' || usage.rejected) return 'unavailable';
  const primary = usage.fiveHour?.usedPct;
  const weekly = usage.weekly?.usedPct;
  if ((validPercent(primary) && primary >= 80) || (validPercent(weekly) && weekly >= 90)) return 'unavailable';
  if (!validPercent(primary) || (usage.weekly !== undefined && !validPercent(weekly))) return 'unknown';
  return 'ready';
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
  if (mode !== 'clear_and_fallback' && mode !== 'stop_dispatch') return unreadable;

  const pool = candidates.filter(({ account }) => account.provider === 'codex');
  const now = Date.now();
  let uncertain = false;
  for (const entry of config.accounts) {
    const candidate = matchEntry(entry, pool);
    const status = candidate ? eligibility(candidate, reserved, now) : 'unknown';
    if (candidate && status === 'ready') return select(candidate.account, activeId, 'codex_priority_selected');
    if (status === 'unknown') uncertain = true;
  }
  if (uncertain) return unreadable;
  if (mode === 'stop_dispatch') return { action: 'all-exhausted', reason: 'codex_priority_exhausted' };

  // Multica owns clearing the file. Re-evaluate its current contents on every call.
  const ready = pool.filter((candidate) => eligibility(candidate, reserved, now) === 'ready');
  const fallback = ready.find(({ account }) => account.id === activeId) ?? ready[0];
  return fallback ? select(fallback.account, activeId, 'codex_priority_fallback') :
    { action: 'no-switch', reason: 'codex_priority_no_fallback' };
}
