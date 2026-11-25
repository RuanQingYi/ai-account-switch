import fsp from 'node:fs/promises';
import path from 'node:path';
import type { QuotaWindow, UsageSnapshot } from '@accsw/core';

interface RolloutWindowRaw {
  used_percent?: number;
  window_minutes?: number;
  resets_at?: number | string;
}

async function findNewestRolloutFile(sessionsDir: string): Promise<{ file: string; mtimeMs: number } | null> {
  let newest: { file: string; mtimeMs: number } | null = null;

  async function walk(dir: string): Promise<void> {
    const entries = await fsp.readdir(dir, { withFileTypes: true }).catch(() => []);
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        await walk(full);
      } else if (entry.isFile() && entry.name.startsWith('rollout-') && entry.name.endsWith('.jsonl')) {
        const st = await fsp.stat(full).catch(() => null);
        if (st && (!newest || st.mtimeMs > newest.mtimeMs)) {
          newest = { file: full, mtimeMs: st.mtimeMs };
        }
      }
    }
  }

  await walk(sessionsDir);
  return newest;
}

function parseRolloutWindow(win: RolloutWindowRaw | undefined, nowMs: number): QuotaWindow | undefined {
  if (!win || typeof win.used_percent !== 'number' || !Number.isFinite(win.used_percent)) {
    return undefined;
  }
  const usedPct = Math.max(0, Math.min(100, Math.round(win.used_percent * 100) / 100));
  let resetsAt: string | undefined;
  let stale = false;

  if (typeof win.resets_at === 'number' && Number.isFinite(win.resets_at) && win.resets_at > 0) {
    const ms = win.resets_at > 10_000_000_000 ? win.resets_at : win.resets_at * 1000;
    resetsAt = new Date(ms).toISOString();
    if (ms <= nowMs) stale = true;
  } else if (typeof win.resets_at === 'string' && win.resets_at.trim()) {
    const ms = Date.parse(win.resets_at);
    if (Number.isFinite(ms)) {
      resetsAt = new Date(ms).toISOString();
      if (ms <= nowMs) stale = true;
    } else {
      stale = true;
    }
  } else {
    stale = true;
  }

  return {
    usedPct,
    remainingPct: Math.max(0, Math.min(100, Math.round((100 - usedPct) * 100) / 100)),
    resetsAt,
    stale,
  };
}

export async function readLocalCodexRolloutUsage(
  codexHome: string,
  accountId: string,
  nowMs = Date.now(),
): Promise<UsageSnapshot | null> {
  const sessionsDir = path.join(codexHome, 'sessions');
  const newest = await findNewestRolloutFile(sessionsDir);
  if (!newest) return null;

  const raw = await fsp.readFile(newest.file, 'utf8').catch(() => null);
  if (!raw) return null;

  const lines = raw.split(/\r?\n/).filter(Boolean);
  for (let i = lines.length - 1; i >= 0; i--) {
    try {
      const row = JSON.parse(lines[i]!) as {
        type?: string;
        payload?: {
          type?: string;
          rate_limits?: {
            primary?: RolloutWindowRaw;
            secondary?: RolloutWindowRaw;
          } | null;
        };
      };
      if (row.type !== 'event_msg' || row.payload?.type !== 'token_count') continue;
      const rl = row.payload.rate_limits;
      if (!rl || typeof rl !== 'object') continue;

      let fiveHour: QuotaWindow | undefined;
      let weekly: QuotaWindow | undefined;
      for (const candidate of [rl.primary, rl.secondary]) {
        if (!candidate) continue;
        const parsed = parseRolloutWindow(candidate, nowMs);
        if (!parsed) continue;
        if (candidate.window_minutes === 10080) weekly = parsed;
        else if (candidate.window_minutes === 300 || !fiveHour) fiveHour = parsed;
      }

      if (!fiveHour && !weekly) continue;
      return {
        provider: 'codex',
        accountId,
        fiveHour,
        weekly,
        stale: Boolean(fiveHour?.stale || weekly?.stale),
        fetchedAt: new Date(newest.mtimeMs).toISOString(),
        source: 'local',
      };
    } catch {
      // skip malformed jsonl line
    }
  }

  return null;
}
