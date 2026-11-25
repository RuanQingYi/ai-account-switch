import { describe, expect, it } from 'vitest';
import {
  type AccountRecord,
  type AutoSwitchSettings,
  type CandidateUsage,
  evaluateAutoSwitch,
} from '../../packages/core/src/index.js';

const baseSettings: AutoSwitchSettings = {
  threshold: 90,
  weeklyThreshold: 97,
  strategy: 'best',
  cooldownSeconds: 300,
  hysteresisPct: 10,
  pollIntervalSeconds: 60,
};

function mkAccount(id: string, extra: Partial<AccountRecord> = {}): AccountRecord {
  return {
    id,
    provider: 'claude',
    slot: 1,
    email: `${id}@example.com`,
    authMethod: 'oauth',
    externalIds: {},
    addedAt: '2026-11-01T00:00:00Z',
    ...extra,
  };
}

function mkCandidate(
  id: string,
  fiveUsed: number,
  weeklyUsed: number,
  weeklyResetIso: string,
  extra: Partial<AccountRecord> = {},
): CandidateUsage {
  return {
    account: mkAccount(id, extra),
    usage: {
      provider: 'claude',
      accountId: id,
      fiveHour: { usedPct: fiveUsed, remainingPct: 100 - fiveUsed },
      weekly: { usedPct: weeklyUsed, remainingPct: 100 - weeklyUsed, resetsAt: weeklyResetIso },
      fetchedAt: '2026-11-25T10:00:00Z',
      source: 'api',
    },
  };
}

describe('AutoSwitchEngine', () => {
  const now = Date.parse('2026-11-25T10:00:00Z');
  const soon = '2026-11-26T10:00:00Z';
  const later = '2026-11-30T10:00:00Z';

  it('switches to candidate with most headroom under best strategy when threshold reached', () => {
    const list = [
      mkCandidate('a1', 92, 40, later),
      mkCandidate('a2', 45, 50, later),
      mkCandidate('a3', 10, 20, later),
    ];
    const d = evaluateAutoSwitch('claude', list, 'a1', baseSettings, undefined, now);
    expect(d.action).toBe('switch');
    expect(d.target?.id).toBe('a3');
  });

  it('picks soonest-resetting weekly account under weekly-first & consume-first', () => {
    const list = [
      mkCandidate('a1', 30, 30, later),
      mkCandidate('a2', 20, 40, soon),
      mkCandidate('a3', 5, 10, later),
    ];
    const d = evaluateAutoSwitch(
      'codex',
      list,
      'a1',
      { ...baseSettings, strategy: 'consume-first' },
      undefined,
      now,
    );
    expect(d.action).toBe('switch');
    expect(d.target?.id).toBe('a2');
  });

  it('respects cooldown, disabled flag, and priority-consume-first hold', () => {
    const list = [
      mkCandidate('a1', 91, 98, later, { priorityTier: 10 }),
      mkCandidate('a2', 95, 98, soon, { priorityTier: 5 }),
      mkCandidate('a3', 10, 10, soon, { disabled: true, priorityTier: 100 }),
    ];
    const held = evaluateAutoSwitch(
      'antigravity',
      list,
      'a1',
      { ...baseSettings, strategy: 'priority-consume-first' },
      undefined,
      now,
    );
    expect(held.action).toBe('no-switch');
    expect(held.reason).toBe('priority_holds_no_under_line_target');

    const cooldown = evaluateAutoSwitch(
      'claude',
      [mkCandidate('a1', 92, 40, later), mkCandidate('a2', 10, 10, later)],
      'a1',
      baseSettings,
      { lastSwitchAt: new Date(now - 30_000).toISOString() },
      now,
    );
    expect(cooldown.action).toBe('no-switch');
    expect(cooldown.reason).toBe('cooldown_active');
  });
});
