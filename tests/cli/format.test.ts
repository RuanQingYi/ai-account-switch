import { describe, expect, it } from 'vitest';
import {
  renderAgyUsageReport,
  renderDoctorReport,
  renderMigrateReport,
  renderProviderRows,
  renderStatusOverview,
  renderSwitchResult,
} from '../../packages/cli/src/format.js';
import { stripAnsi, visibleWidth } from '../../packages/cli/src/ui-theme.js';

function assertBoxAligned(rendered: string) {
  const lines = rendered.split('\n').filter((l) => l.trim().length > 0);
  expect(lines.length).toBeGreaterThanOrEqual(3);
  const widths = lines.map((l) => visibleWidth(l));
  const expected = widths[0];
  for (const w of widths) {
    expect(w).toBe(expected);
  }
}

describe('CLI rainbow formatting & ANSI-aware alignment', () => {
  it('keeps every box line identically aligned with 24-bit TrueColor ANSI enabled', () => {
    const prevForce = process.env.FORCE_COLOR;
    const prevNo = process.env.NO_COLOR;
    process.env.FORCE_COLOR = '3';
    delete process.env.NO_COLOR;
    try {
      const claudeRows = [
        {
          rowNumber: 1,
          active: true,
          account: {
            id: 'cc_1',
            provider: 'claude' as const,
            slot: 1,
            email: 'claude2@elitegmt.com',
            displayName: 'Elitegmt Team',
            authMethod: 'oauth' as const,
            externalIds: {},
            plan: 'Team',
            addedAt: '2026-11-25T00:00:00Z',
          },
          usage: {
            provider: 'claude' as const,
            accountId: 'cc_1',
            plan: 'Team',
            fiveHour: { usedPct: 3, remainingPct: 97, resetsAt: '2026-11-26T00:00:00Z' },
            weekly: { usedPct: 58, remainingPct: 42, resetsAt: '2026-11-28T00:00:00Z' },
            scopedModels: [{ name: 'Fable', usedPct: 78, remainingPct: 22 }],
            fetchedAt: '2026-11-25T13:00:00Z',
            source: 'api' as const,
          },
        },
        {
          rowNumber: 2,
          active: false,
          account: {
            id: 'cc_2',
            provider: 'claude' as const,
            slot: 2,
            email: 'claude3@elitegmt.com',
            alias: 'account-claude3',
            authMethod: 'oauth' as const,
            externalIds: {},
            plan: 'Team',
            addedAt: '2026-11-25T00:00:00Z',
          },
          usage: {
            provider: 'claude' as const,
            accountId: 'cc_2',
            plan: 'Team',
            fiveHour: { usedPct: 0, remainingPct: 100, resetsAt: '2026-11-26T00:00:00Z' },
            weekly: { usedPct: 6, remainingPct: 94, resetsAt: '2026-12-01T00:00:00Z' },
            fetchedAt: '2026-11-25T13:00:00Z',
            source: 'api' as const,
          },
        },
      ];

      const listBox = renderProviderRows(claudeRows, {
        provider: 'claude',
        displayName: 'Claude Code',
        width: 112,
      });
      expect(listBox).toContain('\x1b[38;2;');
      expect(stripAnsi(listBox)).toContain('Team');
      expect(stripAnsi(listBox)).toContain('Fable 22%');
      assertBoxAligned(listBox);

      const switchBox = renderSwitchResult({
        provider: 'claude',
        switched: true,
        toAccountId: 'cc_1',
        toLabel: 'claude2@elitegmt.com',
        impact: 'hot',
        warnings: [],
      });
      assertBoxAligned(switchBox);

      const doctorBox = renderDoctorReport({
        timestamp: '2026-11-25T13:00:00Z',
        platform: 'win32/x64',
        osSecurityKind: 'windows-dpapi',
        checks: [
          {
            id: 'cli-claude',
            category: 'cli',
            label: 'Claude Code CLI',
            status: 'ok',
            detail: '2.1.332 (Claude Code) with a very long path that wraps cleanly inside the box without ever breaking the right border',
          },
        ],
      });
      assertBoxAligned(doctorBox);

      const agyBox = renderAgyUsageReport([
        {
          accountId: 'acct_u',
          email: 'ultra@gmail.com',
          alias: 'vi2zh.updater',
          active: true,
          usage: {
            provider: 'antigravity',
            accountId: 'acct_u',
            plan: 'Ultra',
            groups: [
              {
                name: 'Gemini Models',
                fiveHour: { usedPct: 5, remainingPct: 95 },
                weekly: { usedPct: 16, remainingPct: 84 },
              },
            ],
            fetchedAt: '2026-11-25T13:00:00Z',
            source: 'api',
          },
        },
      ]);
      assertBoxAligned(agyBox);

      const migrateBox = renderMigrateReport({
        dryRun: true,
        items: [{ source: 'cswap', provider: 'claude', email: 'c1@test.com', status: 'imported' }],
        importedCount: 1,
        skippedCount: 0,
        errorCount: 0,
      });
      assertBoxAligned(migrateBox);

      const overview = renderStatusOverview({
        providers: {
          claude: { provider: 'claude', displayName: 'Claude Code', activeAccountId: 'cc_1', accounts: claudeRows },
          codex: { provider: 'codex', displayName: 'Codex / Codext', accounts: [] },
          antigravity: { provider: 'antigravity', displayName: 'Antigravity', accounts: [] },
        },
        presets: [],
        dirMappings: [],
        settings: {
          offlineMode: false,
          liveIntervalSeconds: 30,
          claudeHeaderProbe: false,
          claudeFableProbe: false,
          claudeShareHistory: true,
          autoswitch: {
            enabled: false,
            thresholdPct: 90,
            weeklyThresholdPct: 95,
            hysteresisPct: 5,
            cooldownMinutes: 10,
            strategy: 'best',
          },
        },
        alerts: [{ id: 'a1', severity: 'warn', provider: 'codex', title: 'Pace', detail: 'Ahead of pace' }],
      });
      expect(stripAnsi(overview)).toContain('AI ACCOUNT SWITCH');
      expect(stripAnsi(overview)).toContain('HEALTH ALERTS');
    } finally {
      if (prevForce === undefined) delete process.env.FORCE_COLOR;
      else process.env.FORCE_COLOR = prevForce;
      if (prevNo !== undefined) process.env.NO_COLOR = prevNo;
    }
  });
});
