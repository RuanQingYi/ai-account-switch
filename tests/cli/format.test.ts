import { describe, expect, it } from 'vitest';
import {
  renderAgyUsageReport,
  renderDoctorReport,
  renderMigrateReport,
  renderProviderRows,
  renderStatusOverview,
  renderSwitchResult,
} from '../../packages/cli/src/format.js';
import { planBadge, seatBadge, stripAnsi, visibleWidth } from '../../packages/cli/src/ui-theme.js';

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
            email: 'account1@example.com',
            displayName: 'Example Group',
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
            email: 'account2@example.com',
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

      const resetBox = renderProviderRows(
        [
          {
            ...claudeRows[0]!,
            usage: {
              ...claudeRows[0]!.usage!,
              resetCredits: {
                availableCount: 1,
                cards: [
                  {
                    id: 'launch-2610-fable',
                    status: 'available',
                    resetsLeft: 1,
                    usableNow: true,
                    clears: ['five_hour', 'seven_day_overage_included'],
                    kind: 'fable',
                  },
                ],
              },
            },
          },
        ],
        { provider: 'claude', displayName: 'Claude Code', width: 140 },
      );
      expect(stripAnsi(resetBox)).toContain('+1 reset (Fable)');
      assertBoxAligned(resetBox);

      const switchBox = renderSwitchResult({
        provider: 'claude',
        switched: true,
        toAccountId: 'cc_1',
        toLabel: 'account1@example.com',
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
          alias: 'ultra-account',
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

      // Free badge renders "Free" (not "-") and non-manual alias / displayName are omitted from labels
      const freeListBox = renderProviderRows(
        [
          {
            rowNumber: 1,
            active: false,
            account: {
              id: 'ag_free',
              provider: 'antigravity',
              slot: 1,
              email: 'freeuser@gmail.com',
              alias: 'auto-migrated-alias',
              displayName: 'Org Display Name',
              authMethod: 'consumer',
              externalIds: {},
              plan: 'Free',
              addedAt: '2026-11-26T00:00:00Z',
            },
            usage: {
              provider: 'antigravity',
              accountId: 'ag_free',
              plan: 'Free',
              fetchedAt: '2026-11-26T00:00:00Z',
              source: 'api',
            },
          },
        ],
        { provider: 'antigravity', displayName: 'Antigravity', width: 112 },
      );
      const plainFree = stripAnsi(freeListBox);
      expect(plainFree).toContain('Free');
      expect(plainFree).toContain('freeuser@gmail.com');
      expect(plainFree).not.toContain('auto-migrated-alias');
      expect(plainFree).not.toContain('Org Display Name');
      assertBoxAligned(freeListBox);

      // Antigravity multi-group rows show each group's 5h & weekly quota by default without collapsing Gemini into 0%
      const agyRows = [
        {
          rowNumber: 1,
          active: true,
          account: {
            id: 'ag_pro',
            provider: 'antigravity' as const,
            slot: 1,
            email: 'pro@gmail.com',
            authMethod: 'consumer' as const,
            externalIds: {},
            plan: 'Pro',
            addedAt: '2026-11-26T00:00:00Z',
          },
          usage: {
            provider: 'antigravity' as const,
            accountId: 'ag_pro',
            plan: 'Pro',
            fiveHour: { usedPct: 100, remainingPct: 0, resetsAt: '2026-11-27T12:00:00Z', group: 'Claude and GPT models' },
            weekly: { usedPct: 100, remainingPct: 0, resetsAt: '2026-12-03T00:00:00Z', group: 'Claude and GPT models' },
            groups: [
              {
                name: 'Gemini Models',
                fiveHour: { usedPct: 15, remainingPct: 85, resetsAt: '2026-11-27T12:00:00Z', group: 'Gemini Models' },
                weekly: { usedPct: 26, remainingPct: 74, resetsAt: '2026-12-03T00:00:00Z', group: 'Gemini Models' },
              },
              {
                name: 'Claude and GPT models',
                fiveHour: { usedPct: 100, remainingPct: 0, resetsAt: '2026-11-27T12:00:00Z', group: 'Claude and GPT models' },
                weekly: { usedPct: 100, remainingPct: 0, resetsAt: '2026-12-03T00:00:00Z', group: 'Claude and GPT models' },
              },
            ],
            fetchedAt: '2026-11-27T01:00:00Z',
            source: 'api' as const,
          },
        },
      ];
      const agyListBox = renderProviderRows(agyRows, { provider: 'antigravity', displayName: 'Antigravity', width: 112 });
      const plainAgyList = stripAnsi(agyListBox);
      expect(plainAgyList).toContain('Gemini Models');
      expect(plainAgyList).toContain('85%');
      expect(plainAgyList).toContain('74%');
      expect(plainAgyList).toContain('Claude and GPT models');
      assertBoxAligned(agyListBox);

      const agyOverview = stripAnsi(
        renderStatusOverview({
          providers: {
            claude: { provider: 'claude', displayName: 'Claude Code', accounts: [] },
            codex: { provider: 'codex', displayName: 'Codex / Codext', accounts: [] },
            antigravity: { provider: 'antigravity', displayName: 'Antigravity', activeAccountId: 'ag_pro', accounts: agyRows },
          },
          presets: [],
          dirMappings: [],
          settings: {
            offlineMode: false,
            liveIntervalSeconds: 30,
            claudeHeaderProbe: false,
            claudeFableProbe: false,
            claudeShareHistory: true,
            autoswitch: { enabled: false, thresholdPct: 90, weeklyThresholdPct: 95, hysteresisPct: 5, cooldownMinutes: 10, strategy: 'best' },
          },
          alerts: [],
        }),
      );
      expect(agyOverview).toContain('Gemini Models');
      expect(agyOverview).toContain('85%');
      expect(agyOverview).toContain('Claude and GPT models');

      // Business plan pill uses the cyan team badge color and error-only quarantined Codex rows surface relogin! + err
      const bizPill = planBadge('Business');
      expect(bizPill).toContain('\x1b[1;38;2;10;20;34;48;2;0;212;255m');
      expect(stripAnsi(bizPill).trim()).toBe('Business');

      const premSeat = seatBadge('Premium');
      const stdSeat = seatBadge('Standard');
      expect(premSeat).toContain('\x1b[1;38;2;20;14;6;48;2;255;196;61m');
      expect(stripAnsi(premSeat).trim()).toBe('Premium');
      expect(stripAnsi(stdSeat).trim()).toBe('Standard');
      expect(seatBadge(undefined)).toBe('');

      const codexErrBox = renderProviderRows(
        [
          {
            rowNumber: 1,
            active: false,
            account: {
              id: 'cx_err',
              provider: 'codex',
              slot: 4,
              email: 'member@company.com',
              displayName: 'Acme workspace',
              authMethod: 'chatgpt',
              externalIds: {},
              plan: 'Business',
              seatTier: 'Standard',
              quarantined: true,
              quarantineReason: 'OpenAI revoked OAuth token (re-login required)',
              addedAt: '2026-11-28T00:00:00Z',
            },
            usage: {
              provider: 'codex',
              accountId: 'cx_err',
              plan: 'Business',
              seatTier: 'Standard',
              fetchedAt: '2026-11-28T16:00:00Z',
              source: 'cache',
              stale: true,
              error: 'token_revoked',
            },
          },
        ],
        { provider: 'codex', displayName: 'Codex / Codext', width: 140 },
      );
      const plainCodexErr = stripAnsi(codexErrBox);
      expect(plainCodexErr).toContain('Business');
      expect(plainCodexErr).toContain('Standard');
      expect(plainCodexErr).toContain('relogin!');
      expect(plainCodexErr).toContain('err:token_revoked');
      assertBoxAligned(codexErrBox);
    } finally {
      if (prevForce === undefined) delete process.env.FORCE_COLOR;
      else process.env.FORCE_COLOR = prevForce;
      if (prevNo !== undefined) process.env.NO_COLOR = prevNo;
    }
  });
});
