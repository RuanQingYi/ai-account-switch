import { ALL_PROVIDERS, type ProviderId, accountDisplayLabel } from '@accsw/core';
import type { AccountSwitchManager, AccountWithUsage, SystemStateSnapshot } from '@accsw/providers';
import { GLYPHS, formatQuotaCell, formatQuotaDecisionPlain } from '../format.js';
import {
  PALETTE,
  PROVIDER_THEME,
  fg,
  gradientText,
  padEndVis,
  pill,
  planBadge,
  rainbowDivider,
  rainbowText,
  renderBox,
  sampleRainbow,
  seatBadge,
  truncateVis,
  visibleWidth,
} from '../ui-theme.js';

type TabKind = 'all' | ProviderId;
const TABS: TabKind[] = ['all', 'claude', 'codex', 'antigravity'];
const SPINNER = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

export function renderTuiDecisionSummary(
  row: AccountWithUsage | undefined,
  nowMs = Date.now(),
): string {
  if (!row) return 'No account selected';
  const label = accountDisplayLabel(row.account);
  const text = formatQuotaDecisionPlain(row.quotaDecision, nowMs);
  return text ? `${label}: ${text}` : `${label}: unknown`;
}

export async function runLiveTui(
  manager: AccountSwitchManager,
  opts?: { initialTab?: TabKind },
): Promise<number> {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    const state = await manager.getState();
    process.stdout.write(
      `TUI requires an interactive terminal. Accounts loaded: ${ALL_PROVIDERS.reduce(
        (acc, p) => acc + state.providers[p].accounts.length,
        0,
      )}\n`,
    );
    return 1;
  }

  let tab: TabKind = opts?.initialTab ?? 'all';
  let selectedIdx = 0;
  let statusLine = 'Ready';
  let busyLabel: string | null = null;
  let offlineOverride: boolean | undefined;
  let state: SystemStateSnapshot = await manager.getState();
  let running = true;
  let animTick = 0;

  const getRows = (): AccountWithUsage[] => {
    if (tab === 'all') {
      return ALL_PROVIDERS.flatMap((p) => state.providers[p].accounts);
    }
    return state.providers[tab].accounts;
  };

  const render = () => {
    const cols = Math.max(76, Math.min(process.stdout.columns || 114, 134));
    const rows = getRows();
    if (selectedIdx >= rows.length) selectedIdx = Math.max(0, rows.length - 1);

    const phase = (animTick * 0.03) % 1;
    const out: string[] = ['\x1b[H\x1b[2J'];

    // Animated 7-color rainbow header bar
    const title = rainbowText('✦ AI ACCOUNT SWITCH · LIVE COCKPIT ✦', phase, true);
    const modeBadge = (offlineOverride ?? state.settings.offlineMode)
      ? pill('OFFLINE', PALETTE.warn, [24, 16, 4])
      : pill('LIVE API', PALETTE.ok, [8, 22, 16]);
    const tabBar = TABS.map((t, i) => {
      const label = `${i + 1}:${t.toUpperCase()}`;
      if (t === tab) {
        const bg = t === 'all' ? sampleRainbow(phase) : PROVIDER_THEME[t].accent;
        return pill(label, bg, [10, 14, 24]);
      }
      return fg(PALETTE.muted, ` ${label} `);
    }).join(' ');

    const headerGap = Math.max(2, cols - 4 - visibleWidth(title) - visibleWidth(modeBadge));
    out.push(
      renderBox(
        [`${title}${' '.repeat(headerGap)}${modeBadge}`, tabBar],
        { title: rainbowText('ACCSW TUI', phase + 0.15, true), width: cols, rainbowBorder: true },
      ),
    );

    const innerW = cols - 4;
    const barSlots = innerW >= 106 ? 6 : innerW >= 90 ? 4 : 0;
    const acctW = Math.max(20, Math.min(34, innerW - (barSlots > 0 ? 76 : 62)));

    const bodyLines: string[] = [];
    if (rows.length === 0) {
      bodyLines.push(fg(PALETTE.muted, '  No accounts stored for this tab. Run `accsw add <provider>` or `accsw migrate`.'));
    } else {
      bodyLines.push(
        `${' '.repeat(4)} ${padEndVis(fg(PALETTE.cyan, 'PROVIDER', { bold: true }), 12)} ${padEndVis(fg(PALETTE.cyan, 'ACCOUNT', { bold: true }), acctW)} ${padEndVis(fg(PALETTE.cyan, 'PLAN', { bold: true }), 18)} ${padEndVis(fg(PALETTE.cyan, '5H QUOTA', { bold: true }), barSlots > 0 ? 22 : 15)} ${fg(PALETTE.cyan, 'WEEKLY', { bold: true })}`,
      );
      bodyLines.push(rainbowDivider(innerW - 2, phase));

      rows.forEach((row, idx) => {
        const isSel = idx === selectedIdx;
        const theme = PROVIDER_THEME[row.account.provider];
        const cursor = isSel ? fg(sampleRainbow(phase + 0.2), GLYPHS.cursor, { bold: true }) : ' ';
        const activeMark = row.active ? fg(PALETTE.gold, GLYPHS.active, { bold: true }) : ' ';
        const provCol = padEndVis(
          gradientText(`${theme.icon} ${row.account.provider}`, theme.accent, theme.secondary, isSel || row.active),
          12,
        );
        const rawLabel = truncateVis(accountDisplayLabel(row.account), acctW);
        const acctCol = padEndVis(
          row.active
            ? gradientText(rawLabel, theme.accent, theme.secondary, true)
            : fg(isSel ? PALETTE.gold : PALETTE.text, rawLabel, { bold: isSel }),
          acctW,
        );
        const seatTag = seatBadge(row.usage?.seatTier || row.account.seatTier);
        const planRaw = planBadge(row.usage?.plan || row.account.plan);
        const planCol = padEndVis(seatTag ? `${planRaw} ${seatTag}` : planRaw, 18);
        const groups = row.usage?.groups ?? [];
        const hasMultiGroups = groups.length > 1;
        const f5 = padEndVis(
          hasMultiGroups
            ? fg(PALETTE.dim, '—')
            : formatQuotaCell(row.usage?.fiveHour, row.usage?.stale, { barSlots }),
          barSlots > 0 ? 22 : 15,
        );
        const f7 = hasMultiGroups
          ? fg(PALETTE.dim, '—')
          : formatQuotaCell(row.usage?.weekly, row.usage?.stale, { barSlots });
        const qBadge =
          row.quotaDecision?.status === 'ready'
            ? fg(PALETTE.ok, '[RDY]')
            : row.quotaDecision?.status === 'wait'
              ? fg(PALETTE.err, '[WAIT]', { bold: true })
              : row.quotaDecision?.status === 'unknown'
                ? fg(PALETTE.warn, '[UNK]')
                : '';
        const line = `${cursor} ${activeMark} ${provCol} ${acctCol} ${planCol} ${f5} ${f7}${qBadge ? ` ${qBadge}` : ''}`;
        bodyLines.push(isSel ? `\x1b[48;2;30;38;62m${padEndVis(line, innerW - 2)}\x1b[0m` : line);

        if (hasMultiGroups) {
          const prefixW = 4 + 12 + 1;
          for (const g of groups) {
            const gCol = padEndVis(
              fg(PALETTE.muted, `${GLYPHS.branch} ${truncateVis(g.name, acctW + 8)}`),
              acctW + 11,
            );
            const gf5 = padEndVis(
              formatQuotaCell(g.fiveHour, row.usage?.stale, { barSlots }),
              barSlots > 0 ? 22 : 15,
            );
            const gf7 = formatQuotaCell(g.weekly, row.usage?.stale, { barSlots });
            bodyLines.push(`${' '.repeat(prefixW)}${gCol} ${gf5} ${gf7}`);
          }
        }
      });
    }

    const activeTheme = tab === 'all' ? undefined : PROVIDER_THEME[tab];
    out.push(
      renderBox(bodyLines, {
        title: activeTheme
          ? gradientText(`${activeTheme.icon} ${tab.toUpperCase()} ACCOUNTS`, activeTheme.accent, activeTheme.secondary, true)
          : rainbowText('✦ ALL ACCOUNTS ✦', phase + 0.3, true),
        subtitle: fg(PALETTE.muted, `${rows.length} shown`),
        width: cols,
        borderFrom: activeTheme?.accent,
        borderTo: activeTheme?.secondary,
        rainbowBorder: !activeTheme,
      }),
    );

    if (state.alerts.length > 0) {
      const alertSummary = state.alerts
        .slice(0, 2)
        .map((a) => `${fg(PALETTE.warn, GLYPHS.warn)} ${fg(PALETTE.text, a.title)}`)
        .join(fg(PALETTE.dim, '   ·   '));
      out.push(`  ${alertSummary}`);
    }

    const spinFrame = SPINNER[animTick % SPINNER.length]!;
    const statusText = busyLabel
      ? `${fg(sampleRainbow(phase), spinFrame, { bold: true })} ${rainbowText(busyLabel, phase, false)}`
      : `${fg(PALETTE.ok, GLYPHS.ok)} ${fg(PALETTE.text, statusLine)}`;
    const keys = fg(
      PALETTE.muted,
      '[Tab/1-4] Tab  [↑/↓/j/k] Select  [Enter] Switch  [r] Rotate  [R] Refresh  [o] Offline  [q] Quit',
    );
    const selRow = rows[selectedIdx];
    if (selRow?.quotaDecision) {
      const decColor =
        selRow.quotaDecision.status === 'ready'
          ? PALETTE.ok
          : selRow.quotaDecision.status === 'wait'
            ? PALETTE.err
            : PALETTE.warn;
      out.push(`  ${fg(decColor, truncateVis(renderTuiDecisionSummary(selRow), cols - 4))}`);
    }
    out.push(`  ${statusText}`);
    out.push(`  ${truncateVis(keys, cols - 4)}`);
    process.stdout.write(out.join('\n'));
  };

  const cleanup = () => {
    if (!running) return;
    running = false;
    try {
      process.stdin.setRawMode(false);
    } catch {
      // ignore
    }
    process.stdin.pause();
    process.stdout.write('\x1b[?25h\x1b[?1049l');
  };

  process.stdout.write('\x1b[?1049h\x1b[?25l');
  process.stdin.setRawMode(true);
  process.stdin.resume();

  // Smooth 140ms rainbow animation wave + live spinner repaint
  const repaintTimer = setInterval(() => {
    if (running) {
      animTick += 1;
      render();
    }
  }, 140);

  const refreshState = async (force = false) => {
    busyLabel = force ? 'Force-refreshing live API quotas...' : 'Syncing quotas...';
    if (running) render();
    try {
      state = await manager.getState({ refresh: true, forceRefresh: force, offline: offlineOverride });
      statusLine = `Synced at ${new Date().toLocaleTimeString()}`;
    } catch (err) {
      statusLine = `Refresh error: ${err instanceof Error ? err.message : String(err)}`;
    } finally {
      busyLabel = null;
      if (running) render();
    }
  };

  const refreshMs = Math.max(5, state.settings.liveIntervalSeconds) * 1000;
  const bgTimer = setInterval(() => {
    if (running) void refreshState(false);
  }, refreshMs);

  render();
  void refreshState(false);

  return await new Promise<number>((resolve) => {
    const finish = (code: number) => {
      clearInterval(repaintTimer);
      clearInterval(bgTimer);
      cleanup();
      resolve(code);
    };

    const onKey = async (buf: Buffer | string) => {
      const s = typeof buf === 'string' ? buf : buf.toString('utf8');
      if (s === 'q' || s === '\x03' || s === '\x1b') {
        finish(0);
        return;
      }
      const rows = getRows();
      if (s === '\t') {
        tab = TABS[(TABS.indexOf(tab) + 1) % TABS.length]!;
        selectedIdx = 0;
        render();
      } else if (s === '1' || s === '2' || s === '3' || s === '4') {
        tab = TABS[Number(s) - 1]!;
        selectedIdx = 0;
        render();
      } else if (s === 'j' || s === '\x1b[B') {
        if (rows.length > 0) selectedIdx = (selectedIdx + 1) % rows.length;
        render();
      } else if (s === 'k' || s === '\x1b[A') {
        if (rows.length > 0) selectedIdx = (selectedIdx - 1 + rows.length) % rows.length;
        render();
      } else if (s === 'o') {
        offlineOverride = !(offlineOverride ?? state.settings.offlineMode);
        statusLine = `Mode toggled to ${offlineOverride ? 'OFFLINE' : 'LIVE API'}`;
        render();
      } else if (s === 'R') {
        await refreshState(true);
      } else if (s === 'r') {
        const targetProvider: ProviderId =
          tab !== 'all' ? tab : rows[selectedIdx]?.account.provider ?? 'claude';
        busyLabel = `Rotating ${targetProvider}...`;
        render();
        try {
          const res = await manager.rotateProvider(targetProvider);
          state = await manager.getState();
          statusLine = res.switched
            ? `Rotated ${targetProvider} ${GLYPHS.arrow} ${res.toLabel}`
            : `No rotation needed (${res.reason})`;
        } catch (err) {
          statusLine = `Rotate failed: ${err instanceof Error ? err.message : String(err)}`;
        } finally {
          busyLabel = null;
        }
        render();
      } else if (s === '\r' || s === '\n') {
        const chosen = rows[selectedIdx];
        if (!chosen) return;
        busyLabel = `Switching ${chosen.account.provider}...`;
        render();
        try {
          const res = await manager.switchAccount(chosen.account.provider, chosen.account.id);
          state = await manager.getState();
          statusLine = `Switched ${chosen.account.provider} ${GLYPHS.arrow} ${res.toLabel} (${res.impact})`;
        } catch (err) {
          statusLine = `Switch failed: ${err instanceof Error ? err.message : String(err)}`;
        } finally {
          busyLabel = null;
        }
        render();
      }
    };

    process.stdin.on('data', (chunk) => {
      void onKey(chunk);
    });
    process.on('SIGINT', () => finish(0));
    process.on('SIGTERM', () => finish(0));
  });
}
