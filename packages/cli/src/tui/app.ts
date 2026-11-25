import { ALL_PROVIDERS, type ProviderId, accountDisplayLabel } from '@accsw/core';
import type { AccountSwitchManager, AccountWithUsage, SystemStateSnapshot } from '@accsw/providers';
import { GLYPHS, formatCountdown } from '../format.js';

type TabKind = 'all' | ProviderId;
const TABS: TabKind[] = ['all', 'claude', 'codex', 'antigravity'];

export async function runLiveTui(
  manager: AccountSwitchManager,
  opts?: { initialTab?: TabKind },
): Promise<number> {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    const state = await manager.getState();
    process.stdout.write(`TUI requires an interactive terminal. Accounts loaded: ${
      ALL_PROVIDERS.reduce((acc, p) => acc + state.providers[p].accounts.length, 0)
    }\n`);
    return 1;
  }

  let tab: TabKind = opts?.initialTab ?? 'all';
  let selectedIdx = 0;
  let statusLine = 'Ready. [Tab/1-4] Switch tab  [Up/Down/j/k] Select  [Enter] Switch  [r] Rotate  [R] Refresh  [o] Offline  [q] Quit';
  let offlineOverride: boolean | undefined;
  let state: SystemStateSnapshot = await manager.getState();
  let running = true;

  const getRows = (): AccountWithUsage[] => {
    if (tab === 'all') {
      return ALL_PROVIDERS.flatMap((p) => state.providers[p].accounts);
    }
    return state.providers[tab].accounts;
  };

  const render = () => {
    const cols = process.stdout.columns || 100;
    const rows = getRows();
    if (selectedIdx >= rows.length) selectedIdx = Math.max(0, rows.length - 1);

    const out: string[] = [];
    out.push('\x1b[H\x1b[2J');
    const tabBar = TABS.map((t, i) => {
      const label = `${i + 1}:${t.toUpperCase()}`;
      return t === tab ? `\x1b[7;1m ${label} \x1b[0m` : ` ${label} `;
    }).join(' ');

    const modeBadge = (offlineOverride ?? state.settings.offlineMode) ? '\x1b[33m[OFFLINE]\x1b[0m' : '\x1b[32m[API]\x1b[0m';
    out.push(`\x1b[1mAI Account Switch (accsw)\x1b[0m  ${tabBar}  ${modeBadge}`);
    out.push('-'.repeat(Math.min(cols, 110)));

    if (rows.length === 0) {
      out.push('  No accounts stored for this tab. Run `accsw add <provider>` or `accsw migrate`.');
    } else {
      out.push(
        `  ${' '.padEnd(2)} ${'PROV'.padEnd(11)} ${'ACCOUNT'.padEnd(32)} ${'PLAN'.padEnd(9)} ${'5H'.padEnd(18)} ${'WEEKLY'.padEnd(18)}`,
      );
      rows.forEach((row, idx) => {
        const isSel = idx === selectedIdx;
        const cursor = isSel ? `\x1b[36;1m${GLYPHS.cursor}\x1b[0m` : ' ';
        const activeMark = row.active ? `\x1b[33;1m${GLYPHS.active}\x1b[0m` : ' ';
        const label = accountDisplayLabel(row.account).slice(0, 31).padEnd(32);
        const plan = (row.usage?.plan || row.account.plan || '-').slice(0, 8).padEnd(9);
        const f5 = row.usage?.fiveHour
          ? `${Math.round(row.usage.fiveHour.remainingPct)}% (${formatCountdown(row.usage.fiveHour.resetsAt) ?? '-'})`
          : '-';
        const f7 = row.usage?.weekly
          ? `${Math.round(row.usage.weekly.remainingPct)}% (${formatCountdown(row.usage.weekly.resetsAt) ?? '-'})`
          : '-';
        const line = `${cursor} ${activeMark} ${row.account.provider.padEnd(11)} ${label} ${plan} ${f5.padEnd(18)} ${f7.padEnd(18)}`;
        out.push(isSel ? `\x1b[48;5;236m${line}\x1b[0m` : line);
      });
    }

    if (state.alerts.length > 0) {
      out.push('');
      out.push(`\x1b[33mAlerts:\x1b[0m ${state.alerts.slice(0, 2).map((a) => a.title).join(' | ')}`);
    }

    out.push('');
    out.push(`\x1b[2m${statusLine.slice(0, cols - 1)}\x1b[0m`);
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

  const repaintTimer = setInterval(() => {
    if (running) render();
  }, 1000);

  const refreshState = async (force = false) => {
    try {
      state = await manager.getState({ refresh: true, forceRefresh: force, offline: offlineOverride });
      if (running) render();
    } catch (err) {
      statusLine = `Refresh error: ${err instanceof Error ? err.message : String(err)}`;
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
        statusLine = `Mode toggled to ${offlineOverride ? 'OFFLINE' : 'API'}`;
        render();
      } else if (s === 'R') {
        statusLine = 'Refreshing usage...';
        render();
        await refreshState(true);
        statusLine = 'Usage refreshed.';
        render();
      } else if (s === 'r') {
        const targetProvider: ProviderId =
          tab !== 'all' ? tab : rows[selectedIdx]?.account.provider ?? 'claude';
        statusLine = `Rotating ${targetProvider}...`;
        render();
        try {
          const res = await manager.rotateProvider(targetProvider);
          state = await manager.getState();
          statusLine = res.switched
            ? `Rotated ${targetProvider} -> ${res.toLabel}`
            : `No rotation needed (${res.reason})`;
        } catch (err) {
          statusLine = `Rotate failed: ${err instanceof Error ? err.message : String(err)}`;
        }
        render();
      } else if (s === '\r' || s === '\n') {
        const chosen = rows[selectedIdx];
        if (!chosen) return;
        statusLine = `Switching ${chosen.account.provider}...`;
        render();
        try {
          const res = await manager.switchAccount(chosen.account.provider, chosen.account.id);
          state = await manager.getState();
          statusLine = `Switched ${chosen.account.provider} -> ${res.toLabel} (${res.impact})`;
        } catch (err) {
          statusLine = `Switch failed: ${err instanceof Error ? err.message : String(err)}`;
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
