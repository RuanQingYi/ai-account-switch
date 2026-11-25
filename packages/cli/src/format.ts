import {
  ALL_PROVIDERS,
  type AccswError,
  type JsonEnvelope,
  type QuotaWindow,
  type SwitchResult,
  accountDisplayLabel,
} from '@accsw/core';
import type {
  AccountWithUsage,
  DoctorReport,
  MigrateReport,
  SystemStateSnapshot,
} from '@accsw/providers';

const useColor =
  process.env.NO_COLOR === undefined &&
  Boolean(process.stdout.isTTY);

const useUnicode =
  process.platform !== 'win32' ||
  Boolean(process.env.WT_SESSION) ||
  process.env.TERM_PROGRAM === 'vscode';

export const GLYPHS = {
  active: useUnicode ? '●' : '*',
  cursor: '>',
  ok: useUnicode ? '✓' : 'OK',
  warn: useUnicode ? '!' : '!',
  err: useUnicode ? 'x' : 'ERR',
  sep: useUnicode ? '·' : ',',
};

export function ansi(code: string, text: string): string {
  if (!useColor) return text;
  return `\x1b[${code}m${text}\x1b[0m`;
}

export function formatCountdown(iso?: string, nowMs = Date.now()): string | null {
  if (!iso) return null;
  const targetMs = Date.parse(iso);
  if (!Number.isFinite(targetMs)) return null;
  const totalSec = Math.max(0, Math.floor((targetMs - nowMs) / 1000));
  const days = Math.floor(totalSec / 86400);
  const hours = Math.floor((totalSec % 86400) / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

export function formatQuotaCell(win: QuotaWindow | undefined, stale?: boolean): string {
  if (!win) return '-';
  const rem = Math.round(win.remainingPct);
  const cd = formatCountdown(win.resetsAt);
  const star = stale || win.stale ? '*' : '';
  const pace = win.aheadOfPace ? ' !pace' : '';
  return `${rem}% left${cd ? ` (${cd})` : ''}${star}${pace}`;
}

export function renderTable(headers: string[], rows: string[][]): string {
  const widths = headers.map((h, i) =>
    Math.max(h.length, ...rows.map((r) => (r[i] ?? '').length)),
  );
  const formatRow = (cols: string[]) =>
    cols.map((c, i) => c.padEnd(widths[i] ?? 0)).join('  ').trimEnd();

  const headerLine = ansi('1', formatRow(headers));
  const sepLine = widths.map((w) => '-'.repeat(w)).join('  ');
  const bodyLines = rows.map((r) => formatRow(r));
  return [headerLine, sepLine, ...bodyLines].join('\n');
}

export function renderProviderRows(
  rows: AccountWithUsage[],
  opts?: { showProvider?: boolean },
): string {
  if (rows.length === 0) return '  (no stored accounts)';
  const headers = [
    '#',
    ...(opts?.showProvider ? ['PROVIDER'] : []),
    'ACCOUNT',
    'PLAN',
    '5H',
    'WEEKLY',
    'FLAGS',
  ];
  const tableRows = rows.map((row) => {
    const marker = row.active ? ansi('33;1', `${GLYPHS.active} ${row.rowNumber}`) : `  ${row.rowNumber}`;
    const label = accountDisplayLabel(row.account);
    const flags: string[] = [];
    if (row.account.disabled) flags.push('disabled');
    if (row.account.quarantined) flags.push('quarantined');
    if (row.account.thresholdPct !== undefined) flags.push(`th:${row.account.thresholdPct}%`);
    if (row.account.priorityTier !== undefined) flags.push(`p:${row.account.priorityTier}`);
    if (row.usage?.error) flags.push(`err:${row.usage.error}`);

    return [
      marker,
      ...(opts?.showProvider ? [row.account.provider] : []),
      row.active ? ansi('36', label) : label,
      row.usage?.plan || row.account.plan || '-',
      formatQuotaCell(row.usage?.fiveHour, row.usage?.stale),
      formatQuotaCell(row.usage?.weekly, row.usage?.stale),
      flags.join(', ') || '-',
    ];
  });
  return renderTable(headers, tableRows);
}

export function renderStatusOverview(state: SystemStateSnapshot): string {
  const lines: string[] = [];
  lines.push(ansi('1', `AI Account Switch (offline=${state.settings.offlineMode})`));
  lines.push('');
  for (const pid of ALL_PROVIDERS) {
    const prov = state.providers[pid];
    const active = prov.accounts.find((a) => a.active);
    const header = ansi('1;36', `[${prov.displayName}]`);
    if (!active) {
      lines.push(`${header} active: (none) | stored: ${prov.accounts.length}`);
    } else {
      const label = accountDisplayLabel(active.account);
      const fiveH = formatQuotaCell(active.usage?.fiveHour, active.usage?.stale);
      const wk = formatQuotaCell(active.usage?.weekly, active.usage?.stale);
      lines.push(
        `${header} ${ansi('33', GLYPHS.active)} ${label} | plan: ${active.usage?.plan || active.account.plan || '-'} | 5h: ${fiveH} | 7d: ${wk}`,
      );
    }
  }
  if (state.alerts.length > 0) {
    lines.push('');
    lines.push(ansi('33;1', `Alerts (${state.alerts.length}):`));
    for (const a of state.alerts) {
      lines.push(`  ${GLYPHS.warn} [${a.severity}] ${a.title}: ${a.detail}`);
    }
  }
  return lines.join('\n');
}

export function renderSwitchResult(res: SwitchResult): string {
  const action = res.switched
    ? `${GLYPHS.ok} Switched ${res.provider} -> ${res.toLabel}`
    : `${res.provider} already active (${res.toLabel}${res.reason ? `: ${res.reason}` : ''})`;
  const impactNote =
    res.impact === 'hot'
      ? 'Hot-applied (no restart needed).'
      : res.impact === 'relaunch_desktop'
        ? 'CLI switched; Desktop swap deferred (re-run with --relaunch).'
        : 'Restart running CLI/Desktop session to apply.';
  const lines = [action, `  Impact: ${impactNote}`];
  for (const w of res.warnings) lines.push(`  Warning: ${w}`);
  return lines.join('\n');
}

export function renderDoctorReport(report: DoctorReport): string {
  const headers = ['STATUS', 'CHECK', 'DETAIL'];
  const rows = report.checks.map((c) => [c.status.toUpperCase(), c.label, c.detail]);
  return `Platform: ${report.platform} | Security: ${report.osSecurityKind}\n\n${renderTable(headers, rows)}`;
}

export function renderMigrateReport(report: MigrateReport): string {
  const mode = report.dryRun ? 'DRY-RUN' : 'APPLIED';
  if (report.items.length === 0) {
    return `[${mode}] No legacy cswap, codex-auth, or agy-auth stores found.`;
  }
  const headers = ['SOURCE', 'PROVIDER', 'ACCOUNT', 'STATUS', 'NOTE'];
  const rows = report.items.map((i) => [
    i.source,
    i.provider,
    i.alias ? `${i.alias} (${i.email})` : i.email,
    i.status,
    i.reason ?? '-',
  ]);
  return `[${mode}] Imported: ${report.importedCount}, Skipped: ${report.skippedCount}, Errors: ${report.errorCount}\n\n${renderTable(headers, rows)}`;
}

export function emitJsonSuccess<T>(command: string, data: T): void {
  const envelope: JsonEnvelope<T> = { schemaVersion: 1, command, data };
  process.stdout.write(`${JSON.stringify(envelope, null, 2)}\n`);
}

export function emitJsonError(command: string, err: unknown): void {
  const isAccsw = err && typeof err === 'object' && 'code' in err && 'message' in err;
  const e = err as AccswError;
  const envelope: JsonEnvelope = {
    schemaVersion: 1,
    command,
    error: {
      code: isAccsw && typeof e.code === 'string' ? e.code : 'internal_error',
      message: err instanceof Error ? err.message : String(err),
      hint: isAccsw ? e.hint : undefined,
      candidates: isAccsw ? e.candidates : undefined,
    },
  };
  process.stdout.write(`${JSON.stringify(envelope, null, 2)}\n`);
}
