import {
  ALL_PROVIDERS,
  type AccswError,
  type AutoSwitchEvent,
  type JsonEnvelope,
  type ProviderId,
  type QuotaDecisionSummary,
  type QuotaWindow,
  type SwitchResult,
  type UsageSnapshot,
  accountDisplayLabel,
} from '@accsw/core';
import type {
  AccountWithUsage,
  DoctorReport,
  MigrateReport,
  SystemStateSnapshot,
} from '@accsw/providers';
import {
  PALETTE,
  PROVIDER_THEME,
  fg,
  getTerminalWidth,
  gradientText,
  isColorEnabled,
  isUnicodeEnabled,
  padEndVis,
  padStartVis,
  pill,
  planBadge,
  quotaColor,
  rainbowDivider,
  rainbowText,
  renderBanner,
  renderBox,
  renderQuotaBar,
  seatBadge,
  truncateVis,
  visibleWidth,
  wrapPlainText,
} from './ui-theme.js';

export const GLYPHS = {
  active: isUnicodeEnabled() ? '●' : '*',
  cursor: isUnicodeEnabled() ? '❯' : '>',
  ok: isUnicodeEnabled() ? '✓' : 'OK',
  warn: isUnicodeEnabled() ? '▲' : '!',
  err: isUnicodeEnabled() ? '✗' : 'ERR',
  sep: isUnicodeEnabled() ? '·' : ',',
  arrow: isUnicodeEnabled() ? '→' : '->',
  branch: isUnicodeEnabled() ? '↳' : '->',
};

export function ansi(code: string, text: string): string {
  if (!isColorEnabled()) return text;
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

export function formatQuotaCell(
  win: QuotaWindow | undefined,
  stale?: boolean,
  opts?: { barSlots?: number; compact?: boolean },
): string {
  if (!win) return fg(PALETTE.dim, '—');
  const rem = Math.round(win.remainingPct);
  const cd = formatCountdown(win.resetsAt);
  const color = quotaColor(rem);
  const barSlots = opts?.barSlots ?? 6;
  const bar = barSlots > 0 ? `${renderQuotaBar(rem, barSlots)} ` : '';
  const pctStr = fg(color, padStartVis(`${rem}%`, 4), { bold: true });
  const cdStr = cd ? fg(PALETTE.muted, ` (${cd})`) : '';
  const star = stale || win.stale ? fg(PALETTE.warn, '*') : '';
  const pace = win.aheadOfPace ? fg(PALETTE.orange, ' !pace', { bold: true }) : '';
  return `${bar}${pctStr}${cdStr}${star}${pace}`;
}

export function renderTable(
  headers: string[],
  rows: string[][],
  opts?: { gap?: number; maxWidths?: Array<number | undefined> },
): string {
  const gap = opts?.gap ?? 2;
  const spacer = ' '.repeat(gap);
  const colCount = headers.length;
  const widths = headers.map((h, i) => {
    const natural = Math.max(visibleWidth(h), ...rows.map((r) => visibleWidth(r[i] ?? '')));
    const cap = opts?.maxWidths?.[i];
    return cap ? Math.min(natural, cap) : natural;
  });

  const formatRow = (cols: string[]) =>
    cols
      .slice(0, colCount)
      .map((c, i) => {
        const w = widths[i] ?? 0;
        const val = visibleWidth(c) > w ? truncateVis(c, w) : c;
        return i === colCount - 1 ? val : padEndVis(val, w);
      })
      .join(spacer)
      .trimEnd();

  const headerLine = formatRow(headers.map((h) => fg(PALETTE.cyan, h, { bold: true })));
  const sepChar = isUnicodeEnabled() ? '─' : '-';
  const sepLine = fg(
    PALETTE.dim,
    widths.map((w) => sepChar.repeat(Math.max(1, w))).join(spacer),
  );
  const bodyLines = rows.map((r) => formatRow(r));
  return [headerLine, sepLine, ...bodyLines].join('\n');
}

type ResetCreditCardView = NonNullable<
  NonNullable<NonNullable<AccountWithUsage['usage']>['resetCredits']>['cards']
>[number];

function normalizeResetKind(raw: string): string | undefined {
  const s = raw.trim();
  if (!s) return undefined;
  const low = s.toLowerCase();
  if (low === 'fable' || low.includes('fable')) return 'Fable';
  if (low === '7d' || low === '7_day' || low === 'seven_day' || low === 'seven-day' || low.includes('seven_day') || low.includes('7d')) {
    return '7d';
  }
  if (low === '5h' || low === '5_hour' || low === 'five_hour' || low === 'five-hour' || low.includes('five_hour') || low.includes('5h')) {
    return '5h';
  }
  return s[0]!.toUpperCase() + s.slice(1);
}

function formatResetKinds(cards: ResetCreditCardView[] | undefined): string[] {
  if (!cards || cards.length === 0) return [];
  const kinds: string[] = [];
  const seen = new Set<string>();
  const pushKind = (label: string | undefined) => {
    if (!label) return;
    const key = label.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      kinds.push(label);
    }
  };

  for (const card of cards) {
    if (card.status !== 'available' || (card.resetsLeft ?? 1) <= 0) continue;
    if (card.kind) {
      pushKind(card.kind === 'full' ? 'Full' : normalizeResetKind(card.kind));
      continue;
    }
    const before = kinds.length;
    for (const c of card.clears ?? []) {
      pushKind(normalizeResetKind(c));
    }
    if (kinds.length === before) {
      const hint = `${card.title ?? ''} ${card.id ?? ''}`;
      if (/\bfable\b/i.test(hint)) pushKind('Fable');
      else if (/\b(?:7d|seven[_ -]?day)\b/i.test(hint)) pushKind('7d');
      else if (/\b(?:5h|five[_ -]?hour)\b/i.test(hint)) pushKind('5h');
    }
  }
  return kinds;
}

function formatPlanAndSeat(plan?: string, seatTier?: string): string {
  const planStr = planBadge(plan);
  const seatStr = seatBadge(seatTier);
  return seatStr ? `${planStr} ${seatStr}` : planStr;
}

function formatCompactCountdown(iso: string | undefined, nowMs: number): string | undefined {
  if (!iso) return undefined;
  const ms = Date.parse(iso) - nowMs;
  if (!Number.isFinite(ms)) return undefined;
  if (ms <= 0) return 'now';
  const totalSec = Math.floor(ms / 1000);
  const d = Math.floor(totalSec / 86400);
  const h = Math.floor((totalSec % 86400) / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function formatAgeCompact(ageSec: number | undefined): string | undefined {
  if (ageSec === undefined || !Number.isFinite(ageSec) || ageSec < 0) return undefined;
  if (ageSec < 60) return `${Math.round(ageSec)}s`;
  const mins = Math.floor(ageSec / 60);
  if (mins < 60) return `${mins}m`;
  return `${Math.floor(mins / 60)}h`;
}

export function formatQuotaDecisionPlain(
  decision: QuotaDecisionSummary | undefined,
  nowMs = Date.now(),
): string {
  if (!decision) return '';
  const parts: string[] = [decision.status];
  if (decision.limitingScope && decision.usedPct !== undefined && decision.thresholdPct !== undefined) {
    parts.push(`${decision.limitingScope} ${Math.round(decision.usedPct)}/${Math.round(decision.thresholdPct)}%`);
  } else if (decision.limitingScope) {
    parts.push(decision.limitingScope);
  } else if (decision.reason) {
    parts.push(decision.reason);
  }
  const cd = formatCompactCountdown(decision.nextResetAt, nowMs);
  if (cd) {
    parts.push(`reset ${cd}${decision.nextResetEstimated ? ' est.' : ''}`);
  } else if (decision.status === 'wait') {
    parts.push('reset unknown');
  }
  const age = formatAgeCompact(decision.sampleAgeSeconds);
  if (decision.source || decision.stale) {
    const srcLabel = `${decision.source ?? 'cache'}${decision.stale ? ' stale' : ''}${age ? ` ${age}` : ''}`;
    parts.push(srcLabel);
  }
  return parts.join(' · ');
}

export function formatQuotaDecisionTag(
  decision: QuotaDecisionSummary | undefined,
  nowMs = Date.now(),
): string {
  if (!decision) return '';
  const plain = formatQuotaDecisionPlain(decision, nowMs);
  const color =
    decision.status === 'ready'
      ? PALETTE.ok
      : decision.status === 'wait'
        ? PALETTE.err
        : PALETTE.warn;
  return fg(color, plain, { bold: decision.status === 'wait' });
}

function accountFlagsAndExtras(row: AccountWithUsage): string {
  const parts: string[] = [];
  if (row.quotaDecision) {
    parts.push(formatQuotaDecisionTag(row.quotaDecision));
  }
  const fable = row.usage?.scopedModels?.find((s) => s.name.toLowerCase() === 'fable');
  if (fable) {
    const rem = Math.round(fable.remainingPct);
    parts.push(fg(quotaColor(rem), `Fable ${rem}%`));
  }
  const rc = row.usage?.resetCredits?.availableCount;
  if (typeof rc === 'number' && rc > 0) {
    const kinds = formatResetKinds(row.usage?.resetCredits?.cards);
    const suffix = kinds.length > 0 ? ` (${kinds.join(', ')})` : '';
    parts.push(fg(PALETTE.gold, `+${rc} reset${suffix}`));
  }
  if (row.account.disabled) parts.push(fg(PALETTE.muted, 'disabled'));
  if (row.account.quarantined) parts.push(fg(PALETTE.err, 'relogin!', { bold: true }));
  if (row.account.thresholdPct !== undefined) parts.push(fg(PALETTE.blue, `th:${row.account.thresholdPct}%`));
  if (row.account.priorityTier !== undefined) parts.push(fg(PALETTE.violet, `p:${row.account.priorityTier}`));
  if (row.usage?.error) parts.push(fg(PALETTE.err, `err:${row.usage.error}`));
  return parts.length > 0 ? parts.join(fg(PALETTE.dim, ' · ')) : fg(PALETTE.dim, '—');
}

export function renderProviderRows(
  rows: AccountWithUsage[],
  opts?: {
    provider?: ProviderId;
    displayName?: string;
    showProvider?: boolean;
    showAllGroups?: boolean;
    width?: number;
  },
): string {
  const boxWidth = opts?.width ?? Math.min(getTerminalWidth(), 124);
  const innerW = boxWidth - 4;
  const provId = opts?.provider ?? rows[0]?.account.provider;
  const theme = provId ? PROVIDER_THEME[provId] : { accent: PALETTE.cyan, secondary: PALETTE.violet, icon: '✦' };

  if (rows.length === 0) {
    const emptyLine = fg(PALETTE.muted, '  (no stored accounts — run `accsw add` or `accsw login`)');
    if (!opts?.displayName) return emptyLine;
    return renderBox([emptyLine], {
      title: gradientText(`${theme.icon} ${opts.displayName}`, theme.accent, theme.secondary, true),
      subtitle: fg(PALETTE.dim, '0 accounts'),
      width: boxWidth,
      borderFrom: theme.accent,
      borderTo: theme.secondary,
    });
  }

  const barSlots = innerW >= 106 ? 6 : innerW >= 88 ? 4 : 0;
  const headers = [
    '#',
    ...(opts?.showProvider ? ['PROVIDER'] : []),
    'ACCOUNT',
    'PLAN',
    '5H QUOTA',
    'WEEKLY',
    'INFO',
  ];

  // Dynamically budget account column width so the entire table fits neatly inside the box
  const fixedEstimate = (opts?.showProvider ? 13 : 0) + 5 + 10 + (barSlots > 0 ? 44 : 30) + 12;
  const maxAccountW = Math.max(24, Math.min(46, innerW - fixedEstimate));

  const tableRows: string[][] = [];

  rows.forEach((row) => {
    const numStr = String(row.rowNumber);
    const marker = row.active
      ? `${fg(PALETTE.gold, GLYPHS.active, { bold: true })} ${fg(PALETTE.gold, numStr, { bold: true })}`
      : `  ${fg(PALETTE.muted, numStr)}`;
    const rawLabel = accountDisplayLabel(row.account);
    const trimmedLabel = truncateVis(rawLabel, maxAccountW);
    const label = row.active
      ? gradientText(trimmedLabel, theme.accent, theme.secondary, true)
      : fg(PALETTE.text, trimmedLabel);

    const plan = formatPlanAndSeat(row.usage?.plan || row.account.plan, row.usage?.seatTier || row.account.seatTier);
    const groups = row.usage?.groups ?? [];
    const showGroupRows = groups.length > 1 || (Boolean(opts?.showAllGroups) && groups.length > 0);
    const fiveH = showGroupRows
      ? fg(PALETTE.dim, '—')
      : formatQuotaCell(row.usage?.fiveHour, row.usage?.stale, { barSlots });
    const weekly = showGroupRows
      ? fg(PALETTE.dim, '—')
      : formatQuotaCell(row.usage?.weekly, row.usage?.stale, { barSlots });
    const info = accountFlagsAndExtras(row);

    tableRows.push([
      marker,
      ...(opts?.showProvider ? [fg(PROVIDER_THEME[row.account.provider].accent, row.account.provider)] : []),
      label,
      plan,
      fiveH,
      weekly,
      info,
    ]);

    if (showGroupRows) {
      const groupMaxW = Math.max(16, maxAccountW - 4);
      for (const g of groups) {
        const gLabel = fg(PALETTE.muted, `  ${GLYPHS.branch} ${truncateVis(g.name, groupMaxW)}`);
        const g5 = formatQuotaCell(g.fiveHour, row.usage?.stale, { barSlots });
        const g7 = formatQuotaCell(g.weekly, row.usage?.stale, { barSlots });
        tableRows.push([
          '',
          ...(opts?.showProvider ? [''] : []),
          gLabel,
          '',
          g5,
          g7,
          '',
        ]);
      }
    }
  });

  const bodyLines = renderTable(headers, tableRows, { gap: 2 }).split('\n');

  if (!opts?.displayName) {
    return bodyLines.join('\n');
  }

  const activeCount = rows.filter((r) => r.active).length;
  const subtitle = fg(
    PALETTE.muted,
    `${rows.length} account${rows.length === 1 ? '' : 's'}${activeCount > 0 ? ` ${GLYPHS.sep} ${activeCount} active` : ''}`,
  );
  return renderBox(bodyLines, {
    title: gradientText(`${theme.icon} ${opts.displayName}`, theme.accent, theme.secondary, true),
    subtitle,
    width: boxWidth,
    borderFrom: theme.accent,
    borderTo: theme.secondary,
  });
}

export function renderStatusOverview(state: SystemStateSnapshot): string {
  const width = Math.min(getTerminalWidth(), 118);
  const modePill = state.settings.offlineMode
    ? pill('OFFLINE', PALETTE.warn, [20, 14, 6])
    : pill('LIVE API', PALETTE.ok, [8, 22, 16]);
  const totalAccounts = ALL_PROVIDERS.reduce((sum, p) => sum + state.providers[p].accounts.length, 0);

  const out: string[] = [];
  out.push(
    renderBanner(
      'AI ACCOUNT SWITCH · MISSION CONTROL',
      `${totalAccounts} accounts  ${modePill}`,
      0,
    ),
  );
  out.push('');

  const barSlots = width >= 102 ? 8 : 5;
  const provLines: string[] = [];
  for (const pid of ALL_PROVIDERS) {
    const prov = state.providers[pid];
    const theme = PROVIDER_THEME[pid];
    const active = prov.accounts.find((a) => a.active);
    const titleCol = padEndVis(
      gradientText(`${theme.icon} ${prov.displayName}`, theme.accent, theme.secondary, true),
      18,
    );

    if (!active) {
      provLines.push(
        `${titleCol}  ${fg(PALETTE.muted, '(no active account)')}  ${fg(PALETTE.dim, `stored: ${prov.accounts.length}`)}`,
      );
      continue;
    }

    const label = gradientText(truncateVis(accountDisplayLabel(active.account), 54), theme.accent, theme.secondary, true);
    const badge = formatPlanAndSeat(active.usage?.plan || active.account.plan, active.usage?.seatTier || active.account.seatTier);
    const decTag = active.quotaDecision ? `  ${formatQuotaDecisionTag(active.quotaDecision)}` : '';
    const countTag = fg(PALETTE.dim, `[${prov.accounts.length} stored]`);
    provLines.push(`${titleCol}  ${fg(PALETTE.gold, GLYPHS.active, { bold: true })} ${label}  ${badge}${decTag}  ${countTag}`);

    const extras: string[] = [];
    const fable = active.usage?.scopedModels?.find((s) => s.name.toLowerCase() === 'fable');
    if (fable) extras.push(fg(quotaColor(Math.round(fable.remainingPct)), `Fable ${Math.round(fable.remainingPct)}%`));
    const rc = active.usage?.resetCredits?.availableCount;
    if (typeof rc === 'number' && rc > 0) extras.push(fg(PALETTE.gold, `Reset Credits: ${rc}`));
    const extraStr = extras.length > 0 ? `   ${fg(PALETTE.dim, GLYPHS.sep)} ${extras.join(' · ')}` : '';

    if (active.usage?.groups && active.usage.groups.length > 1) {
      const compactSlots = Math.max(0, barSlots - 3);
      active.usage.groups.forEach((g, idx) => {
        const gLabel = padEndVis(fg(PALETTE.cyan, `${GLYPHS.branch} ${truncateVis(g.name, 22)}`), 24);
        const g5 = formatQuotaCell(g.fiveHour, active.usage?.stale, { barSlots: compactSlots });
        const g7 = formatQuotaCell(g.weekly, active.usage?.stale, { barSlots: compactSlots });
        const tail = idx === 0 ? extraStr : '';
        provLines.push(`    ${gLabel}  ${fg(PALETTE.muted, '5H')} ${padEndVis(g5, 22)}  ${fg(PALETTE.muted, '7D')} ${g7}${tail}`);
      });
    } else {
      const f5 = formatQuotaCell(active.usage?.fiveHour, active.usage?.stale, { barSlots });
      const f7 = formatQuotaCell(active.usage?.weekly, active.usage?.stale, { barSlots });
      provLines.push(
        `${' '.repeat(20)}${fg(PALETTE.muted, '5H')} ${padEndVis(f5, 28)}  ${fg(PALETTE.muted, '7D')} ${f7}${extraStr}`,
      );
    }
    if (pid !== ALL_PROVIDERS[ALL_PROVIDERS.length - 1]) {
      provLines.push(fg(PALETTE.dim, (isUnicodeEnabled() ? '─' : '-').repeat(width - 4)));
    }
  }

  out.push(
    renderBox(provLines, {
      title: rainbowText('ACTIVE PROVIDERS', 0.1, true),
      width,
      rainbowBorder: true,
    }),
  );

  if (state.alerts.length > 0) {
    out.push('');
    const alertLines: string[] = [];
    for (const a of state.alerts) {
      const tag =
        a.severity === 'critical'
          ? pill('CRIT', PALETTE.err, [255, 255, 255])
          : pill('WARN', PALETTE.warn, [24, 16, 4]);
      const wrapped = wrapPlainText(`${a.title}: ${a.detail}`, Math.max(30, width - 16));
      alertLines.push(`${tag} ${fg(PALETTE.text, wrapped[0] ?? '')}`);
      for (const extra of wrapped.slice(1)) {
        alertLines.push(`       ${fg(PALETTE.muted, extra)}`);
      }
    }
    out.push(
      renderBox(alertLines, {
        title: gradientText(`${GLYPHS.warn} HEALTH ALERTS (${state.alerts.length})`, PALETTE.orange, PALETTE.err, true),
        width,
        borderFrom: PALETTE.orange,
        borderTo: PALETTE.err,
      }),
    );
  }

  return out.join('\n');
}

export function renderSwitchResult(res: SwitchResult): string {
  const width = Math.min(getTerminalWidth(), 98);
  const theme = PROVIDER_THEME[res.provider];
  const statusPill = res.switched
    ? pill('SWITCHED', PALETTE.ok, [8, 22, 16])
    : pill('ACTIVE', PALETTE.cyan, [8, 18, 28]);

  const headline = res.switched
    ? `${statusPill} ${gradientText(res.provider.toUpperCase(), theme.accent, theme.secondary, true)} ${fg(PALETTE.muted, GLYPHS.arrow)} ${fg(PALETTE.text, res.toLabel, { bold: true })}`
    : `${statusPill} ${gradientText(res.provider.toUpperCase(), theme.accent, theme.secondary, true)} already on ${fg(PALETTE.text, res.toLabel, { bold: true })}${res.reason ? fg(PALETTE.muted, ` (${res.reason})`) : ''}`;

  const impactPill =
    res.impact === 'hot'
      ? pill('HOT-APPLIED', PALETTE.ok, [8, 22, 16])
      : res.impact === 'relaunch_desktop'
        ? pill('RELAUNCH DESKTOP', PALETTE.warn, [24, 16, 4])
        : pill('RESTART CLI', PALETTE.blue, [255, 255, 255]);

  const impactDesc =
    res.impact === 'hot'
      ? fg(PALETTE.muted, 'Live credentials updated seamlessly (no restart needed).')
      : res.impact === 'relaunch_desktop'
        ? fg(PALETTE.muted, 'CLI switched; re-run with --relaunch to apply Desktop profile.')
        : fg(PALETTE.muted, 'New CLI/Desktop sessions will use this account immediately.');

  const lines = [headline, `${impactPill} ${impactDesc}`];
  for (const w of res.warnings) {
    lines.push(`${fg(PALETTE.warn, `${GLYPHS.warn} Warning:`)} ${fg(PALETTE.text, w)}`);
  }

  return renderBox(lines, {
    title: gradientText(`${theme.icon} ACCOUNT SWITCH`, theme.accent, theme.secondary, true),
    width,
    borderFrom: theme.accent,
    borderTo: theme.secondary,
  });
}

export function renderDoctorReport(report: DoctorReport): string {
  const width = Math.min(getTerminalWidth(), 120);
  const okCount = report.checks.filter((c) => c.status === 'ok').length;
  const warnCount = report.checks.filter((c) => c.status === 'warn').length;
  const errCount = report.checks.filter((c) => c.status === 'error').length;

  const summary = [
    `${fg(PALETTE.muted, 'Platform:')} ${fg(PALETTE.cyan, report.platform, { bold: true })}`,
    `${fg(PALETTE.muted, 'Security:')} ${fg(PALETTE.violet, report.osSecurityKind, { bold: true })}`,
    `${fg(PALETTE.ok, `${GLYPHS.ok} ${okCount} ok`)}` +
      (warnCount ? `  ${fg(PALETTE.warn, `${GLYPHS.warn} ${warnCount} warn`)}` : '') +
      (errCount ? `  ${fg(PALETTE.err, `${GLYPHS.err} ${errCount} err`)}` : ''),
  ].join(`   ${fg(PALETTE.dim, GLYPHS.sep)}   `);

  const checkColW = 28;
  const statusColW = 8;
  const detailMaxW = Math.max(30, width - 4 - statusColW - checkColW - 4);
  const lines: string[] = [summary, rainbowDivider(width - 4, 0.15)];

  for (const c of report.checks) {
    const badge =
      c.status === 'ok'
        ? pill('OK', PALETTE.ok, [8, 22, 16])
        : c.status === 'warn'
          ? pill('WARN', PALETTE.warn, [24, 16, 4])
          : pill('ERR', PALETTE.err, [255, 255, 255]);
    const wrapped = wrapPlainText(c.detail, detailMaxW);
    lines.push(
      `${padEndVis(badge, statusColW)}  ${padEndVis(fg(PALETTE.text, truncateVis(c.label, checkColW), { bold: true }), checkColW)}  ${fg(PALETTE.muted, wrapped[0] ?? '')}`,
    );
    for (const cont of wrapped.slice(1)) {
      lines.push(`${' '.repeat(statusColW + 2 + checkColW + 2)}${fg(PALETTE.dim, cont)}`);
    }
  }

  return renderBox(lines, {
    title: rainbowText('✦ ACCSW DOCTOR · SYSTEM DIAGNOSTICS ✦', 0, true),
    width,
    rainbowBorder: true,
  });
}

export function renderMigrateReport(report: MigrateReport): string {
  const width = Math.min(getTerminalWidth(), 118);
  const modePill = report.dryRun
    ? pill('DRY-RUN', PALETTE.warn, [24, 16, 4])
    : pill('APPLIED', PALETTE.ok, [8, 22, 16]);

  if (report.items.length === 0) {
    return renderBox(
      [`${modePill} ${fg(PALETTE.muted, 'No legacy account stores found.')}`],
      { title: rainbowText('LEGACY MIGRATION', 0.2, true), width, rainbowBorder: true },
    );
  }

  const summary =
    `${modePill}  ${fg(PALETTE.ok, `Imported: ${report.importedCount}`, { bold: true })}  ` +
    `${fg(PALETTE.warn, `Skipped: ${report.skippedCount}`)}  ` +
    `${fg(report.errorCount > 0 ? PALETTE.err : PALETTE.dim, `Errors: ${report.errorCount}`)}`;

  const headers = ['SOURCE', 'PROVIDER', 'ACCOUNT', 'STATUS', 'NOTE'];
  const rows = report.items.map((i) => {
    const statusStyled =
      i.status === 'imported'
        ? fg(PALETTE.ok, `${GLYPHS.ok} imported`, { bold: true })
        : i.status === 'skipped'
          ? fg(PALETTE.warn, `${GLYPHS.sep} skipped`)
          : fg(PALETTE.err, `${GLYPHS.err} error`, { bold: true });
    return [
      fg(PALETTE.cyan, i.source),
      fg(PROVIDER_THEME[i.provider].accent, i.provider),
      fg(PALETTE.text, i.alias ? `${i.alias} (${i.email})` : i.email),
      statusStyled,
      fg(PALETTE.muted, i.reason ?? '—'),
    ];
  });

  const table = renderTable(headers, rows, {
    gap: 2,
    maxWidths: [12, 13, 38, 12, Math.max(18, width - 85)],
  }).split('\n');

  return renderBox([summary, rainbowDivider(width - 4, 0.2), ...table], {
    title: rainbowText('✦ LEGACY MIGRATION REPORT ✦', 0.2, true),
    width,
    rainbowBorder: true,
  });
}

export interface AgyUsageDisplayItem {
  accountId: string;
  email: string;
  alias?: string;
  active: boolean;
  usage?: UsageSnapshot;
  error?: string;
}

export function renderAgyUsageReport(items: AgyUsageDisplayItem[]): string {
  const width = Math.min(getTerminalWidth(), 118);
  const theme = PROVIDER_THEME.antigravity;
  const barSlots = width >= 100 ? 8 : 5;
  const lines: string[] = [];

  items.forEach((item, idx) => {
    const label = item.alias ? `${item.alias} (${item.email})` : item.email;
    const mark = item.active ? fg(PALETTE.gold, GLYPHS.active, { bold: true }) : fg(PALETTE.dim, '○');
    const nameStyled = item.active
      ? gradientText(label, theme.accent, theme.secondary, true)
      : fg(PALETTE.text, label, { bold: true });
    const badge = item.usage?.plan ? `  ${planBadge(item.usage.plan)}` : '';
    const activePill = item.active ? `  ${pill('ACTIVE', PALETTE.gold, [20, 14, 4])}` : '';
    lines.push(`${mark} ${nameStyled}${badge}${activePill}`);

    if (item.error || !item.usage) {
      lines.push(`    ${fg(PALETTE.err, `${GLYPHS.err} usage unavailable: ${item.error ?? 'unknown'}`)}`);
    } else if (!item.usage.groups || item.usage.groups.length === 0) {
      lines.push(`    ${fg(PALETTE.muted, '(no quota groups reported)')}`);
    } else {
      for (const g of item.usage.groups) {
        const gName = padEndVis(fg(PALETTE.cyan, `    ${GLYPHS.branch} ${truncateVis(g.name, 24)}`), 30);
        const f5 = formatQuotaCell(g.fiveHour, item.usage.stale, { barSlots });
        const f7 = formatQuotaCell(g.weekly, item.usage.stale, { barSlots });
        lines.push(`${gName}  ${fg(PALETTE.muted, '5H')} ${padEndVis(f5, 28)}  ${fg(PALETTE.muted, '7D')} ${f7}`);
      }
    }

    if (idx < items.length - 1) {
      lines.push(fg(PALETTE.dim, (isUnicodeEnabled() ? '─' : '-').repeat(width - 4)));
    }
  });

  const failed = items.filter((i) => i.error).length;
  const sub = fg(
    PALETTE.muted,
    `${items.length} account${items.length === 1 ? '' : 's'}${failed > 0 ? ` · ${failed} unavailable` : ''}`,
  );
  return renderBox(lines, {
    title: gradientText(`${theme.icon} ANTIGRAVITY QUOTA MATRIX`, theme.accent, theme.secondary, true),
    subtitle: sub,
    width,
    borderFrom: theme.accent,
    borderTo: theme.secondary,
  });
}

export function renderAutoEvent(ev: AutoSwitchEvent): string {
  const theme = PROVIDER_THEME[ev.provider];
  const time = fg(PALETTE.dim, ev.ts.slice(11, 19));
  const prov = padEndVis(gradientText(ev.provider.toUpperCase(), theme.accent, theme.secondary, true), 12);
  const badge =
    ev.event === 'switch'
      ? pill('SWITCH', PALETTE.ok, [8, 22, 16])
      : ev.event === 'all-exhausted'
        ? pill('EXHAUSTED', PALETTE.err, [255, 255, 255])
        : pill('KEEP', PALETTE.blue, [255, 255, 255]);
  const reason = ev.reason ? fg(PALETTE.muted, ev.reason) : '';
  return `${time}  ${prov}  ${badge}  ${reason}`;
}

export function renderInfoBox(
  title: string,
  lines: string[],
  opts?: { provider?: ProviderId; subtitle?: string; width?: number },
): string {
  const width = opts?.width ?? Math.min(getTerminalWidth(), 108);
  const theme = opts?.provider ? PROVIDER_THEME[opts.provider] : undefined;
  return renderBox(lines, {
    title: theme
      ? gradientText(`${theme.icon} ${title}`, theme.accent, theme.secondary, true)
      : rainbowText(`✦ ${title} ✦`, 0.1, true),
    subtitle: opts?.subtitle ? fg(PALETTE.muted, opts.subtitle) : undefined,
    width,
    borderFrom: theme?.accent,
    borderTo: theme?.secondary,
    rainbowBorder: !theme,
  });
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
