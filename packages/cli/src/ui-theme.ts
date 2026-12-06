import type { ProviderId } from '@accsw/core';

export type Rgb = readonly [number, number, number];

// Vivid 7-color rainbow spectrum (Red -> Orange -> Yellow -> Green -> Cyan -> Blue -> Violet)
export const RAINBOW_STOPS: readonly Rgb[] = [
  [255, 77, 109],   // Coral Red
  [255, 159, 28],   // Vivid Orange
  [255, 230, 109],  // Sun Yellow
  [46, 229, 157],   // Neon Mint Green
  [0, 212, 255],    // Electric Cyan
  [94, 132, 255],   // Royal Sky Blue
  [199, 125, 255],  // Cosmic Violet
];

export const PALETTE = {
  text: [236, 240, 248] as Rgb,
  muted: [138, 148, 168] as Rgb,
  dim: [96, 106, 126] as Rgb,
  border: [92, 114, 168] as Rgb,
  ok: [46, 229, 157] as Rgb,
  warn: [255, 196, 61] as Rgb,
  err: [255, 86, 120] as Rgb,
  cyan: [0, 212, 255] as Rgb,
  violet: [199, 125, 255] as Rgb,
  orange: [255, 159, 28] as Rgb,
  pink: [255, 107, 181] as Rgb,
  gold: [255, 215, 79] as Rgb,
  blue: [94, 158, 255] as Rgb,
};

export const PROVIDER_THEME: Record<ProviderId, { accent: Rgb; secondary: Rgb; icon: string }> = {
  claude: { accent: [255, 159, 67], secondary: [255, 94, 126], icon: '◆' },
  codex: { accent: [46, 229, 157], secondary: [0, 212, 255], icon: '◈' },
  antigravity: { accent: [199, 125, 255], secondary: [0, 212, 255], icon: '✦' },
};

const ANSI_REGEX = /\x1b\[[0-9;]*m/g;

export function isColorEnabled(): boolean {
  if (process.env.NO_COLOR !== undefined) return false;
  if (process.env.FORCE_COLOR && process.env.FORCE_COLOR !== '0') return true;
  return Boolean(process.stdout.isTTY);
}

export function isUnicodeEnabled(): boolean {
  if (process.env.ACCSW_ASCII === '1') return false;
  return (
    process.platform !== 'win32' ||
    Boolean(process.env.WT_SESSION) ||
    process.env.TERM_PROGRAM === 'vscode' ||
    Boolean(process.env.COLORTERM)
  );
}

export function getTerminalWidth(fallback = 112): number {
  const cols = process.stdout.columns;
  if (typeof cols === 'number' && Number.isFinite(cols) && cols >= 60) {
    return Math.min(cols, 140);
  }
  return fallback;
}

export function stripAnsi(text: string): string {
  return text.replace(ANSI_REGEX, '');
}

export function visibleWidth(text: string): number {
  const plain = stripAnsi(text);
  let width = 0;
  for (const ch of plain) {
    const cp = ch.codePointAt(0) ?? 0;
    // Combining diacritical marks have width 0
    if ((cp >= 0x0300 && cp <= 0x036f) || (cp >= 0xfe00 && cp <= 0xfe0f)) continue;
    // CJK / fullwidth / emoji range
    if (
      (cp >= 0x1100 && cp <= 0x115f) ||
      (cp >= 0x2e80 && cp <= 0xa4cf) ||
      (cp >= 0xac00 && cp <= 0xd7a3) ||
      (cp >= 0xf900 && cp <= 0xfaff) ||
      (cp >= 0xfe10 && cp <= 0xfe6f) ||
      (cp >= 0xff00 && cp <= 0xff60) ||
      cp >= 0x1f300
    ) {
      width += 2;
    } else {
      width += 1;
    }
  }
  return width;
}

export function padEndVis(text: string, targetWidth: number): string {
  const diff = targetWidth - visibleWidth(text);
  return diff > 0 ? `${text}${' '.repeat(diff)}` : text;
}

export function padStartVis(text: string, targetWidth: number): string {
  const diff = targetWidth - visibleWidth(text);
  return diff > 0 ? `${' '.repeat(diff)}${text}` : text;
}

export function truncateVis(text: string, maxWidth: number): string {
  if (maxWidth <= 0) return '';
  const plain = stripAnsi(text);
  if (visibleWidth(plain) <= maxWidth) return text;
  const ell = isUnicodeEnabled() ? '…' : '...';
  const ellW = visibleWidth(ell);
  const limit = Math.max(0, maxWidth - ellW);
  let out = '';
  let w = 0;
  for (const ch of plain) {
    const cw = visibleWidth(ch);
    if (w + cw > limit) break;
    out += ch;
    w += cw;
  }
  return `${out}${ell}`;
}

export function wrapPlainText(text: string, maxWidth: number): string[] {
  if (maxWidth <= 8) return [truncateVis(text, Math.max(1, maxWidth))];
  const words = text.split(/\s+/);
  const lines: string[] = [];
  let cur = '';
  for (const word of words) {
    if (!word) continue;
    if (!cur) {
      if (visibleWidth(word) <= maxWidth) {
        cur = word;
      } else {
        // Hard-break unbreakable long tokens (paths, URLs)
        let chunk = '';
        for (const ch of word) {
          if (visibleWidth(chunk + ch) > maxWidth) {
            lines.push(chunk);
            chunk = ch;
          } else {
            chunk += ch;
          }
        }
        cur = chunk;
      }
    } else if (visibleWidth(`${cur} ${word}`) <= maxWidth) {
      cur = `${cur} ${word}`;
    } else {
      lines.push(cur);
      if (visibleWidth(word) <= maxWidth) {
        cur = word;
      } else {
        let chunk = '';
        for (const ch of word) {
          if (visibleWidth(chunk + ch) > maxWidth) {
            lines.push(chunk);
            chunk = ch;
          } else {
            chunk += ch;
          }
        }
        cur = chunk;
      }
    }
  }
  if (cur) lines.push(cur);
  return lines.length > 0 ? lines : [''];
}

export function lerpRgb(a: Rgb, b: Rgb, t: number): Rgb {
  const c = Math.max(0, Math.min(1, t));
  return [
    Math.round(a[0] + (b[0] - a[0]) * c),
    Math.round(a[1] + (b[1] - a[1]) * c),
    Math.round(a[2] + (b[2] - a[2]) * c),
  ];
}

export function sampleRainbow(t: number): Rgb {
  const wrapped = ((t % 1) + 1) % 1;
  const scaled = wrapped * (RAINBOW_STOPS.length - 1);
  const idx = Math.floor(scaled);
  const frac = scaled - idx;
  const a = RAINBOW_STOPS[idx]!;
  const b = RAINBOW_STOPS[Math.min(idx + 1, RAINBOW_STOPS.length - 1)]!;
  return lerpRgb(a, b, frac);
}

export function fg(color: Rgb, text: string, opts?: { bold?: boolean; dim?: boolean }): string {
  if (!isColorEnabled() || !text) return text;
  const prefix = `${opts?.bold ? '1;' : ''}${opts?.dim ? '2;' : ''}38;2;${color[0]};${color[1]};${color[2]}`;
  return `\x1b[${prefix}m${text}\x1b[0m`;
}

export function pill(label: string, bg: Rgb, textColor: Rgb = [14, 17, 26]): string {
  if (!isColorEnabled()) return `[${label}]`;
  return `\x1b[1;38;2;${textColor[0]};${textColor[1]};${textColor[2]};48;2;${bg[0]};${bg[1]};${bg[2]}m ${label} \x1b[0m`;
}

export function rainbowText(text: string, phase = 0, bold = true): string {
  if (!isColorEnabled() || !text) return text;
  const chars = Array.from(text);
  const denom = Math.max(1, chars.length - 1);
  let out = '';
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i]!;
    if (ch === ' ') {
      out += ' ';
      continue;
    }
    const [r, g, b] = sampleRainbow(i / denom + phase);
    out += `\x1b[${bold ? '1;' : ''}38;2;${r};${g};${b}m${ch}`;
  }
  return `${out}\x1b[0m`;
}

export function gradientText(text: string, from: Rgb, to: Rgb, bold = true): string {
  if (!isColorEnabled() || !text) return text;
  const chars = Array.from(text);
  const denom = Math.max(1, chars.length - 1);
  let out = '';
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i]!;
    if (ch === ' ') {
      out += ' ';
      continue;
    }
    const [r, g, b] = lerpRgb(from, to, i / denom);
    out += `\x1b[${bold ? '1;' : ''}38;2;${r};${g};${b}m${ch}`;
  }
  return `${out}\x1b[0m`;
}

export function rainbowDivider(width: number, phase = 0): string {
  const ch = isUnicodeEnabled() ? '━' : '-';
  return rainbowText(ch.repeat(Math.max(1, width)), phase, false);
}

export function quotaColor(remainingPct: number): Rgb {
  if (remainingPct >= 65) return lerpRgb([140, 240, 120], [46, 229, 157], (remainingPct - 65) / 35);
  if (remainingPct >= 30) return lerpRgb([255, 169, 48], [255, 230, 109], (remainingPct - 30) / 35);
  return lerpRgb([255, 64, 110], [255, 145, 56], Math.max(0, remainingPct) / 30);
}

export function renderQuotaBar(remainingPct: number, slots = 8): string {
  const clamped = Math.max(0, Math.min(100, remainingPct));
  const filled = Math.round((clamped / 100) * slots);
  const empty = Math.max(0, slots - filled);
  if (!isUnicodeEnabled()) {
    return `[${'#'.repeat(filled)}${'-'.repeat(empty)}]`;
  }
  if (!isColorEnabled()) {
    return `${'█'.repeat(filled)}${'░'.repeat(empty)}`;
  }
  let bar = '';
  for (let i = 0; i < filled; i++) {
    const t = slots <= 1 ? 1 : i / (slots - 1);
    const c = lerpRgb(quotaColor(Math.max(0, clamped - 18)), quotaColor(clamped), t);
    bar += `\x1b[38;2;${c[0]};${c[1]};${c[2]}m█`;
  }
  if (empty > 0) {
    bar += `\x1b[38;2;64;72;92m${'░'.repeat(empty)}`;
  }
  return `${bar}\x1b[0m`;
}

export function planBadge(plan?: string): string {
  const raw = (plan || '-').trim();
  if (!raw || raw === '-') return fg(PALETTE.dim, '-');
  const low = raw.toLowerCase();
  if (low.includes('ultra')) return pill(raw.toUpperCase(), [199, 125, 255], [15, 10, 30]);
  if (low.includes('team') || low.includes('business')) return pill(raw, [0, 212, 255], [10, 20, 34]);
  if (low.includes('enterprise')) return pill(raw, [94, 132, 255], [255, 255, 255]);
  if (low.includes('max')) return pill(raw, [255, 159, 28], [20, 14, 8]);
  if (low.includes('pro')) return pill(raw, [46, 229, 157], [10, 24, 18]);
  if (low.includes('plus')) return pill(raw, [104, 186, 255], [10, 18, 30]);
  if (low.includes('gcp')) return pill(raw, [255, 215, 79], [20, 16, 6]);
  if (low.includes('free')) return pill('Free', [68, 76, 94], [220, 226, 240]);
  return fg(PALETTE.text, raw);
}

export function seatBadge(seatTier?: string): string {
  const raw = (seatTier || '').trim();
  if (!raw) return '';
  const low = raw.toLowerCase();
  if (low.includes('premium')) return pill('Premium', [255, 196, 61], [20, 14, 6]);
  if (low.includes('standard')) return pill('Standard', [100, 116, 145], [236, 240, 248]);
  return pill(raw, [100, 116, 145], [236, 240, 248]);
}

export interface BoxOptions {
  title: string;
  subtitle?: string;
  width: number;
  borderFrom?: Rgb;
  borderTo?: Rgb;
  rainbowBorder?: boolean;
}

export function renderBox(bodyLines: string[], opts: BoxOptions): string {
  const uni = isUnicodeEnabled();
  const tl = uni ? '╭' : '+';
  const tr = uni ? '╮' : '+';
  const bl = uni ? '╰' : '+';
  const br = uni ? '╯' : '+';
  const h = uni ? '─' : '-';
  const v = uni ? '│' : '|';

  const innerW = Math.max(24, opts.width - 2);
  const paintBorder = (s: string, phase = 0) => {
    if (opts.rainbowBorder) return rainbowText(s, phase, false);
    if (opts.borderFrom && opts.borderTo) return gradientText(s, opts.borderFrom, opts.borderTo, false);
    return fg(PALETTE.border, s);
  };

  const titleText = opts.subtitle ? ` ${opts.title} ${opts.subtitle} ` : ` ${opts.title} `;
  const titleVisW = visibleWidth(titleText);
  const lead = h.repeat(2);
  const trailCount = Math.max(1, innerW - 2 - titleVisW);
  const topLine =
    paintBorder(`${tl}${lead}`, 0) +
    titleText +
    paintBorder(`${h.repeat(trailCount)}${tr}`, 0.55);

  const leftEdge = paintBorder(v, 0.05);
  const rightEdge = paintBorder(v, 0.72);

  const framedBody = bodyLines.map((line) => {
    const pad = innerW - 2 - visibleWidth(line);
    const content =
      pad >= 0
        ? `${line}${' '.repeat(pad)}`
        : truncateVis(line, Math.max(1, innerW - 2));
    const finalPad = Math.max(0, innerW - 2 - visibleWidth(content));
    return `${leftEdge} ${content}${' '.repeat(finalPad)} ${rightEdge}`;
  });

  const bottomLine = paintBorder(`${bl}${h.repeat(innerW)}${br}`, 0.25);
  return [topLine, ...framedBody, bottomLine].join('\n');
}

export function renderBanner(title: string, subtitle?: string, phase = 0): string {
  const width = Math.min(getTerminalWidth(), 118);
  const uni = isUnicodeEnabled();
  const star = uni ? '✦' : '*';
  const left = rainbowText(`${star} ${title} ${star}`, phase, true);
  const right = subtitle ? fg(PALETTE.muted, subtitle) : '';
  const gap = Math.max(2, width - 4 - visibleWidth(left) - visibleWidth(right));
  const line = `${left}${' '.repeat(gap)}${right}`;
  return renderBox([line], {
    title: rainbowText('ACCSW', phase, true),
    subtitle: fg(PALETTE.muted, 'v1.2.0-rc.1'),
    width,
    rainbowBorder: true,
  });
}

const SPINNER_FRAMES = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

/**
 * Animated 7-color rainbow spinner on stderr while awaiting async work on interactive TTY.
 * Automatically stays silent in `--json`, `NO_COLOR`, or non-TTY pipes.
 */
export async function withRainbowSpinner<T>(
  label: string,
  task: () => Promise<T>,
  opts?: { enabled?: boolean },
): Promise<T> {
  const shouldAnimate =
    (opts?.enabled ?? true) &&
    Boolean(process.stderr.isTTY) &&
    process.env.NO_COLOR === undefined;

  if (!shouldAnimate) {
    return task();
  }

  let frameIdx = 0;
  let phase = 0;
  const renderFrame = () => {
    const spin = SPINNER_FRAMES[frameIdx % SPINNER_FRAMES.length]!;
    const spinCol = sampleRainbow(phase);
    const spinStyled = `\x1b[1;38;2;${spinCol[0]};${spinCol[1]};${spinCol[2]}m${spin}\x1b[0m`;
    const textStyled = rainbowText(label, phase, false);
    process.stderr.write(`\r\x1b[2K${spinStyled} ${textStyled}`);
    frameIdx += 1;
    phase = (phase + 0.06) % 1;
  };

  renderFrame();
  const timer = setInterval(renderFrame, 65);
  try {
    return await task();
  } finally {
    clearInterval(timer);
    process.stderr.write('\r\x1b[2K');
  }
}
