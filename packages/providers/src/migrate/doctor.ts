import { execFile } from 'node:child_process';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { type OsSecurityBackend, getLocksDir } from '@accsw/core';
import { getAgyDesktopConfigDir, inspectRunningAgyDesktopPids } from '../antigravity/desktop.js';
import {
  getAgyCliTokenFilePath,
  readLiveAgyCredential,
} from '../antigravity/storage.js';
import { readLiveClaudeCredentials } from '../claude/credentials.js';
import { getClaudeCredentialsPath, getClaudeGlobalConfigPath } from '../claude/paths.js';
import { getCodexAuthPath, getCodexHome } from '../codex/auth.js';
import { getCodexControlSocketPath } from '../codex/daemon.js';

const execFileAsync = promisify(execFile);

export interface DoctorCheck {
  id: string;
  category: 'cli' | 'storage' | 'security' | 'network' | 'legacy' | 'recovery';
  label: string;
  status: 'ok' | 'warn' | 'missing' | 'error';
  detail: string;
}

export interface DoctorReport {
  timestamp: string;
  platform: string;
  osSecurityKind: string;
  checks: DoctorCheck[];
}

async function probeCliVersion(cmd: string, args: string[]): Promise<string | null> {
  try {
    const { stdout, stderr } = await execFileAsync(cmd, args, { timeout: 4000 });
    const text = (stdout || stderr).trim().split(/\r?\n/)[0]?.trim();
    return text || null;
  } catch {
    return null;
  }
}

export async function runDoctor(
  home: string,
  osSecurity: OsSecurityBackend,
): Promise<DoctorReport> {
  const checks: DoctorCheck[] = [];

  const [claudeVer, codexVer, codextVer, agyVer] = await Promise.all([
    probeCliVersion('claude', ['--version']),
    probeCliVersion('codex', ['--version']),
    probeCliVersion('codext', ['--version']),
    probeCliVersion('agy', ['--version']),
  ]);

  checks.push({
    id: 'cli-claude',
    category: 'cli',
    label: 'Claude Code CLI (claude)',
    status: claudeVer ? 'ok' : 'missing',
    detail: claudeVer ? claudeVer : 'Not found on PATH',
  });
  checks.push({
    id: 'cli-codex',
    category: 'cli',
    label: 'Codex CLI',
    status: codextVer || codexVer ? 'ok' : 'missing',
    detail: codextVer
      ? `${codextVer} (hot-reload supported)`
      : codexVer
        ? `${codexVer} (restart required on switch unless daemon reload is supported)`
        : 'Not found on PATH',
  });
  checks.push({
    id: 'cli-agy',
    category: 'cli',
    label: 'Antigravity CLI (agy)',
    status: agyVer ? 'ok' : 'missing',
    detail: agyVer ? agyVer : 'Not found on PATH',
  });

  // Security & Vault
  checks.push({
    id: 'sec-backend',
    category: 'security',
    label: 'OS Security Backend',
    status: 'ok',
    detail: `${osSecurity.kind} (accsw home: ${home})`,
  });

  // Claude live store
  const claudeCredPath = getClaudeCredentialsPath();
  const claudeLive = await readLiveClaudeCredentials(osSecurity).catch(() => ({
    raw: null,
    source: 'none' as const,
  }));
  checks.push({
    id: 'store-claude',
    category: 'storage',
    label: 'Claude Live Store',
    status: claudeLive.raw ? 'ok' : 'warn',
    detail: claudeLive.raw
      ? `Active credential via ${claudeLive.source} (${claudeCredPath}; global: ${getClaudeGlobalConfigPath()})`
      : `No active login at ${claudeCredPath}`,
  });

  // Codex live store & daemon socket
  const codexHome = getCodexHome();
  const codexAuthPath = getCodexAuthPath(codexHome);
  const codexHasAuth = fs.existsSync(codexAuthPath);
  const codexDaemonUp = fs.existsSync(getCodexControlSocketPath(codexHome));
  checks.push({
    id: 'store-codex',
    category: 'storage',
    label: 'Codex Live Store',
    status: codexHasAuth ? 'ok' : 'warn',
    detail: `${codexHasAuth ? 'auth.json present' : 'auth.json missing'} (${codexAuthPath}); daemon ${codexDaemonUp ? 'running' : 'not running'}`,
  });

  // Antigravity live store & drift & Desktop
  const agyTokenPath = getAgyCliTokenFilePath();
  const agyLive = await readLiveAgyCredential(osSecurity).catch(() => null);
  const agyProc = await inspectRunningAgyDesktopPids();
  const desktopStatusText = !fs.existsSync(getAgyDesktopConfigDir())
    ? 'not detected'
    : !agyProc.verified
      ? `process check unverified (${agyProc.error ?? 'unknown error'})`
      : agyProc.pids.length > 0
        ? `running (${agyProc.pids.length} proc)`
        : 'stopped';
  checks.push({
    id: 'store-agy',
    category: 'storage',
    label: 'Antigravity Live Store',
    status: agyLive?.driftDetected || !agyProc.verified ? 'warn' : agyLive ? 'ok' : 'warn',
    detail: agyLive
      ? `Active ${agyLive.parsed.email ?? agyLive.parsed.accountId} via ${agyLive.source}${agyLive.driftDetected ? ' (DRIFT between keyring and file mirror!)' : ''}; Desktop ${desktopStatusText} (${agyTokenPath})`
      : `No active credential at ${agyTokenPath}`,
  });

  // Pending switch transaction journals (crash recovery check)
  const locksDir = getLocksDir(home);
  const lockEntries = await fsp.readdir(locksDir).catch(() => []);
  for (const name of lockEntries) {
    if (!/^tx-[a-z0-9_-]+\.json$/i.test(name)) continue;
    const full = path.join(locksDir, name);
    const raw = await fsp.readFile(full, 'utf8').catch(() => null);
    let providerLabel = name.replace(/^tx-|\.json$/gi, '');
    let status: DoctorCheck['status'] = 'warn';
    let detail = `Interrupted switch transaction journal found at ${full}. Run "accsw status" and re-run "accsw switch ${providerLabel} <account> --force" to reconcile.`;
    if (raw) {
      try {
        const tx = JSON.parse(raw) as {
          provider?: string;
          toAccountId?: string;
          phase?: string;
          startedAt?: string;
          error?: string;
        };
        if (tx.provider) providerLabel = tx.provider;
        if (tx.phase === 'needs_recovery') status = 'error';
        detail = `Interrupted switch (${tx.phase ?? 'unknown'}) to ${tx.toAccountId ?? 'unknown'} started at ${tx.startedAt ?? 'unknown'}${tx.error ? ` (${tx.error})` : ''}. Re-run "accsw switch ${providerLabel} <account> --force" to recover.`;
      } catch {
        status = 'error';
      }
    }
    checks.push({
      id: `recovery-tx-${providerLabel}`,
      category: 'recovery',
      label: `Pending Switch Transaction (${providerLabel})`,
      status,
      detail,
    });
  }

  // System proxy probe
  const proxy = await osSecurity.getSystemProxy('https://chatgpt.com').catch(() => null);
  checks.push({
    id: 'net-proxy',
    category: 'network',
    label: 'System Proxy Detection',
    status: 'ok',
    detail: proxy?.proxyUrl ? `System proxy: ${proxy.proxyUrl}` : 'Direct connection (no system proxy)',
  });

  return {
    timestamp: new Date().toISOString(),
    platform: `${process.platform}/${process.arch}`,
    osSecurityKind: osSecurity.kind,
    checks,
  };
}
