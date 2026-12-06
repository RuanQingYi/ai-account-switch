import { execFile } from 'node:child_process';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  ALL_PROVIDERS,
  type OsSecurityBackend,
  RegistryStore,
  getDesktopSnapshotsDir,
  getLocksDir,
  legacyVaultV1Filename,
  redactSecrets,
  vaultV2Filename,
} from '@accsw/core';
import {
  IMPORT_BEFORE_IMAGE_FILE_PATTERN,
  type TxJournalScope,
  readValidatedTxJournal,
} from '../tx-journal.js';
import {
  getAgyDesktopConfigDir,
  inspectDesktopSnapshotState,
  inspectRunningAgyDesktopPids,
} from '../antigravity/desktop.js';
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
  schemaVersion: 1;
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

  // Pending switch/import transaction journals & preserved rollback before-images
  const locksDir = getLocksDir(home);
  const canonicalScopes: TxJournalScope[] = [...ALL_PROVIDERS, 'import', 'preset', 'session'];
  for (const scope of canonicalScopes) {
    const res = await readValidatedTxJournal(home, scope);
    if (res.status === 'absent') continue;
    if (res.status === 'valid') {
      const tx = res.journal;
      const status: DoctorCheck['status'] = tx.phase === 'needs_recovery' ? 'error' : 'warn';
      const safeErr = tx.error ? redactSecrets(tx.error) : '';
      const targetNote =
        tx.kind === 'switch' && tx.toAccountId
          ? ` -> ${tx.toAccountId}`
          : tx.kind === 'import' && tx.affectedKeys.length > 0
            ? ` (${tx.affectedKeys.length} key(s))`
            : '';
      const legacyNote =
        res.legacyVersion !== undefined ? ` [legacy v${res.legacyVersion}]` : '';
      const detail =
        tx.kind === 'import' && tx.phase === 'committed_verified'
          ? `Import ${tx.txId} already committed and verified${targetNote}; run "accsw repair --apply" to finish cleanup.`
          : `Interrupted ${scope} transaction (${tx.phase})${targetNote} started at ${tx.startedAt}${legacyNote}${safeErr ? ` (${safeErr})` : ''}. Run "accsw repair --dry-run" to inspect.`;
      checks.push({
        id: `recovery-tx-${scope}`,
        category: 'recovery',
        label: `Pending Transaction (${scope})`,
        status,
        detail,
      });
      continue;
    }
    const detail =
      res.status === 'unsupported_version'
        ? `Unsupported transaction journal schemaVersion ${res.schemaVersion} at ${res.path}. Upgrade accsw or inspect manually.`
        : `${res.status === 'corrupt' ? 'Corrupt' : 'Unreadable'} transaction journal at ${res.path}: ${redactSecrets(res.reason)}. Manual inspection required before modifying ${scope}.`;
    checks.push({
      id: `recovery-tx-${scope}`,
      category: 'recovery',
      label: `Pending Transaction (${scope})`,
      status: 'error',
      detail,
    });
  }

  const lockEntries = await fsp.readdir(locksDir).catch(() => []);
  let preservedBeforeImages = 0;
  let preservedImportBeforeImages = 0;
  for (const name of lockEntries) {
    if (/^before-desktop-[a-f0-9]+\.enc$/i.test(name)) {
      preservedBeforeImages += 1;
      continue;
    }
    if (IMPORT_BEFORE_IMAGE_FILE_PATTERN.test(name)) {
      preservedImportBeforeImages += 1;
      continue;
    }
    if (/^tx-.+\.json$/i.test(name)) {
      const extraScope = name.replace(/^tx-|\.json$/gi, '');
      if (!canonicalScopes.includes(extraScope as TxJournalScope)) {
        checks.push({
          id: `recovery-tx-${extraScope}`,
          category: 'recovery',
          label: `Pending Transaction (${extraScope})`,
          status: 'error',
          detail: `Unexpected transaction journal "${name}" found in ${locksDir}; inspect manually before clearing.`,
        });
      }
    }
  }
  if (preservedBeforeImages > 0) {
    checks.push({
      id: 'recovery-desktop-before-image',
      category: 'recovery',
      label: 'Preserved Desktop Rollback Before-Image',
      status: 'error',
      detail: `${preservedBeforeImages} encrypted Desktop rollback before-image blob(s) retained after an incomplete rollback; inspect ${locksDir} before retrying Desktop switches.`,
    });
  }
  if (preservedImportBeforeImages > 0) {
    checks.push({
      id: 'recovery-import-before-image',
      category: 'recovery',
      label: 'Preserved Import Rollback Before-Image',
      status: 'error',
      detail: `${preservedImportBeforeImages} encrypted import before-image blob(s) found in ${locksDir}. Run "accsw repair --dry-run" to inspect recovery.`,
    });
  }

  // Legacy vault v1 & plaintext Desktop snapshot inventory (read-only)
  let legacyVaultV1Count = 0;
  let legacyPlaintextSnapshots = 0;
  const regStore = new RegistryStore(home);
  const reg = await regStore.load().catch(() => null);
  if (reg) {
    for (const acc of reg.accounts) {
      const v2Name = vaultV2Filename(acc.provider, acc.id);
      const v1Name = legacyVaultV1Filename(acc.id);
      if (v2Name !== v1Name) {
        const v2Path = path.join(home, 'vault', acc.provider, v2Name);
        const v1Path = path.join(home, 'vault', acc.provider, v1Name);
        if (!fs.existsSync(v2Path) && fs.existsSync(v1Path)) {
          legacyVaultV1Count += 1;
        }
      }
    }
  }
  const agySnapBase = path.join(getDesktopSnapshotsDir(home), 'antigravity');
  const agySnapDirs = await fsp.readdir(agySnapBase, { withFileTypes: true }).catch(() => []);
  for (const entry of agySnapDirs) {
    if (!entry.isDirectory()) continue;
    const state = inspectDesktopSnapshotState(home, entry.name);
    if (state === 'legacy_plaintext' || state === 'mixed') {
      legacyPlaintextSnapshots += 1;
    }
  }
  checks.push({
    id: 'vault-migration',
    category: 'security',
    label: 'Vault & Snapshot Format',
    status: legacyVaultV1Count > 0 || legacyPlaintextSnapshots > 0 ? 'warn' : 'ok',
    detail:
      legacyVaultV1Count > 0 || legacyPlaintextSnapshots > 0
        ? `Legacy unmigrated artifacts: ${legacyVaultV1Count} v1 vault file(s), ${legacyPlaintextSnapshots} plaintext/mixed Desktop snapshot(s). Run "accsw repair --dry-run" then "accsw repair --apply" to upgrade cleanly.`
        : 'All stored vault entries and Desktop snapshots use v2 per-account AAD encryption',
  });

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
    schemaVersion: 1,
    timestamp: new Date().toISOString(),
    platform: `${process.platform}/${process.arch}`,
    osSecurityKind: osSecurity.kind,
    checks,
  };
}
