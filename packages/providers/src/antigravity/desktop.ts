import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  AccswError,
  EncryptedVault,
  type OsSecurityBackend,
  atomicWriteFile,
  createOsSecurityBackend,
  ensurePrivateDir,
  getDesktopSnapshotsDir,
} from '@accsw/core';
import { restoreAccountUuid } from './identity.js';

const execFileAsync = promisify(execFile);

const AUTH_FILES = [
  'Cookies',
  'Cookies-journal',
  'app_storage.json',
  'Preferences',
  'credential-user-scope',
] as const;

const AUTH_DIRS = ['Local Storage'] as const;
const SNAPSHOT_ENC_FILENAME = 'snapshot.enc';

export interface DesktopProcessCheck {
  pids: number[];
  verified: boolean;
  error?: string;
}

interface DesktopSnapshotFileEntry {
  relPath: string;
  sha256: string;
  contentBase64: string;
}

interface DesktopSnapshotManifest {
  version: 1;
  accountId: string;
  createdAt: string;
  files: DesktopSnapshotFileEntry[];
}

export function isAntigravityDesktopProcess(
  name: string,
  executablePath?: string,
  commandLine?: string,
): boolean {
  const normName = name.trim().toLowerCase();
  const normExe = (executablePath ?? '').trim().toLowerCase().replace(/\\/g, '/');
  const normCmd = (commandLine ?? '').trim().toLowerCase().replace(/\\/g, '/');

  if (normName === 'antigravity.exe' || normName === 'antigravity') {
    return true;
  }

  // Exclude CLI binary `agy` / `agy.exe`
  if (normName === 'agy' || normName === 'agy.exe') {
    return false;
  }

  const hasAgyPath = (s: string): boolean =>
    s.includes('/antigravity/') ||
    s.includes('antigravity.app/') ||
    s.endsWith('/antigravity') ||
    s.endsWith('/antigravity.exe');

  if (normName.includes('language_server')) {
    return hasAgyPath(normExe) || hasAgyPath(normCmd);
  }

  if (hasAgyPath(normExe) && !normExe.endsWith('/agy') && !normExe.endsWith('/agy.exe')) {
    return true;
  }

  if (normCmd.includes('antigravity.app/contents/macos/antigravity')) {
    return true;
  }

  return false;
}

export function getAgyDesktopConfigDir(): string {
  const env = process.env.AGY_DESKTOP_HOME?.trim() || process.env.AGY_DESKTOP_CONFIG_DIR?.trim();
  if (env) return path.resolve(env);
  if (process.platform === 'win32') {
    const appData = process.env.APPDATA?.trim() || path.join(os.homedir(), 'AppData', 'Roaming');
    return path.join(appData, 'Antigravity');
  }
  if (process.platform === 'darwin') {
    return path.join(os.homedir(), 'Library', 'Application Support', 'Antigravity');
  }
  return path.join(os.homedir(), '.config', 'Antigravity');
}

export function getAgyDesktopDataDir(): string {
  const env = process.env.AGY_DESKTOP_DATA_DIR?.trim();
  if (env) return path.resolve(env);
  if (process.env.AGY_DESKTOP_HOME?.trim() || process.env.AGY_DESKTOP_CONFIG_DIR?.trim()) {
    return '';
  }
  return path.join(os.homedir(), '.gemini', 'antigravity');
}

export function getAgyDesktopBinaryPath(): string {
  const env = process.env.AGY_DESKTOP_BIN?.trim();
  if (env) return env;
  if (process.platform === 'win32') {
    const local = process.env.LOCALAPPDATA?.trim() || path.join(os.homedir(), 'AppData', 'Local');
    return path.join(local, 'Programs', 'Antigravity', 'Antigravity.exe');
  }
  if (process.platform === 'darwin') {
    return '/Applications/Antigravity.app/Contents/MacOS/Antigravity';
  }
  return '/opt/antigravity/Antigravity-x64/antigravity';
}

export function getAgyDesktopScopeFile(configDir = getAgyDesktopConfigDir()): string {
  if (process.platform === 'linux' && path.basename(configDir) === 'Antigravity') {
    return path.join(path.dirname(configDir), 'antigravity', 'credential-user-scope');
  }
  return path.join(configDir, 'credential-user-scope');
}

export async function inspectRunningAgyDesktopPids(): Promise<DesktopProcessCheck> {
  try {
    if (process.platform === 'win32') {
      const psScript =
        "$procs = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'antigravity|language_server' } | Select-Object ProcessId,Name,ExecutablePath,CommandLine); if ($procs.Count -eq 0) { '[]' } else { $procs | ConvertTo-Json -Compress }";
      const { stdout } = await execFileAsync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', psScript],
        { timeout: 6000 },
      );
      const trimmed = stdout.trim();
      if (!trimmed) {
        return { pids: [], verified: true };
      }
      const parsed = JSON.parse(trimmed) as
        | { ProcessId?: number; Name?: string; ExecutablePath?: string; CommandLine?: string }
        | Array<{ ProcessId?: number; Name?: string; ExecutablePath?: string; CommandLine?: string }>;
      const list = Array.isArray(parsed) ? parsed : [parsed];
      const pids: number[] = [];
      for (const proc of list) {
        const pid = typeof proc.ProcessId === 'number' ? proc.ProcessId : Number.NaN;
        if (!Number.isFinite(pid) || pid === process.pid) continue;
        if (isAntigravityDesktopProcess(proc.Name ?? '', proc.ExecutablePath, proc.CommandLine)) {
          pids.push(pid);
        }
      }
      return { pids, verified: true };
    }

    const { stdout } = await execFileAsync('ps', ['-axo', 'pid=,comm=,args='], { timeout: 5000 });
    const pids: number[] = [];
    for (const line of stdout.split(/\r?\n/)) {
      const m = line.trim().match(/^(\d+)\s+(\S+)\s*(.*)$/);
      if (!m) continue;
      const pid = Number.parseInt(m[1]!, 10);
      const comm = m[2]!;
      const args = m[3] ?? '';
      if (!Number.isFinite(pid) || pid === process.pid) continue;
      const exeToken = args.split(/\s+/)[0] ?? '';
      if (isAntigravityDesktopProcess(path.basename(comm), exeToken, args)) {
        pids.push(pid);
      }
    }
    return { pids, verified: true };
  } catch (err: unknown) {
    return {
      pids: [],
      verified: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function findRunningAgyDesktopPids(): Promise<number[]> {
  const res = await inspectRunningAgyDesktopPids();
  return res.pids;
}

export async function terminateAgyDesktopGracefully(pids: number[], timeoutMs = 5000): Promise<boolean> {
  if (pids.length === 0) return true;
  for (const pid of pids) {
    if (process.platform === 'win32') {
      await execFileAsync('taskkill', ['/PID', String(pid), '/T'], { timeout: 3000 }).catch(() => {});
    } else {
      try {
        process.kill(pid, 'SIGTERM');
      } catch {
        // already dead
      }
    }
  }

  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const check = await inspectRunningAgyDesktopPids();
    if (!check.verified) return false;
    if (check.pids.length === 0) return true;
    await new Promise((r) => setTimeout(r, 200));
  }

  // Force kill remaining
  const preForce = await inspectRunningAgyDesktopPids();
  if (!preForce.verified) return false;
  for (const pid of preForce.pids) {
    if (process.platform === 'win32') {
      await execFileAsync('taskkill', ['/F', '/PID', String(pid), '/T'], { timeout: 3000 }).catch(
        () => {},
      );
    } else {
      try {
        process.kill(pid, 'SIGKILL');
      } catch {
        // ignore
      }
    }
  }
  const finalCheck = await inspectRunningAgyDesktopPids();
  return finalCheck.verified && finalCheck.pids.length === 0;
}

export function launchAgyDesktopDetached(binPath = getAgyDesktopBinaryPath()): boolean {
  if (!fs.existsSync(binPath) && process.platform !== 'darwin') return false;
  if (process.platform === 'darwin') {
    const child = spawn('open', ['-a', '/Applications/Antigravity.app'], {
      detached: true,
      stdio: 'ignore',
    });
    child.unref();
    return true;
  }
  const child = spawn(binPath, [], { detached: true, stdio: 'ignore' });
  child.unref();
  return true;
}

export async function readDesktopLastLoginEmail(
  configDir = getAgyDesktopConfigDir(),
): Promise<string | null> {
  const p = path.join(configDir, 'app_storage.json');
  const raw = await fsp.readFile(p, 'utf8').catch(() => null);
  if (!raw) return null;
  try {
    const doc = JSON.parse(raw) as Record<string, unknown>;
    const v = doc['agy.onboarding.lastLoginUsername'];
    return typeof v === 'string' && v.trim() ? v.trim().toLowerCase() : null;
  } catch {
    return null;
  }
}

function assertSafeRelPath(relPath: string): void {
  if (!relPath || relPath.includes('\0') || path.isAbsolute(relPath)) {
    throw new AccswError('state_conflict', `Unsafe Desktop snapshot relative path: "${relPath}"`);
  }
  const parts = relPath.split(/[\\/]+/);
  if (parts.some((p) => p === '..' || p === '' || p === '.')) {
    throw new AccswError('state_conflict', `Unsafe Desktop snapshot relative path: "${relPath}"`);
  }
}

async function assertNoSymlinkPath(baseDir: string, relPath: string): Promise<void> {
  assertSafeRelPath(relPath);
  const parts = relPath.split(/[\\/]+/);
  let cursor = path.resolve(baseDir);
  for (const part of parts) {
    cursor = path.join(cursor, part);
    const st = await fsp.lstat(cursor).catch((err: NodeJS.ErrnoException) => {
      if (err?.code === 'ENOENT') return null;
      throw err;
    });
    if (st && st.isSymbolicLink()) {
      throw new AccswError(
        'state_conflict',
        `Refusing to read/write symlinked Desktop profile path: ${relPath}`,
      );
    }
  }
}

async function collectFilesNoSymlink(
  baseDir: string,
  relPrefix: string,
  out: DesktopSnapshotFileEntry[],
): Promise<void> {
  await assertNoSymlinkPath(baseDir, relPrefix);
  const full = path.join(baseDir, ...relPrefix.split('/'));
  const st = await fsp.lstat(full).catch((err: NodeJS.ErrnoException) => {
    if (err?.code === 'ENOENT') return null;
    throw err;
  });
  if (!st) return;
  if (st.isSymbolicLink()) {
    throw new AccswError(
      'state_conflict',
      `Refusing to snapshot symlinked Desktop profile path: ${relPrefix}`,
    );
  }
  if (st.isFile()) {
    const buf = await fsp.readFile(full);
    out.push({
      relPath: relPrefix,
      sha256: crypto.createHash('sha256').update(buf).digest('hex'),
      contentBase64: buf.toString('base64'),
    });
    return;
  }
  if (st.isDirectory()) {
    const entries = await fsp.readdir(full, { withFileTypes: true });
    for (const entry of entries) {
      const childRel = `${relPrefix}/${entry.name}`;
      if (entry.isSymbolicLink()) {
        throw new AccswError(
          'state_conflict',
          `Refusing to snapshot symlinked Desktop profile path: ${childRel}`,
        );
      }
      await collectFilesNoSymlink(baseDir, childRel, out);
    }
  }
}

function desktopTargetPath(configDir: string, relPath: string): string {
  if (relPath === 'credential-user-scope') {
    return getAgyDesktopScopeFile(configDir);
  }
  return path.join(configDir, ...relPath.split('/'));
}

async function captureBeforeImage(
  configDir: string,
  relPaths: string[],
): Promise<Map<string, Buffer | null>> {
  const before = new Map<string, Buffer | null>();
  for (const rel of relPaths) {
    await assertNoSymlinkPath(configDir, rel);
    const dst = desktopTargetPath(configDir, rel);
    const st = await fsp.lstat(dst).catch((err: NodeJS.ErrnoException) => {
      if (err?.code === 'ENOENT') return null;
      throw err;
    });
    if (st && st.isSymbolicLink()) {
      throw new AccswError(
        'state_conflict',
        `Refusing to overwrite symlinked Desktop profile path: ${rel}`,
      );
    }
    if (st && st.isFile()) {
      before.set(dst, await fsp.readFile(dst));
    } else {
      before.set(dst, null);
    }
  }
  return before;
}

async function rollbackBeforeImage(before: Map<string, Buffer | null>): Promise<void> {
  for (const [dst, original] of before.entries()) {
    if (original === null) {
      await fsp.unlink(dst).catch(() => {});
    } else {
      await atomicWriteFile(dst, original, 0o600).catch(() => {});
    }
  }
}

export async function snapshotAgyDesktopProfile(
  home: string,
  accountId: string,
  opts?: { osSecurity?: OsSecurityBackend; configDir?: string },
): Promise<boolean> {
  const configDir = opts?.configDir ?? getAgyDesktopConfigDir();
  if (!fs.existsSync(configDir)) return false;

  const files: DesktopSnapshotFileEntry[] = [];
  for (const file of AUTH_FILES) {
    if (file === 'credential-user-scope') {
      const scopePath = getAgyDesktopScopeFile(configDir);
      const st = await fsp.lstat(scopePath).catch((err: NodeJS.ErrnoException) => {
        if (err?.code === 'ENOENT') return null;
        throw err;
      });
      if (!st) continue;
      if (st.isSymbolicLink()) {
        throw new AccswError(
          'state_conflict',
          'Refusing to snapshot symlinked Desktop credential-user-scope',
        );
      }
      if (st.isFile()) {
        const buf = await fsp.readFile(scopePath);
        files.push({
          relPath: file,
          sha256: crypto.createHash('sha256').update(buf).digest('hex'),
          contentBase64: buf.toString('base64'),
        });
      }
    } else {
      await collectFilesNoSymlink(configDir, file, files);
    }
  }

  for (const dir of AUTH_DIRS) {
    await collectFilesNoSymlink(configDir, dir, files);
  }

  if (files.length === 0) return false;

  const manifest: DesktopSnapshotManifest = {
    version: 1,
    accountId,
    createdAt: new Date().toISOString(),
    files,
  };

  const snapDir = path.join(getDesktopSnapshotsDir(home), 'antigravity', accountId);
  await ensurePrivateDir(snapDir);

  const vault = new EncryptedVault(home, opts?.osSecurity ?? createOsSecurityBackend());
  const sealed = await vault.sealBuffer(
    'antigravity-desktop',
    accountId,
    Buffer.from(JSON.stringify(manifest), 'utf8'),
  );
  const encPath = path.join(snapDir, SNAPSHOT_ENC_FILENAME);
  await atomicWriteFile(encPath, `${sealed}\n`, 0o600);

  // Clean up any legacy plaintext snapshot entries once encrypted snapshot is safely committed
  const existingEntries = await fsp.readdir(snapDir).catch(() => []);
  for (const name of existingEntries) {
    if (name === SNAPSHOT_ENC_FILENAME) continue;
    await fsp.rm(path.join(snapDir, name), { recursive: true, force: true }).catch(() => {});
  }

  return true;
}

export async function restoreAgyDesktopProfile(opts: {
  home: string;
  accountId: string;
  email?: string;
  isGcp: boolean;
  allAccountIds: string[];
  osSecurity?: OsSecurityBackend;
  configDir?: string;
  onBeforeFileWrite?: (relPath: string, dst: string) => void | Promise<void>;
}): Promise<void> {
  const configDir = opts.configDir ?? getAgyDesktopConfigDir();
  if (!fs.existsSync(configDir)) return;

  const snapDir = path.join(getDesktopSnapshotsDir(opts.home), 'antigravity', opts.accountId);
  const encPath = path.join(snapDir, SNAPSHOT_ENC_FILENAME);
  const hasEnc = fs.existsSync(encPath);
  const hasLegacySnap = !hasEnc && fs.existsSync(snapDir);

  if (hasEnc) {
    const raw = await fsp.readFile(encPath, 'utf8');
    const vault = new EncryptedVault(opts.home, opts.osSecurity ?? createOsSecurityBackend());
    const plain = await vault.unsealBuffer('antigravity-desktop', opts.accountId, raw);

    let manifest: DesktopSnapshotManifest;
    try {
      manifest = JSON.parse(plain.toString('utf8')) as DesktopSnapshotManifest;
    } catch (err) {
      throw new AccswError('vault_error', 'Corrupted Desktop snapshot manifest', { cause: err });
    }

    if (
      !manifest ||
      manifest.version !== 1 ||
      manifest.accountId !== opts.accountId ||
      !Array.isArray(manifest.files)
    ) {
      throw new AccswError(
        'state_conflict',
        `Desktop snapshot manifest does not match account ${opts.accountId}`,
      );
    }

    // Validate every path and SHA-256 hash BEFORE mutating live configDir
    const decodedFiles: Array<{ relPath: string; dst: string; data: Buffer }> = [];
    for (const entry of manifest.files) {
      assertSafeRelPath(entry.relPath);
      const data = Buffer.from(entry.contentBase64, 'base64');
      const actualHash = crypto.createHash('sha256').update(data).digest('hex');
      if (actualHash !== entry.sha256) {
        throw new AccswError(
          'vault_error',
          `Desktop snapshot integrity check failed for ${entry.relPath}`,
        );
      }
      decodedFiles.push({
        relPath: entry.relPath,
        dst: desktopTargetPath(configDir, entry.relPath),
        data,
      });
    }

    const beforeImage = await captureBeforeImage(
      configDir,
      decodedFiles.map((f) => f.relPath),
    );
    try {
      for (const file of decodedFiles) {
        await assertNoSymlinkPath(configDir, file.relPath);
        if (opts.onBeforeFileWrite) {
          await opts.onBeforeFileWrite(file.relPath, file.dst);
        }
        await atomicWriteFile(file.dst, file.data, 0o600);
      }
    } catch (err) {
      await rollbackBeforeImage(beforeImage);
      throw err;
    }
  } else if (hasLegacySnap) {
    // Backward-compatible read of legacy plaintext snapshots with strict symlink & rollback safety
    const legacyFiles: DesktopSnapshotFileEntry[] = [];
    for (const file of AUTH_FILES) {
      await collectFilesNoSymlink(snapDir, file, legacyFiles);
    }
    for (const dir of AUTH_DIRS) {
      await collectFilesNoSymlink(snapDir, dir, legacyFiles);
    }
    const beforeImage = await captureBeforeImage(
      configDir,
      legacyFiles.map((f) => f.relPath),
    );
    try {
      for (const file of legacyFiles) {
        await assertNoSymlinkPath(configDir, file.relPath);
        const dst = desktopTargetPath(configDir, file.relPath);
        if (opts.onBeforeFileWrite) {
          await opts.onBeforeFileWrite(file.relPath, dst);
        }
        await atomicWriteFile(dst, Buffer.from(file.contentBase64, 'base64'), 0o600);
      }
    } catch (err) {
      await rollbackBeforeImage(beforeImage);
      throw err;
    }
  } else {
    // Clear stale credential-user-scope and sync app_storage onboarding email
    const scopePath = getAgyDesktopScopeFile(configDir);
    await fsp.unlink(scopePath).catch(() => {});
    if (opts.email) {
      const appStoragePath = path.join(configDir, 'app_storage.json');
      const raw = await fsp.readFile(appStoragePath, 'utf8').catch(() => null);
      if (raw) {
        try {
          const doc = JSON.parse(raw) as Record<string, unknown>;
          doc['agy.onboarding.lastLoginUsername'] = opts.email;
          doc['agy.onboarding.lastLoginIsGcpTos'] = opts.isGcp;
          await atomicWriteFile(appStoragePath, `${JSON.stringify(doc, null, 2)}\n`, 0o600);
        } catch {
          // ignore malformed app_storage.json
        }
      }
    }
  }

  // Rotate Desktop .updaterId and language_server installation_id
  await restoreAccountUuid(
    opts.home,
    opts.accountId,
    'desktop-updater',
    path.join(configDir, '.updaterId'),
    opts.allAccountIds,
  );
  const dataDir = getAgyDesktopDataDir();
  if (dataDir && fs.existsSync(dataDir)) {
    await restoreAccountUuid(
      opts.home,
      opts.accountId,
      'desktop-install',
      path.join(dataDir, 'installation_id'),
      opts.allAccountIds,
    );
  }
}
