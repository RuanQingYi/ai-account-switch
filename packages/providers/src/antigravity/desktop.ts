import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { atomicWriteFile, ensurePrivateDir, getDesktopSnapshotsDir } from '@accsw/core';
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

export async function findRunningAgyDesktopPids(): Promise<number[]> {
  try {
    if (process.platform === 'win32') {
      const { stdout } = await execFileAsync('tasklist', ['/FO', 'CSV', '/NH'], { timeout: 5000 });
      const pids: number[] = [];
      for (const line of stdout.split(/\r?\n/)) {
        const cols = line.split(',').map((c) => c.replace(/^"|"$/g, '').trim());
        const imageName = (cols[0] ?? '').toLowerCase();
        const pid = Number.parseInt(cols[1] ?? '', 10);
        if (
          Number.isFinite(pid) &&
          pid !== process.pid &&
          (imageName === 'antigravity.exe' || imageName.includes('language_server'))
        ) {
          pids.push(pid);
        }
      }
      return pids;
    }

    const { stdout } = await execFileAsync('ps', ['-axo', 'pid=,args='], { timeout: 5000 });
    const pids: number[] = [];
    for (const line of stdout.split(/\r?\n/)) {
      const m = line.trim().match(/^(\d+)\s+(.+)$/);
      if (!m) continue;
      const pid = Number.parseInt(m[1]!, 10);
      const args = m[2]!;
      if (pid === process.pid) continue;
      if (
        args.includes('Antigravity.app/Contents/MacOS/Antigravity') ||
        args.includes('/antigravity')
      ) {
        if (!/\bagy\b/.test(path.basename(args.split(/\s+/)[0] ?? ''))) {
          pids.push(pid);
        }
      }
    }
    return pids;
  } catch {
    return [];
  }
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
    const remaining = await findRunningAgyDesktopPids();
    if (remaining.length === 0) return true;
    await new Promise((r) => setTimeout(r, 200));
  }

  // Force kill remaining
  const remaining = await findRunningAgyDesktopPids();
  for (const pid of remaining) {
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
  return (await findRunningAgyDesktopPids()).length === 0;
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

export async function snapshotAgyDesktopProfile(home: string, accountId: string): Promise<boolean> {
  const configDir = getAgyDesktopConfigDir();
  if (!fs.existsSync(configDir)) return false;

  const snapDir = path.join(getDesktopSnapshotsDir(home), 'antigravity', accountId);
  await ensurePrivateDir(snapDir);

  let copiedAny = false;
  for (const file of AUTH_FILES) {
    const src =
      file === 'credential-user-scope' ? getAgyDesktopScopeFile(configDir) : path.join(configDir, file);
    if (fs.existsSync(src)) {
      await fsp.copyFile(src, path.join(snapDir, file)).catch(() => {});
      copiedAny = true;
    }
  }
  for (const dir of AUTH_DIRS) {
    const srcDir = path.join(configDir, dir);
    if (fs.existsSync(srcDir)) {
      await fsp.cp(srcDir, path.join(snapDir, dir), { recursive: true, force: true }).catch(() => {});
      copiedAny = true;
    }
  }
  return copiedAny;
}

export async function restoreAgyDesktopProfile(opts: {
  home: string;
  accountId: string;
  email?: string;
  isGcp: boolean;
  allAccountIds: string[];
}): Promise<void> {
  const configDir = getAgyDesktopConfigDir();
  if (!fs.existsSync(configDir)) return;

  const snapDir = path.join(getDesktopSnapshotsDir(opts.home), 'antigravity', opts.accountId);
  const hasSnap = fs.existsSync(snapDir);

  if (hasSnap) {
    for (const file of AUTH_FILES) {
      const src = path.join(snapDir, file);
      const dst =
        file === 'credential-user-scope'
          ? getAgyDesktopScopeFile(configDir)
          : path.join(configDir, file);
      if (fs.existsSync(src)) {
        await fsp.copyFile(src, dst);
      }
    }
    for (const dir of AUTH_DIRS) {
      const srcDir = path.join(snapDir, dir);
      const dstDir = path.join(configDir, dir);
      if (fs.existsSync(srcDir)) {
        await fsp.rm(dstDir, { recursive: true, force: true }).catch(() => {});
        await fsp.cp(srcDir, dstDir, { recursive: true, force: true });
      }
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
