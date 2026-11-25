import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { assertPathSafeToWrite } from './testing/write-guard.js';
import { AccswError } from './types.js';

export async function ensurePrivateDir(dirPath: string): Promise<void> {
  assertPathSafeToWrite(dirPath, 'ensurePrivateDir');
  await fsp.mkdir(dirPath, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    await fsp.chmod(dirPath, 0o700).catch(() => {});
  }
}

export async function atomicWriteFile(
  filePath: string,
  data: string | Uint8Array,
  mode = 0o600,
): Promise<void> {
  assertPathSafeToWrite(filePath, 'atomicWriteFile');
  const dir = path.dirname(filePath);
  await ensurePrivateDir(dir);

  const tmpPath = path.join(
    dir,
    `.${path.basename(filePath)}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`,
  );

  const fd = await fsp.open(tmpPath, 'w', mode);
  try {
    const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : Buffer.from(data);
    await fd.writeFile(buf);
    await fd.sync();
  } finally {
    await fd.close();
  }

  let lastErr: unknown;
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      await fsp.rename(tmpPath, filePath);
      if (process.platform !== 'win32') {
        await fsp.chmod(filePath, mode).catch(() => {});
      }
      return;
    } catch (err: unknown) {
      lastErr = err;
      const code = (err as NodeJS.ErrnoException)?.code;
      if (process.platform === 'win32' && (code === 'EPERM' || code === 'EBUSY')) {
        await new Promise((r) => setTimeout(r, 15 * (attempt + 1)));
        continue;
      }
      break;
    }
  }

  await fsp.unlink(tmpPath).catch(() => {});
  throw lastErr;
}

export class RollingBackupStore {
  constructor(
    public readonly backupsDir: string,
    public readonly retention = 5,
  ) {}

  async snapshot(kind: string, content: string | Uint8Array): Promise<string | null> {
    const bytes = typeof content === 'string' ? Buffer.from(content, 'utf8') : Buffer.from(content);
    if (bytes.length === 0) return null;

    await ensurePrivateDir(this.backupsDir);
    const existing = await this.listKind(kind);
    if (existing.length > 0) {
      const newestPath = path.join(this.backupsDir, existing[0]!);
      const newestBytes = await fsp.readFile(newestPath).catch(() => null);
      if (newestBytes && newestBytes.equals(bytes)) {
        return null;
      }
    }

    const now = new Date();
    const stamp = formatBackupTimestamp(now);
    let candidate = `${kind}-${stamp}.bak`;
    let counter = 1;
    while (fs.existsSync(path.join(this.backupsDir, candidate))) {
      candidate = `${kind}-${stamp}.${counter}.bak`;
      counter += 1;
    }

    const target = path.join(this.backupsDir, candidate);
    await atomicWriteFile(target, bytes, 0o600);
    await this.prune(kind);
    return target;
  }

  async listKind(kind: string): Promise<string[]> {
    let entries: string[];
    try {
      entries = await fsp.readdir(this.backupsDir);
    } catch {
      return [];
    }
    const prefix = `${kind}-`;
    return entries
      .filter((name) => name.startsWith(prefix) && name.endsWith('.bak'))
      .sort()
      .reverse();
  }

  async prune(kind: string): Promise<string[]> {
    const files = await this.listKind(kind);
    const removed: string[] = [];
    for (const oldFile of files.slice(this.retention)) {
      const fullPath = path.join(this.backupsDir, oldFile);
      await fsp.unlink(fullPath).catch(() => {});
      removed.push(fullPath);
    }
    return removed;
  }
}

function formatBackupTimestamp(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return (
    `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-` +
    `${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`
  );
}

export interface FileLockOptions {
  timeoutMs?: number;
  stalenessMs?: number;
  touchIntervalMs?: number;
}

export async function withFileLock<T>(
  lockDir: string,
  fn: () => Promise<T>,
  opts: FileLockOptions = {},
): Promise<T> {
  assertPathSafeToWrite(lockDir, 'withFileLock');
  const timeoutMs = opts.timeoutMs ?? 9000;
  const stalenessMs = opts.stalenessMs ?? 15000;
  const touchIntervalMs = opts.touchIntervalMs ?? 3000;

  await ensurePrivateDir(path.dirname(lockDir));
  const start = Date.now();

  while (true) {
    try {
      await fsp.mkdir(lockDir);
      break;
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== 'EEXIST') throw err;
    }

    if (Date.now() - start > timeoutMs) {
      throw new AccswError(
        'lock_timeout',
        `Could not acquire lock ${path.basename(lockDir)} within ${timeoutMs}ms`,
        { hint: 'Another process may be writing credentials; retry in a few seconds.' },
      );
    }

    try {
      const st = await fsp.stat(lockDir);
      if (Date.now() - st.mtimeMs > stalenessMs) {
        await removeIfStillStale(lockDir, stalenessMs);
        continue;
      }
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        await sleep(30);
        continue;
      }
    }

    await sleep(100 + Math.floor(Math.random() * 100));
  }

  let released = false;
  const timer = setInterval(() => {
    if (released) return;
    const now = new Date();
    fsp.utimes(lockDir, now, now).catch(() => {});
  }, touchIntervalMs);
  timer.unref?.();

  try {
    return await fn();
  } finally {
    released = true;
    clearInterval(timer);
    await fsp.rmdir(lockDir).catch(() => {});
  }
}

async function removeIfStillStale(lockDir: string, stalenessMs: number): Promise<boolean> {
  const takeover = `${lockDir}.takeover`;
  try {
    await fsp.mkdir(takeover);
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException)?.code === 'EEXIST') {
      const st = await fsp.lstat(takeover).catch(() => null);
      if (st && Date.now() - st.mtimeMs > 5000) {
        await fsp.rmdir(takeover).catch(() => fsp.unlink(takeover).catch(() => {}));
      }
    }
    return false;
  }

  try {
    const st = await fsp.stat(lockDir).catch(() => null);
    if (!st || Date.now() - st.mtimeMs <= stalenessMs) {
      return false;
    }
    await fsp.rmdir(lockDir);
    return true;
  } catch {
    return false;
  } finally {
    await fsp.rmdir(takeover).catch(() => {});
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
