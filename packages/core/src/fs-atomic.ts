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

const BACKUP_KIND_PATTERN = /^[a-zA-Z0-9._-]+$/;

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function validateBackupKind(kind: string): void {
  if (!BACKUP_KIND_PATTERN.test(kind)) {
    throw new Error(`Invalid backup kind: "${kind}"`);
  }
}

export class RollingBackupStore {
  constructor(
    public readonly backupsDir: string,
    public readonly retention = 5,
  ) {}

  async snapshot(kind: string, content: string | Uint8Array): Promise<string | null> {
    validateBackupKind(kind);
    const bytes = typeof content === 'string' ? Buffer.from(content, 'utf8') : Buffer.from(content);
    if (bytes.length === 0) return null;

    await ensurePrivateDir(this.backupsDir);
    return await withFileLock(path.join(this.backupsDir, `.lock-${kind}`), async () => {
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
      const stampPattern = new RegExp(`^${escapeRegExp(kind)}-${stamp}(?:\\.(\\d+))?\\.bak$`);
      let maxSeqForStamp = -1;
      for (const name of existing) {
        const m = stampPattern.exec(name);
        if (!m) continue;
        const seq = m[1] ? Number.parseInt(m[1], 10) : 0;
        if (seq > maxSeqForStamp) maxSeqForStamp = seq;
      }

      let nextSeq = maxSeqForStamp + 1;
      let candidate = nextSeq === 0 ? `${kind}-${stamp}.bak` : `${kind}-${stamp}.${nextSeq}.bak`;
      while (fs.existsSync(path.join(this.backupsDir, candidate))) {
        nextSeq += 1;
        candidate = `${kind}-${stamp}.${nextSeq}.bak`;
      }

      const target = path.join(this.backupsDir, candidate);
      await atomicWriteFile(target, bytes, 0o600);
      const writtenStat = await fsp.stat(target);
      if (writtenStat.size !== bytes.length) {
        throw new Error(`Backup verification failed for ${candidate}: unexpected byte length`);
      }
      await this.prune(kind);
      return target;
    });
  }

  async listKind(kind: string): Promise<string[]> {
    validateBackupKind(kind);
    let entries: string[];
    try {
      entries = await fsp.readdir(this.backupsDir);
    } catch {
      return [];
    }
    const pattern = new RegExp(`^${escapeRegExp(kind)}-(\\d{8}-\\d{6})(?:\\.(\\d+))?\\.bak$`);
    const parsed: Array<{ name: string; ts: string; seq: number }> = [];
    for (const name of entries) {
      const match = pattern.exec(name);
      if (!match) continue;
      parsed.push({
        name,
        ts: match[1]!,
        seq: match[2] ? Number.parseInt(match[2], 10) : 0,
      });
    }
    parsed.sort((a, b) => {
      const tsCmp = b.ts.localeCompare(a.ts);
      if (tsCmp !== 0) return tsCmp;
      return b.seq - a.seq;
    });
    return parsed.map((entry) => entry.name);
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
    `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}-` +
    `${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}`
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
      const deadOwner = await isLockOwnerDead(lockDir);
      if (deadOwner || Date.now() - st.mtimeMs > stalenessMs) {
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

  // Record owner PID best-effort so abrupt child crashes allow prompt stale-lock recovery
  const ownerFile = path.join(lockDir, 'owner.json');
  await fsp
    .writeFile(ownerFile, JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() }), 'utf8')
    .catch(() => {});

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
    await fsp.unlink(ownerFile).catch(() => {});
    await fsp.rmdir(lockDir).catch(() => {});
  }
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return code === 'EPERM';
  }
}

async function isLockOwnerDead(lockDir: string): Promise<boolean> {
  const raw = await fsp.readFile(path.join(lockDir, 'owner.json'), 'utf8').catch(() => null);
  if (!raw) return false;
  try {
    const parsed = JSON.parse(raw) as { pid?: unknown };
    if (typeof parsed.pid === 'number' && Number.isInteger(parsed.pid) && parsed.pid > 0 && parsed.pid !== process.pid) {
      return !isPidAlive(parsed.pid);
    }
  } catch {
    return false;
  }
  return false;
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
    if (!st) return false;
    const deadOwner = await isLockOwnerDead(lockDir);
    if (!deadOwner && Date.now() - st.mtimeMs <= stalenessMs) {
      return false;
    }
    await fsp.unlink(path.join(lockDir, 'owner.json')).catch(() => {});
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
