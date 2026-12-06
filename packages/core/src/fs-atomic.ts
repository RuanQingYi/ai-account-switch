import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { assertPathSafeToWrite } from './testing/write-guard.js';
import { withFileLock } from './os-lock.js';

export {
  type FileLockOptions,
  type OsLockBackend,
  type OsLockHandle,
  canonicalizeLockPath,
  getDefaultOsLockBackend,
  withDirectoryLock,
  withFileLock,
} from './os-lock.js';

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
        // Best-effort directory entry durability on POSIX filesystems
        await fsp
          .open(dir, fs.constants.O_RDONLY)
          .then(async (dfh) => {
            try {
              await dfh.sync();
            } finally {
              await dfh.close();
            }
          })
          .catch(() => {});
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
