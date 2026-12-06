import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import koffi from 'koffi';
import { ensurePrivateDir } from './fs-atomic.js';
import { assertPathSafeToWrite } from './testing/write-guard.js';
import { AccswError } from './types.js';

export interface FileLockOptions {
  timeoutMs?: number;
  stalenessMs?: number;
  touchIntervalMs?: number;
  retryIntervalMs?: number;
  backend?: OsLockBackend;
}

export interface OsLockHandle {
  release(): Promise<void>;
}

export interface OsLockBackend {
  readonly kind: 'win32-lockfileex' | 'posix-flock' | 'custom';
  acquireNonBlocking(lockPath: string): Promise<OsLockHandle | 'busy'>;
}

const DEFAULT_LOCK_TIMEOUT_MS = 9_000;
const DEFAULT_DIR_STALENESS_MS = 15_000;
const LEGACY_UNKNOWN_DIR_GRACE_MS = 60_000;
const DEFAULT_RETRY_INTERVAL_MS = 45;

// In-process FIFO queue guarantees same-process concurrency serializes before contending on OS fds/handles.
const inProcessQueues = new Map<string, Promise<void>>();

export function canonicalizeLockPath(lockPath: string): string {
  const resolved = path.resolve(lockPath);
  let cursor = resolved;
  const trailing: string[] = [];
  while (true) {
    try {
      const realBase = fs.realpathSync.native(cursor);
      return trailing.length > 0 ? path.join(realBase, ...trailing.reverse()) : realBase;
    } catch {
      const parent = path.dirname(cursor);
      if (parent === cursor) {
        return resolved;
      }
      trailing.push(path.basename(cursor));
      cursor = parent;
    }
  }
}

function canonicalQueueKey(lockPath: string): string {
  const resolved = canonicalizeLockPath(lockPath);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return code === 'EPERM';
  }
}

interface Win32LockBindings {
  CreateFileW: (
    fileName: string,
    desiredAccess: number,
    shareMode: number,
    securityAttributes: unknown,
    creationDisposition: number,
    flagsAndAttributes: number,
    templateFile: unknown,
  ) => number | bigint;
  LockFileEx: (
    handle: number | bigint,
    flags: number,
    reserved: number,
    bytesLow: number,
    bytesHigh: number,
    overlapped: Buffer,
  ) => number;
  UnlockFileEx: (
    handle: number | bigint,
    reserved: number,
    bytesLow: number,
    bytesHigh: number,
    overlapped: Buffer,
  ) => number;
  CloseHandle: (handle: number | bigint) => number;
  GetLastError: () => number;
}

let cachedWin32Lock: Win32LockBindings | null = null;
let cachedPosixFlock: ((fd: number, operation: number) => number) | null = null;

function getWin32LockBindings(): Win32LockBindings {
  if (cachedWin32Lock) return cachedWin32Lock;
  try {
    const k32 = koffi.load('kernel32.dll');
    cachedWin32Lock = {
      CreateFileW: k32.func(
        'intptr __stdcall CreateFileW(str16, uint32, uint32, void*, uint32, uint32, void*)',
      ),
      LockFileEx: k32.func(
        'int32 __stdcall LockFileEx(intptr, uint32, uint32, uint32, uint32, uint8*)',
      ),
      UnlockFileEx: k32.func(
        'int32 __stdcall UnlockFileEx(intptr, uint32, uint32, uint32, uint8*)',
      ),
      CloseHandle: k32.func('int32 __stdcall CloseHandle(intptr)'),
      GetLastError: k32.func('uint32 __stdcall GetLastError()'),
    };
    return cachedWin32Lock;
  } catch (err) {
    throw new AccswError('lock_error', 'Failed to load Windows LockFileEx kernel bindings', {
      cause: err,
    });
  }
}

function getPosixFlockBinding(): (fd: number, operation: number) => number {
  if (cachedPosixFlock) return cachedPosixFlock;
  const candidates: Array<string | null> =
    process.platform === 'darwin' ? [null, 'libSystem.B.dylib'] : [null, 'libc.so.6'];
  let lastErr: unknown;
  for (const libName of candidates) {
    try {
      const lib = koffi.load(libName);
      const fn = lib.func('int flock(int, int)');
      cachedPosixFlock = fn;
      return fn;
    } catch (err) {
      lastErr = err;
    }
  }
  throw new AccswError(
    'lock_error',
    `Failed to load POSIX flock kernel binding on ${process.platform}`,
    { cause: lastErr },
  );
}

function isInvalidWinHandle(handle: unknown): boolean {
  return (
    handle === null ||
    handle === undefined ||
    handle === 0 ||
    handle === 0n ||
    handle === -1 ||
    handle === -1n ||
    handle === 0xffffffffffffffffn
  );
}

function createWindowsKernelLockBackend(): OsLockBackend {
  const GENERIC_READ = 0x80000000;
  const GENERIC_WRITE = 0x40000000;
  const FILE_SHARE_READ = 0x00000001;
  const FILE_SHARE_WRITE = 0x00000002;
  const OPEN_ALWAYS = 4;
  const FILE_ATTRIBUTE_NORMAL = 0x00000080;
  const LOCKFILE_FAIL_IMMEDIATELY = 0x00000001;
  const LOCKFILE_EXCLUSIVE_LOCK = 0x00000002;
  const ERROR_SHARING_VIOLATION = 32;
  const ERROR_LOCK_VIOLATION = 33;
  const ERROR_IO_PENDING = 997;

  return {
    kind: 'win32-lockfileex',
    async acquireNonBlocking(lockPath: string): Promise<OsLockHandle | 'busy'> {
      const b = getWin32LockBindings();
      // Non-inheritable handle (lpSecurityAttributes = null); never unlink lock file.
      const handle = b.CreateFileW(
        lockPath,
        (GENERIC_READ | GENERIC_WRITE) >>> 0,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        null,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        null,
      );
      if (isInvalidWinHandle(handle)) {
        const errCode = b.GetLastError();
        if (errCode === ERROR_SHARING_VIOLATION) {
          return 'busy';
        }
        if (errCode === 5) {
          const isDir = await fsp
            .lstat(lockPath)
            .then((s) => s.isDirectory())
            .catch(() => false);
          if (isDir) {
            return 'busy';
          }
        }
        throw new AccswError(
          'lock_error',
          `CreateFileW failed for lock file ${path.basename(lockPath)} (Win32 error ${errCode})`,
        );
      }

      const overlapped = Buffer.alloc(32);
      const locked = b.LockFileEx(
        handle,
        LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
        0,
        1,
        0,
        overlapped,
      );
      if (!locked) {
        const errCode = b.GetLastError();
        try {
          b.CloseHandle(handle);
        } catch {
          // ignore close error on retry/failure path
        }
        if (errCode === ERROR_LOCK_VIOLATION || errCode === ERROR_IO_PENDING) {
          return 'busy';
        }
        throw new AccswError(
          'lock_error',
          `LockFileEx failed for ${path.basename(lockPath)} (Win32 error ${errCode})`,
        );
      }

      let released = false;
      return {
        async release() {
          if (released) return;
          released = true;
          try {
            b.UnlockFileEx(handle, 0, 1, 0, Buffer.alloc(32));
          } catch {
            // do not mask primary errors
          } finally {
            try {
              b.CloseHandle(handle);
            } catch {
              // ignore close error
            }
          }
        },
      };
    },
  };
}

function createPosixFlockBackend(): OsLockBackend {
  const LOCK_EX = 2;
  const LOCK_NB = 4;
  const LOCK_UN = 8;
  const EINTR = 4;
  const EAGAIN = process.platform === 'darwin' ? 35 : 11;
  const EWOULDBLOCK = EAGAIN;

  return {
    kind: 'posix-flock',
    async acquireNonBlocking(lockPath: string): Promise<OsLockHandle | 'busy'> {
      const flock = getPosixFlockBinding();
      const rawConstants = fs.constants as unknown as Record<string, number | undefined>;
      const flags =
        fs.constants.O_CREAT |
        fs.constants.O_RDWR |
        (typeof rawConstants.O_CLOEXEC === 'number' ? rawConstants.O_CLOEXEC : 0);
      let fh: fsp.FileHandle;
      try {
        fh = await fsp.open(lockPath, flags, 0o600);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code === 'EISDIR') {
          return 'busy';
        }
        throw new AccswError(
          'lock_error',
          `Failed to open lock file ${path.basename(lockPath)}: ${err instanceof Error ? err.message : String(err)}`,
          { cause: err },
        );
      }

      while (true) {
        const rc = flock(fh.fd, LOCK_EX | LOCK_NB);
        if (rc === 0) break;
        const errCode = koffi.errno();
        if (errCode === EINTR) continue;
        await fh.close().catch(() => {});
        if (errCode === EAGAIN || errCode === EWOULDBLOCK || errCode === 11 || errCode === 35) {
          return 'busy';
        }
        throw new AccswError(
          'lock_error',
          `flock(LOCK_EX|LOCK_NB) failed for ${path.basename(lockPath)} (errno ${errCode})`,
        );
      }

      let released = false;
      return {
        async release() {
          if (released) return;
          released = true;
          try {
            while (true) {
              const rc = flock(fh.fd, LOCK_UN);
              if (rc === 0) break;
              if (koffi.errno() === EINTR) continue;
              break;
            }
          } catch {
            // ignore unlock failure in cleanup
          } finally {
            await fh.close().catch(() => {});
          }
        },
      };
    },
  };
}

export function getDefaultOsLockBackend(): OsLockBackend {
  if (process.env.ACCSW_FORCE_LOCK_BACKEND_UNAVAILABLE === '1') {
    throw new AccswError(
      'lock_error',
      'OS kernel lock backend is disabled (ACCSW_FORCE_LOCK_BACKEND_UNAVAILABLE=1); refusing unsafe no-op fallback.',
    );
  }
  if (process.platform === 'win32') {
    return createWindowsKernelLockBackend();
  }
  if (process.platform === 'linux' || process.platform === 'darwin') {
    return createPosixFlockBackend();
  }
  throw new AccswError(
    'lock_error',
    `Unsupported platform "${process.platform}" for OS-backed locking; refusing unsafe fallback.`,
  );
}

async function resolveLegacyDirectoryLockIfSafe(
  canonicalPath: string,
): Promise<'proceed' | 'busy'> {
  const st = await fsp.lstat(canonicalPath).catch((err: NodeJS.ErrnoException) => {
    if (err?.code === 'ENOENT') return null;
    throw new AccswError(
      'lock_error',
      `Failed to inspect lock path ${path.basename(canonicalPath)}: ${err.message}`,
      { cause: err },
    );
  });

  if (!st || !st.isDirectory()) {
    return 'proceed';
  }

  const ownerPath = path.join(canonicalPath, 'owner.json');
  const ownerRaw = await fsp.readFile(ownerPath, 'utf8').catch(() => null);
  let knownPid: number | null = null;
  if (ownerRaw) {
    try {
      const parsed = JSON.parse(ownerRaw) as { pid?: unknown };
      if (typeof parsed?.pid === 'number' && Number.isInteger(parsed.pid) && parsed.pid > 0) {
        knownPid = parsed.pid;
      }
    } catch {
      knownPid = null;
    }
  }

  if (knownPid !== null) {
    if (knownPid === process.pid || isPidAlive(knownPid)) {
      return 'busy';
    }
  } else {
    // Unknown legacy directory owner (pre-owner.json): refuse takeover while recent.
    if (Date.now() - st.mtimeMs <= LEGACY_UNKNOWN_DIR_GRACE_MS) {
      return 'busy';
    }
  }

  // Proven dead or abandoned legacy directory lock: safely migrate path before OS file lock.
  await fsp.unlink(ownerPath).catch(() => {});
  await fsp.rmdir(canonicalPath).catch((err: NodeJS.ErrnoException) => {
    if (err?.code !== 'ENOENT' && err?.code !== 'ENOTDIR') {
      return;
    }
  });

  const stillDir = await fsp
    .lstat(canonicalPath)
    .then((s) => s.isDirectory())
    .catch(() => false);
  return stillDir ? 'busy' : 'proceed';
}

export async function withFileLock<T>(
  lockPath: string,
  fn: () => Promise<T>,
  opts: FileLockOptions = {},
): Promise<T> {
  const canonicalPath = canonicalizeLockPath(lockPath);
  assertPathSafeToWrite(canonicalPath, 'withFileLock');

  const timeoutMs = Math.max(1, opts.timeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS);
  const retryBaseMs = Math.max(10, opts.retryIntervalMs ?? DEFAULT_RETRY_INTERVAL_MS);
  const deadlineNs = process.hrtime.bigint() + BigInt(timeoutMs) * 1_000_000n;

  const backend = opts.backend ?? getDefaultOsLockBackend();
  const queueKey = canonicalQueueKey(canonicalPath);

  const prevQueue = inProcessQueues.get(queueKey) ?? Promise.resolve();
  let releaseQueue!: () => void;
  const myTurnPromise = new Promise<void>((resolve) => {
    releaseQueue = resolve;
  });
  const chainedQueue = prevQueue.catch(() => {}).then(() => myTurnPromise);
  inProcessQueues.set(queueKey, chainedQueue);

  try {
    // Wait for our in-process queue turn while enforcing monotonic deadline.
    while (true) {
      const remainingNs = deadlineNs - process.hrtime.bigint();
      if (remainingNs <= 0n) {
        throw new AccswError(
          'lock_timeout',
          `Could not acquire lock ${path.basename(canonicalPath)} within ${timeoutMs}ms`,
          { hint: 'Another accsw operation is holding this resource; retry shortly.' },
        );
      }
      const remainingMs = Number(remainingNs / 1_000_000n);
      const waitStepMs = Math.max(1, Math.min(remainingMs, 100));
      let acquiredTurn = false;
      await Promise.race([
        prevQueue.catch(() => {}).then(() => {
          acquiredTurn = true;
        }),
        sleep(waitStepMs),
      ]);
      if (acquiredTurn) break;
    }

    try {
      await ensurePrivateDir(path.dirname(canonicalPath));
    } catch (err) {
      throw new AccswError(
        'lock_error',
        `Cannot prepare lock directory for ${path.basename(canonicalPath)}: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }

    let handle: OsLockHandle | null = null;
    while (!handle) {
      const legacyState = await resolveLegacyDirectoryLockIfSafe(canonicalPath);
      if (legacyState === 'proceed') {
        const res = await backend.acquireNonBlocking(canonicalPath);
        if (res !== 'busy') {
          handle = res;
          break;
        }
      }

      const nowNs = process.hrtime.bigint();
      if (nowNs >= deadlineNs) {
        throw new AccswError(
          'lock_timeout',
          `Could not acquire lock ${path.basename(canonicalPath)} within ${timeoutMs}ms`,
          { hint: 'Another process holds the OS lock; retry once active work completes.' },
        );
      }
      const jitter = Math.floor(Math.random() * retryBaseMs);
      const remainingMs = Number((deadlineNs - nowNs) / 1_000_000n);
      await sleep(Math.max(5, Math.min(remainingMs, retryBaseMs + jitter)));
    }

    // Diagnostic-only sidecar metadata: NEVER consulted for mutual exclusion or takeover.
    const metaPath = `${canonicalPath}.meta.json`;
    const ownerId = crypto.randomUUID();
    await fsp
      .writeFile(
        metaPath,
        JSON.stringify({
          pid: process.pid,
          ownerId,
          backend: backend.kind,
          acquiredAt: new Date().toISOString(),
        }),
        'utf8',
      )
      .catch(() => {});

    try {
      return await fn();
    } finally {
      await handle.release().catch(() => {});
    }
  } finally {
    releaseQueue();
    if (inProcessQueues.get(queueKey) === chainedQueue) {
      inProcessQueues.delete(queueKey);
    }
  }
}

async function isDirLockOwnerDead(lockDir: string): Promise<boolean> {
  const raw = await fsp.readFile(path.join(lockDir, 'owner.json'), 'utf8').catch(() => null);
  if (!raw) return false;
  try {
    const parsed = JSON.parse(raw) as { pid?: unknown };
    if (
      typeof parsed.pid === 'number' &&
      Number.isInteger(parsed.pid) &&
      parsed.pid > 0 &&
      parsed.pid !== process.pid
    ) {
      return !isPidAlive(parsed.pid);
    }
  } catch {
    return false;
  }
  return false;
}

async function removeLegacyDirIfStillStale(
  lockDir: string,
  stalenessMs: number,
): Promise<boolean> {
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
    const deadOwner = await isDirLockOwnerDead(lockDir);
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

/**
 * Directory-based lock preserved specifically for interoperability with external tools
 * using POSIX/Node directory locks (e.g., Claude Code proper-lockfile paths).
 */
export async function withDirectoryLock<T>(
  lockDir: string,
  fn: () => Promise<T>,
  opts: FileLockOptions = {},
): Promise<T> {
  const canonicalDir = canonicalizeLockPath(lockDir);
  assertPathSafeToWrite(canonicalDir, 'withDirectoryLock');
  const timeoutMs = opts.timeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS;
  const stalenessMs = opts.stalenessMs ?? DEFAULT_DIR_STALENESS_MS;
  const touchIntervalMs = opts.touchIntervalMs ?? 3000;
  const deadlineNs = process.hrtime.bigint() + BigInt(Math.max(1, timeoutMs)) * 1_000_000n;

  await ensurePrivateDir(path.dirname(canonicalDir));

  while (true) {
    try {
      await fsp.mkdir(canonicalDir);
      break;
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== 'EEXIST') throw err;
    }

    if (process.hrtime.bigint() >= deadlineNs) {
      throw new AccswError(
        'lock_timeout',
        `Could not acquire directory lock ${path.basename(canonicalDir)} within ${timeoutMs}ms`,
        { hint: 'Another process may be writing credentials; retry in a few seconds.' },
      );
    }

    try {
      const st = await fsp.stat(canonicalDir);
      const deadOwner = await isDirLockOwnerDead(canonicalDir);
      if (deadOwner || Date.now() - st.mtimeMs > stalenessMs) {
        await removeLegacyDirIfStillStale(canonicalDir, stalenessMs);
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

  const ownerFile = path.join(canonicalDir, 'owner.json');
  await fsp
    .writeFile(
      ownerFile,
      JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() }),
      'utf8',
    )
    .catch(() => {});

  let released = false;
  const timer = setInterval(() => {
    if (released) return;
    const now = new Date();
    fsp.utimes(canonicalDir, now, now).catch(() => {});
  }, touchIntervalMs);
  timer.unref?.();

  try {
    return await fn();
  } finally {
    released = true;
    clearInterval(timer);
    await fsp.unlink(ownerFile).catch(() => {});
    await fsp.rmdir(canonicalDir).catch(() => {});
  }
}
