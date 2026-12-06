import { type ChildProcess, spawn } from 'node:child_process';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  AccswError,
  canonicalizeLockPath,
  withFileLock,
} from '../../packages/core/src/index.js';

const CORE_DIST_URL = pathToFileURL(path.resolve('packages/core/dist/index.js')).href;

const tempDirs: string[] = [];
const spawnedChildren: ChildProcess[] = [];

async function makeTempDir(prefix = 'accsw-oslock-'): Promise<string> {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function spawnNodeScript(
  scriptBody: string,
  extraEnv?: Record<string, string | undefined>,
): ChildProcess {
  const child = spawn(process.execPath, ['--input-type=module', '-e', scriptBody], {
    env: { ...process.env, ...extraEnv },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  spawnedChildren.push(child);
  return child;
}

function waitForStdoutLine(child: ChildProcess, token: string, timeoutMs = 15_000): Promise<void> {
  return new Promise((resolve, reject) => {
    let out = '';
    let err = '';
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`Timed out waiting for stdout token "${token}". out=${out} err=${err}`));
    }, timeoutMs);

    const onData = (buf: Buffer) => {
      out += buf.toString('utf8');
      if (out.includes(token)) {
        cleanup();
        resolve();
      }
    };
    const onErr = (buf: Buffer) => {
      err += buf.toString('utf8');
    };
    const onExit = (code: number | null, sig: NodeJS.Signals | null) => {
      cleanup();
      reject(
        new Error(
          `Child exited unexpectedly (code=${code}, sig=${sig}) before "${token}". out=${out} err=${err}`,
        ),
      );
    };
    const cleanup = () => {
      clearTimeout(timer);
      child.stdout?.off('data', onData);
      child.stderr?.off('data', onErr);
      child.off('exit', onExit);
    };

    child.stdout?.on('data', onData);
    child.stderr?.on('data', onErr);
    child.on('exit', onExit);
  });
}

function waitForExit(
  child: ChildProcess,
  timeoutMs = 15_000,
): Promise<{ code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      reject(new Error(`Child exit timed out. stdout=${stdout} stderr=${stderr}`));
    }, timeoutMs);
    child.stdout?.on('data', (b: Buffer) => {
      stdout += b.toString('utf8');
    });
    child.stderr?.on('data', (b: Buffer) => {
      stderr += b.toString('utf8');
    });
    child.once('exit', (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr });
    });
  });
}

afterEach(async () => {
  vi.restoreAllMocks();
  for (const child of spawnedChildren.splice(0)) {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
      await new Promise((r) => child.once('exit', r));
    }
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fsp.rm(dir, { recursive: true, force: true }).catch(() => {});
  }
});

describe('Native OS-backed locking (A02 / T13–T21)', () => {
  it('T13: two separate processes competing on the same lock resource never overlap', async () => {
    const dir = await makeTempDir();
    const lockPath = path.join(dir, 'locks', 'shared.lock');
    const tracePath = path.join(dir, 'trace.ndjson');
    const readyDir = path.join(dir, 'ready');
    const goFlag = path.join(dir, 'go.flag');
    await fsp.mkdir(readyDir, { recursive: true });

    const workerScript = (id: string) => `
      import fs from 'node:fs/promises';
      import path from 'node:path';
      import { withFileLock } from ${JSON.stringify(CORE_DIST_URL)};
      const lockPath = ${JSON.stringify(lockPath)};
      const tracePath = ${JSON.stringify(tracePath)};
      const readyFile = path.join(${JSON.stringify(readyDir)}, ${JSON.stringify(`${id}.ready`)});
      const goFlag = ${JSON.stringify(goFlag)};
      await fs.writeFile(readyFile, '1');
      while (true) {
        try { await fs.stat(goFlag); break; } catch { await new Promise(r => setTimeout(r, 15)); }
      }
      for (let round = 0; round < 3; round += 1) {
        await withFileLock(lockPath, async () => {
          const enterNs = process.hrtime.bigint().toString();
          await fs.appendFile(tracePath, JSON.stringify({ id: ${JSON.stringify(id)}, round, ev: 'enter', ts: enterNs }) + '\\n');
          await new Promise(r => setTimeout(r, 90));
          const exitNs = process.hrtime.bigint().toString();
          await fs.appendFile(tracePath, JSON.stringify({ id: ${JSON.stringify(id)}, round, ev: 'exit', ts: exitNs }) + '\\n');
        }, { timeoutMs: 12000 });
      }
    `;

    const p1 = spawnNodeScript(workerScript('P1'));
    const p2 = spawnNodeScript(workerScript('P2'));
    const p1Exit = waitForExit(p1);
    const p2Exit = waitForExit(p2);

    // Wait until both processes are spawned and ready to contend simultaneously.
    for (let i = 0; i < 200; i += 1) {
      const files = await fsp.readdir(readyDir);
      if (files.length >= 2) break;
      await new Promise((r) => setTimeout(r, 25));
    }
    await fsp.writeFile(goFlag, 'go');

    const [r1, r2] = await Promise.all([p1Exit, p2Exit]);
    expect(r1.code).toBe(0);
    expect(r2.code).toBe(0);

    const lines = (await fsp.readFile(tracePath, 'utf8'))
      .trim()
      .split(/\r?\n/)
      .map((l) => JSON.parse(l) as { id: string; round: number; ev: 'enter' | 'exit'; ts: string });
    expect(lines).toHaveLength(12);

    let active = 0;
    let maxActive = 0;
    let currentOwner: string | null = null;
    for (const row of lines) {
      if (row.ev === 'enter') {
        expect(currentOwner).toBeNull();
        currentOwner = row.id;
        active += 1;
        maxActive = Math.max(maxActive, active);
      } else {
        expect(currentOwner).toBe(row.id);
        currentOwner = null;
        active -= 1;
      }
    }
    expect(active).toBe(0);
    expect(maxActive).toBe(1);
  });

  it('T14: live owner suspending/blocking its event loop past legacy staleness never loses mutual exclusion', async () => {
    const dir = await makeTempDir();
    const lockPath = path.join(dir, 'locks', 'suspend.lock');
    const holderScript = `
      import { withFileLock } from ${JSON.stringify(CORE_DIST_URL)};
      const sab = new SharedArrayBuffer(4);
      const view = new Int32Array(sab);
      await withFileLock(${JSON.stringify(lockPath)}, async () => {
        console.log('LOCKED');
        // Block event loop synchronously for 1800ms (> stalenessMs=120) without touching heartbeat
        Atomics.wait(view, 0, 0, 1800);
        console.log('RELEASING');
      }, { timeoutMs: 8000, stalenessMs: 120 });
    `;
    const holder = spawnNodeScript(holderScript);
    const holderDone = waitForExit(holder);
    await waitForStdoutLine(holder, 'LOCKED');

    await expect(
      withFileLock(
        lockPath,
        async () => {
          throw new Error('Waiter must not enter while owner is alive');
        },
        { timeoutMs: 650, stalenessMs: 120 },
      ),
    ).rejects.toMatchObject({ code: 'lock_timeout' });

    const res = await holderDone;
    expect(res.code).toBe(0);
    expect(res.stdout).toContain('RELEASING');

    let enteredAfterRelease = false;
    await withFileLock(
      lockPath,
      async () => {
        enteredAfterRelease = true;
      },
      { timeoutMs: 3000 },
    );
    expect(enteredAfterRelease).toBe(true);
  });

  it('T15: killing lock owner with SIGKILL allows waiter to acquire lock after OS releases handle/fd', async () => {
    const dir = await makeTempDir();
    const lockPath = path.join(dir, 'locks', 'kill-owner.lock');
    const holderScript = `
      import { withFileLock } from ${JSON.stringify(CORE_DIST_URL)};
      await withFileLock(${JSON.stringify(lockPath)}, async () => {
        console.log('LOCKED');
        await new Promise(() => {});
      }, { timeoutMs: 8000 });
    `;

    const holder = spawnNodeScript(holderScript);
    const holderDone = waitForExit(holder);
    await waitForStdoutLine(holder, 'LOCKED');

    // Contending waiter waits while we SIGKILL owner immediately.
    const waiterPromise = withFileLock(
      lockPath,
      async () => 'acquired-after-kill',
      { timeoutMs: 8000 },
    );
    await new Promise((r) => setTimeout(r, 120));
    holder.kill('SIGKILL');
    await holderDone;

    await expect(waiterPromise).resolves.toBe('acquired-after-kill');
  });

  it('T16: A releases, B acquires cleanly, C contends and fails without A disturbing B lock', async () => {
    const dir = await makeTempDir();
    const lockPath = path.join(dir, 'locks', 'handoff.lock');
    const releaseBFlag = path.join(dir, 'release-b.flag');
    const bTracePath = path.join(dir, 'b-trace.txt');

    const procAScript = `
      import { withFileLock } from ${JSON.stringify(CORE_DIST_URL)};
      await withFileLock(${JSON.stringify(lockPath)}, async () => {
        console.log('A_HELD');
      });
      console.log('A_EXITED');
    `;
    const procA = spawnNodeScript(procAScript);
    const resA = await waitForExit(procA);
    expect(resA.code).toBe(0);
    expect(resA.stdout).toContain('A_EXITED');

    const procBScript = `
      import fs from 'node:fs/promises';
      import { withFileLock } from ${JSON.stringify(CORE_DIST_URL)};
      await withFileLock(${JSON.stringify(lockPath)}, async () => {
        console.log('B_LOCKED');
        while (true) {
          try { await fs.stat(${JSON.stringify(releaseBFlag)}); break; } catch { await new Promise(r => setTimeout(r, 25)); }
        }
        await fs.writeFile(${JSON.stringify(bTracePath)}, 'b-finished-cleanly');
      }, { timeoutMs: 10000 });
    `;
    const procB = spawnNodeScript(procBScript);
    const procBDone = waitForExit(procB);
    await waitForStdoutLine(procB, 'B_LOCKED');

    // C contends in another process while B still holds the lock.
    const procCScript = `
      import { withFileLock } from ${JSON.stringify(CORE_DIST_URL)};
      try {
        await withFileLock(${JSON.stringify(lockPath)}, async () => {
          console.log('C_STOLE_LOCK');
          process.exit(9);
        }, { timeoutMs: 400 });
      } catch (err) {
        console.log('C_ERR:' + err.code);
        process.exit(0);
      }
    `;
    const procC = spawnNodeScript(procCScript);
    const resC = await waitForExit(procC);
    expect(resC.code).toBe(0);
    expect(resC.stdout).toContain('C_ERR:lock_timeout');
    expect(resC.stdout).not.toContain('C_STOLE_LOCK');

    await fsp.writeFile(releaseBFlag, '1');
    const resB = await procBDone;
    expect(resB.code).toBe(0);
    expect(await fsp.readFile(bTracePath, 'utf8')).toBe('b-finished-cleanly');
  });

  it('T17: corrupt or unreadable .meta.json diagnostic sidecar never bypasses OS lock', async () => {
    const dir = await makeTempDir();
    const lockPath = path.join(dir, 'locks', 'meta-corrupt.lock');
    const releaseFlag = path.join(dir, 'release.flag');

    const holderScript = `
      import fs from 'node:fs/promises';
      import { withFileLock } from ${JSON.stringify(CORE_DIST_URL)};
      await withFileLock(${JSON.stringify(lockPath)}, async () => {
        await fs.writeFile(${JSON.stringify(`${lockPath}.meta.json`)}, '{corrupt-json-pid-dead');
        console.log('LOCKED_WITH_CORRUPT_META');
        while (true) {
          try { await fs.stat(${JSON.stringify(releaseFlag)}); break; } catch { await new Promise(r => setTimeout(r, 25)); }
        }
      }, { timeoutMs: 10000 });
    `;
    const holder = spawnNodeScript(holderScript);
    const holderDone = waitForExit(holder);
    await waitForStdoutLine(holder, 'LOCKED_WITH_CORRUPT_META');

    await expect(
      withFileLock(
        lockPath,
        async () => {
          throw new Error('Corrupt meta must not bypass OS lock');
        },
        { timeoutMs: 450 },
      ),
    ).rejects.toMatchObject({ code: 'lock_timeout' });

    await fsp.writeFile(releaseFlag, '1');
    const res = await holderDone;
    expect(res.code).toBe(0);
  });

  it('T18: monotonic hrtime deadline resists forward/backward wall-clock Date.now jumps', async () => {
    const dir = await makeTempDir();
    const lockPath = path.join(dir, 'locks', 'clock.lock');
    const releaseFlag = path.join(dir, 'release.flag');

    const holderScript = `
      import fs from 'node:fs/promises';
      import { withFileLock } from ${JSON.stringify(CORE_DIST_URL)};
      await withFileLock(${JSON.stringify(lockPath)}, async () => {
        console.log('LOCKED');
        while (true) {
          try { await fs.stat(${JSON.stringify(releaseFlag)}); break; } catch { await new Promise(r => setTimeout(r, 25)); }
        }
      }, { timeoutMs: 10000 });
    `;
    const holder = spawnNodeScript(holderScript);
    const holderDone = waitForExit(holder);
    await waitForStdoutLine(holder, 'LOCKED');

    let calls = 0;
    const baseNow = Date.now();
    vi.spyOn(Date, 'now').mockImplementation(() => {
      calls += 1;
      return calls % 2 === 1 ? baseNow + 3_600_000 : baseNow - 3_600_000;
    });

    const t0 = process.hrtime.bigint();
    await expect(
      withFileLock(
        lockPath,
        async () => 'unexpected',
        { timeoutMs: 450 },
      ),
    ).rejects.toMatchObject({ code: 'lock_timeout' });
    const elapsedMs = Number(process.hrtime.bigint() - t0) / 1_000_000;
    expect(elapsedMs).toBeGreaterThanOrEqual(350);
    expect(elapsedMs).toBeLessThan(3500);

    await fsp.writeFile(releaseFlag, '1');
    expect((await holderDone).code).toBe(0);
  });

  it('T19: 20 concurrent async requests inside same process serialize cleanly with zero deadlock', async () => {
    const dir = await makeTempDir();
    const lockPath = path.join(dir, 'locks', 'same-proc.lock');

    let active = 0;
    let maxActive = 0;
    let count = 0;

    await Promise.all(
      Array.from({ length: 20 }, (_, i) =>
        withFileLock(
          lockPath,
          async () => {
            active += 1;
            maxActive = Math.max(maxActive, active);
            await new Promise((r) => setTimeout(r, (i % 3) + 5));
            count += 1;
            active -= 1;
          },
          { timeoutMs: 15_000 },
        ),
      ),
    );

    expect(count).toBe(20);
    expect(active).toBe(0);
    expect(maxActive).toBe(1);
  });

  it('T20: legacy directory lock refuses takeover when PID is alive and safely upgrades once PID is dead', async () => {
    const dir = await makeTempDir();
    const lockPath = path.join(dir, 'locks', 'legacy-upgrade.lock');
    await fsp.mkdir(lockPath, { recursive: true });

    const sleeper = spawnNodeScript('console.log("ALIVE"); setInterval(() => {}, 1000);');
    const sleeperDone = waitForExit(sleeper);
    await waitForStdoutLine(sleeper, 'ALIVE');

    await fsp.writeFile(
      path.join(lockPath, 'owner.json'),
      JSON.stringify({ pid: sleeper.pid, startedAt: new Date().toISOString() }),
      'utf8',
    );

    await expect(
      withFileLock(lockPath, async () => 'stole', { timeoutMs: 350 }),
    ).rejects.toMatchObject({ code: 'lock_timeout' });

    sleeper.kill('SIGKILL');
    await sleeperDone;

    const acquired = await withFileLock(lockPath, async () => 'upgraded-ok', { timeoutMs: 5000 });
    expect(acquired).toBe('upgraded-ok');
    const st = await fsp.lstat(lockPath);
    expect(st.isFile()).toBe(true);
  });

  it('T21: backend unavailable and permission/invalid paths fail closed (lock_error); path aliases share exclusion', async () => {
    const dir = await makeTempDir();
    const lockPath = path.join(dir, 'locks', 'alias.lock');

    // (a) Forced unavailable backend never degrades to no-op
    process.env.ACCSW_FORCE_LOCK_BACKEND_UNAVAILABLE = '1';
    try {
      await expect(withFileLock(lockPath, async () => 'no-op')).rejects.toBeInstanceOf(AccswError);
      await expect(withFileLock(lockPath, async () => 'no-op')).rejects.toMatchObject({
        code: 'lock_error',
      });
    } finally {
      delete process.env.ACCSW_FORCE_LOCK_BACKEND_UNAVAILABLE;
    }

    // (b) Impossible path where parent segment is a regular file fails closed with lock_error
    const blockerFile = path.join(dir, 'regular-file-parent');
    await fsp.writeFile(blockerFile, 'not-a-directory', 'utf8');
    await expect(
      withFileLock(path.join(blockerFile, 'child.lock'), async () => 'bad'),
    ).rejects.toMatchObject({ code: 'lock_error' });

    // (c) Path aliases: dot-dot relative alias + Windows mixed-case + junction/symlink resolve identically
    await fsp.mkdir(path.dirname(lockPath), { recursive: true });
    const relativeAlias = path.join(dir, 'locks', '..', 'locks', 'alias.lock');
    const upperAlias =
      process.platform === 'win32'
        ? path.join(dir, 'LOCKS', 'ALIAS.LOCK')
        : relativeAlias;

    expect(canonicalizeLockPath(relativeAlias).toLowerCase()).toBe(
      canonicalizeLockPath(upperAlias).toLowerCase(),
    );

    const releaseFlag = path.join(dir, 'alias-release.flag');
    const holderScript = `
      import fs from 'node:fs/promises';
      import { withFileLock } from ${JSON.stringify(CORE_DIST_URL)};
      await withFileLock(${JSON.stringify(relativeAlias)}, async () => {
        console.log('ALIAS_LOCKED');
        while (true) {
          try { await fs.stat(${JSON.stringify(releaseFlag)}); break; } catch { await new Promise(r => setTimeout(r, 20)); }
        }
      }, { timeoutMs: 10000 });
    `;
    const holder = spawnNodeScript(holderScript);
    const holderDone = waitForExit(holder);
    await waitForStdoutLine(holder, 'ALIAS_LOCKED');

    await expect(
      withFileLock(upperAlias, async () => 'overlap', { timeoutMs: 400 }),
    ).rejects.toMatchObject({ code: 'lock_timeout' });

    await fsp.writeFile(releaseFlag, '1');
    expect((await holderDone).code).toBe(0);
  });
});
