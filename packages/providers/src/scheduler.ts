import path from 'node:path';
import {
  type AutoSwitchEvent,
  canonicalizeLockPath,
  ensurePrivateDir,
  getDefaultOsLockBackend,
  getLocksDir,
  type OsLockBackend,
  type OsLockHandle,
} from '@accsw/core';

const inProcessSchedulerOwners = new Set<string>();

export interface SharedSchedulerOptions {
  home: string;
  runTick: () => Promise<AutoSwitchEvent[]>;
  getIntervalMs?: () => Promise<number>;
  standbyRetryMs?: number;
  onEvents?: (events: AutoSwitchEvent[]) => void;
  onError?: (err: unknown) => void;
  onOwnershipChange?: (isOwner: boolean) => void;
  lockBackend?: OsLockBackend;
}

export class SharedAutoSwitchScheduler {
  public readonly lockPath: string;
  private readonly ownerKey: string;
  private readonly standbyRetryMs: number;
  private readonly backend: OsLockBackend;
  private running = false;
  private generation = 0;
  private tickTimer: NodeJS.Timeout | null = null;
  private standbyTimer: NodeJS.Timeout | null = null;
  private activeTick: Promise<void> | null = null;
  private acquireInFlight: Promise<void> | null = null;
  private pendingImmediate = false;
  private ownerHandle: OsLockHandle | null = null;

  constructor(private readonly opts: SharedSchedulerOptions) {
    this.lockPath = path.join(getLocksDir(opts.home), 'autoswitch-scheduler.lock');
    const canonical = canonicalizeLockPath(this.lockPath);
    this.ownerKey = process.platform === 'win32' ? canonical.toLowerCase() : canonical;
    this.standbyRetryMs = Math.max(50, opts.standbyRetryMs ?? 5_000);
    this.backend = opts.lockBackend ?? getDefaultOsLockBackend();
  }

  public isRunning(): boolean {
    return this.running;
  }

  public isOwner(): boolean {
    return this.ownerHandle !== null;
  }

  public start(triggerImmediate = true): void {
    this.generation += 1;
    this.clearTimers();
    this.running = true;
    const gen = this.generation;
    void this.tryBecomeOwnerAndRun(gen, triggerImmediate);
  }

  public triggerReschedule(): void {
    if (!this.running) return;
    if (this.activeTick) {
      this.pendingImmediate = true;
      return;
    }
    this.clearTimers();
    void this.tryBecomeOwnerAndRun(this.generation, true);
  }

  public async stop(): Promise<void> {
    const stopGen = ++this.generation;
    this.running = false;
    this.pendingImmediate = false;
    this.clearTimers();

    if (this.activeTick) {
      await this.activeTick.catch(() => {});
    }
    if (this.acquireInFlight) {
      await this.acquireInFlight.catch(() => {});
    }
    // Only release ownership if a subsequent start() did not supersede this stop().
    if (!this.running && this.generation === stopGen) {
      await this.releaseOwnership();
    }
  }

  private clearTimers(): void {
    if (this.tickTimer) {
      clearTimeout(this.tickTimer);
      this.tickTimer = null;
    }
    if (this.standbyTimer) {
      clearTimeout(this.standbyTimer);
      this.standbyTimer = null;
    }
  }

  private async releaseOwnership(): Promise<void> {
    const handle = this.ownerHandle;
    if (!handle) return;
    this.ownerHandle = null;
    inProcessSchedulerOwners.delete(this.ownerKey);
    this.opts.onOwnershipChange?.(false);
    await handle.release().catch(() => {});
  }

  private async tryBecomeOwnerAndRun(gen: number, runNow: boolean): Promise<void> {
    while (this.acquireInFlight) {
      await this.acquireInFlight.catch(() => {});
      if (!this.running || gen !== this.generation) return;
    }
    if (!this.running || gen !== this.generation) return;

    if (!this.ownerHandle) {
      if (inProcessSchedulerOwners.has(this.ownerKey)) {
        this.scheduleStandbyRetry(gen);
        return;
      }

      let acquired = false;
      const attempt = (async () => {
        try {
          await ensurePrivateDir(path.dirname(this.lockPath));
          const res = await this.backend.acquireNonBlocking(this.lockPath);
          if (gen !== this.generation || !this.running) {
            if (res !== 'busy') {
              await res.release().catch(() => {});
            }
            return;
          }
          if (res === 'busy') {
            this.scheduleStandbyRetry(gen);
            return;
          }
          this.ownerHandle = res;
          inProcessSchedulerOwners.add(this.ownerKey);
          this.opts.onOwnershipChange?.(true);
          acquired = true;
        } catch (err) {
          this.opts.onError?.(err);
          this.scheduleStandbyRetry(gen);
        }
      })();
      this.acquireInFlight = attempt;
      try {
        await attempt;
      } finally {
        if (this.acquireInFlight === attempt) {
          this.acquireInFlight = null;
        }
      }
      if (!acquired || !this.running || gen !== this.generation) return;
    }

    if (runNow) {
      this.launchSingleFlightTick(gen);
    } else {
      this.scheduleNextTick(gen);
    }
  }

  private scheduleStandbyRetry(gen: number): void {
    if (!this.running || gen !== this.generation || this.standbyTimer) return;
    this.standbyTimer = setTimeout(() => {
      this.standbyTimer = null;
      if (!this.running || gen !== this.generation) return;
      void this.tryBecomeOwnerAndRun(gen, true);
    }, this.standbyRetryMs);
    this.standbyTimer.unref?.();
  }

  private scheduleNextTick(gen: number): void {
    if (!this.running || gen !== this.generation || !this.ownerHandle) return;
    const getDelay = this.opts.getIntervalMs ?? (async () => 60_000);
    void getDelay()
      .catch(() => 60_000)
      .then((delayMs) => {
        if (!this.running || gen !== this.generation || !this.ownerHandle) return;
        if (this.tickTimer) {
          clearTimeout(this.tickTimer);
          this.tickTimer = null;
        }
        const safeDelayMs = Math.max(50, delayMs);
        this.tickTimer = setTimeout(() => {
          this.tickTimer = null;
          if (!this.running || gen !== this.generation || !this.ownerHandle) return;
          this.launchSingleFlightTick(gen);
        }, safeDelayMs);
        this.tickTimer.unref?.();
      });
  }

  private launchSingleFlightTick(gen: number): void {
    if (!this.running || gen !== this.generation || !this.ownerHandle) return;
    if (this.activeTick) {
      this.pendingImmediate = true;
      return;
    }

    this.activeTick = (async () => {
      try {
        const events = await this.opts.runTick();
        if (!this.running || gen !== this.generation) return;
        if (events.length > 0) {
          this.opts.onEvents?.(events);
        }
      } catch (err) {
        this.opts.onError?.(err);
      } finally {
        this.activeTick = null;
        if (!this.running) {
          this.pendingImmediate = false;
        } else if (this.pendingImmediate) {
          this.pendingImmediate = false;
          this.launchSingleFlightTick(this.generation);
        } else if (gen === this.generation && this.ownerHandle) {
          this.scheduleNextTick(gen);
        }
      }
    })();
  }
}
