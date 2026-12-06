import { AsyncLocalStorage } from 'node:async_hooks';
import crypto from 'node:crypto';
import path from 'node:path';
import {
  AccswError,
  type FileLockOptions,
  getLocksDir,
  withFileLock,
} from '@accsw/core';

/**
 * Lock hierarchy across accsw to guarantee zero deadlocks:
 *   L1: Global mutation coordinator (`locks/mutation-coordinator.lock`)
 *   L2: Provider switch/CLI interop locks (e.g., `claude-switch.lock`, fixed order if multi-provider)
 *   L3: Storage store locks (`registry.json.lock`, `vault` master key lock, `backups/.lock-*`, `usage-cache.json.lock`, `autoswitch-state.json.lock`)
 *
 * Invariant: Never acquire L1 while holding L2 or L3.
 */
export interface MutationGuard {
  readonly home: string;
  readonly ownerId: string;
  readonly allowedPresetTxId?: string;
  assertActive(): void;
  withPresetTx(txId: string): MutationGuard;
}

class ActiveMutationGuard implements MutationGuard {
  private active = true;

  constructor(
    public readonly home: string,
    public readonly ownerId: string,
    public readonly allowedPresetTxId?: string,
    private readonly rootRef?: ActiveMutationGuard,
  ) {}

  public isActive(): boolean {
    return this.rootRef ? this.rootRef.isActive() : this.active;
  }

  public assertActive(): void {
    if (!this.isActive()) {
      throw new AccswError(
        'state_conflict',
        `Mutation guard ${this.ownerId} is no longer active; refusing out-of-lock mutation.`,
      );
    }
  }

  public withPresetTx(txId: string): MutationGuard {
    this.assertActive();
    return new ActiveMutationGuard(
      this.home,
      this.ownerId,
      txId,
      this.rootRef ?? this,
    );
  }

  public deactivate(): void {
    this.active = false;
  }
}

export class MutationCoordinator {
  public readonly lockPath: string;
  private readonly als = new AsyncLocalStorage<ActiveMutationGuard>();

  constructor(private readonly home: string) {
    this.lockPath = path.join(getLocksDir(this.home), 'mutation-coordinator.lock');
  }

  public async runExclusive<T>(
    fn: (guard: MutationGuard) => Promise<T>,
    opts?: FileLockOptions,
  ): Promise<T> {
    const active = this.als.getStore();
    if (active && active.isActive()) {
      return await fn(active);
    }
    return await withFileLock(
      this.lockPath,
      async () => {
        const ownerId = crypto.randomUUID();
        const guard = new ActiveMutationGuard(this.home, ownerId);
        try {
          return await this.als.run(guard, () => fn(guard));
        } finally {
          guard.deactivate();
        }
      },
      opts,
    );
  }
}
