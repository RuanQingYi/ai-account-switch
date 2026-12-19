import path from 'node:path';
import { getAccswHome, withDirectoryLock, withFileLock } from '@accsw/core';
import { getClaudeConfigHome, getClaudeGlobalConfigPath } from './paths.js';

const CREDENTIALS_STALENESS_MS = 60_000;
const CONFIG_STALENESS_MS = 10_000;
const DEFAULT_TIMEOUT_MS = 9_000;

export function getClaudeOAuthRefreshLockDir(configHome = getClaudeConfigHome()): string {
  return path.join(configHome, '.oauth_refresh.lock');
}

export function getClaudeLegacyCredentialsLockDir(configHome = getClaudeConfigHome()): string {
  return path.join(path.dirname(configHome), `${path.basename(configHome)}.lock`);
}

/** Takes the locks Claude Code holds while it refreshes the login stored in `configDir`. */
export async function withClaudeConfigDirLocks<T>(configDir: string, fn: () => Promise<T>): Promise<T> {
  const lockOpts = {
    timeoutMs: DEFAULT_TIMEOUT_MS,
    stalenessMs: CREDENTIALS_STALENESS_MS,
    touchIntervalMs: 3000,
  };
  return withDirectoryLock(
    getClaudeOAuthRefreshLockDir(configDir),
    () => withDirectoryLock(getClaudeLegacyCredentialsLockDir(configDir), fn, lockOpts),
    lockOpts,
  );
}

export function getClaudeConfigLockDir(): string {
  const cfg = getClaudeGlobalConfigPath();
  return path.join(path.dirname(cfg), `${path.basename(cfg)}.lock`);
}

/**
 * Strict lock order matching claude-swap:
 * 1. locks/claude-switch.lock (OS-backed kernel lock)
 * 2. <config_home>/.oauth_refresh.lock (directory lock for official Claude CLI proper-lockfile compat, stale 60s)
 * 3. <config_home>.lock (directory lock for official Claude CLI proper-lockfile compat, stale 60s)
 * 4. ~/.claude.json.lock (directory lock, stale 10s, when includeConfigLock=true)
 */
export async function withClaudeLocks<T>(
  fn: () => Promise<T>,
  opts?: { includeConfigLock?: boolean; home?: string; timeoutMs?: number },
): Promise<T> {
  const timeoutMs = opts?.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const accswLock = path.join(opts?.home ?? getAccswHome(), 'locks', 'claude-switch.lock');

  return withFileLock(
    accswLock,
    async () =>
      withDirectoryLock(
        getClaudeOAuthRefreshLockDir(),
        async () =>
          withDirectoryLock(
            getClaudeLegacyCredentialsLockDir(),
            async () => {
              if (opts?.includeConfigLock === false) {
                return fn();
              }
              return withDirectoryLock(getClaudeConfigLockDir(), fn, {
                timeoutMs,
                stalenessMs: CONFIG_STALENESS_MS,
                touchIntervalMs: 3000,
              });
            },
            { timeoutMs, stalenessMs: CREDENTIALS_STALENESS_MS, touchIntervalMs: 3000 },
          ),
        { timeoutMs, stalenessMs: CREDENTIALS_STALENESS_MS, touchIntervalMs: 3000 },
      ),
    { timeoutMs, stalenessMs: CREDENTIALS_STALENESS_MS, touchIntervalMs: 3000 },
  );
}
