import path from 'node:path';
import { getAccswHome, withFileLock } from '@accsw/core';
import { getClaudeConfigHome, getClaudeGlobalConfigPath } from './paths.js';

const CREDENTIALS_STALENESS_MS = 60_000;
const CONFIG_STALENESS_MS = 10_000;
const DEFAULT_TIMEOUT_MS = 9_000;

export function getClaudeOAuthRefreshLockDir(): string {
  return path.join(getClaudeConfigHome(), '.oauth_refresh.lock');
}

export function getClaudeLegacyCredentialsLockDir(): string {
  const home = getClaudeConfigHome();
  return path.join(path.dirname(home), `${path.basename(home)}.lock`);
}

export function getClaudeConfigLockDir(): string {
  const cfg = getClaudeGlobalConfigPath();
  return path.join(path.dirname(cfg), `${path.basename(cfg)}.lock`);
}

/**
 * Strict lock order matching realiti4/claude-swap:
 * 1. accsw-claude.lock
 * 2. <config_home>/.oauth_refresh.lock (stale 60s)
 * 3. <config_home>.lock (stale 60s)
 * 4. ~/.claude.json.lock (stale 10s, when includeConfigLock=true)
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
      withFileLock(
        getClaudeOAuthRefreshLockDir(),
        async () =>
          withFileLock(
            getClaudeLegacyCredentialsLockDir(),
            async () => {
              if (opts?.includeConfigLock === false) {
                return fn();
              }
              return withFileLock(getClaudeConfigLockDir(), fn, {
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
