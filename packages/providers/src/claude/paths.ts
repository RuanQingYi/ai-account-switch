import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function getClaudeConfigHome(): string {
  const env = process.env.CLAUDE_CONFIG_DIR?.trim();
  if (env) return path.resolve(env);
  return path.join(os.homedir(), '.claude');
}

export function getDefaultClaudeConfigHome(): string {
  return path.join(os.homedir(), '.claude');
}

function pickGlobalConfig(legacy: string, globalCfg: string): string {
  try {
    const st = fs.statSync(legacy);
    if (st.isFile() && (st.size > 0 || ((st.mode & 0o222) !== 0 && !fs.existsSync(globalCfg)))) {
      return legacy;
    }
  } catch {
    // ignore missing legacy config
  }
  return globalCfg;
}

export function getClaudeGlobalConfigPath(): string {
  const env = process.env.CLAUDE_CONFIG_DIR?.trim();
  const base = env ? path.resolve(env) : os.homedir();
  return pickGlobalConfig(
    path.join(getClaudeConfigHome(), '.config.json'),
    path.join(base, '.claude.json'),
  );
}

export function getDefaultClaudeGlobalConfigPath(): string {
  return pickGlobalConfig(
    path.join(getDefaultClaudeConfigHome(), '.config.json'),
    path.join(os.homedir(), '.claude.json'),
  );
}

/**
 * Claude Code keeps two state files for the default profile, on the same credentials: `~/.claude.json`, and
 * `~/.claude/.claude.json` once a shell sets CLAUDE_CONFIG_DIR to the default folder (Codex shells do).
 * Given one of them, return the other when it exists.
 */
export function getSiblingClaudeGlobalConfigPath(cfgPath: string): string | null {
  const norm = (p: string) =>
    process.platform === 'win32' ? path.resolve(p).toLowerCase() : path.resolve(p);
  const pair: [string, string] = [
    path.join(os.homedir(), '.claude.json'),
    path.join(getDefaultClaudeConfigHome(), '.claude.json'),
  ];
  const index = pair.findIndex((p) => norm(p) === norm(cfgPath));
  if (index < 0) return null;
  const sibling = pair[index === 0 ? 1 : 0];
  return fs.existsSync(sibling) ? sibling : null;
}

export function getClaudeCredentialsPath(): string {
  const secureEnv = process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR;
  if (secureEnv !== undefined) {
    const base = secureEnv.trim() ? path.resolve(secureEnv.trim()) : getDefaultClaudeConfigHome();
    return path.join(base, '.credentials.json');
  }
  return path.join(getClaudeConfigHome(), '.credentials.json');
}

export function getClaudeOAuthKeychainService(): string {
  const secureEnv = process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR;
  const configDir = process.env.CLAUDE_CONFIG_DIR?.trim();
  const suffixSource =
    secureEnv !== undefined ? (secureEnv.trim() || '') : configDir || '';
  if (!suffixSource) return 'Claude Code-credentials';
  const suffix = crypto.createHash('sha256').update(suffixSource).digest('hex').slice(0, 8);
  return `Claude Code-credentials-${suffix}`;
}
