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
