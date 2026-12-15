import { spawn } from 'node:child_process';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import {
  type AccountRecord,
  atomicWriteFile,
  ensurePrivateDir,
  getAccountSessionDir,
} from '@accsw/core';
import {
  type ClaudeSlotPayload,
  looksLikeClaudeApiKey,
  mergeSharedCredentialFields,
  readLiveClaudeCredentials,
} from './credentials.js';
import { getDefaultClaudeConfigHome, getDefaultClaudeGlobalConfigPath } from './paths.js';

export interface ClaudeSessionOptions {
  home: string;
  account: AccountRecord;
  payload: ClaudeSlotPayload;
  args: string[];
  shareHistory: boolean;
  strictIsolation?: boolean;
  osSecurity: import('@accsw/core').OsSecurityBackend;
  isDefaultActive: boolean;
  executable?: string;
}

export async function prepareClaudeSessionDir(opts: {
  home: string;
  account: AccountRecord;
  payload: ClaudeSlotPayload;
  shareHistory: boolean;
  liveCredentialsRaw: string | null;
  sourceHome?: string;
}): Promise<string> {
  const sessionDir = getAccountSessionDir(opts.home, 'claude', opts.account.id);
  await ensurePrivateDir(sessionDir);

  const mergedCreds = mergeSharedCredentialFields(
    opts.payload.credentialsRaw,
    opts.liveCredentialsRaw,
  );
  if (!looksLikeClaudeApiKey(mergedCreds)) {
    await atomicWriteFile(path.join(sessionDir, '.credentials.json'), `${mergedCreds}\n`, 0o600);
  }

  // Seed session .claude.json with oauthAccount + mirrored MCP servers from default profile
  const defaultGlobalRaw = await fsp
    .readFile(getDefaultClaudeGlobalConfigPath(), 'utf8')
    .catch(() => null);
  let defaultGlobal: Record<string, unknown> = {};
  if (defaultGlobalRaw) {
    try {
      defaultGlobal = JSON.parse(defaultGlobalRaw) as Record<string, unknown>;
    } catch {
      defaultGlobal = {};
    }
  }

  const sessionGlobalPath = path.join(sessionDir, '.claude.json');
  const existingSessionRaw = await fsp.readFile(sessionGlobalPath, 'utf8').catch(() => null);
  let sessionGlobal: Record<string, unknown> = {};
  if (existingSessionRaw) {
    try {
      sessionGlobal = JSON.parse(existingSessionRaw) as Record<string, unknown>;
    } catch {
      sessionGlobal = {};
    }
  }

  if (opts.payload.oauthAccount) {
    sessionGlobal.oauthAccount = opts.payload.oauthAccount;
  }
  if (opts.payload.primaryApiKey) {
    sessionGlobal.primaryApiKey = opts.payload.primaryApiKey;
  }
  if (defaultGlobal.mcpServers) {
    sessionGlobal.mcpServers = defaultGlobal.mcpServers;
  }

  await atomicWriteFile(sessionGlobalPath, `${JSON.stringify(sessionGlobal, null, 2)}\n`, 0o600);

  // Share conversations via directory junction (Windows) or symlink (POSIX)
  const sessionProjects = path.join(sessionDir, 'projects');
  if (opts.shareHistory) {
    const defaultProjects = path.join(opts.sourceHome ?? getDefaultClaudeConfigHome(), 'projects');
    if (fs.existsSync(defaultProjects) && !fs.existsSync(sessionProjects)) {
      const linkType = process.platform === 'win32' ? 'junction' : 'dir';
      await fsp.symlink(defaultProjects, sessionProjects, linkType).catch(() => {});
    }
  } else {
    const st = await fsp.lstat(sessionProjects).catch(() => null);
    if (st?.isSymbolicLink()) {
      await fsp.unlink(sessionProjects);
    }
    await ensurePrivateDir(sessionProjects);
  }

  await restoreDefaultInstructions(
    sessionDir,
    path.resolve(opts.sourceHome ?? getDefaultClaudeConfigHome()),
  );

  return sessionDir;
}

// Claude Code >= 2.1.347 no longer loads ~/.claude/CLAUDE.md and ~/.claude/rules when
// CLAUDE_CONFIG_DIR is set, so point the session dir back at them. Only missing entries
// are created; anything already there (even a dangling link) is left alone.
async function restoreDefaultInstructions(sessionDir: string, sourceHome: string): Promise<void> {
  const isMissing = (p: string) =>
    fsp.lstat(p).then(
      () => false,
      (err: NodeJS.ErrnoException) => err.code === 'ENOENT',
    );
  const contains = (parent: string, child: string) => {
    const rel = path.relative(parent, child);
    return rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
  };

  const sourceMemory = path.join(sourceHome, 'CLAUDE.md');
  const sessionMemory = path.join(sessionDir, 'CLAUDE.md');
  if (
    (await fsp.stat(sourceMemory).catch(() => null))?.isFile() &&
    (await isMissing(sessionMemory))
  ) {
    const target =
      sourceHome === path.resolve(getDefaultClaudeConfigHome())
        ? '~/.claude/CLAUDE.md'
        : sourceMemory.replaceAll('\\', '/');
    // 'wx' never overwrites and never writes through a link
    await fsp
      .writeFile(sessionMemory, `@${target}\n`, { flag: 'wx', mode: 0o600 })
      .catch(() => {});
  }

  const sourceRules = path.join(sourceHome, 'rules');
  const sessionRules = path.join(sessionDir, 'rules');
  if (
    (await fsp.stat(sourceRules).catch(() => null))?.isDirectory() &&
    (await isMissing(sessionRules))
  ) {
    const [realRules, realSession] = await Promise.all([
      fsp.realpath(sourceRules).catch(() => null),
      fsp.realpath(sessionDir).catch(() => null),
    ]);
    // A link that resolves into or above the session dir would loop back on itself
    if (
      realRules &&
      realSession &&
      !contains(realRules, realSession) &&
      !contains(realSession, realRules)
    ) {
      const linkType = process.platform === 'win32' ? 'junction' : 'dir';
      await fsp.symlink(sourceRules, sessionRules, linkType).catch(() => {});
    }
  }
}

export async function launchClaudeSession(opts: ClaudeSessionOptions): Promise<number> {
  const bin = opts.executable ?? 'claude';
  if (opts.isDefaultActive && !opts.strictIsolation) {
    return await spawnPassThrough(bin, opts.args, process.env);
  }

  const live = await readLiveClaudeCredentials(opts.osSecurity);
  const sessionDir = await prepareClaudeSessionDir({
    home: opts.home,
    account: opts.account,
    payload: opts.payload,
    shareHistory: opts.shareHistory,
    liveCredentialsRaw: live.raw,
  });

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    CLAUDE_CONFIG_DIR: sessionDir,
  };
  return await spawnPassThrough(bin, opts.args, env);
}

function spawnPassThrough(bin: string, args: string[], env: NodeJS.ProcessEnv): Promise<number> {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, { stdio: 'inherit', env });
    child.on('error', reject);
    child.on('close', (code) => resolve(code ?? 0));
  });
}
