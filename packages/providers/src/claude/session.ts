import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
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

  const sourceHome = path.resolve(opts.sourceHome ?? getDefaultClaudeConfigHome());
  await restoreDefaultInstructions(sessionDir, sourceHome);
  await shareDefaultConfiguration(sessionDir, sourceHome);

  return sessionDir;
}

const DIR_LINK = process.platform === 'win32' ? 'junction' : 'dir';

const isMissing = (p: string) =>
  fsp.lstat(p).then(
    () => false,
    (err: NodeJS.ErrnoException) => err.code === 'ENOENT',
  );

const contains = (parent: string, child: string) => {
  const rel = path.relative(parent, child);
  return rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
};

// Claude Code >= 2.1.347 no longer loads ~/.claude/CLAUDE.md and ~/.claude/rules when
// CLAUDE_CONFIG_DIR is set, so point the session dir back at them. Only missing entries
// are created; anything already there (even a dangling link) is left alone.
async function restoreDefaultInstructions(sessionDir: string, sourceHome: string): Promise<void> {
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
      await fsp.symlink(sourceRules, sessionRules, DIR_LINK).catch(() => {});
    }
  }
}

const SHARED_CONFIG_FILES = ['settings.json', 'keybindings.json'];
const SHARED_CONFIG_DIRS = ['skills', 'agents', 'commands', 'output-styles', 'plugins'];

// Claude Code reads all user configuration from CLAUDE_CONFIG_DIR, so a session dir that lacks
// these entries runs without the user's settings (hooks, env, enabled plugins), skills, subagents
// and commands. Share them from the default profile:
// - a file is a copy that follows the default one. A stamp beside it (`.<name>.accsw-shared`, the
//   hash of what was copied) marks the copy as managed: it is refreshed while it is unchanged or
//   the default file is newer, so edit settings in the default profile. A file without a stamp is
//   the user's own and is never replaced;
// - a directory is linked whole when the session dir has none. Claude Code creates `skills` and
//   `plugins` itself for synced content: an existing `skills` gets one link per default entry it
//   lacks, and an existing `plugins` without a plugin index is set aside and linked whole, because
//   an index copied beside a shared plugin cache would drift from it.
// Nothing else that already exists is replaced. Auto memory (projects/<project>/memory) is not
// linked: Claude Code refuses to write notes through a link that leaves the session dir.
async function shareDefaultConfiguration(sessionDir: string, sourceHome: string): Promise<void> {
  const [realSource, realSession] = await Promise.all([
    fsp.realpath(sourceHome).catch(() => null),
    fsp.realpath(sessionDir).catch(() => null),
  ]);
  if (!realSource || !realSession) return;
  if (contains(realSource, realSession) || contains(realSession, realSource)) return;

  for (const name of SHARED_CONFIG_FILES) {
    await mirrorFile(path.join(sourceHome, name), path.join(sessionDir, name)).catch(() => {});
  }

  for (const name of SHARED_CONFIG_DIRS) {
    const source = path.join(sourceHome, name);
    const target = path.join(sessionDir, name);
    const realDir = await fsp.realpath(source).catch(() => null);
    if (!realDir || !(await fsp.stat(source).catch(() => null))?.isDirectory()) continue;
    // A link that resolves into or above the session dir would loop back on itself
    if (contains(realDir, realSession) || contains(realSession, realDir)) continue;

    const existing = await fsp.lstat(target).catch(() => null);
    if (!existing) {
      await fsp.symlink(source, target, DIR_LINK).catch(() => {});
    } else if (existing.isDirectory() && name !== 'plugins') {
      await linkMissingEntries(source, target);
    } else if (
      existing.isDirectory() &&
      (await isMissing(path.join(target, 'installed_plugins.json')))
    ) {
      const aside = `${target}.before-shared-${Date.now()}`;
      if (await fsp.rename(target, aside).then(() => true, () => false)) {
        await fsp
          .symlink(source, target, DIR_LINK)
          .catch(() => fsp.rename(aside, target).catch(() => {}));
      }
    }
  }
}

const sha256 = (data: Uint8Array) => crypto.createHash('sha256').update(data).digest('hex');

async function mirrorFile(source: string, target: string): Promise<void> {
  const from = await fsp.stat(source).catch(() => null);
  if (!from?.isFile()) return;
  const data = await fsp.readFile(source);
  const stamp = path.join(path.dirname(target), `.${path.basename(target)}.accsw-shared`);
  const to = await fsp.lstat(target).catch(() => null);
  if (to) {
    if (!to.isFile()) return;
    const [current, copied] = await Promise.all([
      fsp.readFile(target),
      fsp.readFile(stamp, 'utf8').catch(() => null),
    ]);
    if (copied === null || current.equals(data)) return;
    if (copied.trim() !== sha256(current) && to.mtimeMs >= from.mtimeMs) return;
  }
  await atomicWriteFile(target, data, 0o600);
  await atomicWriteFile(stamp, `${sha256(data)}\n`, 0o600);
}

async function linkMissingEntries(source: string, target: string): Promise<void> {
  const entries = await fsp.readdir(source, { withFileTypes: true }).catch(() => []);
  for (const entry of entries) {
    if (entry.name.startsWith('.')) continue;
    const from = path.join(source, entry.name);
    const to = path.join(target, entry.name);
    const kind = await fsp.stat(from).catch(() => null);
    if (kind?.isDirectory()) {
      if (await isMissing(to)) await fsp.symlink(from, to, DIR_LINK).catch(() => {});
    } else if (kind?.isFile() && (await isMissing(to))) {
      await fsp.copyFile(from, to).catch(() => {});
    }
  }

  // Drop a link into the default directory once its entry is gone
  const names = new Set(entries.map((entry) => entry.name));
  for (const entry of await fsp.readdir(target, { withFileTypes: true }).catch(() => [])) {
    if (!entry.isSymbolicLink() || names.has(entry.name)) continue;
    const link = path.join(target, entry.name);
    const linked = await fsp.readlink(link).catch(() => null);
    if (linked && path.relative(source, path.dirname(path.resolve(target, linked))) === '') {
      await fsp.unlink(link).catch(() => {});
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
