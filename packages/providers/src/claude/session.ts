import { spawn } from 'node:child_process';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import {
  type AccountRecord,
  atomicWriteFile,
  ensurePrivateDir,
  getAccountSessionDir,
  withFileLock,
} from '@accsw/core';
import {
  type ClaudeOAuthAccountSection,
  type ClaudeSlotPayload,
  extractClaudeOAuthData,
  isFresherClaudeLogin,
  looksLikeClaudeApiKey,
  mergeSharedCredentialFields,
  readClaudeGlobalConfig,
  readLiveClaudeCredentials,
  withClaudeOAuthFrom,
} from './credentials.js';
import { withClaudeConfigDirLocks } from './locks.js';
import { getDefaultClaudeConfigHome, getDefaultClaudeGlobalConfigPath } from './paths.js';
import {
  DIR_LINK,
  contains,
  isLinkableDir,
  isMissing,
  linkInPlaceOf,
  linkMissingEntries,
  mirrorFile,
  sha256,
} from '../shared-config.js';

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
  /** Receives a login the session folder holds that is newer than the vault copy. */
  adoptSessionLogin?: (sessionCredentialsRaw: string) => Promise<void>;
}

/**
 * The session folder's own login when it is newer than `vaultCredentialsRaw` and belongs to `account`. Claude Code
 * refreshes inside the folder and refresh tokens are single-use, so that login is then the only copy that still works.
 */
export async function readFresherSessionLogin(
  sessionDir: string,
  account: AccountRecord,
  vaultCredentialsRaw: string,
): Promise<string | null> {
  const sessionRaw = await fsp
    .readFile(path.join(sessionDir, '.credentials.json'), 'utf8')
    .catch(() => null);
  if (!sessionRaw || !isFresherClaudeLogin(sessionRaw, vaultCredentialsRaw)) return null;
  const expected = expectedAccountUuid(account, vaultCredentialsRaw);
  // Adopt only a login that names this account: a /login inside the folder can put another account there
  return expected && (await readSessionAccountUuid(sessionDir, sessionRaw)) === expected
    ? sessionRaw
    : null;
}

/** Brings an existing session folder up to the login in `credentialsRaw` when the folder holds an older one. */
export async function pushClaudeLoginToSession(
  sessionDir: string,
  account: AccountRecord,
  credentialsRaw: string,
): Promise<boolean> {
  const file = path.join(sessionDir, '.credentials.json');
  const current = await fsp.readFile(file, 'utf8').catch(() => null);
  if (current === null || !isFresherClaudeLogin(credentialsRaw, current)) return false;
  const expected = expectedAccountUuid(account, credentialsRaw);
  return withClaudeConfigDirLocks(sessionDir, async () => {
    const latest = await fsp.readFile(file, 'utf8').catch(() => null);
    if (latest === null || !isFresherClaudeLogin(credentialsRaw, latest)) return false;
    const holder = await readSessionAccountUuid(sessionDir, latest);
    if (expected && holder && holder !== expected) return false; // another account logged in there
    await atomicWriteFile(file, `${withClaudeOAuthFrom(latest, credentialsRaw)}\n`, 0o600);
    return true;
  });
}

function expectedAccountUuid(account: AccountRecord, credentialsRaw: string): string | undefined {
  return account.externalIds.accountUuid ?? extractClaudeOAuthData(credentialsRaw)?.accountUuid;
}

/** The account a session folder's login names: its own `accountUuid`, else the folder's `.claude.json`. */
async function readSessionAccountUuid(
  sessionDir: string,
  sessionRaw: string,
): Promise<string | undefined> {
  const fromLogin = extractClaudeOAuthData(sessionRaw)?.accountUuid;
  if (fromLogin) return fromLogin;
  const sessionCfg = await readClaudeGlobalConfig(path.join(sessionDir, '.claude.json'));
  return (sessionCfg?.oauthAccount as ClaudeOAuthAccountSection | undefined)?.accountUuid;
}

export async function prepareClaudeSessionDir(opts: {
  home: string;
  account: AccountRecord;
  payload: ClaudeSlotPayload;
  shareHistory: boolean;
  liveCredentialsRaw: string | null;
  sourceHome?: string;
  adoptSessionLogin?: (sessionCredentialsRaw: string) => Promise<void>;
}): Promise<string> {
  const sessionDir = getAccountSessionDir(opts.home, 'claude', opts.account.id);
  await ensurePrivateDir(sessionDir);

  if (!looksLikeClaudeApiKey(opts.payload.credentialsRaw)) {
    const seedCredentials = async (): Promise<string | null> => {
      // A login the folder refreshed after the last launch must survive: seeding the vault copy over it strands it
      const sessionLogin = await readFresherSessionLogin(
        sessionDir,
        opts.account,
        opts.payload.credentialsRaw,
      );
      const login = sessionLogin
        ? withClaudeOAuthFrom(opts.payload.credentialsRaw, sessionLogin)
        : opts.payload.credentialsRaw;
      const mergedCreds = mergeSharedCredentialFields(login, opts.liveCredentialsRaw);
      await atomicWriteFile(path.join(sessionDir, '.credentials.json'), `${mergedCreds}\n`, 0o600);
      return sessionLogin;
    };
    const sessionLogin = await withClaudeConfigDirLocks(sessionDir, seedCredentials)
      // The lock only narrows a race with a refresh in progress; it must never block the launch
      .catch(() => seedCredentials());
    if (sessionLogin) await opts.adoptSessionLogin?.(sessionLogin).catch(() => {});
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
  await syncClaudeProjectMemory(sessionDir, sourceHome).catch(() => {});

  return sessionDir;
}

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
// linked: Claude Code refuses to write notes through a link that leaves the session dir. It is
// synchronised instead, see syncClaudeProjectMemory.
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
    if (!(await isLinkableDir(source, realSession))) continue;

    const existing = await fsp.lstat(target).catch(() => null);
    if (!existing) {
      await fsp.symlink(source, target, DIR_LINK).catch(() => {});
    } else if (existing.isDirectory() && name !== 'plugins') {
      await linkMissingEntries(source, target);
    } else if (
      existing.isDirectory() &&
      (await isMissing(path.join(target, 'installed_plugins.json')))
    ) {
      await linkInPlaceOf(source, target);
    }
  }
}

const MEMORY_STATE = '.accsw-memory-sync.json';
const MEMORY_TRASH = '.accsw-memory-trash';
const MEMORY_INDEX = 'MEMORY.md';

interface MemorySyncState {
  /** `<project>/<note>` -> hash of the note at the last sync */
  notes: Record<string, string>;
  /** `<project>` -> text of its MEMORY.md at the last sync */
  indexes: Record<string, string>;
}

const listOrNull = (dir: string) =>
  fsp.readdir(dir, { withFileTypes: true }).catch((err: NodeJS.ErrnoException) => {
    if (err.code === 'ENOENT') return null;
    throw err;
  });

const readOrNull = (file: string) =>
  fsp.readFile(file).catch((err: NodeJS.ErrnoException) => {
    if (err.code === 'ENOENT') return null;
    throw err;
  });

// MEMORY.md is the index every home appends a line to: keep the lines of both sides, except a line
// that was there at the last sync and that one side has since removed.
function mergeMemoryIndex(base: string, ours: string, theirs: string): string {
  const lines = (text: string) => {
    const body = text.replace(/\r\n/g, '\n').replace(/\n+$/, '');
    return body ? body.split('\n') : [];
  };
  const was = new Set(lines(base));
  const a = new Set(lines(ours));
  const b = new Set(lines(theirs));
  const removed = (line: string) => line !== '' && was.has(line) && !(a.has(line) && b.has(line));
  const merged = [...lines(ours), ...lines(theirs).filter((line) => !a.has(line))];
  return `${merged.filter((line) => !removed(line)).join('\n')}\n`;
}

// Moves a note into `trash`; the time in its name keeps earlier versions of the same note.
async function trashNote(file: string, trash: string): Promise<void> {
  await fsp.mkdir(trash, { recursive: true });
  await fsp.rename(file, path.join(trash, `${Date.now()}-${path.basename(file)}`));
}

// Makes one side's copy of a note match the outcome.
async function settleNote(
  file: string,
  current: Buffer | null,
  keep: Buffer | null,
  trash: string,
): Promise<void> {
  if (keep) {
    if (!current?.equals(keep)) await atomicWriteFile(file, keep, 0o600);
  } else if (current) {
    await trashNote(file, trash);
  }
}

/**
 * Auto memory (projects/<project>/memory) cannot be linked (see above), so the session dir and the
 * default profile exchange notes each time a session starts and ends. The hash of every note at
 * the last sync tells which side changed it: the change, a deletion included, goes to the other
 * side. A note changed on both sides keeps its newer text; MEMORY.md gets a line merge. Nothing is
 * erased: a note that is deleted, or that loses to a newer edit, is moved to `.accsw-memory-trash`
 * on the side that had it.
 * Only the projects this session dir has opened are synchronised, plus the one for `cwd`.
 */
export async function syncClaudeProjectMemory(
  sessionDir: string,
  sourceHome: string,
  cwd: string = process.cwd(),
): Promise<void> {
  const mainProjects = path.join(sourceHome, 'projects');
  const ownProjects = path.join(sessionDir, 'projects');
  const [realMain, realOwn] = await Promise.all([
    fsp.realpath(mainProjects).catch(() => null),
    fsp.realpath(ownProjects).catch(() => null),
  ]);
  // Shared history links the two project folders: one memory, nothing to synchronise
  if (!realMain || !realOwn || realMain === realOwn) return;

  // Every session dir exchanges notes with the same default profile: one at a time
  await withFileLock(path.join(path.dirname(sessionDir), '.memory-sync.lock'), () =>
    exchangeProjectMemory(sessionDir, sourceHome, cwd),
  );
}

async function exchangeProjectMemory(
  sessionDir: string,
  sourceHome: string,
  cwd: string,
): Promise<void> {
  const mainProjects = path.join(sourceHome, 'projects');
  const ownProjects = path.join(sessionDir, 'projects');
  const projects = new Set(
    ((await listOrNull(ownProjects)) ?? []).filter((e) => e.isDirectory()).map((e) => e.name),
  );
  // A project this session dir has not opened yet has no folder here. Claude Code names it after
  // the working directory, or after the repository root above it.
  const known = new Set([...projects].map((name) => name.toLowerCase()));
  for (let dir = path.resolve(cwd); ; dir = path.dirname(dir)) {
    const name = dir.replace(/[^a-zA-Z0-9]/g, '-');
    if (
      !known.has(name.toLowerCase()) &&
      !(await isMissing(path.join(mainProjects, name, 'memory')))
    ) {
      projects.add(name);
    }
    if (dir === path.dirname(dir)) break;
  }

  const statePath = path.join(sessionDir, MEMORY_STATE);
  const last: MemorySyncState = { notes: {}, indexes: {} };
  try {
    const saved = JSON.parse(await fsp.readFile(statePath, 'utf8')) as Partial<MemorySyncState>;
    if (saved?.notes && typeof saved.notes === 'object') last.notes = saved.notes;
    if (saved?.indexes && typeof saved.indexes === 'object') last.indexes = saved.indexes;
  } catch {
    // no usable earlier sync: every note is new to the other side
  }
  const next: MemorySyncState = { notes: {}, indexes: {} };

  for (const project of projects) {
    const mainDir = path.join(mainProjects, project, 'memory');
    const ownDir = path.join(ownProjects, project, 'memory');
    const [mainList, ownList] = await Promise.all([listOrNull(mainDir), listOrNull(ownDir)]);
    if (!mainList && !ownList) continue;
    const [realMainDir, realOwnDir] = await Promise.all([
      fsp.realpath(mainDir).catch(() => null),
      fsp.realpath(ownDir).catch(() => null),
    ]);
    if (realMainDir && realMainDir === realOwnDir) continue;
    const mainTrash = path.join(sourceHome, MEMORY_TRASH, project);
    const ownTrash = path.join(sessionDir, MEMORY_TRASH, project);

    const names = new Set(
      [...(mainList ?? []), ...(ownList ?? [])]
        .filter((e) => e.isFile() && !e.name.startsWith('.'))
        .map((e) => e.name),
    );
    for (const name of names) {
      const key = `${project}/${name}`;
      try {
        const mainFile = path.join(mainDir, name);
        const ownFile = path.join(ownDir, name);
        const [mainText, ownText] = await Promise.all([readOrNull(mainFile), readOrNull(ownFile)]);
        const mainHash = mainText ? sha256(mainText) : null;
        const ownHash = ownText ? sha256(ownText) : null;
        // A missing folder says nothing about its notes: only a note gone from a folder that is
        // still there counts as deleted.
        const was = mainList && ownList ? (last.notes[key] ?? null) : null;

        let keep: Buffer | null;
        if (mainHash === ownHash || ownHash === was) keep = mainText;
        else if (mainHash === was) keep = ownText;
        else if (!mainText || !ownText) keep = mainText ?? ownText; // edited here, deleted there
        else if (name === MEMORY_INDEX) {
          keep = Buffer.from(
            mergeMemoryIndex(last.indexes[project] ?? '', mainText.toString(), ownText.toString()),
          );
        } else {
          // shortcut: a note edited on both sides keeps the newer text and the older one goes to the trash, merge them if notes get lost that way
          const [mainStat, ownStat] = await Promise.all([fsp.stat(mainFile), fsp.stat(ownFile)]);
          const ownWins = ownStat.mtimeMs > mainStat.mtimeMs;
          keep = ownWins ? ownText : mainText;
          await trashNote(ownWins ? mainFile : ownFile, ownWins ? mainTrash : ownTrash);
        }

        await settleNote(mainFile, mainText, keep, mainTrash);
        await settleNote(ownFile, ownText, keep, ownTrash);
        if (keep) {
          next.notes[key] = sha256(keep);
          if (name === MEMORY_INDEX) next.indexes[project] = keep.toString();
        }
      } catch {
        // A note that cannot be read or written waits for the next sync, with what was known of it
        const hash = last.notes[key];
        if (hash) next.notes[key] = hash;
        const index = last.indexes[project];
        if (name === MEMORY_INDEX && index !== undefined) next.indexes[project] = index;
      }
    }
  }
  await atomicWriteFile(statePath, `${JSON.stringify(next)}\n`, 0o600);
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
    adoptSessionLogin: opts.adoptSessionLogin,
  });

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    CLAUDE_CONFIG_DIR: sessionDir,
  };
  try {
    return await spawnPassThrough(bin, opts.args, env);
  } finally {
    // A login the session refreshed while it ran is the only working copy: hand it to the vault now
    if (opts.adoptSessionLogin && !looksLikeClaudeApiKey(opts.payload.credentialsRaw)) {
      const refreshed = await readFresherSessionLogin(
        sessionDir,
        opts.account,
        opts.payload.credentialsRaw,
      ).catch(() => null);
      if (refreshed) await opts.adoptSessionLogin(refreshed).catch(() => {});
    }
    // Notes written during the session reach the default profile without waiting for a next launch
    await syncClaudeProjectMemory(sessionDir, path.resolve(getDefaultClaudeConfigHome())).catch(
      () => {},
    );
  }
}

function spawnPassThrough(bin: string, args: string[], env: NodeJS.ProcessEnv): Promise<number> {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, { stdio: 'inherit', env });
    child.on('error', reject);
    child.on('close', (code) => resolve(code ?? 0));
  });
}
