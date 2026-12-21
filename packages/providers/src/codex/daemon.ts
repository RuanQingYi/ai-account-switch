import crypto from 'node:crypto';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  AccswError,
  type SwitchImpact,
  atomicWriteFile,
  ensurePrivateDir,
  getAccountSessionDir,
  getLocksDir,
  withFileLock,
} from '@accsw/core';
import { hasDirectCodexWorkspaceLogin, parseCodexAuthJson } from './auth.js';
import {
  DIR_LINK,
  contains,
  isLinkableDir,
  linkInPlaceOf,
  linkMissingEntries,
  mirrorFile,
} from '../shared-config.js';

const execFileAsync = promisify(execFile);

export type DaemonOutcome =
  | 'not_running'
  | 'reloaded'
  | 'deferred'
  | 'restarted'
  | 'restart_required'
  | 'reload_failed';

export function getCodexControlSocketPath(codexHome: string): string {
  return path.join(codexHome, 'app-server-control', 'app-server-control.sock');
}

export async function resolveCodexExecutable(codexHome: string): Promise<string | null> {
  const binName = process.platform === 'win32' ? 'codext.exe' : 'codext';
  const fallbackName = process.platform === 'win32' ? 'codex.exe' : 'codex';

  const managedCandidates = [
    path.join(codexHome, 'accounts', 'codext-cli', `codex-${platformCacheName()}-package`, 'bin', binName),
    path.join(codexHome, 'packages', 'app-server-daemon', 'current', 'bin', fallbackName),
  ];
  for (const c of managedCandidates) {
    if (fs.existsSync(c)) return c;
  }

  const pathEnv = process.env.PATH ?? '';
  const sep = process.platform === 'win32' ? ';' : ':';
  for (const name of [binName, fallbackName]) {
    for (const dir of pathEnv.split(sep)) {
      if (!dir) continue;
      const full = path.join(dir, name);
      if (fs.existsSync(full)) return full;
    }
  }
  return null;
}

function platformCacheName(): string {
  if (process.platform === 'win32') return 'windows';
  if (process.platform === 'darwin') return 'macos';
  return 'linux';
}

function looksReloadUnsupported(stderr: string): boolean {
  return (
    stderr.includes('does not implement account/reload') ||
    stderr.includes('unrecognized subcommand') ||
    stderr.includes("wasn't recognized") ||
    stderr.includes("wasn't expected")
  );
}

export async function coordinateCodexDaemon(opts: {
  codexHome: string;
  restartDaemon?: boolean;
  executableOverride?: string;
}): Promise<{ outcome: DaemonOutcome; impact: SwitchImpact; warning?: string }> {
  const sock = getCodexControlSocketPath(opts.codexHome);
  if (!fs.existsSync(sock)) {
    return { outcome: 'not_running', impact: 'restart_cli' };
  }

  const exe = opts.executableOverride ?? (await resolveCodexExecutable(opts.codexHome));
  if (!exe) {
    return {
      outcome: 'restart_required',
      impact: 'restart_cli',
      warning: 'Codex daemon socket exists, but codex/codext binary was not found on PATH.',
    };
  }

  const env = { ...process.env, CODEX_HOME: opts.codexHome };
  try {
    const { stdout } = await execFileAsync(exe, ['app-server', 'daemon', 'reload-auth'], {
      env,
      timeout: 10_000,
    });
    if (stdout.includes('skipped the auth reload')) {
      return { outcome: 'deferred', impact: 'hot' };
    }
    return { outcome: 'reloaded', impact: 'hot' };
  } catch (err: unknown) {
    const stderr = String((err as { stderr?: string })?.stderr ?? '');
    if (!looksReloadUnsupported(stderr)) {
      return {
        outcome: 'reload_failed',
        impact: 'restart_cli',
        warning: `Codex daemon reload-auth failed: ${stderr.trim() || 'unknown error'}`,
      };
    }
  }

  if (opts.restartDaemon === false) {
    return {
      outcome: 'restart_required',
      impact: 'restart_cli',
      warning: 'Running Codex daemon does not support codext account/reload; restart it to apply.',
    };
  }

  try {
    await execFileAsync(exe, ['app-server', 'daemon', 'restart'], { env, timeout: 30_000 });
    return { outcome: 'restarted', impact: 'hot' };
  } catch {
    return {
      outcome: 'restart_required',
      impact: 'restart_cli',
      warning: 'Failed to restart Codex daemon; restart Codex manually (or use codext for hot-reload).',
    };
  }
}

export interface CodexSessionManifestV1 {
  schemaVersion: 1;
  provider: 'codex';
  accountId: string;
  recordKey?: string;
  chatgptUserId?: string;
  chatgptAccountId?: string;
  lastSyncedFingerprint: string;
  lastSyncedAccessExpMs?: number;
  updatedAt: string;
}

export interface ReconcileCodexSessionResult {
  sessionHome: string;
  action: 'seeded' | 'unchanged' | 'adopted_session' | 'synced_vault' | 'active_kept';
  activeFingerprint: string;
}

export interface CodexSessionAdoptRequest {
  sessionAuthRaw: string;
  sessionFingerprint: string;
  expectedVaultFingerprint: string;
  sessionHome: string;
  sessionExpMs?: number;
  expectedRecordKey?: string;
  expectedUserId?: string;
  expectedAccountId?: string;
  registerOwnerPid?: number;
}

export type SessionAuthReadResult =
  | { status: 'missing' }
  | { status: 'present'; raw: string }
  | { status: 'error'; code?: string; message: string; cause: unknown };

export async function readCodexSessionAuthFile(
  sessionAuthPath: string,
): Promise<SessionAuthReadResult> {
  try {
    const raw = await fs.promises.readFile(sessionAuthPath, 'utf8');
    return { status: 'present', raw };
  } catch (err) {
    const e = err as NodeJS.ErrnoException;
    if (e?.code === 'ENOENT') {
      return { status: 'missing' };
    }
    return {
      status: 'error',
      code: e?.code,
      message: e?.message ?? String(err),
      cause: err,
    };
  }
}

function sha256Hex(raw: string): string {
  return crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err: unknown) {
    return (err as NodeJS.ErrnoException)?.code === 'EPERM';
  }
}

export function getCodexSessionManifestPath(sessionHome: string): string {
  return path.join(sessionHome, 'session-manifest.json');
}

export async function readCodexSessionManifest(
  sessionHome: string,
): Promise<CodexSessionManifestV1 | null> {
  let raw: string;
  try {
    raw = await fs.promises.readFile(getCodexSessionManifestPath(sessionHome), 'utf8');
  } catch (err) {
    const e = err as NodeJS.ErrnoException;
    if (e?.code === 'ENOENT') return null;
    throw new AccswError(
      'credential_error',
      `Failed to read Codex session manifest (${e?.code ?? 'IO_ERROR'}) during readCodexSessionManifest: ${e?.message ?? String(err)}`,
      { cause: err },
    );
  }
  if (!raw.trim()) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<CodexSessionManifestV1>;
    if (
      parsed?.schemaVersion === 1 &&
      parsed.provider === 'codex' &&
      typeof parsed.accountId === 'string' &&
      typeof parsed.lastSyncedFingerprint === 'string'
    ) {
      return parsed as CodexSessionManifestV1;
    }
  } catch {
    // Ignore corrupt manifest JSON
  }
  return null;
}

export async function writeCodexSessionManifest(
  sessionHome: string,
  manifest: CodexSessionManifestV1,
): Promise<void> {
  await atomicWriteFile(
    getCodexSessionManifestPath(sessionHome),
    `${JSON.stringify(manifest, null, 2)}\n`,
    0o600,
  );
}

function codexFreshnessTimestamps(rawAuth: string): { expMs: number; refreshMs: number } {
  try {
    const parsed = parseCodexAuthJson(rawAuth);
    const expMs = parsed.accessTokenExpiresAt ? Date.parse(parsed.accessTokenExpiresAt) : 0;
    const refreshMs = parsed.lastRefresh ? Date.parse(parsed.lastRefresh) : 0;
    return {
      expMs: Number.isFinite(expMs) ? expMs : 0,
      refreshMs: Number.isFinite(refreshMs) ? refreshMs : 0,
    };
  } catch {
    return { expMs: 0, refreshMs: 0 };
  }
}

export function isCodexAuthStrictlyNewer(candidateRaw: string, baselineRaw: string): boolean {
  if (!candidateRaw || !baselineRaw || candidateRaw === baselineRaw) return false;
  const cand = codexFreshnessTimestamps(candidateRaw);
  const base = codexFreshnessTimestamps(baselineRaw);
  if (cand.expMs > 0 && base.expMs > 0 && cand.expMs !== base.expMs) {
    return cand.expMs > base.expMs;
  }
  if (cand.refreshMs > 0 && base.refreshMs > 0 && cand.refreshMs !== base.refreshMs) {
    return cand.refreshMs > base.refreshMs;
  }
  return false;
}

async function readLiveSessionPids(activePath: string): Promise<number[]> {
  const raw = await fs.promises.readFile(activePath, 'utf8').catch(() => null);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as { pids?: unknown };
    if (!Array.isArray(parsed?.pids)) return [];
    return parsed.pids.filter(
      (p): p is number => typeof p === 'number' && Number.isInteger(p) && p > 0 && isPidAlive(p),
    );
  } catch {
    return [];
  }
}

async function registerSessionPid(activePath: string, pid: number): Promise<void> {
  const pids = await readLiveSessionPids(activePath);
  if (!pids.includes(pid)) pids.push(pid);
  await atomicWriteFile(activePath, `${JSON.stringify({ pids }, null, 2)}\n`, 0o600);
}

async function unregisterSessionPid(activePath: string, pid: number): Promise<void> {
  const pids = (await readLiveSessionPids(activePath)).filter((p) => p !== pid);
  if (pids.length === 0) {
    await fs.promises.unlink(activePath).catch(() => {});
  } else {
    await atomicWriteFile(activePath, `${JSON.stringify({ pids }, null, 2)}\n`, 0o600);
  }
}

export async function registerCodexSessionPidInDir(
  sessionHome: string,
  pid: number,
): Promise<void> {
  await registerSessionPid(path.join(sessionHome, 'session-active.json'), pid);
}

export function getCodexSessionLockPath(home: string, accountId: string): string {
  const key = crypto.createHash('sha256').update(accountId, 'utf8').digest('hex').slice(0, 16);
  return path.join(getLocksDir(home), `session-codex-${key}.lock`);
}

export async function reconcileCodexSessionBeforeLaunch(opts: {
  home: string;
  accountId: string;
  authRaw: string;
  expectedRecordKey?: string;
  expectedUserId?: string;
  expectedAccountId?: string;
  resolveConflict?: 'session' | 'vault';
  adoptSessionToVault?: (req: CodexSessionAdoptRequest) => Promise<void>;
  registerOwnerPid?: number;
}): Promise<ReconcileCodexSessionResult> {
  const sessionHome = getAccountSessionDir(opts.home, 'codex', opts.accountId);
  const lockPath = getCodexSessionLockPath(opts.home, opts.accountId);

  const lockOutcome = await withFileLock<
    | { kind: 'done'; result: ReconcileCodexSessionResult }
    | { kind: 'pending_adopt'; request: CodexSessionAdoptRequest }
  >(lockPath, async () => {
    await ensurePrivateDir(sessionHome);
    const sessionAuthPath = path.join(sessionHome, 'auth.json');
    const activePath = path.join(sessionHome, 'session-active.json');

    // Read strictly BEFORE seed or --prefer-session/--prefer-vault so I/O failures never trigger overwrite.
    const authRead = await readCodexSessionAuthFile(sessionAuthPath);
    if (authRead.status === 'error') {
      throw new AccswError(
        'credential_error',
        `Failed to read isolated Codex session auth.json (${authRead.code ?? 'IO_ERROR'}) during reconcileCodexSessionBeforeLaunch: ${authRead.message}`,
        { cause: authRead.cause },
      );
    }

    const manifest = await readCodexSessionManifest(sessionHome);

    const vaultParsed = parseCodexAuthJson(opts.authRaw);
    const vaultFp = sha256Hex(opts.authRaw);
    const baseExpMs = vaultParsed.accessTokenExpiresAt
      ? Date.parse(vaultParsed.accessTokenExpiresAt)
      : undefined;

    const saveManifest = async (fp: string, expMs?: number) => {
      await writeCodexSessionManifest(sessionHome, {
        schemaVersion: 1,
        provider: 'codex',
        accountId: opts.accountId,
        recordKey: opts.expectedRecordKey ?? vaultParsed.recordKey,
        chatgptUserId: opts.expectedUserId ?? vaultParsed.chatgptUserId,
        chatgptAccountId: opts.expectedAccountId ?? vaultParsed.chatgptAccountId,
        lastSyncedFingerprint: fp,
        ...(expMs !== undefined && Number.isFinite(expMs) ? { lastSyncedAccessExpMs: expMs } : {}),
        updatedAt: new Date().toISOString(),
      });
    };

    const finishWithPid = async (
      action: ReconcileCodexSessionResult['action'],
      activeFingerprint: string,
    ): Promise<{ kind: 'done'; result: ReconcileCodexSessionResult }> => {
      if (opts.registerOwnerPid !== undefined) {
        await registerSessionPid(activePath, opts.registerOwnerPid);
      }
      return { kind: 'done', result: { sessionHome, action, activeFingerprint } };
    };

    if (authRead.status === 'missing') {
      await atomicWriteFile(sessionAuthPath, opts.authRaw, 0o600);
      await saveManifest(vaultFp, baseExpMs);
      return await finishWithPid('seeded', vaultFp);
    }

    const sessionAuthRaw = authRead.raw;
    if (sessionAuthRaw.trim().length === 0) {
      throw new AccswError(
        'state_conflict',
        `Isolated Codex session auth.json for ${opts.accountId} is empty (0 bytes); kept both session and vault copies untouched.`,
      );
    }

    let sessionParsed: ReturnType<typeof parseCodexAuthJson>;
    try {
      sessionParsed = parseCodexAuthJson(sessionAuthRaw);
    } catch (err) {
      throw new AccswError(
        'state_conflict',
        `Isolated Codex session auth.json for ${opts.accountId} is invalid/corrupt; kept both session and vault copies untouched.`,
        { cause: err },
      );
    }

    // Strict identity match against expected recordKey / user+workspace
    const targetRecordKey = opts.expectedRecordKey ?? vaultParsed.recordKey;
    const targetUserId = opts.expectedUserId ?? vaultParsed.chatgptUserId;
    const targetWorkspaceId = opts.expectedAccountId ?? vaultParsed.chatgptAccountId;
    const identityMatches =
      sessionParsed.authMode === vaultParsed.authMode &&
      (sessionParsed.authMode === 'apikey' ||
        (Boolean(targetRecordKey) && sessionParsed.recordKey === targetRecordKey) ||
        (Boolean(targetUserId) &&
          Boolean(targetWorkspaceId) &&
          sessionParsed.chatgptUserId === targetUserId &&
          sessionParsed.chatgptAccountId === targetWorkspaceId));

    if (!identityMatches) {
      throw new AccswError(
        'state_conflict',
        `Isolated Codex session auth identity (${sessionParsed.recordKey ?? sessionParsed.email ?? 'unknown'}) does not match account ${opts.accountId} (${targetRecordKey ?? 'unknown'}); retained both copies.`,
      );
    }

    const sessionFp = sha256Hex(sessionAuthRaw);
    const sessionExpMs = sessionParsed.accessTokenExpiresAt
      ? Date.parse(sessionParsed.accessTokenExpiresAt)
      : undefined;

    if (sessionFp === vaultFp) {
      if (!manifest || manifest.lastSyncedFingerprint !== vaultFp) {
        await saveManifest(vaultFp, baseExpMs);
      }
      return await finishWithPid('unchanged', sessionFp);
    }

    const activePids = await readLiveSessionPids(activePath);
    const otherActiveRunning = activePids.some((p) => p !== opts.registerOwnerPid);

    const requestAdopt = (): { kind: 'pending_adopt'; request: CodexSessionAdoptRequest } => ({
      kind: 'pending_adopt',
      request: {
        sessionAuthRaw,
        sessionFingerprint: sessionFp,
        expectedVaultFingerprint: vaultFp,
        sessionHome,
        sessionExpMs,
        expectedRecordKey: targetRecordKey,
        expectedUserId: targetUserId,
        expectedAccountId: targetWorkspaceId,
        registerOwnerPid: opts.registerOwnerPid,
      },
    });

    const syncVaultToSession = async () => {
      if (otherActiveRunning) {
        return await finishWithPid('active_kept', sessionFp);
      }
      await atomicWriteFile(sessionAuthPath, opts.authRaw, 0o600);
      await saveManifest(vaultFp, baseExpMs);
      return await finishWithPid('synced_vault', vaultFp);
    };

    // A previous personal session may have a longer expiry than a new workspace sign-in.
    if (hasDirectCodexWorkspaceLogin(vaultParsed) && !hasDirectCodexWorkspaceLogin(sessionParsed)) {
      return await syncVaultToSession();
    }
    if (opts.resolveConflict === 'session') {
      return requestAdopt();
    }
    if (opts.resolveConflict === 'vault') {
      return await syncVaultToSession();
    }

    const baseFp = manifest?.lastSyncedFingerprint;
    const vaultChanged = baseFp
      ? vaultFp !== baseFp
      : isCodexAuthStrictlyNewer(opts.authRaw, sessionAuthRaw);
    const sessionChanged = baseFp
      ? sessionFp !== baseFp
      : isCodexAuthStrictlyNewer(sessionAuthRaw, opts.authRaw);

    if (sessionChanged && !vaultChanged && !isCodexAuthStrictlyNewer(opts.authRaw, sessionAuthRaw)) {
      return requestAdopt();
    }

    if (vaultChanged && !sessionChanged && !isCodexAuthStrictlyNewer(sessionAuthRaw, opts.authRaw)) {
      return await syncVaultToSession();
    }

    throw new AccswError(
      'state_conflict',
      `Codex isolated session auth and vault credential have diverged for ${opts.accountId}; kept both copies untouched.`,
      {
        hint: 'Re-run with --prefer-session to adopt the session token into vault, or --prefer-vault to overwrite idle session.',
      },
    );
  });

  if (lockOutcome.kind === 'done') {
    return lockOutcome.result;
  }

  const req = lockOutcome.request;
  // Release L2 before invoking adoptSessionToVault so the coordinator callback acquires L1 -> L2 cleanly.
  if (opts.adoptSessionToVault) {
    await opts.adoptSessionToVault(req);
  } else {
    await withFileLock(lockPath, async () => {
      await writeCodexSessionManifest(sessionHome, {
        schemaVersion: 1,
        provider: 'codex',
        accountId: opts.accountId,
        ...(req.expectedRecordKey ? { recordKey: req.expectedRecordKey } : {}),
        ...(req.expectedUserId ? { chatgptUserId: req.expectedUserId } : {}),
        ...(req.expectedAccountId ? { chatgptAccountId: req.expectedAccountId } : {}),
        lastSyncedFingerprint: req.sessionFingerprint,
        ...(req.sessionExpMs !== undefined && Number.isFinite(req.sessionExpMs)
          ? { lastSyncedAccessExpMs: req.sessionExpMs }
          : {}),
        updatedAt: new Date().toISOString(),
      });
      if (req.registerOwnerPid !== undefined) {
        await registerCodexSessionPidInDir(sessionHome, req.registerOwnerPid);
      }
    });
  }

  return {
    sessionHome,
    action: 'adopted_session',
    activeFingerprint: req.sessionFingerprint,
  };
}

/**
 * Codex provisions its Windows sandbox once per machine and records it in the default home.
 * Without the same records, a session home cannot run commands or write files in a sandboxed mode.
 */
export async function syncCodexSandboxState(codexHomeDefault: string, sessionHome: string): Promise<void> {
  const copy = async (file: string, keepExisting = false) => {
    const source = await fs.promises.readFile(path.join(codexHomeDefault, file)).catch(() => null);
    if (!source) return;
    const target = path.join(sessionHome, file);
    const current = await fs.promises.readFile(target).catch(() => null);
    if (current && (keepExisting || current.equals(source))) return;
    await atomicWriteFile(target, source);
  };
  await Promise.all([
    copy(path.join('.sandbox', 'setup_marker.json')),
    copy(path.join('.sandbox-secrets', 'sandbox_users.json')),
    // Codex adds each workspace's sandbox identity here on first use, so only seed it.
    copy('cap_sid', true),
  ]);
}

/**
 * Codex records the approval of a hooks.json hook under that file's path
 * (`[hooks.state.'<path>:<event>:<group>:<handler>']`), so approvals given for one file do not
 * count for a copy of it. Rewrites those keys from one hooks.json path to another.
 */
export function moveCodexHookApprovals(toml: string, from: string, to: string): string {
  // A quote in the new path would end the TOML key early
  if (/['"]/.test(to)) return toml;
  const escaped = (p: string) => p.replaceAll('\\', '\\\\');
  return toml
    .split('\n')
    .map((line) =>
      line.trimStart().startsWith('[hooks.state.')
        ? line.replaceAll(escaped(from), escaped(to)).replaceAll(from, to)
        : line,
    )
    .join('\n');
}

// A project table as Codex writes it: the header, then the trust level
const PROJECT_TRUST =
  /^(\[projects\.(?:'([^'\r\n]+)'|"((?:[^"\\\r\n]|\\.)+)")\])[ \t]*\r?\n[ \t]*trust_level[ \t]*=[ \t]*"(trusted|untrusted)"/gm;
const PROJECT_HEADER = /^\[projects\.(?:'([^'\r\n]+)'|"((?:[^"\\\r\n]|\\.)+)")\]/gm;

/**
 * Codex records a trusted folder in the config.toml of the home it runs in. Adds to `toml` the
 * folders it does not name: every one `own` (this session home's config) records, and the ones
 * another session home trusts. An entry `toml` already has wins, so `trust_level = "untrusted"`
 * in the default home revokes a folder everywhere.
 */
export function keepCodexProjectTrust(toml: string, own: string, others: string[]): string {
  // A second table for one folder would make the file invalid, so leave other notations alone
  if (/^\s*(\[projects\]|projects\s*=)/m.test(toml)) return toml;
  const folder = (literal?: string, basic?: string) =>
    (literal ?? (basic ?? '').replace(/\\(.)/g, '$1')).toLowerCase();
  const known = new Set([...toml.matchAll(PROJECT_HEADER)].map((m) => folder(m[1], m[2])));
  const eol = toml.includes('\r\n') ? '\r\n' : '\n';
  const sources = [{ text: own, anyLevel: true }, ...others.map((text) => ({ text, anyLevel: false }))];
  let added = '';
  for (const { text, anyLevel } of sources) {
    for (const match of text.matchAll(PROJECT_TRUST)) {
      const name = folder(match[2], match[3]);
      if (known.has(name) || (!anyLevel && match[4] !== 'trusted')) continue;
      known.add(name);
      added += `${eol}${match[1]}${eol}trust_level = "${match[4]}"${eol}`;
    }
  }
  return added ? toml.replace(/(\r?\n)*$/, eol) + added : toml;
}

/**
 * Codex reads its user configuration from CODEX_HOME, so a session home needs the default one's:
 * - config.toml, hooks.json and AGENTS.md always follow the default files, so change settings in
 *   the default home. A file accsw did not put there is set aside once, not overwritten. The copy
 *   of config.toml carries the default home's hooks.json approvals over to the session's copy of
 *   that file; Codex still compares each hook with the hash that was approved. It also keeps
 *   the folders Codex recorded as trusted in this session home or in a sibling one.
 * - skills are linked one by one (Codex keeps its own `.system` skills in every home); rules,
 *   plugin data and each configured marketplace's plugin cache are linked whole. A private cache
 *   of such a marketplace is set aside: it holds another download of the plugins config.toml
 *   enables, whose hooks do not match the approved hashes.
 */
export async function shareCodexDefaultConfiguration(
  codexHomeDefault: string,
  sessionHome: string,
): Promise<void> {
  const [realDefault, realSession] = await Promise.all([
    fs.promises.realpath(codexHomeDefault).catch(() => null),
    fs.promises.realpath(sessionHome).catch(() => null),
  ]);
  if (!realDefault || !realSession) return;
  if (contains(realDefault, realSession) || contains(realSession, realDefault)) return;

  const hooksFile = (home: string) => path.join(home, 'hooks.json');
  const follow = (name: string, transform?: (text: string) => string) =>
    mirrorFile(path.join(codexHomeDefault, name), path.join(sessionHome, name), {
      authoritative: true,
      transform,
    }).catch(() => {});
  const read = (file: string) => fs.promises.readFile(file, 'utf8').catch(() => '');
  const own = await read(path.join(sessionHome, 'config.toml'));
  const siblings = path.dirname(sessionHome);
  const others = await Promise.all(
    (await fs.promises.readdir(siblings).catch(() => [] as string[]))
      .map((name) => path.join(siblings, name))
      // only the homes accsw gives this configuration to
      .filter(
        (home) =>
          path.resolve(home) !== path.resolve(sessionHome) &&
          fs.existsSync(path.join(home, '.config.toml.accsw-shared')),
      )
      .map((home) => read(path.join(home, 'config.toml'))),
  );
  // shortcut: anything else Codex writes to a session config.toml (/model, a notice it marks as seen) lasts until the next launch, merge those tables in if that gets in the way
  await follow('config.toml', (toml) =>
    keepCodexProjectTrust(
      moveCodexHookApprovals(toml, hooksFile(codexHomeDefault), hooksFile(sessionHome)),
      own,
      others,
    ),
  );
  await follow('hooks.json');
  await follow('AGENTS.md');

  const skills = path.join(codexHomeDefault, 'skills');
  if (await isLinkableDir(skills, realSession)) {
    const target = path.join(sessionHome, 'skills');
    await fs.promises.mkdir(target, { recursive: true }).catch(() => {});
    await linkMissingEntries(skills, target);
  }

  // Codex also keeps the plugins an account gets from OpenAI's servers in plugins/cache, so only
  // the caches of the marketplaces config.toml names are shared, one link each.
  const toml = await fs.promises
    .readFile(path.join(codexHomeDefault, 'config.toml'), 'utf8')
    .catch(() => '');
  const caches = [...toml.matchAll(/^\s*\[marketplaces\.(?:"([^"]+)"|'([^']+)'|([\w-]+))\]/gm)]
    .map((match) => match[1] ?? match[2] ?? match[3] ?? '')
    .filter((name) => /^[\w@-][\w.@-]*$/.test(name))
    .map((name) => path.join('plugins', 'cache', name));
  for (const rel of ['rules', path.join('plugins', 'data'), ...caches]) {
    const source = path.join(codexHomeDefault, rel);
    const target = path.join(sessionHome, rel);
    if (!(await isLinkableDir(source, realSession))) continue;
    // Never reach through a link into another home
    const parent = await fs.promises.realpath(path.dirname(target)).catch(() => null);
    if (parent && !contains(realSession, parent)) continue;
    const existing = await fs.promises.lstat(target).catch(() => null);
    if (!existing) {
      await fs.promises.mkdir(path.dirname(target), { recursive: true }).catch(() => {});
      await fs.promises.symlink(source, target, DIR_LINK).catch(() => {});
    } else if (existing.isDirectory() && caches.includes(rel)) {
      await linkInPlaceOf(source, target, path.join(sessionHome, 'plugins'));
    }
  }
}

export async function launchCodexSession(opts: {
  home: string;
  accountId: string;
  authRaw: string;
  args: string[];
  codexHomeDefault: string;
  executable?: string;
  expectedRecordKey?: string;
  expectedUserId?: string;
  expectedAccountId?: string;
  resolveConflict?: 'session' | 'vault';
  adoptSessionToVault?: (req: CodexSessionAdoptRequest) => Promise<void>;
}): Promise<number> {
  const reconciled = await reconcileCodexSessionBeforeLaunch({
    home: opts.home,
    accountId: opts.accountId,
    authRaw: opts.authRaw,
    expectedRecordKey: opts.expectedRecordKey,
    expectedUserId: opts.expectedUserId,
    expectedAccountId: opts.expectedAccountId,
    resolveConflict: opts.resolveConflict,
    adoptSessionToVault: opts.adoptSessionToVault,
    registerOwnerPid: process.pid,
  });
  const sessionHome = reconciled.sessionHome;
  const lockPath = getCodexSessionLockPath(opts.home, opts.accountId);
  const activePath = path.join(sessionHome, 'session-active.json');

  await shareCodexDefaultConfiguration(opts.codexHomeDefault, sessionHome).catch(() => {});
  await syncCodexSandboxState(opts.codexHomeDefault, sessionHome).catch(() => {});

  const exe = opts.executable ?? (await resolveCodexExecutable(opts.codexHomeDefault)) ?? 'codex';
  try {
    return await new Promise<number>((resolve, reject) => {
      const child = spawn(exe, opts.args, {
        stdio: 'inherit',
        env: { ...process.env, CODEX_HOME: sessionHome },
      });
      child.on('error', reject);
      child.on('close', (code) => resolve(code ?? 0));
    });
  } finally {
    await withFileLock(lockPath, async () => {
      await unregisterSessionPid(activePath, process.pid);
    }).catch(() => {});
  }
}

export function detectCodexAppBinary(overridePath?: string): string | null {
  const candidates: string[] = [];
  if (overridePath?.trim()) candidates.push(path.resolve(overridePath.trim()));
  if (process.env.CODEX_APP_PATH?.trim()) {
    candidates.push(path.resolve(process.env.CODEX_APP_PATH.trim()));
  }

  if (process.platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA ?? path.join(os.homedir(), 'AppData', 'Local');
    const programFiles = process.env.ProgramFiles ?? 'C:\\Program Files';
    candidates.push(
      path.join(localAppData, 'Programs', 'Codex', 'Codex.exe'),
      path.join(localAppData, 'Codex', 'Codex.exe'),
      path.join(programFiles, 'Codex', 'Codex.exe'),
    );
  } else if (process.platform === 'darwin') {
    candidates.push(
      '/Applications/Codex.app',
      path.join(os.homedir(), 'Applications', 'Codex.app'),
    );
  } else {
    candidates.push('/usr/bin/codex-app', '/opt/Codex/codex');
  }

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

export async function launchCodexApp(opts: {
  codexHome: string;
  codexCliPath?: string;
  appPath?: string;
  dryRun?: boolean;
  args?: string[];
}): Promise<{ launched: boolean; appPath: string; codexCliPath: string; codexHome: string }> {
  const codexCliPath = opts.codexCliPath?.trim()
    ? path.resolve(opts.codexCliPath.trim())
    : await resolveCodexExecutable(opts.codexHome);
  if (!codexCliPath || !fs.existsSync(codexCliPath)) {
    throw new AccswError(
      'dependency_missing',
      'Could not find codex/codext CLI binary to inject via CODEX_CLI_PATH.',
      { hint: 'Pass --codex-cli-path <path> or install codext/codex onto PATH.' },
    );
  }

  const appPath = detectCodexAppBinary(opts.appPath);
  if (!appPath) {
    throw new AccswError('dependency_missing', 'Codex Desktop App executable was not found.', {
      hint: 'Pass --app-path <path> or set CODEX_APP_PATH.',
    });
  }

  if (opts.dryRun) {
    return { launched: false, appPath, codexCliPath, codexHome: opts.codexHome };
  }

  const env = {
    ...process.env,
    CODEX_HOME: opts.codexHome,
    CODEX_CLI_PATH: codexCliPath,
  };

  if (process.platform === 'darwin' && appPath.endsWith('.app')) {
    const child = spawn('open', ['-n', '-a', appPath, ...(opts.args ?? [])], {
      detached: true,
      stdio: 'ignore',
      env,
    });
    child.unref();
  } else {
    const child = spawn(appPath, opts.args ?? [], {
      detached: true,
      stdio: 'ignore',
      env,
    });
    child.unref();
  }

  return { launched: true, appPath, codexCliPath, codexHome: opts.codexHome };
}
