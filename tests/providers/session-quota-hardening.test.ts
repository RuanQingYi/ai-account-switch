import { type ChildProcess, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  AccswError,
  MemoryOsSecurityBackend,
  getAccountSessionDir,
} from '../../packages/core/src/index.js';
import {
  AccountSwitchManager,
  type SessionSyncTxJournal,
  createTxJournalIfAbsent,
  getCodexSessionLockPath,
  prepareClaudeSessionDir,
  readCodexSessionManifest,
  reconcileCodexSessionBeforeLaunch,
  writeCodexSessionManifest,
} from '../../packages/providers/src/index.js';
import { createAccswApp } from '../../packages/server/src/index.js';
import { buildProgram } from '../../packages/cli/src/program.js';
import { formatQuotaDecisionPlain } from '../../packages/cli/src/format.js';
import { renderTuiDecisionSummary } from '../../packages/cli/src/tui/app.js';
import { describeQuotaDecision } from '../../packages/web/src/api/client.js';

const PROVIDERS_DIST_URL = pathToFileURL(path.resolve('packages/providers/dist/index.js')).href;
const CORE_DIST_URL = pathToFileURL(path.resolve('packages/core/dist/index.js')).href;

function makeJwt(payload: Record<string, unknown>): string {
  const hdr = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${hdr}.${body}.sig`;
}

function makeCodexAuthJson(opts: {
  email: string;
  userId: string;
  workspaceId: string;
  refreshToken: string;
  expSec?: number;
  lastRefresh?: string;
}): string {
  const authClaim = {
    chatgpt_user_id: opts.userId,
    chatgpt_account_id: opts.workspaceId,
  };
  return JSON.stringify({
    auth_mode: 'chatgpt',
    tokens: {
      id_token: makeJwt({ email: opts.email, 'https://api.openai.com/auth': authClaim }),
      access_token: makeJwt({
        exp: opts.expSec ?? Math.floor(Date.now() / 1000) + 3600,
        'https://api.openai.com/auth': authClaim,
      }),
      refresh_token: opts.refreshToken,
      account_id: opts.workspaceId,
    },
    ...(opts.lastRefresh ? { last_refresh: opts.lastRefresh } : {}),
  });
}

function sha256(raw: string): string {
  return crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
}

const tempRoots: string[] = [];
const spawnedChildren: ChildProcess[] = [];
const savedEnv = {
  ACCSW_HOME: process.env.ACCSW_HOME,
  ACCSW_VAULT_KEY_MODE: process.env.ACCSW_VAULT_KEY_MODE,
  ACCSW_OS_SECURITY_MODE: process.env.ACCSW_OS_SECURITY_MODE,
  CLAUDE_CONFIG_DIR: process.env.CLAUDE_CONFIG_DIR,
  CLAUDE_SECURESTORAGE_CONFIG_DIR: process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR,
  CODEX_HOME: process.env.CODEX_HOME,
};

interface Sandbox {
  root: string;
  home: string;
  codexHome: string;
  claudeDir: string;
  fakeUserHome: string;
  env: Record<string, string>;
  mgr: AccountSwitchManager;
}

async function createSandbox(label: string): Promise<Sandbox> {
  const root = await fsp.mkdtemp(path.join(os.tmpdir(), `accsw-s2-${label}-`));
  tempRoots.push(root);
  const home = path.join(root, 'accsw-home');
  const codexHome = path.join(root, 'codex-home');
  const fakeUserHome = path.join(root, 'user-home');
  const claudeDir = path.join(fakeUserHome, '.claude');
  await Promise.all([
    fsp.mkdir(home, { recursive: true }),
    fsp.mkdir(codexHome, { recursive: true }),
    fsp.mkdir(claudeDir, { recursive: true }),
  ]);

  const env: Record<string, string> = {
    ACCSW_HOME: home,
    ACCSW_VAULT_KEY_MODE: 'file',
    ACCSW_OS_SECURITY_MODE: 'memory',
    CODEX_HOME: codexHome,
    CLAUDE_CONFIG_DIR: claudeDir,
    CLAUDE_SECURESTORAGE_CONFIG_DIR: claudeDir,
    HOME: fakeUserHome,
    USERPROFILE: fakeUserHome,
  };
  Object.assign(process.env, env);

  const mgr = new AccountSwitchManager({ home, osSecurity: new MemoryOsSecurityBackend() });
  return { root, home, codexHome, claudeDir, fakeUserHome, env, mgr };
}

function spawnSandboxScript(scriptBody: string, env: Record<string, string>): ChildProcess {
  const child = spawn(process.execPath, ['--input-type=module', '-e', scriptBody], {
    env: { ...process.env, ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  spawnedChildren.push(child);
  return child;
}

function waitForStdoutToken(child: ChildProcess, token: string, timeoutMs = 15_000): Promise<string> {
  return new Promise((resolve, reject) => {
    let out = '';
    let err = '';
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`Timed out waiting for "${token}". out=${out} err=${err}`));
    }, timeoutMs);
    const onData = (b: Buffer) => {
      out += b.toString('utf8');
      if (out.includes(token)) {
        cleanup();
        resolve(out);
      }
    };
    const onErr = (b: Buffer) => {
      err += b.toString('utf8');
    };
    const onExit = (code: number | null, sig: NodeJS.Signals | null) => {
      cleanup();
      reject(new Error(`Child exited (${code}/${sig}) before "${token}". out=${out} err=${err}`));
    };
    const cleanup = () => {
      clearTimeout(timer);
      child.stdout?.off('data', onData);
      child.stderr?.off('data', onErr);
      child.off('exit', onExit);
    };
    child.stdout?.on('data', onData);
    child.stderr?.on('data', onErr);
    child.on('exit', onExit);
  });
}

function waitForExit(child: ChildProcess, timeoutMs = 20_000): Promise<{ code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    let stdout = '';
    let stderr = '';
    child.stdout?.on('data', (b: Buffer) => { stdout += b.toString('utf8'); });
    child.stderr?.on('data', (b: Buffer) => { stderr += b.toString('utf8'); });
    const timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
      reject(new Error(`Child did not exit within ${timeoutMs}ms. out=${stdout} err=${stderr}`));
    }, timeoutMs);
    child.on('exit', (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr });
    });
  });
}

afterEach(async () => {
  while (spawnedChildren.length > 0) {
    const child = spawnedChildren.pop()!;
    if (child.exitCode === null && child.signalCode === null) {
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
      await new Promise((r) => setTimeout(r, 80));
    }
  }
  for (const [k, v] of Object.entries(savedEnv)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  while (tempRoots.length > 0) {
    const dir = tempRoots.pop()!;
    await fsp.rm(dir, { recursive: true, force: true }).catch(() => {});
  }
});

describe('v1.2.0 Session Reconciliation, Strict Isolation, Shared Scheduler & Unified Quota Decision', () => {
  it('preserves newer verified Codex session token, adopts into vault, and leaves default auth.json untouched', async () => {
    const sb = await createSandbox('codex-adopt');
    const baseExp = Math.floor(Date.now() / 1000) + 1_000;
    const newerExp = baseExp + 7_200;

    const olderVaultAuth = makeCodexAuthJson({
      email: 'alice@example.com',
      userId: 'user-alice',
      workspaceId: 'ws-personal',
      refreshToken: 'rt_codex_older',
      expSec: baseExp,
    });
    const newerSessionAuth = makeCodexAuthJson({
      email: 'alice@example.com',
      userId: 'user-alice',
      workspaceId: 'ws-personal',
      refreshToken: 'rt_codex_newer_session',
      expSec: newerExp,
    });

    const acc = await sb.mgr.importCodexAuthRaw(olderVaultAuth, { activateLive: false });
    const defaultAuthPath = path.join(sb.codexHome, 'auth.json');
    const defaultSentinel = makeCodexAuthJson({
      email: 'other-live@example.com',
      userId: 'user-other',
      workspaceId: 'ws-other',
      refreshToken: 'rt_default_sentinel',
    });
    await fsp.writeFile(defaultAuthPath, defaultSentinel, 'utf8');

    const sessionDir = getAccountSessionDir(sb.home, 'codex', acc.id);
    await fsp.mkdir(sessionDir, { recursive: true });
    await fsp.writeFile(path.join(sessionDir, 'auth.json'), newerSessionAuth, 'utf8');
    await writeCodexSessionManifest(sessionDir, {
      schemaVersion: 1,
      provider: 'codex',
      accountId: acc.id,
      recordKey: acc.externalIds.recordKey,
      chatgptUserId: 'user-alice',
      chatgptAccountId: 'ws-personal',
      lastSyncedFingerprint: sha256(olderVaultAuth),
      updatedAt: new Date().toISOString(),
    });

    const exitCode = await sb.mgr.launchSession(
      'codex',
      acc.id,
      ['-e', 'process.exit(0)'],
      { executable: process.execPath },
    );
    expect(exitCode).toBe(0);

    // Session kept newer token, vault adopted newer token, default ~/.codex/auth.json byte-identical
    const postSessionRaw = await fsp.readFile(path.join(sessionDir, 'auth.json'), 'utf8');
    expect(postSessionRaw).toBe(newerSessionAuth);
    const postVaultRaw = await sb.mgr.vault.loadSecret('codex', acc.id);
    expect(postVaultRaw).toBe(newerSessionAuth);
    expect(await fsp.readFile(defaultAuthPath, 'utf8')).toBe(defaultSentinel);

    const postManifest = await readCodexSessionManifest(sessionDir);
    expect(postManifest?.lastSyncedFingerprint).toBe(sha256(newerSessionAuth));
    expect(fs.existsSync(path.join(sb.home, 'locks', 'tx-session.json'))).toBe(false);
  });

  it('serializes simultaneous Codex session launches cleanly without corrupting auth or manifest', async () => {
    const sb = await createSandbox('codex-parallel');
    const vaultAuth = makeCodexAuthJson({
      email: 'par@example.com',
      userId: 'user-par',
      workspaceId: 'ws-par',
      refreshToken: 'rt_codex_par',
    });
    const acc = await sb.mgr.importCodexAuthRaw(vaultAuth, { activateLive: false });

    const [c1, c2] = await Promise.all([
      sb.mgr.launchSession('codex', acc.id, ['-e', 'setTimeout(() => process.exit(0), 120)'], {
        executable: process.execPath,
      }),
      sb.mgr.launchSession('codex', acc.id, ['-e', 'setTimeout(() => process.exit(0), 120)'], {
        executable: process.execPath,
      }),
    ]);
    expect(c1).toBe(0);
    expect(c2).toBe(0);

    const sessionDir = getAccountSessionDir(sb.home, 'codex', acc.id);
    expect(await fsp.readFile(path.join(sessionDir, 'auth.json'), 'utf8')).toBe(vaultAuth);
    const manifest = await readCodexSessionManifest(sessionDir);
    expect(manifest?.lastSyncedFingerprint).toBe(sha256(vaultAuth));
    expect(fs.existsSync(path.join(sessionDir, 'session-active.json'))).toBe(false);
    expect(fs.existsSync(getCodexSessionLockPath(sb.home, acc.id))).toBe(true);
  });

  it('blocks identity mismatches and both-sides divergence with state_conflict, resolving only on explicit flag', async () => {
    const sb = await createSandbox('codex-conflict');
    const v1 = makeCodexAuthJson({
      email: 'alice@example.com',
      userId: 'user-alice',
      workspaceId: 'ws-personal',
      refreshToken: 'rt_v1',
      expSec: Math.floor(Date.now() / 1000) + 1_000,
    });
    const acc = await sb.mgr.importCodexAuthRaw(v1, { activateLive: false });
    const sessionDir = getAccountSessionDir(sb.home, 'codex', acc.id);
    await fsp.mkdir(sessionDir, { recursive: true });

    // Case 1: Same user, different workspaceId -> hard state_conflict leaving both copies untouched
    const wrongWorkspaceAuth = makeCodexAuthJson({
      email: 'alice@example.com',
      userId: 'user-alice',
      workspaceId: 'ws-enterprise-other',
      refreshToken: 'rt_wrong_ws',
    });
    await fsp.writeFile(path.join(sessionDir, 'auth.json'), wrongWorkspaceAuth, 'utf8');
    await expect(
      sb.mgr.launchSession('codex', acc.id, ['-e', 'process.exit(0)'], {
        executable: process.execPath,
      }),
    ).rejects.toMatchObject({ code: 'state_conflict' });
    expect(await fsp.readFile(path.join(sessionDir, 'auth.json'), 'utf8')).toBe(wrongWorkspaceAuth);
    expect(await sb.mgr.vault.loadSecret('codex', acc.id)).toBe(v1);

    // Case 2: Both vault AND session changed since base manifest -> state_conflict
    const vaultV2 = makeCodexAuthJson({
      email: 'alice@example.com',
      userId: 'user-alice',
      workspaceId: 'ws-personal',
      refreshToken: 'rt_vault_v2',
      expSec: Math.floor(Date.now() / 1000) + 2_000,
    });
    await sb.mgr.importCodexAuthRaw(vaultV2, { activateLive: false });

    const sessionV2 = makeCodexAuthJson({
      email: 'alice@example.com',
      userId: 'user-alice',
      workspaceId: 'ws-personal',
      refreshToken: 'rt_session_v2',
      expSec: Math.floor(Date.now() / 1000) + 3_000,
    });
    await fsp.writeFile(path.join(sessionDir, 'auth.json'), sessionV2, 'utf8');
    await writeCodexSessionManifest(sessionDir, {
      schemaVersion: 1,
      provider: 'codex',
      accountId: acc.id,
      recordKey: acc.externalIds.recordKey,
      chatgptUserId: 'user-alice',
      chatgptAccountId: 'ws-personal',
      lastSyncedFingerprint: sha256(v1),
      updatedAt: new Date().toISOString(),
    });

    await expect(
      sb.mgr.launchSession('codex', acc.id, ['-e', 'process.exit(0)'], {
        executable: process.execPath,
      }),
    ).rejects.toMatchObject({ code: 'state_conflict' });
    expect(await fsp.readFile(path.join(sessionDir, 'auth.json'), 'utf8')).toBe(sessionV2);
    expect(await sb.mgr.vault.loadSecret('codex', acc.id)).toBe(vaultV2);

    // Explicit --prefer-session resolves conflict into vault
    await sb.mgr.launchSession('codex', acc.id, ['-e', 'process.exit(0)'], {
      executable: process.execPath,
      resolveConflict: 'session',
    });
    expect(await sb.mgr.vault.loadSecret('codex', acc.id)).toBe(sessionV2);

    // Reset session to stale and vault to vaultV2, then --prefer-vault overwrites idle session
    await sb.mgr.importCodexAuthRaw(vaultV2, { activateLive: false });
    await fsp.writeFile(path.join(sessionDir, 'auth.json'), v1, 'utf8');
    await writeCodexSessionManifest(sessionDir, {
      schemaVersion: 1,
      provider: 'codex',
      accountId: acc.id,
      recordKey: acc.externalIds.recordKey,
      lastSyncedFingerprint: sha256(sessionV2),
      updatedAt: new Date().toISOString(),
    });
    await sb.mgr.launchSession('codex', acc.id, ['-e', 'process.exit(0)'], {
      executable: process.execPath,
      resolveConflict: 'vault',
    });
    expect(await fsp.readFile(path.join(sessionDir, 'auth.json'), 'utf8')).toBe(vaultV2);
  });

  it('recovers interrupted tx-session.json after real child SIGKILL cleanly and idempotently', async () => {
    const sb = await createSandbox('codex-sigkill');
    const exp1 = Math.floor(Date.now() / 1000) + 1_000;
    const exp2 = exp1 + 5_000;
    const v1 = makeCodexAuthJson({
      email: 'crash@example.com',
      userId: 'user-crash',
      workspaceId: 'ws-crash',
      refreshToken: 'rt_v1_crash',
      expSec: exp1,
    });
    const s2 = makeCodexAuthJson({
      email: 'crash@example.com',
      userId: 'user-crash',
      workspaceId: 'ws-crash',
      refreshToken: 'rt_s2_newer_crash',
      expSec: exp2,
    });
    const acc = await sb.mgr.importCodexAuthRaw(v1, { activateLive: false });
    const sessionDir = getAccountSessionDir(sb.home, 'codex', acc.id);
    await fsp.mkdir(sessionDir, { recursive: true });
    await fsp.writeFile(path.join(sessionDir, 'auth.json'), s2, 'utf8');
    await writeCodexSessionManifest(sessionDir, {
      schemaVersion: 1,
      provider: 'codex',
      accountId: acc.id,
      recordKey: acc.externalIds.recordKey,
      lastSyncedFingerprint: sha256(v1),
      updatedAt: new Date().toISOString(),
    });

    const child = spawnSandboxScript(
      `
      import { AccountSwitchManager } from '${PROVIDERS_DIST_URL}';
      import { MemoryOsSecurityBackend } from '${CORE_DIST_URL}';
      const mgr = new AccountSwitchManager({ home: process.env.ACCSW_HOME, osSecurity: new MemoryOsSecurityBackend() });
      await mgr.launchSession('codex', ${JSON.stringify(acc.id)}, ['-e', 'process.exit(0)'], {
        executable: ${JSON.stringify(process.execPath)},
        onBeforeVaultAdopt: async () => {
          console.log('TX_SESSION_ARMED');
          await new Promise(() => {});
        },
      });
      `,
      sb.env,
    );

    await waitForStdoutToken(child, 'TX_SESSION_ARMED');
    child.kill('SIGKILL');
    await waitForExit(child);

    // tx-session.json exists and blocks conflicting Codex mutations until repair
    const txPath = path.join(sb.home, 'locks', 'tx-session.json');
    expect(fs.existsSync(txPath)).toBe(true);
    await expect(sb.mgr.switchAccount('codex', acc.id)).rejects.toMatchObject({
      code: 'state_conflict',
    });

    const preview = await sb.mgr.repair({ dryRun: true, provider: 'codex' });
    expect(preview.actions.some((a) => a.kind === 'reconcile_session' && a.status === 'planned')).toBe(true);

    const applied1 = await sb.mgr.repair({ dryRun: false, provider: 'codex' });
    expect(applied1.summary.applied).toBeGreaterThanOrEqual(1);
    expect(await sb.mgr.vault.loadSecret('codex', acc.id)).toBe(s2);
    expect(fs.existsSync(txPath)).toBe(false);

    // Second repair is strictly idempotent
    const applied2 = await sb.mgr.repair({ dryRun: false, provider: 'codex' });
    expect(applied2.summary.applied).toBe(0);
  });

  it('enforces Claude strictIsolation even when default-active, never leaking credentials across shared projects/', async () => {
    const sb = await createSandbox('claude-strict');
    const liveCreds = '{"claudeAiOauth":{"accessToken":"sk-ant-default-live"}}';
    await fsp.writeFile(path.join(sb.claudeDir, '.credentials.json'), liveCreds, 'utf8');
    const defaultGlobal = '{"oauthAccount":{"accountUuid":"uuid-1"}}';
    await fsp.writeFile(path.join(sb.fakeUserHome, '.claude.json'), defaultGlobal, 'utf8');
    await fsp.mkdir(path.join(sb.claudeDir, 'projects', 'proj-a'), { recursive: true });
    await fsp.writeFile(path.join(sb.claudeDir, 'projects', 'proj-a', 'session.jsonl'), '{"msg":"hi"}\n', 'utf8');

    const acc = await sb.mgr.addClaudeToken('sk-ant-api03-strict_iso_key', { email: 'iso@example.com' });
    await sb.mgr.registry.mutate((draft) => {
      sb.mgr.registry.setActiveAccount(draft, 'claude', acc.id);
    });

    const markerFile = path.join(sb.root, 'claude-child-env.json');
    const script = `
      const fs = require('node:fs');
      fs.writeFileSync(${JSON.stringify(markerFile)}, JSON.stringify({ configDir: process.env.CLAUDE_CONFIG_DIR || null }));
      process.exit(0);
    `;

    // Note: pass strictIsolation in-process; prepareClaudeSessionDir is also directly tested with explicit sourceHome below
    const code = await sb.mgr.launchSession('claude', acc.id, ['-e', script], {
      strictIsolation: true,
      shareHistory: false,
      executable: process.execPath,
    });
    expect(code).toBe(0);

    const observed = JSON.parse(await fsp.readFile(markerFile, 'utf8')) as { configDir: string | null };
    const expectedSessionDir = getAccountSessionDir(sb.home, 'claude', acc.id);
    expect(observed.configDir).toBe(expectedSessionDir);
    expect(observed.configDir).not.toBe(sb.claudeDir);

    // Default ~/.claude credentials remained byte-for-byte untouched
    expect(await fsp.readFile(path.join(sb.claudeDir, '.credentials.json'), 'utf8')).toBe(liveCreds);
    expect(await fsp.readFile(path.join(sb.fakeUserHome, '.claude.json'), 'utf8')).toBe(defaultGlobal);

    // With shareHistory: true, ONLY projects/ is linked to sourceHome/projects, never .credentials.json or .claude.json
    const sharedDir = await prepareClaudeSessionDir({
      home: path.join(sb.root, 'accsw-share-home'),
      account: acc,
      payload: {
        credentialsRaw: JSON.stringify({ claudeAiOauth: { accessToken: 'sk-ant-oat01-iso' } }),
      },
      shareHistory: true,
      liveCredentialsRaw: null,
      sourceHome: sb.claudeDir,
    });
    const linkedProjects = path.join(sharedDir, 'projects');
    const st = await fsp.lstat(linkedProjects);
    expect(st.isSymbolicLink()).toBe(true);
    expect(fs.existsSync(path.join(linkedProjects, 'proj-a', 'session.jsonl'))).toBe(true);
    expect(await (await fsp.lstat(path.join(sharedDir, '.credentials.json'))).isSymbolicLink()).toBe(false);
    expect(await (await fsp.lstat(path.join(sharedDir, '.claude.json'))).isSymbolicLink()).toBe(false);
  });

  it('keeps single SharedAutoSwitchScheduler owner across processes and fails over cleanly on SIGKILL', async () => {
    const sb = await createSandbox('scheduler-failover');
    const tickLogPath = path.join(sb.root, 'ticks.log');

    const makeWorkerScript = (workerId: string) => `
      import fsp from 'node:fs/promises';
      import { SharedAutoSwitchScheduler } from '${PROVIDERS_DIST_URL}';
      const sched = new SharedAutoSwitchScheduler({
        home: ${JSON.stringify(sb.home)},
        standbyRetryMs: 120,
        getIntervalMs: async () => 120,
        runTick: async () => {
          await fsp.appendFile(${JSON.stringify(tickLogPath)}, ${JSON.stringify(workerId)} + '\\n', 'utf8');
          return [];
        },
        onOwnershipChange: (isOwner) => {
          if (isOwner) console.log('OWNER_' + ${JSON.stringify(workerId)});
        },
      });
      sched.start(true);
      setInterval(() => {}, 1000);
    `;

    const w1 = spawnSandboxScript(makeWorkerScript('W1'), sb.env);
    await waitForStdoutToken(w1, 'OWNER_W1');

    const w2 = spawnSandboxScript(makeWorkerScript('W2'), sb.env);
    // Let W2 contend for >400ms while W1 holds the kernel lock
    await new Promise((r) => setTimeout(r, 450));

    const logBeforeKill = await fsp.readFile(tickLogPath, 'utf8');
    const linesBefore = logBeforeKill.trim().split('\n').filter(Boolean);
    expect(linesBefore.length).toBeGreaterThanOrEqual(2);
    expect(linesBefore.every((l) => l === 'W1')).toBe(true);

    // SIGKILL current owner -> standby W2 must acquire ownership and execute ticks
    w1.kill('SIGKILL');
    await waitForExit(w1);
    await waitForStdoutToken(w2, 'OWNER_W2', 10_000);
    await new Promise((r) => setTimeout(r, 300));

    const logAfterKill = await fsp.readFile(tickLogPath, 'utf8');
    const linesAfter = logAfterKill.trim().split('\n').filter(Boolean);
    expect(linesAfter.some((l) => l === 'W2')).toBe(true);

    w2.kill('SIGKILL');
    await waitForExit(w2);
  });

  it('produces identical quotaDecision across Manager, CLI JSON (status/list), and Web /api/v1/state', async () => {
    const sb = await createSandbox('unified-decision');
    const now = Date.now();
    const soonReset = new Date(now + 1_800_000).toISOString();

    const aReady = await sb.mgr.addClaudeToken('sk-ant-api03-ready_acc', { email: 'ready@example.com' });
    const aWait = await sb.mgr.addClaudeToken('sk-ant-api03-wait_acc', { email: 'wait@example.com' });
    const aStale = await sb.mgr.addClaudeToken('sk-ant-api03-stale_acc', { email: 'stale@example.com' });
    const aPartial = await sb.mgr.addClaudeToken('sk-ant-api03-partial_acc', { email: 'partial@example.com' });

    const r1 = await sb.mgr.usageStore.reserve('claude', aReady.id, { nowMs: now });
    await sb.mgr.usageStore.recordSuccess(
      'claude',
      aReady.id,
      {
        provider: 'claude',
        accountId: aReady.id,
        fiveHour: { usedPct: 30, remainingPct: 70, resetsAt: soonReset },
        weekly: { usedPct: 40, remainingPct: 60 },
        fetchedAt: new Date(now).toISOString(),
        source: 'api',
      },
      { leaseId: r1.leaseId, generation: r1.generation, nowMs: now },
    );

    const r2 = await sb.mgr.usageStore.reserve('claude', aWait.id, { nowMs: now });
    await sb.mgr.usageStore.recordSuccess(
      'claude',
      aWait.id,
      {
        provider: 'claude',
        accountId: aWait.id,
        fiveHour: { usedPct: 100, remainingPct: 0, resetsAt: soonReset },
        fetchedAt: new Date(now).toISOString(),
        source: 'api',
      },
      { leaseId: r2.leaseId, generation: r2.generation, nowMs: now },
    );

    const r3 = await sb.mgr.usageStore.reserve('claude', aStale.id, { nowMs: now });
    await sb.mgr.usageStore.recordFailure('claude', aStale.id, 'http-429', {
      retryAfterSeconds: 60,
      leaseId: r3.leaseId,
      generation: r3.generation,
      nowMs: now,
    });

    const r4 = await sb.mgr.usageStore.reserve('claude', aPartial.id, { nowMs: now });
    await sb.mgr.usageStore.recordSuccess(
      'claude',
      aPartial.id,
      {
        provider: 'claude',
        accountId: aPartial.id,
        // Partial response: fiveHour present without resetsAt, weekly omitted
        fiveHour: { usedPct: 55, remainingPct: 45 },
        fetchedAt: new Date(now).toISOString(),
        source: 'api',
      },
      { leaseId: r4.leaseId, generation: r4.generation, nowMs: now },
    );

    const mgrState = await sb.mgr.getState({ offline: true, provider: 'claude' });
    const mgrDecisions = Object.fromEntries(
      mgrState.providers.claude.accounts.map((r) => [r.account.id, r.quotaDecision]),
    );

    expect(mgrDecisions[aReady.id]?.status).toBe('ready');
    expect(mgrDecisions[aWait.id]?.status).toBe('wait');
    expect(mgrDecisions[aWait.id]?.nextResetAt).toBe(soonReset);
    expect(mgrDecisions[aStale.id]?.status).toBe('unknown');
    expect(mgrDecisions[aStale.id]?.stale).toBe(true);
    expect(mgrDecisions[aStale.id]?.reason).toBe('stale_cache (http-429)');
    expect(mgrDecisions[aPartial.id]?.status).toBe('ready');
    expect(mgrDecisions[aPartial.id]?.nextResetAt).toBeUndefined();
    expect(mgrDecisions[aPartial.id]?.nextResetEstimated).toBe(false);

    // Web server /api/v1/state returns identical quotaDecision objects
    const { app, sessionToken, stopBackground } = createAccswApp({ manager: sb.mgr });
    try {
      const webRes = await app.request('http://127.0.0.1/api/v1/state?offline=1', {
        headers: {
          Host: '127.0.0.1',
          'x-accsw-token': sessionToken,
        },
      });
      expect(webRes.status).toBe(200);
      const webBody = (await webRes.json()) as {
        providers: { claude: { accounts: Array<{ account: { id: string }; quotaDecision?: unknown }> } };
      };
      const webDecisions = Object.fromEntries(
        webBody.providers.claude.accounts.map((r) => [r.account.id, r.quotaDecision]),
      );
      expect(webDecisions).toEqual(mgrDecisions);
    } finally {
      await stopBackground();
    }

    // CLI status --offline --json AND list claude --offline --json emit identical quotaDecision objects
    const listChunks: string[] = [];
    const statusChunks: string[] = [];
    const origWrite = process.stdout.write.bind(process.stdout);
    let activeChunks = listChunks;
    process.stdout.write = ((chunk: string | Uint8Array) => {
      activeChunks.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
      return true;
    }) as typeof process.stdout.write;
    try {
      await buildProgram(sb.mgr).parseAsync(['node', 'accsw', 'list', 'claude', '--offline', '--json']);
      activeChunks = statusChunks;
      await buildProgram(sb.mgr).parseAsync(['node', 'accsw', 'status', '--offline', '--json']);
    } finally {
      process.stdout.write = origWrite;
    }

    const cliListParsed = JSON.parse(listChunks.join('')) as {
      schemaVersion: number;
      command: string;
      data: { accounts: Array<{ account: { id: string }; quotaDecision?: unknown }> };
    };
    expect(cliListParsed.command).toBe('list');
    const cliListDecisions = Object.fromEntries(
      cliListParsed.data.accounts.map((r) => [r.account.id, r.quotaDecision]),
    );
    expect(cliListDecisions).toEqual(mgrDecisions);

    const cliStatusParsed = JSON.parse(statusChunks.join('')) as {
      schemaVersion: number;
      command: string;
      data: { providers: { claude: { accounts: Array<{ account: { id: string }; quotaDecision?: unknown }> } } };
    };
    expect(cliStatusParsed.command).toBe('status');
    const cliStatusDecisions = Object.fromEntries(
      cliStatusParsed.data.providers.claude.accounts.map((r) => [r.account.id, r.quotaDecision]),
    );
    expect(cliStatusDecisions).toEqual(mgrDecisions);
  });

  it('P0-1: aborts without overwriting auth.json, manifest, or vault on EIO/EACCES/0-byte reads, and seeds only on ENOENT', async () => {
    const sb = await createSandbox('p01-read-guard');
    const expOld = Math.floor(Date.now() / 1000) + 1_000;
    const expNew = expOld + 5_000;
    const oldVault = makeCodexAuthJson({
      email: 'p01@example.com',
      userId: 'user-p01',
      workspaceId: 'ws-p01',
      refreshToken: 'rt_p01_old',
      expSec: expOld,
    });
    const newSession = makeCodexAuthJson({
      email: 'p01@example.com',
      userId: 'user-p01',
      workspaceId: 'ws-p01',
      refreshToken: 'rt_p01_new',
      expSec: expNew,
    });

    const acc = await sb.mgr.importCodexAuthRaw(oldVault, { activateLive: false });
    const sessionDir = getAccountSessionDir(sb.home, 'codex', acc.id);
    const sessionAuthPath = path.join(sessionDir, 'auth.json');

    // 1) ENOENT -> seeds cleanly once and creates manifest
    const seedRes = await reconcileCodexSessionBeforeLaunch({
      home: sb.home,
      accountId: acc.id,
      authRaw: oldVault,
      expectedRecordKey: acc.externalIds.recordKey,
    });
    expect(seedRes.action).toBe('seeded');
    expect(await fsp.readFile(sessionAuthPath, 'utf8')).toBe(oldVault);
    const initialManifestRaw = await fsp.readFile(path.join(sessionDir, 'session-manifest.json'), 'utf8');

    // Replace session auth with newer verified credential
    await fsp.writeFile(sessionAuthPath, newSession, 'utf8');

    // 2) EIO / EACCES on session auth.json read (including --prefer-session / --prefer-vault) MUST fail closed & keep all files byte-identical
    const origReadFile = fs.promises.readFile.bind(fs.promises);
    for (const errCode of ['EIO', 'EACCES'] as const) {
      const spy = vi.spyOn(fs.promises, 'readFile').mockImplementation(((p: unknown, ...rest: unknown[]) => {
        if (typeof p === 'string' && path.resolve(p) === path.resolve(sessionAuthPath)) {
          const e = new Error(`${errCode}: simulated read failure`) as NodeJS.ErrnoException;
          e.code = errCode;
          return Promise.reject(e);
        }
        return (origReadFile as (...a: unknown[]) => Promise<unknown>)(p, ...rest);
      }) as typeof fs.promises.readFile);

      try {
        for (const mode of [undefined, 'session', 'vault'] as const) {
          let errThrown: unknown;
          try {
            await sb.mgr.launchSession('codex', acc.id, ['-e', 'process.exit(0)'], {
              executable: process.execPath,
              resolveConflict: mode,
            });
          } catch (err) {
            errThrown = err;
          }
          expect(errThrown).toBeInstanceOf(AccswError);
          expect((errThrown as AccswError).code).toBe('credential_error');
          expect((errThrown as Error).message).toContain(errCode);
          expect((errThrown as Error).message).toContain('reconcileCodexSessionBeforeLaunch');
        }
      } finally {
        spy.mockRestore();
      }

      // Byte-for-byte preservation across auth.json, manifest, session-active.json, and vault
      expect(await fsp.readFile(sessionAuthPath, 'utf8')).toBe(newSession);
      expect(await fsp.readFile(path.join(sessionDir, 'session-manifest.json'), 'utf8')).toBe(initialManifestRaw);
      expect(fs.existsSync(path.join(sessionDir, 'session-active.json'))).toBe(false);
      expect(await sb.mgr.vault.loadSecret('codex', acc.id)).toBe(oldVault);
    }

    // 3) Transient I/O error clears -> next launch succeeds & adopts newer verified session token
    const exitOk = await sb.mgr.launchSession('codex', acc.id, ['-e', 'process.exit(0)'], {
      executable: process.execPath,
    });
    expect(exitOk).toBe(0);
    expect(await sb.mgr.vault.loadSecret('codex', acc.id)).toBe(newSession);

    // 4) 0-byte empty file and corrupt JSON MUST never enter 'seeded' branch (even with --prefer-vault)
    for (const badContent of ['', '{corrupt']) {
      await fsp.writeFile(sessionAuthPath, badContent, 'utf8');
      for (const mode of [undefined, 'vault'] as const) {
        await expect(
          sb.mgr.launchSession('codex', acc.id, ['-e', 'process.exit(0)'], {
            executable: process.execPath,
            resolveConflict: mode,
          }),
        ).rejects.toMatchObject({ code: 'state_conflict' });
        expect(await fsp.readFile(sessionAuthPath, 'utf8')).toBe(badContent);
      }
    }
  });

  it('P0-2: revalidates vault inside coordinator before session adopt (protects C against A->C race, handles idempotent B, account deletion & workspace change)', async () => {
    const sb = await createSandbox('p02-vault-reval');
    const baseExp = Math.floor(Date.now() / 1000) + 1_000;
    const authA = makeCodexAuthJson({
      email: 'p02@example.com',
      userId: 'user-p02',
      workspaceId: 'ws-p02',
      refreshToken: 'rt_A',
      expSec: baseExp,
    });
    const authB = makeCodexAuthJson({
      email: 'p02@example.com',
      userId: 'user-p02',
      workspaceId: 'ws-p02',
      refreshToken: 'rt_B',
      expSec: baseExp + 3_600,
    });
    const authC = makeCodexAuthJson({
      email: 'p02@example.com',
      userId: 'user-p02',
      workspaceId: 'ws-p02',
      refreshToken: 'rt_C',
      expSec: baseExp + 7_200,
    });

    const acc = await sb.mgr.importCodexAuthRaw(authA, { activateLive: false });
    const sessionDir = getAccountSessionDir(sb.home, 'codex', acc.id);
    const sessionAuthPath = path.join(sessionDir, 'auth.json');
    await fsp.mkdir(sessionDir, { recursive: true });
    await fsp.writeFile(sessionAuthPath, authB, 'utf8');
    await writeCodexSessionManifest(sessionDir, {
      schemaVersion: 1,
      provider: 'codex',
      accountId: acc.id,
      recordKey: acc.externalIds.recordKey,
      lastSyncedFingerprint: sha256(authA),
      updatedAt: new Date().toISOString(),
    });

    // Case 1: Between initial launch read (A) and coordinator commit, concurrent update writes C -> keep C in vault & B in session!
    for (const resolveConflict of [undefined, 'session'] as const) {
      await sb.mgr.vault.saveSecret('codex', acc.id, authA);
      await fsp.writeFile(sessionAuthPath, authB, 'utf8');
      await writeCodexSessionManifest(sessionDir, {
        schemaVersion: 1,
        provider: 'codex',
        accountId: acc.id,
        recordKey: acc.externalIds.recordKey,
        lastSyncedFingerprint: sha256(authA),
        updatedAt: new Date().toISOString(),
      });

      await expect(
        sb.mgr.launchSession('codex', acc.id, ['-e', 'process.exit(0)'], {
          executable: process.execPath,
          resolveConflict,
          onBeforeAdoptCoordinator: async () => {
            await sb.mgr.importCodexAuthRaw(authC, { activateLive: false });
          },
        }),
      ).rejects.toMatchObject({ code: 'state_conflict' });

      expect(await sb.mgr.vault.loadSecret('codex', acc.id)).toBe(authC);
      expect(await fsp.readFile(sessionAuthPath, 'utf8')).toBe(authB);
      expect(fs.existsSync(path.join(sb.home, 'locks', 'tx-session.json'))).toBe(false);
    }

    // Case 2: Concurrent operation already saved exact target B -> idempotent no-op without writing tx-session
    await sb.mgr.vault.saveSecret('codex', acc.id, authA);
    await writeCodexSessionManifest(sessionDir, {
      schemaVersion: 1,
      provider: 'codex',
      accountId: acc.id,
      recordKey: acc.externalIds.recordKey,
      lastSyncedFingerprint: sha256(authA),
      updatedAt: new Date().toISOString(),
    });
    const idemCode = await sb.mgr.launchSession('codex', acc.id, ['-e', 'process.exit(0)'], {
      executable: process.execPath,
      onBeforeAdoptCoordinator: async () => {
        await sb.mgr.importCodexAuthRaw(authB, { activateLive: false });
      },
    });
    expect(idemCode).toBe(0);
    expect(await sb.mgr.vault.loadSecret('codex', acc.id)).toBe(authB);
    expect((await readCodexSessionManifest(sessionDir))?.lastSyncedFingerprint).toBe(sha256(authB));
    expect(fs.existsSync(path.join(sb.home, 'locks', 'tx-session.json'))).toBe(false);

    // Case 3: Vault load error inside coordinator fails closed and leaves state intact
    await sb.mgr.vault.saveSecret('codex', acc.id, authA);
    await writeCodexSessionManifest(sessionDir, {
      schemaVersion: 1,
      provider: 'codex',
      accountId: acc.id,
      recordKey: acc.externalIds.recordKey,
      lastSyncedFingerprint: sha256(authA),
      updatedAt: new Date().toISOString(),
    });
    let vaultLoads = 0;
    const loadSpy = vi.spyOn(sb.mgr.vault, 'loadSecret').mockImplementation(async (p, id) => {
      vaultLoads += 1;
      if (vaultLoads >= 2) {
        throw new AccswError('vault_error', 'simulated coordinator vault failure');
      }
      return authA;
    });
    try {
      await expect(
        sb.mgr.launchSession('codex', acc.id, ['-e', 'process.exit(0)'], {
          executable: process.execPath,
        }),
      ).rejects.toMatchObject({ code: 'vault_error' });
    } finally {
      loadSpy.mockRestore();
    }
    expect(await sb.mgr.vault.loadSecret('codex', acc.id)).toBe(authA);
    expect(await fsp.readFile(sessionAuthPath, 'utf8')).toBe(authB);

    // Case 4: Account removed OR workspace changed before coordinator commit -> aborts cleanly
    await sb.mgr.vault.saveSecret('codex', acc.id, authA);
    await expect(
      sb.mgr.launchSession('codex', acc.id, ['-e', 'process.exit(0)'], {
        executable: process.execPath,
        onBeforeAdoptCoordinator: async () => {
          await sb.mgr.registry.mutate((draft) => {
            const target = draft.accounts.find((a) => a.provider === 'codex' && a.id === acc.id);
            if (target) target.externalIds.chatgptAccountId = 'ws-mutated';
          });
        },
      }),
    ).rejects.toMatchObject({ code: 'state_conflict' });
    expect(await sb.mgr.vault.loadSecret('codex', acc.id)).toBe(authA);
    expect(await fsp.readFile(sessionAuthPath, 'utf8')).toBe(authB);

    await expect(
      sb.mgr.launchSession('codex', acc.id, ['-e', 'process.exit(0)'], {
        executable: process.execPath,
        onBeforeAdoptCoordinator: async () => {
          await sb.mgr.removeAccounts('codex', [acc.id]);
        },
      }),
    ).rejects.toMatchObject({ code: 'state_conflict' });
  });

  it('P0-3: repair --apply honors expectedVaultFingerprint, handles crash before manifest update, and guards legacy tx-session journals', async () => {
    const sb = await createSandbox('p03-repair');
    const baseExp = Math.floor(Date.now() / 1000) + 1_000;
    const authA = makeCodexAuthJson({
      email: 'p03@example.com',
      userId: 'user-p03',
      workspaceId: 'ws-p03',
      refreshToken: 'rt_p03_A',
      expSec: baseExp,
    });
    const authB = makeCodexAuthJson({
      email: 'p03@example.com',
      userId: 'user-p03',
      workspaceId: 'ws-p03',
      refreshToken: 'rt_p03_B',
      expSec: baseExp + 3_600,
    });
    const authC = makeCodexAuthJson({
      email: 'p03@example.com',
      userId: 'user-p03',
      workspaceId: 'ws-p03',
      refreshToken: 'rt_p03_C',
      expSec: baseExp + 7_200,
    });

    const acc = await sb.mgr.importCodexAuthRaw(authA, { activateLive: false });
    const sessionDir = getAccountSessionDir(sb.home, 'codex', acc.id);
    await fsp.mkdir(sessionDir, { recursive: true });
    await fsp.writeFile(path.join(sessionDir, 'auth.json'), authB, 'utf8');
    await writeCodexSessionManifest(sessionDir, {
      schemaVersion: 1,
      provider: 'codex',
      accountId: acc.id,
      recordKey: acc.externalIds.recordKey,
      lastSyncedFingerprint: sha256(authA),
      updatedAt: new Date().toISOString(),
    });

    // 1) Crash after vault write (B) and before manifest update (still A)
    const child = spawnSandboxScript(
      `
      import { AccountSwitchManager } from '${PROVIDERS_DIST_URL}';
      import { MemoryOsSecurityBackend } from '${CORE_DIST_URL}';
      const mgr = new AccountSwitchManager({ home: process.env.ACCSW_HOME, osSecurity: new MemoryOsSecurityBackend() });
      await mgr.launchSession('codex', ${JSON.stringify(acc.id)}, ['-e', 'process.exit(0)'], {
        executable: ${JSON.stringify(process.execPath)},
        onBeforeManifestUpdate: async () => {
          console.log('BEFORE_MANIFEST_READY');
          await new Promise(() => {});
        },
      });
      `,
      sb.env,
    );
    await waitForStdoutToken(child, 'BEFORE_MANIFEST_READY');
    child.kill('SIGKILL');
    await waitForExit(child);

    expect(await sb.mgr.vault.loadSecret('codex', acc.id)).toBe(authB);
    expect((await readCodexSessionManifest(sessionDir))?.lastSyncedFingerprint).toBe(sha256(authA));

    const repAfterVault = await sb.mgr.repair({ dryRun: false, provider: 'codex' });
    expect(repAfterVault.summary.applied).toBe(1);
    expect((await readCodexSessionManifest(sessionDir))?.lastSyncedFingerprint).toBe(sha256(authB));
    expect(fs.existsSync(path.join(sb.home, 'locks', 'tx-session.json'))).toBe(false);
    expect((await sb.mgr.repair({ dryRun: false, provider: 'codex' })).summary.applied).toBe(0);

    // 2) Journal has expectedVaultFingerprint=A, but vault updated to C -> repair refuses overwrite and preserves journal & C
    await sb.mgr.vault.saveSecret('codex', acc.id, authC);
    const conflictJournal: SessionSyncTxJournal = {
      schemaVersion: 1,
      txId: crypto.randomUUID(),
      kind: 'session_sync',
      provider: 'session',
      targetProvider: 'codex',
      accountId: acc.id,
      sessionDir,
      targetFingerprint: sha256(authB),
      expectedVaultFingerprint: sha256(authA),
      expectedRecordKey: acc.externalIds.recordKey,
      phase: 'syncing_vault',
      startedAt: new Date().toISOString(),
    };
    await createTxJournalIfAbsent(sb.home, conflictJournal);

    const dryConflict = await sb.mgr.repair({ dryRun: true, provider: 'codex' });
    expect(dryConflict.actions.some((a) => a.kind === 'reconcile_session' && a.status === 'skipped')).toBe(true);
    const applyConflict = await sb.mgr.repair({ dryRun: false, provider: 'codex' });
    expect(applyConflict.summary.failed).toBe(1);
    expect(await sb.mgr.vault.loadSecret('codex', acc.id)).toBe(authC);
    expect(fs.existsSync(path.join(sb.home, 'locks', 'tx-session.json'))).toBe(true);
    await fsp.rm(path.join(sb.home, 'locks', 'tx-session.json'), { force: true });

    // 3) Legacy journal WITHOUT expectedVaultFingerprint:
    //    3a) vault is still C (does not match manifest A) -> refuses overwrite!
    await writeCodexSessionManifest(sessionDir, {
      schemaVersion: 1,
      provider: 'codex',
      accountId: acc.id,
      recordKey: acc.externalIds.recordKey,
      lastSyncedFingerprint: sha256(authA),
      updatedAt: new Date().toISOString(),
    });
    const legacyJournal: SessionSyncTxJournal = {
      schemaVersion: 1,
      txId: crypto.randomUUID(),
      kind: 'session_sync',
      provider: 'session',
      targetProvider: 'codex',
      accountId: acc.id,
      sessionDir,
      targetFingerprint: sha256(authB),
      expectedRecordKey: acc.externalIds.recordKey,
      phase: 'syncing_vault',
      startedAt: new Date().toISOString(),
    };
    await createTxJournalIfAbsent(sb.home, legacyJournal);
    const legacyFail = await sb.mgr.repair({ dryRun: false, provider: 'codex' });
    expect(legacyFail.summary.failed).toBe(1);
    expect(await sb.mgr.vault.loadSecret('codex', acc.id)).toBe(authC);

    //    3b) vault equals manifest baseline A -> legacy recovery succeeds once, second repair is idempotent
    await sb.mgr.vault.saveSecret('codex', acc.id, authA);
    const legacyPass = await sb.mgr.repair({ dryRun: false, provider: 'codex' });
    expect(legacyPass.summary.applied).toBe(1);
    expect(await sb.mgr.vault.loadSecret('codex', acc.id)).toBe(authB);
    expect(fs.existsSync(path.join(sb.home, 'locks', 'tx-session.json'))).toBe(false);
    expect((await sb.mgr.repair({ dryRun: false, provider: 'codex' })).summary.applied).toBe(0);
  });

  it('P1a: renders consistent quotaDecision status, limiting scope, estimated reset, and stale/source across CLI JSON, CLI text, TUI summary, and Web helper', async () => {
    const sb = await createSandbox('p1a-surfaces');
    const now = Date.now();
    const resetIso = new Date(now + 1_800_000).toISOString();

    // Two Codex workspaces sharing same email + model-scoped + stale cache + wait-missing-reset cases
    const codexWs1 = await sb.mgr.importCodexAuthRaw(
      makeCodexAuthJson({
        email: 'shared@example.com',
        userId: 'user-shared',
        workspaceId: 'ws-alpha',
        refreshToken: 'rt_alpha',
      }),
      { alias: 'alpha', activateLive: false },
    );
    const codexWs2 = await sb.mgr.importCodexAuthRaw(
      makeCodexAuthJson({
        email: 'shared@example.com',
        userId: 'user-shared',
        workspaceId: 'ws-beta',
        refreshToken: 'rt_beta',
      }),
      { alias: 'beta', activateLive: false },
    );

    const claudeScoped = await sb.mgr.addClaudeToken('sk-ant-api03-p1a_scoped', {
      email: 'scoped@example.com',
    });
    const claudeMissingReset = await sb.mgr.addClaudeToken('sk-ant-api03-p1a_noreset', {
      email: 'noreset@example.com',
    });
    const claudeStaleEst = await sb.mgr.addClaudeToken('sk-ant-api03-p1a_staleest', {
      email: 'staleest@example.com',
    });

    await sb.mgr.registry.mutate((draft) => {
      draft.settings.autoswitch.model = 'all';
      draft.settings.autoswitch.weeklyThreshold = 75;
    });

    // Seed usage directly via UsageStore leases
    const seedOk = async (provider: 'codex' | 'claude', accountId: string, snap: Parameters<typeof sb.mgr.usageStore.recordSuccess>[2]) => {
      const r = await sb.mgr.usageStore.reserve(provider, accountId, { nowMs: now });
      await sb.mgr.usageStore.recordSuccess(provider, accountId, snap, {
        leaseId: r.leaseId,
        generation: r.generation,
        nowMs: now,
      });
    };

    await seedOk('codex', codexWs1.id, {
      provider: 'codex',
      accountId: codexWs1.id,
      fiveHour: { usedPct: 25, remainingPct: 75, resetsAt: resetIso },
      fetchedAt: new Date(now).toISOString(),
      source: 'api',
    });
    await seedOk('codex', codexWs2.id, {
      provider: 'codex',
      accountId: codexWs2.id,
      fiveHour: { usedPct: 95, remainingPct: 5, resetsAt: resetIso },
      fetchedAt: new Date(now).toISOString(),
      source: 'api',
    });
    await seedOk('claude', claudeScoped.id, {
      provider: 'claude',
      accountId: claudeScoped.id,
      fiveHour: { usedPct: 20, remainingPct: 80, resetsAt: resetIso },
      scopedModels: [{ name: 'Fable', usedPct: 85, remainingPct: 15, resetsAt: resetIso }],
      fetchedAt: new Date(now).toISOString(),
      source: 'api',
    });
    await seedOk('claude', claudeMissingReset.id, {
      provider: 'claude',
      accountId: claudeMissingReset.id,
      fiveHour: { usedPct: 100, remainingPct: 0 },
      fetchedAt: new Date(now).toISOString(),
      source: 'headers',
    });
    await seedOk('claude', claudeStaleEst.id, {
      provider: 'claude',
      accountId: claudeStaleEst.id,
      weekly: {
        usedPct: 70,
        remainingPct: 30,
        projectedExhaustionAt: resetIso,
      },
      fetchedAt: new Date(now - 2 * 3_600_000).toISOString(),
      source: 'api',
    });
    // Trigger 429 stale failure on claudeStaleEst (which has projectedExhaustionAt without fixed resetsAt -> nextResetEstimated: true)
    const rStale = await sb.mgr.usageStore.reserve('claude', claudeStaleEst.id, { force: true, nowMs: now });
    await sb.mgr.usageStore.recordFailure('claude', claudeStaleEst.id, 'http-429', {
      leaseId: rStale.leaseId,
      generation: rStale.generation,
      nowMs: now,
    });

    const state = await sb.mgr.getState({ offline: true });
    const allRows = [...state.providers.codex.accounts, ...state.providers.claude.accounts];

    // Check scoped model name on claudeScoped, separate workspace status on shared@example.com, stale+estimated on claudeStaleEst
    const rAlpha = allRows.find((r) => r.account.id === codexWs1.id)!;
    const rBeta = allRows.find((r) => r.account.id === codexWs2.id)!;
    const rScoped = allRows.find((r) => r.account.id === claudeScoped.id)!;
    const rNoReset = allRows.find((r) => r.account.id === claudeMissingReset.id)!;
    const rStaleEst = allRows.find((r) => r.account.id === claudeStaleEst.id)!;

    expect(rAlpha.quotaDecision?.status).toBe('ready');
    expect(rBeta.quotaDecision?.status).toBe('wait');
    expect(rScoped.quotaDecision?.status).toBe('wait');
    expect(rScoped.quotaDecision?.limitingScope).toBe('Fable');
    expect(rNoReset.quotaDecision?.status).toBe('wait');
    expect(rNoReset.quotaDecision?.nextResetAt).toBeUndefined();
    expect(rStaleEst.quotaDecision?.status).toBe('unknown');
    expect(rStaleEst.quotaDecision?.stale).toBe(true);

    for (const row of [rAlpha, rBeta, rScoped, rNoReset, rStaleEst]) {
      const cliPlain = formatQuotaDecisionPlain(row.quotaDecision, now);
      const tuiSummary = renderTuiDecisionSummary(row, now);
      const webDesc = describeQuotaDecision(row.quotaDecision, now);

      expect(webDesc).not.toBeNull();
      expect(cliPlain).toContain(row.quotaDecision!.status);
      expect(tuiSummary).toContain(cliPlain);
      expect(webDesc!.status).toBe(row.quotaDecision!.status);
      expect(cliPlain).toContain(webDesc!.detail);
    }

    expect(formatQuotaDecisionPlain(rScoped.quotaDecision, now)).toContain('Fable 85/75%');
    expect(describeQuotaDecision(rNoReset.quotaDecision, now)?.detail).toContain('reset unknown');
    expect(describeQuotaDecision(rStaleEst.quotaDecision, now)?.detail).toContain('stale');
    expect(describeQuotaDecision(rStaleEst.quotaDecision, now)?.detail).toContain('est.');
  });
});
