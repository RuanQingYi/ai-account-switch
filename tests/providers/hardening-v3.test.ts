import { spawn } from 'node:child_process';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  MemoryOsSecurityBackend,
  getLocksDir,
} from '../../packages/core/src/index.js';
import {
  AccountSwitchManager,
  MAX_TX_JOURNAL_BYTES,
  codexAccountIdFromRecordKey,
  getImportBeforeImagePath,
  getSwitchTxJournalPath,
  readValidatedTxJournal,
  resolveAntigravityLiveIdentity,
  resolveClaudeLiveIdentity,
  resolveCodexLiveIdentity,
  runDoctor,
  writeTxJournal,
} from '../../packages/providers/src/index.js';

function makeJwt(payload: Record<string, unknown>): string {
  const hdr = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${hdr}.${body}.sig`;
}

function makeCodexAuthJson(opts: {
  email?: string;
  userId?: string;
  workspaceId?: string;
  tokenAccountId?: string;
  accessToken?: string;
  refreshToken?: string;
  extraTokens?: Record<string, unknown>;
}): string {
  const authClaim: Record<string, unknown> = {};
  if (opts.userId) authClaim.chatgpt_user_id = opts.userId;
  if (opts.workspaceId) authClaim.chatgpt_account_id = opts.workspaceId;
  const idToken = makeJwt({
    ...(opts.email ? { email: opts.email } : {}),
    'https://api.openai.com/auth': authClaim,
  });
  const atJwt =
    opts.accessToken ??
    makeJwt({
      exp: Math.floor(Date.now() / 1000) + 3600,
      'https://api.openai.com/auth': authClaim,
    });
  return JSON.stringify({
    auth_mode: 'chatgpt',
    tokens: {
      id_token: idToken,
      access_token: atJwt,
      refresh_token: opts.refreshToken ?? 'rt_codex_dummy',
      ...(opts.tokenAccountId ? { account_id: opts.tokenAccountId } : {}),
      ...(opts.extraTokens ?? {}),
    },
  });
}

function makeAgyPayload(opts: {
  email: string;
  sub?: string;
  authMethod?: 'consumer' | 'gcp';
  projectId?: string;
}): string {
  const idToken = makeJwt({
    email: opts.email,
    ...(opts.sub ? { sub: opts.sub } : {}),
  });
  return JSON.stringify({
    token: {
      access_token: 'ya29.dummy_agy',
      token_type: 'Bearer',
      refresh_token: '1//dummy_agy',
    },
    auth_method: opts.authMethod ?? 'consumer',
    ...(opts.projectId ? { project_id: opts.projectId } : {}),
    id_token: idToken,
  });
}

const tempRoots: string[] = [];
const savedEnv = {
  ACCSW_HOME: process.env.ACCSW_HOME,
  ACCSW_VAULT_KEY_MODE: process.env.ACCSW_VAULT_KEY_MODE,
  ACCSW_OS_SECURITY_MODE: process.env.ACCSW_OS_SECURITY_MODE,
  CLAUDE_CONFIG_DIR: process.env.CLAUDE_CONFIG_DIR,
  CLAUDE_SECURESTORAGE_CONFIG_DIR: process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR,
  CODEX_HOME: process.env.CODEX_HOME,
  AGY_AUTH_AGY_TOKEN_FILE: process.env.AGY_AUTH_AGY_TOKEN_FILE,
  AGY_AUTH_STORAGE: process.env.AGY_AUTH_STORAGE,
  AGY_DESKTOP_HOME: process.env.AGY_DESKTOP_HOME,
};

async function createSandbox(label: string) {
  const root = await fsp.mkdtemp(path.join(os.tmpdir(), `accsw-v3-${label}-`));
  tempRoots.push(root);
  const home = path.join(root, 'accsw-home');
  const codexHome = path.join(root, 'codex-home');
  const claudeDir = path.join(root, 'claude-home');
  const agyTokenFile = path.join(root, 'agy-home', 'antigravity-oauth-token');
  const agyDesktopDir = path.join(root, 'agy-desktop-missing');
  await Promise.all([
    fsp.mkdir(home, { recursive: true }),
    fsp.mkdir(codexHome, { recursive: true }),
    fsp.mkdir(claudeDir, { recursive: true }),
    fsp.mkdir(path.dirname(agyTokenFile), { recursive: true }),
  ]);

  process.env.ACCSW_HOME = home;
  process.env.ACCSW_VAULT_KEY_MODE = 'file';
  process.env.ACCSW_OS_SECURITY_MODE = 'memory';
  process.env.CODEX_HOME = codexHome;
  process.env.CLAUDE_CONFIG_DIR = claudeDir;
  process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR = claudeDir;
  process.env.AGY_AUTH_AGY_TOKEN_FILE = agyTokenFile;
  process.env.AGY_AUTH_STORAGE = 'file';
  process.env.AGY_DESKTOP_HOME = agyDesktopDir;

  const sec = new MemoryOsSecurityBackend();
  const mgr = new AccountSwitchManager({ home, osSecurity: sec });
  return { root, home, codexHome, claudeDir, agyTokenFile, sec, mgr };
}

async function runCrashChild(scriptCode: string, env: NodeJS.ProcessEnv): Promise<{ code: number | null; stdout: string; stderr: string }> {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'accsw-child-'));
  tempRoots.push(dir);
  const scriptPath = path.join(dir, 'crash-worker.mjs');
  await fsp.writeFile(scriptPath, scriptCode, 'utf8');
  return await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [scriptPath], {
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => {
      stdout += String(d);
    });
    child.stderr.on('data', (d) => {
      stderr += String(d);
    });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

afterEach(async () => {
  vi.restoreAllMocks();
  for (const [k, v] of Object.entries(savedEnv)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  while (tempRoots.length > 0) {
    const dir = tempRoots.pop()!;
    await fsp.rm(dir, { recursive: true, force: true }).catch(() => {});
  }
});

describe('Final Hardening Review V3 (F01-F06, T01-T30)', () => {
  describe('F01: Strict Codex Recovery Identity (T01-T05)', () => {
    it('T01/T02: picks workspace B over same-email workspace A regardless of registry order when using recordKey fallback', async () => {
      const { home, codexHome, mgr } = await createSandbox('t01-t02');
      const liveRaw = makeCodexAuthJson({
        email: 'user@example.test',
        userId: 'user_shared',
        workspaceId: 'ws_B',
        tokenAccountId: 'ws_B',
      });
      await fsp.writeFile(path.join(codexHome, 'auth.json'), liveRaw, 'utf8');

      // Registry has A before B, and B has legacy custom id (so derived id(recordKey) != B.id) + missing recordKey
      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: 'cx_ws_a',
          provider: 'codex',
          slot: 1,
          email: 'user@example.test',
          authMethod: 'chatgpt',
          externalIds: {
            recordKey: 'user_shared::ws_A',
            chatgptUserId: 'user_shared',
            chatgptAccountId: 'ws_A',
          },
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.upsertAccount(reg, {
          id: 'cx_legacy_custom_b',
          provider: 'codex',
          slot: 2,
          email: 'user@example.test',
          authMethod: 'chatgpt',
          externalIds: {
            chatgptUserId: 'user_shared',
            chatgptAccountId: 'ws_B',
          },
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.setActiveAccount(reg, 'codex', 'cx_ws_a');
      });

      const regForward = await mgr.registry.load();
      const resForward = resolveCodexLiveIdentity(regForward.accounts, liveRaw);
      expect(resForward.status).toBe('matched');
      if (resForward.status === 'matched') {
        expect(resForward.assurance).toBe('verified');
        expect(resForward.account.id).toBe('cx_legacy_custom_b');
      }

      // T02: Reverse order [B, A] MUST return identical B
      const resReverse = resolveCodexLiveIdentity([...regForward.accounts].reverse(), liveRaw);
      expect(resReverse.status).toBe('matched');
      if (resReverse.status === 'matched') {
        expect(resReverse.account.id).toBe('cx_legacy_custom_b');
      }

      await writeTxJournal(home, {
        schemaVersion: 1,
        txId: 'tx-t01',
        kind: 'switch',
        provider: 'codex',
        fromAccountId: 'cx_ws_a',
        toAccountId: 'cx_legacy_custom_b',
        phase: 'committing',
        startedAt: '2026-12-06T00:00:00Z',
      });
      const report = await mgr.repair({ dryRun: false, migrateVault: false });
      expect(report.summary.applied).toBe(1);
      expect((await mgr.registry.load()).providers.codex.activeAccountId).toBe('cx_legacy_custom_b');
      expect((await readValidatedTxJournal(home, 'codex')).status).toBe('absent');
    });

    it('T03: treats conflicting recordKey vs workspace/user ID as conflict and preserves journal without mutating registry', async () => {
      const { home, codexHome, mgr } = await createSandbox('t03');
      const liveRaw = makeCodexAuthJson({
        email: 'user@example.test',
        userId: 'user_1',
        workspaceId: 'ws_B',
        tokenAccountId: 'ws_B',
      });
      await fsp.writeFile(path.join(codexHome, 'auth.json'), liveRaw, 'utf8');
      const derivedB = codexAccountIdFromRecordKey('user_1::ws_B');

      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: derivedB,
          provider: 'codex',
          slot: 1,
          email: 'user@example.test',
          authMethod: 'chatgpt',
          externalIds: {
            recordKey: 'user_1::ws_A', // Conflict with id / live ws_B
            chatgptUserId: 'user_1',
            chatgptAccountId: 'ws_A',
          },
          addedAt: '2026-12-01T00:00:00Z',
        });
      });

      await writeTxJournal(home, {
        schemaVersion: 1,
        txId: 'tx-t03',
        kind: 'switch',
        provider: 'codex',
        toAccountId: derivedB,
        phase: 'applying',
        startedAt: '2026-12-06T00:00:00Z',
      });

      const resolved = await mgr.resolveLiveIdentityReadOnly('codex', await mgr.registry.load());
      expect(resolved.status).toBe('conflict');

      const report = await mgr.repair({ dryRun: false, migrateVault: false });
      expect(report.summary.applied).toBe(0);
      expect(report.summary.skipped).toBe(1);
      expect((await mgr.registry.load()).providers.codex.activeAccountId).toBeUndefined();
      expect((await readValidatedTxJournal(home, 'codex')).status).toBe('valid');
    });

    it('T04: refuses email fallback when workspace ID is missing from live auth or user ID missing in registry', async () => {
      const { home, codexHome, mgr } = await createSandbox('t04');
      const liveMissingWs = makeCodexAuthJson({
        email: 'dup@example.test',
        userId: 'user_1',
      });
      await fsp.writeFile(path.join(codexHome, 'auth.json'), liveMissingWs, 'utf8');

      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: 'cx_1',
          provider: 'codex',
          slot: 1,
          email: 'dup@example.test',
          authMethod: 'chatgpt',
          externalIds: { chatgptAccountId: 'ws_1', chatgptUserId: 'user_1' },
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.upsertAccount(reg, {
          id: 'cx_2',
          provider: 'codex',
          slot: 2,
          email: 'dup@example.test',
          authMethod: 'chatgpt',
          externalIds: { chatgptAccountId: 'ws_2', chatgptUserId: 'user_1' },
          addedAt: '2026-12-01T00:00:00Z',
        });
      });

      await writeTxJournal(home, {
        schemaVersion: 1,
        txId: 'tx-t04',
        kind: 'switch',
        provider: 'codex',
        toAccountId: 'cx_2',
        phase: 'committing',
        startedAt: '2026-12-06T00:00:00Z',
      });

      const resolved = await mgr.resolveLiveIdentityReadOnly('codex', await mgr.registry.load());
      expect(resolved.status).toBe('unmatched');

      const report = await mgr.repair({ dryRun: false, migrateVault: false });
      expect(report.summary.applied).toBe(0);
      expect((await mgr.registry.load()).providers.codex.activeAccountId).toBeUndefined();
      expect((await readValidatedTxJournal(home, 'codex')).status).toBe('valid');
    });

    it('T05: rejects duplicate strong identity accounts as ambiguous', async () => {
      const { home, codexHome, mgr } = await createSandbox('t05');
      const liveRaw = makeCodexAuthJson({
        email: 'user@example.test',
        userId: 'user_dup',
        workspaceId: 'ws_dup',
        tokenAccountId: 'ws_dup',
      });
      await fsp.writeFile(path.join(codexHome, 'auth.json'), liveRaw, 'utf8');

      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: 'cx_dup_1',
          provider: 'codex',
          slot: 1,
          email: 'user@example.test',
          authMethod: 'chatgpt',
          externalIds: {
            recordKey: 'user_dup::ws_dup',
            chatgptUserId: 'user_dup',
            chatgptAccountId: 'ws_dup',
          },
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.upsertAccount(reg, {
          id: 'cx_dup_2',
          provider: 'codex',
          slot: 2,
          email: 'user@example.test',
          authMethod: 'chatgpt',
          externalIds: {
            chatgptUserId: 'user_dup',
            chatgptAccountId: 'ws_dup',
          },
          addedAt: '2026-12-01T00:00:00Z',
        });
      });

      await writeTxJournal(home, {
        schemaVersion: 1,
        txId: 'tx-t05',
        kind: 'switch',
        provider: 'codex',
        toAccountId: 'cx_dup_1',
        phase: 'committing',
        startedAt: '2026-12-06T00:00:00Z',
      });

      const resolved = await mgr.resolveLiveIdentityReadOnly('codex', await mgr.registry.load());
      expect(resolved.status).toBe('ambiguous');
      const report = await mgr.repair({ dryRun: false, migrateVault: false });
      expect(report.summary.applied).toBe(0);
      expect((await readValidatedTxJournal(home, 'codex')).status).toBe('valid');
    });
  });

  describe('F02: Recovery Locking & Transaction Ownership (T06-T10)', () => {
    it('T06: repair waiting for lock does NOT overwrite registry or delete new writer tx journal', async () => {
      const { home, codexHome, mgr } = await createSandbox('t06');
      const rawA = makeCodexAuthJson({ email: 'a@test.local', userId: 'uA', workspaceId: 'wA', tokenAccountId: 'wA' });
      const rawB = makeCodexAuthJson({ email: 'b@test.local', userId: 'uB', workspaceId: 'wB', tokenAccountId: 'wB' });
      const idA = codexAccountIdFromRecordKey('uA::wA');
      const idB = codexAccountIdFromRecordKey('uB::wB');
      await fsp.writeFile(path.join(codexHome, 'auth.json'), rawB, 'utf8');

      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: idA,
          provider: 'codex',
          slot: 1,
          email: 'a@test.local',
          authMethod: 'chatgpt',
          externalIds: { recordKey: 'uA::wA', chatgptUserId: 'uA', chatgptAccountId: 'wA' },
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.upsertAccount(reg, {
          id: idB,
          provider: 'codex',
          slot: 2,
          email: 'b@test.local',
          authMethod: 'chatgpt',
          externalIds: { recordKey: 'uB::wB', chatgptUserId: 'uB', chatgptAccountId: 'wB' },
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.setActiveAccount(reg, 'codex', idA);
      });

      await writeTxJournal(home, {
        schemaVersion: 1,
        txId: 'tx-old-preview',
        kind: 'switch',
        provider: 'codex',
        fromAccountId: idA,
        toAccountId: idB,
        phase: 'committing',
        startedAt: '2026-12-06T00:00:00Z',
      });

      const report = await mgr.repair({
        dryRun: false,
        migrateVault: false,
        onBeforeReconcileLock: async () => {
          // Concurrent writer starts new transaction while repair waits for lock
          await fsp.writeFile(path.join(codexHome, 'auth.json'), rawA, 'utf8');
          await writeTxJournal(home, {
            schemaVersion: 1,
            txId: 'tx-new-owner',
            kind: 'switch',
            provider: 'codex',
            fromAccountId: idB,
            toAccountId: idA,
            phase: 'applying',
            startedAt: new Date().toISOString(),
          });
        },
      });

      expect(report.summary.applied).toBe(0);
      expect(report.actions[0]?.status).toBe('skipped');
      expect((await mgr.registry.load()).providers.codex.activeAccountId).toBe(idA);
      const currentTx = await readValidatedTxJournal(home, 'codex');
      expect(currentTx.status).toBe('valid');
      if (currentTx.status === 'valid') {
        expect(currentTx.journal.txId).toBe('tx-new-owner');
      }
    });

    it('T07: re-reads registry under lock and aborts when target account was removed after preview', async () => {
      const { home, codexHome, mgr } = await createSandbox('t07');
      const rawB = makeCodexAuthJson({ email: 'b@test.local', userId: 'uB', workspaceId: 'wB', tokenAccountId: 'wB' });
      const idB = codexAccountIdFromRecordKey('uB::wB');
      await fsp.writeFile(path.join(codexHome, 'auth.json'), rawB, 'utf8');

      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: idB,
          provider: 'codex',
          slot: 1,
          email: 'b@test.local',
          authMethod: 'chatgpt',
          externalIds: { recordKey: 'uB::wB', chatgptUserId: 'uB', chatgptAccountId: 'wB' },
          addedAt: '2026-12-01T00:00:00Z',
        });
      });

      await writeTxJournal(home, {
        schemaVersion: 1,
        txId: 'tx-t07',
        kind: 'switch',
        provider: 'codex',
        toAccountId: idB,
        phase: 'committing',
        startedAt: '2026-12-06T00:00:00Z',
      });

      const report = await mgr.repair({
        dryRun: false,
        migrateVault: false,
        onBeforeReconcileLock: async () => {
          await mgr.registry.mutate((reg) => {
            reg.accounts = reg.accounts.filter((a) => a.id !== idB);
          });
        },
      });

      expect(report.summary.applied).toBe(0);
      expect(report.actions[0]?.status).toBe('skipped');
      expect((await mgr.registry.load()).providers.codex.activeAccountId).toBeUndefined();
      expect((await readValidatedTxJournal(home, 'codex')).status).toBe('valid');
    });

    it('T08: keeps journal intact when live credential changes to mismatched identity before lock acquire', async () => {
      const { home, codexHome, mgr } = await createSandbox('t08');
      const rawB = makeCodexAuthJson({ email: 'b@test.local', userId: 'uB', workspaceId: 'wB', tokenAccountId: 'wB' });
      const rawStranger = makeCodexAuthJson({ email: 'stranger@test.local', userId: 'uZ', workspaceId: 'wZ', tokenAccountId: 'wZ' });
      const idB = codexAccountIdFromRecordKey('uB::wB');
      await fsp.writeFile(path.join(codexHome, 'auth.json'), rawB, 'utf8');

      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: idB,
          provider: 'codex',
          slot: 1,
          email: 'b@test.local',
          authMethod: 'chatgpt',
          externalIds: { recordKey: 'uB::wB', chatgptUserId: 'uB', chatgptAccountId: 'wB' },
          addedAt: '2026-12-01T00:00:00Z',
        });
      });

      await writeTxJournal(home, {
        schemaVersion: 1,
        txId: 'tx-t08',
        kind: 'switch',
        provider: 'codex',
        toAccountId: idB,
        phase: 'committing',
        startedAt: '2026-12-06T00:00:00Z',
      });

      const report = await mgr.repair({
        dryRun: false,
        migrateVault: false,
        onBeforeReconcileLock: async () => {
          await fsp.writeFile(path.join(codexHome, 'auth.json'), rawStranger, 'utf8');
        },
      });

      expect(report.summary.applied).toBe(0);
      expect(report.actions[0]?.status).toBe('skipped');
      expect((await readValidatedTxJournal(home, 'codex')).status).toBe('valid');
    });

    it('T09: failed journal cleanup after commit leaves retry idempotent without touching other tx', async () => {
      const { home, codexHome, claudeDir, mgr } = await createSandbox('t09');
      const rawB = makeCodexAuthJson({ email: 'b@test.local', userId: 'uB', workspaceId: 'wB', tokenAccountId: 'wB' });
      const idB = codexAccountIdFromRecordKey('uB::wB');
      await fsp.writeFile(path.join(codexHome, 'auth.json'), rawB, 'utf8');

      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: idB,
          provider: 'codex',
          slot: 1,
          email: 'b@test.local',
          authMethod: 'chatgpt',
          externalIds: { recordKey: 'uB::wB', chatgptUserId: 'uB', chatgptAccountId: 'wB' },
          addedAt: '2026-12-01T00:00:00Z',
        });
      });

      await writeTxJournal(home, {
        schemaVersion: 1,
        txId: 'tx-t09',
        kind: 'switch',
        provider: 'codex',
        toAccountId: idB,
        phase: 'committing',
        startedAt: '2026-12-06T00:00:00Z',
      });
      // Unrelated claude tx journal should stay untouched
      await fsp.mkdir(claudeDir, { recursive: true });
      await writeTxJournal(home, {
        schemaVersion: 1,
        txId: 'tx-other-claude',
        kind: 'switch',
        provider: 'claude',
        toAccountId: 'cc_missing',
        phase: 'needs_recovery',
        startedAt: '2026-12-06T00:00:00Z',
      });

      const firstAttempt = await mgr.repair({
        dryRun: false,
        migrateVault: false,
        provider: 'codex',
        onBeforeJournalCleanup: async () => {
          throw new Error('simulated crash before unlink');
        },
      });
      expect(firstAttempt.summary.failed).toBe(1);
      expect((await mgr.registry.load()).providers.codex.activeAccountId).toBe(idB);
      expect((await readValidatedTxJournal(home, 'codex')).status).toBe('valid');

      // Retry succeeds idempotently
      const retryAttempt = await mgr.repair({
        dryRun: false,
        migrateVault: false,
        provider: 'codex',
      });
      expect(retryAttempt.summary.applied).toBe(1);
      expect((await mgr.registry.load()).providers.codex.activeAccountId).toBe(idB);
      expect((await readValidatedTxJournal(home, 'codex')).status).toBe('absent');

      const other = await readValidatedTxJournal(home, 'claude');
      expect(other.status).toBe('valid');
    });

    it('T10: dry-run mutates zero state and apply revalidates before committing', async () => {
      const { home, codexHome, mgr } = await createSandbox('t10');
      const rawB = makeCodexAuthJson({ email: 'b@test.local', userId: 'uB', workspaceId: 'wB', tokenAccountId: 'wB' });
      const idB = codexAccountIdFromRecordKey('uB::wB');
      await fsp.writeFile(path.join(codexHome, 'auth.json'), rawB, 'utf8');

      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: idB,
          provider: 'codex',
          slot: 1,
          email: 'b@test.local',
          authMethod: 'chatgpt',
          externalIds: { recordKey: 'uB::wB', chatgptUserId: 'uB', chatgptAccountId: 'wB' },
          addedAt: '2026-12-01T00:00:00Z',
        });
      });
      await writeTxJournal(home, {
        schemaVersion: 1,
        txId: 'tx-t10',
        kind: 'switch',
        provider: 'codex',
        toAccountId: idB,
        phase: 'committing',
        startedAt: '2026-12-06T00:00:00Z',
      });

      const dry = await mgr.repair({ dryRun: true, migrateVault: false });
      expect(dry.summary.planned).toBe(1);
      expect((await mgr.registry.load()).providers.codex.activeAccountId).toBeUndefined();
      expect((await readValidatedTxJournal(home, 'codex')).status).toBe('valid');

      const apply = await mgr.repair({ dryRun: false, migrateVault: false });
      expect(apply.summary.applied).toBe(1);
      expect((await mgr.registry.load()).providers.codex.activeAccountId).toBe(idB);
      expect((await readValidatedTxJournal(home, 'codex')).status).toBe('absent');
    });
  });

  describe('F03: Verified Preset Compensation (T11-T15)', () => {
    async function seedPresetSandbox(label: string) {
      const sb = await createSandbox(label);
      const { mgr, claudeDir, codexHome, agyTokenFile, sec } = sb;

      const c1 = JSON.stringify({ credentialsRaw: 'sk-ant-api03-11111111111111', primaryApiKey: 'sk-ant-api03-11111111111111' });
      const c2 = JSON.stringify({ credentialsRaw: 'sk-ant-api03-22222222222222', primaryApiKey: 'sk-ant-api03-22222222222222' });
      const x1 = makeCodexAuthJson({ email: 'x1@test.local', userId: 'ux1', workspaceId: 'wx1', tokenAccountId: 'wx1' });
      const x2 = makeCodexAuthJson({ email: 'x2@test.local', userId: 'ux2', workspaceId: 'wx2', tokenAccountId: 'wx2' });
      const a1 = makeAgyPayload({ email: 'a1@gmail.com', sub: 'sub-a1' });
      const a2 = makeAgyPayload({ email: 'a2@gmail.com', sub: 'sub-a2' });

      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: 'cc_1',
          provider: 'claude',
          slot: 1,
          email: 'c1@test.local',
          authMethod: 'apikey',
          externalIds: {},
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.upsertAccount(reg, {
          id: 'cc_2',
          provider: 'claude',
          slot: 2,
          email: 'c2@test.local',
          authMethod: 'apikey',
          externalIds: {},
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.upsertAccount(reg, {
          id: codexAccountIdFromRecordKey('ux1::wx1'),
          provider: 'codex',
          slot: 1,
          email: 'x1@test.local',
          authMethod: 'chatgpt',
          externalIds: { recordKey: 'ux1::wx1', chatgptUserId: 'ux1', chatgptAccountId: 'wx1' },
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.upsertAccount(reg, {
          id: codexAccountIdFromRecordKey('ux2::wx2'),
          provider: 'codex',
          slot: 2,
          email: 'x2@test.local',
          authMethod: 'chatgpt',
          externalIds: { recordKey: 'ux2::wx2', chatgptUserId: 'ux2', chatgptAccountId: 'wx2' },
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.upsertAccount(reg, {
          id: 'agy_1',
          provider: 'antigravity',
          slot: 1,
          email: 'a1@gmail.com',
          authMethod: 'consumer',
          externalIds: { sub: 'sub-a1' },
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.upsertAccount(reg, {
          id: 'agy_2',
          provider: 'antigravity',
          slot: 2,
          email: 'a2@gmail.com',
          authMethod: 'consumer',
          externalIds: { sub: 'sub-a2' },
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.setActiveAccount(reg, 'claude', 'cc_1');
        mgr.registry.setActiveAccount(reg, 'codex', codexAccountIdFromRecordKey('ux1::wx1'));
        mgr.registry.setActiveAccount(reg, 'antigravity', 'agy_1');
        mgr.registry.upsertPreset(reg, {
          name: 'all-switch',
          targets: {
            claude: 'cc_2',
            codex: codexAccountIdFromRecordKey('ux2::wx2'),
            antigravity: 'agy_2',
          },
        });
      });

      await mgr.vault.saveSecret('claude', 'cc_1', c1);
      await mgr.vault.saveSecret('claude', 'cc_2', c2);
      await mgr.vault.saveSecret('codex', codexAccountIdFromRecordKey('ux1::wx1'), x1);
      await mgr.vault.saveSecret('codex', codexAccountIdFromRecordKey('ux2::wx2'), x2);
      await mgr.vault.saveSecret('antigravity', 'agy_1', a1);
      await mgr.vault.saveSecret('antigravity', 'agy_2', a2);

      // Write live stores matching prior state cc_1, x1, a1 (Claude API key lives in .claude.json primaryApiKey)
      await fsp.writeFile(
        path.join(claudeDir, '.claude.json'),
        JSON.stringify({ primaryApiKey: 'sk-ant-api03-11111111111111' }),
        'utf8',
      );
      await fsp.writeFile(path.join(codexHome, 'auth.json'), x1, 'utf8');
      await fsp.writeFile(agyTokenFile, a1, 'utf8');

      return { ...sb, c1, c2, x1, x2, a1, a2 };
    }

    it('T11: step 1 ok then step 2 deferred stops step 3 and verifies reverse compensation', async () => {
      const { home, mgr } = await seedPresetSandbox('t11');
      const agySpy = vi.spyOn(mgr.antigravity, 'switchToAccount');
      vi.spyOn(mgr.codex, 'switchToAccount').mockResolvedValueOnce({
        provider: 'codex',
        switched: false,
        fromAccountId: codexAccountIdFromRecordKey('ux1::wx1'),
        toAccountId: codexAccountIdFromRecordKey('ux2::wx2'),
        toLabel: 'x2@test.local',
        impact: 'hot',
        reason: 'desktop_running_deferred',
        warnings: [],
      });

      await expect(mgr.applyPreset('all-switch')).rejects.toThrow(
        /desktop_running_deferred.*rolled back \(verified\)/i,
      );
      expect(agySpy).toHaveBeenCalledTimes(0); // Step 3 stopped cleanly after step 2 deferred!
      const regAfter = await mgr.registry.load();
      expect(regAfter.providers.claude.activeAccountId).toBe('cc_1');
      expect(regAfter.providers.codex.activeAccountId).toBe(codexAccountIdFromRecordKey('ux1::wx1'));
      expect(regAfter.providers.antigravity.activeAccountId).toBe('agy_1');
      expect((await readValidatedTxJournal(home, 'preset')).status).toBe('absent');
    });

    it('T12: when compensation returns switched=false and live remains wrong, never claims rolled_back and keeps evidence', async () => {
      const { home, mgr } = await seedPresetSandbox('t12');
      // Only test claude + codex: make codex defer so claude needs compensation, then block claude compensation
      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertPreset(reg, {
          name: 'two-step',
          targets: {
            claude: 'cc_2',
            codex: codexAccountIdFromRecordKey('ux2::wx2'),
          },
        });
      });

      const claudeOrig = mgr.claude.switchToAccount.bind(mgr.claude);
      vi.spyOn(mgr.claude, 'switchToAccount')
        .mockImplementationOnce(claudeOrig) // forward ok
        .mockResolvedValueOnce({
          // compensation fails to switch cleanly
          provider: 'claude',
          switched: false,
          fromAccountId: 'cc_2',
          toAccountId: 'cc_1',
          toLabel: 'c1@test.local',
          impact: 'hot',
          reason: 'locked_out',
          warnings: [],
        });
      vi.spyOn(mgr.codex, 'switchToAccount').mockResolvedValueOnce({
        provider: 'codex',
        switched: false,
        fromAccountId: codexAccountIdFromRecordKey('ux1::wx1'),
        toAccountId: codexAccountIdFromRecordKey('ux2::wx2'),
        toLabel: 'x2@test.local',
        impact: 'hot',
        reason: 'desktop_running_deferred',
        warnings: [],
      });

      let caughtMsg = '';
      try {
        await mgr.applyPreset('two-step');
      } catch (err) {
        caughtMsg = err instanceof Error ? err.message : String(err);
      }
      expect(caughtMsg).toContain('needs_recovery');
      expect(caughtMsg).not.toContain('rolled back');

      const txRes = await readValidatedTxJournal(home, 'preset');
      expect(txRes.status).toBe('valid');
      if (txRes.status === 'valid' && txRes.journal.kind === 'preset') {
        expect(txRes.journal.phase).toBe('needs_recovery');
      }
    });

    it('T13: already-active verified step succeeds as no-op and is not falsely rolled back when later step fails', async () => {
      const { home, mgr } = await seedPresetSandbox('t13');
      // claude target is cc_1 (already active + verified live); codex switches x1 -> x2; antigravity fails
      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertPreset(reg, {
          name: 'noop-first',
          targets: {
            claude: 'cc_1',
            codex: codexAccountIdFromRecordKey('ux2::wx2'),
            antigravity: 'agy_2',
          },
        });
      });
      const claudeSwitchSpy = vi.spyOn(mgr.claude, 'switchToAccount');
      vi.spyOn(mgr.antigravity, 'switchToAccount').mockResolvedValueOnce({
        provider: 'antigravity',
        switched: false,
        toAccountId: 'agy_2',
        toLabel: 'a2@gmail.com',
        impact: 'relaunch_desktop',
        reason: 'desktop_running_deferred',
        warnings: [],
      });

      let errMsg = '';
      try {
        await mgr.applyPreset('noop-first');
      } catch (err) {
        errMsg = err instanceof Error ? err.message : String(err);
      }
      expect(claudeSwitchSpy).toHaveBeenCalledTimes(0); // Neither forward nor spurious compensation ran on claude!
      expect(errMsg).toContain('codex: rolled back (verified)');
      expect(errMsg).not.toContain('claude:');
      expect((await readValidatedTxJournal(home, 'preset')).status).toBe('absent');

      // Pure no-op preset succeeds with verified already_active results
      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertPreset(reg, {
          name: 'pure-noop',
          targets: { claude: 'cc_1' },
        });
      });
      const noopRes = await mgr.applyPreset('pure-noop');
      expect(noopRes).toHaveLength(1);
      expect(noopRes[0]?.switched).toBe(false);
      expect(noopRes[0]?.reason).toBe('already_active');
    });

    it('T14: unknown or absent prior state refuses blind rollback and records needs_recovery', async () => {
      const { home, claudeDir, mgr } = await seedPresetSandbox('t14');
      // Remove claude live credential -> priorStatus becomes 'absent'
      await fsp.rm(path.join(claudeDir, '.credentials.json'), { force: true });
      await fsp.rm(path.join(claudeDir, '.claude.json'), { force: true });

      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertPreset(reg, {
          name: 'unknown-prior',
          targets: {
            claude: 'cc_2',
            antigravity: 'agy_2',
          },
        });
      });
      vi.spyOn(mgr.antigravity, 'switchToAccount').mockResolvedValueOnce({
        provider: 'antigravity',
        switched: false,
        toAccountId: 'agy_2',
        toLabel: 'a2@gmail.com',
        impact: 'relaunch_desktop',
        reason: 'desktop_running_deferred',
        warnings: [],
      });

      await expect(mgr.applyPreset('unknown-prior')).rejects.toThrow(/needs_recovery/i);
      const txRes = await readValidatedTxJournal(home, 'preset');
      expect(txRes.status).toBe('valid');
      if (txRes.status === 'valid' && txRes.journal.kind === 'preset') {
        expect(txRes.journal.phase).toBe('needs_recovery');
      }
    });

    it('T15: detects crash between preset steps, blocks concurrent mutation, and recovers via repair', async () => {
      const { home, mgr } = await seedPresetSandbox('t15');
      await expect(
        mgr.applyPreset('all-switch', {
          onStepComplete: ({ stepIndex }) => {
            if (stepIndex === 0) throw new Error('simulated crash between steps');
          },
        }),
      ).rejects.toThrow(/simulated crash between steps/);

      // Assert directly on the persisted tx-preset.json left by the crash
      const crashedTx = await readValidatedTxJournal(home, 'preset');
      expect(crashedTx.status).toBe('valid');
      if (crashedTx.status === 'valid' && crashedTx.journal.kind === 'preset') {
        expect(crashedTx.journal.phase).toBe('applying');
        expect(crashedTx.journal.steps[0]?.status).toBe('applied_verified');
        expect(crashedTx.journal.steps[1]?.status).toBe('pending');
      }

      const doc = await mgr.doctor();
      expect(doc.checks.find((c) => c.id === 'recovery-tx-preset')).toBeDefined();

      // Blocked until recovered
      await expect(mgr.switchAccount('claude', 'cc_1')).rejects.toThrow(/Pending preset transaction/i);

      const rep = await mgr.repair({ dryRun: false, migrateVault: false });
      const presetAction = rep.actions.find((a) => a.kind === 'reconcile_preset');
      expect(presetAction?.status).toBe('applied');
      expect((await mgr.registry.load()).providers.claude.activeAccountId).toBe('cc_1');
      expect((await readValidatedTxJournal(home, 'preset')).status).toBe('absent');
    });
  });

  describe('F04: Durable Import Transaction & Crash Recovery (T16-T22)', () => {
    it('T16/T19: records verified absent marker and rolls back multiple vault writes cleanly when registry commit fails', async () => {
      const { home, mgr } = await createSandbox('t16-t19');
      const priorSecret = JSON.stringify({ credentialsRaw: 'sk-ant-api03-existing1111', primaryApiKey: 'sk-ant-api03-existing1111' });
      const updatedSecret = JSON.stringify({ credentialsRaw: 'sk-ant-api03-updated2222', primaryApiKey: 'sk-ant-api03-updated2222' });
      const brandNewSecret = JSON.stringify({ credentialsRaw: 'sk-ant-api03-brandnew3333', primaryApiKey: 'sk-ant-api03-brandnew3333' });

      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: 'cc_exist',
          provider: 'claude',
          slot: 1,
          email: 'exist@test.local',
          authMethod: 'apikey',
          externalIds: {},
          addedAt: '2026-12-01T00:00:00Z',
        });
      });
      await mgr.vault.saveSecret('claude', 'cc_exist', priorSecret);

      const bundle = JSON.stringify({
        version: 1,
        entries: [
          {
            account: {
              id: 'cc_exist',
              provider: 'claude',
              slot: 1,
              email: 'exist@test.local',
              authMethod: 'apikey',
              externalIds: {},
              addedAt: '2026-12-01T00:00:00Z',
            },
            secret: updatedSecret,
          },
          {
            account: {
              id: 'cc_new',
              provider: 'claude',
              slot: 2,
              email: 'new@test.local',
              authMethod: 'apikey',
              externalIds: {},
              addedAt: '2026-12-01T00:00:00Z',
            },
            secret: brandNewSecret,
          },
        ],
      });

      vi.spyOn(mgr.registry, 'mutate').mockRejectedValueOnce(new Error('disk full on registry mutate'));

      await expect(
        mgr.importBundle({
          rawContent: bundle,
          force: true,
        }),
      ).rejects.toThrow(/disk full/i);

      // Existing restored cleanly & new entry deleted cleanly (T16 + T19)
      expect(await mgr.vault.loadSecret('claude', 'cc_exist')).toBe(priorSecret);
      expect(await mgr.vault.loadSecret('claude', 'cc_new')).toBeNull();
      expect((await mgr.registry.load()).accounts.some((a) => a.id === 'cc_new')).toBe(false);
      expect((await readValidatedTxJournal(home, 'import')).status).toBe('absent');
    });

    it('T17: corrupt/unreadable prior vault secret aborts import before mutating any entry or registry', async () => {
      const { home, mgr } = await createSandbox('t17');
      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: 'cc_corrupt',
          provider: 'claude',
          slot: 1,
          email: 'corrupt@test.local',
          authMethod: 'apikey',
          externalIds: {},
          addedAt: '2026-12-01T00:00:00Z',
        });
      });
      // Write corrupt vault ciphertext that fails decryption cleanly
      const snapPath = mgr.vault.snapshotPath('claude', 'cc_corrupt');
      await fsp.mkdir(path.dirname(snapPath), { recursive: true });
      await fsp.writeFile(snapPath, 'accsw-vault:v2:CORRUPT_CIPHERTEXT_PAYLOAD\n', 'utf8');

      const saveSpy = vi.spyOn(mgr.vault, 'saveSecret');
      await expect(
        mgr.importBundle({
          force: true,
          rawContent: JSON.stringify({
            version: 1,
            entries: [
              {
                account: {
                  id: 'cc_clean_first',
                  provider: 'claude',
                  slot: 2,
                  email: 'first@test.local',
                  authMethod: 'apikey',
                  externalIds: {},
                  addedAt: '2026-12-01T00:00:00Z',
                },
                secret: JSON.stringify({ credentialsRaw: 'sk-ant-api03-clean1111111' }),
              },
              {
                account: {
                  id: 'cc_corrupt',
                  provider: 'claude',
                  slot: 1,
                  email: 'corrupt@test.local',
                  authMethod: 'apikey',
                  externalIds: {},
                  addedAt: '2026-12-01T00:00:00Z',
                },
                secret: JSON.stringify({ credentialsRaw: 'sk-ant-api03-overwrite222' }),
              },
            ],
          }),
        }),
      ).rejects.toThrow();

      expect(saveSpy).toHaveBeenCalledTimes(0); // Never wrote cc_clean_first before failing preflight read!
      expect((await mgr.registry.load()).accounts.some((a) => a.id === 'cc_clean_first')).toBe(false);
      expect((await readValidatedTxJournal(home, 'import')).status).toBe('absent');
    });

    it('T18: real subprocess crash after vault write before registry commit recovers before-state on repair', async () => {
      const { home, mgr } = await createSandbox('t18');
      const providersDist = pathToFileURL(path.resolve('packages/providers/dist/index.js')).href;
      const coreDist = pathToFileURL(path.resolve('packages/core/dist/index.js')).href;

      const codexAuth = makeCodexAuthJson({ email: 'crash1@test.local', userId: 'uC1', workspaceId: 'wC1', tokenAccountId: 'wC1' });
      const childScript = `
        import { AccountSwitchManager } from ${JSON.stringify(providersDist)};
        import { MemoryOsSecurityBackend } from ${JSON.stringify(coreDist)};
        const mgr = new AccountSwitchManager({ home: ${JSON.stringify(home)}, osSecurity: new MemoryOsSecurityBackend() });
        await mgr.importBundle({
          rawContent: ${JSON.stringify(codexAuth)},
          providerHint: 'codex',
          onCheckpoint: (stage) => {
            if (stage === 'after_vault_write') process.exit(42);
          },
        });
      `;
      const res = await runCrashChild(childScript, { ACCSW_HOME: home, ACCSW_VAULT_KEY_MODE: 'file', ACCSW_OS_SECURITY_MODE: 'memory' });
      expect(res.code).toBe(42);

      // Fresh manager process detects pending import + encrypted before-image
      const freshMgr = new AccountSwitchManager({ home, osSecurity: new MemoryOsSecurityBackend() });
      const doc = await freshMgr.doctor();
      expect(doc.checks.find((c) => c.id === 'recovery-tx-import')).toBeDefined();
      expect(doc.checks.find((c) => c.id === 'recovery-import-before-image')).toBeDefined();

      const dry = await freshMgr.repair({ dryRun: true, migrateVault: false });
      expect(dry.actions.find((a) => a.kind === 'reconcile_import')?.status).toBe('planned');

      const rep = await freshMgr.repair({ dryRun: false, migrateVault: false });
      const importAct = rep.actions.find((a) => a.kind === 'reconcile_import');
      expect(importAct?.status).toBe('applied');

      // Before-state restored: codex account NOT present in vault or registry; journal & before-image cleaned up
      const expectedId = codexAccountIdFromRecordKey('uC1::wC1');
      expect(await freshMgr.vault.loadSecret('codex', expectedId)).toBeNull();
      expect((await freshMgr.registry.load()).accounts.some((a) => a.id === expectedId)).toBe(false);
      expect((await readValidatedTxJournal(home, 'import')).status).toBe('absent');
    });

    it('T20: failed rollback keeps pending import journal + encrypted before-image without secret leaks, then repair finishes recovery', async () => {
      const { home, mgr } = await createSandbox('t20');
      const priorSecret = JSON.stringify({ credentialsRaw: 'sk-ant-api03-keepsecret9999', primaryApiKey: 'sk-ant-api03-keepsecret9999' });
      const newSecret = JSON.stringify({ credentialsRaw: 'sk-ant-api03-newsecret8888', primaryApiKey: 'sk-ant-api03-newsecret8888' });
      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: 'cc_rb_fail',
          provider: 'claude',
          slot: 1,
          email: 'rb@test.local',
          authMethod: 'apikey',
          externalIds: {},
          addedAt: '2026-12-01T00:00:00Z',
        });
      });
      await mgr.vault.saveSecret('claude', 'cc_rb_fail', priorSecret);

      vi.spyOn(mgr.registry, 'mutate').mockRejectedValueOnce(new Error('registry failure'));

      await expect(
        mgr.importBundle({
          force: true,
          rawContent: JSON.stringify({
            version: 1,
            entries: [
              {
                account: {
                  id: 'cc_rb_fail',
                  provider: 'claude',
                  slot: 1,
                  email: 'rb@test.local',
                  authMethod: 'apikey',
                  externalIds: {},
                  addedAt: '2026-12-01T00:00:00Z',
                },
                secret: newSecret,
              },
            ],
          }),
          onRollbackWrite: async () => {
            throw new Error('simulated rollback write I/O error with token sk-ant-api03-keepsecret9999');
          },
        }),
      ).rejects.toThrow(/rollback was incomplete/i);

      // Journal + encrypted before-image both preserved and secret redacted
      const jRes = await readValidatedTxJournal(home, 'import');
      expect(jRes.status).toBe('valid');
      if (jRes.status === 'valid' && jRes.journal.kind === 'import') {
        expect(jRes.journal.phase).toBe('needs_recovery');
        expect(jRes.journal.error ?? '').not.toContain('sk-ant-api03-keepsecret9999');
        const beforePath = getImportBeforeImagePath(home, jRes.journal.txId);
        const beforeRaw = await fsp.readFile(beforePath, 'utf8');
        expect(beforeRaw.startsWith('accsw-vault:v2:')).toBe(true);
      }

      // Repair recovers original secret cleanly once fault clears
      const rep = await mgr.repair({ dryRun: false, migrateVault: false });
      expect(rep.actions.find((a) => a.kind === 'reconcile_import')?.status).toBe('applied');
      expect(await mgr.vault.loadSecret('claude', 'cc_rb_fail')).toBe(priorSecret);
      expect((await readValidatedTxJournal(home, 'import')).status).toBe('absent');
    });

    it('T21: real subprocess crash after registry commit before cleanup idempotently verifies and cleans up', async () => {
      const { home } = await createSandbox('t21');
      const providersDist = pathToFileURL(path.resolve('packages/providers/dist/index.js')).href;
      const coreDist = pathToFileURL(path.resolve('packages/core/dist/index.js')).href;
      const secretStr = JSON.stringify({ credentialsRaw: 'sk-ant-api03-commitclean777', primaryApiKey: 'sk-ant-api03-commitclean777' });

      const childScript = `
        import { AccountSwitchManager } from ${JSON.stringify(providersDist)};
        import { MemoryOsSecurityBackend } from ${JSON.stringify(coreDist)};
        const mgr = new AccountSwitchManager({ home: ${JSON.stringify(home)}, osSecurity: new MemoryOsSecurityBackend() });
        await mgr.importBundle({
          rawContent: JSON.stringify({
            version: 1,
            entries: [{
              account: {
                id: 'cc_after_commit',
                provider: 'claude',
                slot: 1,
                email: 'after@test.local',
                authMethod: 'apikey',
                externalIds: {},
                addedAt: '2026-12-01T00:00:00Z',
              },
              secret: ${JSON.stringify(secretStr)},
            }],
          }),
          onCheckpoint: (stage) => {
            if (stage === 'after_registry_commit') process.exit(43);
          },
        });
      `;
      const res = await runCrashChild(childScript, { ACCSW_HOME: home, ACCSW_VAULT_KEY_MODE: 'file', ACCSW_OS_SECURITY_MODE: 'memory' });
      expect(res.code).toBe(43);

      const freshMgr = new AccountSwitchManager({ home, osSecurity: new MemoryOsSecurityBackend() });
      const rep = await freshMgr.repair({ dryRun: false, migrateVault: false });
      expect(rep.actions.find((a) => a.kind === 'reconcile_import')?.status).toBe('applied');
      expect((await freshMgr.registry.load()).accounts.some((a) => a.id === 'cc_after_commit')).toBe(true);
      expect(await freshMgr.vault.loadSecret('claude', 'cc_after_commit')).toBe(secretStr);
      expect((await readValidatedTxJournal(home, 'import')).status).toBe('absent');
    });

    it('T22: pending import blocks concurrent importBundle, matching-scope switchAccount, and auto-switch tick', async () => {
      const { home, mgr } = await createSandbox('t22');
      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: 'cc_1',
          provider: 'claude',
          slot: 1,
          email: 'c1@test.local',
          authMethod: 'apikey',
          externalIds: {},
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.upsertAccount(reg, {
          id: 'cc_2',
          provider: 'claude',
          slot: 2,
          email: 'c2@test.local',
          authMethod: 'apikey',
          externalIds: {},
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.setActiveAccount(reg, 'claude', 'cc_1');
      });

      await writeTxJournal(home, {
        schemaVersion: 1,
        txId: 'tx-import-pending',
        kind: 'import',
        provider: 'import',
        phase: 'writing_vault',
        startedAt: '2026-12-06T00:00:00Z',
        affectedKeys: [{ provider: 'claude', accountId: 'cc_2', hadPrior: false }],
      });

      await expect(
        mgr.importBundle({
          rawContent: JSON.stringify({
            version: 1,
            entries: [
              {
                account: {
                  id: 'cc_3',
                  provider: 'claude',
                  slot: 3,
                  email: 'c3@test.local',
                  authMethod: 'apikey',
                  externalIds: {},
                  addedAt: '2026-12-01T00:00:00Z',
                },
                secret: JSON.stringify({ credentialsRaw: 'sk-ant-api03-block3333' }),
              },
            ],
          }),
        }),
      ).rejects.toThrow(/Pending import transaction/i);

      await expect(mgr.switchAccount('claude', 'cc_2', { force: true })).rejects.toThrow(
        /Pending import transaction/i,
      );

      const tick = await mgr.runAutoSwitchTick({ provider: 'claude' });
      expect(tick[0]?.reason).toBe('pending_import_recovery');
    });
  });

  describe('F05: Versioned Journal Validation & Fail-Closed (T23-T26)', () => {
    it('T23: ENOENT returns absent and mutations work normally', async () => {
      const { home } = await createSandbox('t23');
      const res = await readValidatedTxJournal(home, 'codex');
      expect(res.status).toBe('absent');
    });

    it('T24: JSON null, array, missing fields, and invalid JSON return corrupt, block mutations even with force, and repair keeps file', async () => {
      const { home, mgr } = await createSandbox('t24');
      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: 'cc_1',
          provider: 'claude',
          slot: 1,
          email: 'c1@test.local',
          authMethod: 'apikey',
          externalIds: {},
          addedAt: '2026-12-01T00:00:00Z',
        });
      });
      await mgr.vault.saveSecret('claude', 'cc_1', JSON.stringify({ credentialsRaw: 'sk-ant-api03-aaa11111111' }));

      const txPath = getSwitchTxJournalPath(home, 'claude');
      await fsp.mkdir(path.dirname(txPath), { recursive: true });

      for (const payload of ['null', '[]', '{"txId":"only-id"}', '{not valid json']) {
        await fsp.writeFile(txPath, payload, 'utf8');
        const validated = await readValidatedTxJournal(home, 'claude');
        expect(validated.status).toBe('corrupt');

        await expect(mgr.switchAccount('claude', 'cc_1', { force: true })).rejects.toThrow(/corrupt/i);
        const doc = await mgr.doctor();
        expect(doc.checks.find((c) => c.id === 'recovery-tx-claude')?.status).toBe('error');

        const rep = await mgr.repair({ dryRun: false, migrateVault: false });
        expect(rep.actions.find((a) => a.kind === 'reconcile_tx')?.status).toBe('failed');
        // Corrupt file MUST still exist (fail-closed, never deleted automatically)
        expect(await fsp.readFile(txPath, 'utf8')).toBe(payload);
      }
    });

    it('T25: provider mismatch, invalid phase, and unsupported schemaVersion block mutations without deleting file (while legacy v0 works)', async () => {
      const { home, mgr } = await createSandbox('t25');
      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: 'cc_1',
          provider: 'claude',
          slot: 1,
          email: 'c1@test.local',
          authMethod: 'apikey',
          externalIds: {},
          addedAt: '2026-12-01T00:00:00Z',
        });
      });

      const txPath = getSwitchTxJournalPath(home, 'claude');
      await fsp.mkdir(path.dirname(txPath), { recursive: true });

      // Legacy v0 compatibility check
      await fsp.writeFile(
        txPath,
        JSON.stringify({
          txId: 'legacy-v0-id',
          provider: 'claude',
          toAccountId: 'cc_1',
          phase: 'committing',
          startedAt: '2026-12-06T00:00:00Z',
        }),
        'utf8',
      );
      const legacyParsed = await readValidatedTxJournal(home, 'claude');
      expect(legacyParsed.status).toBe('valid');
      if (legacyParsed.status === 'valid') {
        expect(legacyParsed.legacyVersion).toBe(0);
      }

      // Provider mismatch
      await fsp.writeFile(
        txPath,
        JSON.stringify({
          schemaVersion: 1,
          txId: 'wrong-provider',
          kind: 'switch',
          provider: 'codex',
          phase: 'applying',
          startedAt: '2026-12-06T00:00:00Z',
        }),
        'utf8',
      );
      expect((await readValidatedTxJournal(home, 'claude')).status).toBe('corrupt');
      await expect(mgr.switchAccount('claude', 'cc_1', { force: true })).rejects.toThrow(/corrupt/i);

      // Unknown phase
      await fsp.writeFile(
        txPath,
        JSON.stringify({
          schemaVersion: 1,
          txId: 'bad-phase',
          kind: 'switch',
          provider: 'claude',
          phase: 'invented_phase',
          startedAt: '2026-12-06T00:00:00Z',
        }),
        'utf8',
      );
      expect((await readValidatedTxJournal(home, 'claude')).status).toBe('corrupt');

      // Unsupported schemaVersion
      await fsp.writeFile(
        txPath,
        JSON.stringify({
          schemaVersion: 99,
          txId: 'future-tx',
          kind: 'switch',
          provider: 'claude',
          phase: 'applying',
          startedAt: '2026-12-06T00:00:00Z',
        }),
        'utf8',
      );
      const unsupported = await readValidatedTxJournal(home, 'claude');
      expect(unsupported.status).toBe('unsupported_version');
      await expect(mgr.switchAccount('claude', 'cc_1', { force: true })).rejects.toThrow(/unsupported_version/i);
      const rep = await mgr.repair({ dryRun: false, migrateVault: false });
      expect(rep.actions[0]?.status).toBe('failed');
      expect(JSON.parse(await fsp.readFile(txPath, 'utf8')).schemaVersion).toBe(99);
    });

    it('T26: unreadable (directory at tx path) and oversized (>64KB) journals block mutations without leaking secret substrings', async () => {
      const { home, mgr } = await createSandbox('t26');
      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: 'cc_1',
          provider: 'claude',
          slot: 1,
          email: 'c1@test.local',
          authMethod: 'apikey',
          externalIds: {},
          addedAt: '2026-12-01T00:00:00Z',
        });
      });

      const txPath = getSwitchTxJournalPath(home, 'claude');
      await fsp.mkdir(path.dirname(txPath), { recursive: true });

      // Oversized with embedded fake token
      const secretLeakToken = 'sk-ant-api03-SUPERSECRETLEAK12345';
      const huge = `${'x'.repeat(MAX_TX_JOURNAL_BYTES + 128)}${secretLeakToken}`;
      await fsp.writeFile(txPath, huge, 'utf8');
      const hugeRes = await readValidatedTxJournal(home, 'claude');
      expect(hugeRes.status).toBe('corrupt');
      const docHuge = await mgr.doctor();
      const hugeDetail = docHuge.checks.find((c) => c.id === 'recovery-tx-claude')?.detail ?? '';
      expect(hugeDetail).not.toContain(secretLeakToken);

      // Unreadable path (directory where file expected -> EISDIR across all OSes cleanly)
      await fsp.rm(txPath, { force: true });
      await fsp.mkdir(txPath, { recursive: true });
      const unreadRes = await readValidatedTxJournal(home, 'claude');
      expect(unreadRes.status).toBe('unreadable');
      await expect(mgr.switchAccount('claude', 'cc_1', { force: true })).rejects.toThrow(/unreadable/i);
      const tick = await mgr.runAutoSwitchTick({ provider: 'claude' });
      expect(tick[0]?.reason).toBe('journal_unreadable');
    });
  });

  describe('F06: Consistent Provider Identity Assurance (T27-T30)', () => {
    it('T27: Antigravity verified account beats preceding legacy_unverified account regardless of registry order', async () => {
      const { home, agyTokenFile, mgr } = await createSandbox('t27');
      const liveRaw = makeAgyPayload({ email: 'same@gmail.com', sub: 'sub-verified-2' });
      await fsp.writeFile(agyTokenFile, liveRaw, 'utf8');

      await mgr.registry.mutate((reg) => {
        // Legacy unverified placed FIRST intentionally
        mgr.registry.upsertAccount(reg, {
          id: 'agy_legacy_first',
          provider: 'antigravity',
          slot: 1,
          email: 'same@gmail.com',
          authMethod: 'consumer',
          externalIds: {},
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.upsertAccount(reg, {
          id: 'agy_verified_second',
          provider: 'antigravity',
          slot: 2,
          email: 'same@gmail.com',
          authMethod: 'consumer',
          externalIds: { sub: 'sub-verified-2' },
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.setActiveAccount(reg, 'antigravity', 'agy_legacy_first');
      });

      await writeTxJournal(home, {
        schemaVersion: 1,
        txId: 'tx-t27',
        kind: 'switch',
        provider: 'antigravity',
        toAccountId: 'agy_verified_second',
        phase: 'committing',
        startedAt: '2026-12-06T00:00:00Z',
      });

      const report = await mgr.repair({ dryRun: false, migrateVault: false });
      expect(report.summary.applied).toBe(1);
      expect((await mgr.registry.load()).providers.antigravity.activeAccountId).toBe('agy_verified_second');
    });

    it('T28: Antigravity missing sub or duplicate legacy matches refuse auto-reconcile and preserve journal', async () => {
      const { home, agyTokenFile, mgr } = await createSandbox('t28');
      // Missing sub in live JWT + two legacy records
      const liveNoSub = makeAgyPayload({ email: 'legacy@gmail.com' });
      await fsp.writeFile(agyTokenFile, liveNoSub, 'utf8');

      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: 'agy_l1',
          provider: 'antigravity',
          slot: 1,
          email: 'legacy@gmail.com',
          authMethod: 'consumer',
          externalIds: {},
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.upsertAccount(reg, {
          id: 'agy_l2',
          provider: 'antigravity',
          slot: 2,
          email: 'legacy@gmail.com',
          authMethod: 'consumer',
          externalIds: {},
          addedAt: '2026-12-01T00:00:00Z',
        });
      });

      await writeTxJournal(home, {
        schemaVersion: 1,
        txId: 'tx-t28',
        kind: 'switch',
        provider: 'antigravity',
        toAccountId: 'agy_l2',
        phase: 'committing',
        startedAt: '2026-12-06T00:00:00Z',
      });

      const resolved = await mgr.resolveLiveIdentityReadOnly('antigravity', await mgr.registry.load());
      expect(resolved.status).toBe('ambiguous');
      const report = await mgr.repair({ dryRun: false, migrateVault: false });
      expect(report.summary.applied).toBe(0);
      expect((await readValidatedTxJournal(home, 'antigravity')).status).toBe('valid');

      // Single legacy record is legacy_unverified -> still NOT auto-reconciled
      await mgr.registry.mutate((reg) => {
        reg.accounts = reg.accounts.filter((a) => a.id !== 'agy_l1');
      });
      const singleLegacy = await mgr.resolveLiveIdentityReadOnly('antigravity', await mgr.registry.load());
      expect(singleLegacy.status).toBe('matched');
      if (singleLegacy.status === 'matched') {
        expect(singleLegacy.assurance).toBe('legacy_unverified');
      }
      const rep2 = await mgr.repair({ dryRun: false, migrateVault: false });
      expect(rep2.summary.applied).toBe(0);
      expect((await readValidatedTxJournal(home, 'antigravity')).status).toBe('valid');
    });

    it('T29: Claude two API-key accounts select only the SHA-256 timingSafeEqual owner and never leak secrets', async () => {
      const { home, claudeDir, mgr } = await createSandbox('t29');
      const keyA = 'sk-ant-api03-KEY_ALPHA_111111';
      const keyB = 'sk-ant-api03-KEY_BRAVO_222222';
      await fsp.writeFile(path.join(claudeDir, '.credentials.json'), keyB, 'utf8');

      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: 'cc_alpha',
          provider: 'claude',
          slot: 1,
          email: 'alpha@test.local',
          authMethod: 'apikey',
          externalIds: {},
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.upsertAccount(reg, {
          id: 'cc_bravo',
          provider: 'claude',
          slot: 2,
          email: 'bravo@test.local',
          authMethod: 'apikey',
          externalIds: {},
          addedAt: '2026-12-01T00:00:00Z',
        });
        mgr.registry.setActiveAccount(reg, 'claude', 'cc_alpha');
      });
      await mgr.vault.saveSecret('claude', 'cc_alpha', JSON.stringify({ credentialsRaw: keyA, primaryApiKey: keyA }));
      await mgr.vault.saveSecret('claude', 'cc_bravo', JSON.stringify({ credentialsRaw: keyB, primaryApiKey: keyB }));

      await writeTxJournal(home, {
        schemaVersion: 1,
        txId: 'tx-t29',
        kind: 'switch',
        provider: 'claude',
        fromAccountId: 'cc_alpha',
        toAccountId: 'cc_bravo',
        phase: 'committing',
        startedAt: '2026-12-06T00:00:00Z',
      });

      const rep = await mgr.repair({ dryRun: false, migrateVault: false });
      expect(rep.summary.applied).toBe(1);
      expect((await mgr.registry.load()).providers.claude.activeAccountId).toBe('cc_bravo');
      expect(JSON.stringify(rep)).not.toContain(keyB);
      expect(JSON.stringify(rep)).not.toContain(keyA);

      // Unknown API key fails closed
      const resUnknown = await resolveClaudeLiveIdentity({
        accounts: (await mgr.registry.load()).accounts,
        liveRaw: 'sk-ant-api03-UNKNOWN_KEY_999999',
        loadSecret: (id) => mgr.vault.loadSecret('claude', id),
      });
      expect(resUnknown.status).toBe('unmatched');
    });

    it('T30: Claude single OAuth account without verified accountUuid refuses auto-reconcile and keeps journal', async () => {
      const { home, claudeDir, mgr } = await createSandbox('t30');
      await fsp.writeFile(
        path.join(claudeDir, '.credentials.json'),
        JSON.stringify({ claudeAiOauth: { accessToken: 'at_live', refreshToken: 'rt_live' } }),
        'utf8',
      );
      // .claude.json intentionally lacks oauthAccount.accountUuid
      await fsp.writeFile(path.join(claudeDir, '.claude.json'), JSON.stringify({ oauthAccount: {} }), 'utf8');

      await mgr.registry.mutate((reg) => {
        mgr.registry.upsertAccount(reg, {
          id: 'cc_only_oauth',
          provider: 'claude',
          slot: 1,
          email: 'only@test.local',
          authMethod: 'oauth',
          externalIds: { accountUuid: 'uuid-known-1' },
          addedAt: '2026-12-01T00:00:00Z',
        });
      });

      await writeTxJournal(home, {
        schemaVersion: 1,
        txId: 'tx-t30',
        kind: 'switch',
        provider: 'claude',
        toAccountId: 'cc_only_oauth',
        phase: 'committing',
        startedAt: '2026-12-06T00:00:00Z',
      });

      const resolved = await mgr.resolveLiveIdentityReadOnly('claude', await mgr.registry.load());
      expect(resolved.status).toBe('unmatched');

      const rep = await mgr.repair({ dryRun: false, migrateVault: false });
      expect(rep.summary.applied).toBe(0);
      expect(rep.actions[0]?.status).toBe('skipped');
      expect((await mgr.registry.load()).providers.claude.activeAccountId).toBeUndefined();
      expect((await readValidatedTxJournal(home, 'claude')).status).toBe('valid');

      // Direct Antigravity helper check also confirms unmatched never invents verified match
      const directAgy = resolveAntigravityLiveIdentity([], null);
      expect(directAgy.status).toBe('missing');
    });
  });
});
