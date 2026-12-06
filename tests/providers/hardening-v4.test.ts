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
  ensurePrivateDir,
} from '../../packages/core/src/index.js';
import {
  AccountSwitchManager,
  clearTxJournalIfOwned,
  codexAccountIdFromRecordKey,
  createTxJournalIfAbsent,
  getImportBeforeImagePath,
  getSwitchTxJournalPath,
  readValidatedTxJournal,
  updateTxJournalIfOwned,
} from '../../packages/providers/src/index.js';
import { createAccswApp } from '../../packages/server/src/index.js';
import { buildProgram } from '../../packages/cli/src/program.js';

const PROVIDERS_DIST_URL = pathToFileURL(path.resolve('packages/providers/dist/index.js')).href;
const CORE_DIST_URL = pathToFileURL(path.resolve('packages/core/dist/index.js')).href;

const FIXTURE_SECRET_NEEDLES = [
  'sk-ant-api03-v4claude_secret_1',
  'sk-ant-api03-v4claude_secret_2',
  'sk-ant-api03-v4claude_secret_3',
  'rt_codex_v4secret_1',
  'rt_codex_v4secret_2',
  'rt_codex_v4secret_3',
  'ya29.v4secret_agy_1',
  'ya29.v4secret_agy_2',
  '1//v4secret_agy_rt_1',
  '1//v4secret_agy_rt_2',
];

function assertNoSecretLeak(text: string): void {
  for (const needle of FIXTURE_SECRET_NEEDLES) {
    expect(text).not.toContain(needle);
  }
}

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
        exp: Math.floor(Date.now() / 1000) + 3600,
        'https://api.openai.com/auth': authClaim,
      }),
      refresh_token: opts.refreshToken,
      account_id: opts.workspaceId,
    },
  });
}

function makeAgyPayload(opts: { email: string; sub: string; accessToken: string; refreshToken: string }): string {
  return JSON.stringify({
    token: {
      access_token: opts.accessToken,
      token_type: 'Bearer',
      refresh_token: opts.refreshToken,
    },
    auth_method: 'consumer',
    id_token: makeJwt({ email: opts.email, sub: opts.sub }),
  });
}

function makeClaudeApiSecret(apiKey: string): string {
  return JSON.stringify({ credentialsRaw: apiKey, primaryApiKey: apiKey });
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
  AGY_AUTH_AGY_TOKEN_FILE: process.env.AGY_AUTH_AGY_TOKEN_FILE,
  AGY_AUTH_STORAGE: process.env.AGY_AUTH_STORAGE,
  AGY_DESKTOP_HOME: process.env.AGY_DESKTOP_HOME,
};

interface Sandbox {
  root: string;
  home: string;
  codexHome: string;
  claudeDir: string;
  agyTokenFile: string;
  agyDesktopDir: string;
  env: Record<string, string>;
  mgr: AccountSwitchManager;
}

async function createSandbox(label: string): Promise<Sandbox> {
  const root = await fsp.mkdtemp(path.join(os.tmpdir(), `accsw-v4-${label}-`));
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

  const env: Record<string, string> = {
    ACCSW_HOME: home,
    ACCSW_VAULT_KEY_MODE: 'file',
    ACCSW_OS_SECURITY_MODE: 'memory',
    CODEX_HOME: codexHome,
    CLAUDE_CONFIG_DIR: claudeDir,
    CLAUDE_SECURESTORAGE_CONFIG_DIR: claudeDir,
    AGY_AUTH_AGY_TOKEN_FILE: agyTokenFile,
    AGY_AUTH_STORAGE: 'file',
    AGY_DESKTOP_HOME: agyDesktopDir,
  };
  Object.assign(process.env, env);

  const mgr = new AccountSwitchManager({ home, osSecurity: new MemoryOsSecurityBackend() });
  return { root, home, codexHome, claudeDir, agyTokenFile, agyDesktopDir, env, mgr };
}

function spawnSandboxScript(
  scriptBody: string,
  env: Record<string, string>,
): ChildProcess {
  const child = spawn(process.execPath, ['--input-type=module', '-e', scriptBody], {
    env: { ...process.env, ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  spawnedChildren.push(child);
  return child;
}

function waitForStdoutLine(child: ChildProcess, token: string, timeoutMs = 15_000): Promise<string> {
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

function waitForExit(
  child: ChildProcess,
  timeoutMs = 20_000,
): Promise<{ code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      reject(new Error(`Child exit timed out. stdout=${stdout} stderr=${stderr}`));
    }, timeoutMs);
    child.stdout?.on('data', (b: Buffer) => {
      stdout += b.toString('utf8');
    });
    child.stderr?.on('data', (b: Buffer) => {
      stderr += b.toString('utf8');
    });
    child.once('exit', (code, signal) => {
      clearTimeout(timer);
      assertNoSecretLeak(stdout);
      assertNoSecretLeak(stderr);
      resolve({ code, signal, stdout, stderr });
    });
  });
}

async function seedStandardAccounts(sb: Sandbox) {
  const { mgr, claudeDir, codexHome, agyTokenFile } = sb;
  const cx1Id = codexAccountIdFromRecordKey('ux1::wx1');
  const cx2Id = codexAccountIdFromRecordKey('ux2::wx2');
  const c1 = makeClaudeApiSecret('sk-ant-api03-v4claude_secret_1');
  const c2 = makeClaudeApiSecret('sk-ant-api03-v4claude_secret_2');
  const x1 = makeCodexAuthJson({
    email: 'x1@test.local',
    userId: 'ux1',
    workspaceId: 'wx1',
    refreshToken: 'rt_codex_v4secret_1',
  });
  const x2 = makeCodexAuthJson({
    email: 'x2@test.local',
    userId: 'ux2',
    workspaceId: 'wx2',
    refreshToken: 'rt_codex_v4secret_2',
  });
  const a1 = makeAgyPayload({
    email: 'a1@gmail.com',
    sub: 'sub-a1',
    accessToken: 'ya29.v4secret_agy_1',
    refreshToken: '1//v4secret_agy_rt_1',
  });
  const a2 = makeAgyPayload({
    email: 'a2@gmail.com',
    sub: 'sub-a2',
    accessToken: 'ya29.v4secret_agy_2',
    refreshToken: '1//v4secret_agy_rt_2',
  });

  await mgr.registry.mutate((reg) => {
    mgr.registry.upsertAccount(reg, {
      id: 'cc_1',
      provider: 'claude',
      slot: 1,
      email: 'c1@test.local',
      authMethod: 'api_key',
      addedAt: '2026-12-01T00:00:00Z',
    });
    mgr.registry.upsertAccount(reg, {
      id: 'cc_2',
      provider: 'claude',
      slot: 2,
      email: 'c2@test.local',
      authMethod: 'api_key',
      addedAt: '2026-12-01T00:00:00Z',
    });
    mgr.registry.upsertAccount(reg, {
      id: cx1Id,
      provider: 'codex',
      slot: 1,
      email: 'x1@test.local',
      authMethod: 'chatgpt',
      externalIds: { recordKey: 'ux1::wx1', chatgptUserId: 'ux1', chatgptAccountId: 'wx1' },
      addedAt: '2026-12-01T00:00:00Z',
    });
    mgr.registry.upsertAccount(reg, {
      id: cx2Id,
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
    mgr.registry.setActiveAccount(reg, 'codex', cx1Id);
    mgr.registry.setActiveAccount(reg, 'antigravity', 'agy_1');
    mgr.registry.upsertPreset(reg, {
      name: 'to-two',
      targets: { claude: 'cc_2', codex: cx2Id, antigravity: 'agy_2' },
    });
    mgr.registry.upsertPreset(reg, {
      name: 'back-one',
      targets: { claude: 'cc_1', codex: cx1Id, antigravity: 'agy_1' },
    });
  });

  await mgr.vault.saveSecret('claude', 'cc_1', c1);
  await mgr.vault.saveSecret('claude', 'cc_2', c2);
  await mgr.vault.saveSecret('codex', cx1Id, x1);
  await mgr.vault.saveSecret('codex', cx2Id, x2);
  await mgr.vault.saveSecret('antigravity', 'agy_1', a1);
  await mgr.vault.saveSecret('antigravity', 'agy_2', a2);

  await fsp.writeFile(
    path.join(claudeDir, '.claude.json'),
    JSON.stringify({ primaryApiKey: 'sk-ant-api03-v4claude_secret_1' }),
    'utf8',
  );
  await fsp.writeFile(path.join(codexHome, 'auth.json'), x1, 'utf8');
  await fsp.writeFile(agyTokenFile, a1, 'utf8');

  return { cx1Id, cx2Id, c1, c2, x1, x2, a1, a2 };
}

function makeBundleRaw(
  entries: Array<{ account: Record<string, unknown>; secret: string }>,
): string {
  return JSON.stringify({ version: 1, entries }, null, 2);
}

async function writeBundleFile(
  root: string,
  entries: Array<{ account: Record<string, unknown>; secret: string }>,
): Promise<string> {
  const bundlePath = path.join(root, `bundle-${crypto.randomUUID()}.json`);
  await fsp.writeFile(bundlePath, makeBundleRaw(entries), 'utf8');
  return bundlePath;
}

afterEach(async () => {
  vi.restoreAllMocks();
  for (const child of spawnedChildren.splice(0)) {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
      await new Promise((r) => child.once('exit', r));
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

describe('Final Hardening Review V4 (A01–A03, T01–T12 & T22–T32)', () => {
  describe('A01: Import Rollback Coverage & Cleanup Boundary (T01–T12)', () => {
    it('T01: write #1 succeeds on existing account A and readback throws -> A restored cleanly', async () => {
      const sb = await createSandbox('t01');
      const seeded = await seedStandardAccounts(sb);
      const bundle = makeBundleRaw([
        {
          account: {
            id: 'cc_1',
            provider: 'claude',
            slot: 1,
            email: 'c1-new@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3'),
        },
      ]);

      const origLoad = sb.mgr.vault.loadSecret.bind(sb.mgr.vault);
      let loadCalls = 0;
      vi.spyOn(sb.mgr.vault, 'loadSecret').mockImplementation(async (p, id) => {
        loadCalls += 1;
        // Call #1 is pre-image capture; Call #2 is readback after saveSecret #1
        if (loadCalls === 2 && p === 'claude' && id === 'cc_1') {
          throw new Error('simulated readback failure');
        }
        return origLoad(p, id);
      });

      await expect(sb.mgr.importBundle({ rawContent: bundle, force: true })).rejects.toThrow(/readback/i);
      vi.restoreAllMocks();
      expect(await sb.mgr.vault.loadSecret('claude', 'cc_1')).toBe(seeded.c1);
      const reg = await sb.mgr.registry.load();
      expect(reg.accounts.find((a) => a.id === 'cc_1')?.email).toBe('c1@test.local');
      expect((await readValidatedTxJournal(sb.home, 'import')).status).toBe('absent');
    });

    it('T02: write fails mid-batch on readback mismatch -> all affected entries restored', async () => {
      const sb = await createSandbox('t02');
      const seeded = await seedStandardAccounts(sb);
      const bundle = await writeBundleFile(sb.root, [
        {
          account: {
            id: 'cc_1',
            provider: 'claude',
            slot: 1,
            email: 'c1-v2@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3'),
        },
        {
          account: {
            id: seeded.cx1Id,
            provider: 'codex',
            slot: 1,
            email: 'x1-v2@test.local',
            authMethod: 'chatgpt',
            externalIds: { recordKey: 'ux1::wx1', chatgptUserId: 'ux1', chatgptAccountId: 'wx1' },
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: makeCodexAuthJson({
            email: 'x1-v2@test.local',
            userId: 'ux1',
            workspaceId: 'wx1',
            refreshToken: 'rt_codex_v4secret_3',
          }),
        },
        {
          account: {
            id: 'agy_1',
            provider: 'antigravity',
            slot: 1,
            email: 'a1-v2@gmail.com',
            authMethod: 'consumer',
            externalIds: { sub: 'sub-a1' },
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: makeAgyPayload({
            email: 'a1-v2@gmail.com',
            sub: 'sub-a1',
            accessToken: 'ya29.v4secret_agy_2',
            refreshToken: '1//v4secret_agy_rt_2',
          }),
        },
      ]);

      const origLoad = sb.mgr.vault.loadSecret.bind(sb.mgr.vault);
      let seenCodexReadback = false;
      vi.spyOn(sb.mgr.vault, 'loadSecret').mockImplementation(async (p, id) => {
        const res = await origLoad(p, id);
        if (p === 'codex' && id === seeded.cx1Id && res !== null && res !== seeded.x1 && !seenCodexReadback) {
          seenCodexReadback = true;
          return JSON.stringify({ corrupted: 'mismatch' });
        }
        return res;
      });

      await expect(sb.mgr.importBundle({ rawContent: fs.readFileSync(bundle, 'utf8'), force: true })).rejects.toThrow(
        /readback verification failed/i,
      );
      vi.restoreAllMocks();
      expect(await sb.mgr.vault.loadSecret('claude', 'cc_1')).toBe(seeded.c1);
      expect(await sb.mgr.vault.loadSecret('codex', seeded.cx1Id)).toBe(seeded.x1);
      expect(await sb.mgr.vault.loadSecret('antigravity', 'agy_1')).toBe(seeded.a1);
    });

    it('T03: brand-new last entry save succeeds then readback returns null -> deletes new entry cleanly', async () => {
      const sb = await createSandbox('t03');
      const seeded = await seedStandardAccounts(sb);
      const bundle = await writeBundleFile(sb.root, [
        {
          account: {
            id: 'cc_1',
            provider: 'claude',
            slot: 1,
            email: 'c1-upd@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3'),
        },
        {
          account: {
            id: 'cc_new_last',
            provider: 'claude',
            slot: 3,
            email: 'newlast@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3'),
        },
      ]);

      const origLoad = sb.mgr.vault.loadSecret.bind(sb.mgr.vault);
      let newLastLoadCalls = 0;
      vi.spyOn(sb.mgr.vault, 'loadSecret').mockImplementation(async (p, id) => {
        if (p === 'claude' && id === 'cc_new_last') {
          newLastLoadCalls += 1;
          // Call #1 is pre-image check (returns null from disk anyway); Call #2 is readback after saveSecret
          if (newLastLoadCalls === 2) {
            return null;
          }
        }
        return origLoad(p, id);
      });

      await expect(sb.mgr.importBundle({ rawContent: fs.readFileSync(bundle, 'utf8'), force: true })).rejects.toThrow(
        /readback verification failed/i,
      );
      vi.restoreAllMocks();
      expect(await sb.mgr.vault.loadSecret('claude', 'cc_1')).toBe(seeded.c1);
      expect(await sb.mgr.vault.loadSecret('claude', 'cc_new_last')).toBeNull();
      const reg = await sb.mgr.registry.load();
      expect(reg.accounts.some((a) => a.id === 'cc_new_last')).toBe(false);
    });

    it('T04: saveSecret throws BEFORE disk mutation -> before-state stays intact', async () => {
      const sb = await createSandbox('t04');
      const seeded = await seedStandardAccounts(sb);
      const bundle = await writeBundleFile(sb.root, [
        {
          account: {
            id: 'cc_1',
            provider: 'claude',
            slot: 1,
            email: 'c1-bad@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3'),
        },
      ]);

      const origSave = sb.mgr.vault.saveSecret.bind(sb.mgr.vault);
      vi.spyOn(sb.mgr.vault, 'saveSecret').mockImplementationOnce(async () => {
        throw new Error('disk full before write');
      });

      await expect(sb.mgr.importBundle({ rawContent: fs.readFileSync(bundle, 'utf8'), force: true })).rejects.toThrow(
        /disk full before write/i,
      );
      vi.restoreAllMocks();
      expect(await sb.mgr.vault.loadSecret('claude', 'cc_1')).toBe(seeded.c1);
      expect((await readValidatedTxJournal(sb.home, 'import')).status).toBe('absent');
      // Keep unused origSave reference clean
      expect(typeof origSave).toBe('function');
    });

    it('T05: saveSecret writes new secret to disk AND THEN throws -> affected entry is still rolled back', async () => {
      const sb = await createSandbox('t05');
      const seeded = await seedStandardAccounts(sb);
      const newSecret = makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3');
      const bundle = await writeBundleFile(sb.root, [
        {
          account: {
            id: 'cc_1',
            provider: 'claude',
            slot: 1,
            email: 'c1-partial@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: newSecret,
        },
      ]);

      const origSave = sb.mgr.vault.saveSecret.bind(sb.mgr.vault);
      vi.spyOn(sb.mgr.vault, 'saveSecret').mockImplementationOnce(async (p, id, s) => {
        await origSave(p, id, s);
        throw new Error('fsync failed after write');
      });

      await expect(sb.mgr.importBundle({ rawContent: fs.readFileSync(bundle, 'utf8'), force: true })).rejects.toThrow(
        /fsync failed after write/i,
      );
      vi.restoreAllMocks();
      expect(await sb.mgr.vault.loadSecret('claude', 'cc_1')).toBe(seeded.c1);
    });

    it('T06: registry.mutate throws before publishing registry.json -> restores vault and metadata', async () => {
      const sb = await createSandbox('t06');
      const seeded = await seedStandardAccounts(sb);
      const bundle = await writeBundleFile(sb.root, [
        {
          account: {
            id: 'cc_1',
            provider: 'claude',
            slot: 1,
            email: 'c1-regfail@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3'),
        },
        {
          account: {
            id: 'cc_brand_new',
            provider: 'claude',
            slot: 3,
            email: 'new@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3'),
        },
      ]);

      const origMutate = sb.mgr.registry.mutate.bind(sb.mgr.registry);
      vi.spyOn(sb.mgr.registry, 'mutate')
        .mockImplementationOnce(async () => {
          throw new Error('registry mutate failed before publish');
        })
        .mockImplementation(origMutate);

      await expect(sb.mgr.importBundle({ rawContent: fs.readFileSync(bundle, 'utf8'), force: true })).rejects.toThrow(
        /registry mutate failed before publish/i,
      );
      expect(await sb.mgr.vault.loadSecret('claude', 'cc_1')).toBe(seeded.c1);
      expect(await sb.mgr.vault.loadSecret('claude', 'cc_brand_new')).toBeNull();
      const reg = await sb.mgr.registry.load();
      expect(reg.accounts.find((a) => a.id === 'cc_1')?.email).toBe('c1@test.local');
      expect(reg.accounts.some((a) => a.id === 'cc_brand_new')).toBe(false);
    });

    it('T07: registry.mutate publishes then throws after commit -> full state rolled back cleanly without losing evidence on rollback fail', async () => {
      const sb = await createSandbox('t07');
      const seeded = await seedStandardAccounts(sb);
      const bundle = await writeBundleFile(sb.root, [
        {
          account: {
            id: 'cc_1',
            provider: 'claude',
            slot: 1,
            email: 'c1-postpub@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3'),
        },
      ]);

      await expect(
        sb.mgr.importBundle({
          rawContent: fs.readFileSync(bundle, 'utf8'),
          force: true,
          onCheckpoint: (stage) => {
            if (stage === 'after_registry_commit') {
              throw new Error('crash right after registry publish');
            }
          },
        }),
      ).rejects.toThrow(/crash right after registry publish/i);

      expect(await sb.mgr.vault.loadSecret('claude', 'cc_1')).toBe(seeded.c1);
      const reg = await sb.mgr.registry.load();
      expect(reg.accounts.find((a) => a.id === 'cc_1')?.email).toBe('c1@test.local');
      expect((await readValidatedTxJournal(sb.home, 'import')).status).toBe('absent');
    });

    it('T08: altered registry metadata after commit fails verification even when vault secret matches', async () => {
      const sb = await createSandbox('t08');
      const seeded = await seedStandardAccounts(sb);
      const bundle = await writeBundleFile(sb.root, [
        {
          account: {
            id: 'cc_1',
            provider: 'claude',
            slot: 1,
            email: 'c1-intended@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3'),
        },
      ]);

      await expect(
        sb.mgr.importBundle({
          rawContent: fs.readFileSync(bundle, 'utf8'),
          force: true,
          onCheckpoint: async (stage) => {
            if (stage === 'after_registry_commit') {
              // Tamper registry metadata after publish
              await sb.mgr.registry.mutate((draft) => {
                const target = draft.accounts.find((a) => a.id === 'cc_1');
                if (target) target.email = 'tampered@test.local';
              });
            }
          },
        }),
      ).rejects.toThrow(/post-commit verification failed/i);

      expect(await sb.mgr.vault.loadSecret('claude', 'cc_1')).toBe(seeded.c1);
      const reg = await sb.mgr.registry.load();
      expect(reg.accounts.find((a) => a.id === 'cc_1')?.email).toBe('c1@test.local');
    });

    it('T09: rollback write failure preserves tx-import.json (needs_recovery) and encrypted before-image', async () => {
      const sb = await createSandbox('t09');
      const seeded = await seedStandardAccounts(sb);
      const bundle = await writeBundleFile(sb.root, [
        {
          account: {
            id: 'cc_1',
            provider: 'claude',
            slot: 1,
            email: 'c1-rfail@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3'),
        },
      ]);

      await expect(
        sb.mgr.importBundle({
          rawContent: fs.readFileSync(bundle, 'utf8'),
          force: true,
          onCheckpoint: (stage) => {
            if (stage === 'before_registry_commit') {
              throw new Error('trigger rollback');
            }
          },
          onRollbackWrite: () => {
            throw new Error('rollback write IO denied');
          },
        }),
      ).rejects.toThrow(/rollback was incomplete/i);

      const jRes = await readValidatedTxJournal(sb.home, 'import');
      expect(jRes.status).toBe('valid');
      if (jRes.status === 'valid' && jRes.journal.kind === 'import') {
        expect(jRes.journal.phase).toBe('needs_recovery');
        const beforePath = getImportBeforeImagePath(sb.home, jRes.journal.txId);
        await expect(fsp.stat(beforePath)).resolves.toBeDefined();
      }

      // Now repair --apply recovers cleanly using preserved before-image
      const rep = await sb.mgr.repair({ dryRun: false, migrateVault: false });
      expect(rep.summary.applied).toBeGreaterThanOrEqual(1);
      expect(await sb.mgr.vault.loadSecret('claude', 'cc_1')).toBe(seeded.c1);
      expect((await readValidatedTxJournal(sb.home, 'import')).status).toBe('absent');
    });

    it('T10: cleanup error or false ownership after committed_verified does NOT roll back committed data; warns cleanly and repair finishes cleanup', async () => {
      const sb = await createSandbox('t10');
      await seedStandardAccounts(sb);
      const updatedSecret = makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3');
      const bundle = await writeBundleFile(sb.root, [
        {
          account: {
            id: 'cc_1',
            provider: 'claude',
            slot: 1,
            email: 'c1-committed@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: updatedSecret,
        },
      ]);

      // Case A: before-image unlink throws AND journal clear returns error
      const resA = await sb.mgr.importBundle({
        rawContent: fs.readFileSync(bundle, 'utf8'),
        force: true,
        onBeforeCleanup: ({ step }) => {
          if (step === 'before_image') throw new Error('EPERM removing before-image');
          if (step === 'journal') throw new Error('EPERM removing journal');
        },
      });
      expect(resA.imported).toBe(1);
      expect(resA.warnings?.length).toBe(2);
      expect(await sb.mgr.vault.loadSecret('claude', 'cc_1')).toBe(updatedSecret);
      const regAfter = await sb.mgr.registry.load();
      expect(regAfter.accounts.find((a) => a.id === 'cc_1')?.email).toBe('c1-committed@test.local');

      const jRes = await readValidatedTxJournal(sb.home, 'import');
      expect(jRes.status).toBe('valid');
      if (jRes.status === 'valid' && jRes.journal.kind === 'import') {
        expect(jRes.journal.phase).toBe('committed_verified');
      }

      const rep = await sb.mgr.repair({ dryRun: false, migrateVault: false });
      expect(rep.summary.applied).toBe(1);
      expect(await sb.mgr.vault.loadSecret('claude', 'cc_1')).toBe(updatedSecret);
      expect((await readValidatedTxJournal(sb.home, 'import')).status).toBe('absent');

      // Case B: journal deleted externally before cleanup step -> ownership returns false -> warning without rollback
      const updatedSecret2 = makeClaudeApiSecret('sk-ant-api03-v4claude_secret_2');
      const bundle2 = await writeBundleFile(sb.root, [
        {
          account: {
            id: 'cc_1',
            provider: 'claude',
            slot: 1,
            email: 'c1-committed-2@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: updatedSecret2,
        },
      ]);
      const resB = await sb.mgr.importBundle({
        rawContent: fs.readFileSync(bundle2, 'utf8'),
        force: true,
        onBeforeCleanup: async ({ step }) => {
          if (step === 'journal') {
            await fsp.unlink(getSwitchTxJournalPath(sb.home, 'import')).catch(() => {});
          }
        },
      });
      expect(resB.imported).toBe(1);
      expect(resB.warnings?.some((w) => /ownership check returned false/i.test(w))).toBe(true);
      expect(await sb.mgr.vault.loadSecret('claude', 'cc_1')).toBe(updatedSecret2);
    });

    it.each(['prepared', 'after_vault_write'] as const)(
      'T11: child-process SIGKILL crash after "%s" recovers full affected set safely and idempotently',
      async (stage) => {
        const sb = await createSandbox(`t11-${stage}`);
        const seeded = await seedStandardAccounts(sb);
        const bundle = await writeBundleFile(sb.root, [
          {
            account: {
              id: 'cc_1',
              provider: 'claude',
              slot: 1,
              email: 'c1-crash@test.local',
              authMethod: 'api_key',
              addedAt: '2026-12-06T00:00:00Z',
            },
            secret: makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3'),
          },
          {
            account: {
              id: seeded.cx1Id,
              provider: 'codex',
              slot: 1,
              email: 'x1-crash@test.local',
              authMethod: 'chatgpt',
              externalIds: { recordKey: 'ux1::wx1', chatgptUserId: 'ux1', chatgptAccountId: 'wx1' },
              addedAt: '2026-12-06T00:00:00Z',
            },
            secret: makeCodexAuthJson({
              email: 'x1-crash@test.local',
              userId: 'ux1',
              workspaceId: 'wx1',
              refreshToken: 'rt_codex_v4secret_3',
            }),
          },
        ]);

        const worker = spawnSandboxScript(
          `
            import { AccountSwitchManager } from ${JSON.stringify(PROVIDERS_DIST_URL)};
            const mgr = new AccountSwitchManager();
            await mgr.importBundle({
              rawContent: await (await import('node:fs/promises')).readFile(${JSON.stringify(bundle)}, 'utf8'),
              force: true,
              onCheckpoint: async (st, info) => {
                if (st === ${JSON.stringify(stage)} && (st !== 'after_vault_write' || info.index === 0)) {
                  console.log('CRASH_READY');
                  await new Promise(() => {});
                }
              },
            });
          `,
          sb.env,
        );
        const done = waitForExit(worker);
        await waitForStdoutLine(worker, 'CRASH_READY');
        worker.kill('SIGKILL');
        await done;

        const dryRep = await sb.mgr.repair({ dryRun: true, migrateVault: false });
        expect(dryRep.actions.some((a) => a.kind === 'reconcile_import' && a.status === 'planned')).toBe(
          true,
        );

        const rep1 = await sb.mgr.repair({ dryRun: false, migrateVault: false });
        expect(rep1.actions.some((a) => a.kind === 'reconcile_import' && a.status === 'applied')).toBe(
          true,
        );
        expect(await sb.mgr.vault.loadSecret('claude', 'cc_1')).toBe(seeded.c1);
        expect(await sb.mgr.vault.loadSecret('codex', seeded.cx1Id)).toBe(seeded.x1);
        expect((await readValidatedTxJournal(sb.home, 'import')).status).toBe('absent');

        const rep2 = await sb.mgr.repair({ dryRun: false, migrateVault: false });
        expect(rep2.summary.applied).toBe(0);
      },
    );

    it('T12: SIGKILL crashes after registry publish AND between cleanup steps reconcile terminal committed state idempotently', async () => {
      // Subcase A: crash right after after_registry_commit (before committed_verified written)
      const sbA = await createSandbox('t12a');
      await seedStandardAccounts(sbA);
      const committedSecretA = makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3');
      const bundleA = await writeBundleFile(sbA.root, [
        {
          account: {
            id: 'cc_1',
            provider: 'claude',
            slot: 1,
            email: 'c1-t12a@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: committedSecretA,
        },
      ]);

      const childA = spawnSandboxScript(
        `
          import { AccountSwitchManager } from ${JSON.stringify(PROVIDERS_DIST_URL)};
          const mgr = new AccountSwitchManager();
          await mgr.importBundle({
            rawContent: await (await import('node:fs/promises')).readFile(${JSON.stringify(bundleA)}, 'utf8'),
            force: true,
            onCheckpoint: async (st) => {
              if (st === 'after_registry_commit') {
                console.log('CRASH_POST_COMMIT');
                await new Promise(() => {});
              }
            },
          });
        `,
        sbA.env,
      );
      const doneA = waitForExit(childA);
      await waitForStdoutLine(childA, 'CRASH_POST_COMMIT');
      childA.kill('SIGKILL');
      await doneA;

      const repA = await sbA.mgr.repair({ dryRun: false, migrateVault: false });
      expect(repA.actions.some((a) => a.kind === 'reconcile_import' && a.status === 'applied')).toBe(
        true,
      );
      expect(await sbA.mgr.vault.loadSecret('claude', 'cc_1')).toBe(committedSecretA);
      expect((await sbA.mgr.registry.load()).accounts.find((a) => a.id === 'cc_1')?.email).toBe(
        'c1-t12a@test.local',
      );
      expect((await readValidatedTxJournal(sbA.home, 'import')).status).toBe('absent');

      // Subcase B: crash between deleting before-image and deleting committed_verified journal
      const sbB = await createSandbox('t12b');
      await seedStandardAccounts(sbB);
      const committedSecretB = makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3');
      const bundleB = await writeBundleFile(sbB.root, [
        {
          account: {
            id: 'cc_1',
            provider: 'claude',
            slot: 1,
            email: 'c1-t12b@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: committedSecretB,
        },
      ]);

      const childB = spawnSandboxScript(
        `
          import { AccountSwitchManager } from ${JSON.stringify(PROVIDERS_DIST_URL)};
          const mgr = new AccountSwitchManager();
          await mgr.importBundle({
            rawContent: await (await import('node:fs/promises')).readFile(${JSON.stringify(bundleB)}, 'utf8'),
            force: true,
            onBeforeCleanup: async ({ step }) => {
              if (step === 'journal') {
                console.log('CRASH_MID_CLEANUP');
                await new Promise(() => {});
              }
            },
          });
        `,
        sbB.env,
      );
      const doneB = waitForExit(childB);
      await waitForStdoutLine(childB, 'CRASH_MID_CLEANUP');
      childB.kill('SIGKILL');
      await doneB;

      const repB1 = await sbB.mgr.repair({ dryRun: false, migrateVault: false });
      expect(repB1.actions.some((a) => a.kind === 'reconcile_import' && a.status === 'applied')).toBe(
        true,
      );
      expect(await sbB.mgr.vault.loadSecret('claude', 'cc_1')).toBe(committedSecretB);
      expect((await readValidatedTxJournal(sbB.home, 'import')).status).toBe('absent');

      const repB2 = await sbB.mgr.repair({ dryRun: false, migrateVault: false });
      expect(repB2.summary.applied).toBe(0);
    });
  });

  describe('A03: Mutation Coordinator & Journal Ownership (T22–T32)', () => {
    it('T22: two processes running applyPreset concurrently serialize cleanly; second revalidates fresh state', async () => {
      const sb = await createSandbox('t22');
      const seeded = await seedStandardAccounts(sb);
      const tracePath = path.join(sb.root, 't22-trace.ndjson');
      const stepReleaseFlag = path.join(sb.root, 'p1-release.flag');

      const p1 = spawnSandboxScript(
        `
          import fs from 'node:fs/promises';
          import { AccountSwitchManager } from ${JSON.stringify(PROVIDERS_DIST_URL)};
          const mgr = new AccountSwitchManager();
          await mgr.applyPreset('to-two', {
            onStepComplete: async ({ stepIndex, provider }) => {
              await fs.appendFile(${JSON.stringify(tracePath)}, JSON.stringify({ who: 'P1', stepIndex, provider }) + '\\n');
              if (stepIndex === 0) {
                console.log('P1_HOLDING');
                while (true) {
                  try { await fs.stat(${JSON.stringify(stepReleaseFlag)}); break; } catch { await new Promise(r => setTimeout(r, 20)); }
                }
              }
            },
          });
          await fs.appendFile(${JSON.stringify(tracePath)}, JSON.stringify({ who: 'P1', done: true }) + '\\n');
        `,
        sb.env,
      );
      const p1Done = waitForExit(p1);
      await waitForStdoutLine(p1, 'P1_HOLDING');

      const p2 = spawnSandboxScript(
        `
          import fs from 'node:fs/promises';
          import { AccountSwitchManager } from ${JSON.stringify(PROVIDERS_DIST_URL)};
          const mgr = new AccountSwitchManager();
          console.log('P2_STARTING');
          const res = await mgr.applyPreset('back-one', {
            onStepComplete: async ({ stepIndex, provider }) => {
              await fs.appendFile(${JSON.stringify(tracePath)}, JSON.stringify({ who: 'P2', stepIndex, provider }) + '\\n');
            },
          });
          await fs.appendFile(${JSON.stringify(tracePath)}, JSON.stringify({ who: 'P2', done: true, switched: res.map(r => r.switched) }) + '\\n');
        `,
        sb.env,
      );
      const p2Done = waitForExit(p2);
      await waitForStdoutLine(p2, 'P2_STARTING');
      await new Promise((r) => setTimeout(r, 150));

      // P2 must NOT have written any step yet because P1 holds coordinator lock!
      const traceBeforeRelease = await fsp.readFile(tracePath, 'utf8');
      expect(traceBeforeRelease).not.toContain('"P2"');

      await fsp.writeFile(stepReleaseFlag, '1');
      const [r1, r2] = await Promise.all([p1Done, p2Done]);
      expect(r1.code).toBe(0);
      expect(r2.code).toBe(0);

      const events = (await fsp.readFile(tracePath, 'utf8'))
        .trim()
        .split(/\r?\n/)
        .map((l) => JSON.parse(l) as { who: string; done?: boolean });
      const p1DoneIdx = events.findIndex((e) => e.who === 'P1' && e.done);
      const p2FirstIdx = events.findIndex((e) => e.who === 'P2');
      expect(p1DoneIdx).toBeGreaterThan(-1);
      expect(p2FirstIdx).toBeGreaterThan(p1DoneIdx);

      // Final state equals back-one (revalidated fresh after P1 finished!)
      const reg = await sb.mgr.registry.load();
      expect(reg.providers.claude.activeAccountId).toBe('cc_1');
      expect(reg.providers.codex.activeAccountId).toBe(seeded.cx1Id);
      expect(reg.providers.antigravity.activeAccountId).toBe('agy_1');
      expect((await readValidatedTxJournal(sb.home, 'preset')).status).toBe('absent');
    });

    it('T23: multi-process applyPreset + importBundle in BOTH directions serialize cleanly without interleaving', async () => {
      // Direction 1: preset holds coordinator -> import waits until preset completes
      const sb1 = await createSandbox('t23a');
      await seedStandardAccounts(sb1);
      const trace1 = path.join(sb1.root, 'trace1.ndjson');
      const rel1 = path.join(sb1.root, 'rel1.flag');
      const bundle1 = await writeBundleFile(sb1.root, [
        {
          account: {
            id: 'cc_3',
            provider: 'claude',
            slot: 3,
            email: 'c3@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3'),
        },
      ]);

      const pA1 = spawnSandboxScript(
        `
          import fs from 'node:fs/promises';
          import { AccountSwitchManager } from ${JSON.stringify(PROVIDERS_DIST_URL)};
          const mgr = new AccountSwitchManager();
          await mgr.applyPreset('to-two', {
            onStepComplete: async ({ stepIndex }) => {
              if (stepIndex === 0) {
                console.log('PRESET_HOLD');
                while (true) {
                  try { await fs.stat(${JSON.stringify(rel1)}); break; } catch { await new Promise(r => setTimeout(r, 20)); }
                }
              }
            },
          });
          await fs.appendFile(${JSON.stringify(trace1)}, 'preset_done\\n');
        `,
        sb1.env,
      );
      const pA1Done = waitForExit(pA1);
      await waitForStdoutLine(pA1, 'PRESET_HOLD');

      const pB1 = spawnSandboxScript(
        `
          import fs from 'node:fs/promises';
          import { AccountSwitchManager } from ${JSON.stringify(PROVIDERS_DIST_URL)};
          const mgr = new AccountSwitchManager();
          console.log('IMPORT_WAITING');
          await mgr.importBundle({
            rawContent: await (await import('node:fs/promises')).readFile(${JSON.stringify(bundle1)}, 'utf8'),
            onCheckpoint: async (stage) => {
              await fs.appendFile(${JSON.stringify(trace1)}, 'import_' + stage + '\\n');
            },
          });
        `,
        sb1.env,
      );
      const pB1Done = waitForExit(pB1);
      await waitForStdoutLine(pB1, 'IMPORT_WAITING');
      await new Promise((r) => setTimeout(r, 150));
      expect(fs.existsSync(trace1)).toBe(false);

      await fsp.writeFile(rel1, '1');
      expect((await pA1Done).code).toBe(0);
      expect((await pB1Done).code).toBe(0);
      const lines1 = (await fsp.readFile(trace1, 'utf8')).trim().split(/\r?\n/);
      expect(lines1[0]).toBe('preset_done');

      // Direction 2: import holds coordinator -> preset waits until import completes
      const sb2 = await createSandbox('t23b');
      await seedStandardAccounts(sb2);
      const trace2 = path.join(sb2.root, 'trace2.ndjson');
      const rel2 = path.join(sb2.root, 'rel2.flag');
      const updatedC2 = makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3');
      const bundle2 = await writeBundleFile(sb2.root, [
        {
          account: {
            id: 'cc_2',
            provider: 'claude',
            slot: 2,
            email: 'c2-fresh@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: updatedC2,
        },
      ]);

      const pA2 = spawnSandboxScript(
        `
          import fs from 'node:fs/promises';
          import { AccountSwitchManager } from ${JSON.stringify(PROVIDERS_DIST_URL)};
          const mgr = new AccountSwitchManager();
          await mgr.importBundle({
            rawContent: await (await import('node:fs/promises')).readFile(${JSON.stringify(bundle2)}, 'utf8'),
            force: true,
            onCheckpoint: async (stage) => {
              if (stage === 'prepared') {
                console.log('IMPORT_HOLD');
                while (true) {
                  try { await fs.stat(${JSON.stringify(rel2)}); break; } catch { await new Promise(r => setTimeout(r, 20)); }
                }
              }
            },
          });
          await fs.appendFile(${JSON.stringify(trace2)}, 'import_done\\n');
        `,
        sb2.env,
      );
      const pA2Done = waitForExit(pA2);
      await waitForStdoutLine(pA2, 'IMPORT_HOLD');

      const pB2 = spawnSandboxScript(
        `
          import fs from 'node:fs/promises';
          import { AccountSwitchManager } from ${JSON.stringify(PROVIDERS_DIST_URL)};
          const mgr = new AccountSwitchManager();
          console.log('PRESET_WAITING');
          await mgr.applyPreset('to-two');
          await fs.appendFile(${JSON.stringify(trace2)}, 'preset_done\\n');
        `,
        sb2.env,
      );
      const pB2Done = waitForExit(pB2);
      await waitForStdoutLine(pB2, 'PRESET_WAITING');
      await new Promise((r) => setTimeout(r, 150));
      expect(fs.existsSync(trace2)).toBe(false);

      await fsp.writeFile(rel2, '1');
      expect((await pA2Done).code).toBe(0);
      expect((await pB2Done).code).toBe(0);
      const lines2 = (await fsp.readFile(trace2, 'utf8')).trim().split(/\r?\n/);
      expect(lines2).toEqual(['import_done', 'preset_done']);
      // Preset switched Claude to the freshly imported c2 secret!
      const liveClaude = JSON.parse(
        await fsp.readFile(path.join(sb2.claudeDir, '.claude.json'), 'utf8'),
      ) as { primaryApiKey?: string };
      expect(liveClaude.primaryApiKey).toBe('sk-ant-api03-v4claude_secret_3');
    });

    it('T24: multi-process applyPreset + switchAccount serialize under coordinator cleanly', async () => {
      const sb = await createSandbox('t24');
      await seedStandardAccounts(sb);
      const rel = path.join(sb.root, 'rel-t24.flag');

      const pPreset = spawnSandboxScript(
        `
          import fs from 'node:fs/promises';
          import { AccountSwitchManager } from ${JSON.stringify(PROVIDERS_DIST_URL)};
          const mgr = new AccountSwitchManager();
          await mgr.applyPreset('to-two', {
            onStepComplete: async ({ stepIndex }) => {
              if (stepIndex === 0) {
                console.log('HOLDING_T24');
                while (true) {
                  try { await fs.stat(${JSON.stringify(rel)}); break; } catch { await new Promise(r => setTimeout(r, 20)); }
                }
              }
            },
          });
        `,
        sb.env,
      );
      const pPresetDone = waitForExit(pPreset);
      await waitForStdoutLine(pPreset, 'HOLDING_T24');

      const pSwitch = spawnSandboxScript(
        `
          import { AccountSwitchManager } from ${JSON.stringify(PROVIDERS_DIST_URL)};
          const mgr = new AccountSwitchManager();
          console.log('SWITCH_WAIT');
          const res = await mgr.switchAccount('claude', 'cc_1');
          console.log('SWITCH_RES:' + JSON.stringify({ switched: res.switched, to: res.toAccountId }));
        `,
        sb.env,
      );
      const pSwitchDone = waitForExit(pSwitch);
      await waitForStdoutLine(pSwitch, 'SWITCH_WAIT');
      await new Promise((r) => setTimeout(r, 120));

      await fsp.writeFile(rel, '1');
      expect((await pPresetDone).code).toBe(0);
      const rSwitch = await pSwitchDone;
      expect(rSwitch.code).toBe(0);
      expect(rSwitch.stdout).toContain('"switched":true');
      expect((await sb.mgr.registry.load()).providers.claude.activeAccountId).toBe('cc_1');
      expect((await readValidatedTxJournal(sb.home, 'preset')).status).toBe('absent');
    });

    it('T25: multi-process applyPreset + runAutoSwitchTick revalidate inside coordinator without false success', async () => {
      const sb = await createSandbox('t25');
      await seedStandardAccounts(sb);
      await sb.mgr.registry.mutate((reg) => {
        reg.settings.autoswitch.enabled = true;
        reg.settings.autoswitch.providers = ['claude'];
        reg.settings.autoswitch.cooldownSeconds = 0;
        reg.settings.autoswitch.fiveHourThresholdPct = 90;
      });
      await sb.mgr.usageStore.recordSuccess('claude', 'cc_1', {
        provider: 'claude',
        accountId: 'cc_1',
        fiveHour: { usedPct: 95, remainingPct: 5, resetsAt: '2026-12-06T20:00:00Z' },
        fetchedAt: new Date().toISOString(),
        source: 'cache',
      });
      await sb.mgr.usageStore.recordSuccess('claude', 'cc_2', {
        provider: 'claude',
        accountId: 'cc_2',
        fiveHour: { usedPct: 10, remainingPct: 90, resetsAt: '2026-12-06T20:00:00Z' },
        fetchedAt: new Date().toISOString(),
        source: 'cache',
      });

      const rel = path.join(sb.root, 'rel-t25.flag');
      const pPreset = spawnSandboxScript(
        `
          import fs from 'node:fs/promises';
          import { AccountSwitchManager } from ${JSON.stringify(PROVIDERS_DIST_URL)};
          const mgr = new AccountSwitchManager();
          await mgr.applyPreset('to-two', {
            onStepComplete: async ({ stepIndex }) => {
              if (stepIndex === 0) {
                console.log('PRESET_HOLD_T25');
                while (true) {
                  try { await fs.stat(${JSON.stringify(rel)}); break; } catch { await new Promise(r => setTimeout(r, 20)); }
                }
              }
            },
          });
        `,
        sb.env,
      );
      const pPresetDone = waitForExit(pPreset);
      await waitForStdoutLine(pPreset, 'PRESET_HOLD_T25');

      const tickPromise = sb.mgr.runAutoSwitchTick({ provider: 'claude' });
      await new Promise((r) => setTimeout(r, 150));
      await fsp.writeFile(rel, '1');

      expect((await pPresetDone).code).toBe(0);
      const events = await tickPromise;
      // After preset switched to cc_2 (10% used), scheduler revalidated and stayed cleanly on cc_2!
      expect(events).toHaveLength(1);
      expect(events[0]?.event).toBe('no-switch');
    });

    it('T26: repair preview sees txId A, concurrent writer changes journal to txId B before repair lock -> repair skips without mutating B', async () => {
      const sb = await createSandbox('t26');
      await seedStandardAccounts(sb);

      await createTxJournalIfAbsent(sb.home, {
        schemaVersion: 1,
        txId: 'tx-preview-A',
        kind: 'preset',
        provider: 'preset',
        presetName: 'to-two',
        phase: 'applying',
        startedAt: '2026-12-06T00:00:00Z',
        steps: [
          {
            provider: 'claude',
            targetAccountId: 'cc_2',
            priorStatus: 'verified',
            priorAccountId: 'cc_1',
            status: 'applied_verified',
          },
        ],
      });

      const rep = await sb.mgr.repair({
        dryRun: false,
        migrateVault: false,
        onBeforeReconcileLock: async (scope) => {
          if (scope === 'preset') {
            await clearTxJournalIfOwned(sb.home, 'preset', 'tx-preview-A');
            await createTxJournalIfAbsent(sb.home, {
              schemaVersion: 1,
              txId: 'tx-newer-B',
              kind: 'preset',
              provider: 'preset',
              presetName: 'back-one',
              phase: 'applying',
              startedAt: '2026-12-06T00:01:00Z',
              steps: [
                {
                  provider: 'claude',
                  targetAccountId: 'cc_1',
                  priorStatus: 'verified',
                  priorAccountId: 'cc_2',
                  status: 'pending',
                },
              ],
            });
          }
        },
      });

      const act = rep.actions.find((a) => a.kind === 'reconcile_preset');
      expect(act?.status).toBe('skipped');
      expect(act?.detail).toMatch(/ownership changed/i);
      const after = await readValidatedTxJournal(sb.home, 'preset');
      expect(after.status).toBe('valid');
      if (after.status === 'valid') {
        expect(after.journal.txId).toBe('tx-newer-B');
      }
    });

    it('T27: repair --apply invoked while applyPreset is actively holding coordinator lock never prematurely compensates active transaction', async () => {
      const sb = await createSandbox('t27');
      const seeded = await seedStandardAccounts(sb);
      const rel = path.join(sb.root, 'rel-t27.flag');

      const pPreset = spawnSandboxScript(
        `
          import fs from 'node:fs/promises';
          import { AccountSwitchManager } from ${JSON.stringify(PROVIDERS_DIST_URL)};
          const mgr = new AccountSwitchManager();
          await mgr.applyPreset('to-two', {
            onStepComplete: async ({ stepIndex }) => {
              if (stepIndex === 0) {
                console.log('PRESET_ACTIVE_T27');
                while (true) {
                  try { await fs.stat(${JSON.stringify(rel)}); break; } catch { await new Promise(r => setTimeout(r, 20)); }
                }
              }
            },
          });
          console.log('PRESET_COMPLETED_T27');
        `,
        sb.env,
      );
      const pPresetDone = waitForExit(pPreset);
      await waitForStdoutLine(pPreset, 'PRESET_ACTIVE_T27');

      const repPromise = sb.mgr.repair({ dryRun: false, migrateVault: false });
      await new Promise((r) => setTimeout(r, 150));
      await fsp.writeFile(rel, '1');

      const [presetRes, rep] = await Promise.all([pPresetDone, repPromise]);
      expect(presetRes.code).toBe(0);
      expect(presetRes.stdout).toContain('PRESET_COMPLETED_T27');
      expect(rep.summary.applied).toBe(0);
      const reg = await sb.mgr.registry.load();
      expect(reg.providers.claude.activeAccountId).toBe('cc_2');
      expect(reg.providers.codex.activeAccountId).toBe(seeded.cx2Id);
      expect(reg.providers.antigravity.activeAccountId).toBe('agy_2');
    });

    it('T28: SIGKILL crash mid-preset blocks subsequent mutations until verified repair completes', async () => {
      const sb = await createSandbox('t28');
      await seedStandardAccounts(sb);
      const bundle = await writeBundleFile(sb.root, [
        {
          account: {
            id: 'cc_3',
            provider: 'claude',
            slot: 3,
            email: 'c3-blk@test.local',
            authMethod: 'api_key',
            addedAt: '2026-12-06T00:00:00Z',
          },
          secret: makeClaudeApiSecret('sk-ant-api03-v4claude_secret_3'),
        },
      ]);

      const pCrash = spawnSandboxScript(
        `
          import { AccountSwitchManager } from ${JSON.stringify(PROVIDERS_DIST_URL)};
          const mgr = new AccountSwitchManager();
          await mgr.applyPreset('to-two', {
            onStepComplete: async ({ stepIndex }) => {
              if (stepIndex === 0) {
                console.log('CRASH_MID_PRESET');
                await new Promise(() => {});
              }
            },
          });
        `,
        sb.env,
      );
      const done = waitForExit(pCrash);
      await waitForStdoutLine(pCrash, 'CRASH_MID_PRESET');
      pCrash.kill('SIGKILL');
      await done;

      await expect(sb.mgr.switchAccount('claude', 'cc_1')).rejects.toMatchObject({
        code: 'state_conflict',
      });
      await expect(sb.mgr.importBundle({ rawContent: fs.readFileSync(bundle, 'utf8') })).rejects.toMatchObject({
        code: 'state_conflict',
      });
      await expect(sb.mgr.applyPreset('back-one')).rejects.toMatchObject({
        code: 'state_conflict',
      });

      const rep = await sb.mgr.repair({ dryRun: false, migrateVault: false });
      expect(rep.actions.some((a) => a.kind === 'reconcile_preset' && a.status === 'applied')).toBe(
        true,
      );
      const reg = await sb.mgr.registry.load();
      expect(reg.providers.claude.activeAccountId).toBe('cc_1');

      await expect(sb.mgr.applyPreset('to-two')).resolves.toHaveLength(3);
    });

    it('T29: nested substep, verified compensation, and deferred step inside applyPreset never deadlock and leave clean outcome', async () => {
      const sb = await createSandbox('t29');
      const seeded = await seedStandardAccounts(sb);

      vi.spyOn(sb.mgr.codex, 'switchToAccount').mockResolvedValueOnce({
        provider: 'codex',
        switched: false,
        fromAccountId: seeded.cx1Id,
        toAccountId: seeded.cx2Id,
        toLabel: 'x2@test.local',
        impact: 'hot',
        reason: 'desktop_running_deferred',
        warnings: [],
      });

      await expect(sb.mgr.applyPreset('to-two')).rejects.toThrow(
        /desktop_running_deferred.*rolled back \(verified\)/i,
      );

      const reg = await sb.mgr.registry.load();
      expect(reg.providers.claude.activeAccountId).toBe('cc_1');
      expect(reg.providers.codex.activeAccountId).toBe(seeded.cx1Id);
      expect((await readValidatedTxJournal(sb.home, 'preset')).status).toBe('absent');
    });

    it('T30: external writer modifies live credential before compensation -> detects conflict, refuses clobber, keeps needs_recovery', async () => {
      const sb = await createSandbox('t30');
      const seeded = await seedStandardAccounts(sb);

      // Step 1 switches Claude to cc_2; before Step 2 switches Codex, an external process writes an untracked Claude API key!
      vi.spyOn(sb.mgr.codex, 'switchToAccount').mockImplementationOnce(async () => {
        await fsp.writeFile(
          path.join(sb.claudeDir, '.claude.json'),
          JSON.stringify({ primaryApiKey: 'sk-ant-api03-v4claude_secret_3' }),
          'utf8',
        );
        if (process.platform === 'darwin') {
          await sb.mgr.osSecurity.writeCredential(
            'Claude Code',
            process.env.USER || 'claude',
            'sk-ant-api03-v4claude_secret_3',
          );
        }
        return {
          provider: 'codex',
          switched: false,
          fromAccountId: seeded.cx1Id,
          toAccountId: seeded.cx2Id,
          toLabel: 'x2@test.local',
          impact: 'hot',
          reason: 'desktop_running_deferred',
          warnings: [],
        };
      });

      await expect(sb.mgr.applyPreset('to-two')).rejects.toThrow(/external credential change/i);

      // External credential MUST NOT be overwritten!
      const liveClaude = JSON.parse(
        await fsp.readFile(path.join(sb.claudeDir, '.claude.json'), 'utf8'),
      ) as { primaryApiKey?: string };
      expect(liveClaude.primaryApiKey).toBe('sk-ant-api03-v4claude_secret_3');
      if (process.platform === 'darwin') {
        expect(
          await sb.mgr.osSecurity.readCredential('Claude Code', process.env.USER || 'claude'),
        ).toBe('sk-ant-api03-v4claude_secret_3');
      }

      const jRes = await readValidatedTxJournal(sb.home, 'preset');
      expect(jRes.status).toBe('valid');
      if (jRes.status === 'valid' && jRes.journal.kind === 'preset') {
        expect(jRes.journal.phase).toBe('needs_recovery');
        expect(jRes.journal.steps[0]?.status).toBe('needs_recovery');
      }
    });

    it('T31: direct create/update/clear journal APIs enforce ownership, fail closed on corrupt/0-byte/unsupported files', async () => {
      const sb = await createSandbox('t31');
      const baseJournal = {
        schemaVersion: 1 as const,
        txId: 'tx-owner-1',
        kind: 'switch' as const,
        provider: 'claude' as const,
        fromAccountId: 'cc_1',
        toAccountId: 'cc_2',
        phase: 'applying' as const,
        startedAt: '2026-12-06T00:00:00Z',
      };

      const txPath = await createTxJournalIfAbsent(sb.home, baseJournal);
      await expect(
        createTxJournalIfAbsent(sb.home, { ...baseJournal, txId: 'tx-other-2' }),
      ).rejects.toMatchObject({ code: 'state_conflict' });

      await expect(
        updateTxJournalIfOwned(sb.home, 'claude', 'wrong-tx-id', {
          ...baseJournal,
          txId: 'wrong-tx-id',
        }),
      ).rejects.toMatchObject({ code: 'state_conflict' });

      expect(await clearTxJournalIfOwned(sb.home, 'claude', 'wrong-tx-id')).toBe(false);
      await expect(fsp.stat(txPath)).resolves.toBeDefined();
      expect(await clearTxJournalIfOwned(sb.home, 'claude', 'tx-owner-1')).toBe(true);

      // 0-byte truncated file -> fail-closed
      await ensurePrivateDir(path.dirname(txPath));
      await fsp.writeFile(txPath, '', 'utf8');
      await expect(
        createTxJournalIfAbsent(sb.home, { ...baseJournal, txId: 'tx-new' }),
      ).rejects.toMatchObject({ code: 'state_conflict' });
      expect(await clearTxJournalIfOwned(sb.home, 'claude', 'tx-new')).toBe(false);
      expect((await fsp.readFile(txPath, 'utf8')).length).toBe(0);

      // Unsupported schemaVersion 99 -> fail-closed
      await fsp.writeFile(
        txPath,
        JSON.stringify({ ...baseJournal, schemaVersion: 99, txId: 'tx-v99' }),
        'utf8',
      );
      await expect(
        updateTxJournalIfOwned(sb.home, 'claude', 'tx-v99', { ...baseJournal, txId: 'tx-v99' }),
      ).rejects.toMatchObject({ code: 'state_conflict' });
      expect((await readValidatedTxJournal(sb.home, 'claude')).status).toBe('unsupported_version');
    });

    it('T32: integrated CLI, Web createAccswApp, and scheduler across 3-provider fixtures preserve identity/vault/registry and redact secrets', async () => {
      const sb = await createSandbox('t32');
      const seeded = await seedStandardAccounts(sb);

      // 1) Web app state + preset switch request
      const web = createAccswApp({ manager: sb.mgr });
      try {
        const resAuth = await web.app.request('http://127.0.0.1/api/v1/state', {
          headers: {
            Host: '127.0.0.1',
            'x-accsw-token': web.sessionToken,
          },
        });
        expect(resAuth.status).toBe(200);
        const bodyText = await resAuth.text();
        assertNoSecretLeak(bodyText);

        // Concurrent scheduler tick + Web preset switch under coordinator
        const switchReqPromise = web.app.request('http://127.0.0.1/api/v1/presets/to-two/apply', {
          method: 'POST',
          headers: {
            Host: '127.0.0.1',
            'x-accsw-token': web.sessionToken,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({}),
        });
        const tickPromise = sb.mgr.runAutoSwitchTick();
        const [switchRes, tickRes] = await Promise.all([switchReqPromise, tickPromise]);
        expect(switchRes.status).toBe(200);
        assertNoSecretLeak(await switchRes.text());
        assertNoSecretLeak(JSON.stringify(tickRes));

        // 2) CLI switch back and run doctor --json
        const program = buildProgram(sb.mgr);
        const outChunks: string[] = [];
        const logSpy = vi.spyOn(console, 'log').mockImplementation((...args) => {
          outChunks.push(args.map(String).join(' '));
        });
        try {
          await program.parseAsync(['node', 'accsw', 'preset', 'use', 'back-one', '--json']);
          await program.parseAsync(['node', 'accsw', 'doctor', '--json']);
        } finally {
          logSpy.mockRestore();
        }
        const combinedOut = outChunks.join('\n');
        assertNoSecretLeak(combinedOut);

        const regFinal = await sb.mgr.registry.load();
        expect(regFinal.providers.claude.activeAccountId).toBe('cc_1');
        expect(regFinal.providers.codex.activeAccountId).toBe(seeded.cx1Id);
        expect(regFinal.providers.antigravity.activeAccountId).toBe('agy_1');
      } finally {
        await web.stopBackground();
      }
      // Keep CORE_DIST_URL referenced only if needed by static analyzers
      expect(typeof CORE_DIST_URL).toBe('string');
    });
  });
});
