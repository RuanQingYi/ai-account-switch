import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll } from 'vitest';
import { installRealStoreWriteGuard } from '../packages/core/src/testing/write-guard.js';

const realHome = os.homedir();
const realAppData = process.env.APPDATA;
const realLocalAppData = process.env.LOCALAPPDATA;

const testSandboxRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'accsw-vitest-'));

installRealStoreWriteGuard({
  realHome,
  realAppData,
  realLocalAppData,
  allowedTestRoots: [testSandboxRoot],
});

process.env.ACCSW_HOME = path.join(testSandboxRoot, 'accsw-home');
process.env.ACCSW_VAULT_KEY_MODE = 'file';
process.env.ACCSW_OS_SECURITY_MODE = 'memory';
process.env.CLAUDE_CONFIG_DIR = path.join(testSandboxRoot, 'claude');
process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR = path.join(testSandboxRoot, 'claude-secure');
process.env.CODEX_HOME = path.join(testSandboxRoot, 'codex');
process.env.AGY_AUTH_HOME = path.join(testSandboxRoot, 'agy-auth');
process.env.AGY_AUTH_AGY_TOKEN_FILE = path.join(testSandboxRoot, 'gemini', 'antigravity-oauth-token');
process.env.AGY_AUTH_DESKTOP_TOKEN_FILE = path.join(testSandboxRoot, 'gemini', 'jetski-standalone-oauth-token');
process.env.AGY_DESKTOP_HOME = path.join(testSandboxRoot, 'antigravity-desktop');
process.env.AGY_DESKTOP_DATA_DIR = path.join(testSandboxRoot, 'antigravity-data');
process.env.AGY_AUTH_STORAGE = 'file';

beforeAll(() => {
  fs.mkdirSync(testSandboxRoot, { recursive: true });
});

afterAll(() => {
  try {
    fs.rmSync(testSandboxRoot, { recursive: true, force: true });
  } catch {
    // Ignore transient Windows file handle cleanup in temp dir
  }
});
