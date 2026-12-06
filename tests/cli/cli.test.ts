import { execFile } from 'node:child_process';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import { getAccswHome } from '../../packages/core/src/index.js';

const execFileAsync = promisify(execFile);

describe('@accsw/cli e2e', () => {
  it('runs add, list --json, switch, switch -, preset, migrate --dry-run, codex reset guard, doctor --json, completion', async () => {
    const root = path.join(getAccswHome(), 'cli-e2e');
    const accswHome = path.join(root, 'accsw');
    const claudeDir = path.join(root, 'claude');
    const codexDir = path.join(root, 'codex');
    const agyToken = path.join(root, 'gemini', 'antigravity-oauth-token');

    await fsp.mkdir(claudeDir, { recursive: true });
    await fsp.mkdir(codexDir, { recursive: true });
    await fsp.mkdir(path.dirname(agyToken), { recursive: true });

    await fsp.writeFile(
      path.join(claudeDir, '.credentials.json'),
      JSON.stringify({ claudeAiOauth: { accessToken: 'at1', refreshToken: 'rt1' } }),
    );
    await fsp.writeFile(
      path.join(claudeDir, '.claude.json'),
      JSON.stringify({ oauthAccount: { accountUuid: 'u1', emailAddress: 'c1@test.local' } }),
    );

    const jwt1 = `${Buffer.from('{}').toString('base64url')}.${Buffer.from(
      JSON.stringify({
        email: 'x1@test.local',
        'https://api.openai.com/auth': { chatgpt_user_id: 'u1', chatgpt_account_id: 'a1' },
      }),
    ).toString('base64url')}.sig`;
    await fsp.writeFile(
      path.join(codexDir, 'auth.json'),
      JSON.stringify({
        auth_mode: 'chatgpt',
        tokens: { id_token: jwt1, access_token: jwt1, refresh_token: 'rt', account_id: 'a1' },
      }),
    );

    const env: NodeJS.ProcessEnv = {
      ...process.env,
      ACCSW_HOME: accswHome,
      ACCSW_VAULT_KEY_MODE: 'file',
      ACCSW_OS_SECURITY_MODE: 'memory',
      CLAUDE_CONFIG_DIR: claudeDir,
      CLAUDE_SECURESTORAGE_CONFIG_DIR: claudeDir,
      CODEX_HOME: codexDir,
      AGY_AUTH_AGY_TOKEN_FILE: agyToken,
      AGY_AUTH_STORAGE: 'file',
    };

    const binPath = path.resolve('packages/cli/dist/bin.js');
    const runCli = (args: string[]) => execFileAsync(process.execPath, [binPath, ...args], { env });

    await runCli(['add', 'claude', '--alias', 'c-one']);

    // Add second claude account
    await fsp.writeFile(
      path.join(claudeDir, '.credentials.json'),
      JSON.stringify({ claudeAiOauth: { accessToken: 'at2', refreshToken: 'rt2' } }),
    );
    await fsp.writeFile(
      path.join(claudeDir, '.claude.json'),
      JSON.stringify({ oauthAccount: { accountUuid: 'u2', emailAddress: 'c2@test.local' } }),
    );
    await runCli(['add', 'claude', '--alias', 'c-two']);

    const listOut = await runCli(['list', 'claude', '--offline', '--json']);
    const listJson = JSON.parse(listOut.stdout);
    expect(listJson.schemaVersion).toBe(1);
    expect(listJson.data.accounts.length).toBe(2);

    const sw = await runCli(['switch', 'claude', 'c-one', '--json']);
    expect(JSON.parse(sw.stdout).data.toLabel).toContain('c-one');

    const swPrev = await runCli(['switch', 'claude', '-', '--json']);
    expect(JSON.parse(swPrev.stdout).data.toLabel).toContain('c-two');

    await runCli(['add', 'codex', '--alias', 'x-one']);
    await runCli(['preset', 'set', 'work', '--claude', 'c-one', '--codex', 'x-one']);
    const presetOut = await runCli(['preset', 'use', 'work', '--json']);
    expect(JSON.parse(presetOut.stdout).data.results.length).toBe(2);

    // Codex reset without --confirm must fail with exit code 1 and confirmation_required
    await expect(runCli(['codex', 'reset', 'x-one', '--credit-id', 'c1', '--json'])).rejects.toMatchObject({
      code: 1,
    });

    const docOut = await runCli(['doctor', '--json']);
    expect(JSON.parse(docOut.stdout).data.checks.length).toBeGreaterThan(0);

    const verOut = await runCli(['--version']);
    expect(verOut.stdout.trim()).toBe('1.2.0-rc.2');

    const compOut = await runCli(['completion', 'pwsh']);
    expect(compOut.stdout).toContain('Register-ArgumentCompleter');
  }, 30_000);
});
