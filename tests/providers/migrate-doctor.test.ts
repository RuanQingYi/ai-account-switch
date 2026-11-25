import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { MemoryOsSecurityBackend, getAccswHome } from '../../packages/core/src/index.js';
import { AccountSwitchManager } from '../../packages/providers/src/index.js';

function encryptAgyFixture(plaintext: string, keyBuf: Buffer): string {
  const prefix = 'agy-auth-encrypted:v1:';
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, nonce);
  cipher.setAAD(Buffer.from(prefix, 'ascii'));
  const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return prefix + Buffer.concat([nonce, enc, tag]).toString('base64');
}

describe('Legacy migrators & doctor', () => {
  it('migrates read-only from cswap, codex-auth, and encrypted agy-auth snapshots', async () => {
    const root = path.join(getAccswHome(), 'migrate-test');
    const cswapDir = path.join(root, 'cswap-old');
    const codexDir = path.join(root, 'codex-old');
    const agyDir = path.join(root, 'agy-old');

    process.env.ACCSW_MIGRATE_CSWAP_DIR = cswapDir;
    process.env.ACCSW_MIGRATE_CODEX_AUTH_DIR = codexDir;
    process.env.ACCSW_MIGRATE_AGY_AUTH_DIR = agyDir;

    // 1) cswap fixture
    await fsp.mkdir(path.join(cswapDir, 'credentials'), { recursive: true });
    await fsp.mkdir(path.join(cswapDir, 'configs'), { recursive: true });
    await fsp.writeFile(
      path.join(cswapDir, 'sequence.json'),
      JSON.stringify({
        activeAccountNumber: 1,
        accounts: [{ number: 1, email: 'c1@example.com', uuid: 'uuid-c1', alias: 'cc-main', threshold: 85 }],
      }),
    );
    await fsp.writeFile(
      path.join(cswapDir, 'credentials', '.claude-credentials-1-c1@example.com.json'),
      JSON.stringify({ claudeAiOauth: { accessToken: 'at', refreshToken: 'rt' } }),
    );

    // 2) codex-auth fixture
    await fsp.mkdir(codexDir, { recursive: true });
    const recKey = 'u1::acc1';
    const fileKey = Buffer.from(recKey, 'utf8').toString('base64url');
    await fsp.writeFile(
      path.join(codexDir, 'registry.json'),
      JSON.stringify({
        schema_version: 4,
        active_account_key: recKey,
        accounts: [{ account_key: recKey, email: 'cx@example.com', alias: 'cx-work', plan: 'plus' }],
      }),
    );
    const jwt = `${Buffer.from('{}').toString('base64url')}.${Buffer.from(
      JSON.stringify({
        email: 'cx@example.com',
        'https://api.openai.com/auth': { chatgpt_user_id: 'u1', chatgpt_account_id: 'acc1' },
      }),
    ).toString('base64url')}.sig`;
    await fsp.writeFile(
      path.join(codexDir, `${fileKey}.auth.json`),
      JSON.stringify({
        auth_mode: 'chatgpt',
        tokens: { id_token: jwt, access_token: jwt, refresh_token: 'rt_cx', account_id: 'acc1' },
      }),
    );

    // 3) encrypted agy-auth fixture
    await fsp.mkdir(path.join(agyDir, 'accounts'), { recursive: true });
    const agyKey = crypto.randomBytes(32);
    await fsp.writeFile(path.join(agyDir, 'encryption.key'), agyKey.toString('base64'));
    await fsp.writeFile(
      path.join(agyDir, 'registry.json'),
      JSON.stringify({
        version: 2,
        active: 'acct_1234567890',
        accounts: [{ id: 'acct_1234567890', email: 'agy@gmail.com', alias: 'agy-home', auth_method: 'consumer' }],
      }),
    );
    const agyPlain = JSON.stringify({
      token: { access_token: 'ya29.x', refresh_token: '1//rt', token_type: 'Bearer' },
      auth_method: 'consumer',
      id_token_email: 'agy@gmail.com',
    });
    await fsp.writeFile(
      path.join(agyDir, 'accounts', 'acct_1234567890.json'),
      encryptAgyFixture(agyPlain, agyKey),
    );
    await fsp.writeFile(
      path.join(agyDir, 'accounts', 'acct_1234567890.installation_id'),
      '22222222-2222-4222-8222-222222222222',
    );

    const mgr = new AccountSwitchManager({
      home: path.join(root, 'accsw'),
      osSecurity: new MemoryOsSecurityBackend(),
    });

    const dry = await mgr.migrateFromLegacy('all', true);
    expect(dry.importedCount).toBe(3);

    const real = await mgr.migrateFromLegacy('all', false);
    expect(real.importedCount).toBe(3);
    expect(real.errorCount).toBe(0);

    const state = await mgr.getState();
    expect(state.providers.claude.accounts[0]?.account.alias).toBe('cc-main');
    expect(state.providers.codex.accounts[0]?.account.alias).toBe('cx-work');
    expect(state.providers.antigravity.accounts[0]?.account.alias).toBe('agy-home');

    const doctor = await mgr.doctor();
    expect(doctor.checks.length).toBeGreaterThanOrEqual(5);
  });
});
