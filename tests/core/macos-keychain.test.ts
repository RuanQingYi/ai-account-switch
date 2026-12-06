import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';
import {
  AccswError,
  EncryptedVault,
  PosixOsSecurityBackend,
  buildSecurityInteractiveAddCommand,
} from '../../packages/core/src/index.js';

const execFileAsync = promisify(execFile);
const tempRoots: string[] = [];

async function makeTempDir(prefix = 'accsw-mactest-'): Promise<string> {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), prefix));
  tempRoots.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempRoots.length > 0) {
    const dir = tempRoots.pop()!;
    await fsp.rm(dir, { recursive: true, force: true }).catch(() => {});
  }
});

describe('macOS Keychain write hardening & wrap-key safety', () => {
  it('never leaks secret/hex in argv or errors, never uses -A, and never pre-deletes before -U update', async () => {
    const secret = 'sk-ant-oat01-super-secret-value-12345';
    const secretHex = Buffer.from(secret, 'utf8').toString('hex');
    const execCalls: Array<{ file: string; args: string[] }> = [];
    const spawnCalls: Array<{ file: string; args: string[]; stdinText: string }> = [];

    const store = new Map<string, string>();
    store.set('Claude Code::alice', 'previous-secret');

    const backend = new PosixOsSecurityBackend({
      platform: 'darwin',
      keychainPath: '/tmp/test-login.keychain-db',
      trustedAppPaths: ['/usr/bin/security'],
      execRunner: async (file, args) => {
        execCalls.push({ file, args });
        if (args[0] === 'find-generic-password') {
          const sIdx = args.indexOf('-s') + 1;
          const aIdx = args.indexOf('-a') + 1;
          const val = store.get(`${args[sIdx]}::${args[aIdx]}`);
          if (!val) {
            const err = new Error('could not be found in the keychain') as Error & { code?: number };
            err.code = 44;
            throw err;
          }
          return { stdout: `${val}\n`, stderr: '' };
        }
        throw new Error(`unexpected exec: ${args.join(' ')}`);
      },
      spawnRunner: async (file, args, stdinText) => {
        spawnCalls.push({ file, args, stdinText });
        return { code: 0, stdout: '', stderr: `security: error ${secret} (${secretHex}) denied` };
      },
    });

    let caught: unknown;
    try {
      await backend.writeCredential('Claude Code', 'alice', secret);
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(AccswError);
    const errMsg = (caught as Error).message;
    expect(errMsg).not.toContain(secret);
    expect(errMsg).not.toContain(secretHex);

    // Must never invoke delete-generic-password before updating
    expect(execCalls.some((c) => c.args.includes('delete-generic-password'))).toBe(false);
    expect(spawnCalls).toHaveLength(1);
    expect(spawnCalls[0]!.file).toBe('/usr/bin/security');
    expect(spawnCalls[0]!.args).toEqual(['-i']);
    expect(spawnCalls[0]!.args.join(' ')).not.toContain(secret);
    expect(spawnCalls[0]!.args.join(' ')).not.toContain(secretHex);
    // Updating existing item uses -U WITHOUT -T or -A (avoids SecKeychainItemSetAccess UI prompt)
    expect(spawnCalls[0]!.stdinText).toContain('add-generic-password -U');
    expect(spawnCalls[0]!.stdinText).toContain(`-X ${secretHex}`);
    expect(spawnCalls[0]!.stdinText).not.toMatch(/(?:^|\s)-[AT](?:\s|$)/);

    // Failed update preserved the predecessor item intact
    await expect(backend.readCredential('Claude Code', 'alice')).resolves.toBe('previous-secret');

    // Creating a brand-new item ('bob') passes -T "/usr/bin/security" (without -U and without -A)
    const bobSecret = 'sk-ant-oat01-bob-new-secret-999';
    const bobHex = Buffer.from(bobSecret, 'utf8').toString('hex');
    const createSpawns: Array<{ args: string[]; stdinText: string }> = [];
    const createBackend = new PosixOsSecurityBackend({
      platform: 'darwin',
      keychainPath: '/tmp/test-login.keychain-db',
      trustedAppPaths: ['/usr/bin/security'],
      execRunner: async () => {
        const err = new Error('could not be found in the keychain') as Error & { code?: number };
        err.code = 44;
        throw err;
      },
      spawnRunner: async (_file, args, stdinText) => {
        createSpawns.push({ args, stdinText });
        return { code: 0, stdout: '', stderr: '' };
      },
    });
    await createBackend.writeCredential('Claude Code', 'bob', bobSecret);
    expect(createSpawns).toHaveLength(1);
    expect(createSpawns[0]!.args).toEqual(['-i']);
    expect(createSpawns[0]!.stdinText).toContain('add-generic-password -s "Claude Code" -a "bob"');
    expect(createSpawns[0]!.stdinText).toContain(`-X ${bobHex}`);
    expect(createSpawns[0]!.stdinText).toContain('-T "/usr/bin/security"');
    expect(createSpawns[0]!.stdinText).not.toMatch(/(?:^|\s)-[AU](?:\s|$)/);
  });

  it('rejects control characters in Keychain attributes before invoking helper', async () => {
    const backend = new PosixOsSecurityBackend({ platform: 'darwin' });
    await expect(backend.writeCredential('bad\nservice', 'user', 'abc')).rejects.toMatchObject({
      code: 'credential_error',
    });
    expect(() =>
      buildSecurityInteractiveAddCommand({
        service: 'svc',
        user: 'usr\0bad',
        secretHex: '6162',
      }),
    ).toThrow(/Invalid/i);
  });

  it('refuses to generate replacement wrap key when Keychain is temporarily unavailable, and preserves legacy migration', async () => {
    const prevKeyMode = process.env.ACCSW_VAULT_KEY_MODE;
    delete process.env.ACCSW_VAULT_KEY_MODE;
    try {
    const dir = await makeTempDir();
    const fallbackPath = path.join(dir, '.posix-wrap-key');
    let keychainLocked = true;
    const keychainMap = new Map<string, string>();

    const makeBackend = (failKeychainWrites = false) =>
      new PosixOsSecurityBackend({
        platform: 'darwin',
        fallbackWrapKeyPath: fallbackPath,
        execRunner: async (_file, args) => {
          if (args[0] === 'find-generic-password') {
            if (keychainLocked) {
              const err = new Error('User interaction is not allowed.') as Error & { code?: number };
              err.code = 36;
              throw err;
            }
            const s = args[args.indexOf('-s') + 1];
            const a = args[args.indexOf('-a') + 1];
            const val = keychainMap.get(`${s}::${a}`);
            if (!val) {
              const err = new Error('The specified item could not be found in the keychain.') as Error & {
                code?: number;
              };
              err.code = 44;
              throw err;
            }
            return { stdout: `${val}\n`, stderr: '' };
          }
          throw new Error('unexpected exec');
        },
        spawnRunner: async (_file, _args, stdinText) => {
          if (keychainLocked || failKeychainWrites) {
            return { code: 1, stdout: '', stderr: 'User interaction is not allowed.' };
          }
          const m = stdinText.match(/-s "([^"]+)" -a "([^"]+)" -X ([0-9a-f]+)/);
          if (m) {
            keychainMap.set(`${m[1]}::${m[2]}`, Buffer.from(m[3]!, 'hex').toString('utf8'));
          }
          return { code: 0, stdout: '', stderr: '' };
        },
      });

    // Seed an existing usable vault while Keychain is unlocked
    keychainLocked = false;
    const home1 = path.join(dir, 'home1');
    await fsp.mkdir(home1, { recursive: true });
    const vault1 = new EncryptedVault(home1, makeBackend());
    await vault1.saveSecret('claude', 'c1', '{"token":"v1-secret"}');

    // Lock Keychain transiently -> unprotectData / saveSecret MUST fail closed, never rotate wrap key!
    keychainLocked = true;
    const vaultLocked = new EncryptedVault(home1, makeBackend());
    await expect(vaultLocked.loadSecret('claude', 'c1')).rejects.toMatchObject({
      code: 'vault_error',
    });
    await expect(vaultLocked.saveSecret('claude', 'c2', 'new')).rejects.toMatchObject({
      code: 'vault_error',
    });

    // Once unlocked, original wrap key is still intact and decrypts vault cleanly
    keychainLocked = false;
    const vaultUnlocked = new EncryptedVault(home1, makeBackend());
    await expect(vaultUnlocked.loadSecret('claude', 'c1')).resolves.toBe('{"token":"v1-secret"}');

    // Legacy .posix-wrap-key migration: pre-existing fallback key remains usable even if Keychain write fails
    keychainMap.clear();
    const legacyKey = crypto.randomBytes(32);
    await fsp.writeFile(fallbackPath, legacyKey.toString('base64'), 'utf8');
    const home2 = path.join(dir, 'home2');
    await fsp.mkdir(home2, { recursive: true });

    const preMigrVault = new EncryptedVault(home2, makeBackend(true));
    await preMigrVault.saveSecret('codex', 'cx1', '{"legacy":true}');
    expect(keychainMap.size).toBe(0);

    // Succeeding Keychain migration keeps vault decryptable both during and after
    const postMigrVault = new EncryptedVault(home2, makeBackend(false));
    await expect(postMigrVault.loadSecret('codex', 'cx1')).resolves.toBe('{"legacy":true}');
    expect(keychainMap.has('accsw-vault::master-wrap-key')).toBe(true);
    } finally {
      if (prevKeyMode === undefined) delete process.env.ACCSW_VAULT_KEY_MODE;
      else process.env.ACCSW_VAULT_KEY_MODE = prevKeyMode;
    }
  });

  describe.runIf(process.platform === 'darwin')('Native macOS temporary Keychain ACL & in-place update', () => {
    it('adds, updates in place, preserves prior item on locked failure, restricts ACL without -A, and roundtrips vault', async () => {
      const prevKeyMode = process.env.ACCSW_VAULT_KEY_MODE;
      delete process.env.ACCSW_VAULT_KEY_MODE;
      const dir = await makeTempDir('accsw-native-mac-');
      const keychainPath = path.join(dir, 'accsw-test.keychain-db');
      const keychainPass = `kc-pw-${crypto.randomUUID()}`;
      const fallbackPath = path.join(dir, '.posix-wrap-key');

      await execFileAsync('/usr/bin/security', ['create-keychain', '-p', keychainPass, keychainPath], {
        timeout: 10_000,
      });

      try {
        await execFileAsync('/usr/bin/security', ['set-keychain-settings', '-t', '3600', keychainPath], {
          timeout: 10_000,
        });
        await execFileAsync('/usr/bin/security', ['unlock-keychain', '-p', keychainPass, keychainPath], {
          timeout: 10_000,
        });

        const backend = new PosixOsSecurityBackend({
          keychainPath,
          fallbackWrapKeyPath: fallbackPath,
        });

        const initialJson = JSON.stringify({
          claudeAiOauth: { accessToken: 'sk-ant-oat01-first', label: 'xin chào\nline2' },
        });
        await backend.writeCredential('Claude Code-credentials-test', 'alice', initialJson);
        await expect(backend.readCredential('Claude Code-credentials-test', 'alice')).resolves.toBe(
          initialJson,
        );

        // In-place update preserves ACL and updates value cleanly
        const updatedJson = JSON.stringify({
          claudeAiOauth: { accessToken: 'sk-ant-oat01-second', label: 'updated-tiếng-việt' },
        });
        await backend.writeCredential('Claude Code-credentials-test', 'alice', updatedJson);
        await expect(backend.readCredential('Claude Code-credentials-test', 'alice')).resolves.toBe(
          updatedJson,
        );

        // Verify ACL via dump-keychain -a (every decrypt entry must restrict to /usr/bin/security, never allow-any NULL)
        const dumpOut = await execFileAsync('/usr/bin/security', ['dump-keychain', '-a', keychainPath], {
          timeout: 10_000,
        });
        const aclEntries = dumpOut.stdout.split(/(?=\bentry\s+\d+:)/i);
        const decryptEntries = aclEntries.filter((block) =>
          /authorizations[^:\n]*:[^\n]*\bdecrypt\b/i.test(block),
        );
        expect(decryptEntries.length).toBeGreaterThanOrEqual(1);
        for (const entryBlock of decryptEntries) {
          expect(entryBlock).toContain('/usr/bin/security');
          expect(entryBlock).not.toMatch(/applications:\s*<null>/i);
        }

        // Lock keychain -> update must fail while existing item stays intact after unlock
        await execFileAsync('/usr/bin/security', ['lock-keychain', keychainPath], {
          timeout: 10_000,
        });
        await expect(
          backend.writeCredential('Claude Code-credentials-test', 'alice', '{"lost":true}'),
        ).rejects.toMatchObject({ code: 'credential_error' });

        await execFileAsync('/usr/bin/security', ['unlock-keychain', '-p', keychainPass, keychainPath], {
          timeout: 10_000,
        });
        await expect(backend.readCredential('Claude Code-credentials-test', 'alice')).resolves.toBe(
          updatedJson,
        );

        // Vault wrap-key roundtrip + legacy .posix-wrap-key migration in isolated temp Keychain
        const legacyKey = crypto.randomBytes(32);
        await fsp.writeFile(fallbackPath, legacyKey.toString('base64'), 'utf8');
        const home = path.join(dir, 'vault-home');
        await fsp.mkdir(home, { recursive: true });
        const vault = new EncryptedVault(home, backend);
        await vault.saveSecret('codex', 'cx_native', '{"ok":true}');

        const status = await backend.readCredentialStatus('accsw-vault', 'master-wrap-key');
        expect(status.status).toBe('found');
        await fsp.rm(fallbackPath, { force: true });

        const vaultReloaded = new EncryptedVault(home, backend);
        await expect(vaultReloaded.loadSecret('codex', 'cx_native')).resolves.toBe('{"ok":true}');
      } finally {
        if (prevKeyMode === undefined) delete process.env.ACCSW_VAULT_KEY_MODE;
        else process.env.ACCSW_VAULT_KEY_MODE = prevKeyMode;
        await execFileAsync('/usr/bin/security', ['delete-keychain', keychainPath], {
          timeout: 10_000,
        }).catch(() => {});
      }
    });
  });
});
