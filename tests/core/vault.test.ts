import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  EncryptedVault,
  MemoryOsSecurityBackend,
  RollingBackupStore,
  atomicWriteFile,
  getAccswHome,
} from '../../packages/core/src/index.js';

describe('EncryptedVault & RollingBackupStore', () => {
  it('seals and unseals secrets with AES-256-GCM and rejects tampering', async () => {
    const home = path.join(getAccswHome(), 'vault-test-1');
    const security = new MemoryOsSecurityBackend();
    const vault = new EncryptedVault(home, security);

    await vault.saveSecret('claude', 'acct-1', JSON.stringify({ accessToken: 'sk-secret-123' }));
    const loaded = await vault.loadSecret('claude', 'acct-1');
    expect(loaded).toBe(JSON.stringify({ accessToken: 'sk-secret-123' }));

    // Tamper ciphertext on disk
    const file = vault.snapshotPath('claude', 'acct-1');
    const raw = fs.readFileSync(file, 'utf8').trim();
    const tampered = `${raw.slice(0, -4)}AAAA`;
    fs.writeFileSync(file, tampered, 'utf8');
    await expect(vault.loadSecret('claude', 'acct-1')).rejects.toThrow();
  });

  it('encrypts and decrypts passphrase export bundles', () => {
    const payload = JSON.stringify({ provider: 'codex', refreshToken: 'rt_abc' });
    const bundle = EncryptedVault.encryptPassphraseBundle(payload, 'correct-horse-battery');
    expect(bundle.startsWith('accsw-export:v1:')).toBe(true);

    const decoded = EncryptedVault.decryptPassphraseBundle(bundle, 'correct-horse-battery').toString('utf8');
    expect(decoded).toBe(payload);

    expect(() => EncryptedVault.decryptPassphraseBundle(bundle, 'wrong-pass')).toThrow();
  });

  it('keeps at most 5 deduplicated rolling backups and writes atomically', async () => {
    const dir = path.join(getAccswHome(), 'backup-test');
    const target = path.join(dir, 'state.json');
    await atomicWriteFile(target, '{"v":1}');
    expect(await fsp.readFile(target, 'utf8')).toBe('{"v":1}');

    const backups = new RollingBackupStore(path.join(dir, 'backups'), 5);
    await backups.snapshot('registry', 'same-content');
    const dup = await backups.snapshot('registry', 'same-content');
    expect(dup).toBeNull();

    for (let i = 1; i <= 7; i++) {
      await backups.snapshot('registry', `content-${i}`);
    }
    const kept = await backups.listKind('registry');
    expect(kept.length).toBe(5);
  });
});
