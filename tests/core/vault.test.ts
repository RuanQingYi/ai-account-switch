import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import {
  EncryptedVault,
  MemoryOsSecurityBackend,
  RollingBackupStore,
  atomicWriteFile,
  expectedVaultFilenames,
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

  it('binds vault v2 AAD per account, avoids ID collisions, rejects bad providers, and reads legacy v1 files seamlessly', async () => {
    const home = path.join(getAccswHome(), 'vault-test-v2');
    const security = new MemoryOsSecurityBackend();
    const vault = new EncryptedVault(home, security);

    // 1. Previously colliding account IDs stay completely separate
    await vault.saveSecret('codex', 'acct:1', '{"id":"colon"}');
    await vault.saveSecret('codex', 'acct/1', '{"id":"slash"}');
    expect(await vault.loadSecret('codex', 'acct:1')).toBe('{"id":"colon"}');
    expect(await vault.loadSecret('codex', 'acct/1')).toBe('{"id":"slash"}');
    expect(vault.snapshotPath('codex', 'acct:1')).not.toBe(vault.snapshotPath('codex', 'acct/1'));

    // 2. Ciphertext copied from acct-a to acct-b MUST fail AAD verification
    await vault.saveSecret('claude', 'acct-a', '{"secret":"A"}');
    await vault.saveSecret('claude', 'acct-b', '{"secret":"B"}');
    const rawA = await fsp.readFile(vault.snapshotPath('claude', 'acct-a'), 'utf8');
    await fsp.writeFile(vault.snapshotPath('claude', 'acct-b'), rawA, 'utf8');
    await expect(vault.loadSecret('claude', 'acct-b')).rejects.toThrow();

    // 3. Invalid provider / traversal rejected
    expect(() => vault.snapshotPath('../escape', 'acct-1')).toThrow();
    await expect(vault.saveSecret('../escape', 'acct-1', 'x')).rejects.toThrow();

    // 4. Backward compatibility: legacy v1 file loads cleanly and upgrades to v2 on save
    const legacyPath = vault.legacySnapshotPath('antigravity', 'acct_legacy_v1');
    await fsp.mkdir(path.dirname(legacyPath), { recursive: true });
    const legacyCipher = await vault.seal('{"legacy":true}');
    await fsp.writeFile(legacyPath, `${legacyCipher}\n`, 'utf8');

    expect(await vault.loadSecret('antigravity', 'acct_legacy_v1')).toBe('{"legacy":true}');
    expect(expectedVaultFilenames('antigravity', 'acct_legacy_v1')).toContain(path.basename(legacyPath));

    await vault.saveSecret('antigravity', 'acct_legacy_v1', '{"upgraded":true}');
    expect(await vault.loadSecret('antigravity', 'acct_legacy_v1')).toBe('{"upgraded":true}');
    expect(fs.existsSync(legacyPath)).toBe(false);
    expect(fs.existsSync(vault.snapshotPath('antigravity', 'acct_legacy_v1'))).toBe(true);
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

  it('retains the 5 newest backups even with 12 snapshots inside the same UTC second and rejects unsafe kind', async () => {
    const dir = path.join(getAccswHome(), 'backup-same-second');
    const backups = new RollingBackupStore(path.join(dir, 'backups'), 5);

    await expect(backups.snapshot('../escape', 'bad')).rejects.toThrow(/Invalid backup kind/);
    await expect(backups.listKind('../escape')).rejects.toThrow(/Invalid backup kind/);

    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date('2026-12-06T12:34:56.000Z'));
      for (let i = 0; i < 12; i++) {
        await backups.snapshot('registry', `payload-${i}`);
      }
      const kept = await backups.listKind('registry');
      expect(kept).toEqual([
        'registry-20261206-123456.11.bak',
        'registry-20261206-123456.10.bak',
        'registry-20261206-123456.9.bak',
        'registry-20261206-123456.8.bak',
        'registry-20261206-123456.7.bak',
      ]);
      const newestContent = await fsp.readFile(path.join(dir, 'backups', kept[0]!), 'utf8');
      expect(newestContent).toBe('payload-11');
    } finally {
      vi.useRealTimers();
    }
  });
});
