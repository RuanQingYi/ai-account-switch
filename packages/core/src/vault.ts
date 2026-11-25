import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { atomicWriteFile, ensurePrivateDir, withFileLock } from './fs-atomic.js';
import type { OsSecurityBackend } from './os-security/index.js';
import { getAccswHome, getRawVaultKeyPath, getVaultDir, getVaultKeyPath } from './paths.js';
import { AccswError } from './types.js';

const VAULT_PREFIX = 'accsw-vault:v1:';
const EXPORT_PREFIX = 'accsw-export:v1:';
const VAULT_AAD = Buffer.from('accsw-vault:v1', 'ascii');
const EXPORT_AAD = Buffer.from('accsw-export:v1', 'ascii');

export class EncryptedVault {
  private cachedKey: Buffer | null = null;

  constructor(
    private readonly home: string = getAccswHome(),
    private readonly osSecurity: OsSecurityBackend,
  ) {}

  private keyMode(): 'dpapi' | 'file' {
    return process.env.ACCSW_VAULT_KEY_MODE === 'file' ? 'file' : 'dpapi';
  }

  public snapshotPath(provider: string, accountId: string): string {
    const safeId = accountId.replace(/[^a-zA-Z0-9._-]/g, '_');
    return path.join(getVaultDir(this.home), provider, `${safeId}.enc`);
  }

  public async loadMasterKey(createIfMissing: boolean): Promise<Buffer> {
    if (this.cachedKey) return this.cachedKey;

    if (this.keyMode() === 'file') {
      const rawPath = getRawVaultKeyPath(this.home);
      const existing = await fsp.readFile(rawPath, 'utf8').catch(() => null);
      if (existing) {
        const key = Buffer.from(existing.trim(), 'base64');
        if (key.length !== 32) {
          throw new AccswError('vault_error', 'Corrupt raw vault key file');
        }
        this.cachedKey = key;
        return key;
      }
      if (!createIfMissing) {
        throw new AccswError('vault_error', 'Vault master key does not exist');
      }
      return await withFileLock(`${rawPath}.lock`, async () => {
        const retry = await fsp.readFile(rawPath, 'utf8').catch(() => null);
        if (retry) {
          const key = Buffer.from(retry.trim(), 'base64');
          if (key.length === 32) {
            this.cachedKey = key;
            return key;
          }
        }
        const key = crypto.randomBytes(32);
        await atomicWriteFile(rawPath, `${key.toString('base64')}\n`, 0o600);
        this.cachedKey = key;
        return key;
      });
    }

    const dpapiPath = getVaultKeyPath(this.home);
    const existingWrapped = await fsp.readFile(dpapiPath).catch(() => null);
    if (existingWrapped) {
      const unwrapped = Buffer.from(await this.osSecurity.unprotectData(existingWrapped));
      if (unwrapped.length !== 32) {
        throw new AccswError('vault_error', 'Unwrapped vault master key has invalid length');
      }
      this.cachedKey = unwrapped;
      return unwrapped;
    }

    if (!createIfMissing) {
      throw new AccswError('vault_error', 'Vault master key does not exist');
    }

    return await withFileLock(`${dpapiPath}.lock`, async () => {
      const retryWrapped = await fsp.readFile(dpapiPath).catch(() => null);
      if (retryWrapped) {
        const unwrapped = Buffer.from(await this.osSecurity.unprotectData(retryWrapped));
        if (unwrapped.length === 32) {
          this.cachedKey = unwrapped;
          return unwrapped;
        }
      }
      const key = crypto.randomBytes(32);
      const wrapped = await this.osSecurity.protectData(key);
      await atomicWriteFile(dpapiPath, wrapped, 0o600);
      this.cachedKey = key;
      return key;
    });
  }

  public async seal(plaintext: string | Uint8Array): Promise<string> {
    const key = await this.loadMasterKey(true);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(VAULT_AAD);
    const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${VAULT_PREFIX}${Buffer.concat([iv, tag, enc]).toString('base64')}`;
  }

  public async unseal(encoded: string): Promise<Buffer> {
    const trimmed = encoded.trim();
    if (!trimmed.startsWith(VAULT_PREFIX)) {
      throw new AccswError('vault_error', 'Snapshot does not carry expected accsw-vault prefix');
    }
    const raw = Buffer.from(trimmed.slice(VAULT_PREFIX.length), 'base64');
    if (raw.length < 12 + 16) {
      throw new AccswError('vault_error', 'Vault ciphertext is truncated');
    }
    const key = await this.loadMasterKey(false);
    const iv = raw.subarray(0, 12);
    const tag = raw.subarray(12, 28);
    const enc = raw.subarray(28);
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAAD(VAULT_AAD);
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(enc), decipher.final()]);
    } catch (err) {
      throw new AccswError('vault_error', 'Failed to decrypt vault snapshot', { cause: err });
    }
  }

  public async saveSecret(provider: string, accountId: string, jsonOrText: string): Promise<void> {
    const filePath = this.snapshotPath(provider, accountId);
    await ensurePrivateDir(path.dirname(filePath));
    const sealed = await this.seal(jsonOrText);
    await atomicWriteFile(filePath, `${sealed}\n`, 0o600);
  }

  public async loadSecret(provider: string, accountId: string): Promise<string | null> {
    const filePath = this.snapshotPath(provider, accountId);
    const raw = await fsp.readFile(filePath, 'utf8').catch(() => null);
    if (raw === null) return null;
    const plain = await this.unseal(raw);
    return plain.toString('utf8');
  }

  public async deleteSecret(provider: string, accountId: string): Promise<void> {
    const filePath = this.snapshotPath(provider, accountId);
    await fsp.unlink(filePath).catch(() => {});
  }

  public static encryptPassphraseBundle(plaintext: string | Uint8Array, passphrase: string): string {
    if (!passphrase) {
      throw new AccswError('vault_error', 'Passphrase cannot be empty');
    }
    const salt = crypto.randomBytes(16);
    const key = crypto.scryptSync(passphrase, salt, 32, { N: 16384, r: 8, p: 1 });
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(EXPORT_AAD);
    const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${EXPORT_PREFIX}${Buffer.concat([salt, iv, tag, enc]).toString('base64')}`;
  }

  public static decryptPassphraseBundle(encoded: string, passphrase: string): Buffer {
    const trimmed = encoded.trim();
    if (!trimmed.startsWith(EXPORT_PREFIX)) {
      throw new AccswError('vault_error', 'Not an encrypted accsw export bundle');
    }
    const raw = Buffer.from(trimmed.slice(EXPORT_PREFIX.length), 'base64');
    if (raw.length < 16 + 12 + 16) {
      throw new AccswError('vault_error', 'Encrypted export bundle is truncated');
    }
    const salt = raw.subarray(0, 16);
    const iv = raw.subarray(16, 28);
    const tag = raw.subarray(28, 44);
    const enc = raw.subarray(44);
    const key = crypto.scryptSync(passphrase, salt, 32, { N: 16384, r: 8, p: 1 });
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAAD(EXPORT_AAD);
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(enc), decipher.final()]);
    } catch (err) {
      throw new AccswError('vault_error', 'Wrong passphrase or corrupted export bundle', { cause: err });
    }
  }
}
