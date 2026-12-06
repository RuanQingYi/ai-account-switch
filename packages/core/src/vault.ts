import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { atomicWriteFile, ensurePrivateDir, withFileLock } from './fs-atomic.js';
import type { OsSecurityBackend } from './os-security/index.js';
import { getAccswHome, getRawVaultKeyPath, getVaultDir, getVaultKeyPath } from './paths.js';
import { AccswError } from './types.js';

const VAULT_V1_PREFIX = 'accsw-vault:v1:';
const VAULT_V2_PREFIX = 'accsw-vault:v2:';
const EXPORT_PREFIX = 'accsw-export:v1:';
const VAULT_V1_AAD = Buffer.from('accsw-vault:v1', 'ascii');
const EXPORT_AAD = Buffer.from('accsw-export:v1', 'ascii');
const PROVIDER_KEY_PATTERN = /^[a-z0-9_-]+$/;

function validateVaultKey(scope: string, accountId: string): void {
  if (!PROVIDER_KEY_PATTERN.test(scope)) {
    throw new AccswError('vault_error', `Invalid vault provider/scope: "${scope}"`);
  }
  if (!accountId || accountId.includes('\0')) {
    throw new AccswError('vault_error', 'Invalid vault accountId');
  }
}

function assertInsideDir(baseDir: string, candidatePath: string): void {
  const resolvedBase = path.resolve(baseDir);
  const resolvedCandidate = path.resolve(candidatePath);
  const rel = path.relative(resolvedBase, resolvedCandidate);
  if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new AccswError('vault_error', 'Vault path escapes vault directory');
  }
}

function vaultV2Aad(scope: string, accountId: string): Buffer {
  return Buffer.from(`accsw-vault:v2:${scope}:${accountId}`, 'utf8');
}

export function vaultV2Filename(provider: string, accountId: string): string {
  validateVaultKey(provider, accountId);
  const hash = crypto.createHash('sha256').update(`${provider}\0${accountId}`, 'utf8').digest('hex');
  return `${hash}.enc`;
}

export function legacyVaultV1Filename(accountId: string): string {
  const safeId = accountId.replace(/[^a-zA-Z0-9._-]/g, '_');
  return `${safeId}.enc`;
}

export function expectedVaultFilenames(provider: string, accountId: string): string[] {
  const v2 = vaultV2Filename(provider, accountId);
  const v1 = legacyVaultV1Filename(accountId);
  return v1 === v2 ? [v2] : [v2, v1];
}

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
    validateVaultKey(provider, accountId);
    const vaultRoot = getVaultDir(this.home);
    const target = path.join(vaultRoot, provider, vaultV2Filename(provider, accountId));
    assertInsideDir(vaultRoot, target);
    return target;
  }

  public legacySnapshotPath(provider: string, accountId: string): string {
    validateVaultKey(provider, accountId);
    const vaultRoot = getVaultDir(this.home);
    const target = path.join(vaultRoot, provider, legacyVaultV1Filename(accountId));
    assertInsideDir(vaultRoot, target);
    return target;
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
    cipher.setAAD(VAULT_V1_AAD);
    const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${VAULT_V1_PREFIX}${Buffer.concat([iv, tag, enc]).toString('base64')}`;
  }

  public async sealBuffer(scope: string, accountId: string, plaintext: string | Uint8Array): Promise<string> {
    validateVaultKey(scope, accountId);
    const key = await this.loadMasterKey(true);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(vaultV2Aad(scope, accountId));
    const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${VAULT_V2_PREFIX}${Buffer.concat([iv, tag, enc]).toString('base64')}`;
  }

  public async unseal(encoded: string): Promise<Buffer> {
    const trimmed = encoded.trim();
    if (!trimmed.startsWith(VAULT_V1_PREFIX)) {
      throw new AccswError('vault_error', 'Snapshot does not carry expected accsw-vault prefix');
    }
    return await this.decryptWithAad(trimmed.slice(VAULT_V1_PREFIX.length), VAULT_V1_AAD);
  }

  public async unsealBuffer(scope: string, accountId: string, encoded: string): Promise<Buffer> {
    validateVaultKey(scope, accountId);
    const trimmed = encoded.trim();
    if (trimmed.startsWith(VAULT_V2_PREFIX)) {
      return await this.decryptWithAad(
        trimmed.slice(VAULT_V2_PREFIX.length),
        vaultV2Aad(scope, accountId),
      );
    }
    throw new AccswError('vault_error', 'Snapshot does not carry expected accsw-vault:v2 prefix');
  }

  private async decryptWithAad(b64Payload: string, aad: Buffer): Promise<Buffer> {
    const raw = Buffer.from(b64Payload, 'base64');
    if (raw.length < 12 + 16) {
      throw new AccswError('vault_error', 'Vault ciphertext is truncated');
    }
    const key = await this.loadMasterKey(false);
    const iv = raw.subarray(0, 12);
    const tag = raw.subarray(12, 28);
    const enc = raw.subarray(28);
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(enc), decipher.final()]);
    } catch (err) {
      throw new AccswError('vault_error', 'Failed to decrypt vault snapshot', { cause: err });
    }
  }

  private async unsealAnyVersion(provider: string, accountId: string, encoded: string): Promise<Buffer> {
    const trimmed = encoded.trim();
    if (trimmed.startsWith(VAULT_V2_PREFIX)) {
      return await this.decryptWithAad(
        trimmed.slice(VAULT_V2_PREFIX.length),
        vaultV2Aad(provider, accountId),
      );
    }
    if (trimmed.startsWith(VAULT_V1_PREFIX)) {
      return await this.decryptWithAad(trimmed.slice(VAULT_V1_PREFIX.length), VAULT_V1_AAD);
    }
    throw new AccswError('vault_error', 'Snapshot does not carry expected accsw-vault prefix');
  }

  public async saveSecret(provider: string, accountId: string, jsonOrText: string): Promise<void> {
    const filePath = this.snapshotPath(provider, accountId);
    const legacyPath = this.legacySnapshotPath(provider, accountId);
    await ensurePrivateDir(path.dirname(filePath));
    const sealed = await this.sealBuffer(provider, accountId, Buffer.from(jsonOrText, 'utf8'));
    await atomicWriteFile(filePath, `${sealed}\n`, 0o600);
    if (legacyPath !== filePath) {
      await fsp.unlink(legacyPath).catch(() => {});
    }
  }

  public async loadSecret(provider: string, accountId: string): Promise<string | null> {
    const v2Path = this.snapshotPath(provider, accountId);
    const v2Raw = await fsp.readFile(v2Path, 'utf8').catch((err: NodeJS.ErrnoException) => {
      if (err?.code === 'ENOENT') return null;
      throw err;
    });
    if (v2Raw !== null) {
      const plain = await this.unsealAnyVersion(provider, accountId, v2Raw);
      return plain.toString('utf8');
    }

    const legacyPath = this.legacySnapshotPath(provider, accountId);
    if (legacyPath === v2Path) return null;
    const legacyRaw = await fsp.readFile(legacyPath, 'utf8').catch((err: NodeJS.ErrnoException) => {
      if (err?.code === 'ENOENT') return null;
      throw err;
    });
    if (legacyRaw === null) return null;
    const plain = await this.unsealAnyVersion(provider, accountId, legacyRaw);
    return plain.toString('utf8');
  }

  public async deleteSecret(provider: string, accountId: string): Promise<void> {
    const filePath = this.snapshotPath(provider, accountId);
    const legacyPath = this.legacySnapshotPath(provider, accountId);
    await fsp.unlink(filePath).catch(() => {});
    if (legacyPath !== filePath) {
      await fsp.unlink(legacyPath).catch(() => {});
    }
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
