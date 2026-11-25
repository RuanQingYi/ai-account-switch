import crypto from 'node:crypto';
import type { OsSecurityBackend, SystemProxyConfig } from './index.js';

export class MemoryOsSecurityBackend implements OsSecurityBackend {
  public readonly kind = 'memory' as const;
  private readonly credentials = new Map<string, string>();
  private readonly wrapKey = crypto.createHash('sha256').update('accsw-memory-dpapi-key').digest();
  public proxyOverride: SystemProxyConfig | null = null;

  private key(service: string, user: string): string {
    return `${service}\0${user}`;
  }

  async readCredential(service: string, user: string): Promise<string | null> {
    return this.credentials.get(this.key(service, user)) ?? null;
  }

  async writeCredential(service: string, user: string, secret: string): Promise<void> {
    this.credentials.set(this.key(service, user), secret);
  }

  async deleteCredential(service: string, user: string): Promise<boolean> {
    return this.credentials.delete(this.key(service, user));
  }

  async protectData(plaintext: Uint8Array): Promise<Uint8Array> {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.wrapKey, iv);
    const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([Buffer.from('MEMDPAPI', 'ascii'), iv, tag, enc]);
  }

  async unprotectData(ciphertext: Uint8Array): Promise<Uint8Array> {
    const buf = Buffer.from(ciphertext);
    const header = buf.subarray(0, 8).toString('ascii');
    if (header !== 'MEMDPAPI' || buf.length < 8 + 12 + 16) {
      throw new Error('Invalid memory-protected payload');
    }
    const iv = buf.subarray(8, 20);
    const tag = buf.subarray(20, 36);
    const enc = buf.subarray(36);
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.wrapKey, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(enc), decipher.final()]);
  }

  async getSystemProxy(_targetUrl: string): Promise<SystemProxyConfig | null> {
    return this.proxyOverride;
  }
}
