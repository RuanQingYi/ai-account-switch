import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { atomicWriteFile } from '../fs-atomic.js';
import type { OsSecurityBackend, SystemProxyConfig } from './index.js';

const execFileAsync = promisify(execFile);

export class PosixOsSecurityBackend implements OsSecurityBackend {
  public readonly kind =
    process.platform === 'darwin' ? ('macos-keychain' as const) : ('linux-secret-service' as const);

  async readCredential(service: string, user: string): Promise<string | null> {
    if (process.platform === 'darwin') {
      try {
        const { stdout } = await execFileAsync(
          'security',
          ['find-generic-password', '-s', service, '-a', user, '-w'],
          { timeout: 5000 },
        );
        const trimmed = stdout.trim();
        return trimmed.length > 0 ? trimmed : null;
      } catch {
        return null;
      }
    }

    try {
      const { stdout } = await execFileAsync(
        'secret-tool',
        ['lookup', 'service', service, 'username', user],
        { timeout: 5000 },
      );
      const trimmed = stdout.trim();
      return trimmed.length > 0 ? trimmed : null;
    } catch {
      return null;
    }
  }

  async writeCredential(service: string, user: string, secret: string): Promise<void> {
    if (process.platform === 'darwin') {
      await execFileAsync(
        'security',
        ['delete-generic-password', '-s', service, '-a', user],
        { timeout: 5000 },
      ).catch(() => {});
      await execFileAsync(
        'security',
        ['add-generic-password', '-s', service, '-a', user, '-w', secret, '-A'],
        { timeout: 5000 },
      );
      return;
    }

    const { spawn } = await import('node:child_process');
    await new Promise<void>((resolve, reject) => {
      const child = spawn(
        'secret-tool',
        ['store', `--label=${service}`, 'service', service, 'username', user],
        { stdio: ['pipe', 'pipe', 'pipe'] },
      );
      let stderr = '';
      child.stderr.on('data', (chunk: Buffer) => {
        stderr += chunk.toString('utf8');
      });
      child.on('error', reject);
      child.on('close', (code) => {
        if (code === 0) resolve();
        else reject(new Error(`secret-tool store failed (${code}): ${stderr.trim()}`));
      });
      child.stdin.write(secret);
      child.stdin.end();
    });
  }

  async deleteCredential(service: string, user: string): Promise<boolean> {
    if (process.platform === 'darwin') {
      try {
        await execFileAsync(
          'security',
          ['delete-generic-password', '-s', service, '-a', user],
          { timeout: 5000 },
        );
        return true;
      } catch {
        return false;
      }
    }

    try {
      await execFileAsync('secret-tool', ['clear', 'service', service, 'username', user], {
        timeout: 5000,
      });
      return true;
    } catch {
      return false;
    }
  }

  async protectData(plaintext: Uint8Array): Promise<Uint8Array> {
    const key = await this.getOrCreatePosixWrapKey();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([Buffer.from('PXWRAP1\0', 'ascii'), iv, tag, enc]);
  }

  async unprotectData(ciphertext: Uint8Array): Promise<Uint8Array> {
    const buf = Buffer.from(ciphertext);
    if (buf.subarray(0, 8).toString('ascii') !== 'PXWRAP1\0') {
      throw new Error('Invalid POSIX wrapped key format');
    }
    const key = await this.getOrCreatePosixWrapKey();
    const iv = buf.subarray(8, 20);
    const tag = buf.subarray(20, 36);
    const enc = buf.subarray(36);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(enc), decipher.final()]);
  }

  private async getOrCreatePosixWrapKey(): Promise<Buffer> {
    const existing = await this.readCredential('accsw-vault', 'master-wrap-key');
    if (existing) {
      const decoded = Buffer.from(existing, 'base64');
      if (decoded.length === 32) return decoded;
    }
    const generated = crypto.randomBytes(32);
    try {
      await this.writeCredential('accsw-vault', 'master-wrap-key', generated.toString('base64'));
      return generated;
    } catch {
      const fallbackPath = path.join(os.homedir(), '.config', 'accsw', '.posix-wrap-key');
      const onDisk = await fs.readFile(fallbackPath, 'utf8').catch(() => null);
      if (onDisk) {
        const buf = Buffer.from(onDisk.trim(), 'base64');
        if (buf.length === 32) return buf;
      }
      await atomicWriteFile(fallbackPath, generated.toString('base64'), 0o600);
      return generated;
    }
  }

  async getSystemProxy(_targetUrl: string): Promise<SystemProxyConfig | null> {
    if (process.platform !== 'darwin') return null;
    try {
      const { stdout } = await execFileAsync('scutil', ['--proxy'], { timeout: 3000 });
      const httpEnabled = /HTTPEnable\s*:\s*1/.test(stdout);
      const httpsEnabled = /HTTPSEnable\s*:\s*1/.test(stdout);
      const socksEnabled = /SOCKSEnable\s*:\s*1/.test(stdout);

      const parseHostPort = (hostKey: string, portKey: string): string | undefined => {
        const h = stdout.match(new RegExp(`${hostKey}\\s*:\\s*(\\S+)`))?.[1];
        const p = stdout.match(new RegExp(`${portKey}\\s*:\\s*(\\d+)`))?.[1];
        return h && p ? `${h}:${p}` : undefined;
      };

      let proxyUrl: string | undefined;
      if (httpsEnabled) {
        const hp = parseHostPort('HTTPSProxy', 'HTTPSPort');
        if (hp) proxyUrl = `http://${hp}`;
      } else if (httpEnabled) {
        const hp = parseHostPort('HTTPProxy', 'HTTPPort');
        if (hp) proxyUrl = `http://${hp}`;
      } else if (socksEnabled) {
        const hp = parseHostPort('SOCKSProxy', 'SOCKSPort');
        if (hp) proxyUrl = `socks5h://${hp}`;
      }
      if (!proxyUrl) return null;
      return { proxyUrl };
    } catch {
      return null;
    }
  }
}
