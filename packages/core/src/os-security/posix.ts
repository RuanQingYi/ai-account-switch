import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { atomicWriteFile } from '../fs-atomic.js';
import { redactSecrets } from '../redact.js';
import { AccswError } from '../types.js';
import type { OsSecurityBackend, SystemProxyConfig } from './index.js';

const execFileAsync = promisify(execFile);

export type ExecRunner = (
  file: string,
  args: string[],
  opts: { timeout: number },
) => Promise<{ stdout: string; stderr: string }>;

export type SpawnStdinRunner = (
  file: string,
  args: string[],
  stdinText: string,
  timeoutMs: number,
) => Promise<{ code: number | null; stdout: string; stderr: string }>;

export interface PosixOsSecurityBackendOptions {
  keychainPath?: string;
  platform?: NodeJS.Platform;
  fallbackWrapKeyPath?: string;
  trustedAppPaths?: string[];
  execRunner?: ExecRunner;
  spawnRunner?: SpawnStdinRunner;
}

export type CredentialReadStatus =
  | { status: 'found'; value: string }
  | { status: 'not_found' }
  | { status: 'unavailable'; reason: string };

const CLAUDE_SHARED_SERVICE_PREFIX = 'Claude Code';
const MACHO_MAGICS = new Set([0xcffaedfe, 0xfeedfacf, 0xcefaedfe, 0xfeedface, 0xcafebabe, 0xbebafeca]);

function assertSafeKeychainField(value: string, label: string): void {
  if (!value || /[\r\n\0]/.test(value)) {
    throw new AccswError(
      'credential_error',
      `Invalid ${label} for Keychain operation: must be non-empty single-line text without NUL or newlines.`,
    );
  }
}

function quoteSecurityToken(value: string): string {
  assertSafeKeychainField(value, 'parameter');
  return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

function isMachoExecutable(candidatePath: string): boolean {
  try {
    const st = fsSync.statSync(candidatePath);
    if (!st.isFile() || st.size < 4) return false;
    const fd = fsSync.openSync(candidatePath, 'r');
    try {
      const buf = Buffer.alloc(4);
      const read = fsSync.readSync(fd, buf, 0, 4, 0);
      if (read < 4) return false;
      const magicLE = buf.readUInt32LE(0);
      const magicBE = buf.readUInt32BE(0);
      return MACHO_MAGICS.has(magicLE) || MACHO_MAGICS.has(magicBE);
    } finally {
      fsSync.closeSync(fd);
    }
  } catch {
    return false;
  }
}

function discoverClaudeTrustedApps(): string[] {
  const candidates = [
    '/Applications/Claude.app/Contents/MacOS/Claude',
    path.join(os.homedir(), 'Applications', 'Claude.app', 'Contents', 'MacOS', 'Claude'),
  ];
  const pathEnv = process.env.PATH ?? '';
  for (const dir of pathEnv.split(':')) {
    if (dir) candidates.push(path.join(dir, 'claude'));
  }
  const seen = new Set<string>();
  const valid: string[] = [];
  for (const c of candidates) {
    try {
      const resolved = fsSync.realpathSync(c);
      if (seen.has(resolved)) continue;
      seen.add(resolved);
      if (isMachoExecutable(resolved)) {
        valid.push(resolved);
      }
    } catch {
      // ignore missing path
    }
  }
  return valid;
}

export function buildSecurityInteractiveAddCommand(opts: {
  service: string;
  user: string;
  secretHex: string;
  keychainPath?: string;
  trustedAppPaths?: string[];
  updateInPlace?: boolean;
}): string {
  assertSafeKeychainField(opts.service, 'service');
  assertSafeKeychainField(opts.user, 'account');
  if (!/^[0-9a-f]*$/i.test(opts.secretHex)) {
    throw new AccswError('credential_error', 'Encoded secret must be hexadecimal');
  }
  if (opts.keychainPath) {
    assertSafeKeychainField(opts.keychainPath, 'keychainPath');
  }

  const parts = ['add-generic-password'];
  if (opts.updateInPlace) {
    // Updating existing item with -U only calls SecKeychainItemModifyContent when no -T/-A ACL flags are passed,
    // preserving existing ACL without triggering SecKeychainItemSetAccess GUI authorization prompts.
    parts.push('-U');
  }

  parts.push(
    '-s',
    quoteSecurityToken(opts.service),
    '-a',
    quoteSecurityToken(opts.user),
    '-X',
    opts.secretHex,
  );

  if (!opts.updateInPlace) {
    const trusted = new Set<string>(['/usr/bin/security']);
    for (const t of opts.trustedAppPaths ?? []) {
      assertSafeKeychainField(t, 'trustedAppPath');
      trusted.add(t);
    }
    for (const appPath of trusted) {
      parts.push('-T', quoteSecurityToken(appPath));
    }
  }

  if (opts.keychainPath) {
    parts.push(quoteSecurityToken(opts.keychainPath));
  }
  return parts.join(' ');
}

function sanitizeSecurityErrorText(raw: string, rawSecret?: string, hexSecret?: string): string {
  let cleaned = raw;
  if (rawSecret) {
    cleaned = cleaned.split(rawSecret).join('[REDACTED]');
  }
  if (hexSecret && hexSecret.length >= 8) {
    cleaned = cleaned.split(hexSecret).join('[REDACTED_HEX]');
  }
  return redactSecrets(cleaned);
}

function maybeDecodeSecurityHexOutput(trimmed: string): string {
  // Apple `security find-generic-password -w` prints hex without a prefix for items
  // containing newlines or non-ASCII UTF-8 bytes (e.g. JSON starting with '{' = 0x7b).
  if (
    trimmed.length >= 4 &&
    trimmed.length % 2 === 0 &&
    trimmed.startsWith('7b') &&
    /^[0-9a-f]+$/i.test(trimmed)
  ) {
    try {
      const decoded = Buffer.from(trimmed, 'hex').toString('utf8');
      const parsed = JSON.parse(decoded) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return decoded;
      }
    } catch {
      // Not UTF-8 JSON hex; return verbatim
    }
  }
  return trimmed;
}

async function defaultSpawnWithStdin(
  file: string,
  args: string[],
  stdinText: string,
  timeoutMs: number,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return await new Promise((resolve, reject) => {
    const child = spawn(file, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill('SIGKILL');
      reject(new AccswError('credential_error', `${path.basename(file)} timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    child.stdout?.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });

    child.stdin?.write(stdinText, 'utf8');
    child.stdin?.end();
  });
}

function isMacOsItemNotFound(err: unknown): boolean {
  const e = err as { code?: unknown; stderr?: unknown; message?: unknown };
  if (e?.code === 44) return true;
  const text = `${String(e?.stderr ?? '')}\n${String(e?.message ?? '')}`;
  return (
    /could not be found in the keychain/i.test(text) ||
    /SecKeychainSearchCopyNext/i.test(text) ||
    /errSecItemNotFound/i.test(text)
  );
}

export class PosixOsSecurityBackend implements OsSecurityBackend {
  public readonly kind: 'macos-keychain' | 'linux-secret-service';
  private readonly platform: NodeJS.Platform;
  private readonly keychainPath?: string;
  private readonly fallbackWrapKeyPath: string;
  private readonly trustedAppPaths?: string[];
  private readonly execRunner: ExecRunner;
  private readonly spawnRunner: SpawnStdinRunner;

  constructor(opts: PosixOsSecurityBackendOptions = {}) {
    this.platform = opts.platform ?? process.platform;
    this.kind =
      this.platform === 'darwin' ? 'macos-keychain' : 'linux-secret-service';
    this.keychainPath = opts.keychainPath;
    this.fallbackWrapKeyPath =
      opts.fallbackWrapKeyPath ??
      path.join(os.homedir(), '.config', 'accsw', '.posix-wrap-key');
    this.trustedAppPaths = opts.trustedAppPaths;
    this.execRunner =
      opts.execRunner ??
      (async (file, args, execOpts) => {
        const res = await execFileAsync(file, args, execOpts);
        return { stdout: String(res.stdout), stderr: String(res.stderr) };
      });
    this.spawnRunner = opts.spawnRunner ?? defaultSpawnWithStdin;
  }

  private resolveTrustedAppsForService(service: string): string[] {
    if (this.trustedAppPaths !== undefined) {
      return this.trustedAppPaths;
    }
    if (
      this.platform === 'darwin' &&
      (service === CLAUDE_SHARED_SERVICE_PREFIX ||
        service.startsWith(`${CLAUDE_SHARED_SERVICE_PREFIX}-`))
    ) {
      return discoverClaudeTrustedApps();
    }
    return [];
  }

  public async readCredentialStatus(
    service: string,
    user: string,
  ): Promise<CredentialReadStatus> {
    assertSafeKeychainField(service, 'service');
    assertSafeKeychainField(user, 'account');
    if (this.keychainPath) {
      assertSafeKeychainField(this.keychainPath, 'keychainPath');
    }

    if (this.platform === 'darwin') {
      const args = ['find-generic-password', '-s', service, '-a', user, '-w'];
      if (this.keychainPath) {
        args.push(this.keychainPath);
      }
      try {
        const { stdout } = await this.execRunner('/usr/bin/security', args, { timeout: 5000 });
        const decoded = maybeDecodeSecurityHexOutput(stdout.trim());
        return decoded.length > 0
          ? { status: 'found', value: decoded }
          : { status: 'not_found' };
      } catch (err) {
        if (isMacOsItemNotFound(err)) {
          return { status: 'not_found' };
        }
        const e = err as { stderr?: unknown; message?: unknown };
        const detail = sanitizeSecurityErrorText(
          String(e?.stderr || e?.message || 'Keychain unavailable'),
        ).trim();
        return { status: 'unavailable', reason: detail || 'macOS Keychain unavailable' };
      }
    }

    try {
      const { stdout } = await this.execRunner(
        'secret-tool',
        ['lookup', 'service', service, 'username', user],
        { timeout: 5000 },
      );
      const trimmed = stdout.trim();
      return trimmed.length > 0
        ? { status: 'found', value: trimmed }
        : { status: 'not_found' };
    } catch (err) {
      const e = err as { code?: unknown; stderr?: unknown; message?: unknown };
      // secret-tool lookup exits 1 with empty stderr when item is simply absent;
      // exits non-zero with ENOENT / D-Bus error when keyring service is unavailable.
      const stderrText = String(e?.stderr ?? '').trim();
      if (!stderrText && e?.code === 1) {
        return { status: 'not_found' };
      }
      const detail = sanitizeSecurityErrorText(stderrText || String(e?.message ?? '')).trim();
      return { status: 'unavailable', reason: detail || 'Secret Service unavailable' };
    }
  }

  private async macOsItemExists(service: string, user: string): Promise<boolean> {
    const args = ['find-generic-password', '-s', service, '-a', user];
    if (this.keychainPath) {
      assertSafeKeychainField(this.keychainPath, 'keychainPath');
      args.push(this.keychainPath);
    }
    try {
      await this.execRunner('/usr/bin/security', args, { timeout: 5000 });
      return true;
    } catch (err) {
      if (isMacOsItemNotFound(err)) {
        return false;
      }
      const e = err as { stderr?: unknown; message?: unknown };
      const detail = sanitizeSecurityErrorText(
        String(e?.stderr || e?.message || 'macOS Keychain lookup unavailable'),
      ).trim();
      throw new AccswError(
        'credential_error',
        `macOS Keychain lookup failed: ${detail || 'Keychain unavailable'}`,
        { cause: err },
      );
    }
  }

  async readCredential(service: string, user: string): Promise<string | null> {
    const res = await this.readCredentialStatus(service, user);
    return res.status === 'found' ? res.value : null;
  }

  async writeCredential(service: string, user: string, secret: string): Promise<void> {
    assertSafeKeychainField(service, 'service');
    assertSafeKeychainField(user, 'account');
    if (this.platform === 'darwin') {
      const secretHex = Buffer.from(secret, 'utf8').toString('hex');
      const runInteractiveAdd = async (updateInPlace: boolean): Promise<void> => {
        const cmd = buildSecurityInteractiveAddCommand({
          service,
          user,
          secretHex,
          keychainPath: this.keychainPath,
          trustedAppPaths: updateInPlace ? undefined : this.resolveTrustedAppsForService(service),
          updateInPlace,
        });

        const res = await this.spawnRunner('/usr/bin/security', ['-i'], `${cmd}\n`, 8000).catch(
          (err) => {
            const msg = sanitizeSecurityErrorText(
              err instanceof Error ? err.message : String(err),
              secret,
              secretHex,
            );
            throw new AccswError('credential_error', `macOS Keychain write failed: ${msg}`, {
              cause: err,
            });
          },
        );

        const stderrClean = sanitizeSecurityErrorText(res.stderr.trim(), secret, secretHex);
        if (res.code !== 0 || stderrClean.length > 0) {
          throw new AccswError(
            'credential_error',
            `macOS Keychain write failed (exit ${res.code ?? 'null'}): ${stderrClean || 'security interactive command error'}`,
          );
        }
      };

      const exists = await this.macOsItemExists(service, user);
      if (exists) {
        await runInteractiveAdd(true);
        return;
      }

      try {
        await runInteractiveAdd(false);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/already exists|errSecDuplicateItem|-25299/i.test(msg)) {
          await runInteractiveAdd(true);
          return;
        }
        throw err;
      }
      return;
    }

    const res = await this.spawnRunner(
      'secret-tool',
      ['store', `--label=${service}`, 'service', service, 'username', user],
      secret,
      8000,
    ).catch((err) => {
      const msg = sanitizeSecurityErrorText(
        err instanceof Error ? err.message : String(err),
        secret,
      );
      throw new AccswError('credential_error', `secret-tool store failed: ${msg}`, {
        cause: err,
      });
    });

    if (res.code !== 0) {
      const errDetail = sanitizeSecurityErrorText(res.stderr.trim(), secret);
      throw new AccswError(
        'credential_error',
        `secret-tool store failed (${res.code ?? 'null'}): ${errDetail}`,
      );
    }
  }

  async deleteCredential(service: string, user: string): Promise<boolean> {
    assertSafeKeychainField(service, 'service');
    assertSafeKeychainField(user, 'account');
    if (this.platform === 'darwin') {
      const args = ['delete-generic-password', '-s', service, '-a', user];
      if (this.keychainPath) {
        assertSafeKeychainField(this.keychainPath, 'keychainPath');
        args.push(this.keychainPath);
      }
      try {
        await this.execRunner('/usr/bin/security', args, { timeout: 5000 });
        return true;
      } catch {
        return false;
      }
    }

    try {
      await this.execRunner('secret-tool', ['clear', 'service', service, 'username', user], {
        timeout: 5000,
      });
      return true;
    } catch {
      return false;
    }
  }

  async protectData(plaintext: Uint8Array): Promise<Uint8Array> {
    const key = await this.getOrCreatePosixWrapKey(true);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([Buffer.from('PXWRAP1\0', 'ascii'), iv, tag, enc]);
  }

  async unprotectData(ciphertext: Uint8Array): Promise<Uint8Array> {
    const buf = Buffer.from(ciphertext);
    if (buf.subarray(0, 8).toString('ascii') !== 'PXWRAP1\0') {
      throw new AccswError('vault_error', 'Invalid POSIX wrapped key format');
    }
    const key = await this.getOrCreatePosixWrapKey(false);
    const iv = buf.subarray(8, 20);
    const tag = buf.subarray(20, 36);
    const enc = buf.subarray(36);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(enc), decipher.final()]);
  }

  private async readFallbackWrapKey(): Promise<Buffer | null> {
    const onDisk = await fs.readFile(this.fallbackWrapKeyPath, 'utf8').catch(() => null);
    if (!onDisk) return null;
    const buf = Buffer.from(onDisk.trim(), 'base64');
    return buf.length === 32 ? buf : null;
  }

  private async getOrCreatePosixWrapKey(allowCreate: boolean): Promise<Buffer> {
    const status = await this.readCredentialStatus('accsw-vault', 'master-wrap-key');
    if (status.status === 'found') {
      const decoded = Buffer.from(status.value, 'base64');
      if (decoded.length !== 32) {
        throw new AccswError(
          'vault_error',
          'Stored Keychain vault wrap key has invalid length; refusing to overwrite.',
        );
      }
      return decoded;
    }

    // Legacy file wrap key fallback / migration preservation (never replace an existing usable key).
    const existingFallback = await this.readFallbackWrapKey();

    if (status.status === 'unavailable') {
      if (existingFallback) return existingFallback;
      if (this.platform === 'darwin' || !allowCreate) {
        throw new AccswError(
          'vault_error',
          `OS Keychain is unavailable (${status.reason}); refusing to generate a replacement wrap key.`,
        );
      }
      // Headless Linux without D-Bus/keyring on initial creation: create fallback 0o600 wrap key
      const generated = crypto.randomBytes(32);
      await atomicWriteFile(this.fallbackWrapKeyPath, generated.toString('base64'), 0o600);
      return generated;
    }

    // status === 'not_found'
    if (existingFallback) {
      // Preserve legacy key first; attempt best-effort migration into Keychain without breaking existing vault
      await this.writeCredential(
        'accsw-vault',
        'master-wrap-key',
        existingFallback.toString('base64'),
      ).catch(() => {});
      return existingFallback;
    }

    if (!allowCreate) {
      throw new AccswError('vault_error', 'Vault master wrap key was not found in OS Keychain');
    }

    const generated = crypto.randomBytes(32);
    try {
      await this.writeCredential('accsw-vault', 'master-wrap-key', generated.toString('base64'));
      return generated;
    } catch (err) {
      if (this.platform === 'darwin') {
        throw new AccswError(
          'vault_error',
          `Failed to store vault wrap key in macOS Keychain: ${err instanceof Error ? err.message : String(err)}`,
          { cause: err },
        );
      }
      await atomicWriteFile(this.fallbackWrapKeyPath, generated.toString('base64'), 0o600);
      return generated;
    }
  }

  async getSystemProxy(_targetUrl: string): Promise<SystemProxyConfig | null> {
    if (this.platform !== 'darwin') return null;
    try {
      const { stdout } = await this.execRunner('/usr/sbin/scutil', ['--proxy'], { timeout: 3000 });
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
