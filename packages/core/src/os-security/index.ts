import { MemoryOsSecurityBackend } from './memory.js';
import {
  type CredentialReadStatus,
  PosixOsSecurityBackend,
  type PosixOsSecurityBackendOptions,
  buildSecurityInteractiveAddCommand,
} from './posix.js';
import { WindowsKoffiBackend } from './windows-koffi.js';

export interface SystemProxyConfig {
  proxyUrl?: string;
  noProxy?: string[];
}

export interface OsSecurityBackend {
  readonly kind: 'windows-dpapi' | 'macos-keychain' | 'linux-secret-service' | 'memory';
  readCredential(service: string, user: string): Promise<string | null>;
  writeCredential(service: string, user: string, secret: string): Promise<void>;
  deleteCredential(service: string, user: string): Promise<boolean>;
  protectData(plaintext: Uint8Array): Promise<Uint8Array>;
  unprotectData(ciphertext: Uint8Array): Promise<Uint8Array>;
  getSystemProxy(targetUrl: string): Promise<SystemProxyConfig | null>;
}

export function createOsSecurityBackend(): OsSecurityBackend {
  if (process.env.ACCSW_OS_SECURITY_MODE === 'memory') {
    return new MemoryOsSecurityBackend();
  }
  if (process.platform === 'win32') {
    return new WindowsKoffiBackend();
  }
  return new PosixOsSecurityBackend();
}

export {
  MemoryOsSecurityBackend,
  PosixOsSecurityBackend,
  type PosixOsSecurityBackendOptions,
  type CredentialReadStatus,
  buildSecurityInteractiveAddCommand,
  WindowsKoffiBackend,
};
