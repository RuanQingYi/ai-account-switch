import koffi from 'koffi';
import type { OsSecurityBackend, SystemProxyConfig } from './index.js';

type KoffiCType = ReturnType<typeof koffi.struct>;

const CRED_TYPE_GENERIC = 1;
const CRED_PERSIST_LOCAL_MACHINE = 2;
const ERROR_NOT_FOUND = 1168;
const CRYPTPROTECT_UI_FORBIDDEN = 0x1;
const WINHTTP_ACCESS_TYPE_NAMED_PROXY = 3;

interface KoffiBindings {
  CredReadW: (target: string, type: number, flags: number, outCred: unknown[]) => number;
  CredWriteW: (cred: unknown, flags: number) => number;
  CredDeleteW: (target: string, type: number, flags: number) => number;
  CredFree: (buf: unknown) => void;
  CryptProtectData: (
    dataIn: unknown,
    desc: string | null,
    entropy: unknown,
    reserved: unknown,
    prompt: unknown,
    flags: number,
    dataOut: unknown,
  ) => number;
  CryptUnprotectData: (
    dataIn: unknown,
    descOut: unknown,
    entropy: unknown,
    reserved: unknown,
    prompt: unknown,
    flags: number,
    dataOut: unknown,
  ) => number;
  LocalFree: (mem: unknown) => unknown;
  GetLastError: () => number;
  WinHttpGetIEProxyConfigForCurrentUser: (proxyConfig: unknown) => number;
  WinHttpOpen: (
    agent: string | null,
    accessType: number,
    proxyName: string | null,
    proxyBypass: string | null,
    flags: number,
  ) => unknown;
  WinHttpGetProxyForUrl: (
    session: unknown,
    url: string,
    autoProxyOpts: unknown,
    proxyInfo: unknown,
  ) => number;
  WinHttpCloseHandle: (handle: unknown) => number;
  GlobalFree: (mem: unknown) => unknown;
}

let cachedBindings: KoffiBindings | null = null;
let cachedCredW: KoffiCType | null = null;
let cachedDataBlob: KoffiCType | null = null;
let cachedIeProxyConfig: KoffiCType | null = null;
let cachedAutoProxyOpts: KoffiCType | null = null;
let cachedProxyInfo: KoffiCType | null = null;

function ensureBindings(): KoffiBindings {
  if (cachedBindings) return cachedBindings;

  const advapi32 = koffi.load('advapi32.dll');
  const crypt32 = koffi.load('crypt32.dll');
  const kernel32 = koffi.load('kernel32.dll');
  const winhttp = koffi.load('winhttp.dll');

  const FILETIME = koffi.struct('FILETIME', {
    dwLowDateTime: 'uint32',
    dwHighDateTime: 'uint32',
  });

  const CREDENTIALW = koffi.struct('CREDENTIALW', {
    Flags: 'uint32',
    Type: 'uint32',
    TargetName: 'str16',
    Comment: 'str16',
    LastWritten: FILETIME,
    CredentialBlobSize: 'uint32',
    CredentialBlob: 'uint8*',
    Persist: 'uint32',
    AttributeCount: 'uint32',
    Attributes: 'void*',
    TargetAlias: 'str16',
    UserName: 'str16',
  });

  const DATA_BLOB = koffi.struct('CRYPT_DATA_BLOB', {
    cbData: 'uint32',
    pbData: 'uint8*',
  });

  const WINHTTP_CURRENT_USER_IE_PROXY_CONFIG = koffi.struct(
    'WINHTTP_CURRENT_USER_IE_PROXY_CONFIG',
    {
      fAutoDetect: 'int32',
      lpszAutoConfigUrl: 'void*',
      lpszProxy: 'void*',
      lpszProxyBypass: 'void*',
    },
  );

  const WINHTTP_AUTOPROXY_OPTIONS = koffi.struct('WINHTTP_AUTOPROXY_OPTIONS', {
    dwFlags: 'uint32',
    dwAutoDetectFlags: 'uint32',
    lpszAutoConfigUrl: 'str16',
    lpvReserved: 'void*',
    dwReserved: 'uint32',
    fAutoLogonIfChallenged: 'int32',
  });

  const WINHTTP_PROXY_INFO = koffi.struct('WINHTTP_PROXY_INFO', {
    dwAccessType: 'uint32',
    lpszProxy: 'void*',
    lpszProxyBypass: 'void*',
  });

  cachedCredW = CREDENTIALW;
  cachedDataBlob = DATA_BLOB;
  cachedIeProxyConfig = WINHTTP_CURRENT_USER_IE_PROXY_CONFIG;
  cachedAutoProxyOpts = WINHTTP_AUTOPROXY_OPTIONS;
  cachedProxyInfo = WINHTTP_PROXY_INFO;

  cachedBindings = {
    CredReadW: advapi32.func('int __stdcall CredReadW(str16 TargetName, uint32 Type, uint32 Flags, _Out_ void **Credential)'),
    CredWriteW: advapi32.func('int __stdcall CredWriteW(void *Credential, uint32 Flags)'),
    CredDeleteW: advapi32.func('int __stdcall CredDeleteW(str16 TargetName, uint32 Type, uint32 Flags)'),
    CredFree: advapi32.func('void __stdcall CredFree(void *Buffer)'),
    CryptProtectData: crypt32.func(
      'int __stdcall CryptProtectData(void *pDataIn, str16 szDataDescr, void *pOptionalEntropy, void *pvReserved, void *pPromptStruct, uint32 dwFlags, _Out_ CRYPT_DATA_BLOB *pDataOut)',
    ),
    CryptUnprotectData: crypt32.func(
      'int __stdcall CryptUnprotectData(void *pDataIn, void *ppszDataDescr, void *pOptionalEntropy, void *pvReserved, void *pPromptStruct, uint32 dwFlags, _Out_ CRYPT_DATA_BLOB *pDataOut)',
    ),
    LocalFree: kernel32.func('void* __stdcall LocalFree(void *hMem)'),
    GetLastError: kernel32.func('uint32 __stdcall GetLastError()'),
    WinHttpGetIEProxyConfigForCurrentUser: winhttp.func(
      'int __stdcall WinHttpGetIEProxyConfigForCurrentUser(_Out_ WINHTTP_CURRENT_USER_IE_PROXY_CONFIG *pProxyConfig)',
    ),
    WinHttpOpen: winhttp.func(
      'void* __stdcall WinHttpOpen(str16 pszAgentW, uint32 dwAccessType, str16 pszProxyW, str16 pszProxyBypassW, uint32 dwFlags)',
    ),
    WinHttpGetProxyForUrl: winhttp.func(
      'int __stdcall WinHttpGetProxyForUrl(void *hSession, str16 lpcwszUrl, void *pAutoProxyOptions, _Out_ WINHTTP_PROXY_INFO *pProxyInfo)',
    ),
    WinHttpCloseHandle: winhttp.func('int __stdcall WinHttpCloseHandle(void *hInternet)'),
    GlobalFree: kernel32.func('void* __stdcall GlobalFree(void *hMem)'),
  };

  return cachedBindings;
}

function credTarget(service: string, user: string): string {
  return `${service}:${user}`;
}

export class WindowsKoffiBackend implements OsSecurityBackend {
  public readonly kind = 'windows-dpapi' as const;

  async readCredential(service: string, user: string): Promise<string | null> {
    const b = ensureBindings();
    const outPtr: unknown[] = [null];
    const ok = b.CredReadW(credTarget(service, user), CRED_TYPE_GENERIC, 0, outPtr);
    if (!ok) {
      const err = b.GetLastError();
      if (err === ERROR_NOT_FOUND) return null;
      throw new Error(`CredReadW failed with Win32 error ${err}`);
    }
    const ptr = outPtr[0];
    if (!ptr || !cachedCredW) return null;

    try {
      const CREDENTIALW_PTR = koffi.struct({
        Flags: 'uint32',
        Type: 'uint32',
        TargetName: 'void*',
        Comment: 'void*',
        LastWritten: koffi.struct({ dwLowDateTime: 'uint32', dwHighDateTime: 'uint32' }),
        CredentialBlobSize: 'uint32',
        CredentialBlob: 'void*',
        Persist: 'uint32',
        AttributeCount: 'uint32',
        Attributes: 'void*',
        TargetAlias: 'void*',
        UserName: 'void*',
      });
      const decoded = koffi.decode(ptr, CREDENTIALW_PTR) as {
        CredentialBlobSize: number;
        CredentialBlob: unknown;
      };
      if (!decoded.CredentialBlob || decoded.CredentialBlobSize === 0) return null;
      const bytes = koffi.decode(decoded.CredentialBlob, 'uint8', decoded.CredentialBlobSize) as number[];
      return Buffer.from(bytes).toString('utf8');
    } finally {
      b.CredFree(ptr);
    }
  }

  async writeCredential(service: string, user: string, secret: string): Promise<void> {
    const b = ensureBindings();
    if (!cachedCredW) throw new Error('CREDENTIALW type unavailable');
    const target = credTarget(service, user);
    const blob = Buffer.from(secret, 'utf8');
    const cred = koffi.alloc(cachedCredW, 1);
    try {
      koffi.encode(cred, cachedCredW, {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target,
        Comment: null,
        LastWritten: { dwLowDateTime: 0, dwHighDateTime: 0 },
        CredentialBlobSize: blob.length,
        CredentialBlob: blob,
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: null,
        TargetAlias: null,
        UserName: user,
      });

      b.CredDeleteW(target, CRED_TYPE_GENERIC, 0);
      const ok = b.CredWriteW(cred, 0);
      if (!ok) {
        throw new Error(`CredWriteW failed with Win32 error ${b.GetLastError()}`);
      }
    } finally {
      koffi.free(cred);
    }
  }

  async deleteCredential(service: string, user: string): Promise<boolean> {
    const b = ensureBindings();
    const ok = b.CredDeleteW(credTarget(service, user), CRED_TYPE_GENERIC, 0);
    if (!ok) {
      const err = b.GetLastError();
      if (err === ERROR_NOT_FOUND) return false;
      throw new Error(`CredDeleteW failed with Win32 error ${err}`);
    }
    return true;
  }

  async protectData(plaintext: Uint8Array): Promise<Uint8Array> {
    const b = ensureBindings();
    if (!cachedDataBlob) throw new Error('CRYPT_DATA_BLOB unavailable');
    const input = Buffer.from(plaintext);
    const inBlob = koffi.alloc(cachedDataBlob, 1);
    const outStruct = { cbData: 0, pbData: null as unknown };
    try {
      koffi.encode(inBlob, cachedDataBlob, {
        cbData: input.length,
        pbData: input,
      });
      const ok = b.CryptProtectData(
        inBlob,
        'accsw-master-key',
        null,
        null,
        null,
        CRYPTPROTECT_UI_FORBIDDEN,
        outStruct,
      );
      if (!ok) {
        throw new Error(`CryptProtectData failed with Win32 error ${b.GetLastError()}`);
      }
      const bytes = koffi.decode(outStruct.pbData, 'uint8', outStruct.cbData) as number[];
      return Buffer.from(bytes);
    } finally {
      koffi.free(inBlob);
      if (outStruct.pbData) b.LocalFree(outStruct.pbData);
    }
  }

  async unprotectData(ciphertext: Uint8Array): Promise<Uint8Array> {
    const b = ensureBindings();
    if (!cachedDataBlob) throw new Error('CRYPT_DATA_BLOB unavailable');
    const input = Buffer.from(ciphertext);
    const inBlob = koffi.alloc(cachedDataBlob, 1);
    const outStruct = { cbData: 0, pbData: null as unknown };
    try {
      koffi.encode(inBlob, cachedDataBlob, {
        cbData: input.length,
        pbData: input,
      });
      const ok = b.CryptUnprotectData(
        inBlob,
        null,
        null,
        null,
        null,
        CRYPTPROTECT_UI_FORBIDDEN,
        outStruct,
      );
      if (!ok) {
        throw new Error(`CryptUnprotectData failed with Win32 error ${b.GetLastError()}`);
      }
      const bytes = koffi.decode(outStruct.pbData, 'uint8', outStruct.cbData) as number[];
      return Buffer.from(bytes);
    } finally {
      koffi.free(inBlob);
      if (outStruct.pbData) b.LocalFree(outStruct.pbData);
    }
  }

  async getSystemProxy(targetUrl: string): Promise<SystemProxyConfig | null> {
    try {
      const b = ensureBindings();
      if (!cachedIeProxyConfig || !cachedAutoProxyOpts || !cachedProxyInfo) return null;

      const ieCfg = {
        fAutoDetect: 0,
        lpszAutoConfigUrl: null as unknown,
        lpszProxy: null as unknown,
        lpszProxyBypass: null as unknown,
      };
      if (!b.WinHttpGetIEProxyConfigForCurrentUser(ieCfg)) {
        return null;
      }

      try {
        const autoConfigUrl = ieCfg.lpszAutoConfigUrl
          ? koffi.decode(ieCfg.lpszAutoConfigUrl, 'str16')
          : null;
        const staticProxy = ieCfg.lpszProxy ? koffi.decode(ieCfg.lpszProxy, 'str16') : null;
        const staticBypass = ieCfg.lpszProxyBypass
          ? koffi.decode(ieCfg.lpszProxyBypass, 'str16')
          : null;

        if (autoConfigUrl && typeof autoConfigUrl === 'string' && autoConfigUrl.trim()) {
          const session = b.WinHttpOpen('accsw/1.0', 0, null, null, 0);
          if (session) {
            const opts = koffi.alloc(cachedAutoProxyOpts, 1);
            const info = {
              dwAccessType: 0,
              lpszProxy: null as unknown,
              lpszProxyBypass: null as unknown,
            };
            try {
              koffi.encode(opts, cachedAutoProxyOpts, {
                dwFlags: 0x00000002, // WINHTTP_AUTOPROXY_CONFIG_URL (no WPAD)
                dwAutoDetectFlags: 0,
                lpszAutoConfigUrl: autoConfigUrl.trim(),
                lpvReserved: null,
                dwReserved: 0,
                fAutoLogonIfChallenged: 1,
              });
              if (b.WinHttpGetProxyForUrl(session, targetUrl, opts, info)) {
                try {
                  if (info.dwAccessType === WINHTTP_ACCESS_TYPE_NAMED_PROXY && info.lpszProxy) {
                    const resolved = koffi.decode(info.lpszProxy, 'str16') as string;
                    const bypass = info.lpszProxyBypass
                      ? (koffi.decode(info.lpszProxyBypass, 'str16') as string)
                      : undefined;
                    return parseWinHttpProxyString(resolved, bypass);
                  }
                } finally {
                  if (info.lpszProxy) b.GlobalFree(info.lpszProxy);
                  if (info.lpszProxyBypass) b.GlobalFree(info.lpszProxyBypass);
                }
              }
            } finally {
              koffi.free(opts);
              b.WinHttpCloseHandle(session);
            }
          }
        }

        if (staticProxy && typeof staticProxy === 'string' && staticProxy.trim()) {
          return parseWinHttpProxyString(
            staticProxy,
            typeof staticBypass === 'string' ? staticBypass : undefined,
          );
        }
        return null;
      } finally {
        if (ieCfg.lpszAutoConfigUrl) b.GlobalFree(ieCfg.lpszAutoConfigUrl);
        if (ieCfg.lpszProxy) b.GlobalFree(ieCfg.lpszProxy);
        if (ieCfg.lpszProxyBypass) b.GlobalFree(ieCfg.lpszProxyBypass);
      }
    } catch {
      return null;
    }
  }
}

export function parseWinHttpProxyString(
  rawProxy: string,
  rawBypass?: string,
): SystemProxyConfig | null {
  const entries = rawProxy
    .split(/[;\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (entries.length === 0) return null;

  let httpProxy: string | undefined;
  let httpsProxy: string | undefined;
  let socksProxy: string | undefined;
  let genericProxy: string | undefined;

  for (const entry of entries) {
    const eq = entry.indexOf('=');
    if (eq === -1) {
      genericProxy ??= normalizeProxyUrl(entry, 'http');
      continue;
    }
    const scheme = entry.slice(0, eq).toLowerCase();
    const val = entry.slice(eq + 1);
    if (scheme === 'https') httpsProxy ??= normalizeProxyUrl(val, 'http');
    else if (scheme === 'http') httpProxy ??= normalizeProxyUrl(val, 'http');
    else if (scheme === 'socks' || scheme === 'socks5') {
      socksProxy ??= normalizeProxyUrl(val, 'socks5h');
    }
  }

  const proxyUrl = httpsProxy ?? httpProxy ?? genericProxy ?? socksProxy;
  if (!proxyUrl) return null;

  const noProxy = rawBypass
    ? Array.from(
        new Set(
          rawBypass
            .split(/[;,\s]+/)
            .map((s) => s.trim())
            .filter(Boolean)
            .map((s) => (s.toLowerCase() === '<local>' ? 'localhost' : s)),
        ),
      )
    : undefined;

  return { proxyUrl, noProxy };
}

function normalizeProxyUrl(raw: string, defaultScheme: string): string {
  const trimmed = raw.trim();
  if (/^[a-z0-9+.-]+:\/\//i.test(trimmed)) return trimmed;
  return `${defaultScheme}://${trimmed}`;
}
