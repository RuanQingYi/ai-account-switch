import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

export class RealStoreWriteBlockedError extends Error {
  public readonly targetPath: string;

  constructor(targetPath: string, operation: string) {
    super(
      `RealStoreWriteGuard blocked ${operation} to protected real path: ${targetPath}. ` +
        'Tests and isolated runs must never mutate real user credentials or config.',
    );
    this.name = 'RealStoreWriteBlockedError';
    this.targetPath = targetPath;
  }
}

export interface WriteGuardOptions {
  realHome?: string;
  realAppData?: string;
  realLocalAppData?: string;
  extraProtectedPaths?: string[];
  allowedTestRoots?: string[];
}

const normalizeForCompare = (inputPath: string): string => {
  const resolved = path.resolve(inputPath).replace(/^\\\\\?\\/, '');
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
};

const isWithinOrEqual = (candidate: string, root: string): boolean => {
  const normCandidate = normalizeForCompare(candidate);
  const normRoot = normalizeForCompare(root);
  if (normCandidate === normRoot) return true;
  const withSep = normRoot.endsWith(path.sep) ? normRoot : `${normRoot}${path.sep}`;
  return normCandidate.startsWith(withSep);
};

let installed = false;
let protectedRoots: string[] = [];
let allowedRoots: string[] = [];

export function getProtectedRealRoots(opts: WriteGuardOptions = {}): string[] {
  const home = opts.realHome ?? os.homedir();
  const appData = opts.realAppData ?? process.env.APPDATA ?? path.join(home, 'AppData', 'Roaming');
  const localAppData =
    opts.realLocalAppData ?? process.env.LOCALAPPDATA ?? path.join(home, 'AppData', 'Local');

  const roots = [
    path.join(home, '.claude'),
    path.join(home, '.claude.json'),
    path.join(home, '.claude.lock'),
    path.join(home, '.claude.json.lock'),
    path.join(home, '.claude-swap-backup'),
    path.join(home, '.codex'),
    path.join(home, '.gemini'),
    path.join(home, '.agy_auth'),
    path.join(home, '.config', 'agy-auth'),
    path.join(home, '.config', 'Antigravity'),
    path.join(home, '.config', 'antigravity'),
    path.join(home, '.config', 'accsw'),
    path.join(home, '.local', 'share', 'claude-swap'),
    path.join(appData, 'Antigravity'),
    path.join(appData, 'accsw'),
    path.join(localAppData, 'accsw'),
    ...(opts.extraProtectedPaths ?? []),
  ];

  return Array.from(new Set(roots.map((p) => path.resolve(p))));
}

export function addAllowedTestRoot(root: string): void {
  const resolved = path.resolve(root);
  if (!allowedRoots.some((r) => normalizeForCompare(r) === normalizeForCompare(resolved))) {
    allowedRoots.push(resolved);
  }
}

function resolveRealTarget(targetPath: string, allowLeafSymlink = false): string {
  const abs = path.resolve(targetPath);
  if (allowLeafSymlink) {
    try {
      const lst = fs.lstatSync(abs);
      if (lst.isSymbolicLink()) {
        const realParent = resolveRealTarget(path.dirname(abs), false);
        return path.join(realParent, path.basename(abs));
      }
    } catch {
      // fall through
    }
  }
  const trailing: string[] = [];
  let cursor = abs;

  while (true) {
    try {
      const realAncestor = fs.realpathSync(cursor);
      return trailing.length > 0 ? path.join(realAncestor, ...trailing.reverse()) : realAncestor;
    } catch {
      const parent = path.dirname(cursor);
      if (parent === cursor) {
        return abs;
      }
      trailing.push(path.basename(cursor));
      cursor = parent;
    }
  }
}

const LINK_SAFE_OPERATIONS = new Set([
  'fs.unlinkSync',
  'fs.unlink',
  'fs.promises.unlink',
  'fs.rmdirSync',
  'fs.rmdir',
  'fs.promises.rmdir',
  'fs.rmSync',
  'fs.rm',
  'fs.promises.rm',
]);

export function assertPathSafeToWrite(targetPath: unknown, operation: string): void {
  if (!installed) return;
  if (typeof targetPath !== 'string' && !(targetPath instanceof URL)) return;
  const strPath = targetPath instanceof URL ? targetPath.pathname : targetPath;
  if (!strPath) return;

  const realPath = resolveRealTarget(strPath, LINK_SAFE_OPERATIONS.has(operation));
  const realProtected = protectedRoots.some((root) => isWithinOrEqual(realPath, root));
  const realAllowed = allowedRoots.some((root) => isWithinOrEqual(realPath, root));

  if (realProtected && !realAllowed) {
    throw new RealStoreWriteBlockedError(realPath, operation);
  }

  const lexicalAllowed = allowedRoots.some((root) => isWithinOrEqual(strPath, root));
  if (lexicalAllowed && (realAllowed || !realProtected)) {
    return;
  }

  for (const root of protectedRoots) {
    if (isWithinOrEqual(strPath, root)) {
      throw new RealStoreWriteBlockedError(path.resolve(strPath), operation);
    }
  }
}

function isWriteFlag(flags: fs.OpenMode | undefined): boolean {
  if (flags === undefined) return false;
  if (typeof flags === 'number') {
    const { O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, O_APPEND } = fs.constants;
    return (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) !== 0;
  }
  return /[wa+]/.test(flags);
}

export function installRealStoreWriteGuard(opts: WriteGuardOptions = {}): void {
  protectedRoots = getProtectedRealRoots(opts);
  for (const r of opts.allowedTestRoots ?? []) {
    addAllowedTestRoot(r);
  }
  if (installed) return;
  installed = true;

  const wrapSync = <T extends (...args: any[]) => any>(
    obj: Record<string, any>,
    method: string,
    pathArgIndexes: number[],
    condition?: (...args: any[]) => boolean,
  ): void => {
    const original = obj[method] as T;
    if (typeof original !== 'function') return;
    obj[method] = function wrappedSync(this: unknown, ...args: any[]) {
      if (!condition || condition(...args)) {
        for (const idx of pathArgIndexes) {
          assertPathSafeToWrite(args[idx], `fs.${method}`);
        }
      }
      return original.apply(this, args);
    };
  };

  wrapSync(fs as unknown as Record<string, any>, 'writeFileSync', [0]);
  wrapSync(fs as unknown as Record<string, any>, 'appendFileSync', [0]);
  wrapSync(fs as unknown as Record<string, any>, 'mkdirSync', [0]);
  wrapSync(fs as unknown as Record<string, any>, 'rmSync', [0]);
  wrapSync(fs as unknown as Record<string, any>, 'rmdirSync', [0]);
  wrapSync(fs as unknown as Record<string, any>, 'unlinkSync', [0]);
  wrapSync(fs as unknown as Record<string, any>, 'renameSync', [0, 1]);
  wrapSync(fs as unknown as Record<string, any>, 'copyFileSync', [1]);
  wrapSync(fs as unknown as Record<string, any>, 'cpSync', [1]);
  wrapSync(fs as unknown as Record<string, any>, 'symlinkSync', [1]);
  wrapSync(fs as unknown as Record<string, any>, 'linkSync', [1]);
  wrapSync(fs as unknown as Record<string, any>, 'chmodSync', [0]);
  wrapSync(fs as unknown as Record<string, any>, 'utimesSync', [0]);
  wrapSync(fs as unknown as Record<string, any>, 'truncateSync', [0]);
  wrapSync(fs as unknown as Record<string, any>, 'createWriteStream', [0]);
  wrapSync(fs as unknown as Record<string, any>, 'openSync', [0], (_p, flags) => isWriteFlag(flags));

  wrapSync(fs as unknown as Record<string, any>, 'writeFile', [0]);
  wrapSync(fs as unknown as Record<string, any>, 'appendFile', [0]);
  wrapSync(fs as unknown as Record<string, any>, 'mkdir', [0]);
  wrapSync(fs as unknown as Record<string, any>, 'rm', [0]);
  wrapSync(fs as unknown as Record<string, any>, 'rmdir', [0]);
  wrapSync(fs as unknown as Record<string, any>, 'unlink', [0]);
  wrapSync(fs as unknown as Record<string, any>, 'rename', [0, 1]);
  wrapSync(fs as unknown as Record<string, any>, 'copyFile', [1]);
  wrapSync(fs as unknown as Record<string, any>, 'open', [0], (_p, flags) => isWriteFlag(flags));

  const wrapAsync = (
    obj: Record<string, any>,
    method: string,
    pathArgIndexes: number[],
    condition?: (...args: any[]) => boolean,
  ): void => {
    const original = obj[method];
    if (typeof original !== 'function') return;
    obj[method] = async function wrappedAsync(this: unknown, ...args: any[]) {
      if (!condition || condition(...args)) {
        for (const idx of pathArgIndexes) {
          assertPathSafeToWrite(args[idx], `fs.promises.${method}`);
        }
      }
      return original.apply(this, args);
    };
  };

  for (const target of [fs.promises, fsp] as unknown as Record<string, any>[]) {
    wrapAsync(target, 'writeFile', [0]);
    wrapAsync(target, 'appendFile', [0]);
    wrapAsync(target, 'mkdir', [0]);
    wrapAsync(target, 'rm', [0]);
    wrapAsync(target, 'rmdir', [0]);
    wrapAsync(target, 'unlink', [0]);
    wrapAsync(target, 'rename', [0, 1]);
    wrapAsync(target, 'copyFile', [1]);
    wrapAsync(target, 'cp', [1]);
    wrapAsync(target, 'symlink', [1]);
    wrapAsync(target, 'link', [1]);
    wrapAsync(target, 'chmod', [0]);
    wrapAsync(target, 'utimes', [0]);
    wrapAsync(target, 'truncate', [0]);
    wrapAsync(target, 'open', [0], (_p, flags) => isWriteFlag(flags));
  }
}

export function isWriteGuardInstalled(): boolean {
  return installed;
}
