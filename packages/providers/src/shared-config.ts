import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { atomicWriteFile } from '@accsw/core';

// Helpers that give a per-account session home the configuration of the provider's default home.

export const DIR_LINK = process.platform === 'win32' ? 'junction' : 'dir';

export const isMissing = (p: string) =>
  fsp.lstat(p).then(
    () => false,
    (err: NodeJS.ErrnoException) => err.code === 'ENOENT',
  );

export const contains = (parent: string, child: string) => {
  const rel = path.relative(parent, child);
  return rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
};

export const sha256 = (data: Uint8Array | string) =>
  crypto.createHash('sha256').update(data).digest('hex');

/** A directory that can be linked into the session home without the link looping back on it. */
export async function isLinkableDir(source: string, realSession: string): Promise<boolean> {
  const realDir = await fsp.realpath(source).catch(() => null);
  if (!realDir || !(await fsp.stat(source).catch(() => null))?.isDirectory()) return false;
  return !contains(realDir, realSession) && !contains(realSession, realDir);
}

/**
 * Sets the directory at `target` aside (`<name>.before-shared-<ms>`, beside it or in `asideDir`)
 * and links `source` there.
 */
export async function linkInPlaceOf(
  source: string,
  target: string,
  asideDir: string = path.dirname(target),
): Promise<void> {
  const aside = path.join(asideDir, `${path.basename(target)}.before-shared-${Date.now()}`);
  if (await fsp.rename(target, aside).then(() => true, () => false)) {
    await fsp
      .symlink(source, target, DIR_LINK)
      .catch(() => fsp.rename(aside, target).catch(() => {}));
  }
}

/**
 * Keeps `target` a copy of `source`. A stamp beside it (`.<name>.accsw-shared`, the hash of what
 * was copied) marks the copy as managed.
 * - default: the copy is refreshed while it is unchanged or the source is newer; a file without a
 *   stamp is the user's own and is never replaced.
 * - `authoritative`: the copy always follows the source, also when the source is removed; a file
 *   without a stamp is set aside once (`<target>.before-shared-<ms>`) instead of being overwritten.
 */
export async function mirrorFile(
  source: string,
  target: string,
  opts: { transform?: (text: string) => string; authoritative?: boolean } = {},
): Promise<void> {
  const stamp = path.join(path.dirname(target), `.${path.basename(target)}.accsw-shared`);
  const from = await fsp.stat(source).catch(() => null);
  if (!from?.isFile()) {
    // An authoritative copy goes when its source is gone; a file accsw did not put there stays
    if (opts.authoritative && (await isMissing(source)) && !(await isMissing(stamp))) {
      await fsp.unlink(target).catch(() => {});
      await fsp.unlink(stamp).catch(() => {});
    }
    return;
  }
  const raw = await fsp.readFile(source);
  const data = opts.transform ? Buffer.from(opts.transform(raw.toString('utf8')), 'utf8') : raw;
  const to = await fsp.lstat(target).catch(() => null);
  if (to) {
    if (!to.isFile()) return;
    const [current, copied] = await Promise.all([
      fsp.readFile(target),
      fsp.readFile(stamp, 'utf8').catch(() => null),
    ]);
    if (current.equals(data)) {
      // already the same text: from now on it is a managed copy
      if (opts.authoritative && copied === null) {
        await atomicWriteFile(stamp, `${sha256(data)}\n`, 0o600);
      }
      return;
    }
    if (opts.authoritative) {
      if (copied === null) await fsp.rename(target, `${target}.before-shared-${Date.now()}`);
    } else if (copied === null) {
      return;
    } else if (copied.trim() !== sha256(current) && to.mtimeMs >= from.mtimeMs) {
      return;
    }
  }
  await atomicWriteFile(target, data, 0o600);
  await atomicWriteFile(stamp, `${sha256(data)}\n`, 0o600);
}

/** Links each sub-directory of `source` that `target` lacks, and copies each missing file. */
export async function linkMissingEntries(source: string, target: string): Promise<void> {
  const entries = await fsp.readdir(source, { withFileTypes: true }).catch(() => []);
  for (const entry of entries) {
    if (entry.name.startsWith('.')) continue;
    const from = path.join(source, entry.name);
    const to = path.join(target, entry.name);
    const kind = await fsp.stat(from).catch(() => null);
    if (kind?.isDirectory()) {
      if (await isMissing(to)) await fsp.symlink(from, to, DIR_LINK).catch(() => {});
    } else if (kind?.isFile() && (await isMissing(to))) {
      await fsp.copyFile(from, to).catch(() => {});
    }
  }

  // Drop a link into the default directory once its entry is gone
  const names = new Set(entries.map((entry) => entry.name));
  for (const entry of await fsp.readdir(target, { withFileTypes: true }).catch(() => [])) {
    if (!entry.isSymbolicLink() || names.has(entry.name)) continue;
    const link = path.join(target, entry.name);
    const linked = await fsp.readlink(link).catch(() => null);
    if (linked && path.relative(source, path.dirname(path.resolve(target, linked))) === '') {
      await fsp.unlink(link).catch(() => {});
    }
  }
}
