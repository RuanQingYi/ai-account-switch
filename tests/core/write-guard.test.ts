import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { RealStoreWriteBlockedError } from '../../packages/core/src/index.js';

describe('RealStoreWriteGuard', () => {
  it('blocks synchronous and async writes to real provider directories', async () => {
    const realHome = os.homedir();
    const realClaudeCreds = path.join(realHome, '.claude', '.credentials.json');
    const realCodexAuth = path.join(realHome, '.codex', 'auth.json');
    const realGeminiToken = path.join(realHome, '.gemini', 'antigravity-cli', 'antigravity-oauth-token');

    expect(() => fs.writeFileSync(realClaudeCreds, '{}')).toThrow(RealStoreWriteBlockedError);
    expect(() => fs.mkdirSync(path.join(realHome, '.codex', 'accounts'), { recursive: true })).toThrow(
      RealStoreWriteBlockedError,
    );
    await expect(fsp.writeFile(realCodexAuth, '{}')).rejects.toThrow(RealStoreWriteBlockedError);
    await expect(fsp.unlink(realGeminiToken)).rejects.toThrow(RealStoreWriteBlockedError);
  });

  it('allows writes inside the isolated test sandbox', async () => {
    const accswHome = process.env.ACCSW_HOME;
    expect(accswHome).toBeTruthy();
    const file = path.join(accswHome!, 'probe.txt');
    await fsp.mkdir(accswHome!, { recursive: true });
    await fsp.writeFile(file, 'ok', 'utf8');
    expect(fs.readFileSync(file, 'utf8')).toBe('ok');
  });

  it('blocks writes escaping sandbox through a symlink or junction pointing at a protected real directory', async () => {
    const accswHome = process.env.ACCSW_HOME!;
    const realHome = os.homedir();
    const candidateProtected = [
      path.join(realHome, '.gemini'),
      path.join(realHome, '.claude'),
      path.join(realHome, '.codex'),
    ].find((p) => fs.existsSync(p));
    if (!candidateProtected) return;

    const escapeLink = path.join(accswHome, 'symlink-escape-guard-test');
    await fsp.mkdir(accswHome, { recursive: true });
    if (fs.existsSync(escapeLink)) {
      await fsp.unlink(escapeLink).catch(() => {});
    }
    await fsp.symlink(candidateProtected, escapeLink, process.platform === 'win32' ? 'junction' : 'dir');
    try {
      const targetThroughLink = path.join(escapeLink, 'should-never-be-written.tmp');
      expect(() => fs.writeFileSync(targetThroughLink, 'nope')).toThrow(RealStoreWriteBlockedError);
      await expect(fsp.writeFile(targetThroughLink, 'nope')).rejects.toThrow(RealStoreWriteBlockedError);
    } finally {
      await fsp.unlink(escapeLink).catch(() => {});
    }
  });
});
