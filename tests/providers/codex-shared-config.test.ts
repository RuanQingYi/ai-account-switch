import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, expect, it } from 'vitest';
import {
  keepCodexProjectTrust,
  moveCodexHookApprovals,
  shareCodexDefaultConfiguration,
} from '../../packages/providers/src/index.js';

const dirs: string[] = [];

afterEach(async () => {
  await Promise.all(dirs.splice(0).map((dir) => fsp.rm(dir, { recursive: true, force: true })));
});

async function makeHomes() {
  const root = await fsp.mkdtemp(path.join(os.tmpdir(), 'accsw-codex-share-'));
  dirs.push(root);
  const main = path.join(root, 'main');
  const session = path.join(root, 'session');
  await fsp.mkdir(main, { recursive: true });
  await fsp.mkdir(session, { recursive: true });
  const put = async (home: string, file: string, text: string) => {
    await fsp.mkdir(path.dirname(path.join(home, file)), { recursive: true });
    await fsp.writeFile(path.join(home, file), text);
  };
  const read = (file: string) => fsp.readFile(path.join(session, file), 'utf8').catch(() => null);
  const isLink = async (file: string) =>
    (await fsp.lstat(path.join(session, file)).catch(() => null))?.isSymbolicLink() ?? false;
  const setAside = async (name: string) =>
    (await fsp.readdir(session)).filter((entry) => entry.startsWith(`${name}.before-shared-`));
  const hookKey = (home: string) => `[hooks.state.'${path.join(home, 'hooks.json')}:stop:0:0']`;
  const config = (home: string, extra = '') =>
    `model = "m"\n${extra}\n${hookKey(home)}\ntrusted_hash = "sha256:aa"\n\n` +
    `[hooks.state."p@m:hooks/hooks.json:stop:0:0"]\ntrusted_hash = "sha256:bb"\n\n` +
    `[marketplaces.m]\nsource_type = "git"\n`;
  return { root, main, session, put, read, isLink, setAside, config };
}

it('gives a session home the configuration of the default Codex home', async () => {
  const { main, session, put, read, isLink, config } = await makeHomes();
  await put(main, 'config.toml', config(main));
  await put(main, 'hooks.json', '{"hooks":{}}');
  await put(main, 'AGENTS.md', 'RULES\n');
  await put(main, path.join('skills', 'review', 'SKILL.md'), 'skill');
  await put(main, path.join('skills', '.system', 'builtin', 'SKILL.md'), 'system');
  await put(main, path.join('rules', 'default.rules'), 'allow');
  await put(main, path.join('plugins', 'cache', 'm', 'p', 'hooks.json'), '{}');
  await put(main, path.join('plugins', 'cache', 'account-plugins', 'x', 'SKILL.md'), 'theirs');
  await put(main, path.join('plugins', 'data', 'p', 'state'), 'on');

  await shareCodexDefaultConfiguration(main, session);

  // the approval of the default hooks.json now names the session's copy of that file
  expect(await read('config.toml')).toBe(config(session));
  expect(await read('hooks.json')).toBe('{"hooks":{}}');
  expect(await read('AGENTS.md')).toBe('RULES\n');
  expect(await isLink(path.join('skills', 'review'))).toBe(true);
  expect(await read(path.join('skills', 'review', 'SKILL.md'))).toBe('skill');
  // Codex keeps its own system skills in every home
  expect(await read(path.join('skills', '.system', 'builtin', 'SKILL.md'))).toBeNull();
  expect(await isLink('rules')).toBe(true);
  // the cache of a marketplace config.toml names is shared; what an account gets from the
  // provider's servers is not
  expect(await isLink('plugins')).toBe(false);
  expect(await isLink(path.join('plugins', 'cache', 'm'))).toBe(true);
  expect(await read(path.join('plugins', 'cache', 'm', 'p', 'hooks.json'))).toBe('{}');
  expect(await read(path.join('plugins', 'cache', 'account-plugins', 'x', 'SKILL.md'))).toBeNull();
  expect(await isLink(path.join('plugins', 'data'))).toBe(true);
});

it('follows the default files and sets a file it did not put there aside once', async () => {
  const { main, session, put, read, setAside, config } = await makeHomes();
  await put(main, 'config.toml', config(main));
  await put(main, 'AGENTS.md', 'RULES\n');
  await put(session, 'config.toml', 'stale = true\n');
  await put(session, 'AGENTS.md', 'STUB\n');

  await shareCodexDefaultConfiguration(main, session);
  expect(await read('config.toml')).toBe(config(session));
  expect(await read('AGENTS.md')).toBe('RULES\n');
  const [oldConfig] = await setAside('config.toml');
  expect(await read(oldConfig)).toBe('stale = true\n');
  expect(await setAside('AGENTS.md')).toHaveLength(1);

  // Codex writes to its config.toml; the next launch brings the default one back
  await put(session, 'config.toml', `${config(session)}\n[notice]\nseen = true\n`);
  await put(main, 'config.toml', config(main, 'model_reasoning_effort = "high"'));
  await shareCodexDefaultConfiguration(main, session);
  expect(await read('config.toml')).toBe(config(session, 'model_reasoning_effort = "high"'));
  expect(await setAside('config.toml')).toHaveLength(1);

  // a file removed from the default home goes from the session home too
  await fsp.rm(path.join(main, 'AGENTS.md'));
  await shareCodexDefaultConfiguration(main, session);
  expect(await read('AGENTS.md')).toBeNull();
  expect(await setAside('AGENTS.md')).toHaveLength(1);
});

it('keeps the folders Codex trusted in a session home and takes the ones a sibling home trusts', async () => {
  const { root, main, session, put, read, config } = await makeHomes();
  const trust = (folder: string, level = 'trusted') => `\n[projects.'${folder}']\ntrust_level = "${level}"\n`;
  await put(main, 'config.toml', config(main) + trust('d:\\known'));
  await shareCodexDefaultConfiguration(main, session);
  const sibling = path.join(root, 'sibling');
  await fsp.mkdir(sibling);
  await shareCodexDefaultConfiguration(main, sibling);
  const stranger = path.join(root, 'stranger');
  await put(stranger, 'config.toml', trust('d:\\stranger'));

  // Codex records a new chat's folder in the home it runs in
  await put(session, 'config.toml', (await read('config.toml')) + trust('d:\\mine') + '\n[notice]\nseen = true\n');
  await put(sibling, 'config.toml', config(sibling) + trust('d:\\theirs') + trust('d:\\refused', 'untrusted'));
  await put(main, 'config.toml', config(main, 'model_reasoning_effort = "high"') + trust('d:\\known'));
  await shareCodexDefaultConfiguration(main, session);

  const expected =
    config(session, 'model_reasoning_effort = "high"') + trust('d:\\known') + trust('d:\\mine') + trust('d:\\theirs');
  expect(await read('config.toml')).toBe(expected);
  // nothing moves once both sides agree
  await shareCodexDefaultConfiguration(main, session);
  expect(await read('config.toml')).toBe(expected);
});

it('adds project trust without ever writing a folder twice', () => {
  const table = (header: string, level = 'trusted') => `${header}\ntrust_level = "${level}"\n`;
  const base = 'model = "m"\n\n' + table(`[projects.'d:\\a']`, 'untrusted');
  const own = table(`[projects."D:\\\\A"]`) + table(`[projects.'d:\\b']`) + table(`[projects.'d:\\c']`, 'untrusted');
  const other = table(`[projects.'d:\\b']`) + table(`[projects.'d:\\d']`) + table(`[projects.'d:\\e']`, 'untrusted');

  // the default's own entry wins; a refusal is only kept for the home that made it
  expect(keepCodexProjectTrust(base, own, [other])).toBe(
    base + '\n' + table(`[projects.'d:\\b']`) + '\n' + table(`[projects.'d:\\c']`, 'untrusted') + '\n' + table(`[projects.'d:\\d']`),
  );
  expect(keepCodexProjectTrust(base, '', [])).toBe(base);
  const crlf = 'model = "m"\r\n';
  expect(keepCodexProjectTrust(crlf, own, [])).toContain(`\r\n[projects."D:\\\\A"]\r\ntrust_level = "trusted"\r\n`);
  // a table for a folder the default writes in another notation would be a duplicate
  const inline = `[projects]\n'd:\\b' = { trust_level = "trusted" }\n`;
  expect(keepCodexProjectTrust(inline, own, [other])).toBe(inline);
});

it('takes over a copy that already matches without setting it aside later', async () => {
  const { main, session, put, read, setAside } = await makeHomes();
  await put(main, 'AGENTS.md', 'RULES\n');
  await put(session, 'AGENTS.md', 'RULES\n');
  await shareCodexDefaultConfiguration(main, session);
  await put(main, 'AGENTS.md', 'NEW RULES\n');
  await shareCodexDefaultConfiguration(main, session);

  expect(await read('AGENTS.md')).toBe('NEW RULES\n');
  expect(await setAside('AGENTS.md')).toHaveLength(0);
});

it('links a marketplace cache in place of a private download and keeps the skills already there', async () => {
  const { main, session, put, read, isLink, config } = await makeHomes();
  await put(main, 'config.toml', config(main));
  await put(main, path.join('plugins', 'cache', 'm', 'p', 'v2'), 'default');
  await put(main, path.join('skills', 'review', 'SKILL.md'), 'skill');
  await put(session, path.join('plugins', 'cache', 'm', 'p', 'v1'), 'private');
  await put(session, path.join('plugins', 'cache', 'account-plugins', 'x', 'SKILL.md'), 'mine');
  await put(session, path.join('skills', '.system', 'builtin', 'SKILL.md'), 'system');
  await put(session, path.join('skills', 'mine', 'SKILL.md'), 'mine');

  await shareCodexDefaultConfiguration(main, session);
  await shareCodexDefaultConfiguration(main, session);

  expect(await isLink(path.join('plugins', 'cache', 'm'))).toBe(true);
  expect(await read(path.join('plugins', 'cache', 'm', 'p', 'v2'))).toBe('default');
  const aside = (await fsp.readdir(path.join(session, 'plugins'))).filter((entry) =>
    entry.startsWith('m.before-shared-'),
  );
  expect(aside).toHaveLength(1);
  expect(await read(path.join('plugins', aside[0], 'p', 'v1'))).toBe('private');
  expect(await read(path.join('plugins', 'cache', 'account-plugins', 'x', 'SKILL.md'))).toBe('mine');
  expect(await isLink(path.join('skills', 'mine'))).toBe(false);
  expect(await read(path.join('skills', 'mine', 'SKILL.md'))).toBe('mine');
  expect(await read(path.join('skills', '.system', 'builtin', 'SKILL.md'))).toBe('system');
  expect(await isLink(path.join('skills', 'review'))).toBe(true);
});

it('never reaches through a plugins folder that is a link to another home', async () => {
  const { root, main, session, put, config } = await makeHomes();
  await put(main, 'config.toml', config(main));
  await put(main, path.join('plugins', 'cache', 'm', 'p', 'v2'), 'default');
  const other = path.join(root, 'other-home', 'plugins');
  await put(other, path.join('cache', 'm', 'p', 'v1'), 'other');
  await fsp.symlink(other, path.join(session, 'plugins'), process.platform === 'win32' ? 'junction' : 'dir');

  await shareCodexDefaultConfiguration(main, session);

  expect(await fsp.readdir(other)).toEqual(['cache']);
  expect((await fsp.lstat(path.join(other, 'cache', 'm'))).isSymbolicLink()).toBe(false);
  expect(await fsp.readFile(path.join(other, 'cache', 'm', 'p', 'v1'), 'utf8')).toBe('other');
});

it('shares nothing from a missing default home or into a home inside the default one', async () => {
  const { root, main, put } = await makeHomes();
  await put(main, 'config.toml', 'model = "m"\n');
  const inside = path.join(main, 'sessions', 'inner');
  await fsp.mkdir(inside, { recursive: true });
  const outside = path.join(root, 'other');
  await fsp.mkdir(outside);

  await shareCodexDefaultConfiguration(main, inside);
  await shareCodexDefaultConfiguration(path.join(root, 'no-such-home'), outside);

  expect(await fsp.readdir(inside)).toEqual([]);
  expect(await fsp.readdir(outside)).toEqual([]);
});

it('moves hooks.json approvals for both TOML key styles and leaves other tables alone', () => {
  const from = 'C:\\Users\\u\\.codex\\hooks.json';
  const to = 'C:\\Users\\u\\AppData\\accsw\\cx_1\\hooks.json';
  const esc = (p: string) => p.replaceAll('\\', '\\\\');
  const toml = (file: string) =>
    [
      `[hooks.state.'${file}:stop:0:0']`,
      'trusted_hash = "sha256:aa"',
      `[hooks.state."${esc(file)}:pre_tool_use:1:0"]`,
      '[hooks.state."p@m:hooks/hooks.json:stop:0:0"]',
      `[projects.'${from}']`,
    ].join('\n');

  expect(moveCodexHookApprovals(toml(from), from, to)).toBe(toml(to));
  // a quote in the path would break the key: nothing is moved
  expect(moveCodexHookApprovals(toml(from), from, "C:\\o'brien\\hooks.json")).toBe(toml(from));
});
