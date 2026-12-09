import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, expect, it } from 'vitest';
import { syncCodexSandboxState } from '../../packages/providers/src/index.js';

const MARKER = path.join('.sandbox', 'setup_marker.json');
const USERS = path.join('.sandbox-secrets', 'sandbox_users.json');
const dirs: string[] = [];

afterEach(async () => {
  await Promise.all(dirs.splice(0).map((dir) => fsp.rm(dir, { recursive: true, force: true })));
});

async function makeHomes() {
  const root = await fsp.mkdtemp(path.join(os.tmpdir(), 'accsw-sandbox-state-'));
  dirs.push(root);
  const main = path.join(root, 'main');
  const session = path.join(root, 'session');
  await fsp.mkdir(session, { recursive: true });
  const put = async (home: string, file: string, text: string) => {
    await fsp.mkdir(path.dirname(path.join(home, file)), { recursive: true });
    await fsp.writeFile(path.join(home, file), text);
  };
  const read = (file: string) => fsp.readFile(path.join(session, file), 'utf8').catch(() => null);
  return { main, session, put, read };
}

it('gives a session home the sandbox setup of the default Codex home', async () => {
  const { main, session, put, read } = await makeHomes();
  await put(main, MARKER, '{"version":5}');
  await put(main, USERS, 'users-v5');
  await put(main, 'cap_sid', '{"workspace":"main"}');

  await syncCodexSandboxState(main, session);
  expect([await read(MARKER), await read(USERS), await read('cap_sid')]).toEqual([
    '{"version":5}',
    'users-v5',
    '{"workspace":"main"}',
  ]);

  // Codex re-provisions the sandbox on an upgrade; the session keeps the workspaces it has already set up.
  await put(main, MARKER, '{"version":6}');
  await put(main, USERS, 'users-v6');
  await put(main, 'cap_sid', '{"workspace":"main-2"}');
  await put(session, 'cap_sid', '{"workspace":"main","workspace_by_cwd":{"d:/repo":"own"}}');

  await syncCodexSandboxState(main, session);
  expect([await read(MARKER), await read(USERS), await read('cap_sid')]).toEqual([
    '{"version":6}',
    'users-v6',
    '{"workspace":"main","workspace_by_cwd":{"d:/repo":"own"}}',
  ]);
});

it('leaves a session home alone when the default home has no sandbox setup', async () => {
  const { main, session, put, read } = await makeHomes();
  await put(session, MARKER, 'own');

  await expect(syncCodexSandboxState(main, session)).resolves.toBeUndefined();
  expect([await read(MARKER), await read(USERS), await read('cap_sid')]).toEqual(['own', null, null]);
});
