import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  AccswError,
  RegistryStore,
  createDefaultRegistry,
  getAccswHome,
} from '../../packages/core/src/index.js';

describe('RegistryStore', () => {
  it('resolves accounts deterministically and reports ambiguous queries', async () => {
    const store = new RegistryStore(path.join(getAccswHome(), 'reg-test-1'));
    const reg = createDefaultRegistry();

    store.upsertAccount(reg, {
      id: 'acct_aaa111',
      provider: 'antigravity',
      slot: 1,
      email: 'alice@example.com',
      alias: 'personal',
      authMethod: 'consumer',
      externalIds: {},
      addedAt: '2026-11-01T00:00:00Z',
    });
    store.upsertAccount(reg, {
      id: 'acct_bbb222',
      provider: 'antigravity',
      slot: 2,
      email: 'alice@example.com',
      alias: 'work-gcp',
      authMethod: 'gcp',
      externalIds: { projectId: 'my-gcp-prod' },
      addedAt: '2026-11-02T00:00:00Z',
    });

    store.setActiveAccount(reg, 'antigravity', 'acct_aaa111');
    store.setActiveAccount(reg, 'antigravity', 'acct_bbb222');
    await store.save(reg);

    const loaded = await store.load();
    expect(store.resolveAccount(loaded, 'antigravity', 'personal').id).toBe('acct_aaa111');
    expect(store.resolveAccount(loaded, 'antigravity', 'my-gcp-prod').id).toBe('acct_bbb222');
    expect(store.resolveAccount(loaded, 'antigravity', '-').id).toBe('acct_aaa111');
    // Active-first ordering means row 1 is acct_bbb222
    expect(store.resolveAccount(loaded, 'antigravity', '1').id).toBe('acct_bbb222');

    expect(() => store.resolveAccount(loaded, 'antigravity', 'alice@example.com')).toThrow(AccswError);
    try {
      store.resolveAccount(loaded, 'antigravity', 'alice@example.com');
    } catch (e) {
      expect((e as AccswError).code).toBe('ambiguous_query');
      expect((e as AccswError).candidates?.length).toBe(2);
    }
  });

  it('rejects newer schemaVersion fail-fast', async () => {
    const store = new RegistryStore(path.join(getAccswHome(), 'reg-test-future'));
    const future = { ...createDefaultRegistry(), schemaVersion: 99 };
    const { atomicWriteFile } = await import('../../packages/core/src/index.js');
    await atomicWriteFile(store.filePath, JSON.stringify(future));
    await expect(store.load()).rejects.toMatchObject({ code: 'unsupported_registry_version' });
  });

  it('resolves nearest ancestor directory mapping', () => {
    const store = new RegistryStore(path.join(getAccswHome(), 'reg-test-map'));
    const reg = createDefaultRegistry();
    store.upsertDirMapping(reg, {
      provider: 'claude',
      accountId: 'root-acc',
      dir: path.join(getAccswHome(), 'repos'),
    });
    store.upsertDirMapping(reg, {
      provider: 'claude',
      accountId: 'client-acc',
      dir: path.join(getAccswHome(), 'repos', 'client-a'),
    });

    const matched = store.resolveDirMapping(
      reg,
      'claude',
      path.join(getAccswHome(), 'repos', 'client-a', 'src'),
    );
    expect(matched?.accountId).toBe('client-acc');
  });
});
