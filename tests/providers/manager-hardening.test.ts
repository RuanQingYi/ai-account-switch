import fsp from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { MemoryOsSecurityBackend, getAccswHome } from '../../packages/core/src/index.js';
import {
  AccountSwitchManager,
  getSwitchTxJournalPath,
  runDoctor,
} from '../../packages/providers/src/index.js';

describe('AccountSwitchManager hardening (H02, H04, H07)', () => {
  it('H02/H04: does not update activeAccountId when adapter returns switched=false, preflights presets atomically, and surfaces pending tx journals in doctor', async () => {
    const home = path.join(getAccswHome(), 'mgr-h04-test');
    const sec = new MemoryOsSecurityBackend();
    const mgr = new AccountSwitchManager({ home, osSecurity: sec });

    await mgr.registry.mutate((reg) => {
      mgr.registry.upsertAccount(reg, {
        id: 'cc_1',
        provider: 'claude',
        slot: 1,
        email: 'c1@example.com',
        authMethod: 'api_key',
        externalIds: {},
        addedAt: '2026-12-01T00:00:00Z',
      });
      mgr.registry.upsertAccount(reg, {
        id: 'cc_2',
        provider: 'claude',
        slot: 2,
        email: 'c2@example.com',
        authMethod: 'api_key',
        externalIds: {},
        addedAt: '2026-12-01T00:00:00Z',
      });
      mgr.registry.upsertAccount(reg, {
        id: 'cx_1',
        provider: 'codex',
        slot: 1,
        email: 'x1@example.com',
        authMethod: 'api_key',
        externalIds: {},
        addedAt: '2026-12-01T00:00:00Z',
      });
      mgr.registry.setActiveAccount(reg, 'claude', 'cc_1');
      mgr.registry.upsertPreset(reg, {
        name: 'broken-preset',
        targets: {
          claude: 'cc_2',
          codex: 'cx_1', // secret intentionally missing
        },
      });
    });

    await mgr.vault.saveSecret(
      'claude',
      'cc_1',
      JSON.stringify({ credentialsRaw: 'sk-ant-api03-111111111111' }),
    );
    await mgr.vault.saveSecret(
      'claude',
      'cc_2',
      JSON.stringify({ credentialsRaw: 'sk-ant-api03-222222222222' }),
    );

    // 1. applyPreset MUST fail preflight BEFORE switching claude to cc_2
    await expect(mgr.applyPreset('broken-preset')).rejects.toThrow(/preflight failed/i);
    const afterPresetReg = await mgr.registry.load();
    expect(afterPresetReg.providers.claude.activeAccountId).toBe('cc_1');

    // 2. switchAccount MUST NOT update activeAccountId when adapter returns switched: false
    const spy = vi.spyOn(mgr.claude, 'switchToAccount').mockResolvedValueOnce({
      provider: 'claude',
      switched: false,
      fromAccountId: 'cc_1',
      toAccountId: 'cc_2',
      toLabel: 'c2@example.com',
      impact: 'hot',
      reason: 'deferred_by_adapter',
      warnings: [],
    });
    const res = await mgr.switchAccount('claude', 'cc_2');
    expect(res.switched).toBe(false);
    expect(spy).toHaveBeenCalledTimes(1);
    const afterDeferredReg = await mgr.registry.load();
    expect(afterDeferredReg.providers.claude.activeAccountId).toBe('cc_1');

    // 3. Pending tx journal is surfaced by runDoctor
    const txPath = getSwitchTxJournalPath(home, 'claude');
    await fsp.mkdir(path.dirname(txPath), { recursive: true });
    await fsp.writeFile(
      txPath,
      JSON.stringify({
        txId: 'tx-test-1',
        provider: 'claude',
        fromAccountId: 'cc_1',
        toAccountId: 'cc_2',
        phase: 'needs_recovery',
        startedAt: '2026-12-06T00:00:00Z',
        error: 'simulated crash',
      }),
      'utf8',
    );
    const report = await runDoctor(home, sec);
    const txCheck = report.checks.find((c) => c.id === 'recovery-tx-claude');
    expect(txCheck).toBeDefined();
    expect(txCheck?.category).toBe('recovery');
    expect(txCheck?.status).toBe('error');
    expect(txCheck?.detail).toContain('needs_recovery');
  });

  it('H07: importBundle validates all entries before mutating anything and rejects duplicates or oversized payloads', async () => {
    const home = path.join(getAccswHome(), 'mgr-h07-test');
    const mgr = new AccountSwitchManager({ home, osSecurity: new MemoryOsSecurityBackend() });

    const validClaudeEntry = {
      account: {
        id: 'cc_good',
        provider: 'claude' as const,
        slot: 1,
        email: 'good@example.com',
        authMethod: 'api_key',
        externalIds: {},
        addedAt: '2026-12-01T00:00:00Z',
      },
      secret: JSON.stringify({ credentialsRaw: 'sk-ant-api03-validkey1234' }),
    };

    const badLastEntry = {
      account: {
        id: 'cx_bad',
        provider: 'codex' as const,
        slot: 1,
        email: 'bad@example.com',
        authMethod: 'chatgpt',
        externalIds: {},
        addedAt: '2026-12-01T00:00:00Z',
      },
      secret: 'not-valid-codex-json',
    };

    // Invalid last entry -> ZERO accounts or secrets written
    await expect(
      mgr.importBundle({
        rawContent: JSON.stringify({ version: 1, entries: [validClaudeEntry, badLastEntry] }),
      }),
    ).rejects.toThrow();

    const regAfterBad = await mgr.registry.load();
    expect(regAfterBad.accounts).toHaveLength(0);
    expect(await mgr.vault.loadSecret('claude', 'cc_good')).toBeNull();

    // Duplicate entry inside bundle -> rejected with zero mutation
    await expect(
      mgr.importBundle({
        rawContent: JSON.stringify({ version: 1, entries: [validClaudeEntry, validClaudeEntry] }),
      }),
    ).rejects.toThrow(/Duplicate account entry/i);
    expect((await mgr.registry.load()).accounts).toHaveLength(0);

    // Oversized (>10 MB) bundle rejected before JSON.parse
    const huge = ' '.repeat(10 * 1024 * 1024 + 64);
    await expect(mgr.importBundle({ rawContent: huge })).rejects.toThrow(/maximum allowed size/i);

    // Valid bundle imports cleanly
    const ok = await mgr.importBundle({
      rawContent: JSON.stringify({ version: 1, entries: [validClaudeEntry] }),
    });
    expect(ok).toEqual({ imported: 1, skipped: 0 });
    expect((await mgr.registry.load()).accounts).toHaveLength(1);
    expect(await mgr.vault.loadSecret('claude', 'cc_good')).toBe(validClaudeEntry.secret);
  });

  it('IM-01 & TX-03: rolls back vault writes when registry.save throws after callback and keeps switch committed if autoState fails', async () => {
    const home = path.join(getAccswHome(), 'mgr-tx-im-test');
    const sec = new MemoryOsSecurityBackend();
    const mgr = new AccountSwitchManager({ home, osSecurity: sec });

    // IM-01: registry.save throws AFTER vault.saveSecret inside mutate callback -> vault MUST roll back
    const saveSpy = vi.spyOn(mgr.registry, 'save').mockRejectedValueOnce(new Error('disk full on registry save'));
    await expect(
      mgr.importBundle({
        rawContent: JSON.stringify({
          version: 1,
          entries: [
            {
              account: {
                id: 'cc_rb_1',
                provider: 'claude',
                slot: 1,
                email: 'rb@example.com',
                authMethod: 'api_key',
                externalIds: {},
                addedAt: '2026-12-01T00:00:00Z',
              },
              secret: JSON.stringify({ credentialsRaw: 'sk-ant-api03-rb111111111111' }),
            },
          ],
        }),
      }),
    ).rejects.toThrow(/disk full/i);
    saveSpy.mockRestore();

    expect(await mgr.vault.loadSecret('claude', 'cc_rb_1')).toBeNull();
    expect((await mgr.registry.load()).accounts).toHaveLength(0);

    // TX-01 / TX-03 / SC-02: pending tx gates switch; autoState failure is non-fatal warning after registry commit
    await mgr.registry.mutate((reg) => {
      mgr.registry.upsertAccount(reg, {
        id: 'cc_a',
        provider: 'claude',
        slot: 1,
        email: 'a@example.com',
        authMethod: 'api_key',
        externalIds: {},
        addedAt: '2026-12-01T00:00:00Z',
      });
      mgr.registry.upsertAccount(reg, {
        id: 'cc_b',
        provider: 'claude',
        slot: 2,
        email: 'b@example.com',
        authMethod: 'api_key',
        externalIds: {},
        addedAt: '2026-12-01T00:00:00Z',
      });
      mgr.registry.setActiveAccount(reg, 'claude', 'cc_a');
    });
    await mgr.vault.saveSecret('claude', 'cc_a', JSON.stringify({ credentialsRaw: 'sk-ant-api03-aaaa11111111' }));
    await mgr.vault.saveSecret('claude', 'cc_b', JSON.stringify({ credentialsRaw: 'sk-ant-api03-bbbb22222222' }));

    const claudeDir = path.join(home, 'claude-live');
    process.env.CLAUDE_CONFIG_DIR = claudeDir;
    process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR = claudeDir;
    await fsp.mkdir(claudeDir, { recursive: true });

    // autoState failure after committed switch emits warning and removes tx journal cleanly
    const autoSpy = vi.spyOn(mgr.autoState, 'recordSwitch').mockRejectedValueOnce(new Error('autoswitch state busy'));
    const switchRes = await mgr.switchAccount('claude', 'cc_b');
    autoSpy.mockRestore();
    expect(switchRes.switched).toBe(true);
    expect(switchRes.warnings.some((w) => w.includes('autoswitch cooldown state failed'))).toBe(true);
    expect((await mgr.registry.load()).providers.claude.activeAccountId).toBe('cc_b');

    // Pending tx journal blocks non-force switch and makes runAutoSwitchTick emit no-switch (pending_recovery)
    const txPath = getSwitchTxJournalPath(home, 'claude');
    await fsp.mkdir(path.dirname(txPath), { recursive: true });
    await fsp.writeFile(
      txPath,
      JSON.stringify({
        txId: 'tx-block',
        provider: 'claude',
        fromAccountId: 'cc_b',
        toAccountId: 'cc_a',
        phase: 'applying',
        startedAt: '2026-12-06T00:00:00Z',
      }),
    );
    await expect(mgr.switchAccount('claude', 'cc_a')).rejects.toThrow(/Pending switch transaction/i);

    const tickWithPending = await mgr.runAutoSwitchTick({ provider: 'claude' });
    expect(tickWithPending).toHaveLength(1);
    expect(tickWithPending[0]?.event).toBe('no-switch');
    expect(tickWithPending[0]?.reason).toBe('pending_recovery');
    await fsp.unlink(txPath);

    // SC-02: if switchAccount returns switched=false during tick, event must be no-switch
    await mgr.usageStore.recordSuccess('claude', 'cc_b', {
      provider: 'claude',
      accountId: 'cc_b',
      fiveHour: { usedPct: 95, remainingPct: 5, resetsAt: '2026-12-06T20:00:00Z' },
      fetchedAt: new Date().toISOString(),
      source: 'cache',
    });
    await mgr.usageStore.recordSuccess('claude', 'cc_a', {
      provider: 'claude',
      accountId: 'cc_a',
      fiveHour: { usedPct: 10, remainingPct: 90, resetsAt: '2026-12-06T20:00:00Z' },
      fetchedAt: new Date().toISOString(),
      source: 'cache',
    });
    const deferredSpy = vi.spyOn(mgr, 'switchAccount').mockResolvedValueOnce({
      provider: 'claude',
      switched: false,
      toAccountId: 'cc_a',
      toLabel: 'a@example.com',
      impact: 'relaunch_desktop',
      reason: 'desktop_running_deferred',
      warnings: [],
    });
    const tickDeferred = await mgr.runAutoSwitchTick({ provider: 'claude' });
    deferredSpy.mockRestore();
    expect(tickDeferred[0]?.event).toBe('no-switch');
    expect(tickDeferred[0]?.reason).toBe('desktop_running_deferred');
  });

  it('MG-01 & R01/R05: doctor flags legacy v1 vault, repair --dry-run previews without mutating, and repair --apply migrates v1->v2 and reconciles tx', async () => {
    const home = path.join(getAccswHome(), 'mgr-repair-test');
    const sec = new MemoryOsSecurityBackend();
    const mgr = new AccountSwitchManager({ home, osSecurity: sec });
    const agyTokenFile = path.join(home, 'agy-cli', 'antigravity-oauth-token');
    process.env.AGY_AUTH_AGY_TOKEN_FILE = agyTokenFile;
    process.env.AGY_AUTH_STORAGE = 'file';
    process.env.AGY_DESKTOP_HOME = path.join(home, 'desktop-missing');
    await fsp.mkdir(path.dirname(agyTokenFile), { recursive: true });

    const jwt = `eyJhbGciOiJSUzI1NiJ9.${Buffer.from(JSON.stringify({ email: 'mig@gmail.com', sub: 'sub-mig' })).toString('base64url')}.sig`;
    const agyPayload = JSON.stringify({
      token: { access_token: 'ya29.mig', token_type: 'Bearer', refresh_token: '1//rmig' },
      auth_method: 'consumer',
      id_token: jwt,
    });
    await fsp.writeFile(agyTokenFile, agyPayload, 'utf8');

    await mgr.registry.mutate((reg) => {
      mgr.registry.upsertAccount(reg, {
        id: 'acct_legacy_mig',
        provider: 'antigravity',
        slot: 1,
        email: 'mig@gmail.com',
        authMethod: 'consumer',
        externalIds: { sub: 'sub-mig' },
        addedAt: '2026-12-01T00:00:00Z',
      });
    });

    // Write legacy v1 file directly
    const v1Path = mgr.vault.legacySnapshotPath('antigravity', 'acct_legacy_mig');
    await fsp.mkdir(path.dirname(v1Path), { recursive: true });
    await fsp.writeFile(v1Path, `${await mgr.vault.seal(agyPayload)}\n`, 'utf8');

    // Write pending tx journal whose target matches live credential
    const txPath = getSwitchTxJournalPath(home, 'antigravity');
    await fsp.mkdir(path.dirname(txPath), { recursive: true });
    await fsp.writeFile(
      txPath,
      JSON.stringify({
        txId: 'tx-mig-1',
        provider: 'antigravity',
        toAccountId: 'acct_legacy_mig',
        phase: 'committing',
        startedAt: '2026-12-06T00:00:00Z',
      }),
    );

    const docBefore = await mgr.doctor();
    expect(docBefore.schemaVersion).toBe(1);
    expect(docBefore.checks.find((c) => c.id === 'vault-migration')?.status).toBe('warn');
    expect(docBefore.checks.find((c) => c.id === 'recovery-tx-antigravity')).toBeDefined();

    // Dry-run previews 2 planned actions without mutating
    const dryReport = await mgr.repair({ dryRun: true });
    expect(dryReport.dryRun).toBe(true);
    expect(dryReport.summary.planned).toBe(2);
    expect(dryReport.summary.applied).toBe(0);

    // Apply migrates v1->v2 and reconciles tx journal
    const applyReport = await mgr.repair({ dryRun: false });
    expect(applyReport.dryRun).toBe(false);
    expect(applyReport.summary.applied).toBe(2);
    expect(applyReport.summary.failed).toBe(0);
    expect(await mgr.vault.loadSecret('antigravity', 'acct_legacy_mig')).toBe(agyPayload);
    expect((await mgr.registry.load()).providers.antigravity.activeAccountId).toBe('acct_legacy_mig');

    const docAfter = await mgr.doctor();
    expect(docAfter.checks.find((c) => c.id === 'vault-migration')?.status).toBe('ok');
    expect(docAfter.checks.find((c) => c.id === 'recovery-tx-antigravity')).toBeUndefined();
  });
});
