import { EventEmitter } from 'node:events';
import {
  ALL_PROVIDERS,
  AccswError,
  type AutoSwitchEvent,
  type ProviderId,
  normalizeProviderId,
  redactSecrets,
} from '@accsw/core';
import type { AccountSwitchManager } from '@accsw/providers';
import { Hono } from 'hono';
import { streamSSE } from 'hono/streaming';
import { z } from 'zod';

export interface ServerRuntimeState {
  autoSwitchRunning: boolean;
  autoSwitchEvents: AutoSwitchEvent[];
  toggleAutoSwitch(running: boolean): void;
}

const ProviderSchema = z.enum(['claude', 'codex', 'antigravity']);
const SwitchStrategySchema = z.enum([
  'best',
  'next-available',
  'weekly-first',
  'consume-first',
  'priority-consume-first',
]);

export function createApiRouter(
  manager: AccountSwitchManager,
  events: EventEmitter,
  runtime: ServerRuntimeState,
): Hono {
  const api = new Hono();

  const handleError = (err: unknown) => {
    if (err instanceof AccswError) {
      const status =
        err.code === 'account_not_found' || err.code === 'previous_not_found'
          ? 404
          : err.code === 'confirmation_required' || err.code === 'usage'
            ? 400
            : err.code === 'state_conflict' || err.code === 'ambiguous_query'
              ? 409
              : 500;
      return {
        status: status as 400 | 404 | 409 | 500,
        body: {
          error: {
            code: err.code,
            message: redactSecrets(err.message),
            hint: err.hint ? redactSecrets(err.hint) : undefined,
            candidates: err.candidates,
          },
        },
      };
    }
    return {
      status: 500 as const,
      body: {
        error: {
          code: 'internal_error',
          message: redactSecrets(err instanceof Error ? err.message : String(err)),
        },
      },
    };
  };

  api.get('/state', async (c) => {
    try {
      const refresh = c.req.query('refresh') === '1';
      const force = c.req.query('force') === '1';
      const offlineParam = c.req.query('offline');
      const offline =
        offlineParam === '1' ? true : offlineParam === '0' ? false : undefined;
      const pRaw = c.req.query('provider');
      const provider = pRaw ? normalizeProviderId(pRaw) ?? undefined : undefined;

      const state = await manager.getState({ refresh, forceRefresh: force, offline, provider });
      return c.json({
        ...state,
        autoSwitch: {
          running: runtime.autoSwitchRunning,
          recentEvents: runtime.autoSwitchEvents.slice(-30),
        },
      });
    } catch (err) {
      const res = handleError(err);
      return c.json(res.body, res.status);
    }
  });

  api.post('/refresh', async (c) => {
    try {
      const body = z
        .object({
          provider: ProviderSchema.optional(),
          force: z.boolean().optional(),
          offline: z.boolean().optional(),
        })
        .parse(await c.req.json().catch(() => ({})));

      const reg = await manager.registry.load();
      const targets = body.provider ? [body.provider] : ALL_PROVIDERS;
      await Promise.all(
        targets.map((pid) =>
          manager.refreshProviderUsage(pid, reg, {
            force: body.force ?? true,
            offline: body.offline,
          }),
        ),
      );
      events.emit('broadcast', { type: 'state_updated', ts: new Date().toISOString() });
      const state = await manager.getState({ offline: body.offline });
      return c.json({
        ...state,
        autoSwitch: {
          running: runtime.autoSwitchRunning,
          recentEvents: runtime.autoSwitchEvents.slice(-30),
        },
      });
    } catch (err) {
      const res = handleError(err);
      return c.json(res.body, res.status);
    }
  });

  api.post('/switch', async (c) => {
    try {
      const body = z
        .object({
          provider: ProviderSchema,
          accountId: z.string().min(1),
          target: z.enum(['all', 'cli', 'desktop']).optional(),
          relaunch: z.boolean().optional(),
          closeDesktop: z.boolean().optional(),
          force: z.boolean().optional(),
        })
        .parse(await c.req.json());

      const result = await manager.switchAccount(body.provider, body.accountId, {
        target: body.target,
        relaunch: body.relaunch,
        closeDesktop: body.closeDesktop,
        force: body.force,
      });
      if (result.switched) {
        events.emit('broadcast', { type: 'switch', data: result });
        events.emit('broadcast', { type: 'state_updated', ts: new Date().toISOString() });
      }
      return c.json(result);
    } catch (err) {
      const res = handleError(err);
      return c.json(res.body, res.status);
    }
  });

  api.post('/rotate', async (c) => {
    try {
      const body = z
        .object({
          provider: ProviderSchema,
          strategy: SwitchStrategySchema.optional(),
          force: z.boolean().optional(),
          target: z.enum(['all', 'cli', 'desktop']).optional(),
          relaunch: z.boolean().optional(),
        })
        .parse(await c.req.json());

      const result = await manager.rotateProvider(body.provider, {
        strategy: body.strategy,
        force: body.force,
        target: body.target,
        relaunch: body.relaunch,
      });
      if (result.switched) {
        events.emit('broadcast', { type: 'switch', data: result });
        events.emit('broadcast', { type: 'state_updated', ts: new Date().toISOString() });
      }
      return c.json(result);
    } catch (err) {
      const res = handleError(err);
      return c.json(res.body, res.status);
    }
  });

  api.post('/accounts/capture', async (c) => {
    try {
      const body = z
        .object({
          provider: ProviderSchema,
          alias: z.string().optional(),
          gcpProject: z.string().optional(),
          gcpRegion: z.string().optional(),
          target: z.enum(['all', 'cli', 'desktop']).optional(),
        })
        .parse(await c.req.json());

      const account = await manager.captureCurrentAccount(body.provider, {
        alias: body.alias?.trim() || undefined,
        gcpProject: body.gcpProject?.trim() || undefined,
        gcpRegion: body.gcpRegion?.trim() || undefined,
        target: body.target,
      });
      events.emit('broadcast', { type: 'state_updated', ts: new Date().toISOString() });
      return c.json({ account });
    } catch (err) {
      const res = handleError(err);
      return c.json(res.body, res.status);
    }
  });

  api.post('/accounts/token', async (c) => {
    try {
      const body = z
        .object({
          provider: z.literal('claude'),
          token: z.string().min(1),
          email: z.string().optional(),
          alias: z.string().optional(),
        })
        .parse(await c.req.json());

      const account = await manager.addClaudeToken(body.token, {
        email: body.email?.trim() || undefined,
        alias: body.alias?.trim() || undefined,
      });
      events.emit('broadcast', { type: 'state_updated', ts: new Date().toISOString() });
      return c.json({ account });
    } catch (err) {
      const res = handleError(err);
      return c.json(res.body, res.status);
    }
  });

  api.patch('/accounts/:provider/:id', async (c) => {
    try {
      const provider = ProviderSchema.parse(c.req.param('provider'));
      const id = c.req.param('id');
      const body = z
        .object({
          alias: z.string().nullable().optional(),
          disabled: z.boolean().optional(),
          thresholdPct: z.number().min(50).max(99.9).nullable().optional(),
          weeklyThresholdPct: z.number().min(50).max(99.9).nullable().optional(),
          priorityTier: z.number().int().min(0).max(1000).nullable().optional(),
        })
        .parse(await c.req.json());

      const updated = await manager.registry.mutate((reg) => {
        const acc = manager.registry.resolveAccount(reg, provider, id);
        if (body.alias !== undefined) {
          manager.registry.setAlias(reg, provider, acc.id, body.alias ?? undefined);
        }
        if (body.disabled !== undefined) acc.disabled = body.disabled;
        if (body.thresholdPct !== undefined) {
          if (body.thresholdPct === null) delete acc.thresholdPct;
          else acc.thresholdPct = body.thresholdPct;
        }
        if (body.weeklyThresholdPct !== undefined) {
          if (body.weeklyThresholdPct === null) delete acc.weeklyThresholdPct;
          else acc.weeklyThresholdPct = body.weeklyThresholdPct;
        }
        if (body.priorityTier !== undefined) {
          if (body.priorityTier === null) delete acc.priorityTier;
          else acc.priorityTier = body.priorityTier;
        }
        return acc;
      });
      events.emit('broadcast', { type: 'state_updated', ts: new Date().toISOString() });
      return c.json({ account: updated });
    } catch (err) {
      const res = handleError(err);
      return c.json(res.body, res.status);
    }
  });

  api.delete('/accounts/:provider/:id', async (c) => {
    try {
      const provider = ProviderSchema.parse(c.req.param('provider'));
      const id = c.req.param('id');
      const removed = await manager.removeAccounts(provider, [id]);
      events.emit('broadcast', { type: 'state_updated', ts: new Date().toISOString() });
      return c.json({ removed });
    } catch (err) {
      const res = handleError(err);
      return c.json(res.body, res.status);
    }
  });

  api.post('/codex/reset-credit', async (c) => {
    try {
      const body = z
        .object({
          accountId: z.string().min(1),
          creditId: z.string().min(1),
          redeemRequestId: z.uuid(),
          confirmed: z.literal(true),
        })
        .parse(await c.req.json());

      const result = await manager.redeemCodexResetCredit({
        query: body.accountId,
        creditId: body.creditId,
        redeemRequestId: body.redeemRequestId,
        confirmed: body.confirmed,
      });
      events.emit('broadcast', { type: 'state_updated', ts: new Date().toISOString() });
      return c.json(result);
    } catch (err) {
      if (err instanceof z.ZodError) {
        return c.json(
          {
            error: {
              code: 'confirmation_required',
              message: 'Codex reset credit requires confirmed=true and a valid UUID v4 redeemRequestId.',
            },
          },
          400,
        );
      }
      const res = handleError(err);
      return c.json(res.body, res.status);
    }
  });

  api.get('/presets', async (c) => {
    const reg = await manager.registry.load();
    return c.json({ presets: reg.presets });
  });

  api.post('/presets', async (c) => {
    try {
      const body = z
        .object({
          name: z.string().min(1),
          description: z.string().optional(),
          targets: z.record(z.string(), z.string()),
        })
        .parse(await c.req.json());

      const targets: Partial<Record<ProviderId, string>> = {};
      for (const [k, v] of Object.entries(body.targets)) {
        const pid = normalizeProviderId(k);
        if (pid && v.trim()) targets[pid] = v.trim();
      }

      await manager.registry.mutate((reg) => {
        manager.registry.upsertPreset(reg, {
          name: body.name.trim(),
          description: body.description?.trim() || undefined,
          targets,
        });
      });
      events.emit('broadcast', { type: 'state_updated', ts: new Date().toISOString() });
      const reg = await manager.registry.load();
      return c.json({ presets: reg.presets });
    } catch (err) {
      const res = handleError(err);
      return c.json(res.body, res.status);
    }
  });

  api.delete('/presets/:name', async (c) => {
    const name = c.req.param('name');
    const removed = await manager.registry.mutate((reg) => manager.registry.removePreset(reg, name));
    events.emit('broadcast', { type: 'state_updated', ts: new Date().toISOString() });
    return c.json({ removed });
  });

  api.post('/presets/:name/apply', async (c) => {
    try {
      const name = c.req.param('name');
      const body = z
        .object({ relaunch: z.boolean().optional() })
        .parse(await c.req.json().catch(() => ({})));
      const results = await manager.applyPreset(name, { relaunch: body.relaunch });
      events.emit('broadcast', { type: 'state_updated', ts: new Date().toISOString() });
      return c.json({ results });
    } catch (err) {
      const res = handleError(err);
      return c.json(res.body, res.status);
    }
  });

  api.get('/settings', async (c) => {
    const reg = await manager.registry.load();
    return c.json({ settings: reg.settings });
  });

  api.patch('/settings', async (c) => {
    try {
      const body = z
        .object({
          offlineMode: z.boolean().optional(),
          liveIntervalSeconds: z.number().int().min(5).max(3600).optional(),
          claudeHeaderProbe: z.boolean().optional(),
          claudeFableProbe: z.boolean().optional(),
          claudeShareHistory: z.boolean().optional(),
          agyShareHistory: z.boolean().optional(),
          autoswitch: z
            .object({
              threshold: z.number().min(50).max(99.9).optional(),
              weeklyThreshold: z.number().min(50).max(99.9).optional(),
              strategy: z
                .enum(['best', 'weekly-first', 'consume-first', 'priority-consume-first'])
                .optional(),
              cooldownSeconds: z.number().int().min(0).max(86400).optional(),
              hysteresisPct: z.number().min(0).max(50).optional(),
              pollIntervalSeconds: z.number().int().min(15).max(3600).optional(),
              model: z.string().nullable().optional(),
              includeApiKeyAccounts: z.boolean().optional(),
            })
            .optional(),
        })
        .parse(await c.req.json());

      const updated = await manager.registry.mutate((reg) => {
        if (body.offlineMode !== undefined) reg.settings.offlineMode = body.offlineMode;
        if (body.liveIntervalSeconds !== undefined) {
          reg.settings.liveIntervalSeconds = body.liveIntervalSeconds;
        }
        if (body.claudeHeaderProbe !== undefined) {
          reg.settings.claudeHeaderProbe = body.claudeHeaderProbe;
        }
        if (body.claudeFableProbe !== undefined) {
          reg.settings.claudeFableProbe = body.claudeFableProbe;
        }
        if (body.claudeShareHistory !== undefined) {
          reg.settings.claudeShareHistory = body.claudeShareHistory;
        }
        if (body.agyShareHistory !== undefined) {
          reg.settings.agyShareHistory = body.agyShareHistory;
        }
        if (body.autoswitch) {
          const a = reg.settings.autoswitch;
          if (body.autoswitch.threshold !== undefined) a.threshold = body.autoswitch.threshold;
          if (body.autoswitch.weeklyThreshold !== undefined) {
            a.weeklyThreshold = body.autoswitch.weeklyThreshold;
          }
          if (body.autoswitch.strategy !== undefined) a.strategy = body.autoswitch.strategy;
          if (body.autoswitch.cooldownSeconds !== undefined) {
            a.cooldownSeconds = body.autoswitch.cooldownSeconds;
          }
          if (body.autoswitch.hysteresisPct !== undefined) {
            a.hysteresisPct = body.autoswitch.hysteresisPct;
          }
          if (body.autoswitch.pollIntervalSeconds !== undefined) {
            a.pollIntervalSeconds = body.autoswitch.pollIntervalSeconds;
          }
          if (body.autoswitch.model !== undefined) {
            a.model = body.autoswitch.model?.trim() || undefined;
          }
          if (body.autoswitch.includeApiKeyAccounts !== undefined) {
            a.includeApiKeyAccounts = body.autoswitch.includeApiKeyAccounts;
          }
        }
        return reg.settings;
      });
      events.emit('broadcast', { type: 'state_updated', ts: new Date().toISOString() });
      return c.json({ settings: updated });
    } catch (err) {
      const res = handleError(err);
      return c.json(res.body, res.status);
    }
  });

  api.post('/autoswitch/toggle', async (c) => {
    const body = z.object({ running: z.boolean() }).parse(await c.req.json());
    runtime.toggleAutoSwitch(body.running);
    events.emit('broadcast', {
      type: 'autoswitch_status',
      running: runtime.autoSwitchRunning,
      ts: new Date().toISOString(),
    });
    return c.json({ running: runtime.autoSwitchRunning });
  });

  api.post('/autoswitch/tick', async (c) => {
    try {
      const body = z
        .object({
          provider: ProviderSchema.optional(),
          dryRun: z.boolean().optional(),
        })
        .parse(await c.req.json().catch(() => ({})));
      const tickEvents = await manager.runAutoSwitchTick(body);
      runtime.autoSwitchEvents.push(...tickEvents);
      if (runtime.autoSwitchEvents.length > 100) {
        runtime.autoSwitchEvents.splice(0, runtime.autoSwitchEvents.length - 100);
      }
      events.emit('broadcast', { type: 'autoswitch_tick', events: tickEvents });
      if (tickEvents.some((e) => e.event === 'switch')) {
        events.emit('broadcast', { type: 'state_updated', ts: new Date().toISOString() });
      }
      return c.json({ events: tickEvents });
    } catch (err) {
      const res = handleError(err);
      return c.json(res.body, res.status);
    }
  });

  api.post('/migrate', async (c) => {
    try {
      const body = z
        .object({
          source: z.enum(['cswap', 'codex-auth', 'agy-auth', 'all']),
          dryRun: z.boolean().default(true),
        })
        .parse(await c.req.json());
      const report = await manager.migrateFromLegacy(body.source, body.dryRun);
      if (!body.dryRun) {
        events.emit('broadcast', { type: 'state_updated', ts: new Date().toISOString() });
      }
      return c.json(report);
    } catch (err) {
      const res = handleError(err);
      return c.json(res.body, res.status);
    }
  });

  api.get('/doctor', async (c) => {
    const report = await manager.doctor();
    return c.json(report);
  });

  api.get('/events', (c) => {
    return streamSSE(c, async (stream) => {
      const onBroadcast = (payload: unknown) => {
        stream
          .writeSSE({
            event: 'message',
            data: JSON.stringify(payload),
          })
          .catch(() => {});
      };
      events.on('broadcast', onBroadcast);
      await stream.writeSSE({
        event: 'message',
        data: JSON.stringify({ type: 'connected', ts: new Date().toISOString() }),
      });
      try {
        while (!stream.aborted) {
          await stream.sleep(15_000);
          if (!stream.aborted) {
            await stream.writeSSE({
              event: 'ping',
              data: JSON.stringify({ ts: new Date().toISOString() }),
            });
          }
        }
      } finally {
        events.off('broadcast', onBroadcast);
      }
    });
  });

  return api;
}
