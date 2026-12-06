import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AutoSwitchEvent } from '@accsw/core';
import type { AccountSwitchManager } from '@accsw/providers';
import { serve } from '@hono/node-server';
import { Hono } from 'hono';
import { type ServerRuntimeState, createApiRouter } from './routes.js';
import {
  SPA_CSP,
  applyCommonSecurityHeaders,
  createLocalSecurityMiddleware,
  generateSessionToken,
  isAllowedLocalHostHeader,
  timingSafeEquals,
} from './security.js';

const BOOTSTRAP_TTL_MS = 5 * 60 * 1000;

export interface CreateAppOptions {
  manager: AccountSwitchManager;
  sessionToken?: string;
  bootstrapToken?: string;
  webDistDir?: string;
  port?: number;
}

export interface StartedServer {
  port: number;
  url: string;
  authenticatedUrl: string;
  sessionToken: string;
  bootstrapToken: string;
  app: Hono;
  close(): Promise<void>;
}

export function resolveDefaultWebDistDir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, '../../web/dist'),
    path.resolve(here, '../../../packages/web/dist'),
    path.resolve(here, './web-dist'),
  ];
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'index.html'))) {
      return dir;
    }
  }
  return candidates[0]!;
}

function isContainedPath(realBase: string, candidate: string): boolean {
  const rel = path.relative(realBase, candidate);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

export function createAccswApp(opts: CreateAppOptions): {
  app: Hono;
  sessionToken: string;
  bootstrapToken: string;
  events: EventEmitter;
  setBoundPort(port: number): void;
  stopBackground(): Promise<void>;
} {
  const sessionToken = opts.sessionToken ?? generateSessionToken();
  const bootstrapToken = opts.bootstrapToken ?? generateSessionToken();
  const bootstrapExpiresAt = Date.now() + BOOTSTRAP_TTL_MS;
  let bootstrapConsumed = false;
  let boundPort: number | undefined = opts.port && opts.port > 0 ? opts.port : undefined;

  const events = new EventEmitter();
  const app = new Hono();

  let timer: NodeJS.Timeout | null = null;
  let generation = 0;
  let activeTick: Promise<void> | null = null;
  let pendingReschedule = false;
  const autoSwitchEvents: AutoSwitchEvent[] = [];

  const clearScheduledTimer = () => {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
  };

  const resolvePollIntervalMs = async (): Promise<number> => {
    try {
      const reg = await opts.manager.registry.load();
      const secs = reg.settings.autoswitch.pollIntervalSeconds;
      const clamped = Math.min(3600, Math.max(15, Math.round(secs || 60)));
      return clamped * 1000;
    } catch {
      return 60_000;
    }
  };

  const scheduleNext = (gen: number) => {
    void resolvePollIntervalMs().then((delayMs) => {
      if (gen !== generation || !runtime.autoSwitchRunning) return;
      clearScheduledTimer();
      timer = setTimeout(() => {
        timer = null;
        if (gen !== generation || !runtime.autoSwitchRunning) return;
        runSingleFlightTick(gen);
      }, delayMs);
      timer.unref?.();
    });
  };

  const runSingleFlightTick = (gen: number) => {
    if (gen !== generation || !runtime.autoSwitchRunning || activeTick) return;
    activeTick = (async () => {
      try {
        const evs = await opts.manager.runAutoSwitchTick();
        if (gen !== generation || !runtime.autoSwitchRunning) return;
        autoSwitchEvents.push(...evs);
        if (autoSwitchEvents.length > 100) {
          autoSwitchEvents.splice(0, autoSwitchEvents.length - 100);
        }
        events.emit('broadcast', { type: 'autoswitch_tick', events: evs });
        if (evs.some((e) => e.event === 'switch')) {
          events.emit('broadcast', { type: 'state_updated', ts: new Date().toISOString() });
        }
      } catch {
        // background tick never throws unhandled
      } finally {
        activeTick = null;
        if (!runtime.autoSwitchRunning) {
          pendingReschedule = false;
        } else if (pendingReschedule) {
          pendingReschedule = false;
          runSingleFlightTick(generation);
        } else if (gen === generation) {
          scheduleNext(gen);
        }
      }
    })();
  };

  const runtime: ServerRuntimeState = {
    autoSwitchRunning: false,
    autoSwitchEvents,
    toggleAutoSwitch(running: boolean) {
      generation += 1;
      clearScheduledTimer();
      runtime.autoSwitchRunning = running;
      if (running) {
        if (activeTick) {
          pendingReschedule = true;
        } else {
          pendingReschedule = false;
          runSingleFlightTick(generation);
        }
      } else {
        pendingReschedule = false;
      }
    },
  };

  // Global security headers for all responses
  app.use('*', async (c, next) => {
    applyCommonSecurityHeaders(c, { isApi: c.req.path.startsWith('/api/') });
    await next();
  });

  // Enforce 1 MB JSON payload size limit on local API routes before parsing
  app.use('/api/v1/*', async (c, next) => {
    const maxBytes = 1_048_576;
    const cl = Number(c.req.header('content-length') ?? '0');
    if (Number.isFinite(cl) && cl > maxBytes) {
      return c.json(
        { error: { code: 'payload_too_large', message: 'Request body exceeds 1 MB limit' } },
        413,
      );
    }
    const method = c.req.method.toUpperCase();
    if (method === 'POST' || method === 'PATCH' || method === 'PUT') {
      const buf = await c.req.raw.clone().arrayBuffer();
      if (buf.byteLength > maxBytes) {
        return c.json(
          { error: { code: 'payload_too_large', message: 'Request body exceeds 1 MB limit' } },
          413,
        );
      }
    }
    await next();
  });

  app.use(
    '/api/v1/*',
    createLocalSecurityMiddleware(sessionToken, {
      getExpectedPort: () => boundPort,
    }),
  );
  app.route('/api/v1', createApiRouter(opts.manager, events, runtime));

  // Single-use bootstrap token exchange -> HttpOnly SameSite=Strict cookie + clean 302 redirect to /
  app.get('/', async (c, next) => {
    if (!isAllowedLocalHostHeader(c.req.header('host'), boundPort)) {
      return c.text('Forbidden Host', 403);
    }
    const qToken = c.req.query('token')?.trim();
    if (qToken !== undefined && qToken.length > 0) {
      c.header('Cache-Control', 'no-store');
      if (
        !bootstrapConsumed &&
        Date.now() < bootstrapExpiresAt &&
        timingSafeEquals(qToken, bootstrapToken)
      ) {
        bootstrapConsumed = true;
        c.header(
          'Set-Cookie',
          `accsw_session=${encodeURIComponent(sessionToken)}; HttpOnly; SameSite=Strict; Path=/`,
        );
        return c.redirect('/', 302);
      }
      return c.text('Invalid, expired, or already used bootstrap token', 401);
    }
    await next();
  });

  const webDir = opts.webDistDir ?? resolveDefaultWebDistDir();
  if (fs.existsSync(webDir)) {
    const realWebDir = fs.realpathSync(webDir);
    const mimeTypes: Record<string, string> = {
      '.html': 'text/html; charset=utf-8',
      '.js': 'application/javascript; charset=utf-8',
      '.css': 'text/css; charset=utf-8',
      '.json': 'application/json; charset=utf-8',
      '.svg': 'image/svg+xml',
      '.png': 'image/png',
      '.ico': 'image/x-icon',
      '.woff2': 'font/woff2',
    };
    app.get('*', async (c) => {
      if (!isAllowedLocalHostHeader(c.req.header('host'), boundPort)) {
        return c.text('Forbidden Host', 403);
      }

      let decodedPath: string;
      try {
        decodedPath = decodeURIComponent(c.req.path);
      } catch {
        return c.text('Bad Request', 400);
      }
      if (decodedPath.includes('\0')) {
        return c.text('Bad Request', 400);
      }

      const relPath = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^[/\\]+/, '');
      const candidate = path.resolve(realWebDir, relPath);
      const indexFile = path.join(realWebDir, 'index.html');

      let fileToServe = indexFile;
      if (isContainedPath(realWebDir, candidate) && fs.existsSync(candidate)) {
        try {
          const realCandidate = fs.realpathSync(candidate);
          if (isContainedPath(realWebDir, realCandidate) && fs.statSync(realCandidate).isFile()) {
            fileToServe = realCandidate;
          }
        } catch {
          fileToServe = indexFile;
        }
      } else if (!isContainedPath(realWebDir, candidate)) {
        // Explicit path traversal attempt -> reject cleanly with 403
        return c.text('Forbidden', 403);
      }

      const ext = path.extname(fileToServe).toLowerCase();
      const body = await fs.promises.readFile(fileToServe).catch(() => null);
      if (!body) return c.text('Not found', 404);
      const headers: Record<string, string> = {
        'Content-Type': mimeTypes[ext] ?? 'application/octet-stream',
      };
      if (ext === '.html') {
        headers['Content-Security-Policy'] = SPA_CSP;
      }
      return c.body(body, 200, headers);
    });
  } else {
    app.get('/', (c) => {
      c.header('Content-Security-Policy', SPA_CSP);
      return c.html('<!doctype html><html><body>accsw API server</body></html>');
    });
  }

  return {
    app,
    sessionToken,
    bootstrapToken,
    events,
    setBoundPort(port: number) {
      boundPort = port;
    },
    async stopBackground() {
      runtime.toggleAutoSwitch(false);
      if (activeTick) {
        await activeTick.catch(() => {});
      }
    },
  };
}

export async function startLocalServer(
  opts: CreateAppOptions & { port?: number },
): Promise<StartedServer> {
  const { app, sessionToken, bootstrapToken, setBoundPort, stopBackground } = createAccswApp(opts);

  return await new Promise<StartedServer>((resolve) => {
    const server = serve(
      {
        fetch: app.fetch,
        hostname: '127.0.0.1',
        port: opts.port ?? 0,
      },
      (info: AddressInfo) => {
        const port = info.port;
        setBoundPort(port);
        const url = `http://127.0.0.1:${port}`;
        resolve({
          port,
          url,
          authenticatedUrl: `${url}/?token=${bootstrapToken}`,
          sessionToken,
          bootstrapToken,
          app,
          close: async () => {
            await stopBackground();
            await new Promise<void>((resClose) => {
              server.close(() => resClose());
            });
          },
        });
      },
    );
  });
}

export {
  generateSessionToken,
  isAllowedLocalHostHeader,
  isAllowedLocalOrigin,
  parseCookie,
} from './security.js';
