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
  createLocalSecurityMiddleware,
  generateSessionToken,
  isAllowedLocalHostHeader,
  timingSafeEquals,
} from './security.js';

export interface CreateAppOptions {
  manager: AccountSwitchManager;
  sessionToken?: string;
  webDistDir?: string;
}

export interface StartedServer {
  port: number;
  url: string;
  authenticatedUrl: string;
  sessionToken: string;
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

export function createAccswApp(opts: CreateAppOptions): {
  app: Hono;
  sessionToken: string;
  events: EventEmitter;
  stopBackground(): void;
} {
  const sessionToken = opts.sessionToken ?? generateSessionToken();
  const events = new EventEmitter();
  const app = new Hono();

  let timer: NodeJS.Timeout | null = null;
  const autoSwitchEvents: AutoSwitchEvent[] = [];

  const runtime: ServerRuntimeState = {
    autoSwitchRunning: false,
    autoSwitchEvents,
    toggleAutoSwitch(running: boolean) {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
      runtime.autoSwitchRunning = running;
      if (running) {
        const runTick = async () => {
          try {
            const evs = await opts.manager.runAutoSwitchTick();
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
          }
        };
        void runTick();
        timer = setInterval(() => {
          void runTick();
        }, 60_000);
        timer.unref?.();
      }
    },
  };

  app.use('/api/v1/*', createLocalSecurityMiddleware(sessionToken));
  app.route('/api/v1', createApiRouter(opts.manager, events, runtime));

  // Root token exchange into HttpOnly SameSite=Strict cookie
  app.get('/', async (c, next) => {
    if (!isAllowedLocalHostHeader(c.req.header('host'))) {
      return c.text('Forbidden Host', 403);
    }
    const qToken = c.req.query('token')?.trim();
    if (qToken && timingSafeEquals(qToken, sessionToken)) {
      c.header(
        'Set-Cookie',
        `accsw_session=${encodeURIComponent(sessionToken)}; HttpOnly; SameSite=Strict; Path=/`,
      );
    }
    await next();
  });

  const webDir = opts.webDistDir ?? resolveDefaultWebDistDir();
  if (fs.existsSync(webDir)) {
    const resolvedWebDir = path.resolve(webDir);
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
      const reqPath = c.req.path === '/' ? '/index.html' : c.req.path;
      const safeRel = path.normalize(reqPath).replace(/^(\.\.[/\\])+/, '').replace(/^[/\\]+/, '');
      let filePath = path.resolve(resolvedWebDir, safeRel);
      if (!filePath.startsWith(resolvedWebDir) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        filePath = path.join(resolvedWebDir, 'index.html');
      }
      const ext = path.extname(filePath).toLowerCase();
      const body = await fs.promises.readFile(filePath).catch(() => null);
      if (!body) return c.text('Not found', 404);
      return c.body(body, 200, {
        'Content-Type': mimeTypes[ext] ?? 'application/octet-stream',
      });
    });
  } else {
    app.get('/', (c) => c.html('<!doctype html><html><body>accsw API server</body></html>'));
  }

  return {
    app,
    sessionToken,
    events,
    stopBackground() {
      runtime.toggleAutoSwitch(false);
    },
  };
}

export async function startLocalServer(
  opts: CreateAppOptions & { port?: number },
): Promise<StartedServer> {
  const { app, sessionToken, stopBackground } = createAccswApp(opts);

  return await new Promise<StartedServer>((resolve) => {
    const server = serve(
      {
        fetch: app.fetch,
        hostname: '127.0.0.1',
        port: opts.port ?? 0,
      },
      (info: AddressInfo) => {
        const port = info.port;
        const url = `http://127.0.0.1:${port}`;
        resolve({
          port,
          url,
          authenticatedUrl: `${url}/?token=${sessionToken}`,
          sessionToken,
          app,
          close: () =>
            new Promise<void>((resClose) => {
              stopBackground();
              server.close(() => resClose());
            }),
        });
      },
    );
  });
}

export { generateSessionToken, isAllowedLocalHostHeader, isAllowedLocalOrigin } from './security.js';
