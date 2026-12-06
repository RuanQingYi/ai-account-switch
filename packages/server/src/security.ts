import crypto from 'node:crypto';
import type { Context, Next } from 'hono';

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export const SPA_CSP =
  "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

export function generateSessionToken(): string {
  return crypto.randomBytes(32).toString('hex');
}

export function isAllowedLocalHostHeader(
  hostHeader: string | undefined,
  expectedPort?: number,
): boolean {
  if (!hostHeader) return false;
  const host = hostHeader.trim().toLowerCase();
  const match = /^(127\.0\.0\.1|localhost|\[::1\])(?::(\d+))?$/.exec(host);
  if (!match) return false;
  if (expectedPort !== undefined) {
    const port = match[2] ? Number.parseInt(match[2], 10) : 80;
    if (port !== expectedPort) return false;
  }
  return true;
}

export function isAllowedLocalOrigin(
  originHeader: string | undefined,
  expectedPort?: number,
): boolean {
  if (!originHeader) return true;
  try {
    const u = new URL(originHeader);
    if (u.protocol !== 'http:') return false;
    if (
      u.hostname !== '127.0.0.1' &&
      u.hostname !== 'localhost' &&
      u.hostname !== '::1' &&
      u.hostname !== '[::1]'
    ) {
      return false;
    }
    if (expectedPort !== undefined) {
      const port = u.port ? Number.parseInt(u.port, 10) : 80;
      if (port !== expectedPort) return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function parseCookie(cookieHeader: string | undefined, name: string): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim();
    if (k === name) {
      try {
        return decodeURIComponent(part.slice(eq + 1).trim());
      } catch {
        return null;
      }
    }
  }
  return null;
}

export function timingSafeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function applyCommonSecurityHeaders(c: Context, opts?: { isApi?: boolean; isHtml?: boolean }): void {
  c.header('X-Content-Type-Options', 'nosniff');
  c.header('X-Frame-Options', 'DENY');
  c.header('Referrer-Policy', 'no-referrer');
  if (opts?.isApi) {
    c.header('Cache-Control', 'no-store');
  }
  if (opts?.isHtml) {
    c.header('Content-Security-Policy', SPA_CSP);
  }
}

export function createLocalSecurityMiddleware(
  sessionToken: string,
  opts?: { getExpectedPort?: () => number | undefined },
) {
  return async (c: Context, next: Next) => {
    const expectedPort = opts?.getExpectedPort?.();
    applyCommonSecurityHeaders(c, { isApi: true });

    if (!isAllowedLocalHostHeader(c.req.header('host'), expectedPort)) {
      return c.json(
        { error: { code: 'forbidden_host', message: 'Forbidden Host header' } },
        403,
      );
    }

    const originHeader = c.req.header('origin');
    if (originHeader && !isAllowedLocalOrigin(originHeader, expectedPort)) {
      return c.json(
        { error: { code: 'forbidden_origin', message: 'Cross-origin request rejected' } },
        403,
      );
    }

    const headerToken = c.req.header('x-accsw-token')?.trim() || '';
    const cookieToken = parseCookie(c.req.header('cookie'), 'accsw_session') || '';
    const queryToken =
      c.req.path === '/api/v1/events' ? c.req.query('token')?.trim() || '' : '';

    const hasValidHeader = Boolean(headerToken) && timingSafeEquals(headerToken, sessionToken);
    const hasValidCookie = Boolean(cookieToken) && timingSafeEquals(cookieToken, sessionToken);
    const hasValidQuery = Boolean(queryToken) && timingSafeEquals(queryToken, sessionToken);

    if (!hasValidHeader && !hasValidCookie && !hasValidQuery) {
      return c.json(
        { error: { code: 'unauthorized', message: 'Missing or invalid session token' } },
        401,
      );
    }

    // Cookie-only mutating requests must carry a verified same-origin header to defend against CSRF
    if (MUTATING_METHODS.has(c.req.method.toUpperCase()) && !hasValidHeader) {
      if (!originHeader || !isAllowedLocalOrigin(originHeader, expectedPort)) {
        return c.json(
          { error: { code: 'forbidden_origin', message: 'Missing or invalid Origin for cookie-authenticated mutation' } },
          403,
        );
      }
    }

    await next();
  };
}
