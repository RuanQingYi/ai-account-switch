import crypto from 'node:crypto';
import type { Context, Next } from 'hono';

export function generateSessionToken(): string {
  return crypto.randomBytes(32).toString('hex');
}

export function isAllowedLocalHostHeader(hostHeader: string | undefined): boolean {
  if (!hostHeader) return false;
  const host = hostHeader.trim().toLowerCase();
  return /^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/.test(host);
}

export function isAllowedLocalOrigin(originHeader: string | undefined): boolean {
  if (!originHeader) return true;
  try {
    const u = new URL(originHeader);
    return (
      (u.protocol === 'http:' || u.protocol === 'https:') &&
      (u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '::1')
    );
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
      return decodeURIComponent(part.slice(eq + 1).trim());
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

export function createLocalSecurityMiddleware(sessionToken: string) {
  return async (c: Context, next: Next) => {
    if (!isAllowedLocalHostHeader(c.req.header('host'))) {
      return c.json(
        { error: { code: 'forbidden_host', message: 'Forbidden Host header' } },
        403,
      );
    }

    if (!isAllowedLocalOrigin(c.req.header('origin'))) {
      return c.json(
        { error: { code: 'forbidden_origin', message: 'Cross-origin request rejected' } },
        403,
      );
    }

    const headerToken = c.req.header('x-accsw-token')?.trim();
    const cookieToken = parseCookie(c.req.header('cookie'), 'accsw_session');
    const queryToken = c.req.query('token')?.trim();
    const supplied = headerToken || cookieToken || queryToken || '';

    if (!supplied || !timingSafeEquals(supplied, sessionToken)) {
      return c.json(
        { error: { code: 'unauthorized', message: 'Missing or invalid session token' } },
        401,
      );
    }

    await next();
  };
}
