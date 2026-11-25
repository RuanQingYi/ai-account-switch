import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import type { OsSecurityBackend, SystemProxyConfig } from './os-security/index.js';
import { AccswError } from './types.js';

export interface HttpRequestOptions {
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string | Uint8Array;
  timeoutMs?: number;
  maxBytes?: number;
}

export interface HttpResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

export interface HttpTransport {
  request(url: string, opts?: HttpRequestOptions): Promise<HttpResponse>;
}

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_BYTES = 2 * 1024 * 1024;

function matchesNoProxy(hostname: string, noProxyList: string[]): boolean {
  const host = hostname.toLowerCase();
  for (const rawRule of noProxyList) {
    const rule = rawRule.trim().toLowerCase();
    if (!rule) continue;
    if (rule === '*') return true;
    const cleanRule = rule.startsWith('.') ? rule.slice(1) : rule;
    if (host === cleanRule || host.endsWith(`.${cleanRule}`)) return true;
  }
  return false;
}

function resolveEnvProxy(targetUrl: URL): SystemProxyConfig | null {
  const isHttps = targetUrl.protocol === 'https:';
  const proxyRaw = isHttps
    ? process.env.HTTPS_PROXY ||
      process.env.https_proxy ||
      process.env.ALL_PROXY ||
      process.env.all_proxy
    : process.env.HTTP_PROXY ||
      process.env.http_proxy ||
      process.env.ALL_PROXY ||
      process.env.all_proxy;

  const noProxyEnv = process.env.NO_PROXY || process.env.no_proxy || '';
  const noProxy = noProxyEnv
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  if (!proxyRaw?.trim()) return null;
  return { proxyUrl: proxyRaw.trim(), noProxy };
}

export class ProxyAwareHttpClient implements HttpTransport {
  private systemProxyCache: SystemProxyConfig | null | undefined = undefined;

  constructor(private readonly osSecurity?: OsSecurityBackend) {}

  private async resolveProxyFor(targetUrl: URL): Promise<string | null> {
    const envProxy = resolveEnvProxy(targetUrl);
    if (envProxy?.proxyUrl) {
      if (envProxy.noProxy && matchesNoProxy(targetUrl.hostname, envProxy.noProxy)) {
        return null;
      }
      return envProxy.proxyUrl;
    }

    const noProxyEnv = (process.env.NO_PROXY || process.env.no_proxy || '').trim();
    if (noProxyEnv === '*') return null;

    if (this.systemProxyCache === undefined && this.osSecurity) {
      this.systemProxyCache = await this.osSecurity
        .getSystemProxy(targetUrl.toString())
        .catch(() => null);
    }
    const sys = this.systemProxyCache;
    if (!sys?.proxyUrl) return null;
    const bypass = noProxyEnv
      ? noProxyEnv.split(',').map((s) => s.trim()).filter(Boolean)
      : sys.noProxy ?? [];
    if (matchesNoProxy(targetUrl.hostname, bypass)) return null;
    return sys.proxyUrl;
  }

  public async request(urlStr: string, opts: HttpRequestOptions = {}): Promise<HttpResponse> {
    const url = new URL(urlStr);
    const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const maxBytes = opts.maxBytes ?? DEFAULT_MAX_BYTES;
    const method = opts.method ?? 'GET';
    const headers = { ...(opts.headers ?? {}) };
    const bodyBuf =
      opts.body === undefined
        ? undefined
        : typeof opts.body === 'string'
          ? Buffer.from(opts.body, 'utf8')
          : Buffer.from(opts.body);

    if (bodyBuf && !Object.keys(headers).some((k) => k.toLowerCase() === 'content-length')) {
      headers['Content-Length'] = String(bodyBuf.length);
    }

    const proxyStr = await this.resolveProxyFor(url);
    if (!proxyStr) {
      return this.requestDirect(url, method, headers, bodyBuf, timeoutMs, maxBytes);
    }

    const proxyUrl = new URL(proxyStr);
    if (proxyUrl.protocol === 'http:' || proxyUrl.protocol === 'https:') {
      if (url.protocol === 'https:') {
        return this.requestViaHttpConnect(url, proxyUrl, method, headers, bodyBuf, timeoutMs, maxBytes);
      }
      return this.requestViaHttpForward(url, proxyUrl, method, headers, bodyBuf, timeoutMs, maxBytes);
    }

    // Fallback to direct if an unsupported proxy scheme is configured
    return this.requestDirect(url, method, headers, bodyBuf, timeoutMs, maxBytes);
  }

  private requestDirect(
    url: URL,
    method: string,
    headers: Record<string, string>,
    body: Buffer | undefined,
    timeoutMs: number,
    maxBytes: number,
  ): Promise<HttpResponse> {
    const mod = url.protocol === 'https:' ? https : http;
    return new Promise((resolve, reject) => {
      const req = mod.request(
        url,
        { method, headers, timeout: timeoutMs },
        (res) => collectResponse(res, maxBytes, resolve, reject),
      );
      req.on('timeout', () => {
        req.destroy(new AccswError('quota_error', `HTTP timeout after ${timeoutMs}ms`));
      });
      req.on('error', reject);
      if (body) req.write(body);
      req.end();
    });
  }

  private requestViaHttpForward(
    targetUrl: URL,
    proxyUrl: URL,
    method: string,
    headers: Record<string, string>,
    body: Buffer | undefined,
    timeoutMs: number,
    maxBytes: number,
  ): Promise<HttpResponse> {
    const mod = proxyUrl.protocol === 'https:' ? https : http;
    const port = proxyUrl.port ? Number(proxyUrl.port) : proxyUrl.protocol === 'https:' ? 443 : 80;
    const reqHeaders: Record<string, string> = {
      ...headers,
      Host: targetUrl.host,
    };
    if (proxyUrl.username || proxyUrl.password) {
      const auth = Buffer.from(
        `${decodeURIComponent(proxyUrl.username)}:${decodeURIComponent(proxyUrl.password)}`,
      ).toString('base64');
      reqHeaders['Proxy-Authorization'] = `Basic ${auth}`;
    }

    return new Promise((resolve, reject) => {
      const req = mod.request(
        {
          hostname: proxyUrl.hostname,
          port,
          method,
          path: targetUrl.toString(),
          headers: reqHeaders,
          timeout: timeoutMs,
        },
        (res) => collectResponse(res, maxBytes, resolve, reject),
      );
      req.on('timeout', () => req.destroy(new Error(`Proxy timeout after ${timeoutMs}ms`)));
      req.on('error', reject);
      if (body) req.write(body);
      req.end();
    });
  }

  private requestViaHttpConnect(
    targetUrl: URL,
    proxyUrl: URL,
    method: string,
    headers: Record<string, string>,
    body: Buffer | undefined,
    timeoutMs: number,
    maxBytes: number,
  ): Promise<HttpResponse> {
    const proxyPort = proxyUrl.port
      ? Number(proxyUrl.port)
      : proxyUrl.protocol === 'https:'
        ? 443
        : 80;
    const targetPort = targetUrl.port ? Number(targetUrl.port) : 443;
    const connectHeaders: Record<string, string> = {
      Host: `${targetUrl.hostname}:${targetPort}`,
    };
    if (proxyUrl.username || proxyUrl.password) {
      const auth = Buffer.from(
        `${decodeURIComponent(proxyUrl.username)}:${decodeURIComponent(proxyUrl.password)}`,
      ).toString('base64');
      connectHeaders['Proxy-Authorization'] = `Basic ${auth}`;
    }

    return new Promise((resolve, reject) => {
      const connectMod = proxyUrl.protocol === 'https:' ? https : http;
      const connectReq = connectMod.request({
        hostname: proxyUrl.hostname,
        port: proxyPort,
        method: 'CONNECT',
        path: `${targetUrl.hostname}:${targetPort}`,
        headers: connectHeaders,
        timeout: timeoutMs,
      });

      connectReq.on('connect', (res, socket) => {
        if (res.statusCode !== 200) {
          socket.destroy();
          reject(new Error(`Proxy CONNECT failed with HTTP ${res.statusCode}`));
          return;
        }
        const tlsSocket = tls.connect({
          socket,
          servername: targetUrl.hostname,
        });
        const req = https.request(
          targetUrl,
          {
            method,
            headers,
            timeout: timeoutMs,
            createConnection: () => tlsSocket as unknown as net.Socket,
          },
          (httpsRes) => collectResponse(httpsRes, maxBytes, resolve, reject),
        );
        req.on('timeout', () => req.destroy(new Error(`HTTPS request timeout after ${timeoutMs}ms`)));
        req.on('error', reject);
        if (body) req.write(body);
        req.end();
      });

      connectReq.on('timeout', () => {
        connectReq.destroy(new Error(`Proxy CONNECT timeout after ${timeoutMs}ms`));
      });
      connectReq.on('error', reject);
      connectReq.end();
    });
  }
}

function collectResponse(
  res: http.IncomingMessage,
  maxBytes: number,
  resolve: (val: HttpResponse) => void,
  reject: (err: unknown) => void,
): void {
  const chunks: Buffer[] = [];
  let total = 0;

  res.on('data', (chunk: Buffer) => {
    total += chunk.length;
    if (total > maxBytes) {
      res.destroy(new Error(`Response exceeded max size of ${maxBytes} bytes`));
      return;
    }
    chunks.push(chunk);
  });

  res.on('end', () => {
    const normalizedHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(res.headers)) {
      if (typeof v === 'string') normalizedHeaders[k.toLowerCase()] = v;
      else if (Array.isArray(v)) normalizedHeaders[k.toLowerCase()] = v.join(', ');
    }
    resolve({
      status: res.statusCode ?? 0,
      headers: normalizedHeaders,
      body: Buffer.concat(chunks).toString('utf8'),
    });
  });

  res.on('error', reject);
}
