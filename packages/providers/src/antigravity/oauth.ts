import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { AccswError, type HttpTransport } from '@accsw/core';

const execFileAsync = promisify(execFile);

// SHA-256 fingerprints of public Antigravity OAuth client values (from fikrilal/agy-auth)
export const AGY_OAUTH_HASHES = {
  clientId: 'bf00c418024ba6bf606ccdc37120976e41bc429dd1d46ecf16a729aa532626ea',
  clientSecretV1: '1d2f041093fd95aa8995a038c711d50a7960da09a505381c09a745d6ad0ecc60',
  clientSecretV2: '23d89fc5fbce73ed5b9e0cf0ca786bd0eb1bcdff8f65d03dc022d299ad2234b6',
  gcpClientId: '69dee430c4e956f6b672b99a846566d6a86814999fc3b3b050697c0d65ea80c3',
  gcpClientSecret: 'a2ddedc84850a9c48b7e01d61700848083bf0e10fb8d6c99c496803e8b48ced0',
} as const;

export interface AgyOAuthHashTable {
  clientId: string;
  clientSecretV1: string;
  clientSecretV2: string;
  gcpClientId: string;
  gcpClientSecret: string;
}

export const AGY_AUTH_ENDPOINT = 'https://accounts.google.com/o/oauth2/auth';
export const AGY_TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token';
export const AGY_REDIRECT_URI = 'https://antigravity.google/oauth-callback';

export const AGY_DEFAULT_SCOPES = [
  'https://www.googleapis.com/auth/cloud-platform',
  'https://www.googleapis.com/auth/userinfo.email',
  'https://www.googleapis.com/auth/userinfo.profile',
  'https://www.googleapis.com/auth/cclog',
  'https://www.googleapis.com/auth/experimentsandconfigs',
  'https://www.googleapis.com/auth/aicode',
  'openid',
].join(' ');

export const AGY_GCP_SCOPES = [
  'https://www.googleapis.com/auth/cloud-platform',
  'https://www.googleapis.com/auth/userinfo.email',
  'https://www.googleapis.com/auth/userinfo.profile',
  'https://www.googleapis.com/auth/cclog',
  'https://www.googleapis.com/auth/experimentsandconfigs',
  'openid',
].join(' ');

export interface DiscoveredOAuthClients {
  consumer?: { clientId: string; clientSecret: string };
  gcp?: { clientId: string; clientSecret: string };
}

function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

export function discoverAgyOAuthClientsFromBuffer(
  buf: Buffer,
  hashes: AgyOAuthHashTable = AGY_OAUTH_HASHES,
): DiscoveredOAuthClients {
  const text = buf.toString('latin1');
  const idMatches = text.match(/[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com/g) ?? [];
  // Compiled Go binaries pack string constants back-to-back in .rodata without NUL terminators,
  // so a greedy `GOCSPX-[A-Za-z0-9_-]+` over-captures trailing bytes from the next string literal.
  // Match exact Google 35-char secrets (`GOCSPX-` + 28 chars) as well as full runs.
  const exactSecretMatches = text.match(/GOCSPX-[A-Za-z0-9_-]{28}/g) ?? [];
  const greedySecretMatches = text.match(/GOCSPX-[A-Za-z0-9_-]+/g) ?? [];
  const secretCandidates = new Set<string>([...exactSecretMatches, ...greedySecretMatches]);

  let consumerId: string | undefined;
  let consumerSecret: string | undefined;
  let gcpId: string | undefined;
  let gcpSecret: string | undefined;

  for (const id of new Set(idMatches)) {
    const h = sha256Hex(id);
    if (h === hashes.clientId) consumerId = id;
    else if (h === hashes.gcpClientId) gcpId = id;
  }

  for (const secret of secretCandidates) {
    const h = sha256Hex(secret);
    if (h === hashes.clientSecretV2 || h === hashes.clientSecretV1) {
      consumerSecret = secret;
    } else if (h === hashes.gcpClientSecret) {
      gcpSecret = secret;
    }
  }

  return {
    consumer: consumerId && consumerSecret ? { clientId: consumerId, clientSecret: consumerSecret } : undefined,
    gcp: gcpId && gcpSecret ? { clientId: gcpId, clientSecret: gcpSecret } : undefined,
  };
}

let cachedClients: DiscoveredOAuthClients | null = null;

export async function resolveAgyOAuthClient(
  authMethod: 'consumer' | 'gcp',
  agyBinaryOverride?: string,
): Promise<{ clientId: string; clientSecret: string }> {
  const envConsumerId = process.env.ACCSW_AGY_CLIENT_ID || process.env.AGY_AUTH_CLIENT_ID;
  const envConsumerSecret = process.env.ACCSW_AGY_CLIENT_SECRET || process.env.AGY_AUTH_CLIENT_SECRET;
  const envGcpId = process.env.ACCSW_AGY_GCP_CLIENT_ID || process.env.AGY_AUTH_GCP_CLIENT_ID;
  const envGcpSecret = process.env.ACCSW_AGY_GCP_CLIENT_SECRET || process.env.AGY_AUTH_GCP_CLIENT_SECRET;

  if (authMethod === 'consumer' && envConsumerId && envConsumerSecret) {
    return { clientId: envConsumerId, clientSecret: envConsumerSecret };
  }
  if (authMethod === 'gcp' && envGcpId && envGcpSecret) {
    return { clientId: envGcpId, clientSecret: envGcpSecret };
  }

  if (!cachedClients) {
    const agyPath = agyBinaryOverride || process.env.AGY_AUTH_AGY_PATH || (await findAgyBinary());
    if (agyPath) {
      const binBuf = await fsp.readFile(agyPath).catch(() => null);
      if (binBuf) {
        cachedClients = discoverAgyOAuthClientsFromBuffer(binBuf);
      }
    }
  }

  const found = authMethod === 'gcp' ? cachedClients?.gcp : cachedClients?.consumer;
  if (!found) {
    throw new AccswError(
      'oauth_error',
      `Could not discover Antigravity ${authMethod} OAuth client from agy binary`,
      {
        hint: 'Ensure `agy` is installed on PATH, set AGY_AUTH_AGY_PATH, or use `accsw login agy --via-agy`.',
      },
    );
  }
  return found;
}

export async function findAgyBinary(): Promise<string | null> {
  const cmd = process.platform === 'win32' ? 'where' : 'which';
  try {
    const { stdout } = await execFileAsync(cmd, ['agy'], { timeout: 3000 });
    const first = stdout
      .split(/\r?\n/)
      .map((s) => s.trim())
      .find(Boolean);
    return first ?? null;
  } catch {
    return null;
  }
}

export function createPkcePair(): { state: string; verifier: string; challenge: string } {
  const state = crypto.randomBytes(24).toString('base64url');
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  return { state, verifier, challenge };
}

export function buildAgyAuthUrl(opts: {
  clientId: string;
  state: string;
  challenge: string;
  authMethod: 'consumer' | 'gcp';
}): string {
  const params = new URLSearchParams({
    access_type: 'offline',
    client_id: opts.clientId,
    code_challenge: opts.challenge,
    code_challenge_method: 'S256',
    prompt: 'consent',
    redirect_uri: AGY_REDIRECT_URI,
    response_type: 'code',
    scope: opts.authMethod === 'gcp' ? AGY_GCP_SCOPES : AGY_DEFAULT_SCOPES,
    state: opts.state,
  });
  return `${AGY_AUTH_ENDPOINT}?${params.toString()}`;
}

export function normalizeAgyAuthCode(input: string, expectedState?: string): string {
  const trimmed = input.trim().replace(/^["']|["']$/g, '');
  if (!trimmed) throw new AccswError('usage', 'Authorization code is empty');

  if (trimmed.includes('code=') || trimmed.includes('state=') || trimmed.includes('error=')) {
    const query =
      trimmed.startsWith('http://') || trimmed.startsWith('https://')
        ? new URL(trimmed).searchParams
        : new URLSearchParams(trimmed);
    const err = query.get('error');
    if (err) {
      throw new AccswError('oauth_error', query.get('error_description') || err);
    }
    const state = query.get('state');
    if (state && expectedState && state !== expectedState) {
      throw new AccswError('oauth_error', 'Authorization state mismatch; restart login flow');
    }
    const code = query.get('code');
    if (!code) throw new AccswError('oauth_error', 'Callback URL missing code parameter');
    return code;
  }
  return trimmed;
}

export async function exchangeAgyAuthCode(opts: {
  code: string;
  verifier: string;
  authMethod: 'consumer' | 'gcp';
  http: HttpTransport;
  agyBinaryOverride?: string;
}): Promise<{
  access_token: string;
  refresh_token?: string;
  expires_in: number;
  token_type: string;
  id_token?: string;
}> {
  const { clientId, clientSecret } = await resolveAgyOAuthClient(
    opts.authMethod,
    opts.agyBinaryOverride,
  );
  const body = new URLSearchParams({
    client_id: clientId,
    client_secret: clientSecret,
    code: opts.code,
    code_verifier: opts.verifier,
    grant_type: 'authorization_code',
    redirect_uri: AGY_REDIRECT_URI,
  });

  const resp = await opts.http.request(AGY_TOKEN_ENDPOINT, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: body.toString(),
    timeoutMs: 20_000,
  });

  const data = JSON.parse(resp.body) as {
    access_token?: string;
    refresh_token?: string;
    expires_in?: number;
    token_type?: string;
    id_token?: string;
    error?: string;
    error_description?: string;
  };
  if (resp.status < 200 || resp.status >= 300 || !data.access_token) {
    throw new AccswError(
      'oauth_error',
      `OAuth token exchange failed (HTTP ${resp.status}): ${data.error_description || data.error || 'unknown'}`,
    );
  }
  return {
    access_token: data.access_token,
    refresh_token: data.refresh_token,
    expires_in: data.expires_in && data.expires_in > 0 ? data.expires_in : 3600,
    token_type: data.token_type || 'Bearer',
    id_token: data.id_token,
  };
}

export async function refreshAgyAccessToken(opts: {
  refreshToken: string;
  authMethod: 'consumer' | 'gcp';
  http: HttpTransport;
  agyBinaryOverride?: string;
}): Promise<{ accessToken: string; refreshToken: string; expiryIso: string }> {
  const { clientId, clientSecret } = await resolveAgyOAuthClient(
    opts.authMethod,
    opts.agyBinaryOverride,
  );
  const body = new URLSearchParams({
    client_id: clientId,
    client_secret: clientSecret,
    refresh_token: opts.refreshToken,
    grant_type: 'refresh_token',
  });

  const resp = await opts.http.request(AGY_TOKEN_ENDPOINT, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: body.toString(),
    timeoutMs: 15_000,
  });

  const data = JSON.parse(resp.body) as {
    access_token?: string;
    refresh_token?: string;
    expires_in?: number;
    error?: string;
    error_description?: string;
  };
  if (resp.status < 200 || resp.status >= 300 || !data.access_token) {
    throw new AccswError(
      'oauth_error',
      `Antigravity token refresh failed (HTTP ${resp.status}): ${data.error_description || data.error || 'unknown'}`,
    );
  }
  const expiresIn = data.expires_in && data.expires_in > 0 ? data.expires_in : 3600;
  return {
    accessToken: data.access_token,
    refreshToken: data.refresh_token || opts.refreshToken,
    expiryIso: new Date(Date.now() + expiresIn * 1000).toISOString(),
  };
}

export async function loginViaIsolatedAgy(agyBin?: string): Promise<string> {
  const exe = agyBin || (await findAgyBinary()) || 'agy';
  const tempHome = await fsp.mkdtemp(path.join(os.tmpdir(), 'accsw-agy-login-'));
  try {
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      HOME: tempHome,
      USERPROFILE: tempHome,
      AGY_AUTH_STORAGE: 'file',
      AGY_CLI_FORCE_FILE_TOKEN_STORAGE: '1',
    };
    delete env.DBUS_SESSION_BUS_ADDRESS;
    delete env.XDG_RUNTIME_DIR;
    delete env.AGY_AUTH_AGY_TOKEN_FILE;
    delete env.ANTIGRAVITY_GEMINI_DIR;
    delete env.ANTIGRAVITY_APP_DATA_DIR;

    const { spawn } = await import('node:child_process');
    await new Promise<void>((resolve, reject) => {
      const child = spawn(exe, ['auth', 'login'], { stdio: 'inherit', env });
      child.on('error', reject);
      child.on('close', (code) => {
        if (code === 0) resolve();
        else reject(new AccswError('oauth_error', `agy exited with status ${code}`));
      });
    });

    const tokenPath = path.join(tempHome, '.gemini', 'antigravity-cli', 'antigravity-oauth-token');
    const raw = await fsp.readFile(tokenPath, 'utf8').catch(() => null);
    if (!raw) {
      throw new AccswError('oauth_error', 'Isolated agy login did not write a credential file');
    }
    return raw;
  } finally {
    await fsp.rm(tempHome, { recursive: true, force: true }).catch(() => {});
  }
}
