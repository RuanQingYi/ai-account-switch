import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  WindowsKoffiBackend,
  redactSecrets,
} from '../../packages/core/src/index.js';

describe('Windows native OS security (OS-01) & secret redaction (R10)', () => {
  it('R10: redacts API keys, OAuth tokens, JWTs, Bearer headers, query tokens, and session cookies', () => {
    const sample = [
      'anthropic=sk-ant-api03-ABCDEF1234567890',
      'openai=sk-proj-1234567890abcdef1234',
      'google=ya29.a0AfB_byC1234567890',
      'refresh=1//04abcdefg1234567890',
      'jwt=eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.signatureHere123',
      'Authorization: Bearer super_secret_token_val==',
      'url=http://127.0.0.1:47821/?token=boot123456',
      'Cookie: accsw_session=sess999888; theme=dark',
    ].join(' | ');

    const cleaned = redactSecrets(sample);
    expect(cleaned).not.toContain('sk-ant-api03-ABCDEF1234567890');
    expect(cleaned).not.toContain('sk-proj-1234567890abcdef1234');
    expect(cleaned).not.toContain('ya29.a0AfB_byC1234567890');
    expect(cleaned).not.toContain('1//04abcdefg1234567890');
    expect(cleaned).not.toContain('eyJhbGciOiJSUzI1NiJ9');
    expect(cleaned).not.toContain('super_secret_token_val==');
    expect(cleaned).not.toContain('boot123456');
    expect(cleaned).not.toContain('sess999888');
    expect(cleaned).toContain('[REDACTED]');
    expect(cleaned).toContain('theme=dark');
  });

  describe.runIf(process.platform === 'win32')('Native Windows DPAPI & Credential Manager', () => {
    it('roundtrips Windows DPAPI protect/unprotect and rejects tampering', async () => {
      const backend = new WindowsKoffiBackend();
      expect(backend.kind).toBe('windows-dpapi');

      const secret = Buffer.from(`dpapi-selftest-${crypto.randomUUID()}`, 'utf8');
      const protectedBlob = await backend.protectData(secret);
      expect(protectedBlob.equals(secret)).toBe(false);

      const unprotected = await backend.unprotectData(protectedBlob);
      expect(Buffer.from(unprotected).toString('utf8')).toBe(secret.toString('utf8'));

      const tampered = Buffer.from(protectedBlob);
      tampered[tampered.length - 1] ^= 0xff;
      await expect(backend.unprotectData(tampered)).rejects.toThrow();
    });

    it('roundtrips Windows Credential Manager write/read/delete on an isolated test target', async () => {
      const backend = new WindowsKoffiBackend();
      const service = `accsw-selftest-${crypto.randomUUID()}`;
      const account = 'test-user';
      const secret = `credman-${crypto.randomUUID()}`;

      try {
        await backend.writeCredential(service, account, secret);
        const readBack = await backend.readCredential(service, account);
        expect(readBack).toBe(secret);
      } finally {
        await backend.deleteCredential(service, account);
      }

      const afterDelete = await backend.readCredential(service, account);
      expect(afterDelete).toBeNull();
    });
  });
});
