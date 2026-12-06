const REDACTION_RULES: ReadonlyArray<readonly [RegExp, string]> = [
  [/\bsk-ant-[A-Za-z0-9_-]{8,}/g, '[REDACTED]'],
  [/\bsk-[A-Za-z0-9_-]{16,}\b/g, '[REDACTED]'],
  [/\bya29\.[A-Za-z0-9._-]{10,}/g, '[REDACTED]'],
  [/\b1\/\/[A-Za-z0-9._-]{10,}/g, '[REDACTED]'],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED]'],
  [/(Bearer\s+)[A-Za-z0-9._~+/-]+=*/gi, '$1[REDACTED]'],
  [/([?&]token=)[^&\s"']+/gi, '$1[REDACTED]'],
  [/(accsw_session=)[^;\s"']+/gi, '$1[REDACTED]'],
];

/**
 * Redacts credentials, OAuth tokens, JWTs, cookies, and URL bootstrap tokens
 * before surfacing messages to CLI, Web API, or journal/diagnostic outputs.
 */
export function redactSecrets(input: string): string {
  let out = input;
  for (const [pattern, replacement] of REDACTION_RULES) {
    out = out.replace(pattern, replacement);
  }
  return out;
}
