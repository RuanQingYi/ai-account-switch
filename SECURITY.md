# Security Policy

## Trust Model

`accsw` is a local-only CLI and loopback web dashboard for managing AI CLI accounts on your machine:

- **No telemetry or third-party cloud sync:** Credentials stay on your machine.
- **Encrypted local vault:** Stored account secrets are encrypted with AES-256-GCM using a 256-bit master key protected by the OS security backend (Windows DPAPI, macOS Keychain, or Linux secret-tool) and per-account associated authenticated data (AAD).
- **Loopback web dashboard:** `accsw web` binds strictly to `127.0.0.1`, uses a single-use bootstrap token exchanged into an `HttpOnly; SameSite=Strict` session cookie, validates exact `Host` and `Origin` (including port), and requires verified same-origin headers for cookie-authenticated mutations.
- **Safe exports:** Prefer `accsw export --encrypted --passphrase ...` whenever transferring account bundles between machines.

## Supported Versions

Security fixes are applied to the latest `1.x` release on `main`.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report privately via **GitHub Security Advisories** ("Report a vulnerability" in the repository's **Security** tab), including:

1. Affected component (`@accsw/core`, `@accsw/providers`, `@accsw/server`, `@accsw/cli`, or `@accsw/web`).
2. Reproduction steps or a minimal proof of concept.
3. Expected impact and any suggested mitigation.

Never include real OAuth tokens, refresh tokens, session cookies, or vault files in your report.
