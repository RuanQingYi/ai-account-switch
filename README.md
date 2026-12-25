<div align="center">
  <img src="./assets/logo.svg" alt="AI Account Switch logo" width="88" height="88" />
  <h1>AI Account Switch (<code>accsw</code>)</h1>
  <p>
    <strong>One CLI, interactive TUI, and Mission Control Web UI to manage and switch accounts across Claude Code, OpenAI Codex, and Google Antigravity.</strong>
  </p>

  <p>
    <a href="https://nodejs.org/"><img src="https://img.shields.io/badge/node-%3E%3D22.0.0-339933?logo=node.js&logoColor=white" alt="Node >= 22" /></a>
    <a href="https://www.typescriptlang.org/"><img src="https://img.shields.io/badge/TypeScript-Monorepo-3178C6?logo=typescript&logoColor=white" alt="TypeScript Monorepo" /></a>
    <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-475569" alt="Platforms" />
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  </p>

  <p>
    <strong>English</strong> ·
    <a href="./README.vi.md">Tiếng Việt</a> ·
    <a href="#one-line-installation">Installation</a> ·
    <a href="#quick-start">Quick Start</a> ·
    <a href="./docs/cli-reference.md">CLI Reference</a> ·
    <a href="./docs/architecture.md">Architecture</a>
  </p>
</div>

<p align="center">
  <img src="./assets/dashboard-light.png" alt="AI Account Switch Mission Control Web UI (Light)" width="880" />
</p>

<p align="center">
  <i>Mission Control Web UI (v1.1.0) showing unified 5-hour &amp; weekly quotas, Team/Business seat tiers, multi-workspace labels, health radar alerts, and one-click switching across Claude Code, Codex, and Antigravity.</i>
</p>

---

## Why `accsw`?

Developers juggling multiple plans across **Claude Code**, **OpenAI Codex**, and **Google Antigravity** often have to track separate login stores, quota windows, workspaces, and lockfiles across different terminals and IDEs.

**AI Account Switch (`accsw`)** unifies all three workflows into a single cross-platform tool:

- **One command vocabulary** across every provider (`accsw status`, `accsw switch`, `accsw rotate`, `accsw auto`, `accsw preset`, `accsw ui`).
- **Three interfaces out of the box**: fast scriptable CLI (`--json`), zero-dependency terminal TUI (`accsw`), and localhost Web Dashboard (`accsw ui`) with Light/Dark/System themes.
- **Provider-native fidelity** — preserves every provider's exact lock protocol, hot-reload mechanism, keyring mirror, and profile isolation without breaking running sessions.
- **Read-only store import**: migrate accounts from existing local stores without modifying or deleting the original files.
- **Native Windows Win32 FFI (`koffi`)**: direct DPAPI encryption, Credential Manager access, and WinHTTP proxy detection without spawning external `powershell.exe` shells for secrets.
- **Encrypted at rest**: credentials stored in an AES-256-GCM vault wrapped by Windows DPAPI, macOS Keychain, or Linux Secret Service.

---

## One-Line Installation

> **Requirement:** Node.js `>= 22.0.0` (`npm` included).

### Quickest (prebuilt release)

```bash
npm install -g --allow-remote=all https://github.com/RuanQingYi/ai-account-switch/releases/download/v1.2.3/accsw-1.2.3.tgz
```

npm 12+ needs `--allow-remote`. Newer versions are on the [Releases page](https://github.com/RuanQingYi/ai-account-switch/releases). The package is not on the npm registry.

### From GitHub (Private Repo / Pre-Release Testing)

For machines with GitHub access (via Git Credential Manager, `gh auth login && gh auth setup-git`, or SSH key):

```powershell
# HTTPS (Windows / macOS / Linux; --allow-git & --allow-scripts required on npm 12+)
npm install -g --allow-git=all --allow-scripts=accsw,koffi git+https://github.com/RuanQingYi/ai-account-switch.git
```

```bash
# SSH (macOS / Linux / Git Bash / PowerShell with SSH key)
npm install -g --allow-git=all --allow-scripts=accsw,koffi git+ssh://git@github.com/RuanQingYi/ai-account-switch.git
```

Or install via the bootstrap scripts using authenticated `gh` CLI (auto-prefers prebuilt release `.tgz` when available, otherwise falls back to `npm install -g --allow-git=all git+...`):

```powershell
# Windows (PowerShell)
gh api repos/RuanQingYi/ai-account-switch/contents/scripts/install.ps1 --jq '.content' | % { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_)) } | iex
```

```bash
# macOS / Linux (sh)
gh api repos/RuanQingYi/ai-account-switch/contents/scripts/install.sh -H "Accept: application/vnd.github.raw" | sh
```

### Standalone Bootstrap (Once Repo Is Public)

```powershell
# Windows standalone bootstrap
irm https://raw.githubusercontent.com/RuanQingYi/ai-account-switch/main/scripts/install.ps1 | iex
```

```bash
# macOS / Linux standalone bootstrap
curl -fsSL https://raw.githubusercontent.com/RuanQingYi/ai-account-switch/main/scripts/install.sh | sh
```

Verify installation on your machine (read-only):

```console
$ accsw --version
1.1.0

$ accsw doctor
```

<details>
<summary>How cross-machine one-line install works without publishing source clutter</summary>

When `npm install -g git+...` clones this repository, `scripts/prepare.mjs` builds all workspaces (`@accsw/core`, `@accsw/providers`, `@accsw/server`, `@accsw/web`, `@accsw/cli`) into self-contained `packages/cli/dist/` and `packages/web/dist/` bundles and exposes the `accsw` binary globally. When installing from a prebuilt GitHub Release `.tgz` (generated by `npm pack` in CI), `scripts/prepare.mjs` skips compilation and installs the prebuilt bundles directly in seconds.

</details>

---

## Supported Providers

| Provider | CLI Aliases | Key Capabilities Unified in `accsw` |
| :--- | :--- | :--- |
| **Claude Code** | `claude`, `cc`, `claude-code` | Strict 3-lock `proper-lockfile` coordination; preserves `SHARED_CREDENTIAL_KEYS` (`mcpOAuth`, `pluginSecrets`, `trustedDeviceToken`); surgical `.claude.json` (`oauthAccount` / `primaryApiKey`) patching; serialized OAuth refresh consume gate; Team/Enterprise `Standard`/`Premium` seat tier detection; `429` exponential backoff floor (`60s`–`600s`, immune to `retry-after: 0`); setup-token & API key registration; isolated `CLAUDE_CONFIG_DIR` sessions (`accsw run`) with shared history junction support, whose login stays in step with the vault (newest `expiresAt` wins, since refresh tokens are single-use). |
| **OpenAI Codex** | `codex`, `cx` | JWT multi-workspace separation (`user_id::account_id`); Business `Standard`/`Premium` seat tier detection; automatic sibling paid workspace discovery on `login`/`add`; isolated temporary `CODEX_HOME` login (`accsw login codex`) preventing `codex-cli` from revoking active tokens; sibling token propagation, `workspace_mismatch` detection, and `401 token_revoked` quarantine with automatic recovery; `OPENAI_API_KEY` support; bidirectional CPA JSON import/export; offline `rollout-*.jsonl` fallback; daemon reload/restart coordination; Codex Desktop App launcher (`accsw codex app`); 2-step guarded Reset Credit redemption with UUID v4 idempotency. |
| **Antigravity** | `antigravity`, `agy` | Dual OS keyring (`gemini:antigravity`) + CLI/Desktop mirrors + drift check; per-account `installation_id` & `.updaterId`; GCP PayGo `settings.json` sync; Electron Desktop whitelist snapshot/restore & `--relaunch`; isolated `accsw run agy` sessions linking config/conversation brain with forced file token storage; PKCE OAuth with runtime binary SHA-256 discovery (`--via-agy` supported); Cloud Code Assist grouped quotas. |

---

## Quick Start

```console
# 1. Diagnose installed CLIs, live stores, keyring health, and proxy settings (read-only)
$ accsw doctor

# 2. Optional: preview and import accounts from existing local stores (read-only)
$ accsw migrate --dry-run
$ accsw migrate

# 3. Or sign in / capture accounts (use `accsw login codex` when adding extra Codex accounts)
$ accsw add claude --alias work-max
$ accsw login codex --alias corp-biz
$ accsw add antigravity --alias personal

# 4. Check unified status & quotas (add --offline to skip outbound API calls)
$ accsw status
$ accsw list --offline

# 5. Switch accounts — or toggle back to the previous account with "-"
$ accsw switch claude work-max
$ accsw switch claude -
$ accsw switch agy personal --relaunch

# 6. Launch interactive UI
$ accsw          # Terminal UI (TUI)
$ accsw ui       # Localhost Mission Control Web UI (127.0.0.1)
```

> **Multi-account Codex tip:** Prefer `accsw login codex` instead of running `codex login` directly when adding another account. `accsw login codex` runs in an isolated temporary `CODEX_HOME`, prevents `codex-cli` from revoking the currently active refresh token, and automatically discovers linked Business workspaces.

---

## Core Workflows

### Mission Control Web UI & Interactive TUI

- **`accsw ui`** (add `--app` for standalone window mode on Windows): opens a responsive React 19 dashboard served over `127.0.0.1` with live SSE updates, Health Radar alerts, multi-workspace labels & `Standard`/`Premium` seat badges, `quarantined` status tooltips, System/Light/Dark themes, Workspace Presets, Auto-Switch tuner, Migrate & Doctor panel, and guarded modals.
- **`accsw`** or **`accsw tui`**: opens an alternate-screen keyboard-driven terminal dashboard with zero runtime UI dependencies.

<p align="center">
  <img src="./assets/dashboard-dark.png" alt="AI Account Switch Mission Control Web UI (Dark)" width="880" />
</p>

<p align="center">
  <img src="./assets/dashboard-autoswitch.png" alt="AI Account Switch Auto-Switch Engine View" width="880" />
</p>

### Auto-Switch & Quota Rotation

```console
# Immediately rotate to the healthiest account with remaining quota
$ accsw rotate claude --strategy best

# Run one evaluation tick (exit 0 = switched, 2 = stayed, 3 = all exhausted)
$ accsw auto --once

# Run continuous background polling
$ accsw auto --interval 60
```

Supported strategies: `best` · `weekly-first` · `consume-first` · `priority-consume-first` (with configurable per-account thresholds, priority tiers, hysteresis %, cooldown windows, and `invalid_grant` quarantine).

### Multi-CLI Workspace Presets & Isolated Per-Project Sessions

```console
# Switch Claude, Codex, and Antigravity together for a workspace
$ accsw preset set work --claude work-max --codex corp-biz --agy personal
$ accsw preset use work --relaunch

# Pin a specific project directory to an account and run isolated from other terminals
$ accsw map claude work-max
$ accsw run claude
```

### Provider Utilities & Encrypted Portability

```console
# Codex Desktop App bound to the selected Codex CLI and home
$ accsw codex app --id corp-biz

# Redeem 1 paid Codex Reset Credit (requires interactive REDEEM prompt or --confirm)
$ accsw codex reset corp-biz

# Compare Antigravity Cloud Code Assist grouped model quotas
$ accsw agy usage --all

# Encrypted cross-machine vault backup & restore (AES-256-GCM + scrypt)
$ accsw export accounts.accsw-vault.enc --encrypted
$ accsw import accounts.accsw-vault.enc
```

---

## Security & Safeguards

| Layer | Mechanism |
| :--- | :--- |
| **Vault at Rest** | Secrets encrypted with **AES-256-GCM** (`accsw-vault:v1:`); master key sealed via **Windows DPAPI** (`crypt32.dll` via `koffi`), macOS Keychain, or Linux Secret Service. |
| **Localhost Web Server** | Bound strictly to `127.0.0.1`; single-use 32-byte session token exchanged into `HttpOnly; SameSite=Strict` cookie and stripped from the URL; `Host` & `Origin` middleware blocks DNS rebinding and CSRF. |
| **Paid Reset Credit Guard** | Consuming a Codex reset credit requires explicit 2-step confirmation (`REDEEM` / `--confirm` on CLI; confirmation checkbox in Web UI) plus a UUID v4 `redeem_request_id` idempotency key. |
| **API & Offline Discipline** | Per-provider usage cache TTLs, `429` exponential backoff preserving last-good snapshots, and full `--offline` / `--skip-api` support (Codex parses local `rollout-*.jsonl`). |
| **Zero Hardcoded Secrets** | Antigravity OAuth client credentials are resolved only at runtime via binary SHA-256 discovery or environment variables (`AGY_AUTH_CLIENT_ID` / `AGY_AUTH_CLIENT_SECRET`). |

---

## Architecture

```mermaid
flowchart LR
  CLI["@accsw/cli (accsw CLI & ANSI TUI)"] --> Manager["@accsw/providers (AccountSwitchManager)"]
  Server["@accsw/server (127.0.0.1 Hono + SSE)"] --> Manager
  Web["@accsw/web (React 19 + Tailwind v4 UI)"] <-->|REST + SSE| Server
  Manager --> Claude["ClaudeAdapter (3-lock, .credentials.json, .claude.json)"]
  Manager --> Codex["CodexAdapter (JWT workspaces, daemon sync, rollout)"]
  Manager --> Agy["AntigravityAdapter (keyring + mirrors, Desktop snapshot, PKCE)"]
  Manager --> Core["@accsw/core (AES-256-GCM Vault, koffi Win32, Registry, AutoSwitch)"]
```

See [docs/architecture.md](./docs/architecture.md) for full storage layout and protocol details, and [docs/cli-reference.md](./docs/cli-reference.md) for every command, flag, exit code, and environment variable.

---

## Development & Testing

```bash
git clone https://github.com/RuanQingYi/ai-account-switch.git
cd ai-account-switch
npm install
npm run build
npm run typecheck
npm test
```

> **Test Isolation Guarantee:** `tests/setup.ts` and `RealStoreWriteGuard` isolate every test inside temporary directories and block any accidental writes to real `~/.claude`, `~/.codex`, `~/.gemini`, or `%APPDATA%\Antigravity` stores.

---

## FAQ

<details>
<summary>Why does one-line installation use <code>npm</code> instead of <code>uv</code> or <code>pipx</code>?</summary>

`accsw` is built as a Node.js (`>= 22`) TypeScript monorepo using `koffi` for zero-shell Win32 DPAPI/CredMan/WinHTTP FFI and React 19 + Vite for the Mission Control UI. Using `npm install -g` (plus the bundled PowerShell / POSIX `sh` bootstrap scripts) keeps native FFI working cleanly across Windows, macOS, and Linux with no Python or compiler toolchain required.

</details>

<details>
<summary>Does <code>accsw migrate</code> modify or delete my existing account stores?</summary>

No. `accsw migrate` is strictly read-only on source directories. Run `accsw migrate --dry-run` first to preview every detected account before importing into `accsw`'s encrypted vault.

</details>

<details>
<summary>What happens when upstream CLIs (<code>claude</code>, <code>codex</code>, <code>agy</code>) update?</summary>

Run `accsw doctor` to inspect CLI versions, daemon hot-reload support, and live store alignment. If a future `agy` release updates its OAuth client binary hash, set `AGY_AUTH_CLIENT_ID` / `AGY_AUTH_CLIENT_SECRET` or sign in via `accsw login agy --via-agy`.

</details>

---

## License

Licensed under the [MIT License](./LICENSE).
