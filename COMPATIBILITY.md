# OS & Provider Compatibility Matrix

This document tracks the supported operating systems, OS credential backends, upstream provider integrations, recovery workflows, and known limitations for `accsw`.

## 1. Operating System & Security Backend Matrix

| OS / Arch | Master Key Wrapping | Live Credential Keyring | CI Verification | Support Status |
|---|---|---|---|---|
| **Windows 10/11 (x64)** | Windows DPAPI (`CryptProtectData` / `CryptUnprotectData` via `koffi`) | Windows Credential Manager (`CredReadW` / `CredWriteW` / `CredDeleteW`) | Unit + Integration + Native Windows DPAPI & CredMan tests (`tests/core/windows-native.test.ts`) | **Primary / Verified** |
| **macOS (Apple Silicon / Intel)** | Keychain (`security` generic password) | macOS Keychain | CI unit + integration + clean tarball smoke on `macos-latest` (Memory backend for CI; live Keychain requires interactive session) | **Supported (Experimental Native)** |
| **Linux (x64 / arm64)** | Secret Service (`secret-tool`) when D-Bus session is available; file fallback only if `ACCSW_VAULT_KEY_MODE=file` | Secret Service (`secret-tool`) or file store | CI unit + integration + clean tarball smoke on `ubuntu-latest` (headless runners lack D-Bus keyring) | **Supported (Headless requires file key mode)** |

> **Security note on `ACCSW_VAULT_KEY_MODE=file`:** Raw file key wrapping exists strictly for CI, sandboxes, and headless Linux environments without a keyring daemon. Desktop/workstation users should keep the default OS keyring/DPAPI backend.

---

## 2. Provider Capability Matrix

| Provider | Auth Methods | Capture & Switch Scope | Quota & Usage Probe | Isolated Session Launch (`accsw run`) | Known Limitations / Caveats |
|---|---|---|---|---|---|
| **Claude Code (`claude`)** | Claude OAuth (`claude.ai`), Setup Token, Anthropic API Key | Live `~/.claude/.credentials.json` + `~/.claude.json` (plus Keychain/CredMan if present) | Local/OAuth quota summary + optional header/Fable probe (`claudeHeaderProbe`, `claudeFableProbe`) | `CLAUDE_CONFIG_DIR` per-account hashed dir; history **isolated by default** on new installs (`claudeShareHistory: false`, toggleable) | Preserves shared `mcpOAuth` / `pluginSecrets` entries across switches; multi-account concurrent sessions require `accsw run claude <acc>`. |
| **OpenAI Codex (`codex`)** | ChatGPT OAuth (Personal, Plus, Business, Enterprise, Edu), API Key | `~/.codex/auth.json` + workspace metadata + optional `codext` daemon hot-reload | Codex usage window + workspace seat tier + confirmed reset-credit redemption (`--confirm`) | `CODEX_HOME` per-account hashed dir inheriting `config.toml` | Business-pinned access tokens require matching `chatgptAccountId`; stock `codex` CLI needs restart unless `codext` daemon socket is used. |
| **Antigravity (`antigravity` / `agy`)** | Consumer Google OAuth, GCP PayGo (`--gcp-project`) | CLI token keyring/file (`gemini/antigravity` + file mirror), `settings.json`, optional Desktop profile (`snapshot.enc`) | Multi-group quota (Gemini Models, Claude & GPT models) | Isolated `HOME`/`USERPROFILE` hashed dir (`AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`); history **isolated by default** on new installs (`agyShareHistory: false`, toggleable) | Desktop switching requires Antigravity Desktop to be stopped or `--relaunch` / `--close-desktop`; Desktop `target: desktop` defers cleanly (`switched: false`) if running without flags. |

---

## 3. Transaction Recovery & Vault Migration Workflow

`accsw` records non-secret transaction journals (`locks/tx-<provider>.json` and encrypted Desktop rollback blobs (`locks/before-desktop-*.enc`) around mutating operations:

1. **Inspect health (read-only):**
   ```bash
   accsw doctor
   accsw doctor --json
   ```
   Reports any interrupted transactions (`category: recovery`), preserved Desktop rollback blobs, and unmigrated v1 vault files or plaintext Desktop snapshots (`id: vault-migration`).
2. **Preview repairs (read-only default):**
   ```bash
   accsw repair --dry-run
   ```
   Shows exact planned actions without modifying any file.
3. **Apply safe migration & reconciliation:**
   ```bash
   accsw repair --apply
   ```
   - Upgrades legacy v1 vault files to **v2 per-account AAD encryption** (`accsw-vault:v2:<provider>:<accountId>`) with post-write readback verification before unlinking legacy files. Quarantines legacy filename collisions instead of guessing an owner.
   - Encrypts legacy plaintext Antigravity Desktop snapshots into `snapshot.enc` with per-file SHA-256 verification.
   - Reconciles pending `tx-*.json` journals safely against live client credentials without overwriting fresher upstream-refreshed tokens.
