# OS & Provider Compatibility Matrix

This document tracks the supported operating systems, OS credential backends, upstream provider integrations, recovery workflows, and known limitations for `accsw`.

## 1. Operating System & Security Backend Matrix

| OS / Arch | Master Key Wrapping | Live Credential Keyring | CI Verification | Support Status |
|---|---|---|---|---|
| **Windows 10/11 (x64)** | Windows DPAPI (`CryptProtectData` / `CryptUnprotectData` via `koffi`) | Windows Credential Manager (`CredReadW` / `CredWriteW` / `CredDeleteW`) | Unit + Integration + Native Windows DPAPI & CredMan tests (`tests/core/windows-native.test.ts`) | **Primary / Verified** |
| **macOS (Apple Silicon / Intel)** | Keychain (`security -i` stdin + `-U`, no `-A`, fail-closed wrap-key preservation) | macOS Keychain | Unit + integration + clean tarball smoke + native temporary-Keychain ACL/in-place tests (`tests/core/macos-keychain.test.ts`) on `macos-latest` | **Verified (Native Keychain CI)** |
| **Linux (x64 / arm64)** | Secret Service (`secret-tool`) when D-Bus session is available; file fallback only if `ACCSW_VAULT_KEY_MODE=file` | Secret Service (`secret-tool`) or file store | CI unit + integration + clean tarball smoke on `ubuntu-latest` (headless runners lack D-Bus keyring) | **Supported (Headless requires file key mode)** |

> **Security note on `ACCSW_VAULT_KEY_MODE=file`:** Raw file key wrapping exists strictly for CI, sandboxes, and headless Linux environments without a keyring daemon. Desktop/workstation users should keep the default OS keyring/DPAPI backend.

---

## 2. Provider Capability Matrix

| Provider | Auth Methods | Capture & Switch Scope | Quota & Usage Probe | Isolated Session Launch (`accsw run`) | Known Limitations / Caveats |
|---|---|---|---|---|---|
| **Claude Code (`claude`)** | Claude OAuth (`claude.ai`), Setup Token, Anthropic API Key | Live `~/.claude/.credentials.json` + `~/.claude.json` (plus Keychain/CredMan if present) | Local/OAuth quota summary + optional header/Fable probe (`claudeHeaderProbe`, `claudeFableProbe`) | `CLAUDE_CONFIG_DIR` per-account hashed dir (`--isolate` / `--strict-isolation` forces isolation even for the active account); history **isolated by default** (`claudeShareHistory: false`) | Preserves shared `mcpOAuth` / `pluginSecrets` entries across switches; multi-account concurrent sessions require `accsw run claude <acc>`. |
| **OpenAI Codex (`codex`)** | ChatGPT OAuth (Personal, Plus, Business, Enterprise, Edu), API Key | `~/.codex/auth.json` + workspace metadata + optional `codext` daemon hot-reload | Codex usage window + workspace seat tier + confirmed reset-credit redemption (`--confirm`) | `CODEX_HOME` per-account hashed dir inheriting `config.toml` + per-session lock (`session-manifest.json`, 3-way reconciliation via `--prefer-session` / `--prefer-vault`) | Business-pinned access tokens require matching `chatgptAccountId`; stock `codex` CLI needs restart unless `codext` daemon socket is used. |
| **Antigravity (`antigravity` / `agy`)** | Consumer Google OAuth, GCP PayGo (`--gcp-project`) | CLI token keyring/file (`gemini/antigravity` + file mirror), `settings.json`, optional Desktop profile (`snapshot.enc`) | Multi-group quota (Gemini Models, Claude & GPT models) | Isolated `HOME`/`USERPROFILE` hashed dir (`AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`); history **isolated by default** on new installs (`agyShareHistory: false`, toggleable) | Desktop switching requires Antigravity Desktop to be stopped or `--relaunch` / `--close-desktop`; Desktop `target: desktop` defers cleanly (`switched: false`) if running without flags. |

---

## 3. Transaction Recovery & Vault Migration Workflow

`accsw` records non-secret transaction journals (`locks/tx-<provider>.json`, `locks/tx-import.json`, `locks/tx-preset.json`, `locks/tx-session.json`) alongside encrypted import before-images (`locks/before-import-*.enc`) and Desktop rollback blobs (`locks/before-desktop-*.enc`) around mutating operations:

1. **Inspect health (read-only):**
   ```bash
   accsw doctor
   accsw doctor --json
   ```
   Reports any interrupted transactions (`category: recovery`, including `committed_verified` imports awaiting cleanup), preserved Desktop/import rollback blobs, and unmigrated v1 vault files or plaintext Desktop snapshots (`id: vault-migration`).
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
   - Reconciles pending `tx-*.json` journals (`switch`, `import`, `preset`, `session`) safely under strict `L1 -> L2` coordinator locking, verifying expected vault baseline hashes before completing or preserving interrupted session/live token adoptions cleanly (while fail-closing on non-`ENOENT` session I/O errors and 0-byte `auth.json` files).

---

## 4. Concurrency, OS-Backed Locking & Lock Hierarchy

- **OS Kernel File Locks (`withFileLock`):** Internal `accsw` locks (`locks/mutation-coordinator.lock`, `locks/autoswitch-scheduler.lock`, `locks/switch-*.lock`, `locks/session-codex-*.lock`, `locks/claude-switch.lock`, `registry.json.lock`, vault key, backup, usage cache, and auto-switch state locks) use OS-enforced kernel locks via `koffi`:
  - **Windows:** `CreateFileW` + non-blocking `LockFileEx` + `UnlockFileEx` + `CloseHandle` (error inspection via `GetLastError`).
  - **Linux / macOS:** non-blocking `flock(LOCK_EX | LOCK_NB)` / `flock(LOCK_UN)`.
  - **Fail-closed:** Lock acquisition refuses unsafe no-op fallbacks and raises `AccswError('lock_error')` if kernel bindings are unavailable. Deadlines use monotonic `process.hrtime.bigint()`.
  - **Legacy upgrade safety:** Existing pre-`1.2.0` directory locks at internal `.lock` paths are inspected for live PIDs (`owner.json`) and never taken over while an owner process is still alive.
- **Claude Interop Locks (`withDirectoryLock`):** Paths shared with upstream Claude Code `proper-lockfile` semantics (`.oauth_refresh.lock`, `<config_home>.lock`, `.claude.json.lock`) intentionally keep directory locking for external compatibility.
- **Global Mutation Coordinator (`L1 -> L2 -> L3`):** Mutating CLI, Web API, and auto-switch entry points acquire `locks/mutation-coordinator.lock` (L1) before provider locks (L2) and store locks (L3), preventing cross-process race conditions and journal ownership conflicts. Official external provider apps/CLIs do not participate in L1; external credential modifications are detected before compensation so newer live tokens are preserved in `needs_recovery`.
