# Changelog

All notable changes to `accsw` are documented in this file.

The format follows Keep a Changelog conventions and semantic versioning.

## [1.2.0-rc.2] — 2026-12-06

### Fixed

- **macOS External Credential Simulation in `T30` (`tests/providers/hardening-v4.test.ts`):** Synchronized external managed API key writes in `T30` with macOS Keychain storage (`Claude Code` service via `osSecurity`) alongside `~/.claude.json`, matching `readLiveClaudeCredentials` precedence on `darwin` so all 3 CI matrix runners (`ubuntu-latest`, `windows-latest`, `macos-latest`) pass the full 128-test verification suite.

## [1.2.0-rc.1] — 2026-12-06

### Release Candidate Highlights

This Release Candidate completes Final Hardening Reviews **V2 → V3 → V4** for core concurrency, OS-backed mutual exclusion, atomic import/preset transaction guarantees, and recovery diagnostics ahead of the `1.2.0` Stable release.

### Added / Changed (Final Hardening V4: A01–A03)

- **A02 — OS-Backed Kernel File Locking (`packages/core/src/os-lock.ts`):**
  - Replaced heartbeat/directory takeover for internal `accsw` locks with OS kernel mutual exclusion via `koffi`:
    - Windows: `CreateFileW`, `LockFileEx` (`LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY`), `UnlockFileEx`, `CloseHandle`, with Win32 `GetLastError()` checks.
    - Linux / macOS: non-blocking `flock(LOCK_EX | LOCK_NB)` / `flock(LOCK_UN)`.
  - Added `'lock_error'` to `AccswErrorCode` and enforced fail-closed behavior (`ACCSW_FORCE_LOCK_BACKEND_UNAVAILABLE=1` or missing kernel binding throws `AccswError('lock_error')` — never degrades to a no-op fallback).
  - Enforced monotonic `process.hrtime.bigint()` lock timeouts, canonical path resolution (`fs.realpathSync.native` + Windows case-insensitive queue keys), per-resource in-process FIFO queueing, and zero deletion of active lock files.
  - Added diagnostic-only `.meta.json` sidecar files (never consulted for exclusion or takeover) and safe legacy directory-lock upgrade checks (`owner.json` PID liveness verification).
  - Preserved `withDirectoryLock` strictly for interoperability with external Claude Code `proper-lockfile` paths (`.oauth_refresh.lock`, `<config_home>.lock`, `.claude.json.lock`), while migrating `locks/claude-switch.lock` to OS-backed `withFileLock`.
- **A01 — Atomic Import Rollback Coverage & Cleanup Boundary (`packages/providers/src/manager.ts`, `tx-journal.ts`):**
  - Eliminated import rollback blind spots by computing deterministic target account records & slot allocations up front and incrementing `attemptedCount` **before** calling `vault.saveSecret`.
  - Expanded post-commit verification (`verifyImportEntriesMatchPostCommit`) and rollback verification (`rollbackImportFromBeforeImage`) to validate both encrypted vault secrets and logical `registry.json` metadata.
  - Added terminal journal phase `committed_verified`, written and verified before entering cleanup, separating commit/rollback from post-commit cleanup so cleanup failures warn clearly and leave repair evidence without rolling back committed data.
  - Made `accsw repair` idempotently finalize `committed_verified` cleanup even if a crash occurred between unlinking the before-image and clearing `tx-import.json`.
- **A03 — Global Mutation Coordinator & Owned Journal Transitions (`packages/providers/src/coordinator.ts`, `tx-journal.ts`, `manager.ts`):**
  - Added `MutationCoordinator` (`locks/mutation-coordinator.lock`) with a strict `L1 -> L2 -> L3` lock hierarchy and `AsyncLocalStorage` same-chain re-entrancy across all mutating flows (`switchAccount`, `applyPreset`, `importBundle`, `captureCurrentAccount`, `addClaudeToken`, `importCodexAuthRaw`, `commitAntigravityAccount`, `removeAccounts`, `migrateFromLegacy`, `repair --apply`, `runAutoSwitchTick`, and `refreshProviderUsage` local state updates).
  - Replaced unchecked journal writes with atomic exclusive creation (`createTxJournalIfAbsent` via `wx` + `fsync`) and ownership-checked transitions (`updateTxJournalIfOwned`, `clearTxJournalIfOwned`).
  - Strengthened external credential protection before preset rollback/reconciliation compensation so external live credential updates are never overwritten (`needs_recovery`).
- **CI, Packaging & Test Suite Improvements:**
  - Added multi-process native locking tests `tests/core/os-lock.test.ts` (`T13`–`T21`) and import/coordinator/crash/multi-client integration tests `tests/providers/hardening-v4.test.ts` (`T01`–`T12`, `T22`–`T32`).
  - Included `CHANGELOG.md`, `COMPATIBILITY.md`, and `SECURITY.md` in the distributed package tarball and enabled automatic GitHub prerelease marking for `-rc` tags in `.github/workflows/release.yml`.

### Included Foundation from Hardening V2 & V3 (since `1.1.0`)

- Strict Codex identity resolution (`F01`), recovery tx-id ownership verification (`F02`), verified preset compensation (`F03`), encrypted import before-images (`F04`), strict Zod + size/versioned transaction journal validation (`F05`), unified provider identity assurance (`F06`).
- `accsw repair` CLI (`--dry-run` / `--apply`), vault v2 per-account AAD encryption, session history isolation defaults (`claudeShareHistory: false`, `agyShareHistory: false`), local server Host/Origin/CSRF/redaction hardening, and single-flight auto-switch scheduling.

### Upgrade & Migration from `1.1.0`

1. Back up your workspace first (or export an encrypted bundle):
   ```bash
   accsw export accsw-backup.accsw-vault.enc
   ```
2. Inspect state and any legacy v1 vault files, stale directory locks, or interrupted transactions:
   ```bash
   accsw doctor
   accsw repair --dry-run
   ```
3. Apply safe v1 → v2 vault migration and journal reconciliation (idempotent):
   ```bash
   accsw repair --apply
   ```
4. **Rollback / Downgrade Notes:**
   - Once upgraded to encrypted vault v2 files (`accsw-vault:v2:...`) or encrypted Antigravity Desktop snapshots (`snapshot.enc`), downgrading back to older releases that lack v2 vault/snapshot support is **not** compatible in place.
   - If you need to return to `v1.1.0` after upgrading data formats, restore your pre-upgrade `%APPDATA%\accsw` (or `~/.accsw`) backup or run `accsw repair` quarantine cleanup and re-authenticate affected accounts cleanly in the target version.

### Known Limitations (RC)

- **Native Live Provider E2E:** Full automated CI coverage (`npm test`, including OS lock multi-process tests `T13`–`T21` and crash/coordinator tests `T01`–`T12`, `T22`–`T32`) runs across Windows, Linux, and macOS sandboxes with fixture credentials; interactive live account switching E2E on macOS/Linux still requires maintainer sign-off prior to `1.2.0` Stable.
- **External Client Concurrency:** Official upstream tools (`claude`, `codex`, Antigravity Desktop) do not participate in `accsw`'s coordinator lock. `accsw` detects conflicting external credential changes before rollback compensation and fails closed (`needs_recovery`), rather than overwriting external changes.
- **Deferred Scope:** MCP server integration, additional AI CLI providers, native tray GUI, and extended recovery UI remain deferred beyond `1.2.0`.

## [1.1.0] — 2026-12-04

- Added Windows DPAPI + Credential Manager native bindings (`koffi`), per-provider session isolation, secret redaction, local Web UI security middleware hardening, `accsw doctor`, `accsw repair`, encrypted v2 vault format, and initial preset/import transaction journals.
