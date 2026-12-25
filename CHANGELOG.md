# Changelog

All notable changes to `accsw` are documented in this file.

The format follows Keep a Changelog conventions and semantic versioning.

## [1.2.3] — 2026-12-26

### Added

- **Per-account sessions use your normal configuration:** `accsw run claude` sessions now get the default profile's `CLAUDE.md`, rules, settings, keybindings, skills, agents, commands, output styles and plugins; `accsw run codex` sessions get the default `config.toml`, `hooks.json`, `AGENTS.md`, skills, rules and marketplace caches. Files made inside a session home are never replaced.
- **Claude project memory is shared between the session homes** at session start and end; losers of a conflict go to a trash folder and nothing is deleted when the sync record is damaged.
- **Reset grants name what they reset** (full, 5h, 7d or one model), read the way the installed Claude Code CLI reads them.

### Fixed

- **Isolated Claude logins stay in step with the vault:** the freshest of the vault, default profile and session login wins, so a refresh in one place no longer signs the others out.
- **Codex:** direct workspace sign-ins are preserved, a single profile can be reconnected safely, and session homes share the machine's sandbox setup.
- **Auto-switch:** owner priority and manual Global pins are honored, Business goes before Plus, expired resets are normalized, and a temporary Plus is chosen from verified account-scoped quotas.
- **Claude:** both default-profile state files follow the switched account, and a Team seat is checked again every 10 minutes.

### Changed

- The package metadata no longer holds a personal e-mail address.

## [1.2.2] — 2026-12-06

### Fixed & Added

- **Fail-closed Codex session read guard:** Non-`ENOENT` I/O errors (`EIO`, `EACCES`) and empty 0-byte `auth.json` files during isolated session launches now abort cleanly with OS error details without re-seeding or overwriting existing session credentials (even under `--prefer-session` or `--prefer-vault`).
- **In-coordinator vault validation & `tx-session.json` recovery safety:** Codex session-to-vault adoption now acquires locks in strict `L1 -> L2` order, re-verifies account/workspace identity and expected vault generation before writing, and protects concurrently updated vault credentials during both normal launch and `accsw repair --apply` (including legacy session journals).
- **Unified `quotaDecision` visibility across CLI, TUI & Web:** Added consistent readiness status (`ready` / `wait` / `unknown`), limiting scope/model, reset countdown (marking estimated or missing reset timestamps), source, and stale indicators to `accsw list`, `accsw status`, TUI, and the Web Account Table.

## [1.2.1] — 2026-12-06

### Fixed

- **macOS Keychain in-place update prompt/hang:** Existing Keychain items are now updated with `-U` without re-sending ACL flags (`-T`/`-A`), preserving existing least-privilege ACLs without triggering macOS GUI authorization prompts on account switches or headless CI runners.
- **Auto-switch scheduler rapid toggle race:** Prevented a rapid stop/start toggle during an active tick from releasing lock ownership out from under the newly restarted scheduler.

## [1.2.0] — 2026-12-06

### Added & Hardened

- **macOS Keychain write & wrap-key hardening:** Secrets are now written in place via `security -i` over stdin without exposing credentials in process arguments, without destructive pre-deletes, with least-privilege ACLs (never `-A`), and without rotating wrap keys when the Keychain is temporarily locked or unavailable — protecting existing vault data and Keychain items across macOS upgrades and interruptions.
- **OS-backed locking & global mutation coordination:** Replaced timer/directory-based mutual exclusion on internal locks with OS kernel locks (`LockFileEx` on Windows, `flock` on Linux/macOS) under a strict global coordinator — eliminating split-brain races when CLI commands, Web requests, and background switches overlap.
- **Durable recovery, rollback & vault migration:** Added `accsw doctor` and `accsw repair` (`--dry-run` / `--apply`) alongside versioned transaction journals, encrypted import/Desktop rollback images, and v2 per-account vault encryption — making interrupted switches, batch imports, presets, and session syncs safely inspectable and idempotently recoverable after crashes.
- **Isolated sessions with Codex token reconciliation & Claude strict isolation:** Added per-session locking and 3-way token reconciliation for `accsw run codex` (`--prefer-session` / `--prefer-vault`), plus `accsw run claude --isolate` — preserving newer refreshed session credentials without touching default `~/.codex/auth.json` or leaking `~/.claude` credentials across shared conversation history.
- **Race-safe quota polling, shared scheduler & unified readiness:** Fenced `UsageStore` polls with monotonic generation and credential invalidation guards, added an OS-locked cross-process auto-switch scheduler shared by CLI and Web UI, and exposed a unified `quotaDecision` summary across CLI JSON, Web API, and TUI so all surfaces agree on account readiness.

### Upgrade & Compatibility (from `1.1.0`)

- Run `accsw export accsw-backup.accsw-vault.enc` first, then run `accsw doctor` and `accsw repair --dry-run` (followed by `accsw repair --apply` to upgrade legacy v1 vault files or clear pending journals idempotently).
- Once migrated to v2 vault or encrypted Desktop snapshots (`snapshot.enc`), downgrading in place to `v1.1.0` is not supported; keep your pre-upgrade backup if you need to roll back.

## [1.2.0-rc.2] — 2026-12-06

### Fixed

- Aligned the macOS external-credential integration fixture with Keychain lookup precedence so the full test suite passes cleanly across Windows, Linux, and macOS CI runners.

## [1.2.0-rc.1] — 2026-12-06

### Added & Fixed

- Replaced internal file lock fallbacks with fail-closed OS kernel locking (`LockFileEx` / `flock`), preventing split-brain races when a process stalls or is suspended.
- Added a global mutation coordinator and ownership-checked transaction journals across switches, presets, imports, captures, and repairs to eliminate cross-process journal conflicts.
- Closed import rollback edge cases by tracking write attempts before saving, verifying both vault and registry on rollback, and isolating post-commit cleanup warnings from rollback.
- Preserved externally updated live credentials during preset compensation and recovery so unexpected token changes are flagged (`needs_recovery`) instead of overwritten.

## [1.1.0] — 2026-12-04

### Added

- Added native Windows DPAPI + Credential Manager protection, encrypted v2 per-account vault storage, and log/error secret redaction to harden local credential storage.
- Added isolated per-account session launching, `accsw doctor` / `accsw repair` recovery tooling, transaction journals, and localhost Web UI origin/CSRF protection for safer daily switching.
