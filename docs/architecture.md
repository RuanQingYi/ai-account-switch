# AI Account Switch — Architecture

## 1. Monorepo Package Layout

| Package | Role | Key Exports / Responsibilities |
| :--- | :--- | :--- |
| `@accsw/core` (`packages/core`) | Platform foundation | Paths, atomic writes + Windows `EPERM`/`EBUSY` retry, `RollingBackupStore`, lockfiles, `koffi` Win32 FFI (`DPAPI`, `CredMan`, `WinHTTP`), `EncryptedVault`, proxy-aware `HttpTransport`, Zod-validated `RegistryStore`, `UsageStore`, `AutoSwitchEngine`, `RealStoreWriteGuard` |
| `@accsw/providers` (`packages/providers`) | CLI adapters & orchestration | `ClaudeAdapter`, `CodexAdapter`, `AntigravityAdapter`, `AccountSwitchManager`, read-only legacy migrators (`cswap`, `codex-auth`, `agy-auth`), `runDoctor` |
| `@accsw/server` (`packages/server`) | Localhost API & SSE | Hono server bound strictly to `127.0.0.1`, per-session 32-byte token + `HttpOnly` cookie exchange, Host/Origin DNS-rebinding & CSRF middleware, REST `/api/v1/*`, `/api/v1/events` SSE |
| `@accsw/web` (`packages/web`) | Mission Control UI | React 19 + Vite 8 + Tailwind CSS v4 dashboard: topbar controls, health radar, active CLI summary cards, responsive `@container` account table, Workspace Presets, Auto-Switch tuner, Migrate & Doctor view, native `<dialog>` modals |
| `@accsw/cli` (`packages/cli`) | Executable entrypoint | `accsw` (`commander`) CLI, JSON envelope emitter (`schemaVersion: 1`), shell completions (`pwsh`, `bash`, `zsh`, `fish`), zero-dependency alternate-screen ANSI TUI |

---

## 2. Storage & Vault Layout (`getAccswHome()`)

Mặc định: `%APPDATA%\accsw` trên Windows, `$XDG_CONFIG_HOME/accsw` (hoặc `~/.config/accsw`) trên macOS/Linux. Có thể ghi đè bằng `ACCSW_HOME`.

```text
<ACCSW_HOME>/
├── registry.json             # schemaVersion: 1 (providers, accounts, presets, dirMappings, settings)
├── registry.json.lock        # Cross-process advisory lock
├── backups/                  # Deduplicated rolling backups (keep 5)
├── vault.key.dpapi           # 32-byte AES master key encrypted with OS security backend
├── vault/
│   ├── claude/<id>.enc       # AES-256-GCM ("accsw-vault:v1:")
│   ├── codex/<id>.enc
│   └── antigravity/<id>.enc
├── cache/usage.json          # Last-good usage snapshots + 429 backoff leases
├── autoswitch_state.json     # Last switch timestamps / hysteresis cooldown state
├── sessions/                 # Per-account isolated CLI config homes for `accsw run`
├── identities/<id>/          # Persistent Antigravity installation_id & .updaterId per account
└── desktop-snapshots/<id>/   # Antigravity Desktop Electron profile whitelist snapshots
```

### OS Security Abstraction (`packages/core/src/os-security/`)
- **Windows (`windows-koffi.ts`)**: Gọi trực tiếp `advapi32.dll` (`CredReadW`, `CredWriteW`, `CredDeleteW`, `CredEnumerateW`), `crypt32.dll` (`CryptProtectData` / `CryptUnprotectData`), và `winhttp.dll` (`WinHttpGetIEProxyConfigForCurrentUser`) thông qua `koffi`. Không phụ thuộc `powershell.exe` cho secret handling.
- **macOS / Linux (`posix.ts`)**: Giao tiếp với `security` (macOS Keychain) và `secret-tool` (Linux libsecret / Secret Service).
- **Tests (`memory.ts`)**: `MemoryOsSecurityBackend` lưu trong RAM để test nhanh, tách biệt hoàn toàn khỏi hệ điều hành.

---

## 3. Provider Switching & Anti-Drift Mechanics

### Claude Code
- **3-Lock Protocol (`claude/locks.ts`)**: Đồng bộ khóa trên `registry.json`, `.credentials.json`, và `.claude.json` với `proper-lockfile` (`stale: 10s`, retry jitter).
- **Surgical Patching (`claude/credentials.ts`)**: Khi ghi `.credentials.json`, giữ nguyên `SHARED_CREDENTIAL_KEYS` (`mcpOAuth`, `pluginSecrets`, `trustedDeviceToken`, `customApiKeyResponses`, v.v.) từ live store nếu target payload thiếu; trên `.claude.json` chỉ cập nhật `oauthAccount` / `primaryApiKey`, không phá hủy `numStartups`, lịch sử project, hoặc config khác.
- **Refresh Consume Gate (`claude/oauth.ts`)**: Gom các request refresh trùng id thành một giao dịch duy nhất; đánh dấu `quarantined: true` khi gặp `invalid_grant`.
- **Session Isolation (`claude/session.ts`)**: `accsw run claude` khởi chạy với `CLAUDE_CONFIG_DIR` riêng theo tài khoản, hỗ trợ Windows Junction chia sẻ `projects/` và mirror MCP.

### Codex / Codext
- **Identity Key (`codex/auth.ts`)**: Phân tách đa workspace cùng email bằng key `user_id::account_id` (hoặc `org::<org_id>::...` fallback) và hash rút gọn `cx_<sha256>`.
- **Daemon Coordination (`codex/daemon.ts`)**: Nếu phát hiện control socket `app-server-control.sock`, ưu tiên gọi `codext app-server daemon reload-auth` (hot-reload), tự fallback sang `restart` nếu được phép, hoặc báo `restart_required` cho bản `codex` upstream.
- **Desktop App (`launchCodexApp`)**: Tìm binary Codex Desktop và inject `CODEX_HOME` + `CODEX_CLI_PATH` trỏ tới `codext`/`codex`.

### Antigravity
- **Dual Mirror & Anti-Drift (`antigravity/storage.ts`)**: Ghi đồng bộ cả OS keyring (`gemini:antigravity`) và file token CLI/Desktop (`--target all|cli|desktop`). Kiểm tra SHA-256 fingerprint trong `doctor` để cảnh báo drift.
- **Identity & GCP PayGo (`antigravity/identity.ts`, `antigravity/storage.ts`)**: Khẳng định/gán `installation_id` và `.updaterId` riêng cho mỗi account; đồng bộ cấu hình GCP PayGo vào `settings.json` và `google_accounts.json`.
- **Desktop Snapshot & Guard (`antigravity/desktop.ts`)**: Kiểm tra tiến trình Antigravity đang chạy (`tasklist`/`ps`), đóng êm trước khi hoán đổi snapshot Electron theo whitelist và khởi động lại khi truyền `--relaunch`.

---

## 4. Usage Cache, Pace & Auto-Switch Engine

- **Per-provider TTL & 429 Backoff (`usage-store.ts`)**: Tôn trọng `Retry-After` / HTTP 429 exponential backoff và giữ lại `lastGoodUsage` với cờ `stale: true`. Tính toán weekly pace (`expectedPct`, `aheadOfPace`).
- **Auto-Switch Strategies (`auto-switch.ts`)**:
  - `best`: Điểm tổng hợp từ remaining quota + priority tier + weekly pace.
  - `weekly-first`: Ưu tiên tài khoản có weekly headroom cao nhất.
  - `consume-first`: Ưu tiên dùng cạn tài khoản sắp reset tuần sớm nhất trước khi chuyển.
  - `priority-consume-first`: Kết hợp `priorityTier` cao nhất trước, rồi mới xét `consume-first`.
  - Áp dụng chống lật tài khoản liên tục bằng `hysteresisPct`, `cooldownSeconds`, và `quarantined` skip.

---

## 5. Localhost Web Server & Security Middleware (`@accsw/server`)

1. Luôn bind `127.0.0.1` (chỉ loopback).
2. Khi mở `http://127.0.0.1:<port>/?token=<hex>`, server xác thực timing-safe token, cấp `Set-Cookie: accsw_session=<token>; HttpOnly; SameSite=Strict; Path=/`, và trả `302 Location: /` để xóa token khỏi thanh địa chỉ trình duyệt.
3. `hostAndOriginGuard` chặn mọi request có header `Host` khác `127.0.0.1:<port>`/`localhost:<port>` hoặc `Origin` từ domain lạ.
4. Giao diện web (`@accsw/web`) tuân thủ HTML native `<dialog>` với `showModal()`, responsive `@container` table, và `meta[name="color-scheme"]` theme toggle không flash (FOUC-free).
