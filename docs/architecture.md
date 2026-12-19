# AI Account Switch — Architecture

## 1. Monorepo Package Layout

| Package | Role | Key Exports / Responsibilities |
| :--- | :--- | :--- |
| `@accsw/core` (`packages/core`) | Platform foundation | Paths, atomic writes + Windows `EPERM`/`EBUSY` retry, `RollingBackupStore`, lockfiles, `koffi` Win32 FFI (`DPAPI`, `CredMan`, `WinHTTP`), `EncryptedVault`, proxy-aware `HttpTransport`, Zod-validated `RegistryStore`, `UsageStore`, `AutoSwitchEngine`, `RealStoreWriteGuard` |
| `@accsw/providers` (`packages/providers`) | CLI adapters & orchestration | `ClaudeAdapter`, `CodexAdapter`, `AntigravityAdapter`, `AccountSwitchManager`, read-only local store migrators, `runDoctor` |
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
- **Refresh Consume Gate & Seat Tier (`claude/oauth.ts`)**: Gom các request refresh trùng id thành một giao dịch duy nhất; đánh dấu `quarantined: true` khi gặp `invalid_grant`; phân tách nhãn ghế `Standard` / `Premium` cho gói Team/Enterprise; giữ sàn `http-429` exponential backoff (`60s`–`600s`).
- **Session Isolation (`claude/session.ts`)**: `accsw run claude` khởi chạy với `CLAUDE_CONFIG_DIR` riêng theo tài khoản, hỗ trợ Windows Junction chia sẻ `projects/` và mirror MCP.
  - Refresh token của Claude chỉ dùng được một lần, nên bản login nào được làm mới sau cùng (`expiresAt` muộn nhất) mới là bản còn dùng được.
  - Login trong thư mục phiên vì thế được giữ khớp với vault:
    - khi mở phiên, bản phiên mới hơn được giữ lại và nạp vào vault thay vì bị chép đè;
    - khi phiên kết thúc, bản được làm mới trong lúc chạy cũng được nạp vào vault;
    - vòng poll hạn mức nhận bản phiên mới hơn trước khi tự làm mới, rồi đẩy token vừa xoay vào thư mục phiên; nếu bị từ chối với `invalid_grant`, nó đọc lại thư mục phiên dưới khóa và thử lại một lần trước khi cách ly tài khoản;
    - khi chuyển tài khoản, bản phiên mới hơn được dùng cho hồ sơ mặc định.
  - Chỉ nhận bản phiên khi nó ghi đúng `accountUuid` của tài khoản (trong login, hoặc trong `.claude.json` của thư mục phiên). Không bao giờ đẩy token vào thư mục phiên đang giữ tài khoản khác.
  - Mọi lần đọc rồi ghi thư mục phiên đều giữ khóa làm mới của Claude Code: `<dir>/.oauth_refresh.lock` và `<dir>.lock`.

### OpenAI Codex
- **Identity Key & Seat Tier (`codex/auth.ts`, `codex/api.ts`)**: Phân tách đa workspace cùng email bằng key `user_id::account_id` (hoặc `org::<org_id>::...` fallback) và hash rút gọn `cx_<sha256>`, đồng thời nhận diện ghế `Standard` / `Premium` cho workspace Business.
- **Multi-Workspace Discovery & Isolated Login (`codex/api.ts`, `manager.ts`, `program.ts`)**: `accsw login codex` chạy `codex login` trong `CODEX_HOME` tạm để tránh `codex-cli` thu hồi token đang active, sau đó nạp qua `importCodexAuthRaw` và tự động khám phá các workspace trả phí liên kết qua `/backend-api/accounts/check/v4-2023-04-27`. Tự động lan truyền token cho workspace anh em, phát hiện `workspace_mismatch`, đánh dấu `quarantined` (`token_revoked`) khi lỗi `401` và tự gỡ quarantine ngay khi xác thực lại thành công.
- **Daemon Coordination (`codex/daemon.ts`)**: Nếu phát hiện control socket `app-server-control.sock`, ưu tiên gửi yêu cầu `reload-auth` hot-reload, tự fallback sang `restart` nếu được phép, hoặc báo `restart_required` cho bản `codex` upstream.
- **Desktop App (`launchCodexApp`)**: Tìm binary Codex Desktop và inject `CODEX_HOME` + `CODEX_CLI_PATH` trỏ tới `codex`.

### Antigravity
- **Dual Mirror & Anti-Drift (`antigravity/storage.ts`)**: Ghi đồng bộ cả OS keyring (`gemini:antigravity`) và file token CLI/Desktop (`--target all|cli|desktop`). Kiểm tra SHA-256 fingerprint trong `doctor` và `getState` để cảnh báo drift.
- **Identity & GCP PayGo (`antigravity/identity.ts`, `antigravity/storage.ts`)**: Khẳng định/gán `installation_id` và `.updaterId` riêng cho mỗi account; đồng bộ cấu hình GCP PayGo vào `settings.json` và `google_accounts.json`.
- **Isolated Session Environment (`antigravity/index.ts`, `oauth.ts`)**: `accsw run agy` liên kết cấu hình + `brain` hội thoại theo phiên và thiết lập `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` (cùng xóa các biến ghi đè keyring/đường dẫn ngoài) để buộc `agy` dùng file token cô lập.
- **Desktop Snapshot & Guard (`antigravity/desktop.ts`)**: Kiểm tra tiến trình Antigravity đang chạy (`tasklist`/`ps`), đóng êm trước khi hoán đổi snapshot Electron theo whitelist và khởi động lại khi truyền `--relaunch`.

---

## 4. Usage Cache, Pace & Auto-Switch Engine

- **Per-provider TTL & 429 Backoff (`usage-store.ts`)**: Tôn trọng `Retry-After` kết hợp sàn exponential backoff `Math.max(expBackoffMs, retryAfterMs)` (`60s`–`600s` cho Claude, không bị `retry-after: 0` vô hiệu hóa) và giữ lại `lastGoodUsage` với cờ `stale: true`. Tính toán weekly pace (`expectedPct`, `aheadOfPace`).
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
