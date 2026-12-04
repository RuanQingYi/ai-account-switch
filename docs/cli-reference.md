# AI Account Switch — CLI Reference (`accsw`)

## 1. Global Options & Output Contract

- Chạy `accsw` không có đối số trong TTY sẽ mở **Live TUI**; trong non-TTY (pipe/CI) sẽ chạy `accsw status`.
- Tên provider hợp lệ (case-insensitive):
  - Claude Code: `claude`, `cc`, `claude-code`
  - OpenAI Codex: `codex`, `cx`
  - Antigravity: `antigravity`, `agy`
- `--json`: Xuất chuẩn JSON envelope:

```json
{
  "schemaVersion": 1,
  "command": "<command-name>",
  "data": { ... }
}
```

### Exit Codes
| Code | Meaning |
| :--- | :--- |
| `0` | Success (`auto --once`: switched) |
| `1` | Runtime, I/O, OAuth, lock, or confirmation error |
| `2` | CLI usage error (`AccswError('usage')`) or `auto --once` no switch needed |
| `3` | `auto --once`: all accounts exhausted |

---

## 2. Core Account Commands

### `accsw status`
Hiển thị tài khoản đang hoạt động và quota 5H / Weekly cho cả 3 provider.
- `--offline`: Dùng cache cục bộ và Codex `rollout-*.jsonl`, không gọi API.
- `--refresh`: Ép làm mới dữ liệu quota từ API trước khi in.
- `--json`: Xuất JSON.

### `accsw list [provider]` (alias: `ls`)
Liệt kê danh sách tài khoản được quản lý, kèm badge plan / `seatTier` (`Standard`, `Premium`) và cột `INFO` (`Fable %`, `+n reset`, `relogin!` khi tài khoản bị `quarantined`, hoặc `err:*` khi fetch lỗi).
- `--all`: Hiển thị thêm các nhóm quota chi tiết (như Antigravity grouped models).
- `--active`: Chỉ hiện tài khoản đang active.
- `--offline`, `--skip-api`: Không gọi API ra ngoài.
- `--live`: Mở TUI trực tiếp ở tab provider chỉ định.
- `--json`: Xuất JSON.

### `accsw switch <provider> [query]`
Chuyển đổi tài khoản active cho provider.
- `[query]` chấp nhận email, alias, slot (`1`, `2`...), id prefix, hoặc `-` để quay lại tài khoản trước đó. Bỏ trống `query` để tự chọn theo `--strategy`.
- `--strategy <strategy>`: `best`, `next-available`, `weekly-first`, `consume-first`, `priority-consume-first`.
- `--target <target>` *(Antigravity)*: `all` (mặc định), `cli`, `desktop`.
- `--relaunch` *(Antigravity)*: Tự đóng và mở lại Antigravity Desktop sau khi hoán đổi profile.
- `--close-desktop` *(Antigravity)*: Chỉ đóng Antigravity Desktop, không mở lại.
- `--no-restart-daemon` *(Codex)*: Không restart Codex daemon nếu bản CLI chưa hỗ trợ `reload-auth`.
- `--force`: Bỏ qua bước lưu ngược live credential trước khi chuyển.
- `--json`: Xuất JSON.

### `accsw add <provider>`
Capture tài khoản hiện đang đăng nhập trong live store của CLI (với Codex, tự động phát hiện thêm các workspace Business trả phí đi kèm nếu có).
- `--alias <alias>`: Gán alias ngắn gọn.
- `--email <email>`: Ghi đè nhãn email hiển thị.
- `--gcp`, `--project <id>`, `--region <global|us|eu>` *(Antigravity)*: Đánh dấu tài khoản Google Cloud PayGo.
- `--target <all|cli|desktop>` *(Antigravity)*: Nguồn capture.
- `--json`: Xuất JSON.

### `accsw login <provider>`
Đăng nhập tài khoản mới và tự động lưu vào vault `accsw`. Với Codex, luôn ưu tiên dùng `accsw login codex` thay cho `codex login` trực tiếp: `accsw` chạy trong một `CODEX_HOME` tạm cô lập (`cli_auth_credentials_store="file"`), nạp vào vault và tự động khám phá các workspace Business đi kèm mà không làm `codex-cli` thu hồi token đang dùng ở `~/.codex/auth.json`.
- `--alias <alias>`: Gán alias sau khi đăng nhập.
- `--device-auth` *(Codex)*: Dùng luồng `codex login --device-auth`.
- `--gcp`, `--project <id>`, `--region <region>`, `--via-agy`, `--no-browser` *(Antigravity)*: Tùy chọn OAuth PKCE hoặc chạy `agy auth login` cô lập.
- `--json`: Xuất JSON.

### `accsw add-token <provider> [token]`
Đăng ký trực tiếp `claude` setup-token (`sk-ant-oat01-...`) hoặc API key (`sk-ant-api...`). Truyền `-` để đọc token từ `stdin`.
- `--email <email>`, `--alias <alias>`, `--json`.

### `accsw remove <provider> [queries...]` (alias: `rm`)
Xóa tài khoản khỏi `accsw` (không xóa lịch sử/cache bên ngoài).
- `--all`: Xóa toàn bộ tài khoản của provider.
- `--yes`: Bỏ qua xác nhận tương tác.
- `--json`: Xuất JSON.

---

## 3. Rotation, Auto-Switch, Sessions & Workspace

### `accsw rotate [provider]`
Tự động chọn và chuyển sang tài khoản khỏe nhất còn quota (`provider` có thể là `all`).
- `--strategy <best|weekly-first|consume-first|priority-consume-first>`
- `--force`, `--target <all|cli|desktop>`, `--relaunch`, `--json`.

### `accsw auto [provider]`
Chạy engine tự động chuyển tài khoản theo ngưỡng (`threshold` / `weeklyThreshold`).
- `--once`: Chạy đúng 1 chu kỳ kiểm tra và thoát theo exit code (`0` = switched, `2` = stayed, `3` = all-exhausted).
- `--dry-run`: Đánh giá mà không thực thi chuyển đổi.
- `--interval <seconds>`: Chu kỳ poll liên tục (mặc định `60`, tối thiểu `15`).
- `--json`: Xuất NDJSON event stream.

### `accsw run <provider> [account] [args...]`
Chạy CLI của provider trong thư mục cấu hình cô lập riêng cho tài khoản (tự động nhận diện `accsw map` theo thư mục hiện tại nếu bỏ qua `[account]`).
- `--no-share-history` *(Claude)*: Không liên kết lịch sử hội thoại mặc định.
- *(Antigravity)* Tự động liên kết cấu hình và lịch sử hội thoại (`brain`) vào thư mục phiên cô lập, đồng thời bật `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` để đọc đúng token file của phiên đó.

### `accsw map [provider] [account] [dir]` & `accsw unmap [dir]`
Gắn hoặc gỡ ánh xạ thư mục dự án -> tài khoản dùng cho `accsw run`. Chạy `accsw map` không đối số để liệt kê danh sách mapping.

### `accsw preset <action>`
- `accsw preset list`
- `accsw preset set <name> [--claude <q>] [--codex <q>] [--agy <q>] [--description <text>]`
- `accsw preset use <name> [--relaunch] [--json]`
- `accsw preset remove <name>`

### Account Tuning Commands
- `accsw alias set <provider> <query> <alias>` | `clear <provider> <query>` | `list`
- `accsw disable <provider> <query>` | `accsw enable <provider> <query>`
- `accsw threshold <provider> <query> [pct]` (50–99.9) | `--unset`
- `accsw priority <provider> <query> [tier]` (0–1000) | `--unset`

---

## 4. Provider-Specific Utilities (`codex` & `agy`)

### `accsw codex reset <query>`
Tiêu thụ 1 paid Codex Reset Credit trên ChatGPT backend (kèm UUID v4 `redeem_request_id` chống trùng lặp).
- `--credit-id <id>`: Chỉ định credit card cụ thể.
- `--confirm`: Xác nhận bắt buộc khi chạy non-interactive; nếu ở TTY sẽ yêu cầu gõ `REDEEM`.
- `--json`: Xuất JSON.

### `accsw codex app`
Khởi chạy Codex Desktop App với `CODEX_HOME` và `CODEX_CLI_PATH` trỏ tới `codex`.
- `--id <query>`: Chuyển tài khoản Codex trước khi mở App.
- `--codex-cli-path <path>`, `--app-path <path>`, `--dry-run`, `--json`.

### `accsw agy usage [query]`
Kiểm tra trực tiếp Cloud Code Assist grouped quotas (`Gemini Models`, `Claude and GPT models`, v.v.).
- `--all`: So sánh trên mọi tài khoản Antigravity đã lưu.
- `--json`: Xuất JSON.

---

## 5. Transfer, Migration, Maintenance & UI

- `accsw export <file> [--provider <p>] [--encrypted] [--passphrase <pw>] [--cpa]` (`<file>` = `-` để xuất ra stdout)
- `accsw import <file> [--provider <p>] [--passphrase <pw>] [--cpa] [--force]` (`<file>` = `-` để đọc từ stdin)
- `accsw migrate [--dry-run] [--json]` — Quét và nhập chỉ đọc tài khoản từ các kho lưu trữ cục bộ sẵn có.
- `accsw config [list|get <key>|set <key> <value>|unset <key>|path] [--json]`
- `accsw clean [--dry-run] [--json]`
- `accsw doctor [--json]`
- `accsw completion <pwsh|bash|zsh|fish>`
- `accsw tui` (alias: `watch`)
- `accsw ui [--port <port>] [--no-open] [--app]`

---

## 6. Key Environment Variables

| Variable | Effect |
| :--- | :--- |
| `ACCSW_HOME` | Ghi đè thư mục dữ liệu chính của `accsw` |
| `ACCSW_OS_SECURITY_MODE` | Backend bảo mật (`auto`, `memory`) |
| `ACCSW_VAULT_KEY_MODE` | Cách lưu vault master key |
| `CLAUDE_CONFIG_DIR`, `CLAUDE_SECURESTORAGE_CONFIG_DIR` | Thư mục cấu hình/credentials của Claude Code |
| `CODEX_HOME`, `CODEX_APP_PATH` | Thư mục Codex và đường dẫn tùy chọn Codex Desktop App |
| `AGY_AUTH_STORAGE`, `AGY_AUTH_AGY_TOKEN_FILE`, `AGY_DESKTOP_HOME` | Cấu hình lưu trữ & Desktop của Antigravity |
| `AGY_AUTH_CLIENT_ID`, `AGY_AUTH_CLIENT_SECRET` | Tùy chọn override OAuth client cho Antigravity |
