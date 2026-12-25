<div align="center">
  <img src="./assets/logo.svg" alt="AI Account Switch logo" width="88" height="88" />
  <h1>AI Account Switch (<code>accsw</code>)</h1>
  <p>
    <strong>Một công cụ CLI, TUI và Web UI hợp nhất để quản lý và chuyển đổi tài khoản cho Claude Code, OpenAI Codex và Google Antigravity.</strong>
  </p>

  <p>
    <a href="https://nodejs.org/"><img src="https://img.shields.io/badge/node-%3E%3D22.0.0-339933?logo=node.js&logoColor=white" alt="Node >= 22" /></a>
    <a href="https://www.typescriptlang.org/"><img src="https://img.shields.io/badge/TypeScript-Monorepo-3178C6?logo=typescript&logoColor=white" alt="TypeScript Monorepo" /></a>
    <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-475569" alt="Platforms" />
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  </p>

  <p>
    <a href="./README.md">English</a> ·
    <strong>Tiếng Việt</strong> ·
    <a href="#cài-đặt-bằng-một-dòng-lệnh">Cài đặt 1 dòng</a> ·
    <a href="#bắt-đầu-nhanh">Bắt đầu nhanh</a> ·
    <a href="./docs/cli-reference.md">Tham chiếu CLI</a> ·
    <a href="./docs/architecture.md">Kiến trúc</a>
  </p>
</div>

<p align="center">
  <img src="./assets/dashboard-light.png" alt="AI Account Switch Mission Control Web UI (Light)" width="880" />
</p>

<p align="center">
  <i>Giao diện Mission Control Web UI (v1.1.0) hiển thị quota 5H / tuần, nhãn ghế Team/Business, tên workspace, cảnh báo Health Radar và nút chuyển tài khoản tức thì.</i>
</p>

---

## Điểm nổi bật

**AI Account Switch (`accsw`)** hợp nhất toàn bộ việc quản lý tài khoản cho **Claude Code**, **OpenAI Codex** và **Google Antigravity** vào một tiện ích duy nhất:

- **Một bộ lệnh thống nhất** cho cả 3 CLI (`accsw status`, `accsw switch`, `accsw rotate`, `accsw auto`, `accsw preset`, `accsw ui`).
- **Ba giao diện tích hợp sẵn**: CLI xuất JSON (`--json`), Terminal TUI (`accsw`), và Web Dashboard (`accsw ui`) hỗ trợ giao diện Sáng / Tối / Theo hệ thống.
- **Tương thích sâu từng provider**: giữ nguyên cơ chế lockfile của Claude, điều phối reload/restart daemon của Codex + Codex Desktop App, đồng bộ keyring/file mirror + Desktop snapshot của Antigravity và phiên cô lập `accsw run`.
- **Quản lý đa workspace & seat tier**: tự động phát hiện loại ghế (`Standard` / `Premium`) cho Claude Team/Enterprise và Codex Business, tự khám phá các Business workspace đi kèm cùng tài khoản Codex khi `login`/`add`, đồng bộ token anh em, cách ly tài khoản bị thu hồi (`quarantined` / `relogin!`) và tự phục hồi khi hợp lệ trở lại.
- **Đăng nhập Codex cô lập & chống spam 429**: `accsw login codex` chạy trong `CODEX_HOME` tạm để tránh `codex-cli` thu hồi token của tài khoản trước đó; bộ đệm usage giữ sàn exponential backoff (`60s`–`600s` cho Claude) kể cả khi API trả `retry-after: 0`.
- **Nhập dữ liệu chỉ đọc**: hỗ trợ quét và nhập tài khoản từ các kho lưu trữ cục bộ sẵn có mà không làm thay đổi thư mục gốc.
- **Bảo mật chuẩn OS**: mã hóa AES-256-GCM tại rest, master key bọc bằng Windows DPAPI (`koffi`), macOS Keychain hoặc Linux Secret Service.

---

## Cài đặt bằng một dòng lệnh

> **Yêu cầu trên máy đích:** Node.js `>= 22.0.0` (kèm `npm`).

### Nhanh nhất (bản dựng sẵn)

```bash
npm install -g --allow-remote=all https://github.com/RuanQingYi/ai-account-switch/releases/download/v1.2.3/accsw-1.2.3.tgz
```

npm 12 trở lên cần `--allow-remote`. Bản mới hơn nằm ở [trang Releases](https://github.com/RuanQingYi/ai-account-switch/releases). Gói này không có trên kho npm.

### Cài trực tiếp từ GitHub (khi repo đang để Private)

Chạy trên máy đã đăng nhập GitHub (qua Git Credential Manager, `gh auth login && gh auth setup-git`, hoặc SSH key):

```powershell
# HTTPS (Windows / macOS / Linux; thêm --allow-git và --allow-scripts trên npm 12+)
npm install -g --allow-git=all --allow-scripts=accsw,koffi git+https://github.com/RuanQingYi/ai-account-switch.git
```

```bash
# SSH (macOS / Linux / PowerShell có SSH key)
npm install -g --allow-git=all --allow-scripts=accsw,koffi git+ssh://git@github.com/RuanQingYi/ai-account-switch.git
```

Hoặc dùng script cài đặt tự động qua `gh` (ưu tiên tải release `.tgz` build sẵn nếu có, ngược lại tự fallback sang `--allow-git=all git+https`):

```powershell
# Windows (PowerShell)
gh api repos/RuanQingYi/ai-account-switch/contents/scripts/install.ps1 --jq '.content' | % { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_)) } | iex
```

```bash
# macOS / Linux (sh)
gh api repos/RuanQingYi/ai-account-switch/contents/scripts/install.sh -H "Accept: application/vnd.github.raw" | sh
```

### Bootstrap trực tiếp (khi chuyển repo sang Public)

```powershell
# Windows one-liner
irm https://raw.githubusercontent.com/RuanQingYi/ai-account-switch/main/scripts/install.ps1 | iex
```

```bash
# macOS / Linux one-liner
curl -fsSL https://raw.githubusercontent.com/RuanQingYi/ai-account-switch/main/scripts/install.sh | sh
```

Kiểm tra nhanh sau khi cài (chỉ đọc):

```powershell
accsw --version
accsw doctor
```

---

## Bắt đầu nhanh

```powershell
# 1. Kiểm tra 3 CLI và live store (chỉ đọc)
accsw doctor

# 2. Tùy chọn: nhập tài khoản sẵn có từ các kho lưu trữ cũ (chỉ đọc)
accsw migrate --dry-run
accsw migrate

# 3. Hoặc đăng nhập cô lập / capture tài khoản đang đăng nhập của từng CLI
accsw add claude --alias work-max
accsw login codex --alias corp-biz     # Cô lập CODEX_HOME, tránh revoke token tài khoản trước
accsw add antigravity --alias personal

# 4. Xem quota & chuyển đổi tài khoản
accsw status
accsw list --offline
accsw switch claude work-max
accsw switch claude -                # Quay lại tài khoản trước đó
accsw switch agy personal --relaunch

# 5. Tự động xoay tài khoản / Workspace preset / Giao diện trực quan
accsw rotate claude --strategy best
accsw preset set work --claude work-max --codex corp-biz --agy personal
accsw preset use work
accsw                                # Mở TUI trực tiếp trong Terminal
accsw ui                             # Mở Mission Control Web UI trên 127.0.0.1
```

### Giao diện Web UI (`accsw ui`)

<p align="center">
  <img src="./assets/dashboard-dark.png" alt="AI Account Switch Mission Control Web UI (Dark)" width="880" />
</p>

<p align="center">
  <img src="./assets/dashboard-autoswitch.png" alt="AI Account Switch Auto-Switch Engine" width="880" />
</p>

---

## Tài liệu chi tiết

- [docs/cli-reference.md](./docs/cli-reference.md) — Danh sách đầy đủ lệnh `accsw`, flags, exit codes và biến môi trường.
- [docs/architecture.md](./docs/architecture.md) — Kiến trúc 5 packages, luồng mã hóa vault, lockfiles, auto-switch và bảo mật localhost server.

## Giấy phép

Phát hành theo [Giấy phép MIT](./LICENSE).
