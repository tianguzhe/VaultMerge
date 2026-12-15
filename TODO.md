# VaultMerge（Rust + Tauri v2）开发计划

> 目标：打造一款跨平台（macOS / Windows / Linux）轻量桌面工具，补齐 Bitwarden / Vaultwarden 客户端在 **多源导入查重、同站多账号聚合、冲突并排合并、弱/复用密码审计** 上的短板。

---

## 一、核心安全原则

1. **前后端严格安全隔离**：
   - **Rust 后端**独占全部敏感数据：明文密码、TOTP 密钥、Passkey 元数据、API Token 只驻留在 Rust 后端内存（敏感字段使用 `zeroize` 在释放与清空会话时擦除）。
   - **文件路径直通**：导入/导出均通过 Tauri v2 原生文件对话框（`tauri-plugin-dialog`）与原生拖拽事件传递**文件路径**，由 Rust 直接读写磁盘；明文库文件全程不经过 WebView 内存与 IPC。
   - **前端（WebView）**默认只接收**脱敏视图**（站点、用户名、掩码密码、是否含 2FA/Passkey、修改时间、会话内不透明复用分组 ID）；仅在用户主动点「显示」时按单条 ID 临时读取；复制密码由 Rust 侧（`arboard`）直接写入剪贴板并在 30 秒后**校验内容一致再清空**，**绝不写入 `localStorage` 或控制台日志**。
2. **合并零盲删 & 无损往返**：
   - 只有「同标准化站点 + 同标准化非空用户名 + 同非空密码」的完全重复项支持一键自动合并，且无损保留全部 Passkey（按 `credentialId` 去重并集）、TOTP（统一解析 `otpauth://` 与裸 Base32）、全部不重复 URI、备注、自定义字段与 `passwordHistory`。
   - **纯 Passkey（空密码）条目**与**空用户名条目**不参与盲目自动合并；「同站点 + 同用户名，但密码不同」必须进入**N 路并排对比（Diff）**由人工点选主版本（或选择「全部保留」），并支持导出前随时撤销。
   - 完整保留 Bitwarden 非登录条目（安全笔记、卡片、身份）、未知扩展字段与文件夹映射关系。
3. **先离线闭环，再线上直连**：
   - **Phase 1** 先做离线导入导出（直接处理 Bitwarden JSON + Apple 密码 CSV + 1Password CSV / `.1pux`），安全零风险；
   - **Phase 2** 再补齐原生 Rust 直连自定义 Bitwarden / Vaultwarden 服务器 API（服务器地址可配置，支持预登录 KDF 与 2FA），实现拉取、本地预备份与安全回写。

---

## 二、目录结构规划

```text
VaultMerge/
├── TODO.md
├── package.json                 # React + TypeScript + Vite + Tauri v2 CLI
├── src/                         # 前端工作台 UI
│   ├── App.tsx                  # 主框架（侧边栏 + 统计概览 + 视图切换）
│   ├── types.ts                 # 与 Rust 脱敏 DTO 对齐的 TypeScript 类型
│   └── components/
│       ├── OverviewView.tsx     # 统计概览与快捷操作
│       ├── ImportPanel.tsx      # 原生路径拖拽/选择导入（Bitwarden JSON / Apple / 1Password）
│       ├── ConflictsDiffView.tsx# 重复项自动合并 + N 路冲突并排对比、保留全部与撤销
│       ├── SiteClustersView.tsx # 同站多账号聚合视图
│       └── SecurityAuditView.tsx# 复用密码 / zxcvbn 弱密码检测视图
└── src-tauri/
    ├── Cargo.toml               # Phase 1: tauri v2, tauri-plugin-dialog, serde, zeroize, csv, url, psl, zip, zxcvbn, arboard, uuid, chrono, sha2
    └── src/
        ├── main.rs / lib.rs     # Tauri Commands、安全状态管理与剪贴板保护
        ├── models.rs            # 统一数据模型、Zeroize 敏感字段与脱敏 DTO
        ├── normalize.rs         # 域名 PSL 标准化（含 IP:port / localhost / androidapp）、用户名与 TOTP 归一化
        ├── parsers.rs           # Bitwarden JSON / Apple CSV / 1Password CSV & .1pux 无损解析
        ├── dedup.rs             # 查重、N 路冲突识别、字段无损合并、站点聚合、复用/强度审计
        └── export.rs            # 导出无损 Bitwarden 标准 JSON（Unix 创建即 0600 权限）
```

---

## 三、分阶段 TODO 清单

### Phase 1：离线查重合并 MVP（核心闭环）
- [x] **1.1 初始化工程骨架**：配置 Tauri v2 + React + TypeScript + Vite，配置原生 `dialog` 权限，确认 `cargo check` 与前端构建跑通。
- [x] **1.2 多源无损解析与归一化（`normalize.rs` / `parsers.rs`）**：
  - [x] Bitwarden 未加密 `.json`（无损保留 `folders`、Passkey `fido2Credentials`、自定义字段、`passwordHistory`、未知字段及非登录条目）。
  - [x] Apple 密码（macOS 导出 `.csv`：`Title / URL / Username / Password / Notes / OTPAuth`）。
  - [x] 1Password 导出 `.csv`（兼容 1Password 7/8 表头）与 `.1pux`（ZIP 内 `export.data` JSON）。
  - [x] 域名 PSL 标准化（正确处理 `.co.uk` / `.com.cn` / `.github.io`，保留 `IP:port`、`localhost:port`、`androidapp://` 与无 URL 兜底）及用户名/TOTP 归一化。
- [x] **1.3 Rust 核心引擎（`dedup.rs`）**：
  - [x] 同站多账号聚合（同一标准化站点下多个不同账号折叠展示）。
  - [x] 完全重复自动合并（优先级：含 Passkey > 含 TOTP > 含备注 > 含文件夹 > 最新修改时间；无损合并全部 URI、Passkey、自定义字段与备注）。
  - [x] N 路密码冲突识别（同站同号不同密码，支持多源 3+ 版本并排对比、选主合并、全部保留与撤销）。
  - [x] 密码安全审计（会话内随机加盐哈希检测多站复用密码、`zxcvbn` 评估弱密码）。
  - [x] 编写完整 Rust 单元测试覆盖所有解析、边界归一化、合并、冲突处理与导出往返。
- [x] **1.4 Tauri 安全命令与剪贴板保护**：
  - [x] 状态托管在 `Mutex<VaultSession>`（`zeroize` 清理 + 支持一键清空内存）。
  - [x] 原生文件路径导入/导出，明文全程不入 WebView。
  - [x] 单条密码按需查看；Rust 侧直接复制 + 30 秒后校验一致再自动清空剪贴板。
  - [x] 导出标准 Bitwarden `.json`（Unix 下 `OpenOptionsExt::mode(0o600)` 创建即加密权限，跨平台兼容）。
- [x] **1.5 桌面 UI 工作台**：
  - [x] 概览页（总条目、非登录原样保留数、可自动合并重复数、待人工确认冲突数、复用/弱密码数）。
  - [x] 「多源导入」页：支持主库 + 多份外部文件叠加导入，展示来源统计与一键清空会话。
  - [x] 「重复与冲突」页：完全重复一键自动合并 + N 路冲突并排卡片对比（支持「设为主版本并合并 / 全部保留 / 撤销」）。
  - [x] 「站点聚合」页：按站点归组查看所有账号，支持搜索、按需查看/复制密码。
  - [x] 「安全审计」页：查看复用密码分组和弱密码风险条目。

### Phase 2：直连自定义 Bitwarden / Vaultwarden 服务器同步（免手动导入导出）
- [x] **2.1 原生 Rust Bitwarden 客户端**：可配置服务器地址，实现 `/identity/accounts/prelogin` 探测 KDF 参数、`/identity/connect/token` 登录（支持 PBKDF2 / Argon2id 与 2FA 挑战）、`/api/sync` 拉取与本地 AES-256-CBC-HMAC 解密。
- [x] **2.2 安全回写同步**：回写前自动落盘本地快照备份；预览新增 / 更新 / 移入回收站（Soft Delete）差异清单，人工确认后批量同步。

### Phase 3：进阶体验
- [ ] **3.1 本地 `Qwen3.5-9B` 脱敏辅助归并**（可选开关）：仅向本地模型发送脱敏后的「名称 + 域名」（发送前可预览）识别跨语言站点名（如 `谷歌` vs `accounts.google.com`）。
- [ ] **3.2 打包分发**：输出 macOS `.app` / `.dmg`（及 Windows/Linux 构建配置）。
