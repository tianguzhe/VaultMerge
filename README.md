# VaultMerge

> 基于 **Rust + Tauri v2 + React + TypeScript** 打造的跨平台密码库查重、冲突无损合并、安全审计与 Bitwarden / Vaultwarden 直连同步桌面工作台。

## 核心特性

### 1. 严格的前后端安全隔离
- **Rust 后端独占敏感数据**：明文密码、TOTP 密钥、Passkey 私钥、API Token 与用户对称密钥仅驻留于 Rust 内存，使用 `ZeroizeOnDrop` 擦除并在调试日志中强制 `[REDACTED]`。
- **原生路径直通**：导入/导出均通过 Tauri 原生文件对话框与窗口拖拽事件传递文件路径，由 Rust 直接读写磁盘；明文库文件全程不经过 WebView。
- **安全查看与剪贴板保护**：前端默认只接收脱敏 DTO 与会话内随机加盐指纹；单条明文按需临时查看（20 秒自动隐藏）；复制由 Rust 侧直接写入剪贴板，30 秒后校验内容未变再自动清空。
- **最小权限落盘**：导出的 Bitwarden JSON 与同步前自动备份快照在 Unix 下创建即设 `0600` 权限。

### 2. 多源无损导入、Aegis TOTP 批量补齐与 PSL 域名归一化
- 支持 **Bitwarden 未加密 `.json`**（完整保留非登录条目、Passkey `fido2Credentials`、`passwordHistory`、自定义字段与未知扩展字段）、**Apple 密码 `.csv`**、**1Password `.csv` / `.1pux`**。
- 支持 **Aegis / `otpauth://totp` 纯文本 `.txt` 批量导入**：路径直通 Rust 零明文解析，按 `issuer → 域名` 与账号名智能匹配已有登录条目一键补齐 2FA，冲突不覆盖（支持保存为「备用 TOTP」或归档覆盖），支持全库搜索绑定与单步撤销。
- 基于公共后缀列表（PSL）提取注册主域，正确区分 `.co.uk` / `foo.github.io` vs `bar.github.io`，保留 `IP:port`、`localhost:port`、非标准端口与 `androidapp://` URI。

### 3. 最大程度无损合并、Passkey 管理与逐字段自由裁决
- **完全重复一键合并**：同站同号同密码且 2FA 无冲突条目一键无损去重（优先级：Passkey > TOTP > 备注 > 文件夹 > 主库 > 最新修改时间）。
- **逐字段自由组合合并**：针对同站不同密码、纯 Passkey + 密码、双登录名（用户名/邮箱）、同站同 2FA、无用户名改密残缺条目，支持自由挑选每条的「名称 / 登录名 / 密码 / 2FA」，单卡勾选「参与合并 / 保持独立」，实时展示最终合并数据预览与密码不一致提醒。
- **Passkey 详情比对与单把管理**：安全展示 Passkey 公开元数据（`rpId`、用户名、创建时间与脱敏凭证短号，私钥 `keyValue` 永不出库），合并页自动识别是否同一把 Passkey，编辑弹窗支持逐把移除冗余 Passkey。
- **无损归档**：自动合并全部 Passkey、URI、备注、自定义字段，将未选中的旧密码归档进 `passwordHistory`，不同登录名保存为「备用登录名」，不同 2FA 保存为隐藏字段「备用 TOTP」。
- **完整编辑 / 整站删除 / 撤销**：支持结构化逐条 URL 编辑（含超长 OAuth 网址一键精简域名）、20 位强密码生成、单条/整站/批量删除、跨站手动勾选合并以及最多 30 步撤销。

### 4. Watchtower 安全瞭望台
- **安全健康总分（0–100）**：综合评估泄露密码、跨站复用、弱密码、未开 2FA 与不安全 HTTP 网址，点击五大维度卡片直达对应清单。
- **泄露密码检测（HIBP k-Anonymity）**：纯 Rust 实现 SHA-1 与 `Add-Padding` 匿名协议，仅发送前 5 位哈希前缀，完整比对在本地完成且 SHA-1 摘要强制 `ZeroizeOnDrop` 擦除；默认离线不自动外联，仅在用户手动触发时校验，并对新增/修改后的未检密码主动提醒。
- **跨站复用密码检测**：基于会话内随机加盐 SHA-256 哈希分组，不暴露明文特征。
- **弱密码评估**：集成 Rust 侧 `zxcvbn` 离线强度评分与中文化风险建议，标出无 2FA 高危账号。
- **可开启 2FA / Passkey 站点提示**：内置覆盖约 100 个国内外主流平台的能力表，标出支持二步验证或通行密钥但尚未开启的账号。
- **不安全 HTTP 检测与一键升级 HTTPS**：自动识别公网明文 `http://` 网址（排除 `localhost`、局域网 RFC1918、Tailscale/CGNAT 与 IPv6 内网），支持单条或全部一键原子升级为 `https://`（自动剥离 `:80` 并去重，支持撤销）。

### 5. 原生 Bitwarden / Vaultwarden 云端直连同步
- 可配置任意自托管 Vaultwarden 或官方 Bitwarden 服务器地址，自动 `/identity/accounts/prelogin` 探测 `PBKDF2-SHA256` / `Argon2id` 参数，支持 **2FA 两步验证**、现代单条目独立密钥（`cipher.key`）、Vaultwarden 1.37+ `encryptedFor` 及官方 `uriChecksum` 校验协议（内置缺失 `uriChecksum` 一键批量修复）。
- **写前安全护栏**：字段级 Before → After Diff 预览 + 数据减少警示 + 写前强制落盘 `0600` 本地原始快照 + 冗余条目默认走回收站（Soft Delete）+ 写入失败自动中止回收站步骤 + 默认折叠的服务器回收站一键恢复（`/restore`）。

## 本地开发

```bash
# 安装前端依赖
npm install

# 启动 Tauri 桌面开发模式
npm run tauri dev

# 运行前端构建检查
npm run build

# 运行 Rust 单元测试与 Clippy 严格检查
cargo test --manifest-path src-tauri/Cargo.toml
cargo clippy --all-targets --manifest-path src-tauri/Cargo.toml -- -D warnings

# 打包发布（macOS .dmg / .app）
npm run tauri build
```
