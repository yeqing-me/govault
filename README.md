<p align="center">
  <img src="cmd/govault/assets/Icon.png" width="96" height="96" alt="GoVault 图标">
</p>

<h1 align="center">GoVault</h1>

<p align="center">
  轻巧快速的原生桌面客户端, 支持 <a href="https://github.com/dani-garcia/vaultwarden">Vaultwarden</a> 和兼容 Bitwarden 的服务器.
</p>

<p align="center">此分支仅维护 Windows.</p>

<p align="center">
  <a href="https://github.com/txchen/govault/releases/latest"><img src="https://img.shields.io/github/v/release/txchen/govault?label=release" alt="最新版本"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/txchen/govault" alt="Go 版本"></a>
  <img src="https://img.shields.io/badge/CGO-zero-2ea44f" alt="无 CGO 依赖">
  <img src="https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-0a84ff" alt="macOS, Linux 和 Windows">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MITNC--1.0-red.svg" alt="许可证 MITNC-1.0"></a>
  <a href="https://github.com/delip/declauded"><img src="https://raw.githubusercontent.com/delip/declauded/main/declauded.svg" alt="declauded"></a>
</p>

<p align="center">使用 <a href="https://nsgo.dev">NSGo v0.7.0</a> 构建.</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/vault-dark.png">
    <img src="docs/screenshots/vault-light.png" width="800" alt="GoVault 主窗口, 包含侧边栏, 项目列表和项目详情">
  </picture>
</p>

<p align="center"><sub>可在 Settings 中选择<a href="docs/screenshots/vault-light.png">浅色</a>, <a href="docs/screenshots/vault-dark.png">深色</a>或跟随系统外观.</sub></p>

## 为什么选择 GoVault?
| 指标 | GoVault | Bitwarden Desktop 2026.10.4 |
|---|---|---|
| UI 技术栈 | 原生 Go + [NSGo](https://nsgo.dev), 无 CGO 依赖 (AppKit, GTK 4, Win32 搭配 Direct2D) | Electron (Chromium + Node.js) 和 Angular |
| macOS 下载大小 | 10.4 MB DMG (0.9.8, Apple silicon) | 350.7 MB DMG (通用版) |
| macOS 应用占用的磁盘空间 | 35.9 MB (0.9.8, Apple silicon) | 1,033 MB (通用版, x86_64 + arm64) |
| Linux 下载大小 (x86_64) | 14.5 MB `.deb`, 15.6 MB AppImage (0.9.8) | 163.7 MB `.deb`, 215.8 MB AppImage |
| 空闲时的进程数 | 1 (0.2.5) | 4 (主进程, GPU 进程, 网络进程, 渲染进程) |
| 密码库解锁后空闲时的内存占用 | 64 MB (0.2.5) | 合计 464 MB |
| 密码库解锁后空闲时的 CPU 占用率 | 低于 0.1% (0.2.5) | 合计约 3% |

<sub>下载大小以 GitHub 发布的文件为准 (GoVault 0.9.8 包含 `gv`). 空闲测试在搭载 Apple silicon 的 Mac 上进行, 系统为 macOS 27.2, GoVault 版本为 0.2.5. 两款应用使用同一账户和密码库 (约 440 个项目), 在未打开任何项目的状态下空闲至少 30 秒. 内存占用为各进程实际占用的物理内存之和 (`footprint`). CPU 占用率依据 `top` 每隔 5 秒采集的 7 个样本及这 30 秒内的 CPU 时间计算 (GoVault 为 0.02 秒, Bitwarden 为 0.96 秒).</sub>

**功能范围**. 请在网页端密码库中创建账户. 在 GoVault 中, 你可以查看每个通行密钥对应的网站和创建日期, 也可以删除通行密钥. 如需创建通行密钥或使用它登录, 请使用 Bitwarden 浏览器扩展. GoVault 不支持浏览器扩展集成或 Bitwarden Send.

**免费版与 Premium**. 即使使用 bitwarden.com 免费账户, 也可以通过 GoVault 桌面应用或 `gv get totp` 在本地生成 TOTP 验证码. 在官方应用中, 这些功能仅对 Premium 用户开放. 使用 Bitwarden 服务器时, 附件, 归档, YubiKey 和 Duo 设置, 紧急访问以及通过 Send 发送文件仍需 Premium 订阅.

## 安装
**macOS 13+** · [Homebrew](https://brew.sh) (推荐)
```sh
brew install --cask txchen/tap/govault
```
也可以从 [Releases](https://github.com/txchen/govault/releases/latest) 下载 DMG. Apple silicon 机型请选择 `govault-<version>-macos-arm64.dmg`, Intel 机型请选择 `govault-<version>-macos-x64.dmg`. 应用已使用 Developer ID 签名并通过 Apple 公证. 登录前即可通过 **GoVault → Check for Updates…** 检查更新.

**Linux (x86_64 和 arm64)** · Shell
```sh
curl -fsSL https://raw.githubusercontent.com/txchen/govault/v0.10.1/scripts/install-linux.sh | sh
```
运行 GoVault 需要 GTK 4, 验证签名需要 OpenSSH 8.1+, 使用 AppImage 还需要 FUSE 2. 脚本在 Arch, Manjaro 和 EndeavourOS 上使用 pacman 安装 `.pkg.tar.gz` 包, 在 Debian, Ubuntu 及其衍生发行版上使用 apt 安装 `.deb` 包. 在其他发行版上, 脚本会安装 AppImage 并添加启动器和图标. 安装前, 脚本先用 `ssh-keygen` 和[预设的发布公钥](scripts/release-signing-key.pub)验证 `checksums.txt` 的签名, 再对照已签名的清单核验下载文件的 SHA-256 值.

**Linux 安装选项**可追加到 `sh -s --` 之后. `--version v0.10.1` 指定版本 (从 v0.3.0 起提供签名版本, 默认安装最新版), `--appimage` 在任意发行版上使用 AppImage, `--system` 将 AppImage 安装到 `/usr/local` 供所有用户使用, `--uninstall` 卸载应用并保留缓存和设置.<br>示例 `curl -fsSL https://raw.githubusercontent.com/txchen/govault/v0.10.1/scripts/install-linux.sh | sh -s -- --appimage`

**Windows (x64 和 arm64)** · PowerShell
```powershell
irm https://github.com/txchen/govault/releases/latest/download/install.ps1 | iex
```
脚本会检测系统架构, 核验 SHA-256 值, 并为当前用户安装应用. 也可以从 [Releases](https://github.com/txchen/govault/releases/latest) 下载并运行 `govault-<version>-windows-x64-setup.exe` 或 `govault-<version>-windows-arm64-setup.exe`. 安装程序未签名, 可能会触发 SmartScreen 提示 (**More info → Run anyway**). 可在系统托盘菜单或 GoVault 菜单 (Alt) 中选择 **Check for Updates…** 检查更新.

**从源码构建或试用演示模式** · 所需的 Go 版本见 [`go.mod`](go.mod).
```sh
git clone https://github.com/txchen/govault && cd govault
go run ./cmd/govault --demo        # 内置示例密码库, 使用独立设置, 无需服务器
go tool nsgo build -target windows_x64 ./cmd/govault   # Windows 应用包
```

## 功能
### 服务器兼容性
- 支持连接 bitwarden.com, bitwarden.eu 或自托管的 Bitwarden 或 Vaultwarden 服务器. 通过 SignalR (MessagePack) 实时同步, 也可通过加密缓存离线访问密码库.
- GoVault 支持 PBKDF2 和 Argon2id, 支持为每个项目使用独立密钥, 并支持 AES-256-CBC 与 HMAC-SHA256 组合使用.
### 登录与安全
- 可在多个账户之间切换, 每个账户都有独立的安全设置. 切换时会锁定上一个账户的密码库.
- 使用 Bitwarden 或 Vaultwarden 1.37.4+ 时, 可通过浏览器使用 SSO/OIDC 登录, 也可使用主密码登录.
- 两步登录支持验证器应用, 电子邮件和 YubiKey OTP, 也可记住设备. 新设备可通过电子邮件验证.
- 在 macOS 上可使用 Touch ID 解锁 (具备相应权限时使用受硬件保护的 Keychain). 在 Windows 11 上可使用 Windows Hello 解锁 (PIN, 人脸或指纹).
- 使用 Microsoft Passport KSP 时, 重启后仍可使用 Windows Hello 解锁. 其他情况下, Windows Hello 仅在当前会话中有效.
- 可在设置的安全性中开启**重启应用后无需输入密码**: 重启 GoVault 后自动使用系统凭据存储中保存的密钥解锁当前账户. 退出登录或关闭该选项时会清除保存的密钥.
- 确认主密码后, 可设置仅在本设备上生效的**应用密码**或 PIN, 用于离线解锁.
- 未保存到系统凭据存储中的应用密码会在退出时失效. 输入错误 5 次后, 应用密码将被禁用.
- 一段时间未操作, 或 Mac 进入睡眠状态或锁屏时, GoVault 会自动锁定密码库.
- 复制的机密信息会在指定时间后自动清除, 清除时间可自行设置. 在 Windows 上, GoVault 会将这些信息排除在剪贴板历史记录和云同步之外. 在 macOS 上, GoVault 会将其标记为隐藏且临时的内容. 在 Linux 上, GoVault 会请求剪贴板管理器不要保存这些信息.
### 密码库管理
- 支持管理全部 8 种项目, 包括登录信息, 支付卡, 身份信息, 安全笔记, 银行账户, 驾驶证, 护照和 SSH 密钥.
- 可生成用户名, 密码, 密码短语和 Ed25519 密钥, 查看登录项目的密码历史记录和实时 TOTP 验证码.
- 可选的本地只读 `ssh-agent` 默认在签名前请求确认. 在 Windows 上默认通过命名管道 `\\.\pipe\govault-ssh-agent` 提供, 也可在设置中选择 `\\.\pipe\openssh-ssh-agent`, 可按连接, 进程或应用记住授权 (默认按应用), 也可选择**全部**在密码库解锁期间允许所有签名请求 (此时隐藏审批超时设置). 无操作审批默认 30 秒后自动取消并可在设置中选择 1/5/15 分钟或从不. 授权弹窗不能通过点击空白区域关闭. 启用 **Follow vault lock** 后, 密码库解锁期间可自动签名.
- 启用 **Follow vault lock** 后, 密码库锁定期间仍会在内存中保留符合条件的公钥. 收到匹配的请求时, 你可以解锁密码库以批准签名.
- 编辑登录项目时, 可为每个 URI 单独选择 Bitwarden 提供的 7 种匹配模式之一.
- 列表中会用图标标出通行密钥和已过期的支付卡.
- **团队密码库**支持在有写入权限的组织集合中创建任意类型的项目. 可通过项目顶部的 **Collections** 按钮或右键菜单管理项目所属的集合.
- 可将项目拖到文件夹或 **No Folder**. 拖到集合时, 只有属于该组织且可编辑的项目才会加入集合.
- 将个人项目永久转移到组织前, GoVault 会请求确认. 转移受保护的项目时, 还需再次输入主密码.
- **导入审核**支持逐项确认变更. 导入 Bitwarden JSON 时可创建或更新项目, 导入 CSV 时仅可创建项目.
- **加密备份**可将密码库导出为受密码保护且兼容 Bitwarden 的 JSON 文件.
- 可上传, 下载和删除加密附件. 下载的附件会保存为仅当前用户可访问的文件.
- 可克隆项目, 添加收藏或清空回收站. 也可多选项目, 批量移动, 归档, 取消归档, 移入回收站, 恢复或永久删除.
### 原生桌面体验
- 可在项目列表上方按类别或文件夹搜索, 也可一键搜索全部项目.
- 按 `⌘F` 将焦点移到搜索框, 按 `Down` 或 `Enter` 选中第一条结果, 按 `Esc` 清空搜索框或返回列表.
- 通过排序菜单可按名称 (Name, A–Z 或 Z–A) 或修改时间 (Modified, 最新或最早优先) 排序.
- 搜索范围包括名称, 用户名, 网站, 备注, 自定义字段, 支付卡和身份信息详情, SSH 指纹, 银行, 账户持有人及证件签发机构.
- 可调整三个窗格的大小, 选择浅色 (Light), 深色 (Dark) 或跟随系统 (System) 外观, 也可选择是否显示服务器提供的网站图标.
- 支持键盘快捷键和后退/前进导航 (包括 Mac 上的鼠标侧键). 可设置全局快捷键来显示或隐藏窗口, 也可启用菜单栏图标和登录时自动启动.
- GoVault 在三个平台上均支持原生保存对话框和带签名的自动更新.
- 界面语言可跟随系统, 也可从 [10 种语言](docs/i18n.md)中选择, 包括 English, 简体中文, 繁體中文, 日本語, 한국어, Deutsch, Français, Español, Português (Brasil) 和 Русский.

## 命令行工具 `gv`
GoVault 内置无图形界面的客户端 `gv`. 在支持的操作中, 其命令, 选项, 环境变量和输出均与 [Bitwarden CLI](https://bitwarden.com/help/cli/) 一致.
```sh
gv config server https://vault.example.com
gv login you@example.com              # 或使用 BW_CLIENTID=… BW_CLIENTSECRET=… gv login --apikey
export BW_SESSION="$(gv unlock --raw)"  # 每个 shell 会话只需解锁一次
gv list items --search github
gv get password github.com
gv get totp github.com
gv sync
gv lock
```
<details><summary>如何将 gv 添加到 PATH</summary>

| 安装方式 | 安装位置 | 卸载方式 |
|---|---|---|
| Windows 安装程序 | 安装目录会加入用户的 PATH (需打开新终端) | 卸载 GoVault |
| 通过脚本安装 Linux AppImage | 默认安装到 `~/.local/bin/gv`, 使用 `--system` 时安装到 `/usr/local/bin/gv`. 随应用更新, 无需 FUSE | `install-linux.sh --uninstall` |
| Debian 或 pacman 软件包 | `/usr/bin/gv` | 卸载软件包 |
| 位于 `/Applications` 的已签名 Mac 应用 | 通过 **Settings → Command Line → Install** 将 `/usr/local/bin/gv` 链接到应用 (需输入一次管理员密码) | **Settings → Command Line → Uninstall** |
| Homebrew | 安装 cask 时自动配置 | `brew uninstall --cask govault` |
</details>

`gv` 支持密码登录, 2FA, SSO/OIDC, 个人 API 密钥, 同步, 项目和文件夹的增删改查 (CRUD), 管理项目所属的集合, TOTP, 附件, 导入导出和密码生成. 命令行客户端暂不支持将个人项目转移到组织, 也不支持组织管理和 Send. 如需转移个人项目, 请使用桌面应用.

`gv` 使用独立的登录会话和配置文件 (位于配置目录下的 `GoVault CLI` 子目录或 `$BITWARDENCLI_APPDATA_DIR`), 并优先使用系统钥匙串. [CLI 指南](docs/cli-design.md)介绍了 JSON, CSV, 加密备份, 包含附件的 ZIP 导出, 归档与恢复, `encode`, 命令补全以及与 `bw` 的区别.

## 安全性
- **加密缓存**. GoVault 以原子方式将服务器返回的加密数据写入 JSON 快照, 从不缓存明文或保存主密码.
- **锁定与退出登录**. GoVault 会清除用户密钥, 组织密钥和已解密的项目, 并取消尚未完成的网络请求和涉及机密信息的操作.
- **受保护的项目**. 编辑项目, 显示或复制机密信息, 或查看验证码前, GoVault 会再次要求验证身份.
- **密码输入**. 短 PIN 缺少防止猜测的硬件保护. 在 macOS 上, 密码输入框不再需要 Secure Event Input 时, GoVault 会将其关闭.
- **隐私**. 搜索范围不包括已遮蔽的银行标识符, PIN 和证件号码. 编辑项目时会保留通行密钥和未显示的字段. 项目转移后, 集合成员可能获得访问其中机密信息和附件的权限.
- **独立于 UI 的核心模块**. [`internal/vaultcore`](internal/vaultcore) 负责密码学运算, 服务器通信和密码库逻辑, 不依赖 GUI 或特定平台的软件包.

[架构](docs/architecture.md) · [密码库核心规范](docs/vaultcore-spec.md) · [UI 与状态机](docs/ui-and-state-machine.md) · [协议研究](docs/research/official-client-and-protocol.md) · [反馈问题](https://github.com/txchen/govault/issues)

## 许可证
GoVault 采用 [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`LicenseRef-MITNC-1.0`) 发布, 使用 [NSGo](https://nsgo.dev) (Apache License 2.0) 构建. 生成密码短语时使用 Electronic Frontier Foundation 提供的 [EFF large wordlist](https://www.eff.org/dice). 该词表采用 [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/) 许可, 使用时已去除骰子点数编号.
