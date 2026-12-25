# Changelog

## v1.0.3-rc.1 — 2026-12-25

- SSH 代理授权范围新增「全部」: 密码库解锁期间允许所有 SSH 签名请求, 选中后隐藏审批超时设置; SSH 授权确认弹窗不再通过点击空白区域关闭.
- 安全性设置新增「重启应用后无需输入密码」选项: 重启 GoVault 后自动解锁当前账户, 启动解锁期间只显示空白启动页而不闪现密码输入页; 退出登录或关闭选项时清除已保存的密钥.

## v1.0.2 — 2026-12-25

- 优化内存占用: 刷新密码库数据时不再深拷贝全部项目来统计侧边栏数量, 并减少列表搜索中的临时副本.
- 登录, 解锁和同步完成后主动释放空闲堆内存, 降低 Go 运行时保留的内存占用.
- 按需解密项目详情: 解锁和同步时只解密列表和搜索需要的字段, 密码, TOTP, 通行密钥, 密码历史, 附件元数据, 身份证件号码和 SSH 私钥等详情字段在打开, 编辑或导出时再解密, 降低常驻内存占用.

## v1.0.1 — 2026-12-25

- 修复 Windows 任务栏和标题栏缺少 GoVault 应用图标的问题, 构建改用 NSGo 打包并嵌入图标和清单资源.
- 精简界面: 去掉密码库健康页面, 侧边栏入口, 分类筛选及登录详情中的弱密码提示.

## v1.0.0 — 2026-12-25

- 左侧侧边栏的选中项改为滑动指示条. 在不同条目间切换时 (例如从「登录」切换到「设置」(向下), 或从「设置」切换到「登录」(向上)) 会平滑滑动, 折叠当前分组时隐藏, 展开后回到选中行, 随侧边栏内容一起滚动; 系统开启"减少动态效果"时跳过动画.
- 修复项目详情页快速连续点击「移到回收站」时重复发起删除并弹出多条通知的问题. 删除进行中按钮显示转圈并忽略后续点击, 请求结束前切换项目不会被回调清空选择, 失败后可继续重试.
- Windows 支持通过命名管道提供只读 SSH 代理, 默认监听 `\\.\pipe\govault-ssh-agent`, 可在设置中选择 `\\.\pipe\openssh-ssh-agent`. 管道仅允许当前用户访问并拒绝远程客户端, 设置页可复制 PowerShell 的 `SSH_AUTH_SOCK` 设置命令.
- SSH 代理新增审批范围设置: 按连接, 按进程或按应用 (Windows 默认按应用). 签名审批新增「记住授权」, 记住的授权仅对同一密钥和调用方生效, 应用或进程退出, 密码库锁定, 清除密钥或切换范围后失效, 无法检测调用方时自动退化到更窄范围. 新增审批超时设置, 默认 30 秒, 可选 1/5/15 分钟或从不, 超时未处理的请求会自动取消. 审批弹窗默认仅显示应用名或进程名与 SSH 密钥名称, 点击「详情」可展开调用方路径/进程/PID 和密钥指纹, 详情行支持点击复制.

## 0.10.1 — 2026-12-20

- Collapse **Categories** and **Tools** independently in the sidebar. Both start expanded, and GoVault remembers your choices between launches.
- Refreshed the README and screenshots for v0.10.0.

## 0.10.0 — 2026-12-20

- **Team vaults**: manage organization collections from the **Collections** button in the item header or the context submenu for one or more selected items (#30, inspired by @philippdormann’s #46).
- Choose the owner and writable collections when creating any of the eight item types. Dragging onto a collection only adds editable items from the same organization. The new controls are available in all 10 locales.
- Moving a personal item to an organization is irreversible. GoVault asks for confirmation, prompts again for the master password when required, and blocks transfers of items without an item key if any data or attachments would be lost.

## 0.9.12 — 2026-12-20

- Press Escape to dismiss a dropdown, clear search or return from an empty search to the list. Down or Enter selects the first result. These shortcuts leave IME composition alone.
- Delete acts only on visible items, Copy prefers selected text, and Back and Forward scroll the selection into view. Fixed dialog validation and focus in the editor and sign-in screen. Identity items now mask passport and driver's license numbers.
- NSGo v0.7.0 brings native save dialogs (`ChooseSaveDestination`) to macOS, Windows and Linux. Copied secrets expire automatically and stay out of Windows clipboard history (Win+V) and cloud sync. Linux asks managers such as KDE Klipper not to save them. macOS keeps the concealed, host-only pasteboard.
- Restricted access to encrypted vault cache snapshots with Windows DACLs. Split large UI and state files, consolidated 2FA, snapshot and UUID helpers, cleared all NSGo localization warnings and refreshed the docs.

## 0.9.11 — 2026-12-20

- Manage Bank Account, Driver's License and Passport items (Bitwarden types 6, 7 and 8) in the desktop app and `gv` CLI. All three round-trip through JSON backups (#34, #44).
- Spot expired cards in the item list and see a weak-password hint in login details (#43).

## 0.9.10 — 2026-12-20

- Find vault search above the item list, next to a new sort menu button. Keyboard navigation, accessibility labels and the layout in narrow panes are improved (#41, #36).
- Drag one item or a selection onto a sidebar folder to move it. Cancelling a drag leaves items in place, and touch scrolling no longer starts a drag (#42, #37).

## 0.9.9 — 2026-12-20

- Set match detection separately for each URI in the login editor (#48, #47).
- Review Bitwarden CSV imports in the desktop app. Strict CSV validation catches malformed input, and imports only create new items, never overwriting existing ones (#38, #39, #31).

## 0.9.8 — 2026-12-20

- Upgrade to NSGo v0.7.0. Its built-in signed updater replaces Sparkle and WinSparkle. GoVault 0.9.7 can still update automatically through the existing appcasts.
- Keep Lock available in dialogs. Save works in the vault editor and its password and username generators, but no longer saves a draft behind an unrelated dialog.
- Update the Linux AppStream metadata test to expect the MITNC-1.0 license.

## 0.9.7 — 2026-12-09

- Add localized hover tooltips and stateful accessibility labels to the item header favorite, archive/unarchive, and clone icon buttons across all 10 locales (#29).

## 0.9.6 — 2026-12-07

- Automatically prompt for biometric unlock when the SSH agent opens or raises a locked vault with Prompt automatically enabled, while keeping Master Password / App Password fallback available if biometrics are cancelled or fail (#28).

## 0.9.5 — 2026-12-05

- Upgrade the desktop UI to NSGo v0.5.0. Icons and vault panes retain their widths, and the password generator’s scroll area can shrink when space is limited.
