<div align="center">

<img src="assets/hipshell-window-icon.png" width="84" height="84" alt="HiPShell" />

# HiPShell

**用 Rust 和 Slint 构建的跨平台轻量 SSH 客户端，内置本地 MCP 服务**

**简体中文** · [English](README.md)

[![Release](https://img.shields.io/github/v/release/hipshows/hipshell?style=flat-square&color=24837B)](https://github.com/hipshows/hipshell/releases/latest)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows-575653?style=flat-square)](https://github.com/hipshows/hipshell/releases)
[![Rust](https://img.shields.io/badge/Rust-1.95%2B-BC5215?style=flat-square)](https://www.rust-lang.org/)
[![Slint](https://img.shields.io/badge/UI-Slint-205EA6?style=flat-square)](https://slint.dev)
[![License](https://img.shields.io/github/license/hipshows/hipshell?style=flat-square&color=66800B)](LICENSE)

[界面预览](#界面预览) · [与 AI 协作](#与-ai-协作) · [功能特性](#功能特性) · [下载安装](#下载安装) · [接入 MCP](#接入-mcp) · [源码编译](#本地开发与源码编译)

</div>

---

大多数 AI + SSH 工具会让模型在后台另开一条不可见的连接。**HiPShell** 让 AI（Claude Code、Codex、Antigravity 等支持 MCP 的客户端）直接在你正在查看的终端标签里操作：它执行的每条命令实时可见，你之前敲过的内容和环境状态（当前目录、`sudo -i`、虚拟环境、tmux）它都能沿用，你也可以随时接手。

## 界面预览

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshot-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="assets/screenshot-light.png" />
  <img src="assets/screenshot-dark.png" alt="HiPShell 界面预览" width="100%" />
</picture>

| 深色主题（中文界面） | 浅色主题（英文界面） |
| :---: | :---: |
| ![HiPShell 深色主题](assets/screenshot-dark.png) | ![HiPShell 浅色主题](assets/screenshot-light.png) |

## 与 AI 协作

- **共享同一终端标签**：AI 直接读写当前打开的终端，沿用当前目录、`sudo -i`、虚拟环境与 tmux；不希望打扰终端画面时，也可通过独立通道执行非交互命令（`run_command`）。
- **人工操作优先**：检测到你正在键盘输入时会自动拒绝 AI 写入，已排队的 AI 输入在人工接管后立即停止；命令行留有未回车的半截命令时，AI 会先询问再清空。
- **凭据不经过模型**：终端出现 `sudo` / `su` 密码提示时，由 HiPShell 直接填入该连接保存的管理员密码（`input_admin_password`），密码不会发送给模型。
- **按连接显式授权**：未开启 MCP 授权的服务器对 AI 完全不可见；AI 无法自行开启授权、信任新主机指纹或读取已保存凭据。
- **零远端侵入**：MCP 服务仅监听本机 `127.0.0.1` 且只接受本地请求，远端服务器无需安装任何 Agent 或插件。

## 功能特性

| 模块 | 能力说明 |
|---|---|
| **SSH 与网络** | 支持密码、私钥（OpenSSH / PEM / PuTTY `.ppk`）和 keyboard-interactive 认证；支持 SOCKS5 / HTTP 代理、老服务器加密算法兼容、自动保活与断线自动重连 |
| **VT 终端** | 完整 VT 终端仿真，支持 `vim`、`tmux`、鼠标事件、Kitty 键盘协议、OSC 52 剪贴板及自定义等宽字体（支持一键下载开源等宽字体） |
| **SFTP 文件管理** | 目录树 + 文件表双栏浏览、本地拖入上传、断点续传、并发传输队列、权限可视化编辑与批量删除 |
| **Linux 系统监控** | 实时展示 CPU、内存、缓存、Swap、多网卡流量曲线、按 CPU/内存排序的进程列表，以及实时 MCP 操作记录卡片 |
| **命令与任务** | 常用命令分组管理、一键发送到主终端或独立后台执行，支持实时查看任务输出与取消任务 |
| **界面与迁移** | 深浅双色主题、简体中文 / 英文实时切换、FinalShell 连接配置导入导出、单文件免安装、无外部数据库依赖 |

## 下载安装

前往 [GitHub Releases](https://github.com/hipshows/hipshell/releases/latest) 下载对应平台的预编译包：

| 平台 | 安装包 | 说明 |
|---|---|---|
| **macOS (Apple Silicon)** | `HiPShell-Ver.<x.y.z>-macos-arm64.dmg` | 适用于 M 系列芯片，要求 macOS 11.0+ |
| **macOS (Intel)** | `HiPShell-Ver.<x.y.z>-macos-x86_64.dmg` | 适用于 Intel 芯片，要求 macOS 11.0+ |
| **Windows (x64)** | `HiPShell-Ver.<x.y.z>-windows-x64.zip` | 免安装绿色版，解压到任意用户可写目录后运行 `hipshell.exe` |

> [!IMPORTANT]
> **首次打开弹出系统安全提示说明（macOS / Windows）**
>
> 当前 GitHub Releases 预编译包尚未购买付费代码签名证书（macOS 仅本地 `ad-hoc` 签名、Windows 未做商业签名）。通过浏览器从 GitHub 下载后，系统会自动附带网络来源隔离标记，首次运行可能弹出拦截提示，这属于开源软件的常见现象，**并非病毒或文件损坏**（可对照 Release 中的 `SHA256SUMS.txt` 校验哈希，或按下方步骤从源码本机编译）。
>
> - **macOS**（提示「无法验证开发者 / 未打开」或在 Apple Silicon 机型上提示「**HiPShell 已损坏，无法打开**」）：
>   在弹窗中点 **完成**（不要点“移到废纸篓”），任选以下一种方式放行一次即可：
>   1. 打开 **系统设置 → 隐私与安全性**，滑到「安全性」一栏点击 **仍要打开**（macOS 15 Sequoia 起不再支持直接右键「打开」绕过）；
>   2. 将 `HiPShell.app` 拖入「应用程序」后，在终端执行一次清除下载隔离属性的命令：
>      ```sh
>      xattr -cr /Applications/HiPShell.app
>      ```
> - **Windows**（弹出 Microsoft Defender SmartScreen「**Windows 已保护你的电脑 / 无法识别的应用**」）：
>   任选以下一种方式放行即可：
>   1. 在蓝色提示弹窗中点击 **更多信息 → 仍要运行**；
>   2. 解压前右键点击下载的 `.zip` 压缩包 → **属性** → 勾选底部的 **解除锁定** → 点击确定，再解压运行（或在 PowerShell 中对已解压程序执行 `Unblock-File .\hipshell.exe`）。

Windows 免安装版配置保存在 `hipshell.exe` 同级的 `config\` 目录，请勿直接放在 `C:\Program Files` 等普通用户无写权限的位置。

## 接入 MCP

1. 启动 HiPShell，在需要开放给 AI 的连接编辑页中开启 **MCP 授权**。
2. 在你的 AI 客户端中添加本地 MCP 地址（默认端口 `7391`，可在 **设置 → MCP** 中调整或开关）：

```json
{
  "mcpServers": {
    "hipshell": {
      "type": "http",
      "url": "http://127.0.0.1:7391/mcp"
    }
  }
}
```

Claude Code 可通过命令行直接添加：

```sh
claude mcp add --transport http --scope user hipshell http://127.0.0.1:7391/mcp
```

如需无界面仅运行 MCP 服务，使用 `hipshell --serve`。

### 内置 MCP 工具

| 类别 | 工具 |
|---|---|
| 连接管理 | `state`、`connect`、`reconnect`、`open_terminal`、`disconnect` |
| 终端交互 | `read_terminal`、`write_terminal`、`input_admin_password` |
| 独立执行 | `run_command` |
| 文件传输 | `list_files`、`list_local_files`、`upload_file`、`download_file` |
| 任务管理 | `get_task`、`cancel_task` |

## 本地开发与源码编译

### 环境要求

- **Rust**：`1.95+` stable 工具链（[rustup.rs](https://rustup.rs)），Rust edition 2024。
- **macOS**：安装 Xcode 命令行工具（`xcode-select --install`），macOS 11.0+。
- **Windows**：安装 Visual Studio 生成工具 2022 或更新版本，勾选工作负载 **“使用 C++ 的桌面开发”**（提供 MSVC `link.exe` 与 Windows 10/11 SDK `rc.exe`）；无需手动安装 CMake、NASM、LLVM 或 Perl。

### 一键编译打包

仓库根目录为两个平台各提供一份可直接双击运行的打包脚本，产物统一输出到 `dist/`：

- **Windows**：双击 `build-windows.bat`（或在终端运行 `.\build-windows.bat`），生成 `dist\HiPShell-Ver.<x.y.z>-windows-x64\hipshell.exe` 与同名 `.zip`。
- **macOS**：双击 `build-macos.command`（或在终端运行 `./build-macos.command`），生成 `dist/HiPShell-Ver.<x.y.z>-macos-<架构>.dmg`；若下载源码压缩包导致失去执行权限，先执行一次 `chmod +x build-macos.command`。

macOS 脚本支持额外参数：

```sh
./build-macos.command --target aarch64-apple-darwin   # 打包 Apple Silicon .dmg（需先安装对应 rustup target）
./build-macos.command --target x86_64-apple-darwin    # 打包 Intel .dmg（需先安装对应 rustup target）
./build-macos.command install                         # 编译并更新 /Applications/HiPShell.app 后启动（可附带如 --serve 参数）
```

### 日常开发命令

```sh
cargo run                                          # 启动开发模式桌面界面
cargo run -- --serve                               # 仅运行无界面 MCP 服务
cargo test                                         # 运行完整编译检查与单元测试
cargo check --all-targets --no-default-features    # 仅检查非桌面核心模块（不依赖 Slint / Skia）
cargo test --no-default-features                   # 不编译 GUI 直接运行核心单元测试
```

- `Cargo.toml` 为开发模式依赖启用了 `opt-level = 1`，终端渲染和 SSH 加解密响应接近发布版，同时保留较快的增量编译速度。
- `.cargo/config.toml` 默认设置 `jobs = 2` 以控制本机内存占用，内存充足时可通过 `CARGO_BUILD_JOBS=4` 或 `--jobs` 临时覆盖。

<details>
<summary>Windows 编译排错与 Skia 缓存说明</summary>

Windows 桌面版使用 Slint `renderer-skia`（改善小字号清晰度，无显卡时自动回退软件渲染）。首次编译会自动从 GitHub Releases 下载预编译 Skia 库并缓存到 `target\`，后续增量编译不会重复下载。

访问 crates.io 或 GitHub 受限时，编译前先配置代理再运行 `.\build-windows.bat`：
- PowerShell：`$env:HTTPS_PROXY="http://127.0.0.1:端口"`
- CMD：`set HTTPS_PROXY=http://127.0.0.1:端口`

| 现象 | 处理方式 |
|---|---|
| 依赖或 Skia 预编译库下载超时 | 设置 `HTTPS_PROXY` 后重试。 |
| `skia-bindings` 提示缺少 LLVM / `clang-cl` / Python | 预编译库下载失败回退到了源码编译；配好代理、删除 `target\` 后重新编译，**不要手动安装 LLVM**。 |
| `link.exe not found` 或找不到 MSVC | 安装 Visual Studio 生成工具的 **“使用 C++ 的桌面开发”** 工作负载后重开终端。 |
| 找不到 `rc.exe` 或嵌入图标失败 | 缺少 Windows 10/11 SDK；在 Visual Studio Installer 中补装或在 Developer PowerShell 中编译。 |
| 启动提示无法创建配置目录 | `hipshell.exe` 所在目录不可写，将其移至用户可写目录（如 `D:\HiPShell\`）。 |
| 杀毒软件拦截本地编译产物 | 本地未签名可执行文件的常见误报，核实后加入信任目录。 |

</details>

<details>
<summary>GitHub Actions 自动双端构建与发版流程</summary>

仓库内置工作流 [.github/workflows/release.yml](.github/workflows/release.yml)（名称 **Release**），可在 GitHub 托管构建机自动打包 macOS（`arm64` + `x86_64` `.dmg`）、Windows（`x64` `.zip`）并生成 `SHA256SUMS.txt`：

1. **手动测试打包 / 草稿发版**：进入 **Actions → Release → Run workflow**：
   - 不勾选 `create_release`（默认）：仅构建并上传 4 份构建产物（保留 14 天），不创建 Release。
   - 勾选 `create_release`：生成 Draft 草稿 Release（留空 `release_tag` 自动使用 `v<Cargo.toml 版本号>`），核对后再手动发布。
2. **推送标签自动正式发版**：
   - 同步更新 `Cargo.toml`、`packaging/macos/Info.plist`（`CFBundleShortVersionString`、`CFBundleVersion`）并运行 `cargo update -p hipssh --offline` 更新 `Cargo.lock`。
   - 推送以 `v` 开头的标签（含 `-` 的标签自动标记为 Pre-release）：
     ```sh
     git tag v1.9.0
     git push origin v1.9.0
     ```
   - 工作流自动校验版本一致性、完成双端打包并发布 Release（使用内置 `GITHUB_TOKEN`，无需额外 PAT）。

</details>

## 数据位置与安全

- **macOS**：`~/Library/Application Support/HiPShell`
- **Windows**：`hipshell.exe` 同级的 `config\` 目录

保存的密码采用与 FinalShell 兼容的可逆加密格式，请妥善保管上述数据目录，避免上传至公开仓库或网盘。安全漏洞上报与安全边界说明见 [SECURITY.md](SECURITY.md)。

> [!NOTE]
> 本项目大部分代码由 LLM 编写，使用前请按需自行审查，风险自负。

## 开源许可与致谢

本项目基于 [MIT License](LICENSE) 开源，欢迎通过 Issue 或 PR 参与贡献（参见 [CONTRIBUTING.md](CONTRIBUTING.md)）。

- 桌面界面基于 [Slint](https://slint.dev) 构建（Made with Slint，遵循 Slint Royalty-Free 2.0 归属要求，或可选 GPL-3.0-only）。
- 图标来自 [Lucide](https://lucide.dev)（ISC）。
- FinalShell 密码兼容实现参考了 [MeatShell](https://github.com/yituorou/meatshell)（MIT / Apache-2.0）。
