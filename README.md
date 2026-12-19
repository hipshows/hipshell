<div align="center">

<img src="assets/hipshell-window-icon.png" width="84" height="84" alt="HiPShell" />

# HiPShell

**A lightweight cross-platform SSH client built with Rust and Slint, with a built-in local MCP server**

[简体中文](README.zh-CN.md) · **English**

[![Release](https://img.shields.io/github/v/release/hipshows/hipshell?style=flat-square&color=24837B)](https://github.com/hipshows/hipshell/releases/latest)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows-575653?style=flat-square)](https://github.com/hipshows/hipshell/releases)
[![Rust](https://img.shields.io/badge/Rust-1.95%2B-BC5215?style=flat-square)](https://www.rust-lang.org/)
[![Slint](https://img.shields.io/badge/UI-Slint-205EA6?style=flat-square)](https://slint.dev)
[![License](https://img.shields.io/github/license/hipshows/hipshell?style=flat-square&color=66800B)](LICENSE)

[Screenshots](#screenshots) · [Working with AI](#working-with-ai) · [Features](#features) · [Download](#download) · [MCP Setup](#mcp-setup) · [Build from Source](#building-from-source)

</div>

---

Most AI + SSH tools open a separate background session that you cannot see. **HiPShell** lets your AI agent (Claude Code, Codex, Antigravity, or any MCP client) work directly inside the terminal tab you already have open: every command is visible in real time, existing shell state (working directory, `sudo -i`, virtualenvs, tmux) is shared, and you can step in at any moment.

## Screenshots

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshot-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="assets/screenshot-light.png" />
  <img src="assets/screenshot-dark.png" alt="HiPShell screenshot" width="100%" />
</picture>

| Dark Theme (Chinese UI) | Light Theme (English UI) |
| :---: | :---: |
| ![HiPShell Dark Theme](assets/screenshot-dark.png) | ![HiPShell Light Theme](assets/screenshot-light.png) |

## Working with AI

- **Shared live terminal**: The agent reads and writes directly in your open terminal tab, inheriting working directory, `sudo -i`, virtualenvs, and tmux; when you prefer not to touch the terminal screen, it can run non-interactive commands on a separate channel (`run_command`).
- **Human input first**: If you start typing, agent writes are rejected and queued input stops immediately; if you left a half-typed command on the prompt line, the agent is instructed to ask before clearing it.
- **Credentials stay local**: When `sudo` or `su` prompts for a password, HiPShell fills the connection's saved admin password directly (`input_admin_password`) without sending it to the LLM.
- **Per-host opt-in isolation**: Hosts without MCP authorization remain invisible to the agent; the agent cannot authorize hosts, trust new host keys, or read stored credentials.
- **Zero remote footprint**: The MCP server listens exclusively on `127.0.0.1` for local requests. Nothing needs to be installed on your remote servers.

## Features

| Area | Highlights |
|---|---|
| **SSH & Networking** | Password, private key (OpenSSH / PEM / PuTTY `.ppk`), and keyboard-interactive auth; SOCKS5 / HTTP proxies, legacy server algorithm support, automatic keepalive, and auto-reconnect |
| **VT Terminal** | Full VT emulation supporting `vim`, `tmux`, mouse input, Kitty keyboard protocol, OSC 52 clipboard, and custom monospace fonts (with one-click download for open-source coding fonts) |
| **SFTP File Manager** | Split directory tree and file table, drag-and-drop upload, resumable transfers, concurrent transfer queue, visual permissions editor, and batch deletion |
| **Linux System Monitor** | Real-time CPU, RAM, Cache, and Swap bars, live network throughput graph with interface switcher, top processes sorted by CPU/RAM, and live MCP activity feed |
| **Commands & Tasks** | Grouped saved commands, one-click send to terminal or background execution, and a task output viewer with cancellation |
| **UI & Portability** | Dark and light themes, instant English / Simplified Chinese switching, FinalShell config import/export, single portable binary, no external database |

## Download

Download prebuilt binaries from [GitHub Releases](https://github.com/hipshows/hipshell/releases/latest):

| Platform | Package | Notes |
|---|---|---|
| **macOS (Apple Silicon)** | `HiPShell-Ver.<x.y.z>-macos-arm64.dmg` | For M-series Macs, macOS 11.0+ |
| **macOS (Intel)** | `HiPShell-Ver.<x.y.z>-macos-x86_64.dmg` | For Intel Macs, macOS 11.0+ |
| **Windows (x64)** | `HiPShell-Ver.<x.y.z>-windows-x64.zip` | Portable build; extract to any user-writable folder and run `hipshell.exe` |

> [!IMPORTANT]
> **First-launch security warnings (macOS / Windows)**
>
> Prebuilt GitHub Releases are not signed with paid developer certificates yet (macOS uses local ad-hoc signing `codesign --sign -`, and Windows builds are unsigned). Browsers attach an internet download quarantine flag to downloaded archives, which triggers a first-run security prompt on both systems. This is normal for unsigned open-source software and does **not** mean the file is infected or corrupted (you can verify checksums against `SHA256SUMS.txt` in each release or build locally from source below).
>
> - **macOS** ("Apple could not verify HiPShell.app" or "**HiPShell.app is damaged and can't be opened**" on Apple Silicon):
>   Click **Done** (not **Move to Trash**), then allow it once using either method:
>   1. Open **System Settings → Privacy & Security**, scroll to **Security**, and click **Open Anyway** (macOS 15 Sequoia+ removed the direct right-click **Open** bypass).
>   2. After dragging `HiPShell.app` into **Applications**, clear the quarantine attribute once in Terminal:
>      ```sh
>      xattr -cr /Applications/HiPShell.app
>      ```
> - **Windows** (Microsoft Defender SmartScreen — "**Windows protected your PC**"):
>   Allow it once using either method:
>   1. Click **More info → Run anyway** in the SmartScreen dialog.
>   2. Before extracting, right-click the downloaded `.zip` → **Properties** → check **Unblock** → **OK**, then extract and run (or run `Unblock-File .\hipshell.exe` in PowerShell).

Windows portable builds store config files in a sibling `config\` folder next to `hipshell.exe`; avoid read-only directories like `C:\Program Files`.

## MCP Setup

1. Launch HiPShell and enable **MCP access** in the Edit Host dialog for each host you want to expose.
2. Add the local MCP endpoint to your AI client (default port `7391`, configurable under **Settings → MCP**):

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

For Claude Code:

```sh
claude mcp add --transport http --scope user hipshell http://127.0.0.1:7391/mcp
```

To run the MCP server headless without a window, launch `hipshell --serve`.

### Available MCP Tools

| Group | Tools |
|---|---|
| Connection | `state`, `connect`, `reconnect`, `open_terminal`, `disconnect` |
| Terminal | `read_terminal`, `write_terminal`, `input_admin_password` |
| Command | `run_command` |
| Files | `list_files`, `list_local_files`, `upload_file`, `download_file` |
| Tasks | `get_task`, `cancel_task` |

## Building from Source

### Prerequisites

- **Rust**: `1.95+` stable toolchain ([rustup.rs](https://rustup.rs)), Rust edition 2024.
- **macOS**: Xcode Command Line Tools (`xcode-select --install`), macOS 11.0+.
- **Windows**: Visual Studio Build Tools 2022 or newer with the **"Desktop development with C++"** workload (provides MSVC `link.exe` and Windows 10/11 SDK `rc.exe`). CMake, NASM, LLVM, and Perl are not required.

### One-Click Local Packaging

The repository root includes one double-clickable packaging script per platform, both writing to `dist/`:

- **Windows**: Double-click `build-windows.bat` (or run `.\build-windows.bat`) to build `dist\HiPShell-Ver.<x.y.z>-windows-x64\hipshell.exe` and `dist\HiPShell-Ver.<x.y.z>-windows-x64.zip`.
- **macOS**: Double-click `build-macos.command` (or run `./build-macos.command`) to build `dist/HiPShell-Ver.<x.y.z>-macos-<arch>.dmg`. If a source zip stripped execute permissions, run `chmod +x build-macos.command` once.

Additional macOS script arguments:

```sh
./build-macos.command --target aarch64-apple-darwin   # package Apple Silicon .dmg (requires rustup target)
./build-macos.command --target x86_64-apple-darwin    # package Intel .dmg (requires rustup target)
./build-macos.command install                         # build, update /Applications/HiPShell.app, and launch (extra args like --serve supported)
```

### Development Commands

```sh
cargo run                                          # launch the desktop GUI in dev mode
cargo run -- --serve                               # run the headless MCP server only
cargo test                                         # run full checks and unit tests
cargo check --all-targets --no-default-features    # check non-GUI core modules (no Slint/Skia required)
cargo test --no-default-features                   # run core unit tests without building the GUI
```

- `Cargo.toml` enables `opt-level = 1` for dependencies in dev builds, keeping terminal rendering and SSH crypto responsive while preserving fast incremental rebuilds.
- `.cargo/config.toml` defaults to `jobs = 2` to limit memory usage; override with `CARGO_BUILD_JOBS=4` or `--jobs` on high-RAM machines.

<details>
<summary>Windows Build Troubleshooting & Skia Cache</summary>

The Windows GUI uses Slint's `renderer-skia` (clearer small text, with automatic fallback to software rendering when no GPU is present). The first build downloads a prebuilt Skia archive from GitHub Releases into `target\`; subsequent incremental builds reuse this cache.

If GitHub or crates.io is slow or blocked, configure a proxy before running `.\build-windows.bat`:
- PowerShell: `$env:HTTPS_PROXY="http://127.0.0.1:port"`
- CMD: `set HTTPS_PROXY=http://127.0.0.1:port`

| Symptom | Resolution |
|---|---|
| Dependency or Skia prebuilt download times out | Set `HTTPS_PROXY` before building. |
| `skia-bindings` reports missing LLVM / `clang-cl` / Python | Prebuilt download failed and fell back to building from source. Configure your proxy, delete `target\`, and rebuild—**do not install LLVM manually**. |
| `link.exe not found` or MSVC missing | Install the **"Desktop development with C++"** workload in Visual Studio Build Tools, then open a new terminal. |
| `rc.exe` not found or icon embedding fails | Install Windows 10/11 SDK in Visual Studio Installer or build from Developer PowerShell for VS. |
| Cannot create config directory on launch | Move `hipshell.exe` to a user-writable directory (e.g. `D:\HiPShell\`). |
| Antivirus flags locally built `hipshell.exe` | Common false positive for unsigned local binaries; whitelist the folder after verifying. |

</details>

<details>
<summary>GitHub Actions Automated Builds & Releases</summary>

The repository includes [.github/workflows/release.yml](.github/workflows/release.yml) (**Release**), which builds macOS (`arm64` + `x86_64` `.dmg`), Windows (`x64` `.zip`), and `SHA256SUMS.txt` on GitHub-hosted runners:

1. **Manual test build / Draft Release**: Open **Actions → Release → Run workflow**:
   - Leave `create_release` unchecked (default) to build and upload 4 artifacts (kept 14 days) without creating a Release.
   - Check `create_release` to produce a Draft Release (leave `release_tag` blank to default to `v<Cargo.toml version>`) for review before publishing.
2. **Tag-triggered Release**:
   - Update `version` in `Cargo.toml`, `CFBundleShortVersionString` / `CFBundleVersion` in `packaging/macos/Info.plist`, and sync `Cargo.lock` with `cargo update -p hipssh --offline`.
   - Push a `v*` tag (tags containing `-` are automatically marked as Pre-release):
     ```sh
     git tag v1.9.0
     git push origin v1.9.0
     ```
   - The workflow verifies version consistency, builds all packages, and publishes the Release using GitHub's built-in `GITHUB_TOKEN` (no extra PAT required).

</details>

## Data Directory & Security

- **macOS**: `~/Library/Application Support/HiPShell`
- **Windows**: `config\` next to `hipshell.exe`

Saved passwords use FinalShell-compatible reversible encryption. Keep this directory private and never commit it to public repositories. For vulnerability reporting and security scope details, see [SECURITY.md](SECURITY.md).

> [!NOTE]
> Most of the code in this repository was written with LLMs. Review it before relying on it and use it at your own risk.

## License & Credits

Licensed under the [MIT License](LICENSE). Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

- Desktop UI is **Made with [Slint](https://slint.dev)** (following Slint Royalty-Free 2.0 attribution terms, or alternatively GPL-3.0-only).
- Icons by [Lucide](https://lucide.dev) (ISC).
- FinalShell password compatibility is based on [MeatShell](https://github.com/yituorou/meatshell) (MIT / Apache-2.0).
