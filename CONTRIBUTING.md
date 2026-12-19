# Contributing to HiPShell

Thank you for your interest in contributing to **HiPShell**! Bug reports, feature suggestions, documentation improvements, and pull requests are all welcome.

## Reporting Bugs and Feature Requests

- Please check [existing issues](https://github.com/hipshows/hipshell/issues) before opening a new one.
- For bug reports, include:
  - Operating system and architecture (e.g., macOS Apple Silicon/Intel, Windows x64)
  - HiPShell version
  - Clear steps to reproduce and expected vs. actual behavior
  - Relevant error output or logs (with credentials, private keys, and server addresses redacted)
- For security vulnerabilities, please **do not** open a public issue. Follow the instructions in [SECURITY.md](SECURITY.md) instead.

## Development Setup

### Prerequisites

- **Rust**: `1.95+` stable toolchain ([rustup.rs](https://rustup.rs)), Rust edition 2024
- **macOS**: Xcode Command Line Tools (`xcode-select --install`), macOS 11.0+
- **Windows**: Visual Studio Build Tools 2022 or newer with the **Desktop development with C++** workload

See the [Building from Source](README.md#building-from-source) section of `README.md` for platform-specific notes and troubleshooting.

### Running Checks and Tests

```sh
# Launch desktop GUI in development mode
cargo run

# Run headless MCP server only
cargo run -- --serve

# Run full compilation checks and unit tests
cargo test

# Check non-GUI core modules without Slint/Skia
cargo check --all-targets --no-default-features

# Run core unit tests without building the GUI
cargo test --no-default-features
```

## Pull Request Guidelines

1. Fork the repository and create a dedicated branch for your change.
2. Keep pull requests focused on a single fix, feature, or documentation update.
3. Run `cargo test` (or `cargo test --no-default-features` for core-only changes) and ensure everything builds cleanly without introducing regressions.
4. Update both `README.md` and `README.zh-CN.md` if your change affects user-facing features, configuration, or MCP tools.
5. Keep commit messages clear and concise.

## License

By contributing to HiPShell, you agree that your contributions will be licensed under the project's [MIT License](LICENSE).
