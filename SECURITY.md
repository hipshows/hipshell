# Security Policy

## Supported Versions

Security fixes are provided for the latest release series. Please update to the most recent version on [GitHub Releases](https://github.com/hipshows/hipshell/releases/latest) before reporting an issue.

| Version | Supported |
| ------- | --------- |
| Latest (`1.9.x`) | Yes |
| `< 1.9.0` | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or discussions.

Instead, report them privately via [GitHub Security Advisories](https://github.com/hipshows/hipshell/security/advisories/new) (Private Vulnerability Reporting).

Please include as much of the following as possible:

- Affected HiPShell version and operating system
- Description of the vulnerability and potential impact
- Steps to reproduce or a minimal proof of concept
- Any suggested fix or mitigation, if you have one

As a community-maintained open-source project, reports are handled on a best-effort basis. We aim to acknowledge receipt within a few days and coordinate a fix before public disclosure.

## Security Model & Scope Notes

- **Local Credential Storage**: Saved host passwords use FinalShell-compatible reversible encryption and are stored locally (`~/Library/Application Support/HiPShell` on macOS, or `config\` next to `hipshell.exe` on Windows). Keep this data directory private and never commit or share it publicly.
- **Local MCP Server**: The built-in MCP server listens exclusively on `127.0.0.1` for local requests. Remote hosts are not exposed to AI clients unless explicitly enabled per host; the agent cannot authorize hosts, trust new SSH host keys, or read stored credentials (`sudo`/`su` password prompts are filled locally via `input_admin_password` without sending credentials to the LLM).
- **Prebuilt Releases**: GitHub Release binaries are not yet signed with paid developer certificates. Always verify downloaded archives against `SHA256SUMS.txt` included in each release, or build locally from source.
