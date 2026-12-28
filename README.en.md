<div align="center">

<img width="1920" alt="Claude Defender" src="assets/banner-en.jpg" />

# Claude Defender

**Multi-account exit isolation, preflight leak checks, and workspace sandboxing for Claude Code (CLI + Agent Skill).**

<p>
  <a href="https://github.com/gouzikit/claude-defender/stargazers"><img alt="GitHub Stars" src="https://img.shields.io/github/stars/gouzikit/claude-defender?style=social" /></a>
  <a href="https://github.com/gouzikit/claude-defender/network/members"><img alt="GitHub Forks" src="https://img.shields.io/github/forks/gouzikit/claude-defender?style=social" /></a>
  <a href="https://github.com/gouzikit/claude-defender/releases/latest"><img alt="Latest Release" src="https://img.shields.io/github/v/release/gouzikit/claude-defender?style=flat-square&color=10B981" /></a>
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" /></a>
  <img alt="Node.js 18+" src="https://img.shields.io/badge/Node.js-18%2B-339933?style=flat-square" />
  <img alt="Zero Dependencies" src="https://img.shields.io/badge/Deps-0-0EA5E9?style=flat-square" />
</p>

<p>
  <a href="README.md">简体中文</a> · <b>English</b> ·
  <a href="https://gouzikit.github.io/claude-defender/">Online Config Generator</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="https://github.com/gouzikit/claude-defender/discussions">Discussions</a>
</p>

</div>

Claude Defender isolates multiple Claude Code accounts across Windows, macOS, Linux, Docker, and remote VPS hosts. The core CLI uses only the Node.js 18+ standard library (zero npm dependencies) and also ships as a standard Agent Skill for Claude Code, Antigravity, Codex, and Cursor.

<p align="center"><b>Official Recommended Gateway · Gouzi API</b></p>

<p align="center">
  <a href="https://gouziapi.com">
    <img src="assets/gouziapi-banner-en.png" width="760" alt="Gouzi API — Native Multi-Protocol AI Gateway" />
  </a>
</p>

<p><sub>Operated by the author: <a href="https://gouziapi.com"><b>Gouzi API</b></a> (<code>gouziapi.com</code>) — a Silicon Valley direct multi-protocol gateway for Claude Code, Codex CLI, and Cursor. Dedicated native channels for Anthropic (<code>/v1/messages</code>), OpenAI, and Gemini with full Prompt Caching and Thinking passthrough, dual-upstream failover, and pay-as-you-go launch pricing (<b>¥6.0 per $1.00</b>, no monthly subscription).</sub></p>

<p align="center">
  <img width="860" alt="Claude Defender Terminal Audit" src="assets/demo-terminal.svg" />
</p>

---

## Quick Start

### Install as an Agent Skill

```bash
npx skills add gouzikit/claude-defender
```

Ask your assistant to run a read-only audit first (`audit --json` / `--dry-run`). No host network or browser settings are modified without confirmation.

### Run the Standalone CLI (Node.js >= 18)

```bash
git clone https://github.com/gouzikit/claude-defender.git
cd claude-defender

# 1. Read-only health check + dark HTML report
node scripts/claude-defender.mjs audit --ports 7898,7901 --html --open

# 2. Interactive setup wizard (Local / VM / VPS)
node scripts/claude-defender.mjs wizard

# 3. Optional: install PreToolUse workspace sandbox hooks across ~/.claude*
node scripts/workspace-sandbox-guard.mjs install --apply
```

---

## Deployment Modes

| Mode | Best For | Entry Point |
| :--- | :--- | :--- |
| **Local Multi-Slot** | Daily dev on one workstation (1–10 slots) | `install/local-setup.ps1` / `install/local-setup.sh` |
| **Docker Cells** | Per-slot container isolation with existing Docker | `install/docker/docker-launch.sh` / `.ps1` |
| **Linux VM** | Separate OS fingerprint and clean snapshots | `sudo bash install/vm-bootstrap.sh` |
| **Overseas VPS** | 24/7 headless dev or native residential VPS | `sudo bash install/vps-bootstrap.sh` |

> No hardcoded IPs or credentials live in this repository. Slot-to-proxy mappings stay local in `~/.claude-defender/accounts.json` (`0600` on POSIX).

---

## What It Enforces

- **1 Account = 1 Exit + Fail-Closed Gate**: Each slot gets its own `CLAUDE_CONFIG_DIR` and local proxy port. Preflight checks verify TCP reachability, live exit IP, country, cross-slot IP uniqueness, and zero public IPv6 before launching.
- **Zero-CDP Isolated Browsers**: Launches dedicated `--user-data-dir` Chrome/Brave/Edge profiles with background mode, Edge Startup Boost, and non-proxied WebRTC UDP disabled, plus automatic timezone/language alignment. On Windows, peer auth uses TCP/Win32 process-tree creation-time checks instead of `--remote-debugging-pipe` so Google OAuth flows are not rejected.
- **Local Double-Hop Proxy Bridge**: `socks5-http-bridge.mjs` turns `socks5h://` or authenticated HTTP proxies into a local loopback HTTP endpoint (preventing `UnsupportedProtocol` errors and keeping credentials out of child env vars). Supports `--front-port` double-hop dialing through a single dedicated AI front port while rejecting shared daily ports (`7890–7904`).
- **Workspace Sandbox Hook**: `workspace-sandbox-guard.mjs` confines tool calls to the active project root and blocks access to peer slots (`.claude-*`, `.codex-*`, `.agy-homes`, `.ssh`) and dangling symlinks.
- **Tiered Authorization**: Read-only audits (Tier 0) run immediately; user-scoped config writes (Tier 1) create `.bak-*` backups; OS/network changes (Tier 2) require explicit confirmation.

See [CHANGELOG.md](CHANGELOG.md) and [SECURITY-HARDENING-1.5.1.md](SECURITY-HARDENING-1.5.1.md) for full release notes.

---

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `wizard` | Interactive setup for Local / VM / VPS |
| `audit [--ports ...] [--json] [--html [file]] [--open]` | Read-only security audit and HTML dashboard |
| `probe --proxy <url1,url2>` | Live exit IP, timezone, Cloudflare PoP, and collision check |
| `gate --proxy <url> [--peers <urls>]` | Fail-Closed preflight gate (`0` pass, `1` fail, `2` collision) |
| `clash --in <file> --out <Script.js> [--save-manifest]` | Generate anti-leak Clash Verge / Mihomo script |
| `harden [--browser] [--dry-run]` | Disable CLI telemetry and harden browser DoH/WebRTC |
| `browser --slot <name> --strict --auto-tz` | Launch isolated browser bound to slot exit |
| `run --slot <name> --strict --auto-tz --tool claude` | Launch isolated Claude Code / Codex session |
| `install-hook --apply` | Install `SessionStart` anti-leak hook |
| `tunnel --host user@vps --port 7898` | Zero-Clash SSH dynamic SOCKS5 tunnel |
| `cleanup --slot <name> [--dry-run \| --apply]` | Reversibly archive a retired slot |
| `killswitch-plan` | Print IPv4-only and OS firewall rules with rollback |

Run tests:

```bash
node --test scripts/claude-defender.test.mjs
```

---

## ☕ Support the Author

Maintained independently in spare time. Support on Afdian or try the author's API gateway:

<table>
<tr>
<td align="center" width="50%">
<a href="https://afdian.com/a/gouzikit" target="_blank">
<img src="assets/afdian-button.png" width="260" alt="Support GouziKit on Afdian" />
</a><br />
<b>Afdian · <a href="https://afdian.com/a/gouzikit">afdian.com/a/gouzikit</a></b>
</td>
<td align="center" width="50%">
<a href="https://gouziapi.com" target="_blank">
<img src="assets/gouziapi-banner-en.png" width="320" alt="Gouzi API" />
</a><br />
<b>Author's Gateway · <a href="https://gouziapi.com">gouziapi.com</a></b>
</td>
</tr>
</table>

---

## Acknowledgments

Companion workbench: [Loop](https://github.com/gouzikit/loop). Inspired by [Claude-Guardian](https://github.com/Claude-Guardian/Claude-Guardian), [Claude-Cage](https://github.com/Lee-xeo/Claude-Cage), [GoldCage](https://github.com/jidouqie/goldcage), [claude-swap](https://github.com/realiti4/claude-swap), [Claude-Shield](https://github.com/CACEB001/Claude-Shield), and the [LINUX DO](https://linux.do) community.

---

## ⭐ Star History

<a href="https://www.repostars.dev/?repos=gouzikit%2Fclaude-defender&theme=ocean">
  <img alt="Star History Chart" src="https://www.repostars.dev/api/embed?repo=gouzikit/claude-defender&theme=ocean" />
</a>

---

## License

[MIT License](LICENSE). Intended for network hygiene and local environment isolation of legitimate personal accounts.
