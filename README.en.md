<div align="center">

<img width="1920" alt="Claude Defender — Multi-Account Isolation, Fail-Closed Proxy Gate & Zero-Leak Shield" src="assets/banner-en.jpg" />

# 🛡️ Claude Defender

**Multi-account isolation & anti-ban toolkit for Claude / Claude Code: 1 Account = 1 Dedicated Static Residential IP, Evidence-Gated Fail-Closed, Zero DNS/WebRTC/IPv6/Telemetry Leaks.**

Interactive Wizard · Local / Docker / VM / VPS One-Click Installers · Fail-Closed Evidence Gate · HTML Audit Dashboard · Agent Skill Ready

<p>
  <a href="https://github.com/gouzikit/claude-defender/stargazers"><img alt="GitHub Stars" src="https://img.shields.io/github/stars/gouzikit/claude-defender?style=flat-square&logo=github&color=E8956B" /></a>
  <a href="https://github.com/gouzikit/claude-defender/actions/workflows/ci.yml"><img alt="CI Status" src="https://img.shields.io/github/actions/workflow/status/gouzikit/claude-defender/ci.yml?style=flat-square&logo=githubactions&logoColor=white&label=CI" /></a>
  <a href="https://github.com/gouzikit/claude-defender/releases/latest"><img alt="Latest Release" src="https://img.shields.io/github/v/release/gouzikit/claude-defender?style=flat-square&color=10B981" /></a>
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" /></a>
  <img alt="Node.js 18+" src="https://img.shields.io/badge/Node.js-18%2B-339933?style=flat-square&logo=nodedotjs&logoColor=white" />
  <img alt="Zero Dependencies" src="https://img.shields.io/badge/Dependencies-0-0EA5E9?style=flat-square" />
  <img alt="Agent Skill Ready" src="https://img.shields.io/badge/Agent%20Skill-Ready-8B5CF6?style=flat-square" />
</p>

<p>
  <img alt="Windows" src="https://img.shields.io/badge/Windows-0078D4?style=flat-square&logo=windows&logoColor=white" />
  <img alt="macOS" src="https://img.shields.io/badge/macOS-000000?style=flat-square&logo=apple&logoColor=white" />
  <img alt="Linux" src="https://img.shields.io/badge/Linux-334155?style=flat-square&logo=linux&logoColor=white" />
  <img alt="Docker" src="https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white" />
</p>

<p>
  <a href="README.md">简体中文</a> · <b>English</b> ·
  <a href="https://gouzikit.github.io/claude-defender/">🌐 Online Playground</a> ·
  <a href="https://github.com/gouzikit/claude-defender/discussions">💬 Discussions</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center"><b>Official Recommended Gateway · Gouzi API</b></p>

<p align="center">
  <a href="https://gouziapi.com">
    <img src="assets/gouziapi-banner-en.png" width="760" alt="Gouzi API — Native Multi-Protocol AI Gateway for Claude Code, Codex & Cursor" />
  </a>
</p>

<p align="left"><sub>Maintained by the author: <a href="https://gouziapi.com"><b>Gouzi API</b></a> (<code>gouziapi.com</code>) — a Silicon Valley direct native multi-protocol gateway built for Claude Code, Codex CLI, Cursor, and production apps. Dedicated Anthropic (<code>/v1/messages</code>), OpenAI, and Gemini channels with full Prompt Caching &amp; Thinking passthrough, dual-upstream automatic failover, and pay-as-you-go launch pricing (<b>¥6.0 per $1.00</b>, no monthly subscription).</sub></p>

<p>
  <img width="880" alt="Claude Defender Live Terminal Audit Demo" src="assets/demo-terminal.svg" />
</p>

</div>

---

<table>
  <tr>
    <td width="220" align="center">
      <img src="assets/mascot.jpg" alt="Claude Defender Mascot" width="200" />
    </td>
    <td>
      <ul>
        <li>🤖 <b>Standard Agent Skill</b> (<code>skills/claude-defender/</code>): Works out of the box with <b>Claude Code, Antigravity, Codex, and Cursor</b>. Guides users through read-only auditing, route selection, tiered authorization (Tier 0/1/2), and evidence-gated verification.</li>
        <li>🧙 <b>Interactive Wizard &amp; One-Click Installers</b> (<code>wizard</code> + <code>install/</code>): Ready-to-run setups for <b>Local Multi-Slot (Win/macOS/Linux)</b>, <b>Docker Isolated Cells</b>, <b>Lightweight Linux VMs</b>, and <b>Dedicated Overseas VPS</b> — all supporting <code>--dry-run</code>.</li>
        <li>⚡ <b>Zero-Dependency Node.js CLI</b> (<code>scripts/claude-defender.mjs</code>): Pure Node 18+ stdlib, zero <code>npm install</code>. Includes dark HTML audit dashboard, Fail-Closed proxy gate, Clash Verge / Mihomo generator, per-project <code>.claude-slot</code>, <code>SessionStart</code> sentinel hooks, and zero-Clash SSH SOCKS5 tunneling.</li>
        <li>🛡️ <b>v1.2 Hybrid Whitelist Suite</b> (<code>whitelist-ipv4-guard.mjs</code> + <code>sync-tier-whitelist.mjs</code>): Dual-branch Direct/Relay end-to-end auto-failover for double-hop SSH whitelist lines, local IPv4-Only DoH guard blocking remote dual-stack IPv6 drift, and tier-based automatic whitelist allocation (<code>Max 20x &gt; Max 5x &gt; Pro</code>) with strict 1-account-1-IP enforcement.</li>
        <li>🚀 <b>v1.3 Production VPS Hardening Suite</b> (<code>socks5-http-bridge.mjs</code> + <code>vps-exit-audit.mjs</code> + hardened <code>vps-bootstrap.sh</code>): Zero-dependency loopback HTTP bridge fixing <code>socks5://</code> <code>UnsupportedProtocol</code> in Claude CLI with remote DNS resolution and Fail-Closed 502 blocking, Docker coexistence guardrails (<code>aux.slice</code> cgroup cap + Docker-safe <code>nftables</code> table blocking containers from touching static ISP IPs + live container mount leak audit), and VPS retirement credential checks.</li>
        <li>🔒 <b>v1.5 Red-Team Hardened Workspace Sandbox</b> (<code>workspace-sandbox-guard.mjs</code>): Catch-all <code>matcher: "*"</code> + <code>PreSkillShellCommand</code> + <code>onFailure: "block"</code> Fail-Closed sandbox with explicit <code>trustedMcpTools</code> allowlisting, blocking <code>ReadMcpResourceTool</code>, <code>WebFetch file://</code>, shell env expansions, <code>git -C</code>, <code>node -e</code>, cross-slot dirs, and secrets across Local CLI, Loop, and Linux VPS (<code>bwrap</code> read-only immutable policy).</li>
        <li>🧭 <b>v1.5.2 Exit-IP Verification &amp; Native Residential VPS Playbook</b> (<code>references/ip-selection-and-audit.md</code>): 4-step ASN/RDAP/Netname/PTR + <code>/24</code> neighbor verification to distinguish true residential lines from leased commercial blocks, multi-source cross-checking (avoiding single-DB IPQS tunnel vision), Ubuntu 24.04 <code>ssh.socket</code> high-port migration, <code>01-*</code> first-match OpenSSH hardening with least-privilege <code>Match User</code> local-only TCP forwarding, Clash <code>fallback</code> vs <code>url-test</code> telemetry, and mixed US-East/US-West <code>--auto-tz</code> multi-slot operation.</li>
        <li>🌐 <b>v1.6.0 Zero-CDP Isolated Browser &amp; Single AI-Front Double-Hop Engine</b> (<code>claude-defender.mjs</code> + <code>socks5-http-bridge.mjs</code> + <code>workspace-sandbox-guard.mjs</code>): Windows isolated browsers run <b>without <code>--remote-debugging-pipe</code></b> using anti-PID-reuse TCP/<code>Win32_Process</code> peer verification (passing Google, Claude, Codex, and Antigravity OAuth cleanly with Chrome/Brave/Edge fallback, <code>EXCLUDE ::1</code>, WebRTC/sync/Startup-Boost lockouts, and deep host env sanitization); <code>socks5-http-bridge</code> adds <code>--front-port</code> dedicated AI-front double-hop dialing (strictly forbidding Clash daily/slot ports <code>7890–7904</code> so residential credentials never enter Clash config); workspace sandbox explicitly guards named <code>~/.codex-*</code> &amp; <code>~/.agy-homes</code> and fails closed on dangling symlinks.</li>
      </ul>
    </td>
  </tr>
</table>

> [!IMPORTANT]
> **Zero-PII Guarantee**: This repository contains zero hardcoded IPs, credentials, or personal data. Local slot-to-proxy mappings are stored solely on your machine in `~/.claude-defender/accounts.json` (`0600` on POSIX).

---

## 🎯 Pick Your Mode in 30 Seconds

| Use Case | Recommended Mode | Overhead | Isolation | One-Line Start |
| :--- | :--- | :---: | :---: | :--- |
| Daily multi-account coding on your main machine (1–10 slots) | 🅰️ **Local Multi-Slot** (Default) | Minimal | ⭐⭐⭐⭐ | `node scripts/claude-defender.mjs wizard` |
| Already have Docker / OrbStack, want per-slot containers | 🐳 **Docker Cells** (`install/docker/`) | Low | ⭐⭐⭐⭐⭐ | `bash install/docker/docker-launch.sh --slot 2` |
| Need full OS/kernel fingerprint separation from host | 🅱️ **Lightweight VM** | Medium | ⭐⭐⭐⭐⭐ | `sudo bash install/vm-bootstrap.sh --enable-killswitch` |
| 24/7 headless remote dev / mobile access | 🅲 **Overseas VPS** | 0 local | ⭐⭐⭐⭐⭐ | `sudo bash install/vps-bootstrap.sh --mode native --enable-ufw` |

---

## 🚀 Quick Start (Under 2 Minutes)

### Option 1: Install as an Agent Skill (Recommended)

```bash
npx skills add gouzikit/claude-defender
```

Then ask your AI assistant: *"Audit my machine with claude-defender and set up isolated multi-account routing."*

### Option 2: Standalone Zero-Dependency CLI (Node.js >= 18)

```bash
git clone https://github.com/gouzikit/claude-defender.git
cd claude-defender

# 1. Interactive wizard (auto-audit + guides you through Local / VM / VPS)
node scripts/claude-defender.mjs wizard

# 2. Generate dark HTML security audit report & open in browser
node scripts/claude-defender.mjs audit --ports 7898,7901,7902 --html --open

# 3. Generate Clash Verge / Mihomo script from sample template
cp examples/proxies.example.txt proxies.txt   # edit with your own static ISP proxies
node scripts/claude-defender.mjs clash --in proxies.txt --out Script.js --save-manifest

# 4. Harden telemetry & install SessionStart anti-leak sentinel hook
node scripts/claude-defender.mjs harden
node scripts/claude-defender.mjs install-hook --apply

# 5. Launch Fail-Closed isolated Chrome & Claude Code with auto-TZ & language alignment
node scripts/claude-defender.mjs browser --slot 2 --strict --auto-tz
node scripts/claude-defender.mjs run --slot 2 --strict --auto-tz --tool claude
```

### Option 3: Zero-Clash SSH SOCKS5 Tunnel (If you only have 1 clean VPS)

```bash
node scripts/claude-defender.mjs tunnel --host ubuntu@203.0.113.10 --port 7898 --slot default --save-manifest
```

---

## 🛠️ CLI Command Reference

| Command | Purpose |
| :--- | :--- |
| `wizard` | Interactive beginner setup wizard for Local / VM / VPS |
| `audit [--ports ...] [--json] [--html [file]] [--open]` | Full local health audit + risk score + offline dark HTML dashboard |
| `probe --proxy <url1,url2> [--json]` | Probe real exit IP, country, timezone, Cloudflare PoP & IP collision check |
| `gate --proxy <url> [--peers <urls>] [--require-tz-match]` | Fail-Closed preflight gate (`0` pass, `1` fail/leak, `2` IP collision) |
| `clash --in <file> --out <Script.js> [--save-manifest]` | Generate Clash Verge / Mihomo multi-port anti-leak global script |
| `slots list \| set \| remove` | Manage local `~/.claude-defender/accounts.json` slot bindings |
| `shell-init [--shell pwsh\|bash\|zsh] [--apply]` | Idempotently install `claude1..N`, `claude-auto`, `claude-web`, `claude-audit` |
| `harden [--browser] [--dry-run]` | Disable Claude CLI telemetry & harden Chrome/Edge DoH + WebRTC across all profiles |
| `install-hook [--dry-run \| --apply]` | Install native Claude Code `SessionStart` anti-leak sentinel hook |
| `tunnel --host user@vps [--port 7898] [--save-manifest]` | Spin up a zero-Clash SSH dynamic SOCKS5 tunnel |
| `browser [--slot <name>] [--strict] [--auto-tz]` | Open isolated `--user-data-dir` Chrome (auto-reads `.claude-slot`) |
| `run [--slot <name>] [--strict] [--auto-tz]` | Fail-Closed launcher for Claude Code / Codex (auto-reads `.claude-slot`) |
| `cleanup --slot <name> [--dry-run \| --apply]` | Reversibly archive deprecated/flagged slot dirs into `~/.claude-defender/archive/` |
| `killswitch-plan [--os win\|mac\|linux]` | Read-only generator for IPv4-only & OS firewall Kill-Switch commands with rollback |

---

## 🧪 Run Tests

```bash
node --test scripts/claude-defender.test.mjs
```

---

## 🙏 Acknowledgments

Inspired by and learning from awesome community open-source projects:
[Claude-Guardian](https://github.com/Claude-Guardian/Claude-Guardian) · [Claude-Cage](https://github.com/Lee-xeo/Claude-Cage) · [GoldCage](https://github.com/jidouqie/goldcage) · [claude-swap](https://github.com/realiti4/claude-swap) · [Claude-Shield](https://github.com/CACEB001/Claude-Shield) · [Loop](https://github.com/gouzikit/loop) · [LINUX DO Community](https://linux.do)

---

## ☕ Support the Author

If Claude Defender saves you troubleshooting time or keeps your accounts safe, your support keeps this project maintained ❤️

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
<img src="assets/gouziapi-banner-en.png" width="320" alt="Gouzi API Native Multi-Protocol AI Gateway" />
</a><br />
<b>Try the Author's Gateway · <a href="https://gouziapi.com">gouziapi.com</a></b>
</td>
</tr>
</table>

---

## ⭐ Star History

<a href="https://www.repostars.dev/?repos=gouzikit%2Fclaude-defender&theme=ocean">
  <img alt="Star History Chart" src="https://www.repostars.dev/api/embed?repo=gouzikit/claude-defender&theme=ocean" />
</a>

## 📄 License

Released under the [MIT License](LICENSE). If this saves you time or protects your accounts, consider giving it a ⭐ Star!

---

## 🐾 GouziKit Suite（More Tools by [@gouzikit](https://github.com/gouzikit)）

Building practical, zero-bloat open-source infrastructure for AI coding:

| Project | Purpose | How They Work Together |
| :--- | :--- | :--- |
| 🛡️ **[claude-defender](https://github.com/gouzikit/claude-defender)** (this repo) | Multi-account isolation, IPv4-only whitelist guard, Fail-Closed gate & Agent Skill | Enforces `1 Account = 1 Clean IP` + zero DNS/WebRTC/IPv6/telemetry leaks |
| 🔄 **[loop](https://github.com/gouzikit/loop)** | Multi-account AI coding orchestrator, quota rotation & cross-device console | Plugs straight into `claude-defender`'s isolated local ports for hands-free rotation |

> ✨ Follow **[@gouzikit](https://github.com/gouzikit)** for weekly zero-bloat AI coding tools & Agent Skills!
