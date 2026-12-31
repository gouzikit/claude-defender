# Changelog

All notable changes to **Claude Defender** are documented in this file.

## [1.6.1] - 2026-12-31

### Domestic/Overseas DNS Hard-Isolation & Layered Browser DoH (Fixes Domestic Network Outage)
- **Bulletproof `#DIRECT` Domestic DNS & Non-HK AI-Front Priority (`scripts/claude-defender.mjs`)**:
  - `generateClashScript()` now pins `direct-nameserver`, `proxy-server-nameserver`, and `nameserver-policy["geosite:cn,private"]` to pure-IP domestic DoH with explicit `#DIRECT` (`https://223.5.5.5/dns-query#DIRECT`, `https://1.12.12.12/dns-query#DIRECT`), sets `direct-nameserver-follow-policy: false`, strips stale `fallback` / `fallback-filter` and unsafe inherited policies pointing to dead local bridges (e.g. `127.0.0.1:17892`) or non-`DIRECT` proxies (`#US1`), adds top-level domestic DNS `DIRECT` rules + `GEOSITE,cn,DIRECT` / `GEOIP,CN,DIRECT,no-resolve` fallback, and enforces `ip-version: "ipv4"` + `udp: false` on SOCKS5 residential nodes.
  - `AI前置-自动故障转移` now sorts candidates strictly by region priority (`US → JP → SG/TW → other overseas`) and excludes HK/MO/CN nodes when non-HK nodes exist (preventing subscriptions that list `香港` nodes first from locking AI traffic onto HK relays that block or time out AI domains), while `高速冲浪` retains HK nodes for fast non-AI downloads.
  - Overseas domains remain strictly on `1.1.1.1 / 8.8.8.8` DoH with `respect-rules: true` and `ipv6: false` (zero China/HK DNS leak).
- **Layered Browser DoH (`harden --browser`)**:
  - Daily main browsers (Chrome/Edge) now harden WebRTC (`disable_non_proxied_udp`) and disable prefetch/background mode **without** forcing overseas Cloudflare DoH on domestic browsing (preventing domestic site outages when proxies/bridges are stopped and avoiding slow overseas CDN resolution).
  - Added `--restore-main-doh` to reset previously locked overseas DoH on daily browsers back to `automatic` (and `--force-main-doh` for explicit opt-in). Isolated slot browsers (`browser --slot`) continue enforcing strict overseas DoH.
- **Clash Domestic DNS Deadlock Audit (`auditClashDnsConfig` + `audit`)**:
  - Automatically scans active Clash Verge Rev YAML configs during `audit` and emits `BLOCK` if `direct-nameserver` / `proxy-server-nameserver` / `geosite:cn` points to a local loopback bridge (`127.0.0.1:<port>`) or non-`DIRECT` proxy tag, and `WARN` if `direct-nameserver-follow-policy: true` or unpinned domain DoH is detected under `respect-rules: true`.
  - Removed misleading `WARN` on daily browsers using automatic system DNS.

## [1.6.0] - 2026-12-27

### Dedicated AI-Front Double-Hop & Flagship Release Consolidation (`v1.5.2` → `v1.6.0`)
- **Single Dedicated AI-Front Port Double-Hop (`scripts/socks5-http-bridge.mjs`)**:
  - Added `canUseFrontPort`, `connectViaFrontPort`, `frontPort` option on `connectThroughUpstream` / `createSocks5HttpBridge`, and CLI `--front-port <num>`.
  - Strictly forbids Clash daily ports (`7890–7897`), slot line ports (`7898–7904`, `17904`), and loopback upstreams; keeps residential proxy credentials completely out of Clash `Script.js` while failing closed (`502`) if the second-hop residential proxy fails (never falls back to the transit port's exit IP).
- **Field Playbook & Landing Page Refresh (`README.md`, `README.en.md`, `references/redlines-and-checklist.md`)**:
  - Documented why a single non-invasive AI-front port beats borrowing `:7897` or embedding residential credentials in Clash, honest plaintext `http://`/`socks5://` transit boundaries (`https://` / Overseas VPS / Native SSH preferred), RFC 9700 one-shot OAuth short-URL hygiene, and 4-step atomic script patching.
- **Full `v1.6.0` Release Rollup** (since `v1.5.1`): Combines exit-IP verification & native residential VPS SSH onboarding (`v1.5.2`), recursive OOPIF CDP & browser isolation (`v1.5.3`), Windows zero-CDP PID-tree auth for Google OAuth (`v1.5.4`), anti-PID-reuse & `.codex-*/.agy-homes` sandbox hardening (`v1.5.5`), and single AI-front double-hop (`v1.6.0`).

## [1.5.5] - 2026-12-27

### Red-Team Security Hardening
- **Anti-PID-Reuse Peer Guard (`scripts/socks5-http-bridge.mjs`)**: Bound `createWindowsBrowserPeerGuard` cache entries to process creation timestamps (`{ at, until }`) verified on every connection snapshot, locked root start time (`own.started`), cleared `known` cache immediately on root exit, pruned exited root records after 15s (`WIN_PEER_GRACE_MS`), and required `!parent` on ended-root restart handoff.
- **Deep Browser Env Sanitization (`scripts/claude-defender.mjs`)**: Expanded `buildIsolatedBrowserLaunchSpec` to strip `VPSC_*`, `ANTHROPIC_*`, `OPENAI_*`, `CLAUDE_CODE_*`, `CODEX_*`, `SSH_*`, `GIT_*`, `NODE_OPTIONS`, and `*TOKEN*` / `*PASSWORD*` / `*PRIVATE_KEY*` / `*SECRET*` / `*API_KEY*` before launching isolated Chrome/Edge.
- **Workspace Sandbox Guard (`scripts/workspace-sandbox-guard.mjs`)**: Explicitly blocked named `~/.codex-*` and `~/.agy-homes` cross-account directories, and made `resolveCanonical` Fail-Closed on non-`ENOENT` errors (e.g. `EACCES`/`ELOOP`) and dangling symlinks.
- **Residential VPS Least-Privilege SSH (`skills/claude-defender/references/ip-selection-and-audit.md`)**: Added `Match User proxyclient` (`AllowTcpForwarding local`, `PermitListen none`, `AllowAgentForwarding no`, `AllowStreamLocalForwarding no`, `X11Forwarding no`) + `sshd -T -C` verification to the `01-claude-defender.conf` blueprint.

## [1.5.4] - 2026-12-27

### Zero-CDP Windows Browser Isolation (Google OAuth Compatible)
- **Windows PID-Tree Loopback Peer Guard (`scripts/socks5-http-bridge.mjs`, `scripts/claude-defender.mjs`)**:
  - Real-account OAuth testing confirmed that `accounts.google.com` blocks Chromium launched with `--remote-debugging-pipe` as an automated browser.
  - Added `createWindowsBrowserPeerGuard` (verified via `netstat -ano -p TCP` + `Win32_Process` parent chain and monotonic `CreationDate` anti-PID-reuse checks, Fail-Closed `403 Forbidden` for any other local process) and `opts.authorize` support in `createSocks5HttpBridge`.
  - Windows `cmdBrowser` now launches a **100% genuine, zero-CDP browser** (`navigator.webdriver === false`) by default for both plain Clash ports and credentialed / `socks5h://` bridged proxies — passing Google, Claude, Codex, and Antigravity OAuth cleanly.
  - Windows CDP timezone override (`Emulation.setTimezoneOverride`) is now explicitly opt-in via `--cdp-tz` (for non-Google sites only) so `--auto-tz` never breaks Google sign-in.
  - Added comprehensive unit tests for `createWindowsBrowserPeerGuard` + `opts.authorize` + live Windows Chrome E2E verification, and updated `references/redlines-and-checklist.md`.

## [1.5.3] - 2026-12-27

### Isolated Browser & OAuth Hardening
- **Native Windows Chrome Timezone Alignment + Authenticated/SOCKS5H Browser Bridge (`scripts/socks5-http-bridge.mjs`, `scripts/claude-defender.mjs`)**:
  - Added `attachBrowserCdp` over `--remote-debugging-pipe`: recursively auto-attaches `page`, `iframe` (OOPIFs such as Cloudflare Turnstile & Google OAuth), `service_worker`, and `worker` targets so sub-targets never stall on HTTP 407, normalizes `authChallenge.origin` matching, applies `Emulation.setTimezoneOverride` per target (fixing Windows Chromium ignoring `env.TZ`), and isolates transient detached-session errors during OAuth `COOP: same-origin` swaps without killing Chrome while remaining Fail-Closed on corrupted JSON framing.
  - `cmdBrowser` now natively supports `socks5://`, `socks5h://`, and credentialed (`--proxy-file`) upstream proxies via automatic local `socks5-http-bridge` + CDP pipe auth (zero Clash required, zero credentials in argv or profile files), and falls back to Brave / Microsoft Edge if Google Chrome is not installed.
- **Browser Isolation & Exit Guard Fixes (`scripts/claude-defender.mjs`)**:
  - Added `EXCLUDE ::1` to `--host-resolver-rules` (preventing Windows IPv6 localhost OAuth callback failures), `--disable-background-mode`, `--disable-sync`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, and `Local State` `background_mode.enabled = false`.
  - Upgraded `isProfileLockActive` to verify real Windows exclusive `lockfile` holds and POSIX `SingletonLock` PID liveness (eliminating stale crash-file false positives), and tightened `checkIsolatedBrowserExitGuard` to Fail-Closed when an open window lacks valid `defender-exit.json` metadata or holds a stale bridge session.
  - Expanded `cmdRun` env sanitization to strip `CLAUDE_CODE_OAUTH_TOKEN`, `CLAUDE_CODE_OAUTH_REFRESH_TOKEN`, and `CLAUDE_CODE_USE_BEDROCK` / `VERTEX` / `FOUNDRY`.
- **Docs & Regression Tests**: Added OAuth / Windows TZ / OOPIF 407 / IPv6 `::1` troubleshooting to `references/redlines-and-checklist.md` and full unit + real Windows Chrome E2E verification.

## [1.5.2] - 2026-12-26

### Docs & Production Field Playbook
- **New Reference Guide (`skills/claude-defender/references/ip-selection-and-audit.md`)**:
  - **Exit-IP Tiering & Single-DB Myth-Busting**: Explains why commercial static ISP subnets frequently trigger high IPQualityScore (`85–99%`) while remaining clean on AbuseIPDB (`0%`), Scamalytics, and `ip-api`, and defines evidence-based criteria across commercial static ISP proxies, dual-ISP broadcast VPS, and physical residential fiber VPS.
  - **4-Step Genuine Residential Verification**: ASN filtering (excluding cloud/datacenter and Tier-1 transit backbones), ARIN/RIR `DIRECT ALLOCATION` registrant inspection, Netname/Remarks keyword checks, and PTR reverse DNS + `/24` neighbor & multi-DB timezone consistency checks.
  - **Multi-Source Audit Toolbox & Procurement Anti-Patterns**: Curated cross-verification matrix (`ipx.al`, `ip.net.coffee`, `meowvps`, `iplark`, `Check.Place`, `claude-defender gate`), ASN-level variance screening, commercial-enterprise swap warnings, P2P "free residential" risk warnings, and the 50/50 principle ("true residential IP ≠ ban immunity").
  - **Native Residential VPS Minimal-Privilege SSH Onboarding**: Battle-tested workflow for residential ISPs blocking inbound port 22 — Ubuntu 24.04 persistent `ssh.socket` drop-in (`0.0.0.0:<high-port>`), `01-claude-defender.conf` (OpenSSH first-match-wins over `10-*` vendor defaults), zero-shell forwarding account (`restrict,port-forwarding` + `/usr/sbin/nologin`) with Ed25519 host-key pinning, IPv4-Only + BBR + UFW single-port firewall, and mixed US-East/US-West `--auto-tz` slot isolation.
- **Account Lifecycle & KYC Differentiation (`skills/claude-defender/references/account-lifecycle-and-recovery.md`)**: Added same-exit airplane-mode hotspot subscription hygiene, `Free → Pro (1–4 weeks) → Max` ramp discipline, and practical distinction between subscription-time Persona KYC vs post-flag Portal KYC.
- **Clash Front-End & Troubleshooting (`hybrid-whitelist-and-speed.md`, `redlines-and-checklist.md`)**: Documented why `fallback` (`AI前置-自动故障转移`) outperforms `url-test` for chained residential ISPs (preventing trans-Pacific routing regressions and SSE resets), relay-first residential SSH failover, and port-22 residential upstream block troubleshooting.

## [1.5.1] - 2026-12-23

### Security hardening
- WebFetch defaults to public HTTPS with explicit HTTP opt-in and blocks local or reserved IPv4 ranges, IPv6 literals, non-canonical numeric hosts, cloud metadata and internal DNS suffixes. Hook mode performs no local DNS lookup.
- The loopback bridge has a per-instance authentication token, bounded concurrency, connect and idle timeouts, and child-process termination on unexpected bridge failure. Upstream failures remain fail-closed.
- Browser JSON corruption is backed up and reported before any profile write. Empty configuration replacement is never attempted.
- Gate results require a fresh successful exit-IP observation. Proxy credentials stay out of bridge child arguments, logs and display output.
- The VPS bootstrap stores credentialed proxy URLs in a 0600 file and avoids passing them to curl as command-line arguments.

### Docs
- Added a beginner-friendly 3-minute How-To quickstart section to `README.md` (covering `npx skills add`, the zero-backend online Playground, and `audit --html --open` + workspace sandbox installation).

## [1.5.0] - 2026-12-22

### Security (Red-Team Hardened Workspace Sandbox)
- **Fail-Closed Catch-All Matcher (`*`) & `PreSkillShellCommand` (`scripts/workspace-sandbox-guard.mjs`)**: Upgrades hook installation to exec-form (`command` + `args`, `timeout: 10`, `onFailure: "block"`) with `matcher: "*"` so unknown/future file tools are denied by default, adds `PreSkillShellCommand` coverage, blocks `ReadMcpResourceTool` and `WebFetch file://` by default, and enforces an explicit `trustedMcpTools` allowlist for `mcp__*` tools.
- **Deep Shell & Path Anti-Bypass Engine**: Blocks env-var expansions (`$HOME` / `%USERPROFILE%`), `git -C` / `--work-tree` / `--git-dir` external repo jumps, `@file` mentions, inline interpreter escapes (`node -e/-p`, `python -c`, PowerShell `[IO.File]::ReadAllText`), `Glob`/`Grep` `../` patterns, bare junction/symlink names, `/proc/self/environ`, `.npmrc`/`.pypirc`/`.netrc`, `.config/gcloud`, `settings.local.json`, and Loop internal sockets.
- **Immutable Anchor & Read-Only Policy Support**: Anchors dynamic `cwd` mode to `CLAUDE_PROJECT_DIR` / `CLAUDE_DEFENDER_WORKSPACE_ROOT`, supports `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1`, and mounts root-owned `/etc/claude-defender/sandbox-policy.json` in `install/vps-bootstrap.sh` for tamper-proof Linux `bwrap` execution.

## [1.4.1] - 2026-12-22

### Security & Hardening (Cross-Audited from Production Multi-Account Loop + VPS)
- **Auto-Bridge in `run` (`scripts/claude-defender.mjs`)**: Automatically wraps `socks5://`, `socks5h://`, and authenticated (`user:pass`) upstream proxies through an ephemeral loopback `socks5-http-bridge` in `cmdRun`, fixing Claude CLI `UnsupportedProtocol` errors and keeping proxy passwords out of child process environment variables; strips inherited `NO_PROXY` exceptions and locks `NO_PROXY=localhost,127.0.0.1,::1`.
- **Open-Browser Exit Switch Guard (B4)**: `cmdBrowser` now records a password-free SHA-256 exit fingerprint (`defender-exit.json`) and blocks launching an isolated Chrome slot if its existing window is still open on a different proxy exit (preventing Chromium from silently reusing the old IP).
- **Corrupted / BOM `settings.json` Protection (B7)**: `hardenClaudeSettings` safely strips UTF-8 BOM and refuses to overwrite invalid JSON instead of wiping user hooks/plugins.
- **Sanitized Proxy Error Messages (B11) & Port Hardening**: `parseProxyLine` never echoes raw credentials in parse errors and supports `https://` (`tls: true`); `allocatePorts` reserves whitelist ports (`7904` / `17904`); `testTcp` uses `setImmediate` to prevent false timeouts during event-loop stalls.
- **Automated Test Suite (`25/25` passing)**: Added dedicated regression tests for B4, B7, B11, `https://` TLS proxies, and whitelist port reservation.

## [1.4.0] - 2026-12-22

### Added
- **Unified Workspace Sandbox Guard (`scripts/workspace-sandbox-guard.mjs`)**: Zero-dependency Fail-Closed `PreToolUse` hook & policy CLI that confines every Claude Code account slot to its active project workspace (dynamic `cwd` mode or per-slot static `allowlist` mode) plus read-only skill/command/agent/plugin/tool directories. Blocks outside `Read`/`Write`/`Edit`/`Glob`/`Grep`/`Bash` access, `../` and symlink escapes, cross-slot contamination (`.claude-2..N`, `.codex`), sensitive secret/proxy paths (`.credentials.json`, `.claude.json`, `.ssh`, Clash `Script.js`, Loop `node.json`/`node.token`), and self-tampering against `settings.json` or the guard itself. Works uniformly across local Windows/macOS/Linux CLI, local Loop (`VPSCLoop`), and remote Linux VPS (`bwrap`-compatible read-only install under `/usr/local/lib/claude-defender/`).
- **Workspace Sandbox Field Guide (`skills/claude-defender/references/workspace-sandbox-guide.md`)**: Complete setup, per-slot pinning (`policy set`), VPS `bwrap` compatibility, and live verification guide.
- **Automated Sandbox Test Coverage (`scripts/claude-defender.test.mjs`)**: Verifies outside read/write blocking, `../` traversal blocking, cross-slot & credential hard-deny, read-only skill loading, Skill/MCP tool allowance, Bash escape blocking, `allowlist` mode enforcement, idempotent hook installation preserving existing hooks, and byte-for-byte skill mirror parity across all 6 scripts.

### Changed
- **`install/vps-bootstrap.sh`**: Added `--enable-workspace-sandbox` flag to install immutable read-only `workspace-sandbox-guard.mjs` under `/usr/local/lib/claude-defender/` and wire it into all `~/.claude*` slots automatically.

## [1.3.0] - 2026-12-21

### Added
- **Zero-Dependency SOCKS5H / HTTP Local Fail-Closed Bridge (`scripts/socks5-http-bridge.mjs`)**: Converts upstream `http://`, `socks5://`, and `socks5h://` authenticated residential proxies into a clean loopback HTTP `CONNECT` proxy (`127.0.0.1:<port>` or ephemeral `--exec -- <cmd>` wrapper). Fixes Claude Code CLI / Node.js `undici` `UnsupportedProtocol` errors on `socks5://`, resolves DNS strictly remotely at the residential proxy (zero VPS DNS leak), keeps credentials out of child env vars, blocks IPv6 / private / metadata / non-canonical IPs and mail ports (`25/465/587`), injects Claude privacy env vars, and fails closed (`502`) without direct fallback.
- **Remote VPS & Multi-Slot Anti-Ban Auditor (`scripts/vps-exit-audit.mjs`)**: Audits Linux VPS host baselines (IPv6 sysctl, non-UTC timezone, Swap, `sshd` PasswordAuth), Docker coexistence (`daemon.json` `ipv6: false`, live container mount scan flagging `.claude*`/`.codex*`/`/home/worker` leaks, `worker` not in `docker` group, `nftables.conf` global `flush ruleset` conflict), `settings.json` proxy-override & corrupted/BOM JSON detection, normalized cross-slot duplicate proxy detection (`localhost` vs `127.0.0.1` + trailing slashes), live multi-slot residential IPv4 exit verification, and `--retire-check` pre-expiry credential wipe checklists.
- **Production VPS Anti-Ban Field Guide (`skills/claude-defender/references/vps-remote-guide.md`)**: Comprehensive playbook absorbing real-world multi-account execution node lessons: dedicated vCPU & zero-steal stress testing, cross-coast latency vs exit-timezone alignment, cross-machine 1-account-1-IP discipline, 7 hidden non-execution leak vectors (OAuth login, quota/status checks, config parse errors, `settings.json` overrides, terminal-resume commands, open Chrome reuse), Option C (`bwrap` for accounts + Docker `aux.slice` for auxiliary FFmpeg/Playwright workloads with Docker-safe `nftables`), least-privilege `ssh -R` reverse tunnels, and pre-expiry VPS wipe procedures.

### Changed
- **Upgraded `install/vps-bootstrap.sh`**: Added `--force-swap`, `nofile 65535` limits, lockout-safe `--harden-ssh` (verifies non-empty `authorized_keys` + `sshd -t` before disabling password auth), `--docker-coexist` (`aux.slice` cgroup cap, `/etc/docker/daemon.json` `"ipv6": false`, Docker-safe independent `nftables` table with `--block-proxy-ips` forward guard), and `socks5h://` bridge integration.
- **Expanded Automated Test Suite (`scripts/claude-defender.test.mjs`)**: Added end-to-end unit tests with live mock authenticated SOCKS5 & HTTP upstream proxies, Fail-Closed `502` / `403` / `405` verification, `vps-exit-audit` checks, and byte-for-byte mirror parity verification for all scripts in `skills/claude-defender/scripts/`.

## [1.2.0] - 2026-12-20

### Added
- **IPv4-Only Whitelist Guard (`scripts/whitelist-ipv4-guard.mjs`)**: Zero-dependency local HTTP CONNECT + SOCKS5 guard that resolves domains strictly via IPv4 (`Type A`) over upstream DoH (`1.1.1.1` / `8.8.8.8`), blocks raw IPv6 targets, and solves the dual-stack remote SSH IPv6 drift trap (e.g., Linode RIPE `2a01:*` egress).
- **Tier-Based Whitelist Auto-Allocator (`scripts/sync-tier-whitelist.mjs`)**: Automatically assigns the dedicated whitelist exit (`:7904`) to the highest-tier Claude account (`max_20x > max_5x > enterprise > team > max > pro`) while preserving strict 1-account-1-IP isolation and anti-flapping across Loop & Defender manifests (never reads/logs OAuth tokens).
- **Hybrid Whitelist + Multi-ISP + High-Speed Guide (`skills/claude-defender/references/hybrid-whitelist-and-speed.md`)**: Full architecture and battle-tested lessons covering dual-branch end-to-end SSH failover (`Direct` ↔ `Airport Relay` with identical exit IP), Mihomo `sniffer.override-destination: false`, `高速冲浪` split routing, `GITHUB-EXIT` protection, and remote desktop `DIRECT` rules.

### Changed
- **`generateClashScript` (`scripts/claude-defender.mjs`)**: Upgraded with optional double-hop SSH whitelist dual-branch failover, `高速冲浪` + `高速冲浪-自动测速`, `GITHUB-EXIT`, `override-destination: false`, and remote desktop direct rules.
- **`probeProxy` & `discoverClaudeSlots`**: Added remote IPv6 detection warning (`isIPv6` / `ipv6Warn`) and excluded non-account plugin directories (`history-archive`, `mem`, `defender`) from slot discovery.

## [1.1.0] - 2026-12-20

### Added
- **Interactive Web Playground (`docs/index.html`)**: Zero-backend GitHub Pages demo featuring a 30-second route recommender, client-side Clash Verge script generator, and audit dashboard preview.
- **English Documentation (`README.en.md`)**: Full English README with dark tech cover (`assets/banner-en.jpg`) and bidirectional language switcher.
- **HTML Audit Dashboard (`audit --html --open`)**: Zero-dependency dark single-file audit report with SVG score gauge and XSS-safe rendering.
- **Docker Lightweight Multi-Slot Isolation (`install/docker/`)**: `Dockerfile`, `docker-compose.yml`, Fail-Closed `entrypoint.sh`, and Windows/macOS/Linux one-click launchers.
- **Per-Project Auto-Slot (`.claude-slot`) & `SessionStart` Sentinel Hook (`install-hook` / `session-guard`)**: Automatically binds repository directories to slots and warns immediately if native `claude` is launched without isolation.
- **Zero-Clash SSH SOCKS5 Tunnel (`tunnel`)**: Lightweight alternative for users with a single clean overseas VPS.
- **Ready-to-Use Examples (`examples/`)**: Sample `proxies.example.txt` and `.claude-slot.example` for 2-minute onboarding.

## [1.0.0] - 2026-12-19

### Added
- **Agent Skill (`skills/claude-defender/`)**: 4-stage workflow, tiered authorization (Tier 0 / Tier 1 / Tier 2), and 6 deep-dive reference guides covering Local Multi-Slot, Light VM, Overseas VPS, Firewall/IPv4-Only Kill-Switch, Account Lifecycle/Recovery, and Anti-Ban Redlines.
- **Zero-Dependency Cross-Platform CLI (`scripts/claude-defender.mjs`)**: `wizard`, `audit`, `probe`, `gate`, `clash`, `slots`, `shell-init`, `harden`, `browser`, `run`, `cleanup`, and `killswitch-plan`.
- **One-Click Installers (`install/`)**: `local-setup.ps1`, `local-setup.sh`, `vm-bootstrap.sh`, `vm-reset-identity.sh`, and `vps-bootstrap.sh`.
- **Automated Test Suite (`scripts/claude-defender.test.mjs`)**: Built-in `node:test` verification covering CLI, Clash script VM execution, Fail-Closed gate, Chrome/Claude hardening, hooks, and installer parity.
