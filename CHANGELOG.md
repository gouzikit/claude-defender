# Changelog

All notable changes to **Claude Defender** are documented in this file.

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
