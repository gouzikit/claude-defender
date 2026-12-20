# Changelog

All notable changes to **Claude Defender** are documented in this file.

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
