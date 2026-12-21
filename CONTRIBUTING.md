# Contributing to Claude Defender

Thank you for helping make **Claude Defender** safer and easier to use!

## Core Principles

1. **Zero npm runtime dependencies**: Core scripts (`scripts/*.mjs`) must rely only on Node.js 18+ built-in modules.
2. **Zero PII / Zero hardcoded secrets**: Never commit personal IPs, proxy passwords, SSH keys, or OAuth tokens. Use RFC 5737 documentation IPs (`198.51.100.x`, `203.0.113.x`) in tests and examples.
3. **Fail-Closed & Reversible**: Any destructive or config-mutating action must support `--dry-run` and create `.bak-*` backups before writing.
4. **Skill Parity**: If you edit `scripts/claude-defender.mjs`, `scripts/whitelist-ipv4-guard.mjs`, or `scripts/sync-tier-whitelist.mjs`, mirror the updated file into `skills/claude-defender/scripts/` (verified by unit tests).

## Local Verification

```bash
node --check scripts/claude-defender.mjs
node --test scripts/claude-defender.test.mjs
```

## Looking for a Place to Start?

Check open [`good first issue`](https://github.com/gouzikit/claude-defender/labels/good%20first%20issue) tickets or open a topic in [GitHub Discussions](https://github.com/gouzikit/claude-defender/discussions).
