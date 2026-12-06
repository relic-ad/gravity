# Repo Boundaries

Keeps operational scripts out of the `gravity` daemon codebase.

## When this applies

- Adding or editing files under `scripts/` or root shell scripts.
- Editing installation, update, or deployment sections in `README.md`.
- Adding systemd units, firewall helpers, or daemon lifecycle wrappers.

## Rules

- **CRITICAL**: NEVER add installation, update, backup, uninstall, or server management shell scripts (e.g., `scripts/gravity.sh`) to `gravity`.
- **NEVER** hardcode install paths (e.g., `/var/lib/gravity`, `/etc/gravity`); the daemon resolves its root directory at runtime.
- **ALWAYS** point `README.md` installation and update sections at the release binaries on `https://github.com/relic-ad/gravity/releases` and at building from source.
