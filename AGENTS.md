# Gravity

Rust node daemon for Relic Cloud (fork of skyportsh/skyportd). Manages Docker containers, console/stats WebSockets, SFTP, backups, and workflows on game server nodes.

## Tech Stack

- Rust 1.85 (`edition = "2024"`), tokio, axum, rusqlite (WAL), russh, rustls

## Commands

- `cargo test` - Run unit and integration tests (no Docker required)
- `cargo test -- --ignored` - Run Docker integration tests
- `cargo build --release` - Build release binary
- `cargo clippy` - Run lints

## Rules

The detailed rules live in `.agents/rules/`. Read the relevant file before acting:

- **Heartbeat & System Telemetry** - [.agents/rules/heartbeat-telemetry.md](.agents/rules/heartbeat-telemetry.md) - Cached non-PII host/Docker metrics on `HeartbeatRequest` and short Docker probe timeouts
- **Protocol Versioning** - [.agents/rules/protocol-versioning.md](.agents/rules/protocol-versioning.md) - Integer `PROTOCOL_VERSION` contract, decoupled `Cargo.toml` releases, and wire compatibility checks
- **Repo Boundaries** - [.agents/rules/repo-boundaries.md](.agents/rules/repo-boundaries.md) - No install/update/systemd scripts in this repository
- **Volume Filesystem Security** - [.agents/rules/volume-filesystem-security.md](.agents/rules/volume-filesystem-security.md) - Symlink-safe fd-relative volume I/O and containment rules

## Universal Rules

- **CRITICAL**: NEVER add installation, update, migration, or systemd management shell scripts to this repository.
- **ALWAYS** keep `README.md` installation/update sections pointing to the release binaries at `https://github.com/relic-ad/gravity/releases` and building from source.
- **NEVER** rename the `X-Skyport-*` HTTP headers: they are wire-protocol identifiers shared with other daemons.
