# Volume Filesystem Security

Enforces symlink-safe containment whenever the root daemon reads, writes, or traverses untrusted server volume paths.

## When this applies

- Reading, writing, creating, deleting, chowning, or sizing files inside a server volume (`src/server_lifecycle.rs`, `src/volume_fs.rs`, `src/config.rs`, `src/sftp.rs`, `src/api/filesystem.rs`, `src/api/backups.rs`).
- Modifying config file application (`apply_config_file_actions`), `write_eula_file`, or `install.log` handling.

## Rules

- **CRITICAL**: NEVER use `safe_join_relative()` or `volume_path.join(...)` directly for daemon file reads/writes inside a server volume. Container processes (UID 1000) control the volume and can plant symlinks to host paths such as `/etc/...`.
- **CRITICAL**: ALWAYS open, create, or unlink volume files through `crate::volume_fs` (`openat` with `O_NOFOLLOW | O_CLOEXEC`, `O_DIRECTORY` on every parent component, and `O_NONBLOCK` + `is_file()` verification before truncation).
- **CRITICAL**: NEVER follow symlinks during recursive volume scans or permission resets (`directory_size` must use `std::fs::symlink_metadata` and skip symlinks; `chown` must pass `-Rh` on Linux).
- **ALWAYS** keep `safe_join_relative()` documented as lexical-only and pair any path-based operations with descriptor-based `volume_fs` checks rather than relying on `fs::canonicalize()` alone (which is vulnerable to TOCTOU).
- **NEVER** merge changes touching volume file paths without Unix regression tests covering direct symlinks, symlinked parent directories, dangling symlinks, and relative traversal links.
