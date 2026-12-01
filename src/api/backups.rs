use anyhow::{Context, Result};
use axum::extract::{Json, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use serde::Deserialize;
use tracing::{info, warn};

use std::io::Read;
use std::path::{Component, Path as StdPath, PathBuf};

use anyhow::bail;

use crate::config::{project_root, managed_server_volume_path, DaemonConfig};
use crate::quota::{Allowance, QUOTA_EXCEEDED_MESSAGE};
use crate::volume_fs::{self, Dir, OpenMode, StagingDir};
use super::{
    ApiErrorResponse, ApiState, ApiSuccessResponse, WsAuthorizationQuery,
    authorize_request, ensure_compatible_request, error_response, internal_error,
    load_managed_server,
};

/// Accepts only a canonical hyphenated UUID (8-4-4-4-12 hex digits), so a
/// backup identifier can never smuggle path separators or `..` into a path.
pub(super) fn validate_backup_uuid(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let valid = bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        });

    if !valid {
        bail!("The backup identifier is not a valid UUID.");
    }

    Ok(value.to_ascii_lowercase())
}

fn backups_root() -> Result<PathBuf> {
    Ok(project_root()?.join("backups"))
}

/// Where a server's backup lives: `backups/<server_id>/<uuid>.tar.gz`.
fn scoped_backup_path(root: &StdPath, server_id: u64, backup_uuid: &str) -> PathBuf {
    root.join(server_id.to_string())
        .join(format!("{backup_uuid}.tar.gz"))
}

/// Finds an existing backup of this server. Backups written before they were
/// scoped per server (`backups/<uuid>.tar.gz`) are still found, since the
/// daemon has no record of their owner; new backups are always scoped.
fn existing_backup_path(root: &StdPath, server_id: u64, backup_uuid: &str) -> Option<PathBuf> {
    let scoped = scoped_backup_path(root, server_id, backup_uuid);
    if scoped.is_file() {
        return Some(scoped);
    }

    let legacy = root.join(format!("{backup_uuid}.tar.gz"));
    if legacy.is_file() {
        warn!(server_id, backup_uuid, "using an unscoped legacy backup file");
        return Some(legacy);
    }

    None
}

#[derive(Debug, Deserialize)]
pub(super) struct BackupRequest {
    action: String,
    backup_id: u64,
    backup_uuid: String,
    backup_name: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    uuid: String,
}

pub(super) async fn handle_backup(
    Path(server_id): Path<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<BackupRequest>,
) -> std::result::Result<Json<ApiSuccessResponse>, (StatusCode, Json<ApiErrorResponse>)> {
    let config = state.config_rx.borrow().clone();
    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &payload.uuid, payload.protocol_version)?;

    let server = state
        .server_registry
        .get_server(server_id)
        .map_err(internal_error)?
        .ok_or_else(|| {
            error_response(
                StatusCode::NOT_FOUND,
                "Server not found.".to_string(),
            )
        })?;

    let volume_path = managed_server_volume_path(server.id).map_err(internal_error)?;
    let backup_uuid = validate_backup_uuid(&payload.backup_uuid)
        .map_err(|error| error_response(StatusCode::UNPROCESSABLE_ENTITY, error.to_string()))?;
    let backups_dir = backups_root().map_err(internal_error)?;
    let server_backups_dir = backups_dir.join(server.id.to_string());
    std::fs::create_dir_all(&server_backups_dir).map_err(|e| {
        internal_error(anyhow::anyhow!("failed to create backups directory: {e}"))
    })?;

    match payload.action.as_str() {
        "create" => {
            info!(
                server_id = server.id,
                backup_id = payload.backup_id,
                name = %payload.backup_name,
                "creating backup"
            );

            let _ = state.server_registry.append_console_message(
                server.id,
                "system",
                &format!("Creating backup '{}'...", payload.backup_name),
            );

            let backup_path = scoped_backup_path(&backups_dir, server.id, &backup_uuid);

            // Create a tar.gz of the volume (GNU tar stores symlinks as links
            // and does not follow them).
            let output = tokio::process::Command::new("tar")
                .arg("czf")
                .arg(&backup_path)
                .arg("-C")
                .arg(&volume_path)
                .arg(".")
                .output()
                .await
                .map_err(|e| internal_error(anyhow::anyhow!("failed to create backup: {e}")))?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                warn!(server_id = server.id, error = %stderr, "backup creation failed");

                // Notify panel of failure
                let _ = notify_backup_status(
                    &config,
                    server.id,
                    payload.backup_id,
                    "failed",
                    0,
                    Some(&stderr),
                )
                .await;

                return Err(error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Backup creation failed: {stderr}"),
                ));
            }

            let size = std::fs::metadata(&backup_path)
                .map(|m| m.len())
                .unwrap_or(0);

            let _ = state.server_registry.append_console_message(
                server.id,
                "system",
                &format!(
                    "Backup '{}' completed ({})",
                    payload.backup_name,
                    format_backup_size(size)
                ),
            );

            let _ = notify_backup_status(&config, server.id, payload.backup_id, "completed", size, None).await;

            info!(server_id = server.id, backup_id = payload.backup_id, size, "backup created");
        }
        "restore" => {
            info!(
                server_id = server.id,
                backup_id = payload.backup_id,
                "restoring backup"
            );

            let _ = state.server_registry.append_console_message(
                server.id,
                "system",
                &format!("Restoring backup '{}'...", payload.backup_name),
            );

            let Some(backup_path) = existing_backup_path(&backups_dir, server.id, &backup_uuid)
            else {
                return Err(error_response(
                    StatusCode::NOT_FOUND,
                    "Backup file not found on this node.".to_string(),
                ));
            };

            // The backup is unpacked into a private staging directory while
            // the bytes written are counted against the disk limit (gzip's
            // own size field is mod 2^32 and cannot be trusted). Only a
            // complete restore that fits replaces the volume contents.
            let disk_limit = server.limits.disk_mib.saturating_mul(1024 * 1024);
            let restore_result = {
                let backup_path = backup_path.clone();
                let volume_path = volume_path.clone();

                tokio::task::spawn_blocking(move || {
                    restore_backup_archive(&backup_path, &volume_path, disk_limit)
                })
                .await
                .map_err(|e| internal_error(anyhow::anyhow!("backup restore was interrupted: {e}")))?
            };

            if let Err(error) = restore_result {
                let quota = error.to_string() == QUOTA_EXCEEDED_MESSAGE;
                let msg = if quota {
                    format!(
                        "Backup exceeds the server disk limit ({}).",
                        format_backup_size(disk_limit)
                    )
                } else {
                    format!("Restore failed: {error:#}")
                };
                warn!(server_id = server.id, %msg, "backup restore failed");
                let _ = notify_backup_status(
                    &config,
                    server.id,
                    payload.backup_id,
                    "failed",
                    0,
                    Some(&msg),
                )
                .await;

                return Err(error_response(
                    if quota {
                        StatusCode::UNPROCESSABLE_ENTITY
                    } else {
                        StatusCode::INTERNAL_SERVER_ERROR
                    },
                    if quota {
                        format!("Backup cannot be restored: {msg}")
                    } else {
                        msg
                    },
                ));
            }

            crate::quota::DiskQuota::new(server.id, server.limits.disk_mib, &volume_path)
                .invalidate();

            let _ = notify_backup_status(
                &config,
                server.id,
                payload.backup_id,
                "completed",
                0,
                None,
            )
            .await;

            let _ = state.server_registry.append_console_message(
                server.id,
                "system",
                &format!("Backup '{}' restored successfully.", payload.backup_name),
            );

            info!(server_id = server.id, backup_id = payload.backup_id, "backup restored");
        }
        "delete" => {
            if let Some(backup_path) = existing_backup_path(&backups_dir, server.id, &backup_uuid) {
                let _ = std::fs::remove_file(&backup_path);
            }
            info!(server_id = server.id, backup_id = payload.backup_id, "backup deleted");
        }
        _ => {
            return Err(error_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("Unknown backup action: {}", payload.action),
            ));
        }
    }

    Ok(Json(ApiSuccessResponse { ok: true }))
}

pub(super) async fn download_backup(
    Path((server_id, backup_uuid)): Path<(u64, String)>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(query): Query<WsAuthorizationQuery>,
) -> std::result::Result<axum::response::Response, (StatusCode, Json<ApiErrorResponse>)> {
    use axum::body::Body;
    use axum::response::IntoResponse;
    use tokio_util::io::ReaderStream;

    let config = state.config_rx.borrow().clone();
    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &query.uuid, query.protocol_version)?;
    let server = load_managed_server(&state.server_registry, &config, server_id)?;
    let backup_uuid = validate_backup_uuid(&backup_uuid)
        .map_err(|error| error_response(StatusCode::UNPROCESSABLE_ENTITY, error.to_string()))?;

    let backups_dir = backups_root().map_err(internal_error)?;
    let Some(backup_path) = existing_backup_path(&backups_dir, server.id, &backup_uuid) else {
        return Err(error_response(
            StatusCode::NOT_FOUND,
            "Backup file not found.".to_string(),
        ));
    };

    let file = tokio::fs::File::open(&backup_path)
        .await
        .map_err(|e| internal_error(anyhow::anyhow!("failed to open backup: {e}")))?;

    let _size = file
        .metadata()
        .await
        .map(|m| m.len())
        .unwrap_or(0);

    let stream = ReaderStream::new(file);
    let body = Body::from_stream(stream);

    Ok((
        [
            (http::header::CONTENT_TYPE, "application/gzip"),
            (
                http::header::CONTENT_DISPOSITION,
                &format!("attachment; filename=\"{backup_uuid}.tar.gz\""),
            ),
        ],
        body,
    )
        .into_response())
}

pub(super) fn format_backup_size(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    if bytes < 1024 * 1024 {
        return format!("{:.1} KB", bytes as f64 / 1024.0);
    }
    if bytes < 1024 * 1024 * 1024 {
        return format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0));
    }
    format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
}

pub(super) async fn notify_backup_status(
    config: &DaemonConfig,
    server_id: u64,
    backup_id: u64,
    status: &str,
    size_bytes: u64,
    error: Option<&str>,
) -> Result<()> {
    let panel_url = config.panel.url.trim_end_matches('/');
    let daemon_secret = config
        .panel
        .daemon_secret
        .as_deref()
        .context("missing daemon secret")?;

    let daemon_uuid = config
        .daemon
        .uuid
        .as_str();

    crate::http::client()
        .post(format!("{panel_url}/api/daemon/servers/{server_id}/runtime"))
        .bearer_auth(daemon_secret)
        .json(&serde_json::json!({
            "uuid": daemon_uuid,
            "version": env!("CARGO_PKG_VERSION"),
            "protocol_version": crate::configuration::PROTOCOL_VERSION,
            "status": null,
            "backup_id": backup_id,
            "backup_status": status,
            "backup_size_bytes": size_bytes,
            "backup_error": error,
        }))
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await?;

    Ok(())
}

/// Restores `archive` (a .tar.gz) into the volume.
///
/// Entries are unpacked in-process into a root-only staging directory
/// outside the volume through `volume_fs::Dir` (no symlink is ever followed,
/// `..` and absolute member names are refused), with every byte counted
/// against `limit`. Only then is the volume emptied (descriptor-based,
/// unlinking links rather than following them) and the staged entries
/// renamed in.
pub(super) fn restore_backup_archive(archive: &StdPath, volume_path: &StdPath, limit: u64) -> Result<()> {
    std::fs::create_dir_all(volume_path)
        .with_context(|| format!("failed to create {}", volume_path.display()))?;
    let file = std::fs::File::open(archive)
        .with_context(|| format!("failed to open {}", archive.display()))?;
    let staging = StagingDir::new(volume_path).context("failed to create a staging directory")?;

    unpack_tar_gz(file, staging.dir(), limit)?;

    let root = Dir::open(volume_path)
        .with_context(|| format!("failed to open {}", volume_path.display()))?;
    for (name, _) in root.entries()? {
        root.remove_tree(&name)
            .with_context(|| format!("failed to clear {}", name.to_string_lossy()))?;
    }

    for (name, _) in staging.dir().entries()? {
        staging
            .dir()
            .rename(&name, &root, &name, false)
            .with_context(|| format!("failed to restore {}", name.to_string_lossy()))?;
    }

    Ok(())
}

/// Splits a tar member path into plain components, refusing anything that
/// could leave the destination.
fn tar_member_components(path: &StdPath) -> Result<Vec<std::ffi::OsString>> {
    let mut components = Vec::new();

    for component in path.components() {
        match component {
            Component::Normal(name) => components.push(name.to_os_string()),
            Component::CurDir => {}
            _ => bail!("The backup contains an unsafe path: {}", path.display()),
        }
    }

    Ok(components)
}

struct PendingDirectory {
    components: Vec<std::ffi::OsString>,
    mode: u32,
    uid: u32,
    gid: u32,
}

fn unpack_tar_gz(reader: impl Read, staging: &Dir, limit: u64) -> Result<u64> {
    unpack_tar_gz_cancellable(reader, staging, limit, None)
}

pub(super) fn unpack_tar_gz_cancellable(
    reader: impl Read,
    staging: &Dir,
    limit: u64,
    cancel_token: Option<&tokio_util::sync::CancellationToken>,
) -> Result<u64> {
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(reader));
    let mut allowance = Allowance::new(limit);
    let mut directories = Vec::new();

    for entry in archive.entries().context("The backup could not be read.")? {
        if cancel_token.is_some_and(|token| token.is_cancelled()) {
            bail!("Transfer was cancelled.");
        }

        let mut entry = entry.context("The backup could not be read.")?;
        let path = entry.path().context("The backup could not be read.")?.into_owned();
        let components = tar_member_components(&path)?;

        let Some((name, parents)) = components.split_last() else {
            continue;
        };

        let header = entry.header();
        let kind = header.entry_type();
        let mode = header.mode().unwrap_or(0o644) & 0o777;
        let uid = header.uid().ok().and_then(|id| u32::try_from(id).ok());
        let gid = header.gid().ok().and_then(|id| u32::try_from(id).ok());
        let parent_path: PathBuf = parents.iter().collect();
        let display = path.display().to_string();

        if kind.is_dir() {
            staging
                .walk(&path_of(&components), true)
                .with_context(|| format!("failed to restore {display}"))?;
            directories.push(PendingDirectory {
                components,
                mode,
                uid: uid.unwrap_or(0),
                gid: gid.unwrap_or(0),
            });
            continue;
        }

        let parent = staging
            .walk(&parent_path, true)
            .with_context(|| format!("failed to restore {display}"))?;

        if kind.is_symlink() {
            let target = entry
                .link_name()
                .context("The backup could not be read.")?
                .context("The backup contains a symlink without a target.")?;
            // The daemon never follows links inside a volume; a later member
            // below this link fails to open instead of escaping.
            let _ = parent.remove_file(name);
            parent
                .symlink(target.as_os_str(), name)
                .with_context(|| format!("failed to restore {display}"))?;
            if let (Some(uid), Some(gid)) = (uid, gid) {
                let _ = parent.lchown(name, uid, gid);
            }
            continue;
        }

        let mut target = parent
            .open_file(
                name,
                OpenMode {
                    write: true,
                    create: true,
                    truncate: true,
                    ..OpenMode::default()
                },
            )
            .with_context(|| format!("failed to restore {display}"))?;

        let mut check_and_consume = |bytes: u64| -> std::io::Result<()> {
            if cancel_token.is_some_and(|token| token.is_cancelled()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "Transfer was cancelled.",
                ));
            }
            allowance.consume(bytes)
        };

        if kind.is_hard_link() {
            // Copied rather than linked; the source is resolved inside the
            // staging directory only.
            let link = entry
                .link_name()
                .context("The backup could not be read.")?
                .context("The backup contains a hard link without a target.")?;
            let link_components = tar_member_components(&link)?;
            let mut source = staging
                .parent_of(&path_of(&link_components))
                .and_then(|(directory, file)| directory.open_file(&file, OpenMode::read()))
                .with_context(|| format!("failed to restore {display}"))?;
            volume_fs::copy_counted(&mut source, &mut target, &mut check_and_consume)
                .map_err(|error| quota_or(error, &display))?;
        } else if kind.is_file() || kind == tar::EntryType::Continuous {
            volume_fs::copy_counted(&mut entry, &mut target, &mut check_and_consume)
                .map_err(|error| quota_or(error, &display))?;
        } else {
            // Devices, FIFOs and other special members are not restored.
            drop(target);
            let _ = parent.remove_file(name);
            continue;
        }

        volume_fs::set_fd_mode(&target, mode)?;
        if let (Some(uid), Some(gid)) = (uid, gid) {
            let _ = volume_fs::fchown(&target, uid, gid);
        }
    }

    // Directory modes last, so a read-only directory does not block its
    // own children.
    for directory in directories.iter().rev() {
        if let Ok(opened) = staging.walk(&path_of(&directory.components), false) {
            let _ = volume_fs::set_fd_mode(&opened, directory.mode);
            let _ = volume_fs::fchown(&opened, directory.uid, directory.gid);
        }
    }

    Ok(allowance.written)
}

fn path_of(components: &[std::ffi::OsString]) -> PathBuf {
    components.iter().map(|component| component.as_os_str()).collect()
}

fn quota_or(error: std::io::Error, display: &str) -> anyhow::Error {
    if error.kind() == std::io::ErrorKind::StorageFull {
        anyhow::anyhow!(QUOTA_EXCEEDED_MESSAGE)
    } else {
        anyhow::Error::new(error).context(format!("failed to restore {display}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_uuids_are_validated_strictly() {
        assert_eq!(
            validate_backup_uuid("0F8FAD5B-D9CB-469F-A165-70867728950E").unwrap(),
            "0f8fad5b-d9cb-469f-a165-70867728950e"
        );
        for bad in [
            "",
            "../../etc/shadow",
            "0f8fad5b-d9cb-469f-a165-70867728950e/../x",
            "0f8fad5bxd9cb-469f-a165-70867728950e",
            "0f8fad5b-d9cb-469f-a165-70867728950g",
            "0f8fad5b-d9cb-469f-a165-70867728950",
        ] {
            assert!(validate_backup_uuid(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn backups_are_scoped_per_server() {
        let root = tempfile::tempdir().unwrap();
        let uuid = "0f8fad5b-d9cb-469f-a165-70867728950e";
        let scoped = scoped_backup_path(root.path(), 7, uuid);
        std::fs::create_dir_all(scoped.parent().unwrap()).unwrap();
        std::fs::write(&scoped, "x").unwrap();

        assert_eq!(existing_backup_path(root.path(), 7, uuid), Some(scoped));
        assert_eq!(existing_backup_path(root.path(), 8, uuid), None);
    }

    fn tar_gz(path: &StdPath, build: impl FnOnce(&mut tar::Builder<flate2::write::GzEncoder<std::fs::File>>)) {
        let encoder = flate2::write::GzEncoder::new(
            std::fs::File::create(path).unwrap(),
            flate2::Compression::fast(),
        );
        let mut builder = tar::Builder::new(encoder);
        build(&mut builder);
        builder.into_inner().unwrap().finish().unwrap();
    }

    fn append_file(
        builder: &mut tar::Builder<flate2::write::GzEncoder<std::fs::File>>,
        path: &str,
        data: &[u8],
    ) {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        builder.append_data(&mut header, path, data).unwrap();
    }

    fn raw_entry(
        builder: &mut tar::Builder<flate2::write::GzEncoder<std::fs::File>>,
        path: &[u8],
        kind: tar::EntryType,
        link: Option<&str>,
        data: &[u8],
    ) {
        let mut header = tar::Header::new_old();
        header.as_old_mut().name[..path.len()].copy_from_slice(path);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(kind);
        if let Some(link) = link {
            header.set_link_name(link).unwrap();
        }
        header.set_cksum();
        builder.append(&header, data).unwrap();
    }

    #[test]
    fn restore_replaces_the_volume_and_keeps_symlinks_unfollowed() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        std::fs::create_dir_all(volume.join("old")).unwrap();
        std::fs::write(volume.join("old/file"), "old").unwrap();
        let archive = temp.path().join("backup.tar.gz");
        tar_gz(&archive, |builder| {
            append_file(builder, "./world/level.dat", b"level");
            append_file(builder, "server.properties", b"motd=hi");
            raw_entry(builder, b"link", tar::EntryType::Symlink, Some("/etc"), b"");
            raw_entry(builder, b"hard", tar::EntryType::Link, Some("server.properties"), b"");
        });

        restore_backup_archive(&archive, &volume, 1024 * 1024).unwrap();

        assert!(!volume.join("old").exists());
        assert_eq!(std::fs::read_to_string(volume.join("world/level.dat")).unwrap(), "level");
        assert_eq!(std::fs::read_to_string(volume.join("hard")).unwrap(), "motd=hi");
        assert_eq!(std::fs::read_link(volume.join("link")).unwrap(), StdPath::new("/etc"));
    }

    #[test]
    fn restore_refuses_escapes_and_writes_through_restored_links() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&volume).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(volume.join("keep"), "keep").unwrap();

        let through_link = temp.path().join("link.tar.gz");
        let outside_str = outside.to_string_lossy().into_owned();
        tar_gz(&through_link, |builder| {
            raw_entry(builder, b"cron.d", tar::EntryType::Symlink, Some(&outside_str), b"");
            raw_entry(builder, b"cron.d/evil", tar::EntryType::Regular, None, b"pwned");
        });
        let traversal = temp.path().join("traversal.tar.gz");
        tar_gz(&traversal, |builder| {
            raw_entry(builder, b"../evil", tar::EntryType::Regular, None, b"pwned");
        });
        let absolute = temp.path().join("absolute.tar.gz");
        tar_gz(&absolute, |builder| {
            raw_entry(builder, b"/tmp/evil", tar::EntryType::Regular, None, b"pwned");
        });
        let hardlink = temp.path().join("hardlink.tar.gz");
        tar_gz(&hardlink, |builder| {
            raw_entry(builder, b"h", tar::EntryType::Link, Some("../outside/secret"), b"");
        });
        std::fs::write(outside.join("secret"), "secret").unwrap();

        for archive in [&through_link, &traversal, &absolute, &hardlink] {
            restore_backup_archive(archive, &volume, 1024 * 1024).expect_err("must be refused");
            // A failed restore leaves the volume untouched.
            assert_eq!(std::fs::read_to_string(volume.join("keep")).unwrap(), "keep");
        }

        assert!(!outside.join("evil").exists());
        assert!(!temp.path().join("evil").exists());
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
    }

    #[test]
    fn restore_counts_bytes_against_the_disk_limit() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        std::fs::create_dir_all(&volume).unwrap();
        std::fs::write(volume.join("keep"), "keep").unwrap();
        let archive = temp.path().join("bomb.tar.gz");
        tar_gz(&archive, |builder| {
            append_file(builder, "zeros", &vec![0u8; 3 * 1024 * 1024]);
        });

        let error = restore_backup_archive(&archive, &volume, 1024 * 1024).unwrap_err();
        assert_eq!(error.to_string(), QUOTA_EXCEEDED_MESSAGE);
        assert_eq!(std::fs::read_to_string(volume.join("keep")).unwrap(), "keep");
        assert!(!volume.join("zeros").exists());
    }
}
