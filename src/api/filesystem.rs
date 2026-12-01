use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path as StdPath, PathBuf};
use std::time::UNIX_EPOCH;

use anyhow::{bail, Context, Result};

use super::{
    resolve_volume_path, DirectoryListingPayload, FileContentsPayload, FilesystemEntryPayload,
};
use crate::config::safe_join_relative;
use crate::server_registry::ManagedServerRecord;
use crate::volume_fs::{self, Dir, EntryKind, OpenMode};

pub(super) fn list_directory(
    server: &ManagedServerRecord,
    requested_path: &str,
) -> Result<DirectoryListingPayload> {
    let volume_path = ensure_server_volume(server)?;
    let normalized_path = normalize_relative_path(requested_path)?;
    let directory_path = resolve_existing_server_path(&volume_path, &normalized_path)?;
    let metadata = fs::metadata(&directory_path)
        .with_context(|| format!("failed to read metadata for {}", directory_path.display()))?;

    if !metadata.is_dir() {
        bail!("The requested path is not a directory.");
    }

    let mut entries = fs::read_dir(&directory_path)
        .with_context(|| format!("failed to read {}", directory_path.display()))?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| filesystem_entry_payload(&volume_path, entry.path()).transpose())
        .collect::<Result<Vec<_>>>()?;

    entries.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
    });

    Ok(DirectoryListingPayload {
        entries,
        parent_path: parent_relative_path(&normalized_path),
        path: normalized_path,
    })
}

pub(super) fn read_text_file(
    server: &ManagedServerRecord,
    requested_path: &str,
) -> Result<FileContentsPayload> {
    let volume_path = ensure_server_volume(server)?;
    let normalized_path = normalize_relative_path(requested_path)?;

    if normalized_path.is_empty() {
        bail!("The requested path is not a file.");
    }

    let file_path = resolve_existing_server_path(&volume_path, &normalized_path)?;
    let metadata = fs::metadata(&file_path)
        .with_context(|| format!("failed to read metadata for {}", file_path.display()))?;

    if !metadata.is_file() {
        bail!("The requested path is not a file.");
    }

    if metadata.len() > 1024 * 1024 {
        bail!("This file is too large to open in the editor.");
    }

    let mut bytes = Vec::new();
    open_resolved(&volume_path, &file_path, OpenMode::read())
        .and_then(|mut file| file.read_to_end(&mut bytes))
        .with_context(|| format!("failed to read {}", file_path.display()))?;

    if bytes.contains(&0) {
        bail!("This file could not be opened as text.");
    }

    let contents = String::from_utf8(bytes).context("This file could not be opened as text.")?;

    Ok(FileContentsPayload {
        contents,
        last_modified_at: modified_at(&metadata),
        path: normalized_path,
        permissions: get_permissions_string(&metadata.permissions()),
        size_bytes: metadata.len(),
    })
}

pub(super) fn write_text_file(
    server: &ManagedServerRecord,
    requested_path: &str,
    contents: &str,
) -> Result<()> {
    if contents.len() > 2 * 1024 * 1024 {
        bail!("This file is too large to save through the editor.");
    }

    let volume_path = ensure_server_volume(server)?;
    let normalized_path = normalize_relative_path(requested_path)?;

    if normalized_path.is_empty() {
        bail!("The requested path is not a file.");
    }

    let file_path = resolve_server_path_for_write(&volume_path, &normalized_path)?;

    if file_path.is_dir() {
        bail!("The requested path is not a file.");
    }

    open_resolved(&volume_path, &file_path, OpenMode::overwrite())
        .and_then(|mut file| file.write_all(contents.as_bytes()))
        .with_context(|| format!("failed to write {}", file_path.display()))?;

    Ok(())
}

/// Opens an already resolved path, refusing any link that appeared since (or
/// that could not be resolved because its target does not exist).
fn open_resolved(volume_path: &StdPath, path: &StdPath, mode: OpenMode) -> std::io::Result<fs::File> {
    let relative = path
        .strip_prefix(volume_path)
        .map_err(std::io::Error::other)?;

    volume_fs::open(volume_path, relative, mode)
}

pub(super) fn create_file(
    server: &ManagedServerRecord,
    requested_path: &str,
    name: &str,
) -> Result<()> {
    let volume_path = ensure_server_volume(server)?;
    let directory_path =
        resolve_existing_server_path(&volume_path, &normalize_relative_path(requested_path)?)?;

    if !fs::metadata(&directory_path)?.is_dir() {
        bail!("The requested path is not a directory.");
    }

    let file_path = directory_path.join(validate_entry_name(name)?);

    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&file_path)
        .with_context(|| format!("failed to create {}", file_path.display()))?;

    Ok(())
}

pub(super) fn create_directory(
    server: &ManagedServerRecord,
    requested_path: &str,
    name: &str,
) -> Result<()> {
    let volume_path = ensure_server_volume(server)?;
    let directory_path =
        resolve_existing_server_path(&volume_path, &normalize_relative_path(requested_path)?)?;

    if !fs::metadata(&directory_path)?.is_dir() {
        bail!("The requested path is not a directory.");
    }

    let next_directory = directory_path.join(validate_entry_name(name)?);

    fs::create_dir(&next_directory)
        .with_context(|| format!("failed to create {}", next_directory.display()))?;

    Ok(())
}

pub(super) fn delete_files(server: &ManagedServerRecord, paths: &[String]) -> Result<()> {
    let volume_path = ensure_server_volume(server)?;

    if paths.is_empty() {
        bail!("Please select at least one file or directory.");
    }

    for path in paths {
        let normalized_path = normalize_relative_path(path)?;

        if normalized_path.is_empty() {
            bail!("The server root cannot be deleted.");
        }

        let target_path = resolve_existing_server_path(&volume_path, &normalized_path)?;
        let metadata = fs::metadata(&target_path)
            .with_context(|| format!("failed to read metadata for {}", target_path.display()))?;

        if metadata.is_dir() {
            fs::remove_dir_all(&target_path)
                .with_context(|| format!("failed to delete {}", target_path.display()))?;
        } else {
            fs::remove_file(&target_path)
                .with_context(|| format!("failed to delete {}", target_path.display()))?;
        }
    }

    Ok(())
}

pub(super) fn rename_filesystem_entry(
    server: &ManagedServerRecord,
    requested_path: &str,
    name: &str,
) -> Result<()> {
    let volume_path = ensure_server_volume(server)?;
    let normalized_path = normalize_relative_path(requested_path)?;

    if normalized_path.is_empty() {
        bail!("The server root cannot be renamed.");
    }

    let source_path = resolve_existing_server_path(&volume_path, &normalized_path)?;
    let target_path = source_path
        .parent()
        .context("path must stay within the server volume")?
        .join(validate_entry_name(name)?);

    if target_path.exists() {
        bail!("A file or directory with that name already exists.");
    }

    fs::rename(&source_path, &target_path).with_context(|| {
        format!(
            "failed to rename {} to {}",
            source_path.display(),
            target_path.display()
        )
    })?;

    Ok(())
}

pub(super) fn move_files(
    server: &ManagedServerRecord,
    paths: &[String],
    destination: &str,
) -> Result<()> {
    let volume_path = ensure_server_volume(server)?;
    let destination_path = resolve_destination_directory(&volume_path, destination)?;

    for (source_path, target_path) in transfer_targets(&volume_path, paths, &destination_path)? {
        move_path_recursive(&source_path, &target_path)?;
    }

    Ok(())
}

pub(super) fn copy_files(
    server: &ManagedServerRecord,
    paths: &[String],
    destination: &str,
) -> Result<()> {
    let volume_path = ensure_server_volume(server)?;
    let destination_path = resolve_destination_directory(&volume_path, destination)?;

    for (source_path, target_path) in transfer_targets(&volume_path, paths, &destination_path)? {
        copy_path_recursive(&source_path, &target_path)?;
    }

    Ok(())
}

pub(super) fn update_file_permissions(
    server: &ManagedServerRecord,
    paths: &[String],
    permissions: &str,
) -> Result<()> {
    let volume_path = ensure_server_volume(server)?;
    let mode = normalize_permissions(permissions)?;

    if paths.is_empty() {
        bail!("Please select at least one file or directory.");
    }

    for path in paths {
        let normalized_path = normalize_relative_path(path)?;

        if normalized_path.is_empty() {
            bail!("The server root permissions cannot be changed here.");
        }

        let target_path = resolve_existing_server_path(&volume_path, &normalized_path)?;
        set_file_mode(&target_path, mode)?;
    }

    Ok(())
}

#[cfg(unix)]
fn set_file_mode(path: &StdPath, mode: u32) -> Result<()> {
    let mut permissions = fs::metadata(path)
        .with_context(|| format!("failed to read metadata for {}", path.display()))?
        .permissions();
    permissions.set_mode(mode);
    fs::set_permissions(path, permissions)
        .with_context(|| format!("failed to update permissions for {}", path.display()))
}

#[cfg(not(unix))]
fn set_file_mode(_path: &StdPath, _mode: u32) -> Result<()> {
    bail!("File permission changes are not supported on Windows")
}

pub(super) fn create_archive(
    server: &ManagedServerRecord,
    paths: &[String],
    requested_path: &str,
    name: &str,
) -> Result<()> {
    let volume_path = ensure_server_volume(server)?;
    create_archive_in(&volume_path, paths, requested_path, name)
}

pub(super) fn create_archive_in(
    volume_path: &StdPath,
    paths: &[String],
    requested_path: &str,
    name: &str,
) -> Result<()> {
    let root = open_volume_root(volume_path)?;
    let destination = open_destination_directory(&root, requested_path)?;
    let archive_name = OsString::from(archive_file_name(name)?);
    let sources = archive_source_paths(paths)?;

    let file = match destination.open_file(
        &archive_name,
        OpenMode {
            write: true,
            create_new: true,
            ..OpenMode::default()
        },
    ) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!("A file with that name already exists.")
        }
        Err(error) => return Err(error).context("failed to create the archive"),
    };

    let result = write_zip_archive(&root, &sources, file);

    if result.is_err() {
        let _ = destination.remove_file(&archive_name);
    }

    result
}

/// Writes the selected volume entries into a zip archive. The tree is walked
/// with descriptors opened `O_NOFOLLOW`, so symlinks are skipped (never
/// followed) and a directory swapped for a link mid-walk aborts the archive
/// instead of pulling in host files.
fn write_zip_archive(root: &Dir, sources: &[String], file: fs::File) -> Result<()> {
    let archive_stat = volume_fs::fd_stat(&file).context("failed to inspect the archive")?;
    let mut writer = zip::ZipWriter::new(file);

    for source in sources {
        let (parent, name) = root
            .parent_of(StdPath::new(source))
            .with_context(|| format!("failed to open {source}"))?;
        add_archive_entry(&mut writer, &parent, &name, source, &archive_stat, 0)?;
    }

    writer.finish().context("failed to finish the archive")?;

    Ok(())
}

fn add_archive_entry(
    writer: &mut zip::ZipWriter<fs::File>,
    parent: &Dir,
    name: &OsStr,
    archive_path: &str,
    archive_stat: &volume_fs::EntryStat,
    depth: usize,
) -> Result<()> {
    use zip::write::SimpleFileOptions;

    if depth > volume_fs::MAX_TREE_DEPTH {
        bail!("The directory tree is too deep to archive.");
    }

    let stat = match parent.try_stat(name)? {
        Some(stat) => stat,
        None => return Ok(()),
    };
    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(stat.mode & 0o777);

    match stat.kind {
        EntryKind::Dir => {
            let directory = parent
                .open_dir(name)
                .with_context(|| format!("failed to open {archive_path}"))?;
            writer
                .add_directory(format!("{archive_path}/"), options)
                .context("failed to write the archive")?;

            let mut entries = directory
                .entries()
                .with_context(|| format!("failed to read {archive_path}"))?;
            entries.sort_by(|left, right| left.0.cmp(&right.0));

            for (child, _) in entries {
                let child_path = format!("{archive_path}/{}", child.to_string_lossy());
                add_archive_entry(writer, &directory, &child, &child_path, archive_stat, depth + 1)?;
            }
        }
        EntryKind::File => {
            let mut file = match parent.open_file(name, OpenMode::read()) {
                Ok(file) => file,
                // Replaced by something other than a regular file meanwhile.
                Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => return Ok(()),
                Err(error) if error.raw_os_error() == Some(libc::ELOOP) => return Ok(()),
                Err(error) => {
                    return Err(error).with_context(|| format!("failed to open {archive_path}"));
                }
            };
            let file_stat = volume_fs::fd_stat(&file)?;

            if file_stat.same_inode(archive_stat) {
                return Ok(());
            }

            writer
                .start_file(
                    archive_path,
                    options.large_file(file_stat.size >= u64::from(u32::MAX)),
                )
                .context("failed to write the archive")?;
            std::io::copy(&mut file, writer)
                .with_context(|| format!("failed to archive {archive_path}"))?;
        }
        // Symlinks, FIFOs, sockets and devices are never archived.
        EntryKind::Symlink | EntryKind::Other => {}
    }

    Ok(())
}

pub(super) fn open_volume_root(volume_path: &StdPath) -> Result<Dir> {
    Dir::open(volume_path).with_context(|| format!("failed to open {}", volume_path.display()))
}

/// Opens an existing directory inside the volume without following symlinks.
pub(super) fn open_destination_directory(root: &Dir, destination: &str) -> Result<Dir> {
    let relative = normalize_relative_path(destination)?;

    root.walk(StdPath::new(&relative), false)
        .map_err(|_| anyhow::anyhow!("The requested destination is not a directory."))
}

pub(super) fn extract_archive(
    server: &ManagedServerRecord,
    requested_path: &str,
    destination: &str,
) -> Result<()> {
    let volume_path = ensure_server_volume(server)?;
    extract_archive_in(&volume_path, requested_path, destination)
}

/// A validated archive member, ready to be written below a staging directory.
struct ArchiveMember {
    index: usize,
    components: Vec<String>,
    is_dir: bool,
    mode: Option<u32>,
}

/// Extracts a zip archive from the volume into `destination`.
///
/// Everything is unpacked in-process into a root-only staging directory
/// outside the volume (so the tenant cannot swap a staged directory for a
/// link), every write goes through `O_NOFOLLOW` descriptors, member names
/// that would leave the destination and symlink members are refused, and the
/// finished top-level entries are renamed into the destination descriptor
/// without replacing anything.
pub(super) fn extract_archive_in(
    volume_path: &StdPath,
    requested_path: &str,
    destination: &str,
) -> Result<()> {
    let root = open_volume_root(volume_path)?;
    let archive_path = normalize_relative_path(requested_path)?;

    if archive_path.is_empty() {
        bail!("Please choose an archive to extract.");
    }

    let file = root
        .parent_of(StdPath::new(&archive_path))
        .and_then(|(parent, name)| parent.open_file(&name, OpenMode::read()))
        .map_err(|_| anyhow::anyhow!("The requested path is not a file."))?;
    let destination = open_destination_directory(&root, destination)?;
    let mut archive =
        zip::ZipArchive::new(file).context("The archive could not be read as a zip file.")?;
    let (members, top_level) = plan_archive_members(&mut archive)?;

    for entry in &top_level {
        if destination.try_stat(OsStr::new(entry))?.is_some() {
            bail!("{entry} already exists in the destination.");
        }
    }

    let staging = volume_fs::StagingDir::new(volume_path)
        .context("failed to create a staging directory")?;

    for member in &members {
        extract_archive_member(&mut archive, member, staging.dir())?;
    }

    for entry in &top_level {
        move_entry(staging.dir(), OsStr::new(entry), &destination, OsStr::new(entry))
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::AlreadyExists => {
                    anyhow::anyhow!("{entry} already exists in the destination.")
                }
                _ => anyhow::Error::new(error).context(format!("failed to move {entry}")),
            })?;
    }

    Ok(())
}

fn plan_archive_members<R: Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
) -> Result<(Vec<ArchiveMember>, Vec<String>)> {
    let mut members = Vec::with_capacity(archive.len());
    let mut top_level = BTreeSet::new();

    for index in 0..archive.len() {
        let entry = archive
            .by_index_raw(index)
            .context("The archive could not be read.")?;
        let components = archive_entry_components(entry.name())?;

        if components.is_empty() {
            continue;
        }

        let mode = entry.unix_mode();
        if entry.is_symlink()
            || mode.is_some_and(|mode| mode & libc::S_IFMT as u32 == libc::S_IFLNK as u32)
        {
            bail!("Archives containing symlinks are not supported.");
        }

        top_level.insert(components[0].clone());
        members.push(ArchiveMember {
            index,
            is_dir: entry.is_dir(),
            components,
            mode,
        });
    }

    Ok((members, top_level.into_iter().collect()))
}

/// Splits an archive member name into safe path components, refusing
/// absolute names and `..` (zip-slip). Backslashes count as separators.
pub(super) fn archive_entry_components(name: &str) -> Result<Vec<String>> {
    if name.starts_with('/') || name.starts_with('\\') {
        bail!("path must stay within the server volume");
    }

    let mut components = Vec::new();

    for component in name.split(['/', '\\']) {
        match component {
            "" | "." => {}
            ".." => bail!("path must stay within the server volume"),
            component if component.contains('\0') => {
                bail!("path must stay within the server volume")
            }
            component => components.push(component.to_string()),
        }
    }

    Ok(components)
}

fn extract_archive_member<R: Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
    member: &ArchiveMember,
    staging: &Dir,
) -> Result<()> {
    let display = member.components.join("/");

    if member.is_dir {
        let directory = staging
            .walk(StdPath::new(&display), true)
            .with_context(|| format!("failed to create {display}"))?;
        if let Some(mode) = member.mode {
            let _ = volume_fs::apply_fd_attributes(
                directory.as_raw_fd(),
                volume_fs::AttributeUpdates {
                    permissions: Some(mode & 0o777),
                    ..Default::default()
                },
            );
        }
        return Ok(());
    }

    let (parents, name) = member.components.split_at(member.components.len() - 1);
    let directory = staging
        .walk(StdPath::new(&parents.join("/")), true)
        .with_context(|| format!("failed to create the parent of {display}"))?;
    let mut target = directory
        .open_file(
            OsStr::new(&name[0]),
            OpenMode {
                write: true,
                create: true,
                truncate: true,
                ..OpenMode::default()
            },
        )
        .with_context(|| format!("failed to create {display}"))?;
    let mut entry = archive
        .by_index(member.index)
        .context("The archive could not be read.")?;

    volume_fs::copy_counted(&mut entry, &mut target, &mut |_| Ok(()))
        .with_context(|| format!("failed to extract {display}"))?;

    if let Some(mode) = member.mode {
        volume_fs::apply_fd_attributes(
            target.as_raw_fd(),
            volume_fs::AttributeUpdates {
                permissions: Some(mode & 0o777),
                ..Default::default()
            },
        )?;
    }

    Ok(())
}

/// Moves an entry between two directories without replacing anything,
/// falling back to a descriptor-based copy across filesystems.
fn move_entry(from: &Dir, name: &OsStr, to: &Dir, to_name: &OsStr) -> std::io::Result<()> {
    match from.rename(name, to, to_name, false) {
        Err(error) if error.raw_os_error() == Some(libc::EXDEV) => {
            from.copy_tree(name, to, to_name, &mut |_| Ok(()))?;
            from.remove_tree(name)
        }
        result => result,
    }
}

/// Validates an upload request and returns the path the file will be written
/// to. Nothing is written yet so the caller can stream the body to disk.
pub(super) fn prepare_upload_target(
    server: &ManagedServerRecord,
    requested_path: &str,
    name: &str,
) -> Result<PathBuf> {
    let volume_path = ensure_server_volume(server)?;
    let directory_path = resolve_destination_directory(&volume_path, requested_path)?;
    let file_path = directory_path.join(validate_entry_name(name)?);

    ensure_upload_target_replaceable(&file_path)?;

    Ok(file_path)
}

/// Uploads replace an existing regular file (re-uploading an edited config or
/// plugin is the common case) but never a directory or a symlink.
pub(super) fn ensure_upload_target_replaceable(path: &StdPath) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("A symlink with that name already exists and cannot be replaced.")
        }
        Ok(metadata) if metadata.is_dir() => {
            bail!("A directory with that name already exists.")
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("failed to read metadata for {}", path.display()))
        }
    }
}

pub(super) fn resolve_destination_directory(
    volume_path: &PathBuf,
    destination: &str,
) -> Result<PathBuf> {
    let destination_path =
        resolve_existing_server_path(volume_path, &normalize_relative_path(destination)?)?;

    if !fs::metadata(&destination_path)
        .with_context(|| format!("failed to read metadata for {}", destination_path.display()))?
        .is_dir()
    {
        bail!("The requested destination is not a directory.");
    }

    Ok(destination_path)
}

pub(super) fn transfer_targets(
    volume_path: &PathBuf,
    paths: &[String],
    destination_path: &PathBuf,
) -> Result<Vec<(PathBuf, PathBuf)>> {
    if paths.is_empty() {
        bail!("Please select at least one file or directory.");
    }

    let mut seen_targets = BTreeSet::new();
    let mut transfers = Vec::with_capacity(paths.len());

    for path in paths {
        let normalized_path = normalize_relative_path(path)?;

        if normalized_path.is_empty() {
            bail!("The server root cannot be moved or copied.");
        }

        let source_path = resolve_existing_server_path(volume_path, &normalized_path)?;
        let metadata = fs::metadata(&source_path)
            .with_context(|| format!("failed to read metadata for {}", source_path.display()))?;
        let target_name = source_path
            .file_name()
            .context("failed to determine file name")?;
        let target_path = destination_path.join(target_name);

        if target_path.exists() {
            bail!("A file or directory with that name already exists in the destination.");
        }

        if metadata.is_dir() && destination_path.starts_with(&source_path) {
            bail!("A directory cannot be moved or copied into itself.");
        }

        let target_key = target_path.to_string_lossy().to_string();
        if !seen_targets.insert(target_key) {
            bail!("Two selected items would collide in the destination.");
        }

        transfers.push((source_path, target_path));
    }

    Ok(transfers)
}

pub(super) fn copy_path_recursive(source_path: &PathBuf, target_path: &PathBuf) -> Result<()> {
    let metadata = fs::symlink_metadata(source_path)
        .with_context(|| format!("failed to read metadata for {}", source_path.display()))?;

    if metadata.file_type().is_symlink() {
        bail!("Symlinks are not supported in file transfers.");
    }

    if metadata.is_dir() {
        fs::create_dir(target_path)
            .with_context(|| format!("failed to create {}", target_path.display()))?;

        for entry in fs::read_dir(source_path)
            .with_context(|| format!("failed to read {}", source_path.display()))?
        {
            let entry =
                entry.with_context(|| format!("failed to read {}", source_path.display()))?;
            let child_source = entry.path();
            let child_target = target_path.join(entry.file_name());
            copy_path_recursive(&child_source, &child_target)?;
        }

        fs::set_permissions(target_path, metadata.permissions()).with_context(|| {
            format!("failed to update permissions for {}", target_path.display())
        })?;
    } else {
        fs::copy(source_path, target_path).with_context(|| {
            format!(
                "failed to copy {} to {}",
                source_path.display(),
                target_path.display()
            )
        })?;
        fs::set_permissions(target_path, metadata.permissions()).with_context(|| {
            format!("failed to update permissions for {}", target_path.display())
        })?;
    }

    Ok(())
}

pub(super) fn move_path_recursive(source_path: &PathBuf, target_path: &PathBuf) -> Result<()> {
    match fs::rename(source_path, target_path) {
        Ok(()) => Ok(()),
        Err(_) => {
            copy_path_recursive(source_path, target_path)?;
            remove_path_recursive(source_path)
        }
    }
}

pub(super) fn remove_path_recursive(path: &PathBuf) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("failed to read metadata for {}", path.display()))?;

    if metadata.is_dir() {
        fs::remove_dir_all(path).with_context(|| format!("failed to delete {}", path.display()))?;
    } else {
        fs::remove_file(path).with_context(|| format!("failed to delete {}", path.display()))?;
    }

    Ok(())
}

pub(super) fn normalize_permissions(permissions: &str) -> Result<u32> {
    let trimmed = permissions.trim();
    let normalized = trimmed.trim_start_matches('0');
    let normalized = if normalized.is_empty() {
        "000"
    } else {
        normalized
    };

    if normalized.len() != 3
        || normalized
            .chars()
            .any(|character| !('0'..='7').contains(&character))
    {
        bail!("Please enter a valid permission mode such as 644 or 755.");
    }

    u32::from_str_radix(normalized, 8).context("failed to parse permissions")
}

pub(super) fn archive_file_name(name: &str) -> Result<String> {
    let name = validate_entry_name(name)?;

    if name.to_ascii_lowercase().ends_with(".zip") {
        Ok(name.to_string())
    } else {
        Ok(format!("{name}.zip"))
    }
}

pub(super) fn archive_source_paths(paths: &[String]) -> Result<Vec<String>> {
    if paths.is_empty() {
        bail!("Please select at least one file or directory to archive.");
    }

    let mut normalized_paths = Vec::with_capacity(paths.len());

    for path in paths {
        let normalized_path = normalize_relative_path(path)?;

        if normalized_path.is_empty() {
            bail!("The server root cannot be archived this way.");
        }

        normalized_paths.push(normalized_path);
    }

    Ok(normalized_paths)
}

pub(super) fn filesystem_entry_payload(
    volume_path: &PathBuf,
    entry_path: PathBuf,
) -> Result<Option<FilesystemEntryPayload>> {
    let symlink_metadata = fs::symlink_metadata(&entry_path)
        .with_context(|| format!("failed to read metadata for {}", entry_path.display()))?;

    if symlink_metadata.file_type().is_symlink() {
        return Ok(None);
    }

    let metadata = fs::metadata(&entry_path)
        .with_context(|| format!("failed to read metadata for {}", entry_path.display()))?;
    let relative_path = entry_path
        .strip_prefix(volume_path)
        .context("failed to determine relative path")?
        .to_string_lossy()
        .replace('\\', "/");
    let name = entry_path
        .file_name()
        .and_then(|name| name.to_str())
        .context("failed to determine file name")?
        .to_string();

    Ok(Some(FilesystemEntryPayload {
        kind: if metadata.is_dir() {
            "directory".to_string()
        } else {
            "file".to_string()
        },
        last_modified_at: modified_at(&metadata),
        name,
        path: relative_path,
        permissions: get_permissions_string(&metadata.permissions()),
        size_bytes: if metadata.is_file() {
            Some(metadata.len())
        } else {
            None
        },
    }))
}

pub(crate) fn ensure_server_volume(server: &ManagedServerRecord) -> Result<PathBuf> {
    let volume_path = resolve_volume_path(server)?;
    fs::create_dir_all(&volume_path)
        .with_context(|| format!("failed to create {}", volume_path.display()))?;
    fs::canonicalize(&volume_path)
        .with_context(|| format!("failed to resolve {}", volume_path.display()))
}

pub(super) fn normalize_relative_path(path: &str) -> Result<String> {
    if path.trim().is_empty() {
        return Ok(String::new());
    }

    let mut segments = Vec::new();

    for component in StdPath::new(path).components() {
        match component {
            std::path::Component::Normal(segment) => {
                segments.push(segment.to_string_lossy().to_string())
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                bail!("path must stay within the server volume");
            }
        }
    }

    Ok(segments.join("/"))
}

pub(super) fn resolve_existing_server_path(
    volume_path: &PathBuf,
    relative_path: &str,
) -> Result<PathBuf> {
    if relative_path.is_empty() {
        return Ok(volume_path.clone());
    }

    let candidate = safe_join_relative(volume_path, relative_path)?;
    let resolved = fs::canonicalize(&candidate)
        .with_context(|| format!("failed to resolve {}", candidate.display()))?;

    if !resolved.starts_with(volume_path) {
        bail!("path must stay within the server volume");
    }

    Ok(resolved)
}

pub(super) fn resolve_server_path_for_write(
    volume_path: &PathBuf,
    relative_path: &str,
) -> Result<PathBuf> {
    let candidate = safe_join_relative(volume_path, relative_path)?;

    if candidate.exists() {
        let resolved = fs::canonicalize(&candidate)
            .with_context(|| format!("failed to resolve {}", candidate.display()))?;

        if !resolved.starts_with(volume_path) {
            bail!("path must stay within the server volume");
        }

        return Ok(resolved);
    }

    let parent = candidate
        .parent()
        .context("path must stay within the server volume")?;
    let resolved_parent = fs::canonicalize(parent)
        .with_context(|| format!("failed to resolve {}", parent.display()))?;

    if !resolved_parent.starts_with(volume_path) {
        bail!("path must stay within the server volume");
    }

    let name = candidate
        .file_name()
        .context("path must stay within the server volume")?;

    Ok(resolved_parent.join(name))
}

pub(super) fn validate_entry_name(name: &str) -> Result<&str> {
    let trimmed = name.trim();

    if trimmed.is_empty() {
        bail!("name cannot be empty");
    }

    let path = StdPath::new(trimmed);
    let mut components = path.components();

    match (components.next(), components.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(trimmed),
        _ => bail!("name must be a single path segment"),
    }
}

pub(super) fn parent_relative_path(path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }

    let mut segments = path.split('/').collect::<Vec<_>>();
    segments.pop();

    Some(segments.join("/"))
}

pub(super) fn modified_at(metadata: &fs::Metadata) -> Option<u64> {
    metadata
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs())
}

#[cfg(unix)]
pub(super) fn format_permissions(mode: u32) -> String {
    format!("{:03o}", mode & 0o777)
}

#[cfg(unix)]
fn get_permissions_string(permissions: &std::fs::Permissions) -> Option<String> {
    Some(format_permissions(permissions.mode()))
}

#[cfg(not(unix))]
fn get_permissions_string(_permissions: &std::fs::Permissions) -> Option<String> {
    None
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::Read;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;

    fn archive_contents(path: &StdPath) -> Vec<(String, Vec<u8>)> {
        let mut archive = zip::ZipArchive::new(fs::File::open(path).unwrap()).unwrap();
        let mut contents = Vec::new();

        for index in 0..archive.len() {
            let mut entry = archive.by_index(index).unwrap();
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).unwrap();
            contents.push((entry.name().to_string(), bytes));
        }

        contents
    }

    #[test]
    fn create_archive_never_follows_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        let outside = temp.path().join("outside");
        fs::create_dir_all(volume.join("d/sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("shadow"), "host-secret").unwrap();
        fs::write(volume.join("d/sub/keep.txt"), "kept").unwrap();
        symlink(outside.join("shadow"), volume.join("d/s")).unwrap();
        symlink(&outside, volume.join("d/root")).unwrap();
        symlink(outside.join("missing"), volume.join("d/dangling")).unwrap();
        symlink("../../outside/shadow", volume.join("d/relative")).unwrap();
        symlink(&outside, volume.join("linked-dir")).unwrap();

        create_archive_in(
            &volume,
            &["d".to_string(), "linked-dir".to_string()],
            "",
            "out.zip",
        )
        .unwrap();

        let contents = archive_contents(&volume.join("out.zip"));
        let names = contents.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>();

        assert!(names.contains(&"d/sub/keep.txt"), "{names:?}");
        assert!(
            contents.iter().all(|(_, bytes)| bytes != b"host-secret"),
            "host file leaked: {names:?}"
        );
        assert!(names.iter().all(|name| !name.starts_with("linked-dir")));
        assert!(names.iter().all(|name| !name.starts_with("d/root/")));
    }

    #[test]
    fn create_archive_refuses_symlinked_destination_and_existing_names() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        let outside = temp.path().join("outside");
        fs::create_dir_all(&volume).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(volume.join("a.txt"), "a").unwrap();
        fs::write(volume.join("taken.zip"), "x").unwrap();
        symlink(&outside, volume.join("out")).unwrap();

        create_archive_in(&volume, &["a.txt".to_string()], "out", "x.zip").unwrap_err();
        assert!(!outside.join("x.zip").exists());

        let error = create_archive_in(&volume, &["a.txt".to_string()], "", "taken.zip")
            .unwrap_err()
            .to_string();
        assert!(error.contains("already exists"));
        assert_eq!(fs::read_to_string(volume.join("taken.zip")).unwrap(), "x");
    }

    fn write_zip(path: &StdPath, build: impl FnOnce(&mut zip::ZipWriter<fs::File>)) {
        let mut writer = zip::ZipWriter::new(fs::File::create(path).unwrap());
        build(&mut writer);
        writer.finish().unwrap();
    }

    fn zip_options() -> zip::write::SimpleFileOptions {
        zip::write::SimpleFileOptions::default()
    }

    #[test]
    fn extract_archive_uses_private_staging_and_moves_entries_in() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        fs::create_dir_all(volume.join("dest")).unwrap();
        write_zip(&volume.join("a.zip"), |writer| {
            writer.add_directory("plugins/", zip_options()).unwrap();
            writer.start_file("plugins/a/b.txt", zip_options()).unwrap();
            writer.write_all(b"hello").unwrap();
            writer.start_file("top.txt", zip_options()).unwrap();
            writer.write_all(b"top").unwrap();
        });

        extract_archive_in(&volume, "a.zip", "dest").unwrap();

        assert_eq!(fs::read_to_string(volume.join("dest/plugins/a/b.txt")).unwrap(), "hello");
        assert_eq!(fs::read_to_string(volume.join("dest/top.txt")).unwrap(), "top");
        // Nothing is staged inside the tenant-writable volume ...
        for entry in fs::read_dir(&volume).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(!name.to_string_lossy().starts_with(".skyport"), "{name:?}");
        }
        // ... and the private staging area is cleaned up.
        let staging = temp.path().join(volume_fs::STAGING_DIR_NAME);
        assert_eq!(fs::read_dir(&staging).unwrap().count(), 0);
        assert_eq!(
            fs::metadata(&staging).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let error = extract_archive_in(&volume, "a.zip", "dest").unwrap_err().to_string();
        assert!(error.contains("already exists"), "{error}");
    }

    #[test]
    fn extract_archive_refuses_zip_slip_and_symlink_members() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        fs::create_dir_all(&volume).unwrap();
        write_zip(&volume.join("slip.zip"), |writer| {
            writer.start_file("../escaped.txt", zip_options()).unwrap();
            writer.write_all(b"x").unwrap();
        });
        write_zip(&volume.join("abs.zip"), |writer| {
            writer.start_file("/abs.txt", zip_options()).unwrap();
            writer.write_all(b"x").unwrap();
        });
        write_zip(&volume.join("link.zip"), |writer| {
            writer
                .add_symlink("etc", temp.path().to_string_lossy(), zip_options())
                .unwrap();
            writer.start_file("etc/escaped.txt", zip_options()).unwrap();
            writer.write_all(b"x").unwrap();
        });

        for archive in ["slip.zip", "abs.zip", "link.zip"] {
            extract_archive_in(&volume, archive, "").expect_err(archive);
        }

        assert!(!temp.path().join("escaped.txt").exists());
        assert!(!volume.join("etc").exists());
    }

    #[test]
    fn extract_archive_refuses_symlinked_destination_and_archive() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        let outside = temp.path().join("outside");
        fs::create_dir_all(&volume).unwrap();
        fs::create_dir_all(&outside).unwrap();
        write_zip(&outside.join("host.zip"), |writer| {
            writer.start_file("host.txt", zip_options()).unwrap();
            writer.write_all(b"x").unwrap();
        });
        fs::copy(outside.join("host.zip"), volume.join("ok.zip")).unwrap();
        symlink(&outside, volume.join("cron.d")).unwrap();
        symlink(outside.join("host.zip"), volume.join("linked.zip")).unwrap();

        extract_archive_in(&volume, "ok.zip", "cron.d").unwrap_err();
        assert!(!outside.join("host.txt").exists());

        extract_archive_in(&volume, "linked.zip", "").unwrap_err();
        assert!(!volume.join("host.txt").exists());
    }
}
