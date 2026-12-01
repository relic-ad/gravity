use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path as StdPath, PathBuf};

use anyhow::{bail, Context, Result};

use super::{
    resolve_volume_path, DirectoryListingPayload, FileContentsPayload, FilesystemEntryPayload,
};
use crate::server_registry::ManagedServerRecord;
use crate::volume_fs::{self, Dir, EntryKind, EntryStat, OpenMode, StagingDir};

/// A server volume opened for daemon file operations. Every access goes
/// through `root` (an open descriptor) and `volume_fs`, never through a
/// path joined onto the volume, because the tenant controls the content of
/// the volume and can plant or swap symlinks at any time.
pub(super) struct Volume {
    pub(super) path: PathBuf,
    pub(super) root: Dir,
}

impl Volume {
    pub(super) fn for_server(server: &ManagedServerRecord) -> Result<Volume> {
        Volume::open(&ensure_server_volume(server)?)
    }

    pub(super) fn open(path: &StdPath) -> Result<Volume> {
        let root =
            Dir::open(path).with_context(|| format!("failed to open {}", path.display()))?;

        Ok(Volume {
            path: path.to_path_buf(),
            root,
        })
    }

    /// Opens an existing directory, refusing symlinks on every component.
    fn directory(&self, relative: &str) -> Result<Dir> {
        self.root
            .walk(StdPath::new(relative), false)
            .map_err(|_| anyhow::anyhow!("The requested path is not a directory."))
    }

    /// Opens the parent directory of an existing or future entry.
    fn parent_of(&self, relative: &str) -> Result<(Dir, OsString)> {
        self.root
            .parent_of(StdPath::new(relative))
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => {
                    anyhow::anyhow!("The requested path does not exist.")
                }
                _ => anyhow::anyhow!("The requested path is not valid: {error}"),
            })
    }

    /// Opens the parent of an existing entry and returns its `lstat`.
    fn existing_entry(&self, relative: &str) -> Result<(Dir, OsString, EntryStat)> {
        let (parent, name) = self.parent_of(relative)?;
        let stat = parent
            .try_stat(&name)?
            .ok_or_else(|| anyhow::anyhow!("{relative} does not exist."))?;

        Ok((parent, name, stat))
    }
}

pub(super) fn list_directory(
    server: &ManagedServerRecord,
    requested_path: &str,
) -> Result<DirectoryListingPayload> {
    list_directory_in(&Volume::for_server(server)?, requested_path)
}

pub(super) fn list_directory_in(
    volume: &Volume,
    requested_path: &str,
) -> Result<DirectoryListingPayload> {
    let normalized_path = normalize_relative_path(requested_path)?;
    let directory = volume.directory(&normalized_path)?;

    let mut entries = directory
        .entries()
        .with_context(|| format!("failed to read {normalized_path}"))?
        .into_iter()
        .filter_map(|(name, stat)| filesystem_entry_payload(&normalized_path, &name, &stat))
        .collect::<Vec<_>>();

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

/// Largest file the editor opens.
const MAX_EDITOR_READ_BYTES: u64 = 1024 * 1024;

pub(super) fn read_text_file(
    server: &ManagedServerRecord,
    requested_path: &str,
) -> Result<FileContentsPayload> {
    read_text_file_in(&Volume::for_server(server)?, requested_path)
}

pub(super) fn read_text_file_in(volume: &Volume, requested_path: &str) -> Result<FileContentsPayload> {
    let normalized_path = normalize_relative_path(requested_path)?;

    if normalized_path.is_empty() {
        bail!("The requested path is not a file.");
    }

    let (parent, name) = volume.parent_of(&normalized_path)?;
    let file = parent
        .open_file(&name, OpenMode::read())
        .map_err(|_| anyhow::anyhow!("The requested path is not a file."))?;
    let stat = volume_fs::fd_stat(&file)?;

    if stat.size > MAX_EDITOR_READ_BYTES {
        bail!("This file is too large to open in the editor.");
    }

    let mut bytes = Vec::new();
    file.take(MAX_EDITOR_READ_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read {normalized_path}"))?;

    if bytes.len() as u64 > MAX_EDITOR_READ_BYTES {
        bail!("This file is too large to open in the editor.");
    }

    if bytes.contains(&0) {
        bail!("This file could not be opened as text.");
    }

    let contents = String::from_utf8(bytes).context("This file could not be opened as text.")?;

    Ok(FileContentsPayload {
        contents,
        last_modified_at: modified_at(&stat),
        path: normalized_path,
        permissions: Some(format_permissions(stat.mode)),
        size_bytes: stat.size,
    })
}

pub(super) fn write_text_file(
    server: &ManagedServerRecord,
    requested_path: &str,
    contents: &str,
) -> Result<()> {
    write_text_file_in(&Volume::for_server(server)?, requested_path, contents)
}

pub(super) fn write_text_file_in(volume: &Volume, requested_path: &str, contents: &str) -> Result<()> {
    if contents.len() > 2 * 1024 * 1024 {
        bail!("This file is too large to save through the editor.");
    }

    let normalized_path = normalize_relative_path(requested_path)?;

    if normalized_path.is_empty() {
        bail!("The requested path is not a file.");
    }

    let (parent, name) = volume.parent_of(&normalized_path)?;

    if parent
        .try_stat(&name)?
        .is_some_and(|stat| stat.kind != EntryKind::File)
    {
        bail!("The requested path is not a file.");
    }

    parent
        .open_file(&name, OpenMode::overwrite())
        .and_then(|mut file| file.write_all(contents.as_bytes()))
        .with_context(|| format!("failed to write {normalized_path}"))?;

    Ok(())
}

pub(super) fn create_file(
    server: &ManagedServerRecord,
    requested_path: &str,
    name: &str,
) -> Result<()> {
    create_file_in(&Volume::for_server(server)?, requested_path, name)
}

pub(super) fn create_file_in(volume: &Volume, requested_path: &str, name: &str) -> Result<()> {
    let directory = volume.directory(&normalize_relative_path(requested_path)?)?;
    let name = validate_entry_name(name)?;

    match directory.open_file(
        OsStr::new(name),
        OpenMode {
            write: true,
            create_new: true,
            ..OpenMode::default()
        },
    ) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!("A file or directory with that name already exists.")
        }
        Err(error) => Err(error).with_context(|| format!("failed to create {name}")),
    }
}

pub(super) fn create_directory(
    server: &ManagedServerRecord,
    requested_path: &str,
    name: &str,
) -> Result<()> {
    create_directory_in(&Volume::for_server(server)?, requested_path, name)
}

pub(super) fn create_directory_in(volume: &Volume, requested_path: &str, name: &str) -> Result<()> {
    let directory = volume.directory(&normalize_relative_path(requested_path)?)?;
    let name = validate_entry_name(name)?;

    match directory.create_dir(OsStr::new(name), 0o755) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!("A file or directory with that name already exists.")
        }
        Err(error) => Err(error).with_context(|| format!("failed to create {name}")),
    }
}

pub(super) fn delete_files(server: &ManagedServerRecord, paths: &[String]) -> Result<()> {
    delete_files_in(&Volume::for_server(server)?, paths)
}

pub(super) fn delete_files_in(volume: &Volume, paths: &[String]) -> Result<()> {
    if paths.is_empty() {
        bail!("Please select at least one file or directory.");
    }

    for path in paths {
        let normalized_path = normalize_relative_path(path)?;

        if normalized_path.is_empty() {
            bail!("The server root cannot be deleted.");
        }

        let (parent, name, _) = volume.existing_entry(&normalized_path)?;

        parent
            .remove_tree(&name)
            .with_context(|| format!("failed to delete {normalized_path}"))?;
    }

    Ok(())
}

pub(super) fn rename_filesystem_entry(
    server: &ManagedServerRecord,
    requested_path: &str,
    name: &str,
) -> Result<()> {
    rename_filesystem_entry_in(&Volume::for_server(server)?, requested_path, name)
}

pub(super) fn rename_filesystem_entry_in(
    volume: &Volume,
    requested_path: &str,
    name: &str,
) -> Result<()> {
    let normalized_path = normalize_relative_path(requested_path)?;

    if normalized_path.is_empty() {
        bail!("The server root cannot be renamed.");
    }

    let (parent, source_name, _) = volume.existing_entry(&normalized_path)?;
    let target_name = OsStr::new(validate_entry_name(name)?);

    match parent.rename(&source_name, &parent, target_name, false) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!("A file or directory with that name already exists.")
        }
        Err(error) => Err(error).with_context(|| format!("failed to rename {normalized_path}")),
    }
}

pub(super) fn move_files(
    server: &ManagedServerRecord,
    paths: &[String],
    destination: &str,
) -> Result<()> {
    move_files_in(&Volume::for_server(server)?, paths, destination)
}

pub(super) fn move_files_in(volume: &Volume, paths: &[String], destination: &str) -> Result<()> {
    let (destination, transfers) = transfer_targets(volume, paths, destination)?;

    for transfer in transfers {
        move_entry(&transfer.parent, &transfer.name, &destination, &transfer.name).map_err(
            |error| match error.kind() {
                std::io::ErrorKind::AlreadyExists => anyhow::anyhow!(
                    "A file or directory with that name already exists in the destination."
                ),
                _ => anyhow::Error::new(error)
                    .context(format!("failed to move {}", transfer.relative)),
            },
        )?;
    }

    Ok(())
}

pub(super) fn copy_files(
    server: &ManagedServerRecord,
    paths: &[String],
    destination: &str,
) -> Result<()> {
    copy_files_in(&Volume::for_server(server)?, paths, destination)
}

pub(super) fn copy_files_in(volume: &Volume, paths: &[String], destination: &str) -> Result<()> {
    let (destination, transfers) = transfer_targets(volume, paths, destination)?;

    for transfer in transfers {
        if let Err(error) =
            transfer
                .parent
                .copy_tree(&transfer.name, &destination, &transfer.name, &mut |_| Ok(()))
        {
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                let _ = destination.remove_tree(&transfer.name);
            }

            return Err(match error.kind() {
                std::io::ErrorKind::AlreadyExists => anyhow::anyhow!(
                    "A file or directory with that name already exists in the destination."
                ),
                std::io::ErrorKind::InvalidInput => {
                    anyhow::anyhow!("Symlinks are not supported in file transfers.")
                }
                _ => anyhow::Error::new(error)
                    .context(format!("failed to copy {}", transfer.relative)),
            });
        }
    }

    Ok(())
}

pub(super) fn update_file_permissions(
    server: &ManagedServerRecord,
    paths: &[String],
    permissions: &str,
) -> Result<()> {
    update_file_permissions_in(&Volume::for_server(server)?, paths, permissions)
}

pub(super) fn update_file_permissions_in(
    volume: &Volume,
    paths: &[String],
    permissions: &str,
) -> Result<()> {
    let mode = normalize_permissions(permissions)?;

    if paths.is_empty() {
        bail!("Please select at least one file or directory.");
    }

    for path in paths {
        let normalized_path = normalize_relative_path(path)?;

        if normalized_path.is_empty() {
            bail!("The server root permissions cannot be changed here.");
        }

        volume_fs::set_attributes(
            &volume.path,
            StdPath::new(&normalized_path),
            volume_fs::AttributeUpdates {
                permissions: Some(mode),
                ..Default::default()
            },
        )
        .with_context(|| format!("failed to update permissions for {normalized_path}"))?;
    }

    Ok(())
}

pub(super) fn create_archive(
    server: &ManagedServerRecord,
    paths: &[String],
    requested_path: &str,
    name: &str,
) -> Result<()> {
    create_archive_in(&Volume::for_server(server)?, paths, requested_path, name)
}

pub(super) fn create_archive_in(
    volume: &Volume,
    paths: &[String],
    requested_path: &str,
    name: &str,
) -> Result<()> {
    let root = &volume.root;
    let destination = open_destination_directory(root, requested_path)?;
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

    let result = write_zip_archive(root, &sources, file);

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
    extract_archive_in(&Volume::for_server(server)?, requested_path, destination)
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
    volume: &Volume,
    requested_path: &str,
    destination: &str,
) -> Result<()> {
    let root = &volume.root;
    let archive_path = normalize_relative_path(requested_path)?;

    if archive_path.is_empty() {
        bail!("Please choose an archive to extract.");
    }

    let file = root
        .parent_of(StdPath::new(&archive_path))
        .and_then(|(parent, name)| parent.open_file(&name, OpenMode::read()))
        .map_err(|_| anyhow::anyhow!("The requested path is not a file."))?;
    let destination = open_destination_directory(root, destination)?;
    let mut archive =
        zip::ZipArchive::new(file).context("The archive could not be read as a zip file.")?;
    let (members, top_level) = plan_archive_members(&mut archive)?;

    for entry in &top_level {
        if destination.try_stat(OsStr::new(entry))?.is_some() {
            bail!("{entry} already exists in the destination.");
        }
    }

    let staging = StagingDir::new(&volume.path)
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

/// An upload being streamed into a private staging directory. Nothing is
/// visible in the volume until [`PendingUpload::finish`] renames it into the
/// destination directory descriptor.
pub(super) struct PendingUpload {
    destination: Dir,
    name: OsString,
    staging: StagingDir,
}

const STAGED_UPLOAD_NAME: &str = "upload";

/// Validates an upload request and opens the staged file the body is
/// streamed into.
pub(super) fn begin_upload(
    server: &ManagedServerRecord,
    requested_path: &str,
    name: &str,
) -> Result<(PendingUpload, fs::File)> {
    begin_upload_in(&Volume::for_server(server)?, requested_path, name)
}

pub(super) fn begin_upload_in(
    volume: &Volume,
    requested_path: &str,
    name: &str,
) -> Result<(PendingUpload, fs::File)> {
    let destination = volume
        .directory(&normalize_relative_path(requested_path)?)
        .map_err(|_| anyhow::anyhow!("The requested destination is not a directory."))?;
    let name = OsString::from(validate_entry_name(name)?);

    ensure_upload_target_replaceable(destination.try_stat(&name)?)?;

    let staging = StagingDir::new(&volume.path).context("failed to stage the upload")?;
    let file = staging
        .dir()
        .open_file(
            OsStr::new(STAGED_UPLOAD_NAME),
            OpenMode {
                write: true,
                create_new: true,
                ..OpenMode::default()
            },
        )
        .context("failed to stage the upload")?;

    Ok((
        PendingUpload {
            destination,
            name,
            staging,
        },
        file,
    ))
}

impl PendingUpload {
    /// Moves the staged upload into place, atomically replacing an existing
    /// regular file but never a directory or a symlink.
    pub(super) fn finish(self) -> Result<()> {
        ensure_upload_target_replaceable(self.destination.try_stat(&self.name)?)?;

        let staged = OsStr::new(STAGED_UPLOAD_NAME);
        match self
            .staging
            .dir()
            .rename(staged, &self.destination, &self.name, true)
        {
            Ok(()) => Ok(()),
            Err(error) if error.raw_os_error() == Some(libc::EXDEV) => {
                // Different filesystem: copy next to the target, then rename.
                let temporary = OsString::from(format!(
                    ".{}.{:016x}.upload",
                    self.name.to_string_lossy(),
                    rand::random::<u64>()
                ));
                self.staging
                    .dir()
                    .copy_tree(staged, &self.destination, &temporary, &mut |_| Ok(()))
                    .context("failed to write the upload")?;
                self.destination
                    .rename(&temporary, &self.destination, &self.name, true)
                    .inspect_err(|_| {
                        let _ = self.destination.remove_file(&temporary);
                    })
                    .context("failed to write the upload")
            }
            Err(error) => Err(error).context("failed to write the upload"),
        }
    }
}

/// Uploads replace an existing regular file (re-uploading an edited config or
/// plugin is the common case) but never a directory or a symlink.
pub(super) fn ensure_upload_target_replaceable(existing: Option<EntryStat>) -> Result<()> {
    match existing.map(|stat| stat.kind) {
        Some(EntryKind::Symlink) => {
            bail!("A symlink with that name already exists and cannot be replaced.")
        }
        Some(EntryKind::Dir) => bail!("A directory with that name already exists."),
        Some(EntryKind::Other) => bail!("A special file with that name already exists."),
        Some(EntryKind::File) | None => Ok(()),
    }
}

struct Transfer {
    parent: Dir,
    name: OsString,
    relative: String,
}

/// Validates move/copy sources and opens the destination directory.
fn transfer_targets(
    volume: &Volume,
    paths: &[String],
    destination: &str,
) -> Result<(Dir, Vec<Transfer>)> {
    if paths.is_empty() {
        bail!("Please select at least one file or directory.");
    }

    let destination_path = normalize_relative_path(destination)?;
    let destination = volume
        .directory(&destination_path)
        .map_err(|_| anyhow::anyhow!("The requested destination is not a directory."))?;
    let mut seen_targets = BTreeSet::new();
    let mut transfers = Vec::with_capacity(paths.len());

    for path in paths {
        let normalized_path = normalize_relative_path(path)?;

        if normalized_path.is_empty() {
            bail!("The server root cannot be moved or copied.");
        }

        let (parent, name, stat) = volume.existing_entry(&normalized_path)?;

        if destination.try_stat(&name)?.is_some() {
            bail!("A file or directory with that name already exists in the destination.");
        }

        if stat.kind == EntryKind::Dir
            && (destination_path == normalized_path
                || destination_path.starts_with(&format!("{normalized_path}/")))
        {
            bail!("A directory cannot be moved or copied into itself.");
        }

        if !seen_targets.insert(name.clone()) {
            bail!("Two selected items would collide in the destination.");
        }

        transfers.push(Transfer {
            parent,
            name,
            relative: normalized_path,
        });
    }

    Ok((destination, transfers))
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

fn filesystem_entry_payload(
    directory_path: &str,
    name: &OsStr,
    stat: &EntryStat,
) -> Option<FilesystemEntryPayload> {
    if stat.kind == EntryKind::Symlink {
        return None;
    }

    let name = name.to_str()?.to_string();
    let path = if directory_path.is_empty() {
        name.clone()
    } else {
        format!("{directory_path}/{name}")
    };

    Some(FilesystemEntryPayload {
        kind: if stat.kind == EntryKind::Dir {
            "directory".to_string()
        } else {
            "file".to_string()
        },
        last_modified_at: modified_at(stat),
        name,
        path,
        permissions: Some(format_permissions(stat.mode)),
        size_bytes: (stat.kind == EntryKind::File).then_some(stat.size),
    })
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

fn modified_at(stat: &EntryStat) -> Option<u64> {
    u64::try_from(stat.mtime).ok()
}

pub(super) fn format_permissions(mode: u32) -> String {
    format!("{:03o}", mode & 0o777)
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

        create_archive_in(&Volume::open(&volume).unwrap(),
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

        create_archive_in(&Volume::open(&volume).unwrap(), &["a.txt".to_string()], "out", "x.zip").unwrap_err();
        assert!(!outside.join("x.zip").exists());

        let error = create_archive_in(&Volume::open(&volume).unwrap(), &["a.txt".to_string()], "", "taken.zip")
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

        extract_archive_in(&Volume::open(&volume).unwrap(), "a.zip", "dest").unwrap();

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

        let error = extract_archive_in(&Volume::open(&volume).unwrap(), "a.zip", "dest").unwrap_err().to_string();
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
            extract_archive_in(&Volume::open(&volume).unwrap(), archive, "").expect_err(archive);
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

        extract_archive_in(&Volume::open(&volume).unwrap(), "ok.zip", "cron.d").unwrap_err();
        assert!(!outside.join("host.txt").exists());

        extract_archive_in(&Volume::open(&volume).unwrap(), "linked.zip", "").unwrap_err();
        assert!(!volume.join("host.txt").exists());
    }

    /// Volume with `link -> outside`, `file_link -> outside/secret.txt`,
    /// a dangling link and a relative traversal link.
    fn hostile_volume() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        let outside = temp.path().join("outside");
        fs::create_dir_all(volume.join("dir")).unwrap();
        fs::create_dir_all(outside.join("inner")).unwrap();
        fs::write(outside.join("secret.txt"), "secret").unwrap();
        fs::write(volume.join("dir/a.txt"), "a").unwrap();
        symlink(&outside, volume.join("link")).unwrap();
        symlink(outside.join("secret.txt"), volume.join("file_link")).unwrap();
        symlink(outside.join("missing"), volume.join("dangling")).unwrap();
        symlink("../outside", volume.join("relative")).unwrap();
        (temp, volume, outside)
    }

    fn assert_outside_untouched(outside: &StdPath) {
        assert_eq!(fs::read_to_string(outside.join("secret.txt")).unwrap(), "secret");
        assert!(outside.join("inner").is_dir());
        assert!(!outside.join("missing").exists());
        let mut names = fs::read_dir(outside)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(names, ["inner", "secret.txt"]);
    }

    #[test]
    fn file_operations_never_follow_symlinks() {
        let (_temp, volume_path, outside) = hostile_volume();
        fs::set_permissions(outside.join("secret.txt"), fs::Permissions::from_mode(0o600))
            .unwrap();
        let volume = Volume::open(&volume_path).unwrap();

        for parent in ["link", "relative"] {
            read_text_file_in(&volume, &format!("{parent}/secret.txt")).unwrap_err();
            write_text_file_in(&volume, &format!("{parent}/new.txt"), "x").unwrap_err();
            list_directory_in(&volume, parent).unwrap_err();
            create_file_in(&volume, parent, "new.txt").unwrap_err();
            create_directory_in(&volume, parent, "newdir").unwrap_err();
            delete_files_in(&volume, &[format!("{parent}/inner")]).unwrap_err();
            delete_files_in(&volume, &[format!("{parent}/secret.txt")]).unwrap_err();
            rename_filesystem_entry_in(&volume, &format!("{parent}/secret.txt"), "x").unwrap_err();
            update_file_permissions_in(&volume, &[format!("{parent}/secret.txt")], "777")
                .unwrap_err();
            copy_files_in(&volume, &["dir".to_string()], parent).unwrap_err();
            move_files_in(&volume, &["dir/a.txt".to_string()], parent).unwrap_err();
            assert!(begin_upload_in(&volume, parent, "upload.bin").is_err());
        }

        for link in ["file_link", "dangling"] {
            read_text_file_in(&volume, link).unwrap_err();
            write_text_file_in(&volume, link, "x").unwrap_err();
            update_file_permissions_in(&volume, &[link.to_string()], "777").unwrap_err();
            assert!(begin_upload_in(&volume, "", link).is_err());
        }

        // A copied tree containing a symlink is refused and cleaned up.
        fs::create_dir(volume_path.join("tree")).unwrap();
        symlink(outside.join("secret.txt"), volume_path.join("tree/s")).unwrap();
        copy_files_in(&volume, &["tree".to_string()], "dir").unwrap_err();
        assert!(!volume_path.join("dir/tree").exists());

        // Deleting a link removes the link only.
        delete_files_in(&volume, &["link".to_string(), "file_link".to_string()]).unwrap();
        assert!(fs::symlink_metadata(volume_path.join("link")).is_err());

        assert_outside_untouched(&outside);
        assert_eq!(
            fs::metadata(outside.join("secret.txt")).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn file_operations_work_inside_the_volume() {
        let (_temp, volume_path, outside) = hostile_volume();
        let volume = Volume::open(&volume_path).unwrap();

        create_directory_in(&volume, "dir", "sub").unwrap();
        create_file_in(&volume, "dir/sub", "new.txt").unwrap();
        write_text_file_in(&volume, "dir/sub/new.txt", "hello").unwrap();
        assert_eq!(read_text_file_in(&volume, "dir/sub/new.txt").unwrap().contents, "hello");
        create_file_in(&volume, "dir/sub", "new.txt").unwrap_err();

        let listing = list_directory_in(&volume, "").unwrap();
        let names = listing.entries.iter().map(|entry| entry.name.as_str()).collect::<Vec<_>>();
        assert_eq!(names, ["dir"], "symlinks are hidden");

        rename_filesystem_entry_in(&volume, "dir/sub/new.txt", "renamed.txt").unwrap();
        rename_filesystem_entry_in(&volume, "dir/sub/renamed.txt", "a.txt").unwrap();
        fs::write(volume_path.join("dir/sub/b.txt"), "b").unwrap();
        rename_filesystem_entry_in(&volume, "dir/sub/b.txt", "a.txt").unwrap_err();

        fs::create_dir(volume_path.join("dest")).unwrap();
        copy_files_in(&volume, &["dir".to_string()], "dest").unwrap();
        assert_eq!(fs::read_to_string(volume_path.join("dest/dir/sub/a.txt")).unwrap(), "hello");
        copy_files_in(&volume, &["dir".to_string()], "dir/sub").unwrap_err();
        move_files_in(&volume, &["dest/dir".to_string()], "dir/sub").unwrap();
        assert!(volume_path.join("dir/sub/dir/a.txt").exists());
        move_files_in(&volume, &["dir".to_string()], "dir/sub").unwrap_err();

        update_file_permissions_in(&volume, &["dir/a.txt".to_string()], "600").unwrap();
        assert_eq!(
            fs::metadata(volume_path.join("dir/a.txt")).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let (upload, mut file) = begin_upload_in(&volume, "dir", "a.txt").unwrap();
        file.write_all(b"uploaded").unwrap();
        drop(file);
        upload.finish().unwrap();
        assert_eq!(fs::read_to_string(volume_path.join("dir/a.txt")).unwrap(), "uploaded");

        delete_files_in(&volume, &["dir".to_string()]).unwrap();
        assert!(!volume_path.join("dir").exists());
        assert_outside_untouched(&outside);
    }
}
