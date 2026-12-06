use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::path::{Path as StdPath, PathBuf};

use anyhow::{Context, Result, bail};

use super::{
    DirectoryListingPayload, FileContentsPayload, FilesystemEntryPayload, resolve_volume_path,
};
use crate::denylist::Denylist;
use crate::quota::{self, Allowance, DiskQuota, QUOTA_EXCEEDED_MESSAGE};
use crate::server_registry::ManagedServerRecord;
use crate::volume_fs::{self, Dir, EntryKind, EntryStat, OpenMode, StagingDir};

/// A server volume opened for daemon file operations. Every access goes
/// through `root` (an open descriptor) and `volume_fs`, never through a
/// path joined onto the volume, because the tenant controls the content of
/// the volume and can plant or swap symlinks at any time.
pub(super) struct Volume {
    pub(super) path: PathBuf,
    pub(super) root: Dir,
    /// The cargo's `file_denylist`: matching paths cannot be read, written,
    /// renamed, moved, copied, deleted, or included in archives.
    pub(super) denylist: Denylist,
    /// The server's disk limit; `None` only in tests.
    pub(super) quota: Option<DiskQuota>,
}

/// Turns a quota error into the user-facing message (context wrappers would
/// otherwise hide it).
fn quota_aware(error: std::io::Error, context: impl FnOnce() -> String) -> anyhow::Error {
    if error.kind() == std::io::ErrorKind::StorageFull {
        anyhow::anyhow!(QUOTA_EXCEEDED_MESSAGE)
    } else {
        anyhow::Error::new(error).context(context())
    }
}

pub(super) const DENYLIST_MESSAGE: &str =
    "This file is protected by the server's denylist and cannot be accessed or modified";

/// Joins a volume-relative directory and an entry name.
fn join_relative(directory: &str, name: &str) -> String {
    if directory.is_empty() {
        name.to_string()
    } else {
        format!("{directory}/{name}")
    }
}

impl Volume {
    pub(super) fn for_server(server: &ManagedServerRecord) -> Result<Volume> {
        let mut volume = Volume::open(&ensure_server_volume(server)?)?;
        volume.denylist = Denylist::new(&server.cargo.file_denylist);
        volume.quota = Some(DiskQuota::new(
            server.id,
            server.limits.disk_mib,
            &volume.path,
        ));
        Ok(volume)
    }

    pub(super) fn open(path: &StdPath) -> Result<Volume> {
        let root = Dir::open(path).with_context(|| format!("failed to open {}", path.display()))?;

        Ok(Volume {
            path: path.to_path_buf(),
            root,
            denylist: Denylist::default(),
            quota: None,
        })
    }

    /// Room left under the disk limit, as a byte allowance.
    fn allowance(&self) -> Result<Allowance> {
        match &self.quota {
            Some(quota) => Ok(Allowance::new(
                quota.remaining().context("failed to measure disk usage")?,
            )),
            None => Ok(Allowance::unlimited()),
        }
    }

    fn ensure_room(&self, bytes: u64) -> Result<()> {
        if bytes > self.allowance()?.remaining() {
            bail!(QUOTA_EXCEEDED_MESSAGE);
        }
        Ok(())
    }

    fn charge(&self, bytes: u64) {
        if let Some(quota) = &self.quota {
            quota.charge(bytes);
        }
    }

    fn release(&self, bytes: u64) {
        if let Some(quota) = &self.quota {
            quota.release(bytes);
        }
    }

    fn ensure_allowed(&self, path: &str, is_dir: bool) -> Result<()> {
        if self.denylist.is_denied(path, is_dir) {
            bail!("{DENYLIST_MESSAGE}: {path}");
        }
        Ok(())
    }

    /// Refuses when `name` (labelled `path`) or anything below it is denied.
    fn ensure_tree_allowed(&self, parent: &Dir, name: &OsStr, path: &str) -> Result<()> {
        if let Some(denied) = self.denylist.first_denied_in_tree(parent, name, path)? {
            bail!("{DENYLIST_MESSAGE}: {denied}");
        }
        Ok(())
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

pub(super) fn read_text_file_in(
    volume: &Volume,
    requested_path: &str,
) -> Result<FileContentsPayload> {
    let normalized_path = normalize_relative_path(requested_path)?;

    if normalized_path.is_empty() {
        bail!("The requested path is not a file.");
    }

    volume.ensure_allowed(&normalized_path, false)?;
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

pub(super) fn write_text_file_in(
    volume: &Volume,
    requested_path: &str,
    contents: &str,
) -> Result<()> {
    if contents.len() > 2 * 1024 * 1024 {
        bail!("This file is too large to save through the editor.");
    }

    let normalized_path = normalize_relative_path(requested_path)?;

    if normalized_path.is_empty() {
        bail!("The requested path is not a file.");
    }

    volume.ensure_allowed(&normalized_path, false)?;
    let (parent, name) = volume.parent_of(&normalized_path)?;

    let existing = parent.try_stat(&name)?;
    if existing.is_some_and(|stat| stat.kind != EntryKind::File) {
        bail!("The requested path is not a file.");
    }

    let old_size = existing.map_or(0, |stat| stat.size);
    let new_size = contents.len() as u64;
    volume.ensure_room(new_size.saturating_sub(old_size))?;

    parent
        .open_file(&name, OpenMode::overwrite())
        .and_then(|mut file| file.write_all(contents.as_bytes()))
        .with_context(|| format!("failed to write {normalized_path}"))?;

    volume.charge(new_size.saturating_sub(old_size));
    volume.release(old_size.saturating_sub(new_size));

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
    let directory_path = normalize_relative_path(requested_path)?;
    let directory = volume.directory(&directory_path)?;
    let name = validate_entry_name(name)?;
    volume.ensure_allowed(&join_relative(&directory_path, name), false)?;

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
    let directory_path = normalize_relative_path(requested_path)?;
    let directory = volume.directory(&directory_path)?;
    let name = validate_entry_name(name)?;
    volume.ensure_allowed(&join_relative(&directory_path, name), true)?;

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
        volume.ensure_tree_allowed(&parent, &name, &normalized_path)?;
        let size = quota::entry_size(&parent, &name).unwrap_or(0);

        let result = parent.remove_tree(&name);
        if let Some(quota) = &volume.quota {
            match result {
                Ok(()) => quota.release(size),
                // Partially deleted: measure again next time.
                Err(_) => quota.invalidate(),
            }
        }
        result.with_context(|| format!("failed to delete {normalized_path}"))?;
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
    let target_name = validate_entry_name(name)?;
    let target_path = join_relative(
        &parent_relative_path(&normalized_path).unwrap_or_default(),
        target_name,
    );
    volume.ensure_tree_allowed(&parent, &source_name, &normalized_path)?;
    volume.ensure_tree_allowed(&parent, &source_name, &target_path)?;
    let target_name = OsStr::new(target_name);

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
        move_entry(
            &transfer.parent,
            &transfer.name,
            &destination,
            &transfer.name,
        )
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => anyhow::anyhow!(
                "A file or directory with that name already exists in the destination."
            ),
            _ => anyhow::Error::new(error).context(format!("failed to move {}", transfer.relative)),
        })?;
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
    let mut allowance = volume.allowance()?;

    let mut total = 0_u64;
    for transfer in &transfers {
        total = total.saturating_add(quota::entry_size(&transfer.parent, &transfer.name)?);
    }
    if total > allowance.remaining() {
        bail!(QUOTA_EXCEEDED_MESSAGE);
    }

    for transfer in transfers {
        let written_before = allowance.written;
        let result =
            transfer
                .parent
                .copy_tree(&transfer.name, &destination, &transfer.name, &mut |bytes| {
                    allowance.consume(bytes)
                });
        volume.charge(allowance.written - written_before);

        if let Err(error) = result {
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                let _ = destination.remove_tree(&transfer.name);
                if let Some(quota) = &volume.quota {
                    quota.invalidate();
                }
            }

            return Err(match error.kind() {
                std::io::ErrorKind::AlreadyExists => anyhow::anyhow!(
                    "A file or directory with that name already exists in the destination."
                ),
                std::io::ErrorKind::InvalidInput => {
                    anyhow::anyhow!("Symlinks are not supported in file transfers.")
                }
                _ => quota_aware(error, || format!("failed to copy {}", transfer.relative)),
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

        let (_, _, stat) = volume.existing_entry(&normalized_path)?;
        volume.ensure_allowed(&normalized_path, stat.kind == EntryKind::Dir)?;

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
    volume.ensure_allowed(
        &join_relative(
            &normalize_relative_path(requested_path)?,
            &archive_name.to_string_lossy(),
        ),
        false,
    )?;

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

    let limit = volume.allowance()?.remaining();
    let result = write_zip_archive(
        root,
        &sources,
        LimitedFile::new(file, limit),
        &volume.denylist,
    );

    match result {
        Ok(size) => {
            volume.charge(size);
            Ok(())
        }
        Err(error) => {
            let _ = destination.remove_file(&archive_name);
            Err(error)
        }
    }
}

/// Writes the selected volume entries into a zip archive. The tree is walked
/// with descriptors opened `O_NOFOLLOW`, so symlinks are skipped (never
/// followed) and a directory swapped for a link mid-walk aborts the archive
/// instead of pulling in host files.
fn write_zip_archive(
    root: &Dir,
    sources: &[String],
    file: LimitedFile,
    denylist: &Denylist,
) -> Result<u64> {
    let archive_stat = volume_fs::fd_stat(&file.file).context("failed to inspect the archive")?;
    let mut writer = zip::ZipWriter::new(file);

    for source in sources {
        let (parent, name) = root
            .parent_of(StdPath::new(source))
            .with_context(|| format!("failed to open {source}"))?;
        let mut walk = ArchiveWalk {
            writer: &mut writer,
            archive_stat: &archive_stat,
            denylist,
        };
        add_archive_entry(&mut walk, &parent, &name, source, 0)?;
    }

    let file = writer
        .finish()
        .map_err(|error| zip_quota_aware(error, "failed to finish the archive"))?;

    Ok(file.high_water)
}

fn zip_quota_aware(error: zip::result::ZipError, context: &str) -> anyhow::Error {
    match error {
        zip::result::ZipError::Io(error) => quota_aware(error, || context.to_string()),
        error => anyhow::Error::new(error).context(context.to_string()),
    }
}

/// A file that refuses to grow beyond `limit` bytes (the room left under the
/// disk limit), so building an archive cannot overrun the quota.
struct LimitedFile {
    file: fs::File,
    position: u64,
    high_water: u64,
    limit: u64,
}

impl LimitedFile {
    fn new(file: fs::File, limit: u64) -> Self {
        Self {
            file,
            position: 0,
            high_water: 0,
            limit,
        }
    }
}

impl Write for LimitedFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.position.saturating_add(buf.len() as u64) > self.limit {
            return Err(quota::quota_exceeded());
        }
        let written = self.file.write(buf)?;
        self.position += written as u64;
        self.high_water = self.high_water.max(self.position);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

impl std::io::Seek for LimitedFile {
    fn seek(&mut self, position: std::io::SeekFrom) -> std::io::Result<u64> {
        self.position = self.file.seek(position)?;
        Ok(self.position)
    }
}

impl Read for LimitedFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.file.read(buf)?;
        self.position += read as u64;
        Ok(read)
    }
}

struct ArchiveWalk<'a> {
    writer: &'a mut zip::ZipWriter<LimitedFile>,
    archive_stat: &'a EntryStat,
    denylist: &'a Denylist,
}

fn add_archive_entry(
    walk: &mut ArchiveWalk<'_>,
    parent: &Dir,
    name: &OsStr,
    archive_path: &str,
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

    // Denied entries (and everything below a denied directory) are left out.
    if walk
        .denylist
        .is_denied(archive_path, stat.kind == EntryKind::Dir)
    {
        return Ok(());
    }

    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(stat.mode & 0o777);

    match stat.kind {
        EntryKind::Dir => {
            let directory = parent
                .open_dir(name)
                .with_context(|| format!("failed to open {archive_path}"))?;
            walk.writer
                .add_directory(format!("{archive_path}/"), options)
                .map_err(|error| zip_quota_aware(error, "failed to write the archive"))?;

            let mut entries = directory
                .entries()
                .with_context(|| format!("failed to read {archive_path}"))?;
            entries.sort_by(|left, right| left.0.cmp(&right.0));

            for (child, _) in entries {
                let child_path = format!("{archive_path}/{}", child.to_string_lossy());
                add_archive_entry(walk, &directory, &child, &child_path, depth + 1)?;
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

            if file_stat.same_inode(walk.archive_stat) {
                return Ok(());
            }

            walk.writer
                .start_file(
                    archive_path,
                    options.large_file(file_stat.size >= u64::from(u32::MAX)),
                )
                .map_err(|error| zip_quota_aware(error, "failed to write the archive"))?;
            std::io::copy(&mut file, walk.writer).map_err(|error| {
                quota_aware(error, || format!("failed to archive {archive_path}"))
            })?;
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
    /// Uncompressed size declared by the archive (not trusted for limits).
    size: u64,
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
    let destination_path = normalize_relative_path(destination)?;
    let destination = open_destination_directory(root, destination)?;
    let mut file = file;

    match sniff_archive(&mut file)? {
        ArchiveFormat::Zip => {}
        ArchiveFormat::TarGz => {
            return extract_tar_in(
                volume,
                tar::Archive::new(flate2::read::GzDecoder::new(file)),
                &destination_path,
                &destination,
            );
        }
        ArchiveFormat::Tar => {
            return extract_tar_in(
                volume,
                tar::Archive::new(file),
                &destination_path,
                &destination,
            );
        }
    }

    let mut archive =
        zip::ZipArchive::new(file).context("The archive could not be read as a zip file.")?;
    let mut members = plan_archive_members(&mut archive)?;

    // Members that would land on a denied path are skipped.
    members.retain(|member| {
        !volume.denylist.is_denied(
            &join_relative(&destination_path, &member.components.join("/")),
            member.is_dir,
        )
    });
    let top_level = members
        .iter()
        .map(|member| member.components[0].clone())
        .collect::<BTreeSet<_>>();

    for entry in &top_level {
        if destination.try_stat(OsStr::new(entry))?.is_some() {
            bail!("{entry} already exists in the destination.");
        }
    }

    // Refuse up front when the declared sizes do not fit; the bytes actually
    // written are counted as well, so lying headers and zip bombs stop at
    // the limit instead of filling the disk.
    let mut allowance = volume.allowance()?;
    let declared = members
        .iter()
        .fold(0_u64, |total, member| total.saturating_add(member.size));
    if declared > allowance.remaining() {
        bail!(QUOTA_EXCEEDED_MESSAGE);
    }

    let staging = StagingDir::new(&volume.path).context("failed to create a staging directory")?;

    for member in &members {
        extract_archive_member(&mut archive, member, staging.dir(), &mut allowance)?;
    }

    for entry in &top_level {
        move_entry(
            staging.dir(),
            OsStr::new(entry),
            &destination,
            OsStr::new(entry),
        )
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => {
                anyhow::anyhow!("{entry} already exists in the destination.")
            }
            _ => anyhow::Error::new(error).context(format!("failed to move {entry}")),
        })?;
    }

    volume.charge(allowance.written);

    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum ArchiveFormat {
    Zip,
    TarGz,
    Tar,
}

/// Tells the archive format from its first bytes rather than its name, and
/// rewinds. Anything unrecognised is handed to the zip reader, whose error
/// says what was expected.
fn sniff_archive<R: Read + Seek>(reader: &mut R) -> Result<ArchiveFormat> {
    let mut header = [0_u8; 512];
    let mut filled = 0;

    while filled < header.len() {
        match reader
            .read(&mut header[filled..])
            .context("The archive could not be read.")?
        {
            0 => break,
            read => filled += read,
        }
    }
    reader
        .seek(SeekFrom::Start(0))
        .context("The archive could not be read.")?;

    Ok(archive_format(&header[..filled]))
}

fn archive_format(header: &[u8]) -> ArchiveFormat {
    if header.starts_with(&[0x1f, 0x8b]) {
        ArchiveFormat::TarGz
    } else if header.len() >= 262 && &header[257..262] == b"ustar" {
        ArchiveFormat::Tar
    } else {
        ArchiveFormat::Zip
    }
}

/// Extracts a tar archive (optionally gzipped) the way zips are: into a
/// staging directory, refusing links and `..`, skipping denied paths and
/// counting every byte against the disk quota, then moving the top-level
/// entries into `destination` without replacing anything.
fn extract_tar_in<R: Read>(
    volume: &Volume,
    mut archive: tar::Archive<R>,
    destination_path: &str,
    destination: &Dir,
) -> Result<()> {
    let mut allowance = volume.allowance()?;
    let staging = StagingDir::new(&volume.path).context("failed to create a staging directory")?;
    let mut top_level = BTreeSet::new();

    for entry in archive
        .entries()
        .context("The archive could not be read as a tar file.")?
    {
        let mut entry = entry.context("The archive could not be read.")?;
        let kind = entry.header().entry_type();

        if kind.is_symlink() || kind.is_hard_link() {
            bail!("Archives containing symlinks are not supported.");
        }

        let is_dir = kind.is_dir();
        // Devices, FIFOs and the like are left out.
        if !is_dir && !kind.is_file() && kind != tar::EntryType::Continuous {
            continue;
        }

        let name = String::from_utf8(entry.path_bytes().into_owned()).map_err(|_| {
            anyhow::anyhow!("The archive contains a file name that isn't valid UTF-8.")
        })?;
        let components = archive_entry_components(&name)?;

        if components.is_empty()
            || volume.denylist.is_denied(
                &join_relative(destination_path, &components.join("/")),
                is_dir,
            )
        {
            continue;
        }

        let mode = entry.header().mode().ok();
        let member = ArchiveMember {
            index: 0,
            size: entry.header().size().unwrap_or(0),
            is_dir,
            components,
            mode,
        };
        top_level.insert(member.components[0].clone());
        write_archive_member(&mut entry, &member, staging.dir(), &mut allowance)?;
    }

    for entry in &top_level {
        if destination.try_stat(OsStr::new(entry))?.is_some() {
            bail!("{entry} already exists in the destination.");
        }
    }

    for entry in &top_level {
        move_entry(
            staging.dir(),
            OsStr::new(entry),
            destination,
            OsStr::new(entry),
        )
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => {
                anyhow::anyhow!("{entry} already exists in the destination.")
            }
            _ => anyhow::Error::new(error).context(format!("failed to move {entry}")),
        })?;
    }

    volume.charge(allowance.written);

    Ok(())
}

fn plan_archive_members<R: Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
) -> Result<Vec<ArchiveMember>> {
    let mut members = Vec::with_capacity(archive.len());

    for index in 0..archive.len() {
        let entry = archive
            .by_index_raw(index)
            .context("The archive could not be read.")?;
        let components = archive_entry_components(entry.name())?;

        if components.is_empty() {
            continue;
        }

        let mode = entry.unix_mode();
        // `mode_t` is u32 on Linux but u16 on macOS, so the casts are only needed on some targets.
        #[allow(clippy::unnecessary_cast)]
        let (file_type_mask, symlink_type) = (libc::S_IFMT as u32, libc::S_IFLNK as u32);
        if entry.is_symlink() || mode.is_some_and(|mode| mode & file_type_mask == symlink_type) {
            bail!("Archives containing symlinks are not supported.");
        }

        members.push(ArchiveMember {
            index,
            size: entry.size(),
            is_dir: entry.is_dir(),
            components,
            mode,
        });
    }

    Ok(members)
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
    allowance: &mut Allowance,
) -> Result<()> {
    if member.is_dir {
        return write_archive_member(&mut std::io::empty(), member, staging, allowance);
    }

    let mut entry = archive
        .by_index(member.index)
        .context("The archive could not be read.")?;

    write_archive_member(&mut entry, member, staging, allowance)
}

/// Writes one archive member (a directory, or a file read from `contents`)
/// into the staging directory, counting bytes against `allowance`.
fn write_archive_member<C: Read>(
    contents: &mut C,
    member: &ArchiveMember,
    staging: &Dir,
    allowance: &mut Allowance,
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

    volume_fs::copy_counted(contents, &mut target, &mut |bytes| allowance.consume(bytes))
        .map_err(|error| quota_aware(error, || format!("failed to extract {display}")))?;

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
    quota: Option<DiskQuota>,
    /// Size of the file being replaced (0 for a new file).
    replaced_size: u64,
    /// Bytes already reserved against `quota` while streaming this upload.
    reserved: u64,
    /// Most bytes the upload may contain without exceeding the disk limit.
    allowance: u64,
    /// Whether an existing regular file may be replaced.
    overwrite: bool,
}

impl Drop for PendingUpload {
    fn drop(&mut self) {
        if self.reserved > 0 {
            if let Some(quota) = &self.quota {
                quota.release_reservation(self.reserved);
            }
        }
    }
}

const STAGED_UPLOAD_NAME: &str = "upload";

/// Validates an upload request and opens the staged file the body is
/// streamed into.
/// Returned (inside `anyhow::Error`) when an upload would replace an
/// existing file without `overwrite`; the route answers 409.
#[derive(Debug)]
pub(super) struct UploadConflict;

pub(super) const UPLOAD_CONFLICT_MESSAGE: &str = "A file with that name already exists.";

impl std::fmt::Display for UploadConflict {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(UPLOAD_CONFLICT_MESSAGE)
    }
}

impl std::error::Error for UploadConflict {}

/// Starts an upload. Unless `overwrite` is set (the panel only sends it for
/// users with `file.update`), an existing file is never replaced.
pub(super) fn begin_upload(
    server: &ManagedServerRecord,
    requested_path: &str,
    name: &str,
    overwrite: bool,
) -> Result<(PendingUpload, fs::File)> {
    begin_upload_in(
        &Volume::for_server(server)?,
        requested_path,
        name,
        overwrite,
    )
}

pub(super) fn begin_upload_in(
    volume: &Volume,
    requested_path: &str,
    name: &str,
    overwrite: bool,
) -> Result<(PendingUpload, fs::File)> {
    let destination_path = normalize_relative_path(requested_path)?;
    let destination = volume
        .directory(&destination_path)
        .map_err(|_| anyhow::anyhow!("The requested destination is not a directory."))?;
    let name = validate_entry_name(name)?;
    volume.ensure_allowed(&join_relative(&destination_path, name), false)?;
    let name = OsString::from(name);

    let existing = destination.try_stat(&name)?;
    ensure_upload_target_replaceable(existing)?;
    if existing.is_some() && !overwrite {
        return Err(UploadConflict.into());
    }
    let replaced_size = existing.map_or(0, |stat| stat.size);
    let allowance = volume
        .allowance()?
        .remaining()
        .saturating_add(replaced_size);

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
            quota: volume.quota.clone(),
            replaced_size,
            reserved: 0,
            allowance,
            overwrite,
        },
        file,
    ))
}

impl PendingUpload {
    /// Most bytes the body may contain without exceeding the disk limit.
    pub(super) fn allowance(&self) -> u64 {
        self.allowance
    }

    /// Atomically reserves quota for `written` total streamed bytes before they
    /// are written to the staging file, preventing concurrent uploads from
    /// racing past the disk limit.
    pub(super) async fn reserve_written(&mut self, written: u64) -> Result<()> {
        let Some(quota) = &self.quota else {
            return Ok(());
        };
        let needed = written.saturating_sub(self.replaced_size);
        if needed > self.reserved {
            let delta = needed - self.reserved;
            quota.try_reserve_async(delta).await.map_err(|error| {
                quota_aware(error, || "failed to measure disk usage".to_string())
            })?;
            self.reserved = needed;
        }
        Ok(())
    }

    /// Moves the staged upload (of `size` bytes) into place, atomically
    /// replacing an existing regular file but never a directory or a symlink.
    pub(super) fn finish(mut self, size: u64) -> Result<()> {
        let existing = self.destination.try_stat(&self.name)?;
        ensure_upload_target_replaceable(existing)?;
        if existing.is_some() && !self.overwrite {
            return Err(UploadConflict.into());
        }

        let actual_replaced_size = existing.map_or(0, |stat| stat.size);
        let needed = size.saturating_sub(actual_replaced_size);
        if needed > self.reserved {
            if let Some(quota) = &self.quota {
                quota.try_reserve(needed - self.reserved).map_err(|error| {
                    quota_aware(error, || "failed to measure disk usage".to_string())
                })?;
            }
            self.reserved = needed;
        }

        self.place()?;

        let reserved = std::mem::take(&mut self.reserved);
        if let Some(quota) = &self.quota {
            quota.commit_reservation(
                reserved,
                size.saturating_sub(actual_replaced_size),
                actual_replaced_size.saturating_sub(size),
            );
        }

        Ok(())
    }

    fn place(&self) -> Result<()> {
        let staged = OsStr::new(STAGED_UPLOAD_NAME);
        match self
            .staging
            .dir()
            .rename(staged, &self.destination, &self.name, self.overwrite)
        {
            Ok(()) => Ok(()),
            // Created concurrently since the check above.
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(UploadConflict.into())
            }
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
                    .rename(&temporary, &self.destination, &self.name, self.overwrite)
                    .inspect_err(|_| {
                        let _ = self.destination.remove_file(&temporary);
                    })
                    .map_err(|error| match error.kind() {
                        std::io::ErrorKind::AlreadyExists => UploadConflict.into(),
                        _ => anyhow::Error::new(error).context("failed to write the upload"),
                    })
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
        let target_path = join_relative(&destination_path, &name.to_string_lossy());
        volume.ensure_tree_allowed(&parent, &name, &normalized_path)?;
        volume.ensure_tree_allowed(&parent, &name, &target_path)?;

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

        create_archive_in(
            &Volume::open(&volume).unwrap(),
            &["d".to_string(), "linked-dir".to_string()],
            "",
            "out.zip",
        )
        .unwrap();

        let contents = archive_contents(&volume.join("out.zip"));
        let names = contents
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>();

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

        create_archive_in(
            &Volume::open(&volume).unwrap(),
            &["a.txt".to_string()],
            "out",
            "x.zip",
        )
        .unwrap_err();
        assert!(!outside.join("x.zip").exists());

        let error = create_archive_in(
            &Volume::open(&volume).unwrap(),
            &["a.txt".to_string()],
            "",
            "taken.zip",
        )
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

        assert_eq!(
            fs::read_to_string(volume.join("dest/plugins/a/b.txt")).unwrap(),
            "hello"
        );
        assert_eq!(
            fs::read_to_string(volume.join("dest/top.txt")).unwrap(),
            "top"
        );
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

        let error = extract_archive_in(&Volume::open(&volume).unwrap(), "a.zip", "dest")
            .unwrap_err()
            .to_string();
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

    fn write_tar_gz(
        path: &StdPath,
        build: impl FnOnce(&mut tar::Builder<flate2::write::GzEncoder<fs::File>>),
    ) {
        let encoder = flate2::write::GzEncoder::new(
            fs::File::create(path).unwrap(),
            flate2::Compression::fast(),
        );
        let mut builder = tar::Builder::new(encoder);
        build(&mut builder);
        builder.into_inner().unwrap().finish().unwrap();
    }

    fn tar_file<W: Write>(builder: &mut tar::Builder<W>, name: &str, contents: &[u8]) {
        let mut header = tar::Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(0o640);
        header.set_entry_type(tar::EntryType::Regular);
        builder.append_data(&mut header, name, contents).unwrap();
    }

    #[test]
    fn archive_formats_are_told_apart_by_their_bytes() {
        assert_eq!(archive_format(&[0x1f, 0x8b, 8, 0]), ArchiveFormat::TarGz);
        assert_eq!(archive_format(b"PK\x03\x04rest"), ArchiveFormat::Zip);
        let mut tar_header = vec![0_u8; 512];
        tar_header[257..262].copy_from_slice(b"ustar");
        assert_eq!(archive_format(&tar_header), ArchiveFormat::Tar);
        assert_eq!(archive_format(b""), ArchiveFormat::Zip);
    }

    #[test]
    fn tar_and_tar_gz_archives_extract_like_zips() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        fs::create_dir_all(volume.join("dest")).unwrap();
        write_tar_gz(&volume.join("pack.tar.gz"), |builder| {
            let mut directory = tar::Header::new_gnu();
            directory.set_entry_type(tar::EntryType::Directory);
            directory.set_mode(0o755);
            directory.set_size(0);
            builder
                .append_data(&mut directory, "mods/", std::io::empty())
                .unwrap();
            tar_file(builder, "mods/a/b.jar", b"jar");
            tar_file(builder, "readme.txt", b"hi");
        });
        let mut plain = tar::Builder::new(fs::File::create(volume.join("plain.tar")).unwrap());
        tar_file(&mut plain, "world/level.dat", b"level");
        plain.into_inner().unwrap();

        extract_archive_in(&Volume::open(&volume).unwrap(), "pack.tar.gz", "dest").unwrap();
        extract_archive_in(&Volume::open(&volume).unwrap(), "plain.tar", "").unwrap();

        assert_eq!(
            fs::read_to_string(volume.join("dest/mods/a/b.jar")).unwrap(),
            "jar"
        );
        assert_eq!(
            fs::read_to_string(volume.join("dest/readme.txt")).unwrap(),
            "hi"
        );
        assert_eq!(
            fs::metadata(volume.join("dest/readme.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        assert_eq!(
            fs::read_to_string(volume.join("world/level.dat")).unwrap(),
            "level"
        );

        let error = extract_archive_in(&Volume::open(&volume).unwrap(), "pack.tar.gz", "dest")
            .unwrap_err()
            .to_string();
        assert!(error.contains("already exists"), "{error}");
        let staging = temp.path().join(volume_fs::STAGING_DIR_NAME);
        assert_eq!(fs::read_dir(&staging).unwrap().count(), 0);
    }

    #[test]
    fn tar_archives_refuse_traversal_and_links() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        fs::create_dir_all(&volume).unwrap();

        // tar::Builder refuses "..", so the name is written into the header by hand.
        write_tar_gz(&volume.join("slip.tgz"), |builder| {
            let mut header = tar::Header::new_old();
            let name = b"../escaped.txt";
            header.as_old_mut().name[..name.len()].copy_from_slice(name);
            header.set_size(1);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder.append(&header, &b"x"[..]).unwrap();
        });
        write_tar_gz(&volume.join("link.tgz"), |builder| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            builder
                .append_link(&mut header, "etc", temp.path())
                .unwrap();
        });

        for archive in ["slip.tgz", "link.tgz"] {
            extract_archive_in(&Volume::open(&volume).unwrap(), archive, "").expect_err(archive);
        }
        assert!(!temp.path().join("escaped.txt").exists());
        assert!(!volume.join("etc").exists());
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
        assert_eq!(
            fs::read_to_string(outside.join("secret.txt")).unwrap(),
            "secret"
        );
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
        fs::set_permissions(
            outside.join("secret.txt"),
            fs::Permissions::from_mode(0o600),
        )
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
            assert!(begin_upload_in(&volume, parent, "upload.bin", true).is_err());
        }

        for link in ["file_link", "dangling"] {
            read_text_file_in(&volume, link).unwrap_err();
            write_text_file_in(&volume, link, "x").unwrap_err();
            update_file_permissions_in(&volume, &[link.to_string()], "777").unwrap_err();
            assert!(begin_upload_in(&volume, "", link, true).is_err());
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
            fs::metadata(outside.join("secret.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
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
        assert_eq!(
            read_text_file_in(&volume, "dir/sub/new.txt")
                .unwrap()
                .contents,
            "hello"
        );
        create_file_in(&volume, "dir/sub", "new.txt").unwrap_err();

        let listing = list_directory_in(&volume, "").unwrap();
        let names = listing
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(names, ["dir"], "symlinks are hidden");

        rename_filesystem_entry_in(&volume, "dir/sub/new.txt", "renamed.txt").unwrap();
        rename_filesystem_entry_in(&volume, "dir/sub/renamed.txt", "a.txt").unwrap();
        fs::write(volume_path.join("dir/sub/b.txt"), "b").unwrap();
        rename_filesystem_entry_in(&volume, "dir/sub/b.txt", "a.txt").unwrap_err();

        fs::create_dir(volume_path.join("dest")).unwrap();
        copy_files_in(&volume, &["dir".to_string()], "dest").unwrap();
        assert_eq!(
            fs::read_to_string(volume_path.join("dest/dir/sub/a.txt")).unwrap(),
            "hello"
        );
        copy_files_in(&volume, &["dir".to_string()], "dir/sub").unwrap_err();
        move_files_in(&volume, &["dest/dir".to_string()], "dir/sub").unwrap();
        assert!(volume_path.join("dir/sub/dir/a.txt").exists());
        move_files_in(&volume, &["dir".to_string()], "dir/sub").unwrap_err();

        update_file_permissions_in(&volume, &["dir/a.txt".to_string()], "600").unwrap();
        assert_eq!(
            fs::metadata(volume_path.join("dir/a.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let (upload, mut file) = begin_upload_in(&volume, "dir", "a.txt", true).unwrap();
        file.write_all(b"uploaded").unwrap();
        drop(file);
        upload.finish(8).unwrap();
        assert_eq!(
            fs::read_to_string(volume_path.join("dir/a.txt")).unwrap(),
            "uploaded"
        );

        delete_files_in(&volume, &["dir".to_string()]).unwrap();
        assert!(!volume_path.join("dir").exists());
        assert_outside_untouched(&outside);
    }

    #[test]
    fn denylist_is_enforced_across_file_operations() {
        let temp = tempfile::tempdir().unwrap();
        let volume_path = temp.path().join("volume");
        fs::create_dir_all(volume_path.join("config")).unwrap();
        fs::create_dir_all(volume_path.join("plugins")).unwrap();
        fs::write(volume_path.join("server.properties"), "secret=1").unwrap();
        fs::write(volume_path.join("config/server.properties"), "nested").unwrap();
        fs::write(volume_path.join("config/ok.yml"), "ok").unwrap();
        fs::write(volume_path.join("plugins/a.jar"), "jar").unwrap();
        fs::write(volume_path.join("plugins/server.jar"), "allowed").unwrap();
        fs::write(volume_path.join("notes.txt"), "notes").unwrap();
        let mut volume = Volume::open(&volume_path).unwrap();
        volume.denylist = Denylist::new(&[
            "server.properties".to_string(),
            "*.jar".to_string(),
            "!server.jar".to_string(),
            "/blocked.zip".to_string(),
        ]);
        #[track_caller]
        fn denied(result: Result<()>) {
            let error = result
                .expect_err("denylisted path must be refused")
                .to_string();
            assert!(error.contains("denylist"), "{error}");
        }

        denied(read_text_file_in(&volume, "server.properties").map(|_| ()));
        denied(read_text_file_in(&volume, "config/server.properties").map(|_| ()));
        denied(write_text_file_in(&volume, "server.properties", "x"));
        denied(write_text_file_in(&volume, "plugins/new.jar", "x"));
        denied(create_file_in(&volume, "", "x.jar"));
        denied(create_directory_in(&volume, "", "server.properties"));
        denied(delete_files_in(&volume, &["server.properties".to_string()]));
        denied(delete_files_in(&volume, &["config".to_string()]));
        denied(rename_filesystem_entry_in(
            &volume,
            "server.properties",
            "free.txt",
        ));
        denied(rename_filesystem_entry_in(
            &volume,
            "notes.txt",
            "notes.jar",
        ));
        denied(rename_filesystem_entry_in(&volume, "config", "moved"));
        denied(move_files_in(&volume, &["plugins/a.jar".to_string()], ""));
        denied(copy_files_in(&volume, &["config".to_string()], "plugins"));
        denied(update_file_permissions_in(
            &volume,
            &["server.properties".to_string()],
            "777",
        ));
        denied(begin_upload_in(&volume, "", "server.properties", true).map(|_| ()));
        denied(create_archive_in(
            &volume,
            &["notes.txt".to_string()],
            "",
            "blocked",
        ));

        // Allowed paths still work, including a negated pattern.
        assert_eq!(
            read_text_file_in(&volume, "plugins/server.jar")
                .unwrap()
                .contents,
            "allowed"
        );
        assert_eq!(
            read_text_file_in(&volume, "config/ok.yml")
                .unwrap()
                .contents,
            "ok"
        );
        copy_files_in(&volume, &["notes.txt".to_string()], "config").unwrap();

        // Archives silently leave denied files out.
        create_archive_in(
            &volume,
            &["config".to_string(), "plugins".to_string()],
            "",
            "all.zip",
        )
        .unwrap();
        let names = archive_contents(&volume_path.join("all.zip"))
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>();
        assert!(names.contains(&"config/ok.yml".to_string()), "{names:?}");
        assert!(
            names.contains(&"plugins/server.jar".to_string()),
            "{names:?}"
        );
        assert!(
            !names
                .iter()
                .any(|name| name.ends_with("server.properties") || name.ends_with("a.jar"))
        );

        // Extraction skips members that would land on denied paths.
        fs::create_dir(volume_path.join("out")).unwrap();
        extract_archive_in(&volume, "all.zip", "out").unwrap();
        write_zip(&volume_path.join("evil.zip"), |writer| {
            writer
                .start_file("server.properties", zip_options())
                .unwrap();
            writer.write_all(b"overwritten").unwrap();
            writer.start_file("x/evil.jar", zip_options()).unwrap();
            writer.write_all(b"x").unwrap();
            writer.start_file("x/fine.txt", zip_options()).unwrap();
            writer.write_all(b"fine").unwrap();
        });
        extract_archive_in(&volume, "evil.zip", "out").unwrap();
        assert!(!volume_path.join("out/server.properties").exists());
        assert!(!volume_path.join("out/x/evil.jar").exists());
        assert!(volume_path.join("out/x/fine.txt").exists());

        assert_eq!(
            fs::read_to_string(volume_path.join("server.properties")).unwrap(),
            "secret=1"
        );
        assert!(volume_path.join("plugins/a.jar").exists());
    }

    #[test]
    fn disk_quota_limits_writes_copies_archives_extraction_and_uploads() {
        let temp = tempfile::tempdir().unwrap();
        let volume_path = temp.path().join("volume");
        fs::create_dir_all(volume_path.join("dir")).unwrap();
        // 600 KiB used of a 1 MiB limit.
        fs::write(volume_path.join("dir/big.bin"), vec![7u8; 600 * 1024]).unwrap();
        let mut volume = Volume::open(&volume_path).unwrap();
        let quota = DiskQuota::new(9_700_001, 1, &volume_path);
        quota.invalidate();
        volume.quota = Some(quota.clone());
        #[track_caller]
        fn over_quota(result: Result<()>) {
            assert_eq!(result.unwrap_err().to_string(), QUOTA_EXCEEDED_MESSAGE);
        }

        fs::create_dir(volume_path.join("copy")).unwrap();
        over_quota(copy_files_in(&volume, &["dir".to_string()], "copy"));
        assert!(!volume_path.join("copy/dir").exists());

        // Random data does not compress, so the archive cannot fit.
        let noise = (0..600 * 1024)
            .map(|_| rand::random::<u8>())
            .collect::<Vec<_>>();
        fs::write(volume_path.join("dir/big.bin"), &noise).unwrap();
        quota.invalidate();
        over_quota(create_archive_in(&volume, &["dir".to_string()], "", "all"));
        assert!(!volume_path.join("all.zip").exists());

        // A zip bomb (2 MiB of zeros, tiny compressed) is refused before writing.
        let bomb = temp.path().join("bomb.zip");
        write_zip(&bomb, |writer| {
            writer
                .start_file(
                    "zeros.bin",
                    zip_options().compression_method(zip::CompressionMethod::Deflated),
                )
                .unwrap();
            writer.write_all(&vec![0u8; 2 * 1024 * 1024]).unwrap();
        });
        fs::copy(&bomb, volume_path.join("bomb.zip")).unwrap();
        quota.invalidate();
        over_quota(extract_archive_in(&volume, "bomb.zip", ""));
        assert!(!volume_path.join("zeros.bin").exists());

        // The same for a gzipped tar, whose sizes are only known while reading.
        let tar_bomb = temp.path().join("bomb.tar.gz");
        write_tar_gz(&tar_bomb, |builder| {
            tar_file(builder, "zeros.bin", &vec![0u8; 2 * 1024 * 1024])
        });
        fs::copy(&tar_bomb, volume_path.join("bomb.tar.gz")).unwrap();
        quota.invalidate();
        over_quota(extract_archive_in(&volume, "bomb.tar.gz", ""));
        assert!(!volume_path.join("zeros.bin").exists());

        over_quota(write_text_file_in(
            &volume,
            "dir/text.txt",
            &"x".repeat(600 * 1024),
        ));

        // Uploads get an allowance of the free space (plus a replaced file).
        let (upload, _) = begin_upload_in(&volume, "dir", "new.bin", true).unwrap();
        let free = upload.allowance();
        assert!(free < 1024 * 1024 && free > 300 * 1024, "{free}");
        over_quota(upload.finish(free + 1));
        let (upload, _) = begin_upload_in(&volume, "dir", "big.bin", true).unwrap();
        assert_eq!(upload.allowance(), free + 600 * 1024);

        // Small writes still fit and are charged.
        let before = quota.used().unwrap();
        write_text_file_in(&volume, "dir/small.txt", "hello").unwrap();
        assert_eq!(quota.cached_used(), Some(before + 5));
    }

    #[test]
    fn uploads_do_not_replace_existing_files_without_overwrite() {
        let temp = tempfile::tempdir().unwrap();
        let volume_path = temp.path().join("volume");
        fs::create_dir_all(volume_path.join("plugins")).unwrap();
        fs::write(volume_path.join("config.yml"), "old").unwrap();
        let volume = Volume::open(&volume_path).unwrap();
        let is_conflict = |error: anyhow::Error| {
            error.downcast_ref::<UploadConflict>().is_some()
                && error.to_string() == "A file with that name already exists."
        };

        assert!(is_conflict(
            begin_upload_in(&volume, "", "config.yml", false)
                .err()
                .unwrap()
        ));

        // A file appearing while the body streams is not replaced either.
        let (upload, mut file) = begin_upload_in(&volume, "", "race.yml", false).unwrap();
        file.write_all(b"new").unwrap();
        fs::write(volume_path.join("race.yml"), "theirs").unwrap();
        assert!(is_conflict(upload.finish(3).unwrap_err()));
        assert_eq!(
            fs::read_to_string(volume_path.join("race.yml")).unwrap(),
            "theirs"
        );

        // New names work without overwrite; overwrite replaces regular files
        // but never directories or symlinks.
        let (upload, mut file) = begin_upload_in(&volume, "", "fresh.yml", false).unwrap();
        file.write_all(b"fresh").unwrap();
        upload.finish(5).unwrap();
        assert_eq!(
            fs::read_to_string(volume_path.join("fresh.yml")).unwrap(),
            "fresh"
        );

        let (upload, mut file) = begin_upload_in(&volume, "", "config.yml", true).unwrap();
        file.write_all(b"replaced").unwrap();
        upload.finish(8).unwrap();
        assert_eq!(
            fs::read_to_string(volume_path.join("config.yml")).unwrap(),
            "replaced"
        );

        symlink(volume_path.join("config.yml"), volume_path.join("link.yml")).unwrap();
        for (name, expected) in [("plugins", "directory"), ("link.yml", "symlink")] {
            let error = begin_upload_in(&volume, "", name, true)
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains(expected), "{error}");
        }
    }
}
