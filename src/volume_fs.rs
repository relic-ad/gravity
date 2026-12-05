//! File access inside server volumes.
//!
//! The daemon runs as root while the content of a volume is controlled by the
//! server owner, so a symlink planted there must never redirect a read or a
//! write to the host. Every path component below the volume root is opened with
//! `openat` and `O_NOFOLLOW`, which also leaves no window between a check and
//! the access.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::RawFd;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};

#[derive(Clone, Copy, Debug, Default)]
pub struct OpenMode {
    pub read: bool,
    pub write: bool,
    pub append: bool,
    pub create: bool,
    pub truncate: bool,
    /// Fails if the file already exists (`O_EXCL`).
    pub create_new: bool,
    /// Creates the missing directories leading to the file.
    pub create_parents: bool,
}

impl OpenMode {
    pub fn read() -> Self {
        Self {
            read: true,
            ..Self::default()
        }
    }

    pub fn overwrite() -> Self {
        Self {
            write: true,
            create: true,
            truncate: true,
            ..Self::default()
        }
    }

    pub fn append() -> Self {
        Self {
            append: true,
            create: true,
            ..Self::default()
        }
    }
}

/// Opens the regular file at `relative` below `root`, refusing symlinks.
/// `root` itself is chosen by the daemon and therefore trusted.
pub fn open(root: &Path, relative: &Path, mode: OpenMode) -> io::Result<File> {
    let (parents, file_name) = split_relative_file(relative)?;
    let directory = Dir(walk_parent_dirs(root, &parents, mode.create_parents)?);

    directory.open_file_c(&file_name, mode)
}

/// Kind of a directory entry as seen by `lstat` (symlinks are never followed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// `lstat` information about a volume entry.
#[derive(Clone, Copy, Debug)]
pub struct EntryStat {
    pub kind: EntryKind,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub atime: i64,
    pub mtime: i64,
    pub dev: u64,
    pub ino: u64,
}

impl EntryStat {
    fn from_raw(stat: &libc::stat) -> Self {
        let fmt = stat.st_mode & libc::S_IFMT;
        let kind = if fmt == libc::S_IFREG {
            EntryKind::File
        } else if fmt == libc::S_IFDIR {
            EntryKind::Dir
        } else if fmt == libc::S_IFLNK {
            EntryKind::Symlink
        } else {
            EntryKind::Other
        };

        #[allow(clippy::unnecessary_cast)]
        Self {
            kind,
            size: stat.st_size.max(0) as u64,
            mode: stat.st_mode as u32,
            uid: stat.st_uid as u32,
            gid: stat.st_gid as u32,
            atime: stat.st_atime as i64,
            mtime: stat.st_mtime as i64,
            dev: stat.st_dev as u64,
            ino: stat.st_ino as u64,
        }
    }

    /// Identifies the same inode, e.g. to keep an archive from containing itself.
    pub fn same_inode(&self, other: &EntryStat) -> bool {
        self.dev == other.dev && self.ino == other.ino
    }
}

/// Returns the `fstat` information of an open descriptor.
pub fn fd_stat(fd: &impl AsRawFd) -> io::Result<EntryStat> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor is open and `stat` is valid.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(EntryStat::from_raw(&stat))
}

/// An open directory inside a server volume. Every operation is relative to
/// the descriptor and never follows a symbolic link, so swapping a path
/// component for a link (at any time) cannot redirect it outside the volume.
#[derive(Debug)]
pub struct Dir(OwnedFd);

impl AsRawFd for Dir {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl Dir {
    /// Opens a daemon-chosen (trusted) directory such as a volume root.
    pub fn open(root: &Path) -> io::Result<Dir> {
        let root = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(root)?;
        Ok(Dir(OwnedFd::from(root)))
    }

    /// Opens the directory at `relative` below this one, refusing symlinks on
    /// every component. With `create`, missing components are created.
    pub fn walk(&self, relative: &Path, create: bool) -> io::Result<Dir> {
        let names = split_relative_components(relative)?;
        let mut directory = self.try_clone()?;

        for name in &names {
            if create {
                directory.mkdir_c(name, 0o755, true)?;
            }
            directory = Dir(open_at(
                &directory.0,
                name,
                libc::O_RDONLY | libc::O_DIRECTORY,
            )?);
        }

        Ok(directory)
    }

    /// Opens the parent directory of `relative` and returns it together with
    /// the final component. `relative` must name an entry, not the root.
    pub fn parent_of(&self, relative: &Path) -> io::Result<(Dir, OsString)> {
        let mut names = split_relative_components(relative)?;
        let name = names
            .pop()
            .ok_or_else(|| invalid_input("path does not name an entry"))?;
        let mut directory = self.try_clone()?;

        for component in &names {
            directory = Dir(open_at(
                &directory.0,
                component,
                libc::O_RDONLY | libc::O_DIRECTORY,
            )?);
        }

        Ok((directory, OsString::from_vec(name.into_bytes())))
    }

    pub fn try_clone(&self) -> io::Result<Dir> {
        Ok(Dir(self.0.try_clone()?))
    }

    /// Opens the child directory `name`, refusing a symlink.
    pub fn open_dir(&self, name: &OsStr) -> io::Result<Dir> {
        let name = entry_name(name)?;
        Ok(Dir(open_at(
            &self.0,
            &name,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?))
    }

    /// `lstat` of the child `name`.
    pub fn stat(&self, name: &OsStr) -> io::Result<EntryStat> {
        let name = entry_name(name)?;
        self.stat_c(&name)
    }

    /// `lstat` of the child `name`, or `None` when it does not exist.
    pub fn try_stat(&self, name: &OsStr) -> io::Result<Option<EntryStat>> {
        match self.stat(name) {
            Ok(stat) => Ok(Some(stat)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Lists the entries of this directory with their `lstat` information.
    /// Entries that disappear while listing are skipped.
    pub fn entries(&self) -> io::Result<Vec<(OsString, EntryStat)>> {
        let mut names = Vec::new();

        // SAFETY: `self.0` is an open descriptor; the duplicate is owned by
        // the DIR stream from here on and closed by `closedir`.
        unsafe {
            let duplicate = libc::fcntl(self.0.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0);
            if duplicate < 0 {
                return Err(io::Error::last_os_error());
            }
            let stream = libc::fdopendir(duplicate);
            if stream.is_null() {
                let error = io::Error::last_os_error();
                libc::close(duplicate);
                return Err(error);
            }
            libc::rewinddir(stream);

            loop {
                let entry = libc::readdir(stream);
                if entry.is_null() {
                    break;
                }
                let name = CStr::from_ptr((*entry).d_name.as_ptr());
                let bytes = name.to_bytes();
                if bytes == b"." || bytes == b".." {
                    continue;
                }
                names.push(name.to_owned());
            }

            libc::closedir(stream);
        }

        let mut entries = Vec::with_capacity(names.len());
        for name in names {
            match self.stat_c(&name) {
                Ok(stat) => entries.push((OsString::from_vec(name.into_bytes()), stat)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }

        Ok(entries)
    }

    /// Opens the regular file `name` in this directory, refusing symlinks,
    /// FIFOs and devices.
    pub fn open_file(&self, name: &OsStr, mode: OpenMode) -> io::Result<File> {
        let name = entry_name(name)?;
        self.open_file_c(&name, mode)
    }

    /// Unlinks the non-directory entry `name` (a symlink itself is removed,
    /// never its target).
    pub fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        let name = entry_name(name)?;
        // SAFETY: `self.0` is open and `name` is NUL terminated.
        if unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Creates the directory `name` (fails if anything already exists there).
    pub fn create_dir(&self, name: &OsStr, mode: u32) -> io::Result<()> {
        let name = entry_name(name)?;
        self.mkdir_c(&name, mode, false)
    }

    /// Removes the empty directory `name`.
    pub fn remove_dir(&self, name: &OsStr) -> io::Result<()> {
        let name = entry_name(name)?;
        // SAFETY: `self.0` is open and `name` is NUL terminated.
        if unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Recursively removes `name`. Directories are descended through
    /// `O_NOFOLLOW` descriptors and symlinks are unlinked, never followed.
    pub fn remove_tree(&self, name: &OsStr) -> io::Result<()> {
        self.remove_tree_at_depth(name, 0)
    }

    fn remove_tree_at_depth(&self, name: &OsStr, depth: usize) -> io::Result<()> {
        if depth > MAX_TREE_DEPTH {
            return Err(invalid_input("the directory tree is too deep"));
        }

        if self.stat(name)?.kind != EntryKind::Dir {
            return self.remove_file(name);
        }

        let directory = self.open_dir(name)?;
        for (child, _) in directory.entries()? {
            match directory.remove_tree_at_depth(&child, depth + 1) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }

        self.remove_dir(name)
    }

    /// Renames `name` to `to_name` inside `to`. With `replace == false` an
    /// existing target is never overwritten (`RENAME_NOREPLACE`/`RENAME_EXCL`).
    pub fn rename(&self, name: &OsStr, to: &Dir, to_name: &OsStr, replace: bool) -> io::Result<()> {
        let from = entry_name(name)?;
        let target = entry_name(to_name)?;

        if replace {
            // SAFETY: both descriptors are open and both names are NUL terminated.
            let rc = unsafe {
                libc::renameat(
                    self.0.as_raw_fd(),
                    from.as_ptr(),
                    to.0.as_raw_fd(),
                    target.as_ptr(),
                )
            };
            return if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            };
        }

        rename_noreplace(&self.0, &from, &to.0, &target)
    }

    /// Creates a symbolic link `name` pointing at `target`. The daemon never
    /// follows links inside a volume, so the target is not validated.
    pub fn symlink(&self, target: &OsStr, name: &OsStr) -> io::Result<()> {
        let name = entry_name(name)?;
        let target = c_string(target.as_bytes())?;
        // SAFETY: `self.0` is open and both strings are NUL terminated.
        if unsafe { libc::symlinkat(target.as_ptr(), self.0.as_raw_fd(), name.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        adopt_parent_owner(&self.0, &name);
        Ok(())
    }

    /// Reads the target of the symbolic link `name` without following it.
    pub fn read_link(&self, name: &OsStr) -> io::Result<OsString> {
        let name = entry_name(name)?;
        let mut capacity = 4096_usize;

        loop {
            let mut buffer = vec![0_u8; capacity];
            // SAFETY: `self.0` is open, `name` is NUL terminated, and `buffer` has `capacity` bytes.
            let len = unsafe {
                libc::readlinkat(
                    self.0.as_raw_fd(),
                    name.as_ptr(),
                    buffer.as_mut_ptr().cast::<libc::c_char>(),
                    buffer.len(),
                )
            };
            if len < 0 {
                return Err(io::Error::last_os_error());
            }
            let len = len as usize;
            if len < buffer.len() {
                buffer.truncate(len);
                return Ok(OsString::from_vec(buffer));
            }
            if capacity >= 64 * 1024 {
                return Err(invalid_input("symbolic link target is too long"));
            }
            capacity *= 2;
        }
    }

    /// Changes the owner of the entry `name` itself (a symlink is not followed).
    pub fn lchown(&self, name: &OsStr, uid: u32, gid: u32) -> io::Result<()> {
        let name = entry_name(name)?;
        // SAFETY: `self.0` is open and `name` is NUL terminated.
        let rc = unsafe {
            libc::fchownat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                uid as libc::uid_t,
                gid as libc::gid_t,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Copies `name` (a regular file or a directory tree) to `to_name` inside
    /// `to`. Targets are created exclusively, symlinks are refused, and
    /// `on_bytes` is told about every chunk before it is written so callers
    /// can enforce quotas.
    pub fn copy_tree(
        &self,
        name: &OsStr,
        to: &Dir,
        to_name: &OsStr,
        on_bytes: &mut dyn FnMut(u64) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut options = CopyTreeOptions {
            on_bytes,
            symlink_mode: SymlinkCopyMode::Reject,
            preserve_ownership: false,
        };
        self.copy_tree_impl(name, to, to_name, &mut options, 0)
    }

    /// Moves `name` to `to_name` inside `to`, falling back to a symlink-safe
    /// recursive copy + remove when `rename` returns `EXDEV` (cross-device move).
    pub fn move_entry_exdev_safe(&self, name: &OsStr, to: &Dir, to_name: &OsStr) -> io::Result<()> {
        match self.rename(name, to, to_name, false) {
            Ok(()) => Ok(()),
            Err(error) if error.raw_os_error() == Some(libc::EXDEV) => {
                self.copy_tree_preserving_symlinks(name, to, to_name, 0)?;
                self.remove_tree(name)
            }
            Err(error) => Err(error),
        }
    }

    /// Copies a trusted staging tree (including symlinks as links, never
    /// following them) into `to`. Used as an `EXDEV` fallback for transfers.
    pub fn copy_tree_preserving_symlinks(
        &self,
        name: &OsStr,
        to: &Dir,
        to_name: &OsStr,
        depth: usize,
    ) -> io::Result<()> {
        let mut noop = |_| Ok(());
        let mut options = CopyTreeOptions {
            on_bytes: &mut noop,
            symlink_mode: SymlinkCopyMode::Preserve,
            preserve_ownership: true,
        };
        self.copy_tree_impl(name, to, to_name, &mut options, depth)
    }

    fn copy_tree_impl(
        &self,
        name: &OsStr,
        to: &Dir,
        to_name: &OsStr,
        options: &mut CopyTreeOptions<'_>,
        depth: usize,
    ) -> io::Result<()> {
        if depth > MAX_TREE_DEPTH {
            return Err(invalid_input("the directory tree is too deep"));
        }

        let stat = self.stat(name)?;
        match stat.kind {
            EntryKind::Dir => {
                let source = self.open_dir(name)?;
                to.create_dir(to_name, 0o755)?;
                let target = to.open_dir(to_name)?;

                for (child, _) in source.entries()? {
                    source.copy_tree_impl(&child, &target, &child, options, depth + 1)?;
                }

                set_fd_mode(&target, stat.mode)?;
                if options.preserve_ownership {
                    let _ = fchown(&target, stat.uid, stat.gid);
                }
                Ok(())
            }
            EntryKind::File => {
                let mut source = self.open_file(name, OpenMode::read())?;
                let mut target = to.open_file(
                    to_name,
                    OpenMode {
                        write: true,
                        create_new: true,
                        ..OpenMode::default()
                    },
                )?;
                copy_counted(&mut source, &mut target, options.on_bytes)?;
                set_fd_mode(&target, stat.mode)?;
                if options.preserve_ownership {
                    let _ = fchown(&target, stat.uid, stat.gid);
                }
                Ok(())
            }
            EntryKind::Symlink => match options.symlink_mode {
                SymlinkCopyMode::Reject => {
                    Err(invalid_input("symlinks and special files cannot be copied"))
                }
                SymlinkCopyMode::Preserve => {
                    let link_target = self.read_link(name)?;
                    to.symlink(&link_target, to_name)?;
                    if options.preserve_ownership {
                        let _ = to.lchown(to_name, stat.uid, stat.gid);
                    }
                    Ok(())
                }
            },
            EntryKind::Other => match options.symlink_mode {
                SymlinkCopyMode::Reject => {
                    Err(invalid_input("symlinks and special files cannot be copied"))
                }
                SymlinkCopyMode::Preserve => Ok(()),
            },
        }
    }

    fn stat_c(&self, name: &CStr) -> io::Result<EntryStat> {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `self.0` is open, `name` is NUL terminated, and `stat` is valid.
        let rc = unsafe {
            libc::fstatat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(EntryStat::from_raw(&stat))
    }

    fn mkdir_c(&self, name: &CStr, mode: u32, allow_existing: bool) -> io::Result<()> {
        // SAFETY: `self.0` is open and `name` is NUL terminated.
        let created =
            unsafe { libc::mkdirat(self.0.as_raw_fd(), name.as_ptr(), mode as libc::mode_t) };
        if created != 0 {
            let error = io::Error::last_os_error();
            if !(allow_existing && error.kind() == io::ErrorKind::AlreadyExists) {
                return Err(error);
            }
        } else {
            adopt_parent_owner(&self.0, name);
        }
        Ok(())
    }

    fn open_file_c(&self, name: &CStr, mode: OpenMode) -> io::Result<File> {
        let writable = mode.write || mode.append;
        let mut flags = match (mode.read, writable) {
            (true, true) => libc::O_RDWR,
            (false, true) => libc::O_WRONLY,
            _ => libc::O_RDONLY,
        };

        if mode.append {
            flags |= libc::O_APPEND;
        }
        if mode.create || mode.create_new {
            flags |= libc::O_CREAT;
        }
        if mode.create_new {
            flags |= libc::O_EXCL;
        }

        // O_NONBLOCK keeps a planted FIFO from blocking the daemon.
        let file = File::from(open_at(&self.0, name, flags | libc::O_NONBLOCK)?);

        if !file.metadata()?.is_file() {
            return Err(invalid_input("path is not a regular file"));
        }
        if flags & libc::O_CREAT != 0 {
            adopt_parent_owner_fd(&self.0, &file);
        }

        // Truncating only after the type check leaves anything unexpected untouched.
        if mode.truncate && writable {
            file.set_len(0)?;
        }

        Ok(file)
    }
}

/// Removes `relative` below `root` if and only if it is a symbolic link.
/// Missing paths and non-symlink entries are left untouched, and symlinked
/// parent directories are refused.
pub fn remove_symlink_if_present(root: &Path, relative: &Path) -> io::Result<()> {
    let (parents, file_name) = split_relative_file(relative)?;
    let directory = match walk_parent_dirs(root, &parents, false) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };

    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `directory` is an open descriptor, `file_name` is NUL terminated, and `stat` is valid.
    let rc = unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            file_name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };

    if rc != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(error);
    }

    if (stat.st_mode & libc::S_IFMT) == libc::S_IFLNK {
        // SAFETY: `directory` is an open descriptor and `file_name` is NUL terminated.
        let unlinked = unsafe { libc::unlinkat(directory.as_raw_fd(), file_name.as_ptr(), 0) };
        if unlinked != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::NotFound {
                return Err(error);
            }
        }
    }

    Ok(())
}

/// Attribute updates to apply safely inside a server volume without following symlinks.
#[derive(Clone, Copy, Debug, Default)]
pub struct AttributeUpdates {
    pub size: Option<u64>,
    pub permissions: Option<u32>,
    pub atime: Option<u32>,
    pub mtime: Option<u32>,
}

/// Applies size, masked mode (`0o777`), and timestamps directly to an already-open descriptor.
#[cfg(unix)]
pub fn apply_fd_attributes(fd: RawFd, attrs: AttributeUpdates) -> io::Result<()> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is an open descriptor and `stat` is valid.
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let fmt = stat.st_mode & libc::S_IFMT;
    if let Some(size) = attrs.size {
        if fmt != libc::S_IFREG {
            return Err(invalid_input("path is not a regular file"));
        }
        let target_len = libc::off_t::try_from(size)
            .map_err(|_| invalid_input("requested file size exceeds platform limit"))?;
        // SAFETY: `fd` is an open regular file descriptor.
        if unsafe { libc::ftruncate(fd, target_len) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    if let Some(mode) = attrs.permissions {
        let masked = (mode & 0o777) as libc::mode_t;
        // SAFETY: `fd` is an open descriptor.
        if unsafe { libc::fchmod(fd, masked) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    if attrs.atime.is_some() || attrs.mtime.is_some() {
        let times = [
            attrs.atime.map_or(
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                },
                |secs| libc::timespec {
                    tv_sec: secs as libc::time_t,
                    tv_nsec: 0,
                },
            ),
            attrs.mtime.map_or(
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                },
                |secs| libc::timespec {
                    tv_sec: secs as libc::time_t,
                    tv_nsec: 0,
                },
            ),
        ];
        // SAFETY: `fd` is an open descriptor and `times` has two initialized entries.
        if unsafe { libc::futimens(fd, times.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    Ok(())
}

/// Applies attribute updates to `relative` inside `root`, refusing symlinks in any component.
#[cfg(unix)]
pub fn set_attributes(root: &Path, relative: &Path, attrs: AttributeUpdates) -> io::Result<()> {
    let mut names = split_relative_components(relative)?;

    if names.is_empty() {
        if attrs.size.is_some() {
            return Err(invalid_input("path is not a regular file"));
        }
        let root_dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(root)?;
        return apply_fd_attributes(root_dir.as_raw_fd(), attrs);
    }

    let entry_name = names.pop().unwrap();
    let directory = walk_parent_dirs(root, &names, false)?;

    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `directory` is an open descriptor, `entry_name` is NUL terminated, and `stat` is valid.
    if unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            entry_name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }

    let fmt = stat.st_mode & libc::S_IFMT;
    if fmt == libc::S_IFLNK {
        return Err(invalid_input("refusing to follow symbolic link"));
    }
    if fmt != libc::S_IFREG && fmt != libc::S_IFDIR {
        return Err(invalid_input("unsupported file type"));
    }
    if attrs.size.is_some() && fmt != libc::S_IFREG {
        return Err(invalid_input("path is not a regular file"));
    }

    let open_flags = if attrs.size.is_some() {
        libc::O_RDWR | libc::O_NONBLOCK
    } else {
        libc::O_RDONLY | libc::O_NONBLOCK
    };
    let target_fd = open_at(&directory, &entry_name, open_flags)?;

    apply_fd_attributes(target_fd.as_raw_fd(), attrs)
}

/// Deepest directory nesting walked recursively by the helpers here.
pub const MAX_TREE_DEPTH: usize = 256;

/// Copies `source` into `target`, reporting each chunk to `on_bytes` before
/// writing it. Returns the number of bytes copied.
pub fn copy_counted(
    source: &mut impl io::Read,
    target: &mut impl io::Write,
    on_bytes: &mut dyn FnMut(u64) -> io::Result<()>,
) -> io::Result<u64> {
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut total = 0_u64;

    loop {
        let read = match source.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        on_bytes(read as u64)?;
        target.write_all(&buffer[..read])?;
        total += read as u64;
    }

    Ok(total)
}

/// Changes the owner of an open descriptor.
pub fn fchown(fd: &impl AsRawFd, uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: the descriptor is open.
    if unsafe { libc::fchown(fd.as_raw_fd(), uid as libc::uid_t, gid as libc::gid_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sets the permission bits (masked to `0o777`) of an open descriptor.
pub fn set_fd_mode(fd: &impl AsRawFd, mode: u32) -> io::Result<()> {
    // SAFETY: the descriptor is open.
    if unsafe { libc::fchmod(fd.as_raw_fd(), (mode & 0o777) as libc::mode_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn rename_noreplace(
    from_dir: &OwnedFd,
    from: &CStr,
    to_dir: &OwnedFd,
    to: &CStr,
) -> io::Result<()> {
    // SAFETY: both descriptors are open and both names are NUL terminated.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            from_dir.as_raw_fd(),
            from.as_ptr(),
            to_dir.as_raw_fd(),
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(());
    }

    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        // Old kernels or filesystems without RENAME_NOREPLACE support.
        Some(libc::ENOSYS) | Some(libc::EINVAL) => {
            rename_noreplace_fallback(from_dir, from, to_dir, to)
        }
        _ => Err(error),
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn rename_noreplace(
    from_dir: &OwnedFd,
    from: &CStr,
    to_dir: &OwnedFd,
    to: &CStr,
) -> io::Result<()> {
    // SAFETY: both descriptors are open and both names are NUL terminated.
    let rc = unsafe {
        libc::renameatx_np(
            from_dir.as_raw_fd(),
            from.as_ptr(),
            to_dir.as_raw_fd(),
            to.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
fn rename_noreplace(
    from_dir: &OwnedFd,
    from: &CStr,
    to_dir: &OwnedFd,
    to: &CStr,
) -> io::Result<()> {
    rename_noreplace_fallback(from_dir, from, to_dir, to)
}

/// Best effort: the window only lets a concurrent writer inside the same
/// volume lose an entry, never escape it.
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
fn rename_noreplace_fallback(
    from_dir: &OwnedFd,
    from: &CStr,
    to_dir: &OwnedFd,
    to: &CStr,
) -> io::Result<()> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor is open, `to` is NUL terminated, and `stat` is valid.
    let exists = unsafe {
        libc::fstatat(
            to_dir.as_raw_fd(),
            to.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0;
    if exists {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists));
    }
    // SAFETY: both descriptors are open and both names are NUL terminated.
    let rc = unsafe {
        libc::renameat(
            from_dir.as_raw_fd(),
            from.as_ptr(),
            to_dir.as_raw_fd(),
            to.as_ptr(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A private scratch directory for staging work (archive extraction,
/// uploads, backup restores) outside every server volume, so the tenant can
/// not race it. It lives next to the volumes (same filesystem, so results can
/// be renamed into place), is root-only (`0700`), and is removed on drop.
pub struct StagingDir {
    parent: Dir,
    name: OsString,
    dir: Dir,
}

impl StagingDir {
    /// Creates a fresh staging directory for `volume_path`.
    pub fn new(volume_path: &Path) -> io::Result<StagingDir> {
        let volumes_root = volume_path
            .parent()
            .ok_or_else(|| invalid_input("volume path has no parent"))?;
        let volumes = Dir::open(volumes_root)?;
        let parent = open_private_daemon_dir(&volumes, OsStr::new(STAGING_DIR_NAME))?;
        let name = reserve_unique_name("stage", |name| parent.create_dir(name, 0o700))?;
        let dir = parent.open_dir(&name)?;

        // Entries staged here take this directory's owner (see `adopt_parent_owner`), so give it
        // the volume's owner: what lands in the volume then belongs to the server's user. The
        // root-only parent still keeps the tenant out while the work is staged.
        if let Ok(volume) = Dir::open(volume_path).and_then(|volume| fd_stat(&volume)) {
            let _ = fchown(&dir, volume.uid, volume.gid);
        }

        Ok(StagingDir { parent, name, dir })
    }

    pub fn dir(&self) -> &Dir {
        &self.dir
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = self.parent.remove_tree(&self.name);
    }
}

/// Name of the staging directory created next to the server volumes.
pub const STAGING_DIR_NAME: &str = ".skyport-staging";

/// Name of the directory next to the server volumes holding volumes that
/// were detached from their server and are being deleted in the background.
pub const TRASH_DIR_NAME: &str = ".skyport-trash";

/// Creates (or reuses) a daemon-private directory `name` inside `volumes`,
/// refusing symlinks and directories the daemon does not own.
fn open_private_daemon_dir(volumes: &Dir, name: &OsStr) -> io::Result<Dir> {
    match volumes.create_dir(name, 0o700) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }

    let dir = open_existing_private_daemon_dir(volumes, name)?;
    set_fd_mode(&dir, 0o700)?;

    Ok(dir)
}

/// Opens an existing daemon-private directory, refusing a symlink (via
/// `O_NOFOLLOW`) or a directory the daemon does not own.
fn open_existing_private_daemon_dir(volumes: &Dir, name: &OsStr) -> io::Result<Dir> {
    let dir = volumes.open_dir(name)?;
    let stat = fd_stat(&dir)?;
    // SAFETY: geteuid has no preconditions.
    if stat.kind != EntryKind::Dir || u64::from(unsafe { libc::geteuid() }) != owner_of(&dir)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "daemon directory is not owned by the daemon",
        ));
    }

    Ok(dir)
}

/// Calls `create` with fresh `<prefix>-<random>` names until one does not
/// already exist, and returns that name.
fn reserve_unique_name(
    prefix: &str,
    mut create: impl FnMut(&OsStr) -> io::Result<()>,
) -> io::Result<OsString> {
    for _ in 0..16 {
        let name = OsString::from(format!("{prefix}-{:016x}", rand::random::<u64>()));
        match create(&name) {
            Ok(()) => return Ok(name),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("failed to reserve a unique {prefix} entry"),
    ))
}

/// Deletes every entry inside the daemon-private directory `name` next to
/// the volumes (staging leftovers, trashed volumes). A missing directory is
/// fine; a symlinked or foreign-owned one is refused. Returns the first error
/// after trying every entry.
pub fn empty_private_daemon_dir(volumes_root: &Path, name: &str) -> io::Result<()> {
    let volumes = match Dir::open(volumes_root) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let dir = match open_existing_private_daemon_dir(&volumes, OsStr::new(name)) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };

    let mut first_error = None;
    for (entry, _) in dir.entries()? {
        if let Err(error) = dir.remove_tree(&entry) {
            if error.kind() != io::ErrorKind::NotFound && first_error.is_none() {
                first_error = Some(error);
            }
        }
    }

    first_error.map_or(Ok(()), Err)
}

/// A volume moved into the trash, waiting for [`TrashedVolume::purge`].
pub struct TrashedVolume {
    trash: Dir,
    name: OsString,
}

impl TrashedVolume {
    /// Deletes the trashed tree. Symlinks are unlinked, never followed.
    pub fn purge(self) -> io::Result<()> {
        match self.trash.remove_tree(&self.name) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}

/// Atomically detaches the volume at `volume_path` by renaming it into the
/// trash directory, so the path is immediately free (e.g. for the server to
/// be transferred back) while the slow deletion runs separately.
/// Returns `None` when there is no volume. The rename never follows links:
/// a symlink planted at `volume_path` is moved, not its target.
pub fn trash_volume(volume_path: &Path) -> io::Result<Option<TrashedVolume>> {
    Ok(move_volume_into(volume_path, TRASH_DIR_NAME)?
        .map(|(trash, name)| TrashedVolume { trash, name }))
}

/// Name of the directory next to the server volumes holding the files of
/// servers that were replaced by a different server with the same id (after
/// the node was enrolled with a new panel). Nothing deletes them: an admin
/// can recover or remove them by hand.
pub const RETIRED_DIR_NAME: &str = ".skyport-retired";

/// Moves the volume at `volume_path` into [`RETIRED_DIR_NAME`] and returns
/// the name it was given there, or `None` when there is no volume. Like
/// [`trash_volume`], the rename never follows links.
pub fn retire_volume(volume_path: &Path) -> io::Result<Option<OsString>> {
    Ok(move_volume_into(volume_path, RETIRED_DIR_NAME)?.map(|(_, name)| name))
}

fn move_volume_into(volume_path: &Path, dir_name: &str) -> io::Result<Option<(Dir, OsString)>> {
    let (Some(volumes_root), Some(volume_name)) = (volume_path.parent(), volume_path.file_name())
    else {
        return Err(invalid_input("volume path has no parent or name"));
    };

    let volumes = match Dir::open(volumes_root) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };

    if volumes.try_stat(volume_name)?.is_none() {
        return Ok(None);
    }

    let target = open_private_daemon_dir(&volumes, OsStr::new(dir_name))?;

    match reserve_unique_name(&volume_name.to_string_lossy(), |name| {
        volumes.rename(volume_name, &target, name, false)
    }) {
        Ok(name) => Ok(Some((target, name))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[derive(Clone, Copy)]
enum SymlinkCopyMode {
    Reject,
    Preserve,
}

struct CopyTreeOptions<'a> {
    on_bytes: &'a mut dyn FnMut(u64) -> io::Result<()>,
    symlink_mode: SymlinkCopyMode,
    preserve_ownership: bool,
}

/// Removes a directory tree (such as a server volume) using descriptor-based
/// `Dir::open` + `remove_tree`, so symlinks are unlinked rather than followed.
pub fn remove_dir_tree(path: &Path) -> io::Result<()> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(invalid_input("path has no parent or name"));
    };

    let parent_dir = match Dir::open(parent) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };

    match parent_dir.remove_tree(name) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Gives the entry `name`, which the daemon just created in `parent`, the owner of `parent`.
///
/// The daemon runs as root, so without this every file it writes into a volume (uploads, SFTP,
/// pulls, extracted archives) would belong to root, and the server's process, which runs as the
/// volume's owner, could read those files but not change or delete them. Entries that belong to
/// anyone but the daemon are left alone, and failures are ignored: ownership is a convenience
/// here, not a security boundary.
fn adopt_parent_owner(parent: &impl AsRawFd, name: &CStr) {
    let Some((uid, gid)) = foreign_owner(parent) else {
        return;
    };
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `parent` is open, `name` is NUL terminated and `stat` is valid.
    let found = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0;
    // SAFETY: geteuid has no preconditions.
    if found && stat.st_uid == unsafe { libc::geteuid() } {
        // SAFETY: as above; the link itself is changed, never its target.
        unsafe {
            libc::fchownat(
                parent.as_raw_fd(),
                name.as_ptr(),
                uid,
                gid,
                libc::AT_SYMLINK_NOFOLLOW,
            );
        }
    }
}

/// [`adopt_parent_owner`] for a file that is already open.
fn adopt_parent_owner_fd(parent: &impl AsRawFd, file: &impl AsRawFd) {
    let Some((uid, gid)) = foreign_owner(parent) else {
        return;
    };
    // SAFETY: geteuid has no preconditions.
    if fd_stat(file).is_ok_and(|stat| stat.uid == unsafe { libc::geteuid() }) {
        let _ = fchown(file, uid, gid);
    }
}

/// The owner of `directory` when it differs from the daemon's own user and group.
fn foreign_owner(directory: &impl AsRawFd) -> Option<(libc::uid_t, libc::gid_t)> {
    let stat = fd_stat(directory).ok()?;
    // SAFETY: geteuid and getegid have no preconditions.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    #[allow(clippy::unnecessary_cast)]
    let (uid, gid) = (stat.uid as libc::uid_t, stat.gid as libc::gid_t);
    (uid != euid || gid != egid).then_some((uid, gid))
}

fn owner_of(fd: &impl AsRawFd) -> io::Result<u64> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor is open and `stat` is valid.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(u64::from(stat.st_uid))
}

fn split_relative_components(relative: &Path) -> io::Result<Vec<CString>> {
    let mut names = Vec::new();

    for component in relative.components() {
        match component {
            Component::Normal(name) => names.push(c_string(name.as_bytes())?),
            Component::CurDir => {}
            _ => return Err(invalid_input("path must stay within the server volume")),
        }
    }

    Ok(names)
}

fn split_relative_file(relative: &Path) -> io::Result<(Vec<CString>, CString)> {
    if relative.as_os_str().as_bytes().ends_with(b"/") {
        return Err(invalid_input("path does not name a file"));
    }

    let mut names = split_relative_components(relative)?;

    let file_name = names
        .pop()
        .ok_or_else(|| invalid_input("path does not name a file"))?;

    Ok((names, file_name))
}

fn walk_parent_dirs(root: &Path, parents: &[CString], create_parents: bool) -> io::Result<OwnedFd> {
    let root = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(root)?;
    let mut directory = OwnedFd::from(root);

    for name in parents {
        if create_parents {
            // SAFETY: `directory` is an open descriptor and `name` is NUL terminated.
            let created = unsafe { libc::mkdirat(directory.as_raw_fd(), name.as_ptr(), 0o755) };

            if created != 0 {
                let error = io::Error::last_os_error();

                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error);
                }
            } else {
                adopt_parent_owner(&directory, name);
            }
        }

        directory = open_at(&directory, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
    }

    Ok(directory)
}

fn open_at(directory: &OwnedFd, name: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    let permissions: libc::c_uint = 0o644;
    // SAFETY: `directory` is an open descriptor and `name` is NUL terminated.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            permissions,
        )
    };

    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `openat` just returned this descriptor and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
}

/// Validates a single path component (no separators, not `.`/`..`).
fn entry_name(name: &OsStr) -> io::Result<CString> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(invalid_input("name must be a single path segment"));
    }
    c_string(bytes)
}

fn c_string(bytes: &[u8]) -> io::Result<CString> {
    CString::new(bytes).map_err(|_| invalid_input("path contains a NUL byte"))
}

fn invalid_input(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn writes_and_creates_parents_inside_the_volume() {
        let volume = tempdir().unwrap();
        let mode = OpenMode {
            create_parents: true,
            ..OpenMode::overwrite()
        };

        open(volume.path(), Path::new("a/b/file.txt"), mode)
            .unwrap()
            .write_all(b"content")
            .unwrap();

        assert_eq!(
            std::fs::read_to_string(volume.path().join("a/b/file.txt")).unwrap(),
            "content"
        );
    }

    #[test]
    fn refuses_a_symlinked_file_and_leaves_its_target_alone() {
        let volume = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let target = outside.path().join("secret");
        std::fs::write(&target, "secret").unwrap();
        symlink(&target, volume.path().join("eula.txt")).unwrap();

        for mode in [OpenMode::read(), OpenMode::overwrite(), OpenMode::append()] {
            open(volume.path(), Path::new("eula.txt"), mode).expect_err("symlink must be refused");
        }

        assert_eq!(std::fs::read_to_string(&target).unwrap(), "secret");
    }

    #[test]
    fn refuses_a_dangling_symlink_instead_of_creating_its_target() {
        let volume = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let target = outside.path().join("created");
        symlink(&target, volume.path().join("link")).unwrap();

        open(volume.path(), Path::new("link"), OpenMode::overwrite())
            .expect_err("symlink must be refused");

        assert!(!target.exists());
    }

    #[test]
    fn refuses_a_symlinked_directory() {
        let volume = tempdir().unwrap();
        let outside = tempdir().unwrap();
        symlink(outside.path(), volume.path().join("config")).unwrap();
        let mode = OpenMode {
            create_parents: true,
            ..OpenMode::overwrite()
        };

        open(volume.path(), Path::new("config/file"), mode).expect_err("symlink must be refused");

        assert!(!outside.path().join("file").exists());
    }

    #[test]
    fn refuses_to_leave_the_volume() {
        let volume = tempdir().unwrap();

        open(volume.path(), Path::new("../file"), OpenMode::overwrite())
            .expect_err("traversal must be refused");
    }

    #[test]
    fn refuses_trailing_slash_paths() {
        let volume = tempdir().unwrap();

        open(volume.path(), Path::new("config/"), OpenMode::overwrite())
            .expect_err("trailing slash must be refused");

        assert!(!volume.path().join("config").exists());
    }

    #[test]
    fn remove_symlink_if_present_unlinks_symlink_only() {
        let volume = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let target = outside.path().join("secret");
        std::fs::write(&target, "secret").unwrap();
        symlink(&target, volume.path().join("install.log")).unwrap();
        std::fs::write(volume.path().join("regular.txt"), "keep").unwrap();

        remove_symlink_if_present(volume.path(), Path::new("install.log")).unwrap();
        remove_symlink_if_present(volume.path(), Path::new("regular.txt")).unwrap();
        remove_symlink_if_present(volume.path(), Path::new("missing/file.txt")).unwrap();

        assert!(
            volume
                .path()
                .join("install.log")
                .symlink_metadata()
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "secret");
        assert_eq!(
            std::fs::read_to_string(volume.path().join("regular.txt")).unwrap(),
            "keep"
        );
    }

    #[test]
    fn set_attributes_updates_permissions_timestamps_and_size_and_masks_special_bits() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let volume = tempdir().unwrap();
        let file_path = volume.path().join("sub/file.bin");
        std::fs::create_dir_all(file_path.parent().unwrap()).unwrap();
        std::fs::write(&file_path, b"abcdef").unwrap();

        set_attributes(
            volume.path(),
            Path::new("sub/file.bin"),
            AttributeUpdates {
                size: Some(3),
                permissions: Some(0o4750),
                atime: Some(1_700_000_000),
                mtime: Some(1_700_000_123),
            },
        )
        .unwrap();

        let meta = std::fs::metadata(&file_path).unwrap();
        assert_eq!(meta.len(), 3);
        assert_eq!(meta.permissions().mode() & 0o7777, 0o0750);
        assert_eq!(meta.mtime(), 1_700_000_123);
    }

    #[test]
    fn set_attributes_refuses_symlinks_and_traversal() {
        use std::os::unix::fs::PermissionsExt;

        let volume = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let target = outside.path().join("secret.txt");
        std::fs::write(&target, "secret").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();

        symlink(&target, volume.path().join("direct_link")).unwrap();
        symlink(outside.path(), volume.path().join("dir_link")).unwrap();
        symlink(
            outside.path().join("missing"),
            volume.path().join("dangling_link"),
        )
        .unwrap();

        let attrs = AttributeUpdates {
            permissions: Some(0o777),
            atime: Some(1_700_000_000),
            mtime: Some(1_700_000_000),
            ..AttributeUpdates::default()
        };

        set_attributes(volume.path(), Path::new("direct_link"), attrs)
            .expect_err("direct symlink must be refused");
        set_attributes(volume.path(), Path::new("dir_link/secret.txt"), attrs)
            .expect_err("symlinked parent dir must be refused");
        set_attributes(volume.path(), Path::new("dangling_link"), attrs)
            .expect_err("dangling symlink must be refused");
        set_attributes(volume.path(), Path::new("../outside/secret.txt"), attrs)
            .expect_err("traversal must be refused");

        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!outside.path().join("missing").exists());
    }

    #[test]
    fn read_link_and_copy_tree_preserving_symlinks_never_follow_links() {
        let src_dir = tempdir().unwrap();
        let dst_dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "top-secret").unwrap();
        std::fs::create_dir_all(outside.path().join("nested_dir")).unwrap();
        std::fs::write(outside.path().join("nested_dir/inside.txt"), "host-only").unwrap();

        std::fs::create_dir_all(src_dir.path().join("sub")).unwrap();
        std::fs::write(src_dir.path().join("sub/file.txt"), "hello").unwrap();
        symlink(
            outside.path().join("secret"),
            src_dir.path().join("sub/ext_link"),
        )
        .unwrap();
        symlink(
            outside.path().join("nested_dir"),
            src_dir.path().join("sub/dir_link"),
        )
        .unwrap();
        symlink(
            Path::new("../dangling"),
            src_dir.path().join("sub/dangling_link"),
        )
        .unwrap();
        symlink(
            Path::new("../../outside/secret"),
            src_dir.path().join("sub/rel_link"),
        )
        .unwrap();

        let src_root = Dir::open(src_dir.path()).unwrap();
        let src_sub = src_root.open_dir(OsStr::new("sub")).unwrap();
        assert_eq!(
            src_sub.read_link(OsStr::new("ext_link")).unwrap(),
            outside.path().join("secret").as_os_str()
        );
        src_sub
            .read_link(OsStr::new("file.txt"))
            .expect_err("regular file must fail read_link");
        src_sub
            .open_dir(OsStr::new("dir_link"))
            .expect_err("symlinked parent directory must be refused by open_dir");

        let dst_root = Dir::open(dst_dir.path()).unwrap();
        src_root
            .copy_tree_preserving_symlinks(OsStr::new("sub"), &dst_root, OsStr::new("sub"), 0)
            .unwrap();

        assert_eq!(
            std::fs::read_to_string(dst_dir.path().join("sub/file.txt")).unwrap(),
            "hello"
        );
        assert_eq!(
            std::fs::read_link(dst_dir.path().join("sub/ext_link")).unwrap(),
            outside.path().join("secret")
        );
        assert_eq!(
            std::fs::read_link(dst_dir.path().join("sub/dir_link")).unwrap(),
            outside.path().join("nested_dir")
        );
        assert!(
            dst_dir
                .path()
                .join("sub/dir_link")
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_link(dst_dir.path().join("sub/dangling_link")).unwrap(),
            Path::new("../dangling")
        );
        assert_eq!(
            std::fs::read_link(dst_dir.path().join("sub/rel_link")).unwrap(),
            Path::new("../../outside/secret")
        );

        // Descriptor-based remove_dir_tree must unlink symlinked parent dirs without deleting targets.
        remove_dir_tree(&dst_dir.path().join("sub")).unwrap();
        assert!(!dst_dir.path().join("sub").exists());
        assert_eq!(
            std::fs::read_to_string(outside.path().join("nested_dir/inside.txt")).unwrap(),
            "host-only"
        );
    }

    #[test]
    fn trash_volume_detaches_and_purges_without_following_any_symlink() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "host-data").unwrap();
        std::fs::create_dir_all(outside.path().join("plugins")).unwrap();
        std::fs::write(outside.path().join("plugins/host.jar"), "jar").unwrap();
        std::fs::create_dir_all(root.path().join("etc")).unwrap();
        std::fs::write(root.path().join("etc/passwd"), "root:x").unwrap();

        let volumes = root.path().join("volumes");
        let volume = volumes.join("7");
        std::fs::create_dir_all(volume.join("world/region")).unwrap();
        std::fs::write(volume.join("world/region/r.0.0.mca"), "region").unwrap();
        // Direct link, symlinked parent directory, dangling link and relative
        // traversal links, as a container could plant them.
        symlink(outside.path().join("secret"), volume.join("secret-link")).unwrap();
        symlink(outside.path().join("plugins"), volume.join("plugins")).unwrap();
        symlink(
            Path::new("../nonexistent-target"),
            volume.join("dangling-link"),
        )
        .unwrap();
        symlink(Path::new("../../etc"), volume.join("world/etc-link")).unwrap();
        symlink(Path::new("../../.."), volume.join("world/region/up-link")).unwrap();

        let trashed = trash_volume(&volume)
            .unwrap()
            .expect("volume should be trashed");
        assert!(!volume.exists(), "the volume path must be free immediately");
        assert_eq!(
            std::fs::read_dir(volumes.join(TRASH_DIR_NAME))
                .unwrap()
                .count(),
            1
        );

        trashed.purge().unwrap();

        assert_eq!(
            std::fs::read_dir(volumes.join(TRASH_DIR_NAME))
                .unwrap()
                .count(),
            0
        );
        assert_eq!(
            std::fs::read_to_string(outside.path().join("secret")).unwrap(),
            "host-data"
        );
        assert_eq!(
            std::fs::read_to_string(outside.path().join("plugins/host.jar")).unwrap(),
            "jar"
        );
        assert_eq!(
            std::fs::read_to_string(root.path().join("etc/passwd")).unwrap(),
            "root:x"
        );
    }

    #[test]
    fn trash_volume_moves_a_planted_volume_symlink_without_touching_its_target() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        std::fs::write(outside.path().join("keep"), "keep").unwrap();

        let volumes = root.path().join("volumes");
        std::fs::create_dir_all(&volumes).unwrap();
        symlink(outside.path(), volumes.join("8")).unwrap();

        trash_volume(&volumes.join("8"))
            .unwrap()
            .unwrap()
            .purge()
            .unwrap();

        assert!(std::fs::symlink_metadata(volumes.join("8")).is_err());
        assert_eq!(
            std::fs::read_to_string(outside.path().join("keep")).unwrap(),
            "keep"
        );
    }

    #[test]
    fn trash_volume_is_a_no_op_for_missing_volumes_and_trash_is_emptied_on_boot() {
        let root = tempdir().unwrap();
        let volumes = root.path().join("volumes");
        assert!(trash_volume(&volumes.join("9")).unwrap().is_none());

        std::fs::create_dir_all(volumes.join("9/logs")).unwrap();
        std::fs::write(volumes.join("9/logs/latest.log"), "log").unwrap();
        // Simulate a crash between the rename and the purge.
        drop(trash_volume(&volumes.join("9")).unwrap().unwrap());
        assert_eq!(
            std::fs::read_dir(volumes.join(TRASH_DIR_NAME))
                .unwrap()
                .count(),
            1
        );

        empty_private_daemon_dir(&volumes, TRASH_DIR_NAME).unwrap();
        assert_eq!(
            std::fs::read_dir(volumes.join(TRASH_DIR_NAME))
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    fn trash_volume_refuses_a_symlinked_trash_directory() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let volumes = root.path().join("volumes");
        std::fs::create_dir_all(volumes.join("10")).unwrap();
        symlink(outside.path(), volumes.join(TRASH_DIR_NAME)).unwrap();

        assert!(trash_volume(&volumes.join("10")).is_err());
        assert!(
            volumes.join("10").is_dir(),
            "nothing is moved when the trash is unsafe"
        );
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    #[test]
    fn retire_volume_keeps_the_files_and_never_follows_symlinks() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        std::fs::write(outside.path().join("keep"), "keep").unwrap();
        let volumes = root.path().join("volumes");
        assert!(retire_volume(&volumes.join("1")).unwrap().is_none());

        std::fs::create_dir_all(volumes.join("1/world")).unwrap();
        std::fs::write(volumes.join("1/world/level.dat"), "old").unwrap();
        let name = retire_volume(&volumes.join("1")).unwrap().unwrap();
        assert!(!volumes.join("1").exists());
        let retired = volumes.join(RETIRED_DIR_NAME).join(&name);
        assert_eq!(
            std::fs::read_to_string(retired.join("world/level.dat")).unwrap(),
            "old"
        );

        // A planted symlink is moved itself; its target is left alone.
        symlink(outside.path(), volumes.join("2")).unwrap();
        let name = retire_volume(&volumes.join("2")).unwrap().unwrap();
        assert!(std::fs::symlink_metadata(volumes.join("2")).is_err());
        let moved = volumes.join(RETIRED_DIR_NAME).join(&name);
        assert!(
            std::fs::symlink_metadata(&moved)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_to_string(outside.path().join("keep")).unwrap(),
            "keep"
        );

        // A symlinked retired directory is refused and nothing moves.
        let other = tempdir().unwrap();
        let volumes = other.path().join("volumes");
        std::fs::create_dir_all(volumes.join("3")).unwrap();
        symlink(outside.path(), volumes.join(RETIRED_DIR_NAME)).unwrap();
        assert!(retire_volume(&volumes.join("3")).is_err());
        assert!(volumes.join("3").is_dir());
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 1);
    }

    #[test]
    fn move_entry_exdev_safe_moves_nested_files_empty_dirs_and_symlinks_on_same_fs() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        std::fs::write(outside.path().join("keep.txt"), "host-keep").unwrap();

        let src_base = root.path().join("src");
        let dst_base = root.path().join("dst");
        std::fs::create_dir_all(src_base.join("payload/a/b")).unwrap();
        std::fs::create_dir_all(src_base.join("payload/empty_dir")).unwrap();
        std::fs::create_dir_all(&dst_base).unwrap();

        std::fs::write(src_base.join("payload/a/b/file.txt"), "nested-payload").unwrap();
        std::fs::set_permissions(
            src_base.join("payload/a/b/file.txt"),
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        symlink(Path::new("../outside"), src_base.join("payload/rel_link")).unwrap();
        symlink(
            Path::new("no_such_target"),
            src_base.join("payload/dangling_link"),
        )
        .unwrap();
        symlink(outside.path(), src_base.join("payload/ext_dir_link")).unwrap();

        // Single file and symlink moves as well as nested directory move.
        std::fs::write(src_base.join("single.txt"), "solo").unwrap();
        symlink(Path::new("target-a"), src_base.join("solo_link")).unwrap();

        let src_dir = Dir::open(&src_base).unwrap();
        let dst_dir = Dir::open(&dst_base).unwrap();

        src_dir
            .move_entry_exdev_safe(OsStr::new("payload"), &dst_dir, OsStr::new("moved"))
            .unwrap();
        src_dir
            .move_entry_exdev_safe(OsStr::new("single.txt"), &dst_dir, OsStr::new("single.txt"))
            .unwrap();
        src_dir
            .move_entry_exdev_safe(OsStr::new("solo_link"), &dst_dir, OsStr::new("solo_link"))
            .unwrap();

        assert!(src_dir.try_stat(OsStr::new("payload")).unwrap().is_none());
        assert!(
            src_dir
                .try_stat(OsStr::new("single.txt"))
                .unwrap()
                .is_none()
        );
        assert!(src_dir.try_stat(OsStr::new("solo_link")).unwrap().is_none());

        assert_eq!(
            std::fs::read_to_string(dst_base.join("moved/a/b/file.txt")).unwrap(),
            "nested-payload"
        );
        assert_eq!(
            std::fs::metadata(dst_base.join("moved/a/b/file.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        assert!(dst_base.join("moved/empty_dir").is_dir());
        assert_eq!(
            std::fs::read_dir(dst_base.join("moved/empty_dir"))
                .unwrap()
                .count(),
            0
        );
        assert_eq!(
            std::fs::read_link(dst_base.join("moved/rel_link")).unwrap(),
            Path::new("../outside")
        );
        assert_eq!(
            std::fs::read_link(dst_base.join("moved/dangling_link")).unwrap(),
            Path::new("no_such_target")
        );
        assert_eq!(
            std::fs::read_link(dst_base.join("moved/ext_dir_link")).unwrap(),
            outside.path()
        );
        assert!(
            dst_base
                .join("moved/ext_dir_link")
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_to_string(dst_base.join("single.txt")).unwrap(),
            "solo"
        );
        assert_eq!(
            std::fs::read_link(dst_base.join("solo_link")).unwrap(),
            Path::new("target-a")
        );
        assert_eq!(
            std::fs::read_to_string(outside.path().join("keep.txt")).unwrap(),
            "host-keep"
        );

        // Must never overwrite an existing destination entry.
        std::fs::write(src_base.join("clash.txt"), "new").unwrap();
        std::fs::write(dst_base.join("clash.txt"), "existing").unwrap();
        let err = src_dir
            .move_entry_exdev_safe(OsStr::new("clash.txt"), &dst_dir, OsStr::new("clash.txt"))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::read_to_string(dst_base.join("clash.txt")).unwrap(),
            "existing"
        );
    }

    #[test]
    fn copy_tree_preserving_symlinks_preserves_modes_nested_trees_and_enforces_max_depth() {
        use std::os::unix::fs::PermissionsExt;

        let src_dir = tempdir().unwrap();
        let dst_dir = tempdir().unwrap();

        let tree = src_dir.path().join("tree");
        std::fs::create_dir_all(tree.join("nested/empty_sub")).unwrap();
        std::fs::write(tree.join("nested/exec.sh"), "#!/bin/sh\n").unwrap();
        std::fs::write(tree.join("nested/secret.key"), "k").unwrap();
        symlink(Path::new("../nowhere"), tree.join("nested/dangling")).unwrap();
        symlink(Path::new("secret.key"), tree.join("nested/rel")).unwrap();

        std::fs::set_permissions(
            tree.join("nested/exec.sh"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::set_permissions(
            tree.join("nested/secret.key"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        std::fs::set_permissions(
            tree.join("nested/empty_sub"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::set_permissions(tree.join("nested"), std::fs::Permissions::from_mode(0o750))
            .unwrap();
        std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o710)).unwrap();

        let src_root = Dir::open(src_dir.path()).unwrap();
        let dst_root = Dir::open(dst_dir.path()).unwrap();

        src_root
            .copy_tree_preserving_symlinks(OsStr::new("tree"), &dst_root, OsStr::new("tree"), 0)
            .unwrap();

        assert_eq!(
            std::fs::metadata(dst_dir.path().join("tree"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o710
        );
        assert_eq!(
            std::fs::metadata(dst_dir.path().join("tree/nested"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o750
        );
        assert_eq!(
            std::fs::metadata(dst_dir.path().join("tree/nested/empty_sub"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(dst_dir.path().join("tree/nested/exec.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::metadata(dst_dir.path().join("tree/nested/secret.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::read_link(dst_dir.path().join("tree/nested/dangling")).unwrap(),
            Path::new("../nowhere")
        );
        assert_eq!(
            std::fs::read_link(dst_dir.path().join("tree/nested/rel")).unwrap(),
            Path::new("secret.key")
        );

        // Passing depth > MAX_TREE_DEPTH rejects immediately before creating destination.
        let err = src_root
            .copy_tree_preserving_symlinks(
                OsStr::new("tree"),
                &dst_root,
                OsStr::new("too_deep_immediate"),
                MAX_TREE_DEPTH + 1,
            )
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!dst_dir.path().join("too_deep_immediate").exists());

        // Real deep tree exceeding MAX_TREE_DEPTH starting from depth 0 fails cleanly.
        let deep_base = tempdir().unwrap();
        let deep_dst = tempdir().unwrap();
        let deep_src_root = Dir::open(deep_base.path()).unwrap();
        let deep_dst_root = Dir::open(deep_dst.path()).unwrap();
        deep_src_root.create_dir(OsStr::new("deep"), 0o755).unwrap();
        let mut cursor = deep_src_root.open_dir(OsStr::new("deep")).unwrap();
        for _ in 0..=MAX_TREE_DEPTH {
            cursor.create_dir(OsStr::new("d"), 0o755).unwrap();
            cursor = cursor.open_dir(OsStr::new("d")).unwrap();
        }
        let err = deep_src_root
            .copy_tree_preserving_symlinks(
                OsStr::new("deep"),
                &deep_dst_root,
                OsStr::new("deep"),
                0,
            )
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("too deep"));
    }

    #[test]
    fn remove_dir_tree_is_idempotent_on_missing_paths_and_unlinks_symlinked_roots() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        std::fs::write(outside.path().join("keep.txt"), "protected").unwrap();

        // Missing entry under existing parent.
        remove_dir_tree(&root.path().join("missing")).unwrap();
        // Missing parent directory as well.
        remove_dir_tree(&root.path().join("missing_parent/missing_child")).unwrap();

        // Removing an existing tree twice is idempotent.
        let tree = root.path().join("volume");
        std::fs::create_dir_all(tree.join("sub")).unwrap();
        std::fs::write(tree.join("sub/data.txt"), "x").unwrap();
        remove_dir_tree(&tree).unwrap();
        assert!(!tree.exists());
        remove_dir_tree(&tree).unwrap();

        // Symlinked root is unlinked without touching the target directory's contents.
        let symlink_root = root.path().join("symlink_root");
        symlink(outside.path(), &symlink_root).unwrap();
        remove_dir_tree(&symlink_root).unwrap();
        assert!(std::fs::symlink_metadata(&symlink_root).is_err());
        assert_eq!(
            std::fs::read_to_string(outside.path().join("keep.txt")).unwrap(),
            "protected"
        );

        // Dangling symlink root is also unlinked cleanly.
        let dangling_root = root.path().join("dangling_root");
        symlink(Path::new("/nonexistent/target"), &dangling_root).unwrap();
        remove_dir_tree(&dangling_root).unwrap();
        assert!(std::fs::symlink_metadata(&dangling_root).is_err());
    }
}
