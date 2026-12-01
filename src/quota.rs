//! Disk quota enforcement for daemon-side writes into server volumes.
//!
//! The limit is the server's `disk_mib` (the same value the boot check in
//! `server_lifecycle` enforces; the panel requires at least 1 MiB). Usage is
//! measured with a descriptor-based walk that never follows symlinks and is
//! cached per server for [`USAGE_TTL`]; bytes the daemon writes are charged
//! to the cached value immediately so consecutive uploads cannot slip past
//! the limit while the cache is warm. Writes by the container itself are
//! picked up when the cache is refreshed.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::volume_fs::{Dir, EntryKind, MAX_TREE_DEPTH};

/// How long a measured volume size is trusted before it is walked again.
const USAGE_TTL: Duration = Duration::from_secs(30);

pub const QUOTA_EXCEEDED_MESSAGE: &str = "This server has reached its disk space limit.";

#[derive(Clone, Copy)]
struct Usage {
    measured_at: Instant,
    bytes: u64,
}

static USAGE: LazyLock<Mutex<HashMap<u64, Usage>>> = LazyLock::new(Default::default);

fn usage_cache() -> std::sync::MutexGuard<'static, HashMap<u64, Usage>> {
    USAGE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn quota_exceeded() -> io::Error {
    io::Error::new(io::ErrorKind::StorageFull, QUOTA_EXCEEDED_MESSAGE)
}

#[derive(Clone, Debug)]
pub struct DiskQuota {
    server_id: u64,
    limit_bytes: u64,
    volume_path: PathBuf,
}

impl DiskQuota {
    pub fn new(server_id: u64, disk_mib: u64, volume_path: &Path) -> Self {
        Self {
            server_id,
            limit_bytes: disk_mib.saturating_mul(1024 * 1024),
            volume_path: volume_path.to_path_buf(),
        }
    }

    /// The cached usage, if it is still fresh.
    pub fn cached_used(&self) -> Option<u64> {
        usage_cache()
            .get(&self.server_id)
            .filter(|usage| usage.measured_at.elapsed() < USAGE_TTL)
            .map(|usage| usage.bytes)
    }

    /// Current usage, measuring the volume when the cache is stale. Blocking.
    pub fn used(&self) -> io::Result<u64> {
        if let Some(bytes) = self.cached_used() {
            return Ok(bytes);
        }

        let bytes = tree_size(&Dir::open(&self.volume_path)?)?;
        usage_cache().insert(
            self.server_id,
            Usage {
                measured_at: Instant::now(),
                bytes,
            },
        );
        Ok(bytes)
    }

    /// Bytes that may still be written. Blocking.
    pub fn remaining(&self) -> io::Result<u64> {
        Ok(self.limit_bytes.saturating_sub(self.used()?))
    }

    /// Fails unless `bytes` more fit within the limit. Blocking only when
    /// the cached usage is stale.
    pub fn ensure_room(&self, bytes: u64) -> io::Result<()> {
        if bytes > self.remaining()? {
            return Err(quota_exceeded());
        }
        Ok(())
    }

    /// [`DiskQuota::ensure_room`] for async callers: a stale cache is
    /// refreshed on the blocking pool.
    pub async fn ensure_room_async(&self, bytes: u64) -> io::Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        if self.cached_used().is_none() {
            let quota = self.clone();
            tokio::task::spawn_blocking(move || quota.used())
                .await
                .map_err(io::Error::other)??;
        }
        self.ensure_room(bytes)
    }

    /// Records bytes the daemon has added to the volume.
    pub fn charge(&self, bytes: u64) {
        if let Some(usage) = usage_cache().get_mut(&self.server_id) {
            usage.bytes = usage.bytes.saturating_add(bytes);
        }
    }

    /// Records bytes the daemon has removed from the volume.
    pub fn release(&self, bytes: u64) {
        if let Some(usage) = usage_cache().get_mut(&self.server_id) {
            usage.bytes = usage.bytes.saturating_sub(bytes);
        }
    }

    /// Forgets the cached usage so the next check measures the volume again.
    pub fn invalidate(&self) {
        usage_cache().remove(&self.server_id);
    }
}

/// Tracks bytes written against a fixed allowance (e.g. the room left when
/// an extraction started). Used as a `volume_fs::copy_counted` callback.
pub struct Allowance {
    remaining: u64,
    pub written: u64,
}

impl Allowance {
    pub fn new(remaining: u64) -> Self {
        Self {
            remaining,
            written: 0,
        }
    }

    pub fn unlimited() -> Self {
        Self::new(u64::MAX)
    }

    pub fn remaining(&self) -> u64 {
        self.remaining
    }

    pub fn consume(&mut self, bytes: u64) -> io::Result<()> {
        if bytes > self.remaining {
            return Err(quota_exceeded());
        }
        self.remaining -= bytes;
        self.written += bytes;
        Ok(())
    }
}

/// Sum of the sizes of everything below `directory` except symlinks, walked
/// through `O_NOFOLLOW` descriptors.
pub fn tree_size(directory: &Dir) -> io::Result<u64> {
    tree_size_at_depth(directory, 0)
}

fn tree_size_at_depth(directory: &Dir, depth: usize) -> io::Result<u64> {
    if depth > MAX_TREE_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the directory tree is too deep",
        ));
    }

    let mut total = 0_u64;

    for (name, stat) in directory.entries()? {
        total = total.saturating_add(match stat.kind {
            EntryKind::Symlink => 0,
            EntryKind::Dir => match directory.open_dir(&name) {
                Ok(child) => tree_size_at_depth(&child, depth + 1)?,
                // Swapped or removed while walking: not ours to count.
                Err(_) => 0,
            },
            EntryKind::File | EntryKind::Other => stat.size,
        });
    }

    Ok(total)
}

/// Size of a single entry (recursively for directories) without following
/// symlinks.
pub fn entry_size(parent: &Dir, name: &std::ffi::OsStr) -> io::Result<u64> {
    let stat = parent.stat(name)?;
    match stat.kind {
        EntryKind::Symlink => Ok(0),
        EntryKind::Dir => tree_size(&parent.open_dir(name)?),
        EntryKind::File | EntryKind::Other => Ok(stat.size),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_size_skips_symlinks_and_counts_nested_files() {
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join("a/b")).unwrap();
        std::fs::write(temp.path().join("a/b/f"), vec![0u8; 1000]).unwrap();
        std::fs::write(temp.path().join("g"), vec![0u8; 24]).unwrap();
        std::fs::write(outside.path().join("big"), vec![0u8; 100_000]).unwrap();
        std::os::unix::fs::symlink(outside.path(), temp.path().join("link")).unwrap();

        assert_eq!(tree_size(&Dir::open(temp.path()).unwrap()).unwrap(), 1024);
    }

    #[test]
    fn quota_tracks_charges_against_the_limit() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("f"), vec![0u8; 512 * 1024]).unwrap();
        let quota = DiskQuota::new(9_800_001, 1, temp.path());
        quota.invalidate();

        assert_eq!(quota.remaining().unwrap(), 512 * 1024);
        quota.ensure_room(512 * 1024).unwrap();
        quota.charge(512 * 1024);
        assert_eq!(quota.ensure_room(1).unwrap_err().kind(), io::ErrorKind::StorageFull);
        quota.release(1024);
        quota.ensure_room(1024).unwrap();

        let mut allowance = Allowance::new(10);
        allowance.consume(6).unwrap();
        allowance.consume(5).unwrap_err();
        assert_eq!(allowance.written, 6);
    }
}
