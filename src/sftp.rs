use std::collections::{HashMap, HashSet};
use std::os::fd::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use russh::server::{Auth, Handler, Msg, Server as SshServer, Session};
use russh::{Channel, ChannelId, CryptoVec};
use serde::Deserialize;
use ssh_key::PrivateKey;
use tokio::sync::{Mutex, watch};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::config::{DaemonConfig, managed_server_volume_path};
use crate::denylist::Denylist;
use crate::quota::DiskQuota;
use crate::server_registry::{ManagedServerRecord, ServerRegistry};
use crate::volume_fs::{self, AttributeUpdates, Dir, EntryKind, EntryStat, OpenMode};

/// Largest SFTP packet accepted. OpenSSH caps messages at 256 KiB, so this
/// leaves generous room for other clients.
const MAX_SFTP_PACKET_LEN: usize = 4 * 1024 * 1024;
/// Partial packets buffered across all channels of one connection.
const MAX_BUFFERED_BYTES_PER_CONNECTION: usize = 8 * 1024 * 1024;
/// Open file and directory handles per SFTP connection.
const MAX_OPEN_HANDLES: usize = 256;
/// Session channels per SSH connection.
const MAX_CHANNELS_PER_CONNECTION: usize = 4;
/// Concurrent authenticated SFTP connections per server.
const MAX_SESSIONS_PER_SERVER: usize = 32;

static ACTIVE_SESSIONS: std::sync::LazyLock<std::sync::Mutex<HashMap<u64, usize>>> =
    std::sync::LazyLock::new(Default::default);

/// One of the limited concurrent SFTP sessions of a server, released on drop.
struct SessionSlot(u64);

impl SessionSlot {
    fn acquire(server_id: u64) -> Option<SessionSlot> {
        let mut sessions = ACTIVE_SESSIONS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let count = sessions.entry(server_id).or_default();

        if *count >= MAX_SESSIONS_PER_SERVER {
            return None;
        }

        *count += 1;
        Some(SessionSlot(server_id))
    }
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        let mut sessions = ACTIVE_SESSIONS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(count) = sessions.get_mut(&self.0) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                sessions.remove(&self.0);
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct SftpAuthResponse {
    server_id: u64,
    user_id: u64,
    permissions: Vec<String>,
}

/// Granular file permission keys sent by the panel. `*` grants everything;
/// unknown or legacy keys grant nothing.
/// Failed logins one IP may make within [`LOGIN_FAILURE_WINDOW`] before its
/// further attempts are refused here, without asking the panel.
const MAX_LOGIN_FAILURES: u32 = 10;
const LOGIN_FAILURE_WINDOW: Duration = Duration::from_secs(60);
/// Most IPs tracked at once; the table is cleared past this.
const MAX_TRACKED_LOGIN_IPS: usize = 10_000;

/// Recent failed logins per IP: how many, and when the window started.
static LOGIN_FAILURES: std::sync::LazyLock<
    std::sync::Mutex<HashMap<std::net::IpAddr, (u32, std::time::Instant)>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

fn login_failures()
-> std::sync::MutexGuard<'static, HashMap<std::net::IpAddr, (u32, std::time::Instant)>> {
    LOGIN_FAILURES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Whether `ip` has failed too many logins recently.
fn login_blocked(ip: std::net::IpAddr, now: std::time::Instant) -> bool {
    login_failures().get(&ip).is_some_and(|(count, since)| {
        *count >= MAX_LOGIN_FAILURES && now.saturating_duration_since(*since) < LOGIN_FAILURE_WINDOW
    })
}

fn record_login_failure(ip: std::net::IpAddr, now: std::time::Instant) {
    let mut failures = login_failures();

    if failures.len() >= MAX_TRACKED_LOGIN_IPS && !failures.contains_key(&ip) {
        failures
            .retain(|_, (_, since)| now.saturating_duration_since(*since) < LOGIN_FAILURE_WINDOW);
        if failures.len() >= MAX_TRACKED_LOGIN_IPS {
            failures.clear();
        }
    }

    let entry = failures.entry(ip).or_insert((0, now));
    if now.saturating_duration_since(entry.1) >= LOGIN_FAILURE_WINDOW {
        *entry = (0, now);
    }
    entry.0 = entry.0.saturating_add(1);
}

fn clear_login_failures(ip: std::net::IpAddr) {
    login_failures().remove(&ip);
}

const PERMISSION_READ: &str = "file.read";
const PERMISSION_CREATE: &str = "file.create";
const PERMISSION_UPDATE: &str = "file.update";
const PERMISSION_DELETE: &str = "file.delete";

#[derive(Clone, Debug, Default)]
struct SftpPermissions(Vec<String>);

impl SftpPermissions {
    fn allows(&self, key: &str) -> bool {
        self.0
            .iter()
            .any(|granted| granted == "*" || granted == key)
    }
}

struct SftpServerInstance {
    config: DaemonConfig,
    registry: ServerRegistry,
}

impl SshServer for SftpServerInstance {
    type Handler = SftpSession;

    fn new_client(&mut self, peer_addr: Option<std::net::SocketAddr>) -> Self::Handler {
        SftpSession {
            config: self.config.clone(),
            registry: Some(self.registry.clone()),
            denylist: Denylist::default(),
            quota: None,
            peer_ip: peer_addr.map(|address| address.ip().to_canonical()),
            server_id: None,
            user_id: None,
            permissions: SftpPermissions::default(),
            session_slot: None,
            open_channels: HashSet::new(),
            handles: Arc::new(Mutex::new(HashMap::new())),
            next_handle_id: Arc::new(Mutex::new(0u64)),
            channel_buffers: HashMap::new(),
            closed_channels: HashSet::new(),
            #[cfg(test)]
            test_volume_root: None,
        }
    }
}

struct SftpSession {
    config: DaemonConfig,
    /// Source of the authenticated server's settings (`None` in tests).
    registry: Option<ServerRegistry>,
    /// The server cargo's `file_denylist`.
    denylist: Denylist,
    /// The server's disk limit (`None` in tests).
    quota: Option<DiskQuota>,
    /// Address of the SSH client, sent to the panel for brute-force throttling.
    peer_ip: Option<std::net::IpAddr>,
    server_id: Option<u64>,
    /// The panel user who logged in, for the activity log.
    user_id: Option<u64>,
    permissions: SftpPermissions,
    session_slot: Option<SessionSlot>,
    open_channels: HashSet<ChannelId>,
    handles: Arc<Mutex<HashMap<String, SftpHandle>>>,
    next_handle_id: Arc<Mutex<u64>>,
    channel_buffers: HashMap<ChannelId, Vec<u8>>,
    closed_channels: HashSet<ChannelId>,
    #[cfg(test)]
    test_volume_root: Option<PathBuf>,
}

enum SftpHandle {
    File {
        file: tokio::fs::File,
        /// The path the client opened, for the activity log.
        path: String,
        /// Whether anything was written through this handle.
        written: bool,
    },
    Dir {
        dir: Dir,
        /// Volume-relative path, for denylist checks.
        relative: PathBuf,
        /// Entries not yet returned by READDIR; read on the first call.
        pending: Option<Vec<(std::ffi::OsString, EntryStat)>>,
    },
}

/// Directory entries returned per SSH_FXP_READDIR response.
const READDIR_BATCH: usize = 128;

/// Converts an SFTP path into a path relative to the volume root. `..`,
/// and anything else that is not a plain name, is refused outright; clients
/// canonicalise paths with SSH_FXP_REALPATH first.
fn sftp_relative_path(requested: &str) -> Option<PathBuf> {
    let mut relative = PathBuf::new();

    for component in Path::new(requested.trim_start_matches('/')).components() {
        match component {
            Component::Normal(name) => relative.push(name),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }

    Some(relative)
}

/// Lexically canonicalises a path for SSH_FXP_REALPATH, clamping `..` at
/// the volume root. Nothing on disk is consulted.
fn sftp_realpath(requested: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();

    for segment in requested.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            segment => segments.push(segment),
        }
    }

    format!("/{}", segments.join("/"))
}

impl SftpSession {
    /// Asks the panel about a login and, when it agrees, binds this
    /// connection to the server.
    async fn login(&mut self, user: &str, body: serde_json::Value) -> Auth {
        let reject = Auth::Reject {
            proceed_with_methods: None,
        };
        if let Some(ip) = self
            .peer_ip
            .filter(|ip| login_blocked(*ip, std::time::Instant::now()))
        {
            warn!(user = user, peer = %ip, "SFTP auth refused: too many failed logins");
            return reject;
        }

        let auth = match authenticate_sftp_request(&self.config, &body).await {
            Ok(auth) => auth,
            Err(error) => {
                if let Some(ip) = self.peer_ip {
                    record_login_failure(ip, std::time::Instant::now());
                }
                warn!(user = user, error = %error, "SFTP auth rejected");
                return reject;
            }
        };

        if let Some(ip) = self.peer_ip {
            clear_login_failures(ip);
        }
        // Release a slot held from an earlier login on this connection first.
        self.session_slot = None;
        self.server_id = None;
        self.user_id = None;
        let server = match self.load_server(auth.server_id).await {
            Ok(server) => server,
            Err(error) => {
                warn!(server_id = auth.server_id, error = %error, "SFTP session rejected");
                return reject;
            }
        };
        let Some(slot) = SessionSlot::acquire(auth.server_id) else {
            warn!(
                server_id = auth.server_id,
                "SFTP session rejected: too many concurrent sessions"
            );
            return reject;
        };
        info!(server_id = auth.server_id, "SFTP session authenticated");
        self.session_slot = Some(slot);
        self.server_id = Some(auth.server_id);
        self.user_id = Some(auth.user_id);
        self.apply_server_settings(server.as_ref());
        self.permissions = SftpPermissions(auth.permissions);
        Auth::Accept
    }

    fn record_activity(&self, event: &str, metadata: serde_json::Value) {
        if let Some(server_id) = self.server_id {
            let actor = crate::activity::Actor {
                user_id: self.user_id,
                ip: self.peer_ip,
            };
            crate::activity::record(server_id, actor, event, metadata);
        }
    }

    fn volume_path(&self) -> Result<PathBuf> {
        #[cfg(test)]
        if let Some(root) = &self.test_volume_root {
            return Ok(root.clone());
        }

        let server_id = self.server_id.context("not authenticated")?;
        managed_server_volume_path(server_id)
    }

    /// Loads the authenticated server from the registry; a server that is not
    /// managed by this daemon cannot be accessed.
    async fn load_server(&self, server_id: u64) -> Result<Option<ManagedServerRecord>> {
        let Some(registry) = self.registry.clone() else {
            return Ok(None);
        };

        tokio::task::spawn_blocking(move || registry.get_server(server_id))
            .await
            .context("server lookup was interrupted")??
            .context("the server is not managed by this daemon")
            .map(Some)
    }

    fn apply_server_settings(&mut self, server: Option<&ManagedServerRecord>) {
        self.denylist = server
            .map(|server| Denylist::new(&server.cargo.file_denylist))
            .unwrap_or_default();
        self.quota = server.and_then(|server| {
            let volume = managed_server_volume_path(server.id).ok()?;
            Some(DiskQuota::new(server.id, server.limits.disk_mib, &volume))
        });
    }

    /// Whether the cargo denylist protects `relative`.
    fn is_denied(&self, relative: &Path, is_dir: bool) -> bool {
        self.denylist.is_denied(&relative.to_string_lossy(), is_dir)
    }

    /// Refuses when the entry at `source` (or anything below it) is on the
    /// denylist, checked under its own path and, for renames, under `label`.
    fn ensure_tree_allowed(&self, source: &str, label: Option<&str>) -> std::io::Result<()> {
        let relative = sftp_relative_path(source).ok_or_else(permission_denied)?;
        let label = match label {
            Some(label) => sftp_relative_path(label).ok_or_else(permission_denied)?,
            None => relative.clone(),
        };
        let (parent, name) = self.volume_root()?.parent_of(&relative)?;

        for path in [&relative, &label] {
            if self
                .denylist
                .first_denied_in_tree(&parent, &name, &path.to_string_lossy())?
                .is_some()
            {
                return Err(denylist_denied());
            }
        }

        Ok(())
    }

    /// Refuses when the entry at `requested` itself is on the denylist.
    fn ensure_entry_allowed(&self, requested: &str, is_dir: Option<bool>) -> std::io::Result<()> {
        let relative = sftp_relative_path(requested).ok_or_else(permission_denied)?;
        let is_dir = match is_dir {
            Some(is_dir) => is_dir,
            None => self
                .stat_path(requested)
                .is_ok_and(|stat| stat.kind == EntryKind::Dir),
        };

        if self.is_denied(&relative, is_dir) {
            return Err(denylist_denied());
        }

        Ok(())
    }

    /// Refuses growing the volume by `bytes` beyond the disk limit.
    async fn ensure_room(&self, bytes: u64) -> std::io::Result<()> {
        match &self.quota {
            Some(quota) => quota.ensure_room_async(bytes).await,
            None => Ok(()),
        }
    }

    fn charge(&self, bytes: u64) {
        if let Some(quota) = &self.quota {
            quota.charge(bytes);
        }
    }

    fn volume_root(&self) -> std::io::Result<Dir> {
        let path = self.volume_path().map_err(std::io::Error::other)?;
        Dir::open(&path)
    }

    /// Opens the parent directory of `requested` (refusing symlinks on every
    /// component) and returns it with the final name.
    fn resolve_parent(&self, requested: &str) -> std::io::Result<(Dir, std::ffi::OsString)> {
        let relative = sftp_relative_path(requested).ok_or_else(permission_denied)?;
        self.volume_root()?.parent_of(&relative)
    }

    /// `lstat` of `requested`; symlinks are reported as links, never followed.
    fn stat_path(&self, requested: &str) -> std::io::Result<EntryStat> {
        let relative = sftp_relative_path(requested).ok_or_else(permission_denied)?;
        let root = self.volume_root()?;

        if relative.as_os_str().is_empty() {
            return volume_fs::fd_stat(&root);
        }

        let (parent, name) = root.parent_of(&relative)?;
        parent.stat(&name)
    }

    fn open_dir(&self, requested: &str) -> std::io::Result<Dir> {
        let relative = sftp_relative_path(requested).ok_or_else(permission_denied)?;
        self.volume_root()?.walk(&relative, false)
    }

    /// Opens a file for SSH_FXP_OPEN, enforcing the user's permissions:
    /// reading needs `file.read`; writing to (or truncating) an existing file
    /// needs `file.update`; creating a new file needs `file.create`.
    fn open_checked(&self, requested: &str, pflags: u32) -> std::io::Result<std::fs::File> {
        let read = pflags & 0x01 != 0;
        let writes = pflags & (0x02 | 0x04 | 0x08 | 0x10) != 0;
        let create = pflags & 0x08 != 0;
        let exclusive = pflags & 0x20 != 0;
        let denied = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);

        if read && !self.permissions.allows(PERMISSION_READ) {
            return Err(denied());
        }

        self.ensure_entry_allowed(requested, Some(false))?;

        let mode = OpenMode {
            read,
            write: pflags & 0x02 != 0,
            append: pflags & 0x04 != 0,
            truncate: pflags & 0x10 != 0,
            ..OpenMode::default()
        };
        let (parent, name) = self.resolve_parent(requested)?;

        if !writes {
            return parent.open_file(&name, mode);
        }

        if create && parent.try_stat(&name)?.is_none() {
            if !self.permissions.allows(PERMISSION_CREATE) {
                return Err(denied());
            }
            // O_EXCL: only a file this request creates is covered by `file.create`.
            match parent.open_file(
                &name,
                OpenMode {
                    create_new: true,
                    ..mode
                },
            ) {
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && !exclusive => {}
                result => return result,
            }
        } else if create && exclusive {
            return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
        }

        if !self.permissions.allows(PERMISSION_UPDATE) {
            return Err(denied());
        }
        parent.open_file(&name, mode)
    }

    /// Stores a handle, or returns `None` when the session already holds
    /// [`MAX_OPEN_HANDLES`] (the handle's descriptor is then closed).
    async fn alloc_handle(&self, handle: SftpHandle) -> Option<String> {
        let mut handles = self.handles.lock().await;
        if handles.len() >= MAX_OPEN_HANDLES {
            return None;
        }

        let mut id = self.next_handle_id.lock().await;
        let key = format!("h{}", *id);
        *id += 1;
        handles.insert(key.clone(), handle);
        Some(key)
    }

    fn stat_to_attrs(stat: &EntryStat) -> Vec<u8> {
        let flags: u32 = 0x01 | 0x02 | 0x04 | 0x08; // SIZE | UIDGID | PERMISSIONS | ACMODTIME
        let mut buf = Vec::with_capacity(32);
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(&stat.size.to_be_bytes());
        buf.extend_from_slice(&stat.uid.to_be_bytes());
        buf.extend_from_slice(&stat.gid.to_be_bytes());
        buf.extend_from_slice(&stat.mode.to_be_bytes());
        buf.extend_from_slice(&(stat.atime.max(0) as u32).to_be_bytes());
        buf.extend_from_slice(&(stat.mtime.max(0) as u32).to_be_bytes());
        buf
    }
}

fn denylist_denied() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "protected by the server's denylist",
    )
}

fn permission_denied() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "path must stay within the server volume",
    )
}

/// Asks the panel to authenticate an SFTP login. Any non-2xx response is a
/// failure; the panel's message is deliberately not interpreted.
#[cfg(test)]
async fn authenticate_sftp(
    config: &DaemonConfig,
    username: &str,
    password: &str,
    remote_ip: Option<std::net::IpAddr>,
) -> Result<SftpAuthResponse> {
    authenticate_sftp_request(config, &sftp_auth_body(username, password, remote_ip)).await
}

async fn authenticate_sftp_request(
    config: &DaemonConfig,
    body: &serde_json::Value,
) -> Result<SftpAuthResponse> {
    let panel_url = config.panel.url.trim_end_matches('/');
    let daemon_secret = config
        .panel
        .daemon_secret
        .as_deref()
        .context("missing daemon secret")?;

    let client = crate::http::client();
    let response = client
        .post(format!("{panel_url}/api/daemon/sftp/auth"))
        .bearer_auth(daemon_secret)
        .json(body)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .context("failed to reach panel for SFTP auth")?;

    if !response.status().is_success() {
        bail!("authentication failed");
    }

    response
        .json::<SftpAuthResponse>()
        .await
        .context("invalid auth response from panel")
}

fn sftp_auth_body(
    username: &str,
    password: &str,
    remote_ip: Option<std::net::IpAddr>,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "username": username,
        "password": password,
    });

    if let Some(ip) = remote_ip {
        body["remote_ip"] = serde_json::Value::String(ip.to_string());
    }

    body
}

/// The login check for a public key, in OpenSSH form (`ssh-ed25519 AAAA...`).
fn sftp_key_auth_body(
    username: &str,
    public_key: &str,
    remote_ip: Option<std::net::IpAddr>,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "username": username,
        "type": "public_key",
        "public_key": public_key,
    });

    if let Some(ip) = remote_ip {
        body["remote_ip"] = serde_json::Value::String(ip.to_string());
    }

    body
}

/// The SSH host key, kept next to the registry so clients see the same key
/// after a restart. A missing or unreadable key is replaced by a new one.
fn load_or_create_host_key(path: &Path) -> Result<PrivateKey> {
    if let Ok(existing) = std::fs::read_to_string(path) {
        match PrivateKey::from_openssh(existing.trim()) {
            Ok(key) => return Ok(key),
            Err(error) => {
                warn!(path = %path.display(), error = %error, "the SFTP host key is unreadable; creating a new one")
            }
        }
    }

    let key = PrivateKey::random(&mut rand::thread_rng(), ssh_key::Algorithm::Ed25519)
        .context("failed to generate SSH host key")?;
    let encoded = key
        .to_openssh(ssh_key::LineEnding::LF)
        .context("failed to encode the SSH host key")?;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let temporary = path.with_extension("tmp");
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let _ = std::fs::remove_file(&temporary);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .with_context(|| format!("failed to write {}", temporary.display()))?;
        file.write_all(encoded.as_bytes())?;
        file.sync_all()?;
    }
    std::fs::rename(&temporary, path)
        .with_context(|| format!("failed to save {}", path.display()))?;

    Ok(key)
}

// SFTP packet type constants
const SSH_FXP_INIT: u8 = 1;
const SSH_FXP_VERSION: u8 = 2;
const SSH_FXP_OPEN: u8 = 3;
const SSH_FXP_CLOSE: u8 = 4;
const SSH_FXP_READ: u8 = 5;
const SSH_FXP_WRITE: u8 = 6;
const SSH_FXP_LSTAT: u8 = 7;
const SSH_FXP_FSTAT: u8 = 8;
const SSH_FXP_SETSTAT: u8 = 9;
const SSH_FXP_FSETSTAT: u8 = 10;
const SSH_FXP_OPENDIR: u8 = 11;
const SSH_FXP_READDIR: u8 = 12;
const SSH_FXP_REMOVE: u8 = 13;
const SSH_FXP_MKDIR: u8 = 14;
const SSH_FXP_RMDIR: u8 = 15;
const SSH_FXP_READLINK: u8 = 19;
const SSH_FXP_REALPATH: u8 = 16;
const SSH_FXP_STAT: u8 = 17;
const SSH_FXP_RENAME: u8 = 18;
const SSH_FXP_STATUS: u8 = 101;
const SSH_FXP_HANDLE: u8 = 102;
const SSH_FXP_DATA: u8 = 103;
const SSH_FXP_NAME: u8 = 104;
const SSH_FXP_ATTRS: u8 = 105;

const SSH_FX_OK: u32 = 0;
const SSH_FX_EOF: u32 = 1;
const SSH_FX_NO_SUCH_FILE: u32 = 2;
const SSH_FX_PERMISSION_DENIED: u32 = 3;
const SSH_FX_FAILURE: u32 = 4;
const SSH_FX_OP_UNSUPPORTED: u32 = 8;

struct PacketReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> PacketReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let value = *self.bytes.get(self.offset)?;
        self.offset += 1;
        Some(value)
    }

    fn read_u32(&mut self) -> Option<u32> {
        let end = self.offset.checked_add(4)?;
        let slice = self.bytes.get(self.offset..end)?;
        self.offset = end;
        Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_u64(&mut self) -> Option<u64> {
        let end = self.offset.checked_add(8)?;
        let slice = self.bytes.get(self.offset..end)?;
        self.offset = end;
        Some(u64::from_be_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    fn read_bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.read_u32()? as usize;
        let end = self.offset.checked_add(len)?;
        let slice = self.bytes.get(self.offset..end)?;
        self.offset = end;
        Some(slice)
    }

    fn read_str(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.read_bytes()?).ok()
    }

    fn read_attrs(&mut self) -> Option<AttributeUpdates> {
        let flags = self.read_u32()?;
        let mut attrs = AttributeUpdates::default();

        if flags & 0x01 != 0 {
            attrs.size = Some(self.read_u64()?);
        }
        if flags & 0x02 != 0 {
            let _uid = self.read_u32()?;
            let _gid = self.read_u32()?;
        }
        if flags & 0x04 != 0 {
            attrs.permissions = Some(self.read_u32()?);
        }
        if flags & 0x08 != 0 {
            attrs.atime = Some(self.read_u32()?);
            attrs.mtime = Some(self.read_u32()?);
        }
        if flags & 0x8000_0000 != 0 {
            let ext_count = self.read_u32()?;
            if ext_count > 64 {
                return None;
            }
            for _ in 0..ext_count {
                let _ext_type = self.read_bytes()?;
                let _ext_data = self.read_bytes()?;
            }
        }

        Some(attrs)
    }
}

fn map_io_status(id: u32, error: &std::io::Error) -> Vec<u8> {
    match error.kind() {
        std::io::ErrorKind::NotFound => status_packet(id, SSH_FX_NO_SUCH_FILE, "No such file"),
        std::io::ErrorKind::PermissionDenied => {
            status_packet(id, SSH_FX_PERMISSION_DENIED, "Permission denied")
        }
        _ if error.raw_os_error() == Some(libc::ELOOP) => status_packet(
            id,
            SSH_FX_PERMISSION_DENIED,
            "Symbolic links are not followed",
        ),
        _ => status_packet(id, SSH_FX_FAILURE, "Operation failed"),
    }
}

/// SFTPv3 has no "quota exceeded" code; report a failure with a clear message.
fn quota_status(id: u32, error: &std::io::Error) -> Vec<u8> {
    if error.kind() == std::io::ErrorKind::StorageFull {
        status_packet(id, SSH_FX_FAILURE, crate::quota::QUOTA_EXCEEDED_MESSAGE)
    } else {
        map_io_status(id, error)
    }
}

fn attrs_packet(id: u32, stat: &EntryStat) -> Vec<u8> {
    let mut payload = Vec::new();
    write_u32(&mut payload, id);
    payload.extend_from_slice(&SftpSession::stat_to_attrs(stat));
    sftp_packet(SSH_FXP_ATTRS, &payload)
}

fn ok_or_status(id: u32, result: std::io::Result<()>) -> Vec<u8> {
    match result {
        Ok(()) => status_packet(id, SSH_FX_OK, "OK"),
        Err(error) => map_io_status(id, &error),
    }
}

fn drain_sftp_frames(buf: &mut Vec<u8>) -> Result<Vec<Vec<u8>>> {
    let mut frames = Vec::new();

    while buf.len() >= 4 {
        let pkt_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if pkt_len == 0 {
            buf.drain(..4);
            continue;
        }
        if pkt_len > MAX_SFTP_PACKET_LEN {
            buf.clear();
            bail!("SFTP packet length {pkt_len} exceeds maximum");
        }
        let Some(total_len) = 4usize.checked_add(pkt_len) else {
            buf.clear();
            bail!("SFTP packet length overflow");
        };
        if buf.len() < total_len {
            break;
        }

        let frame = buf[4..total_len].to_vec();
        buf.drain(..total_len);
        frames.push(frame);
    }

    Ok(frames)
}

fn buffered_bytes<K>(buffers: &HashMap<K, Vec<u8>>) -> usize {
    buffers.values().map(Vec::len).sum()
}

fn write_u32(buf: &mut Vec<u8>, val: u32) {
    buf.extend_from_slice(&val.to_be_bytes());
}

fn write_string(buf: &mut Vec<u8>, s: &[u8]) {
    write_u32(buf, s.len() as u32);
    buf.extend_from_slice(s);
}

fn sftp_packet(packet_type: u8, payload: &[u8]) -> Vec<u8> {
    let len = (payload.len() + 1) as u32;
    let mut buf = Vec::with_capacity(4 + 1 + payload.len());
    write_u32(&mut buf, len);
    buf.push(packet_type);
    buf.extend_from_slice(payload);
    buf
}

fn status_packet(id: u32, code: u32, msg: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    write_u32(&mut payload, id);
    write_u32(&mut payload, code);
    write_string(&mut payload, msg.as_bytes());
    write_string(&mut payload, b"en");
    sftp_packet(SSH_FXP_STATUS, &payload)
}

fn handle_packet(id: u32, handle: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    write_u32(&mut payload, id);
    write_string(&mut payload, handle.as_bytes());
    sftp_packet(SSH_FXP_HANDLE, &payload)
}

impl SftpSession {
    async fn handle_sftp_packet(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        let mut reader = PacketReader::new(frame);
        let pkt_type = reader.read_u8()?;

        if pkt_type == SSH_FXP_INIT {
            let mut payload = Vec::new();
            write_u32(&mut payload, 3);
            return Some(sftp_packet(SSH_FXP_VERSION, &payload));
        }

        let id = reader.read_u32()?;

        macro_rules! malformed {
            () => {
                return Some(status_packet(id, SSH_FX_FAILURE, "Malformed request"))
            };
        }

        macro_rules! require {
            ($($key:expr),+) => {
                if !($(self.permissions.allows($key))&&+) {
                    return Some(status_packet(id, SSH_FX_PERMISSION_DENIED, "Permission denied"));
                }
            };
        }

        match pkt_type {
            SSH_FXP_STAT | SSH_FXP_LSTAT | SSH_FXP_FSTAT | SSH_FXP_OPENDIR | SSH_FXP_READDIR
            | SSH_FXP_READLINK => require!(PERMISSION_READ),
            SSH_FXP_SETSTAT | SSH_FXP_FSETSTAT => require!(PERMISSION_UPDATE),
            SSH_FXP_MKDIR => require!(PERMISSION_CREATE),
            SSH_FXP_REMOVE | SSH_FXP_RMDIR => require!(PERMISSION_DELETE),
            // Renaming always produces a new name (it never replaces).
            SSH_FXP_RENAME => require!(PERMISSION_UPDATE, PERMISSION_CREATE),
            _ => {}
        }

        let response = match pkt_type {
            SSH_FXP_REALPATH => {
                let resolved = sftp_realpath(reader.read_str().unwrap_or("/"));

                let mut payload = Vec::new();
                write_u32(&mut payload, id);
                write_u32(&mut payload, 1); // count
                write_string(&mut payload, resolved.as_bytes());
                write_string(&mut payload, resolved.as_bytes()); // longname
                payload.extend_from_slice(&0u32.to_be_bytes());
                sftp_packet(SSH_FXP_NAME, &payload)
            }
            SSH_FXP_STAT | SSH_FXP_LSTAT => {
                let Some(path_str) = reader.read_str() else {
                    malformed!()
                };

                match self.stat_path(path_str) {
                    Ok(stat) => attrs_packet(id, &stat),
                    Err(error) => map_io_status(id, &error),
                }
            }
            SSH_FXP_SETSTAT => {
                let (Some(path_str), Some(attrs)) = (reader.read_str(), reader.read_attrs()) else {
                    malformed!()
                };
                let Some(relative) = sftp_relative_path(path_str) else {
                    return Some(map_io_status(id, &permission_denied()));
                };
                if let Err(error) = self.ensure_entry_allowed(path_str, None) {
                    return Some(map_io_status(id, &error));
                }
                let growth = attrs.size.map_or(0, |size| {
                    size.saturating_sub(self.stat_path(path_str).map_or(0, |stat| stat.size))
                });
                if let Err(error) = self.ensure_room(growth).await {
                    return Some(quota_status(id, &error));
                }

                match self.volume_path() {
                    Ok(volume) => {
                        ok_or_status(id, volume_fs::set_attributes(&volume, &relative, attrs))
                    }
                    Err(_) => status_packet(id, SSH_FX_FAILURE, "Not authenticated"),
                }
            }
            SSH_FXP_FSETSTAT => {
                let (Some(handle_key), Some(attrs)) =
                    (reader.read_str().map(str::to_string), reader.read_attrs())
                else {
                    malformed!()
                };

                let mut handles = self.handles.lock().await;
                match handles.get_mut(&handle_key) {
                    Some(SftpHandle::File { file, .. }) => {
                        use tokio::io::AsyncWriteExt;
                        let _ = file.flush().await;
                        let growth = attrs.size.map_or(0, |size| {
                            size.saturating_sub(
                                volume_fs::fd_stat(file).map_or(0, |stat| stat.size),
                            )
                        });
                        if let Err(error) = self.ensure_room(growth).await {
                            return Some(quota_status(id, &error));
                        }
                        let result = volume_fs::apply_fd_attributes(file.as_raw_fd(), attrs);
                        if result.is_ok() {
                            self.charge(growth);
                        }
                        ok_or_status(id, result)
                    }
                    Some(SftpHandle::Dir { dir, relative, .. }) => {
                        if self.denylist.is_denied(&relative.to_string_lossy(), true) {
                            return Some(map_io_status(id, &denylist_denied()));
                        }
                        ok_or_status(id, volume_fs::apply_fd_attributes(dir.as_raw_fd(), attrs))
                    }
                    None => status_packet(id, SSH_FX_FAILURE, "Invalid handle"),
                }
            }
            SSH_FXP_OPENDIR => {
                let Some(path_str) = reader.read_str() else {
                    malformed!()
                };

                match self.open_dir(path_str) {
                    Ok(dir) => {
                        let relative = sftp_relative_path(path_str).unwrap_or_default();
                        match self
                            .alloc_handle(SftpHandle::Dir {
                                dir,
                                relative,
                                pending: None,
                            })
                            .await
                        {
                            Some(handle) => handle_packet(id, &handle),
                            None => status_packet(id, SSH_FX_FAILURE, "Too many open handles"),
                        }
                    }
                    Err(error) => map_io_status(id, &error),
                }
            }
            SSH_FXP_READDIR => {
                let Some(handle_key) = reader.read_str().map(str::to_string) else {
                    malformed!()
                };

                let mut handles = self.handles.lock().await;
                let Some(SftpHandle::Dir { dir, pending, .. }) = handles.get_mut(&handle_key)
                else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "Invalid handle"));
                };

                if pending.is_none() {
                    match dir.entries() {
                        Ok(mut entries) => {
                            entries.reverse();
                            *pending = Some(entries);
                        }
                        Err(error) => return Some(map_io_status(id, &error)),
                    }
                }

                let entries = pending.as_mut().expect("entries were just read");
                if entries.is_empty() {
                    status_packet(id, SSH_FX_EOF, "End of directory")
                } else {
                    let batch = entries
                        .split_off(entries.len().saturating_sub(READDIR_BATCH))
                        .into_iter()
                        .rev()
                        .collect::<Vec<_>>();

                    let mut payload = Vec::new();
                    write_u32(&mut payload, id);
                    write_u32(&mut payload, batch.len() as u32);

                    for (name, stat) in batch {
                        let name = name.to_string_lossy();
                        write_string(&mut payload, name.as_bytes());
                        write_string(&mut payload, name.as_bytes());
                        payload.extend_from_slice(&SftpSession::stat_to_attrs(&stat));
                    }

                    sftp_packet(SSH_FXP_NAME, &payload)
                }
            }
            SSH_FXP_OPEN => {
                let (Some(path_str), Some(pflags)) = (reader.read_str(), reader.read_u32()) else {
                    malformed!()
                };

                let opened = self.open_checked(path_str, pflags);

                match opened {
                    Ok(file) => {
                        let file = tokio::fs::File::from_std(file);
                        let path = sftp_realpath(path_str);
                        match self
                            .alloc_handle(SftpHandle::File {
                                file,
                                path,
                                written: false,
                            })
                            .await
                        {
                            Some(handle) => handle_packet(id, &handle),
                            None => status_packet(id, SSH_FX_FAILURE, "Too many open handles"),
                        }
                    }
                    Err(error) => map_io_status(id, &error),
                }
            }
            SSH_FXP_READ => {
                let (Some(handle_key), Some(offset), Some(len)) = (
                    reader.read_str().map(str::to_string),
                    reader.read_u64(),
                    reader.read_u32(),
                ) else {
                    malformed!()
                };

                let mut handles = self.handles.lock().await;
                if let Some(SftpHandle::File { file, .. }) = handles.get_mut(&handle_key) {
                    use tokio::io::{AsyncReadExt, AsyncSeekExt};
                    if file.seek(std::io::SeekFrom::Start(offset)).await.is_err() {
                        return Some(status_packet(id, SSH_FX_FAILURE, "Read failed"));
                    }
                    let mut buf = vec![0u8; (len as usize).min(32768)];
                    match file.read(&mut buf).await {
                        Ok(0) => status_packet(id, SSH_FX_EOF, "End of file"),
                        Ok(n) => {
                            let mut payload = Vec::new();
                            write_u32(&mut payload, id);
                            write_string(&mut payload, &buf[..n]);
                            sftp_packet(SSH_FXP_DATA, &payload)
                        }
                        Err(_) => status_packet(id, SSH_FX_FAILURE, "Read failed"),
                    }
                } else {
                    status_packet(id, SSH_FX_FAILURE, "Invalid handle")
                }
            }
            SSH_FXP_WRITE => {
                let (Some(handle_key), Some(offset), Some(write_data)) = (
                    reader.read_str().map(str::to_string),
                    reader.read_u64(),
                    reader.read_bytes(),
                ) else {
                    malformed!()
                };

                let mut handles = self.handles.lock().await;
                if let Some(SftpHandle::File { file, written, .. }) = handles.get_mut(&handle_key) {
                    use tokio::io::{AsyncSeekExt, AsyncWriteExt};
                    // Only growth of the file counts against the disk limit.
                    let _ = file.flush().await;
                    let current_size = volume_fs::fd_stat(file).map_or(0, |stat| stat.size);
                    let growth = offset
                        .saturating_add(write_data.len() as u64)
                        .saturating_sub(current_size);
                    if let Err(error) = self.ensure_room(growth).await {
                        return Some(quota_status(id, &error));
                    }
                    if file.seek(std::io::SeekFrom::Start(offset)).await.is_err() {
                        return Some(status_packet(id, SSH_FX_FAILURE, "Write failed"));
                    }
                    match file.write_all(write_data).await {
                        Ok(()) => {
                            self.charge(growth);
                            *written = true;
                            status_packet(id, SSH_FX_OK, "OK")
                        }
                        Err(_) => status_packet(id, SSH_FX_FAILURE, "Write failed"),
                    }
                } else {
                    status_packet(id, SSH_FX_FAILURE, "Invalid handle")
                }
            }
            SSH_FXP_CLOSE => {
                let Some(handle_key) = reader.read_str().map(str::to_string) else {
                    malformed!()
                };
                match self.handles.lock().await.remove(&handle_key) {
                    Some(SftpHandle::File {
                        mut file,
                        path,
                        written,
                    }) => {
                        use tokio::io::AsyncWriteExt;
                        let _ = file.flush().await;
                        if written {
                            self.record_activity(
                                "server:sftp.write",
                                serde_json::json!({ "files": [path] }),
                            );
                        }
                        status_packet(id, SSH_FX_OK, "OK")
                    }
                    Some(SftpHandle::Dir { .. }) => status_packet(id, SSH_FX_OK, "OK"),
                    None => status_packet(id, SSH_FX_FAILURE, "Invalid handle"),
                }
            }
            SSH_FXP_FSTAT => {
                let Some(handle_key) = reader.read_str().map(str::to_string) else {
                    malformed!()
                };

                let handles = self.handles.lock().await;
                let stat = match handles.get(&handle_key) {
                    Some(SftpHandle::File { file, .. }) => Some(volume_fs::fd_stat(file)),
                    Some(SftpHandle::Dir { dir, .. }) => Some(volume_fs::fd_stat(dir)),
                    None => None,
                };

                match stat {
                    Some(Ok(stat)) => attrs_packet(id, &stat),
                    Some(Err(error)) => map_io_status(id, &error),
                    None => status_packet(id, SSH_FX_FAILURE, "Invalid handle"),
                }
            }
            SSH_FXP_REMOVE => {
                let Some(path_str) = reader.read_str() else {
                    malformed!()
                };

                let result = self.ensure_tree_allowed(path_str, None).and_then(|()| {
                    let (parent, name) = self.resolve_parent(path_str)?;
                    if parent.stat(&name)?.kind == EntryKind::Dir {
                        return Err(std::io::Error::other("is a directory"));
                    }
                    parent.remove_file(&name)
                });
                if result.is_ok() {
                    self.record_activity(
                        "server:sftp.delete",
                        serde_json::json!({ "files": [sftp_realpath(path_str)] }),
                    );
                }
                ok_or_status(id, result)
            }
            SSH_FXP_MKDIR => {
                let Some(path_str) = reader.read_str() else {
                    malformed!()
                };

                let result = self
                    .ensure_entry_allowed(path_str, Some(true))
                    .and_then(|()| self.resolve_parent(path_str))
                    .and_then(|(parent, name)| parent.create_dir(&name, 0o755));
                if result.is_ok() {
                    self.record_activity(
                        "server:sftp.create-directory",
                        serde_json::json!({ "files": [sftp_realpath(path_str)] }),
                    );
                }
                ok_or_status(id, result)
            }
            SSH_FXP_RMDIR => {
                let Some(path_str) = reader.read_str() else {
                    malformed!()
                };

                let result = self
                    .ensure_tree_allowed(path_str, None)
                    .and_then(|()| self.resolve_parent(path_str))
                    .and_then(|(parent, name)| parent.remove_dir(&name));
                if result.is_ok() {
                    self.record_activity(
                        "server:sftp.delete",
                        serde_json::json!({ "files": [sftp_realpath(path_str)] }),
                    );
                }
                ok_or_status(id, result)
            }
            SSH_FXP_RENAME => {
                let (Some(old_str), Some(new_str)) = (reader.read_str(), reader.read_str()) else {
                    malformed!()
                };

                let result = self
                    .ensure_tree_allowed(old_str, Some(new_str))
                    .and_then(|()| self.resolve_parent(old_str))
                    .and_then(|(from, from_name)| {
                        let (to, to_name) = self.resolve_parent(new_str)?;
                        from.rename(&from_name, &to, &to_name, false)
                    });
                if result.is_ok() {
                    self.record_activity(
                        "server:sftp.rename",
                        serde_json::json!({ "files": [{ "from": sftp_realpath(old_str), "to": sftp_realpath(new_str) }] }),
                    );
                }
                ok_or_status(id, result)
            }
            _ => status_packet(id, SSH_FX_OP_UNSUPPORTED, "Operation not supported"),
        };

        Some(response)
    }
}

#[async_trait]
impl Handler for SftpSession {
    type Error = anyhow::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> std::result::Result<Auth, Self::Error> {
        let body = sftp_auth_body(user, password, self.peer_ip);
        Ok(self.login(user, body).await)
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &ssh_key::PublicKey,
    ) -> std::result::Result<Auth, Self::Error> {
        let Ok(encoded) = public_key.to_openssh() else {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
            });
        };
        let body = sftp_key_auth_body(user, &encoded, self.peer_ip);
        Ok(self.login(user, body).await)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        _session: &mut Session,
    ) -> std::result::Result<bool, Self::Error> {
        if self.server_id.is_none() || self.open_channels.len() >= MAX_CHANNELS_PER_CONNECTION {
            return Ok(false);
        }

        self.open_channels.insert(channel.id());
        Ok(true)
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if name == "sftp" && self.open_channels.contains(&channel_id) {
            self.closed_channels.remove(&channel_id);
            self.channel_buffers.entry(channel_id).or_default();
            session.channel_success(channel_id)?;
        } else {
            session.channel_failure(channel_id)?;
        }
        Ok(())
    }

    /// The client has nothing more to send, which is how `sftp` and `scp` end a session. Reply
    /// the way OpenSSH's `sftp-server` does when it exits (exit status, EOF, close); otherwise the
    /// client waits for the channel to close and never returns.
    async fn channel_eof(
        &mut self,
        channel_id: ChannelId,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if self.open_channels.contains(&channel_id) {
            self.closed_channels.insert(channel_id);
            self.channel_buffers.remove(&channel_id);
            session.exit_status_request(channel_id, 0)?;
            session.eof(channel_id)?;
            session.close(channel_id)?;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel_id: ChannelId,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.open_channels.remove(&channel_id);
        self.closed_channels.remove(&channel_id);
        self.channel_buffers.remove(&channel_id);
        Ok(())
    }

    async fn data(
        &mut self,
        channel_id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if self.server_id.is_none()
            || self.closed_channels.contains(&channel_id)
            || !self.channel_buffers.contains_key(&channel_id)
        {
            return Ok(());
        }

        let frames = {
            let buffered = buffered_bytes(&self.channel_buffers);
            let buf = self.channel_buffers.entry(channel_id).or_default();
            let result = if buffered.saturating_add(data.len()) > MAX_BUFFERED_BYTES_PER_CONNECTION
            {
                Err(anyhow::anyhow!("too much partial SFTP data buffered"))
            } else {
                buf.extend_from_slice(data);
                drain_sftp_frames(buf)
            };
            match result {
                Ok(frames) => frames,
                Err(error) => {
                    warn!(error = %error, "Invalid SFTP framing on channel");
                    self.closed_channels.insert(channel_id);
                    self.channel_buffers.remove(&channel_id);
                    return Ok(());
                }
            }
        };

        for frame in frames {
            if self.closed_channels.contains(&channel_id) {
                break;
            }
            if let Some(response) = self.handle_sftp_packet(&frame).await {
                if !self.closed_channels.contains(&channel_id) {
                    session.data(channel_id, CryptoVec::from_slice(&response))?;
                }
            }
        }

        Ok(())
    }
}

pub struct SftpService {
    config_rx: watch::Receiver<DaemonConfig>,
    registry: ServerRegistry,
    cancellation: CancellationToken,
}

impl SftpService {
    pub fn new(
        config_rx: watch::Receiver<DaemonConfig>,
        registry: ServerRegistry,
        cancellation: CancellationToken,
    ) -> Self {
        Self {
            config_rx,
            registry,
            cancellation,
        }
    }

    pub async fn run(self) -> Result<()> {
        let config = self.config_rx.borrow().clone();
        let node = match config.node.as_ref() {
            Some(node) => node,
            None => {
                info!("SFTP server waiting for node configuration");
                // Wait until cancelled — the heartbeat service will configure the node
                self.cancellation.cancelled().await;
                return Ok(());
            }
        };

        let sftp_port = node.sftp_port;
        let listen_addr = format!("0.0.0.0:{sftp_port}");

        let key_pair =
            load_or_create_host_key(&crate::config::project_root()?.join("sftp_host_key"))?;

        let ssh_config = russh::server::Config {
            auth_rejection_time: Duration::from_secs(1),
            auth_rejection_time_initial: Some(Duration::from_secs(0)),
            keys: vec![key_pair],
            ..Default::default()
        };

        let mut server = SftpServerInstance {
            config: config.clone(),
            registry: self.registry.clone(),
        };

        info!(address = %listen_addr, "SFTP server starting");

        let cancellation = self.cancellation.clone();

        tokio::select! {
            result = server.run_on_address(Arc::new(ssh_config), &listen_addr) => {
                if let Err(error) = result {
                    if !cancellation.is_cancelled() {
                        warn!(error = %error, "SFTP server stopped unexpectedly");
                    }
                }
            }
            _ = cancellation.cancelled() => {
                info!("SFTP server stopping");
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn repeated_failed_logins_block_an_ip_for_the_window() {
        let ip: std::net::IpAddr = "192.0.2.77".parse().unwrap();
        let other: std::net::IpAddr = "192.0.2.78".parse().unwrap();
        let start = std::time::Instant::now();

        for _ in 0..super::MAX_LOGIN_FAILURES - 1 {
            super::record_login_failure(ip, start);
        }
        assert!(!super::login_blocked(ip, start));
        super::record_login_failure(ip, start);
        assert!(super::login_blocked(ip, start));
        assert!(!super::login_blocked(other, start));

        // The block lapses with the window, and a success clears it.
        assert!(!super::login_blocked(
            ip,
            start + super::LOGIN_FAILURE_WINDOW
        ));
        super::clear_login_failures(ip);
        assert!(!super::login_blocked(ip, start));
    }

    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::routing::post;
    use axum::{Json, Router};
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    use tokio::net::TcpListener;

    use super::*;

    mod ssh_tests;

    fn test_session(root: &Path) -> SftpSession {
        SftpSession {
            config: DaemonConfig::load().unwrap(),
            registry: None,
            denylist: Denylist::default(),
            quota: None,
            peer_ip: None,
            server_id: Some(104),
            user_id: None,
            permissions: SftpPermissions(vec!["*".to_string()]),
            session_slot: None,
            open_channels: HashSet::new(),
            handles: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            next_handle_id: Arc::new(tokio::sync::Mutex::new(0)),
            channel_buffers: HashMap::new(),
            closed_channels: HashSet::new(),
            test_volume_root: Some(root.to_path_buf()),
        }
    }

    /// Sends one request and returns the response type and, for status
    /// responses, the status code (or the handle for HANDLE responses).
    async fn request(
        session: &mut SftpSession,
        packet_type: u8,
        build: impl FnOnce(&mut Vec<u8>),
    ) -> (u8, Option<u32>, Option<String>) {
        let mut payload = Vec::new();
        write_u32(&mut payload, 7);
        build(&mut payload);
        let frame = sftp_packet(packet_type, &payload);
        let response = session.handle_sftp_packet(&frame[4..]).await.unwrap();
        let mut reader = PacketReader::new(&response[5..]);
        assert_eq!(reader.read_u32(), Some(7));
        match response[4] {
            SSH_FXP_STATUS => (SSH_FXP_STATUS, reader.read_u32(), None),
            SSH_FXP_HANDLE => (
                SSH_FXP_HANDLE,
                None,
                Some(reader.read_str().unwrap().to_string()),
            ),
            other => (other, None, None),
        }
    }

    async fn path_request(session: &mut SftpSession, packet_type: u8, path: &str) -> Option<u32> {
        request(session, packet_type, |payload| {
            write_string(payload, path.as_bytes())
        })
        .await
        .1
    }

    async fn open_request(session: &mut SftpSession, path: &str, pflags: u32) -> Option<String> {
        request(session, SSH_FXP_OPEN, |payload| {
            write_string(payload, path.as_bytes());
            write_u32(payload, pflags);
            write_u32(payload, 0);
        })
        .await
        .2
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sftp_changes_are_recorded_for_the_activity_log() {
        let dir = tempfile::tempdir().unwrap();
        let mut session = test_session(dir.path());
        session.server_id = Some(990_104);
        session.user_id = Some(12);
        session.peer_ip = Some("203.0.113.4".parse().unwrap());

        let handle = open_request(&mut session, "/notes.txt", 0x02 | 0x08 | 0x10)
            .await
            .expect("handle");
        let unwritten = open_request(&mut session, "/read-only.txt", 0x02 | 0x08)
            .await
            .expect("handle");
        request(&mut session, SSH_FXP_WRITE, |payload| {
            write_string(payload, handle.as_bytes());
            payload.extend_from_slice(&0u64.to_be_bytes());
            write_string(payload, b"hello");
        })
        .await;
        for key in [&handle, &unwritten] {
            request(&mut session, SSH_FXP_CLOSE, |payload| {
                write_string(payload, key.as_bytes())
            })
            .await;
        }
        assert_eq!(
            path_request(&mut session, SSH_FXP_MKDIR, "/plugins").await,
            Some(SSH_FX_OK)
        );
        request(&mut session, SSH_FXP_RENAME, |payload| {
            write_string(payload, b"/notes.txt");
            write_string(payload, b"/plugins/notes.txt");
        })
        .await;
        assert_eq!(
            path_request(&mut session, SSH_FXP_REMOVE, "/plugins/notes.txt").await,
            Some(SSH_FX_OK)
        );
        assert_eq!(
            path_request(&mut session, SSH_FXP_REMOVE, "/missing.txt").await,
            Some(SSH_FX_NO_SUCH_FILE)
        );

        let events = crate::activity::queued_for(990_104);
        let summary: Vec<(&str, serde_json::Value)> = events
            .iter()
            .map(|event| (event.event.as_str(), event.metadata["files"].clone()))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("server:sftp.write", serde_json::json!(["/notes.txt"])),
                (
                    "server:sftp.create-directory",
                    serde_json::json!(["/plugins"])
                ),
                (
                    "server:sftp.rename",
                    serde_json::json!([{ "from": "/notes.txt", "to": "/plugins/notes.txt" }])
                ),
                (
                    "server:sftp.delete",
                    serde_json::json!(["/plugins/notes.txt"])
                ),
            ]
        );
        assert!(
            events.iter().all(
                |event| event.user_id == Some(12) && event.ip.as_deref() == Some("203.0.113.4")
            )
        );
    }

    #[test]
    fn public_key_logins_send_the_key_in_openssh_form() {
        let body = sftp_key_auth_body(
            "a@b.c.4",
            "ssh-ed25519 AAAA",
            Some("198.51.100.1".parse().unwrap()),
        );
        assert_eq!(
            body,
            serde_json::json!({
                "username": "a@b.c.4",
                "type": "public_key",
                "public_key": "ssh-ed25519 AAAA",
                "remote_ip": "198.51.100.1",
            })
        );
    }

    #[test]
    fn the_host_key_survives_restarts_and_is_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data/sftp_host_key");
        let first = load_or_create_host_key(&path).expect("created");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let second = load_or_create_host_key(&path).expect("loaded");
        assert_eq!(first.public_key(), second.public_key());

        fs::write(&path, "not a key").unwrap();
        let replaced = load_or_create_host_key(&path).expect("replaced");
        assert_ne!(replaced.public_key(), first.public_key());
        assert_eq!(
            load_or_create_host_key(&path).unwrap().public_key(),
            replaced.public_key()
        );
    }

    type Captured = Arc<Mutex<Option<(String, serde_json::Value)>>>;

    async fn spawn_auth_panel(status: axum::http::StatusCode) -> (String, Captured) {
        let captured: Captured = Arc::new(Mutex::new(None));
        let app = Router::new()
            .route(
                "/api/daemon/sftp/auth",
                post(
                    move |State(state): State<Captured>,
                          headers: HeaderMap,
                          Json(body): Json<serde_json::Value>| async move {
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        *state.lock().unwrap() = Some((auth, body));
                        if status.is_success() {
                            (
                                status,
                                Json(serde_json::json!({
                                    "server_id": 104,
                                    "user_id": 180,
                                    "permissions": ["file.sftp"]
                                })),
                            )
                        } else {
                            (
                                status,
                                Json(serde_json::json!({"message": "Invalid credentials."})),
                            )
                        }
                    },
                ),
            )
            .with_state(Arc::clone(&captured));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        (format!("http://{addr}"), captured)
    }

    fn auth_config(url: String) -> DaemonConfig {
        let mut config = DaemonConfig::load().unwrap();
        config.panel.url = url;
        config.panel.daemon_secret = Some("expected-daemon-secret".to_string());
        config.panel.daemon_callback_token = Some("wrong-callback-token".to_string());
        config
    }

    #[tokio::test]
    async fn authenticate_sftp_uses_daemon_secret_bearer_token_and_sends_remote_ip() {
        let (url, captured) = spawn_auth_panel(axum::http::StatusCode::OK).await;
        let config = auth_config(url);
        let peer: std::net::IpAddr = "203.0.113.9".parse().unwrap();

        let auth = authenticate_sftp(&config, "player@example.com.104", "pw", Some(peer))
            .await
            .unwrap();

        assert_eq!(auth.server_id, 104);
        assert_eq!(auth.user_id, 180);
        let (header, body) = captured.lock().unwrap().clone().unwrap();
        assert_eq!(header, "Bearer expected-daemon-secret");
        assert_eq!(
            body,
            serde_json::json!({
                "username": "player@example.com.104",
                "password": "pw",
                "remote_ip": "203.0.113.9",
            })
        );

        // IPv4-mapped IPv6 peers are reported as plain IPv4, without a port.
        let mapped: std::net::SocketAddr = "[::ffff:198.51.100.7]:50022".parse().unwrap();
        assert_eq!(mapped.ip().to_canonical().to_string(), "198.51.100.7");
        assert!(sftp_auth_body("u", "p", None).get("remote_ip").is_none());
    }

    #[tokio::test]
    async fn authenticate_sftp_treats_any_non_success_status_as_failure() {
        for status in [
            axum::http::StatusCode::FORBIDDEN,
            axum::http::StatusCode::UNAUTHORIZED,
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            let (url, _) = spawn_auth_panel(status).await;
            let config = auth_config(url);
            assert!(authenticate_sftp(&config, "u", "p", None).await.is_err());
        }
    }

    #[test]
    fn drain_sftp_frames_reassembles_split_and_coalesced_packets() {
        let first_payload = vec![SSH_FXP_WRITE, 0, 0, 0, 1];
        let mut big_payload = vec![SSH_FXP_WRITE, 0, 0, 0, 2];
        big_payload.extend(vec![0xAB; 40_000]);

        let mut wire = Vec::new();
        write_string(&mut wire, &first_payload);
        write_string(&mut wire, &big_payload);

        let mut buf = Vec::new();
        // Feed first packet + first half of second packet in one chunk
        buf.extend_from_slice(&wire[..10_000]);
        let frames1 = drain_sftp_frames(&mut buf).unwrap();
        assert_eq!(frames1.len(), 1);
        assert_eq!(frames1[0], first_payload);
        assert!(!buf.is_empty());

        // Feed remaining bytes split across two more chunks
        buf.extend_from_slice(&wire[10_000..25_000]);
        assert!(drain_sftp_frames(&mut buf).unwrap().is_empty());

        buf.extend_from_slice(&wire[25_000..]);
        let frames2 = drain_sftp_frames(&mut buf).unwrap();
        assert_eq!(frames2.len(), 1);
        assert_eq!(frames2[0], big_payload);
        assert!(buf.is_empty());
    }

    #[tokio::test]
    async fn handle_sftp_packet_uploads_large_split_write_without_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let mut session = test_session(dir.path());

        // 1. SSH_FXP_OPEN (WRITE | CREAT | TRUNC)
        let mut open_payload = Vec::new();
        write_u32(&mut open_payload, 1);
        write_string(&mut open_payload, b"/upload.bin");
        write_u32(&mut open_payload, 0x02 | 0x08 | 0x10);
        let open_frame = sftp_packet(SSH_FXP_OPEN, &open_payload);
        let open_resp = session.handle_sftp_packet(&open_frame[4..]).await.unwrap();
        assert_eq!(open_resp[4], SSH_FXP_HANDLE);
        let mut reader = PacketReader::new(&open_resp[5..]);
        assert_eq!(reader.read_u32(), Some(1));
        let handle = reader.read_str().unwrap().to_string();

        // 2. Two 40 KB SSH_FXP_WRITE packets split across 16 KB SSH chunks
        let chunk_a = vec![0x41u8; 40_000];
        let chunk_b = vec![0x42u8; 40_000];
        let mut wire = Vec::new();
        for (req_id, offset, data) in [(2u32, 0u64, &chunk_a), (3u32, 40_000u64, &chunk_b)] {
            let mut write_payload = Vec::new();
            write_u32(&mut write_payload, req_id);
            write_string(&mut write_payload, handle.as_bytes());
            write_payload.extend_from_slice(&offset.to_be_bytes());
            write_string(&mut write_payload, data);
            wire.extend_from_slice(&sftp_packet(SSH_FXP_WRITE, &write_payload));
        }

        // 3. SSH_FXP_CLOSE coalesced right behind the writes
        let mut close_payload = Vec::new();
        write_u32(&mut close_payload, 4);
        write_string(&mut close_payload, handle.as_bytes());
        wire.extend_from_slice(&sftp_packet(SSH_FXP_CLOSE, &close_payload));

        let mut recv_buf = Vec::new();
        let mut status_count = 0usize;
        for ssh_chunk in wire.chunks(16_384) {
            recv_buf.extend_from_slice(ssh_chunk);
            for frame in drain_sftp_frames(&mut recv_buf).unwrap() {
                let resp = session.handle_sftp_packet(&frame).await.unwrap();
                assert_eq!(resp[4], SSH_FXP_STATUS);
                let mut r = PacketReader::new(&resp[5..]);
                let _id = r.read_u32().unwrap();
                assert_eq!(r.read_u32(), Some(SSH_FX_OK));
                status_count += 1;
            }
        }

        assert_eq!(status_count, 3);
        let written = fs::read(dir.path().join("upload.bin")).unwrap();
        assert_eq!(written.len(), 80_000);
        assert!(written[..40_000].iter().all(|&b| b == 0x41));
        assert!(written[40_000..].iter().all(|&b| b == 0x42));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn handle_sftp_packet_supports_setstat_and_fsetstat() {
        let dir = tempfile::tempdir().unwrap();
        let mut session = test_session(dir.path());

        // 1. Open and write file
        let mut open_payload = Vec::new();
        write_u32(&mut open_payload, 1);
        write_string(&mut open_payload, b"/opencode.exe");
        write_u32(&mut open_payload, 0x02 | 0x08 | 0x10);
        let open_frame = sftp_packet(SSH_FXP_OPEN, &open_payload);
        let open_resp = session.handle_sftp_packet(&open_frame[4..]).await.unwrap();
        let mut reader = PacketReader::new(&open_resp[5..]);
        assert_eq!(reader.read_u32(), Some(1));
        let handle = reader.read_str().unwrap().to_string();

        // 2. SSH_FXP_FSETSTAT while open (permissions + atime/mtime)
        let mut fsetstat_payload = Vec::new();
        write_u32(&mut fsetstat_payload, 2);
        write_string(&mut fsetstat_payload, handle.as_bytes());
        write_u32(&mut fsetstat_payload, 0x04 | 0x08);
        write_u32(&mut fsetstat_payload, 0o640);
        write_u32(&mut fsetstat_payload, 1_700_000_010);
        write_u32(&mut fsetstat_payload, 1_700_000_020);
        let fsetstat_frame = sftp_packet(SSH_FXP_FSETSTAT, &fsetstat_payload);
        let fsetstat_resp = session
            .handle_sftp_packet(&fsetstat_frame[4..])
            .await
            .unwrap();
        assert_eq!(fsetstat_resp[4], SSH_FXP_STATUS);
        let mut r = PacketReader::new(&fsetstat_resp[5..]);
        assert_eq!(r.read_u32(), Some(2));
        assert_eq!(r.read_u32(), Some(SSH_FX_OK));

        // 3. Close handle
        let mut close_payload = Vec::new();
        write_u32(&mut close_payload, 3);
        write_string(&mut close_payload, handle.as_bytes());
        let close_frame = sftp_packet(SSH_FXP_CLOSE, &close_payload);
        let _ = session.handle_sftp_packet(&close_frame[4..]).await.unwrap();

        let meta_after_fsetstat = fs::metadata(dir.path().join("opencode.exe")).unwrap();
        assert_eq!(meta_after_fsetstat.permissions().mode() & 0o777, 0o640);
        assert_eq!(meta_after_fsetstat.mtime(), 1_700_000_020);

        // 4. SSH_FXP_SETSTAT by path (like WinSCP after CLOSE)
        let mut setstat_payload = Vec::new();
        write_u32(&mut setstat_payload, 4);
        write_string(&mut setstat_payload, b"/opencode.exe");
        write_u32(&mut setstat_payload, 0x04 | 0x08);
        write_u32(&mut setstat_payload, 0o755);
        write_u32(&mut setstat_payload, 1_700_000_100);
        write_u32(&mut setstat_payload, 1_700_000_200);
        let setstat_frame = sftp_packet(SSH_FXP_SETSTAT, &setstat_payload);
        let setstat_resp = session
            .handle_sftp_packet(&setstat_frame[4..])
            .await
            .unwrap();
        assert_eq!(setstat_resp[4], SSH_FXP_STATUS);
        let mut r = PacketReader::new(&setstat_resp[5..]);
        assert_eq!(r.read_u32(), Some(4));
        assert_eq!(r.read_u32(), Some(SSH_FX_OK));

        let meta_after_setstat = fs::metadata(dir.path().join("opencode.exe")).unwrap();
        assert_eq!(meta_after_setstat.permissions().mode() & 0o777, 0o755);
        assert_eq!(meta_after_setstat.mtime(), 1_700_000_200);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn handle_sftp_packet_setstat_refuses_symlinks_and_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("secret.txt");
        fs::write(&target, b"secret").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, dir.path().join("link.txt")).unwrap();

        let mut session = test_session(dir.path());

        for (req_id, path) in [
            (10u32, b"/link.txt".as_slice()),
            (11u32, b"/../secret.txt".as_slice()),
        ] {
            let mut payload = Vec::new();
            write_u32(&mut payload, req_id);
            write_string(&mut payload, path);
            write_u32(&mut payload, 0x04);
            write_u32(&mut payload, 0o777);
            let frame = sftp_packet(SSH_FXP_SETSTAT, &payload);
            let resp = session.handle_sftp_packet(&frame[4..]).await.unwrap();
            assert_eq!(resp[4], SSH_FXP_STATUS);
            let mut r = PacketReader::new(&resp[5..]);
            assert_eq!(r.read_u32(), Some(req_id));
            assert_ne!(r.read_u32(), Some(SSH_FX_OK));
        }

        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[tokio::test]
    async fn sftp_paths_cannot_escape_the_volume() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        let outside = temp.path().join("outside");
        fs::create_dir_all(volume.join("real")).unwrap();
        fs::create_dir_all(outside.join("victim_dir")).unwrap();
        fs::write(outside.join("victim.txt"), "secret").unwrap();
        symlink(&outside, volume.join("link")).unwrap();
        symlink(outside.join("victim.txt"), volume.join("file_link")).unwrap();
        symlink("../outside", volume.join("relative")).unwrap();
        let mut session = test_session(&volume);

        // `..` with a missing parent used to pass a lexical starts_with check.
        for prefix in [
            "/missing/../../outside",
            "/../outside",
            "/link",
            "/relative",
        ] {
            let victim = format!("{prefix}/victim.txt");
            let victim_dir = format!("{prefix}/victim_dir");
            assert_ne!(
                path_request(&mut session, SSH_FXP_REMOVE, &victim).await,
                Some(SSH_FX_OK)
            );
            assert_ne!(
                path_request(&mut session, SSH_FXP_RMDIR, &victim_dir).await,
                Some(SSH_FX_OK)
            );
            assert_ne!(
                path_request(&mut session, SSH_FXP_MKDIR, &format!("{prefix}/made")).await,
                Some(SSH_FX_OK)
            );
            assert!(open_request(&mut session, &victim, 0x01).await.is_none());
            assert!(
                open_request(&mut session, &format!("{prefix}/new"), 0x02 | 0x08)
                    .await
                    .is_none()
            );
            assert_eq!(
                request(&mut session, SSH_FXP_OPENDIR, |p| write_string(
                    p,
                    prefix.as_bytes()
                ))
                .await
                .0,
                SSH_FXP_STATUS
            );
            let (_, status, _) = request(&mut session, SSH_FXP_RENAME, |p| {
                write_string(p, victim.as_bytes());
                write_string(p, b"/stolen.txt");
            })
            .await;
            assert_ne!(status, Some(SSH_FX_OK));
            let (_, status, _) = request(&mut session, SSH_FXP_RENAME, |p| {
                write_string(p, b"/real");
                write_string(p, format!("{prefix}/moved").as_bytes());
            })
            .await;
            assert_ne!(status, Some(SSH_FX_OK));
        }

        // Symlinked files are neither opened nor stat-followed.
        assert!(
            open_request(&mut session, "/file_link", 0x01)
                .await
                .is_none()
        );
        assert!(
            open_request(&mut session, "/file_link", 0x02 | 0x10)
                .await
                .is_none()
        );
        assert_eq!(
            path_request(&mut session, SSH_FXP_REMOVE, "/file_link").await,
            Some(SSH_FX_OK)
        );

        assert_eq!(
            fs::read_to_string(outside.join("victim.txt")).unwrap(),
            "secret"
        );
        assert!(outside.join("victim_dir").is_dir());
        assert!(!outside.join("made").exists());
        assert!(!outside.join("new").exists());
        assert!(!outside.join("moved").exists());
        assert!(volume.join("real").is_dir());
        assert!(!volume.join("stolen.txt").exists());
    }

    #[tokio::test]
    async fn sftp_directory_operations_work_inside_the_volume() {
        let temp = tempfile::tempdir().unwrap();
        let mut session = test_session(temp.path());

        assert_eq!(
            path_request(&mut session, SSH_FXP_MKDIR, "/a").await,
            Some(SSH_FX_OK)
        );
        for index in 0..300 {
            fs::write(temp.path().join(format!("a/{index}")), "").unwrap();
        }
        let handle = request(&mut session, SSH_FXP_OPENDIR, |p| write_string(p, b"/a"))
            .await
            .2
            .unwrap();
        let mut batches = 0;
        loop {
            let (kind, status, _) = request(&mut session, SSH_FXP_READDIR, |p| {
                write_string(p, handle.as_bytes())
            })
            .await;
            if kind == SSH_FXP_STATUS {
                assert_eq!(status, Some(SSH_FX_EOF));
                break;
            }
            batches += 1;
        }
        assert_eq!(batches, 3);

        let (_, status, _) = request(&mut session, SSH_FXP_RENAME, |p| {
            write_string(p, b"/a/0");
            write_string(p, b"/a/1");
        })
        .await;
        assert_ne!(status, Some(SSH_FX_OK), "rename must not replace");
        assert_ne!(
            path_request(&mut session, SSH_FXP_RMDIR, "/a").await,
            Some(SSH_FX_OK)
        );
        assert_eq!(sftp_realpath("/a/../../b/./c"), "/b/c");
    }

    fn session_with(root: &Path, permissions: &[&str]) -> SftpSession {
        let mut session = test_session(root);
        session.permissions =
            SftpPermissions(permissions.iter().map(|key| key.to_string()).collect());
        session
    }

    async fn rename_request(session: &mut SftpSession, from: &str, to: &str) -> Option<u32> {
        request(session, SSH_FXP_RENAME, |p| {
            write_string(p, from.as_bytes());
            write_string(p, to.as_bytes());
        })
        .await
        .1
    }

    async fn setstat_request(session: &mut SftpSession, path: &str) -> Option<u32> {
        request(session, SSH_FXP_SETSTAT, |p| {
            write_string(p, path.as_bytes());
            write_u32(p, 0x04);
            write_u32(p, 0o600);
        })
        .await
        .1
    }

    #[tokio::test]
    async fn sftp_enforces_granular_file_permissions() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::create_dir(root.join("dir")).unwrap();
        fs::write(root.join("existing.txt"), "keep").unwrap();
        let denied = Some(SSH_FX_PERMISSION_DENIED);
        const WRITE: u32 = 0x02;
        const CREATE_TRUNC: u32 = 0x02 | 0x08 | 0x10;

        // No permissions (or only legacy/unknown keys): nothing works.
        let mut none = session_with(root, &["file.sftp", "files.manage", "control.console"]);
        assert_eq!(
            path_request(&mut none, SSH_FXP_STAT, "/existing.txt").await,
            denied
        );
        assert_eq!(
            request(&mut none, SSH_FXP_OPENDIR, |p| write_string(p, b"/"))
                .await
                .1,
            denied
        );
        assert!(
            open_request(&mut none, "/existing.txt", 0x01)
                .await
                .is_none()
        );
        assert!(
            open_request(&mut none, "/existing.txt", CREATE_TRUNC)
                .await
                .is_none()
        );
        assert!(
            open_request(&mut none, "/new.txt", CREATE_TRUNC)
                .await
                .is_none()
        );
        assert_eq!(path_request(&mut none, SSH_FXP_MKDIR, "/d2").await, denied);
        assert_eq!(
            path_request(&mut none, SSH_FXP_REMOVE, "/existing.txt").await,
            denied
        );
        assert_eq!(path_request(&mut none, SSH_FXP_RMDIR, "/dir").await, denied);
        assert_eq!(
            rename_request(&mut none, "/existing.txt", "/x").await,
            denied
        );
        assert_eq!(setstat_request(&mut none, "/existing.txt").await, denied);

        // Read only.
        let mut reader = session_with(root, &["file.read"]);
        assert_eq!(
            request(&mut reader, SSH_FXP_STAT, |p| write_string(
                p,
                b"/existing.txt"
            ))
            .await
            .0,
            SSH_FXP_ATTRS
        );
        assert!(
            open_request(&mut reader, "/existing.txt", 0x01)
                .await
                .is_some()
        );
        assert!(
            open_request(&mut reader, "/existing.txt", 0x01 | WRITE)
                .await
                .is_none()
        );

        // Create without update: new files only, never existing ones.
        let mut creator = session_with(root, &["file.create"]);
        assert!(
            open_request(&mut creator, "/new.txt", CREATE_TRUNC)
                .await
                .is_some()
        );
        assert!(
            open_request(&mut creator, "/existing.txt", CREATE_TRUNC)
                .await
                .is_none()
        );
        assert!(
            open_request(&mut creator, "/existing.txt", WRITE)
                .await
                .is_none()
        );
        assert_eq!(
            path_request(&mut creator, SSH_FXP_MKDIR, "/made").await,
            Some(SSH_FX_OK)
        );
        assert_eq!(setstat_request(&mut creator, "/new.txt").await, denied);
        assert_eq!(
            rename_request(&mut creator, "/new.txt", "/renamed").await,
            denied
        );
        assert_eq!(
            fs::read_to_string(root.join("existing.txt")).unwrap(),
            "keep"
        );

        // Update without create: existing files only; renames need both.
        let mut updater = session_with(root, &["file.update"]);
        assert!(
            open_request(&mut updater, "/existing.txt", WRITE)
                .await
                .is_some()
        );
        assert!(
            open_request(&mut updater, "/brand-new.txt", CREATE_TRUNC)
                .await
                .is_none()
        );
        assert!(!root.join("brand-new.txt").exists());
        assert_eq!(
            setstat_request(&mut updater, "/existing.txt").await,
            Some(SSH_FX_OK)
        );
        assert_eq!(
            rename_request(&mut updater, "/new.txt", "/renamed").await,
            denied
        );
        assert_eq!(
            path_request(&mut updater, SSH_FXP_REMOVE, "/new.txt").await,
            denied
        );

        let mut mover = session_with(root, &["file.update", "file.create"]);
        assert_eq!(
            rename_request(&mut mover, "/new.txt", "/renamed").await,
            Some(SSH_FX_OK)
        );

        // Delete.
        let mut deleter = session_with(root, &["file.delete"]);
        assert_eq!(
            path_request(&mut deleter, SSH_FXP_REMOVE, "/renamed").await,
            Some(SSH_FX_OK)
        );
        assert_eq!(
            path_request(&mut deleter, SSH_FXP_RMDIR, "/made").await,
            Some(SSH_FX_OK)
        );

        // Wildcard grants everything.
        let mut owner = session_with(root, &["*"]);
        assert!(
            open_request(&mut owner, "/existing.txt", CREATE_TRUNC)
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn sftp_caps_open_handles_per_session() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("f"), "x").unwrap();
        let mut session = test_session(temp.path());

        for _ in 0..MAX_OPEN_HANDLES {
            assert!(open_request(&mut session, "/f", 0x01).await.is_some());
        }
        assert!(open_request(&mut session, "/f", 0x01).await.is_none());
        let (_, status, _) =
            request(&mut session, SSH_FXP_OPENDIR, |p| write_string(p, b"/")).await;
        assert_eq!(status, Some(SSH_FX_FAILURE));

        let close = request(&mut session, SSH_FXP_CLOSE, |p| write_string(p, b"h0")).await;
        assert_eq!(close.1, Some(SSH_FX_OK));
        assert!(open_request(&mut session, "/f", 0x01).await.is_some());
    }

    #[test]
    fn sftp_caps_concurrent_sessions_per_server() {
        let server_id = 9_900_001;
        let slots = (0..MAX_SESSIONS_PER_SERVER)
            .map(|_| SessionSlot::acquire(server_id).expect("slot"))
            .collect::<Vec<_>>();

        assert!(SessionSlot::acquire(server_id).is_none());
        assert!(
            SessionSlot::acquire(server_id + 1).is_some(),
            "other servers are unaffected"
        );

        drop(slots);
        assert!(SessionSlot::acquire(server_id).is_some());
    }

    #[test]
    fn sftp_partial_packet_budget_covers_all_channels() {
        // The shared budget, not the per-channel limit, bounds a connection.
        const _: () = assert!(MAX_SFTP_PACKET_LEN <= MAX_BUFFERED_BYTES_PER_CONNECTION);
        const _: () = assert!(
            MAX_CHANNELS_PER_CONNECTION * MAX_SFTP_PACKET_LEN > MAX_BUFFERED_BYTES_PER_CONNECTION
        );

        let mut buffers = HashMap::new();
        buffers.insert(1u32, vec![0u8; 10]);
        buffers.insert(2u32, vec![0u8; 5]);
        assert_eq!(buffered_bytes(&buffers), 15);

        let mut oversized = Vec::new();
        write_u32(&mut oversized, (MAX_SFTP_PACKET_LEN + 1) as u32);
        assert!(drain_sftp_frames(&mut oversized).is_err());
    }

    #[tokio::test]
    async fn sftp_enforces_the_cargo_denylist() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::create_dir(root.join("config")).unwrap();
        fs::write(root.join("server.properties"), "secret").unwrap();
        fs::write(root.join("config/server.properties"), "nested").unwrap();
        fs::write(root.join("notes.txt"), "notes").unwrap();
        let mut session = test_session(root);
        session.denylist = Denylist::new(&["server.properties".to_string(), "*.jar".to_string()]);
        let denied = Some(SSH_FX_PERMISSION_DENIED);

        assert!(
            open_request(&mut session, "/server.properties", 0x01)
                .await
                .is_none()
        );
        assert!(
            open_request(&mut session, "/server.properties", 0x02 | 0x10)
                .await
                .is_none()
        );
        assert!(
            open_request(&mut session, "/config/server.properties", 0x01)
                .await
                .is_none()
        );
        assert!(
            open_request(&mut session, "/new.jar", 0x02 | 0x08)
                .await
                .is_none()
        );
        assert_eq!(
            path_request(&mut session, SSH_FXP_REMOVE, "/server.properties").await,
            denied
        );
        assert_eq!(
            path_request(&mut session, SSH_FXP_MKDIR, "/x.jar").await,
            denied
        );
        assert_eq!(
            rename_request(&mut session, "/server.properties", "/free").await,
            denied
        );
        assert_eq!(
            rename_request(&mut session, "/notes.txt", "/notes.jar").await,
            denied
        );
        assert_eq!(
            rename_request(&mut session, "/config", "/moved").await,
            denied
        );
        assert_eq!(
            setstat_request(&mut session, "/server.properties").await,
            denied
        );

        // Unrelated files remain accessible; listing is not affected.
        assert!(
            open_request(&mut session, "/notes.txt", 0x01)
                .await
                .is_some()
        );
        assert_eq!(
            request(&mut session, SSH_FXP_STAT, |p| write_string(
                p,
                b"/server.properties"
            ))
            .await
            .0,
            SSH_FXP_ATTRS
        );
        assert_eq!(
            fs::read_to_string(root.join("server.properties")).unwrap(),
            "secret"
        );
        assert!(root.join("config").is_dir());
        assert!(!root.join("new.jar").exists());
    }

    #[tokio::test]
    async fn sftp_writes_respect_the_disk_limit() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("used.bin"), vec![0u8; 1024 * 1024 - 100]).unwrap();
        let mut session = test_session(temp.path());
        let quota = DiskQuota::new(9_700_002, 1, temp.path());
        quota.invalidate();
        session.quota = Some(quota);

        let handle = open_request(&mut session, "/new.bin", 0x02 | 0x08 | 0x10)
            .await
            .unwrap();
        let write = |offset: u64, len: usize| {
            let handle = handle.clone();
            move |p: &mut Vec<u8>| {
                write_string(p, handle.as_bytes());
                p.extend_from_slice(&offset.to_be_bytes());
                write_string(p, &vec![1u8; len]);
            }
        };

        assert_eq!(
            request(&mut session, SSH_FXP_WRITE, write(0, 60)).await.1,
            Some(SSH_FX_OK)
        );
        // Rewriting existing bytes does not grow the file.
        assert_eq!(
            request(&mut session, SSH_FXP_WRITE, write(0, 60)).await.1,
            Some(SSH_FX_OK)
        );
        assert_eq!(
            request(&mut session, SSH_FXP_WRITE, write(60, 60)).await.1,
            Some(SSH_FX_FAILURE)
        );
        assert_eq!(fs::metadata(temp.path().join("new.bin")).unwrap().len(), 60);
    }
}
