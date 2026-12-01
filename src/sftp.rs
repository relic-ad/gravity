use std::collections::{HashMap, HashSet};
use std::fs;
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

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
use crate::volume_fs::{self, AttributeUpdates, OpenMode};

const MAX_SFTP_PACKET_LEN: usize = 16 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct SftpAuthResponse {
    server_id: u64,
    #[allow(dead_code)]
    user_id: u64,
    #[allow(dead_code)]
    permissions: Vec<String>,
}

struct SftpServerInstance {
    config: DaemonConfig,
}

impl SshServer for SftpServerInstance {
    type Handler = SftpSession;

    fn new_client(&mut self, _peer_addr: Option<std::net::SocketAddr>) -> Self::Handler {
        SftpSession {
            config: self.config.clone(),
            server_id: None,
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
    server_id: Option<u64>,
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
        path: PathBuf,
    },
    Dir {
        path: PathBuf,
        read: bool,
    },
}

impl SftpSession {
    fn volume_path(&self) -> Result<PathBuf> {
        #[cfg(test)]
        if let Some(root) = &self.test_volume_root {
            return Ok(root.clone());
        }

        let server_id = self.server_id.context("not authenticated")?;
        managed_server_volume_path(server_id)
    }

    fn resolve_path(&self, requested: &str) -> Result<PathBuf> {
        let volume = self.volume_path()?;
        let cleaned = requested.trim_start_matches('/');

        if cleaned.is_empty() || cleaned == "." {
            return Ok(volume);
        }

        let joined = volume.join(cleaned);
        let canonical = if joined.exists() {
            fs::canonicalize(&joined)?
        } else {
            let parent = joined.parent().context("invalid path")?;
            let canonical_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
            canonical_parent.join(joined.file_name().context("invalid filename")?)
        };

        if !canonical.starts_with(&volume) {
            bail!("path escapes server volume");
        }

        Ok(canonical)
    }

    fn relative_path(&self, abs_path: &PathBuf) -> String {
        if let Ok(volume) = self.volume_path() {
            if let Ok(rel) = abs_path.strip_prefix(&volume) {
                let s = rel.to_string_lossy().replace('\\', "/");
                return format!("/{s}");
            }
        }
        "/".to_string()
    }

    async fn alloc_handle(&self, handle: SftpHandle) -> String {
        let mut id = self.next_handle_id.lock().await;
        let key = format!("h{}", *id);
        *id += 1;
        self.handles.lock().await.insert(key.clone(), handle);
        key
    }

    #[cfg(unix)]
    fn metadata_to_attrs(metadata: &fs::Metadata) -> Vec<u8> {
        let flags: u32 = 0x01 | 0x02 | 0x04 | 0x08; // SIZE | UIDGID | PERMISSIONS | ACMODTIME
        let size = metadata.len();
        let uid = metadata.uid();
        let gid = metadata.gid();
        let perms = metadata.permissions().mode();
        let atime = metadata
            .accessed()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let mtime = metadata
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);

        let mut buf = Vec::with_capacity(28);
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(&size.to_be_bytes());
        buf.extend_from_slice(&uid.to_be_bytes());
        buf.extend_from_slice(&gid.to_be_bytes());
        buf.extend_from_slice(&perms.to_be_bytes());
        buf.extend_from_slice(&atime.to_be_bytes());
        buf.extend_from_slice(&mtime.to_be_bytes());
        buf
    }

    #[cfg(not(unix))]
    fn metadata_to_attrs(metadata: &fs::Metadata) -> Vec<u8> {
        let flags: u32 = 0x01 | 0x02 | 0x04 | 0x08; // SIZE | UIDGID | PERMISSIONS | ACMODTIME
        let size = metadata.len();
        let uid: u32 = 0;
        let gid: u32 = 0;
        let perms: u32 = if metadata.is_dir() { 0o755 } else if metadata.permissions().readonly() { 0o444 } else { 0o644 };
        let atime = metadata
            .accessed()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let mtime = metadata
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);

        let mut buf = Vec::with_capacity(28);
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(&size.to_be_bytes());
        buf.extend_from_slice(&uid.to_be_bytes());
        buf.extend_from_slice(&gid.to_be_bytes());
        buf.extend_from_slice(&perms.to_be_bytes());
        buf.extend_from_slice(&atime.to_be_bytes());
        buf.extend_from_slice(&mtime.to_be_bytes());
        buf
    }
}

async fn authenticate_sftp(
    config: &DaemonConfig,
    username: &str,
    password: &str,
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
        .json(&serde_json::json!({
            "username": username,
            "password": password,
        }))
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
        _ => status_packet(id, SSH_FX_FAILURE, "Failed to update attributes"),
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

        let response = match pkt_type {
            SSH_FXP_REALPATH => {
                let path_str = reader.read_str().unwrap_or("/");
                let resolved = self
                    .resolve_path(path_str)
                    .map(|p| self.relative_path(&p))
                    .unwrap_or_else(|_| "/".to_string());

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
                    return Some(status_packet(id, SSH_FX_FAILURE, "Malformed request"));
                };

                match self.resolve_path(path_str).and_then(|p| Ok(fs::metadata(&p)?)) {
                    Ok(metadata) => {
                        let mut payload = Vec::new();
                        write_u32(&mut payload, id);
                        payload.extend_from_slice(&SftpSession::metadata_to_attrs(&metadata));
                        sftp_packet(SSH_FXP_ATTRS, &payload)
                    }
                    Err(_) => status_packet(id, SSH_FX_NO_SUCH_FILE, "No such file"),
                }
            }
            SSH_FXP_SETSTAT => {
                let (Some(path_str), Some(attrs)) = (reader.read_str(), reader.read_attrs()) else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "Malformed request"));
                };

                let cleaned = path_str.trim_start_matches('/');
                match self.volume_path() {
                    Ok(volume) => {
                        #[cfg(unix)]
                        {
                            match volume_fs::set_attributes(&volume, Path::new(cleaned), attrs) {
                                Ok(()) => status_packet(id, SSH_FX_OK, "OK"),
                                Err(err) => map_io_status(id, &err),
                            }
                        }
                        #[cfg(not(unix))]
                        {
                            let _ = (volume, cleaned, attrs);
                            status_packet(id, SSH_FX_OK, "OK")
                        }
                    }
                    Err(_) => status_packet(id, SSH_FX_FAILURE, "Not authenticated"),
                }
            }
            SSH_FXP_FSETSTAT => {
                let (Some(handle_key), Some(attrs)) =
                    (reader.read_str().map(str::to_string), reader.read_attrs())
                else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "Malformed request"));
                };

                let mut handles = self.handles.lock().await;
                match handles.get_mut(&handle_key) {
                    Some(SftpHandle::File { file, .. }) => {
                        use tokio::io::AsyncWriteExt;
                        let _ = file.flush().await;
                        #[cfg(unix)]
                        {
                            match volume_fs::apply_fd_attributes(file.as_raw_fd(), attrs) {
                                Ok(()) => status_packet(id, SSH_FX_OK, "OK"),
                                Err(err) => map_io_status(id, &err),
                            }
                        }
                        #[cfg(not(unix))]
                        {
                            let _ = (file, attrs);
                            status_packet(id, SSH_FX_OK, "OK")
                        }
                    }
                    Some(SftpHandle::Dir { path, .. }) => {
                        let path = path.clone();
                        drop(handles);
                        match self.volume_path() {
                            Ok(volume) => {
                                let canonical_volume =
                                    fs::canonicalize(&volume).unwrap_or_else(|_| volume.clone());
                                let Ok(relative) = path
                                    .strip_prefix(&canonical_volume)
                                    .or_else(|_| path.strip_prefix(&volume))
                                else {
                                    return Some(status_packet(
                                        id,
                                        SSH_FX_FAILURE,
                                        "Invalid handle",
                                    ));
                                };
                                #[cfg(unix)]
                                {
                                    match volume_fs::set_attributes(&volume, relative, attrs) {
                                        Ok(()) => status_packet(id, SSH_FX_OK, "OK"),
                                        Err(err) => map_io_status(id, &err),
                                    }
                                }
                                #[cfg(not(unix))]
                                {
                                    let _ = (relative, attrs);
                                    status_packet(id, SSH_FX_OK, "OK")
                                }
                            }
                            Err(_) => status_packet(id, SSH_FX_FAILURE, "Not authenticated"),
                        }
                    }
                    None => status_packet(id, SSH_FX_FAILURE, "Invalid handle"),
                }
            }
            SSH_FXP_OPENDIR => {
                let Some(path_str) = reader.read_str() else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "Malformed request"));
                };

                match self.resolve_path(path_str) {
                    Ok(path) if path.is_dir() => {
                        let h = self
                            .alloc_handle(SftpHandle::Dir {
                                path,
                                read: false,
                            })
                            .await;
                        handle_packet(id, &h)
                    }
                    _ => status_packet(id, SSH_FX_NO_SUCH_FILE, "Not a directory"),
                }
            }
            SSH_FXP_READDIR => {
                let Some(handle_key) = reader.read_str().map(str::to_string) else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "Malformed request"));
                };

                let mut handles = self.handles.lock().await;
                if let Some(SftpHandle::Dir { path, read }) = handles.get_mut(&handle_key) {
                    if *read {
                        status_packet(id, SSH_FX_EOF, "End of directory")
                    } else {
                        *read = true;
                        let entries: Vec<_> = fs::read_dir(&*path)
                            .into_iter()
                            .flatten()
                            .filter_map(|e| e.ok())
                            .collect();

                        let mut payload = Vec::new();
                        write_u32(&mut payload, id);
                        write_u32(&mut payload, entries.len() as u32);

                        for entry in entries {
                            let name = entry.file_name().to_string_lossy().to_string();
                            let meta = entry.metadata().ok();
                            write_string(&mut payload, name.as_bytes());
                            write_string(&mut payload, name.as_bytes());
                            if let Some(m) = &meta {
                                payload.extend_from_slice(&SftpSession::metadata_to_attrs(m));
                            } else {
                                payload.extend_from_slice(&0u32.to_be_bytes());
                            }
                        }

                        sftp_packet(SSH_FXP_NAME, &payload)
                    }
                } else {
                    status_packet(id, SSH_FX_FAILURE, "Invalid handle")
                }
            }
            SSH_FXP_OPEN => {
                let (Some(path_str), Some(pflags)) = (reader.read_str(), reader.read_u32()) else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "Malformed request"));
                };

                match self.resolve_path(path_str) {
                    Ok(path) => {
                        let mode = OpenMode {
                            read: pflags & 0x01 != 0,
                            write: pflags & 0x02 != 0,
                            append: pflags & 0x04 != 0,
                            create: pflags & 0x08 != 0,
                            truncate: pflags & 0x10 != 0,
                            create_parents: false,
                        };
                        let opened = self.volume_path().and_then(|volume| {
                            let canonical_volume = fs::canonicalize(&volume).unwrap_or_else(|_| volume.clone());
                            let relative = path
                                .strip_prefix(&canonical_volume)
                                .or_else(|_| path.strip_prefix(&volume))?;

                            Ok(volume_fs::open(&volume, relative, mode)?)
                        });

                        match opened.map(tokio::fs::File::from_std) {
                            Ok(file) => {
                                let h = self
                                    .alloc_handle(SftpHandle::File { file, path })
                                    .await;
                                handle_packet(id, &h)
                            }
                            Err(_) => status_packet(id, SSH_FX_FAILURE, "Failed to open file"),
                        }
                    }
                    Err(_) => status_packet(id, SSH_FX_NO_SUCH_FILE, "No such file"),
                }
            }
            SSH_FXP_READ => {
                let (Some(handle_key), Some(offset), Some(len)) = (
                    reader.read_str().map(str::to_string),
                    reader.read_u64(),
                    reader.read_u32(),
                ) else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "Malformed request"));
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
                    return Some(status_packet(id, SSH_FX_FAILURE, "Malformed request"));
                };

                let mut handles = self.handles.lock().await;
                if let Some(SftpHandle::File { file, .. }) = handles.get_mut(&handle_key) {
                    use tokio::io::{AsyncSeekExt, AsyncWriteExt};
                    if file.seek(std::io::SeekFrom::Start(offset)).await.is_err() {
                        return Some(status_packet(id, SSH_FX_FAILURE, "Write failed"));
                    }
                    match file.write_all(write_data).await {
                        Ok(()) => status_packet(id, SSH_FX_OK, "OK"),
                        Err(_) => status_packet(id, SSH_FX_FAILURE, "Write failed"),
                    }
                } else {
                    status_packet(id, SSH_FX_FAILURE, "Invalid handle")
                }
            }
            SSH_FXP_CLOSE => {
                let Some(handle_key) = reader.read_str().map(str::to_string) else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "Malformed request"));
                };
                if let Some(SftpHandle::File { mut file, .. }) =
                    self.handles.lock().await.remove(&handle_key)
                {
                    use tokio::io::AsyncWriteExt;
                    let _ = file.flush().await;
                }
                status_packet(id, SSH_FX_OK, "OK")
            }
            SSH_FXP_FSTAT => {
                let Some(handle_key) = reader.read_str().map(str::to_string) else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "Malformed request"));
                };

                let handles = self.handles.lock().await;
                let path = match handles.get(&handle_key) {
                    Some(SftpHandle::File { path, .. }) => Some(path.clone()),
                    Some(SftpHandle::Dir { path, .. }) => Some(path.clone()),
                    None => None,
                };
                drop(handles);

                match path.and_then(|p| fs::metadata(&p).ok()) {
                    Some(metadata) => {
                        let mut payload = Vec::new();
                        write_u32(&mut payload, id);
                        payload.extend_from_slice(&SftpSession::metadata_to_attrs(&metadata));
                        sftp_packet(SSH_FXP_ATTRS, &payload)
                    }
                    None => status_packet(id, SSH_FX_FAILURE, "Invalid handle"),
                }
            }
            SSH_FXP_REMOVE => {
                let Some(path_str) = reader.read_str() else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "Malformed request"));
                };

                match self.resolve_path(path_str) {
                    Ok(path) => match fs::remove_file(&path) {
                        Ok(()) => status_packet(id, SSH_FX_OK, "OK"),
                        Err(_) => status_packet(id, SSH_FX_FAILURE, "Failed to remove file"),
                    },
                    Err(_) => status_packet(id, SSH_FX_NO_SUCH_FILE, "No such file"),
                }
            }
            SSH_FXP_MKDIR => {
                let Some(path_str) = reader.read_str() else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "Malformed request"));
                };

                match self.resolve_path(path_str) {
                    Ok(path) => match fs::create_dir(&path) {
                        Ok(()) => status_packet(id, SSH_FX_OK, "OK"),
                        Err(_) => status_packet(id, SSH_FX_FAILURE, "Failed to create directory"),
                    },
                    Err(_) => status_packet(id, SSH_FX_PERMISSION_DENIED, "Permission denied"),
                }
            }
            SSH_FXP_RMDIR => {
                let Some(path_str) = reader.read_str() else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "Malformed request"));
                };

                match self.resolve_path(path_str) {
                    Ok(path) => match fs::remove_dir_all(&path) {
                        Ok(()) => status_packet(id, SSH_FX_OK, "OK"),
                        Err(_) => status_packet(id, SSH_FX_FAILURE, "Failed to remove directory"),
                    },
                    Err(_) => status_packet(id, SSH_FX_NO_SUCH_FILE, "No such file"),
                }
            }
            SSH_FXP_RENAME => {
                let (Some(old_str), Some(new_str)) = (reader.read_str(), reader.read_str()) else {
                    return Some(status_packet(id, SSH_FX_FAILURE, "Malformed request"));
                };

                match (self.resolve_path(old_str), self.resolve_path(new_str)) {
                    (Ok(old_path), Ok(new_path)) => match fs::rename(&old_path, &new_path) {
                        Ok(()) => status_packet(id, SSH_FX_OK, "OK"),
                        Err(_) => status_packet(id, SSH_FX_FAILURE, "Failed to rename"),
                    },
                    _ => status_packet(id, SSH_FX_NO_SUCH_FILE, "No such file"),
                }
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
        match authenticate_sftp(&self.config, user, password).await {
            Ok(auth) => {
                info!(server_id = auth.server_id, "SFTP session authenticated");
                self.server_id = Some(auth.server_id);
                Ok(Auth::Accept)
            }
            Err(error) => {
                warn!(user = user, error = %error, "SFTP auth rejected");
                Ok(Auth::Reject {
                    proceed_with_methods: None,
                })
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        _session: &mut Session,
    ) -> std::result::Result<bool, Self::Error> {
        Ok(self.server_id.is_some())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if name == "sftp" {
            self.closed_channels.remove(&channel_id);
            self.channel_buffers.entry(channel_id).or_default();
            session.channel_success(channel_id)?;
        } else {
            session.channel_failure(channel_id)?;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel_id: ChannelId,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.closed_channels.insert(channel_id);
        self.channel_buffers.remove(&channel_id);
        Ok(())
    }

    async fn data(
        &mut self,
        channel_id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if self.server_id.is_none() || self.closed_channels.contains(&channel_id) {
            return Ok(());
        }

        let frames = {
            let buf = self.channel_buffers.entry(channel_id).or_default();
            buf.extend_from_slice(data);
            match drain_sftp_frames(buf) {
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
    cancellation: CancellationToken,
}

impl SftpService {
    pub fn new(
        config_rx: watch::Receiver<DaemonConfig>,
        cancellation: CancellationToken,
    ) -> Self {
        Self {
            config_rx,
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

        let key_pair = PrivateKey::random(&mut rand::thread_rng(), ssh_key::Algorithm::Ed25519)
            .context("failed to generate SSH host key")?;

        let ssh_config = russh::server::Config {
            auth_rejection_time: Duration::from_secs(1),
            auth_rejection_time_initial: Some(Duration::from_secs(0)),
            keys: vec![key_pair],
            ..Default::default()
        };

        let mut server = SftpServerInstance {
            config: config.clone(),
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
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::routing::post;
    use axum::{Json, Router};
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn authenticate_sftp_uses_daemon_secret_bearer_token() {
        let captured_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let captured_clone = Arc::clone(&captured_auth);

        let app = Router::new()
            .route(
                "/api/daemon/sftp/auth",
                post(
                    |State(state): State<Arc<Mutex<Option<String>>>>, headers: HeaderMap| async move {
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        *state.lock().unwrap() = Some(auth);
                        Json(serde_json::json!({
                            "server_id": 104,
                            "user_id": 180,
                            "permissions": ["file.sftp"]
                        }))
                    },
                ),
            )
            .with_state(captured_clone);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut config = DaemonConfig::load().unwrap();
        config.panel.url = format!("http://{addr}");
        config.panel.daemon_secret = Some("expected-daemon-secret".to_string());
        config.panel.daemon_callback_token = Some("wrong-callback-token".to_string());

        let auth = authenticate_sftp(&config, "player@example.com.104", "pw")
            .await
            .unwrap();

        assert_eq!(auth.server_id, 104);
        assert_eq!(auth.user_id, 180);
        assert_eq!(
            captured_auth.lock().unwrap().as_deref(),
            Some("Bearer expected-daemon-secret")
        );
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
        let config = DaemonConfig::load().unwrap();
        let mut session = SftpSession {
            config,
            server_id: Some(104),
            handles: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            next_handle_id: Arc::new(tokio::sync::Mutex::new(0)),
            channel_buffers: HashMap::new(),
            closed_channels: HashSet::new(),
            test_volume_root: Some(dir.path().to_path_buf()),
        };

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
        let config = DaemonConfig::load().unwrap();
        let mut session = SftpSession {
            config,
            server_id: Some(104),
            handles: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            next_handle_id: Arc::new(tokio::sync::Mutex::new(0)),
            channel_buffers: HashMap::new(),
            closed_channels: HashSet::new(),
            test_volume_root: Some(dir.path().to_path_buf()),
        };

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
        let fsetstat_resp = session.handle_sftp_packet(&fsetstat_frame[4..]).await.unwrap();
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
        let setstat_resp = session.handle_sftp_packet(&setstat_frame[4..]).await.unwrap();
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
        std::os::unix::fs::symlink(&target, dir.path().join("link.txt")).unwrap();

        let config = DaemonConfig::load().unwrap();
        let mut session = SftpSession {
            config,
            server_id: Some(104),
            handles: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            next_handle_id: Arc::new(tokio::sync::Mutex::new(0)),
            channel_buffers: HashMap::new(),
            closed_channels: HashSet::new(),
            test_volume_root: Some(dir.path().to_path_buf()),
        };

        for (req_id, path) in [(10u32, b"/link.txt".as_slice()), (11u32, b"/../secret.txt".as_slice())] {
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

        assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
