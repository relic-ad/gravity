use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::io::{self, Read, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use axum::Json;
use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use flate2::Compression;
use flate2::write::GzEncoder;
use futures_util::StreamExt;
use ring::digest::{Context as DigestContext, SHA256};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tokio_util::io::ReaderStream;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::config::{DaemonConfig, managed_server_volume_path, project_root};
use crate::configuration::PROTOCOL_VERSION;
use crate::docker::DockerOutput;
use crate::quota::QUOTA_EXCEEDED_MESSAGE;
use crate::server_registry::{ManagedServerRecord, ServerRegistry};
use crate::volume_fs::{
    self, Dir, EntryKind, MAX_TREE_DEPTH, OpenMode, STAGING_DIR_NAME, StagingDir,
};

use super::backups::unpack_tar_gz_cancellable;
use super::{
    ApiErrorResponse, ApiState, ApiSuccessResponse, ServerPayload, authorize_request,
    build_managed_server_from_payload, constant_time_eq, container_is_running,
    ensure_compatible_request, error_response, internal_error, load_managed_server,
    remove_runtime_and_install_containers, send_command_to_server,
};

const DEFAULT_TOKEN_TTL_SECONDS: u64 = 3600;
const MAX_TOKEN_TTL_SECONDS: u64 = 86_400;
const MIN_TRANSFER_TOKEN_LEN: usize = 32;
const STREAM_CHUNK_SIZE: usize = 64 * 1024;
const INITIAL_TRANSFER_CHUNK_BYTES: u64 = 16 * 1024 * 1024;
const MIN_TRANSFER_CHUNK_BYTES: u64 = 256 * 1024;
const TRANSFER_HTTP_TIMEOUT: Duration = Duration::from_secs(7200);
const TRANSFER_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const PROGRESS_REPORT_INTERVAL: Duration = Duration::from_secs(1);
const PROGRESS_HEARTBEAT_TICKS: u32 = 5;
const PROGRESS_RATE_SMOOTHING: f64 = 0.3;
const PROGRESS_NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);
const STATUS_NOTIFY_TIMEOUT: Duration = Duration::from_secs(10);
const FINALIZE_NOTIFY_TIMEOUT: Duration = Duration::from_secs(30);
const STATUS_NOTIFY_MAX_ATTEMPTS: u32 = 5;
/// The panel prepares the target daemon and instructs the push while handling
/// the "archive ready" callback, so that callback needs a generous timeout.
const READY_NOTIFY_TIMEOUT: Duration = Duration::from_secs(90);
const ARCHIVE_READY_PROGRESS: u8 = 45;
/// Header a source sends to ask the target to verify the final chunk and then
/// unpack in the background, so no single request outlives proxy timeouts
/// (e.g. Cloudflare's 100 second limit).
const ASYNC_EXTRACT_HEADER: &str = "X-Skyport-Transfer-Async-Extract";
/// Some proxies and WAFs (e.g. Cloudflare bot protection) reject requests
/// without a user agent. Kept version-free: wire compatibility is carried by
/// `PROTOCOL_VERSION`, never by the crate version.
const TRANSFER_USER_AGENT: &str = "skyportd";
const MAX_CONSECUTIVE_CHUNK_FAILURES: u32 = 12;
const CHUNK_RETRY_BACKOFF_CAP: Duration = Duration::from_secs(30);
/// Chunks slower than this shrink so each request stays well under the
/// response timeouts enforced by reverse proxies.
const SLOW_CHUNK_THRESHOLD: Duration = Duration::from_secs(45);
const RESYNC_POLL_INTERVAL: Duration = Duration::from_secs(2);
const RESYNC_MAX_POLLS: u32 = 30;
const EXTRACT_POLL_INTERVAL: Duration = Duration::from_secs(2);
const MAX_EXTRACT_STATUS_FAILURES: u32 = 90;

static GLOBAL_TRANSFER_MANAGER: LazyLock<TransferManager> = LazyLock::new(TransferManager::new);

#[derive(Clone, Default)]
pub struct TransferManager {
    inner: Arc<Mutex<TransferState>>,
    #[cfg(test)]
    root_override: Option<PathBuf>,
}

#[derive(Default)]
struct TransferState {
    outbound: HashMap<u64, OutboundTransfer>,
    incoming: HashMap<u64, IncomingTransfer>,
}

enum OutboundPhase {
    Archiving,
    Ready {
        archive_path: PathBuf,
        archive_size: u64,
        archive_sha256: String,
    },
    Pushing {
        archive_path: PathBuf,
    },
}

struct OutboundTransfer {
    server_id: u64,
    cancel_token: CancellationToken,
    phase: OutboundPhase,
}

struct IncomingSession {
    staging: StagingDir,
    file: tokio::fs::File,
    digest: DigestContext,
}

struct IncomingTransfer {
    server_id: u64,
    token_hash: [u8; 32],
    token_used: bool,
    expires_at: Instant,
    expected_size: u64,
    archive_sha256: String,
    server_record: ManagedServerRecord,
    cancel_token: CancellationToken,
    in_flight: bool,
    registered_in_registry: bool,
    volume_path: PathBuf,
    bytes_received: u64,
    session: Option<IncomingSession>,
    token_ttl: Duration,
    phase: IncomingPhase,
    extract_progress: Arc<ProgressCounter>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
enum IncomingPhase {
    Receiving,
    Extracting,
    Completed,
    Failed(String),
}

impl IncomingPhase {
    fn state(&self) -> ReceiveState {
        match self {
            Self::Receiving => ReceiveState::Receiving,
            Self::Extracting => ReceiveState::Extracting,
            Self::Completed => ReceiveState::Completed,
            Self::Failed(_) => ReceiveState::Failed,
        }
    }

    fn error(&self) -> Option<String> {
        match self {
            Self::Failed(message) => Some(message.clone()),
            _ => None,
        }
    }
}

/// Wire representation of where a target stands in receiving a transfer,
/// shared by the target's responses and the source's parsing.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum ReceiveState {
    Receiving,
    Extracting,
    Completed,
    Failed,
}

/// Response of `GET .../transfer/receive`.
#[derive(Serialize, Deserialize)]
pub(super) struct ReceiveStatusResponse {
    state: ReceiveState,
    received: u64,
    #[serde(default)]
    expected: u64,
    #[serde(default)]
    in_flight: bool,
    #[serde(default)]
    extract_done: u64,
    #[serde(default)]
    extract_total: u64,
    #[serde(default)]
    error: Option<String>,
}

/// Response of `POST .../transfer/receive`.
#[derive(Serialize)]
pub(super) struct ReceiveChunkResponse {
    ok: bool,
    state: ReceiveState,
}

struct IncomingStatus {
    phase: IncomingPhase,
    received: u64,
    expected: u64,
    in_flight: bool,
    extract_done: u64,
    extract_total: u64,
}

struct ReadyOutbound {
    archive_path: PathBuf,
    archive_size: u64,
    archive_sha256: String,
    cancel_token: CancellationToken,
}

struct ClaimedIncoming {
    expected_size: u64,
    archive_sha256: String,
    server_record: ManagedServerRecord,
    cancel_token: CancellationToken,
    volume_path: PathBuf,
    offset: u64,
    is_chunked: bool,
    session: Option<IncomingSession>,
}

#[derive(Clone, Copy)]
struct ChunkSpec {
    offset: u64,
    total_size: u64,
}

struct CancelPlan {
    outbound_archive: Option<PathBuf>,
    removed_incoming_volume: Option<PathBuf>,
    should_delete_incoming_registry: bool,
}

impl TransferManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn shared() -> Self {
        GLOBAL_TRANSFER_MANAGER.clone()
    }

    #[cfg(test)]
    pub fn with_root(root: PathBuf) -> Self {
        Self {
            inner: Arc::new(Mutex::new(TransferState::default())),
            root_override: Some(root),
        }
    }

    pub(super) fn volume_path_for(&self, server_id: u64) -> Result<PathBuf> {
        #[cfg(test)]
        if let Some(root) = &self.root_override {
            return Ok(root.join("volumes").join(server_id.to_string()));
        }
        managed_server_volume_path(server_id)
    }

    fn transfers_dir(&self) -> Result<PathBuf> {
        #[cfg(test)]
        if let Some(root) = &self.root_override {
            return Ok(root.join("transfers"));
        }
        Ok(project_root()?.join("transfers"))
    }

    pub fn has_active_server_transfer(&self, server_id: u64) -> bool {
        let state = self.lock();
        state
            .outbound
            .values()
            .any(|entry| entry.server_id == server_id && !entry.cancel_token.is_cancelled())
            || state
                .incoming
                .values()
                .any(|entry| entry.server_id == server_id && entry.in_flight)
    }

    /// Whether any transfer of `server_id` is still running on this node in
    /// either direction, including an incoming one that is prepared, between
    /// chunks or unpacking. Used to refuse deleting files mid-transfer.
    pub fn has_pending_server_transfer(&self, server_id: u64) -> bool {
        let state = self.lock();
        state
            .outbound
            .values()
            .any(|entry| entry.server_id == server_id && !entry.cancel_token.is_cancelled())
            || state.incoming.values().any(|entry| {
                entry.server_id == server_id
                    && !entry.cancel_token.is_cancelled()
                    && matches!(
                        entry.phase,
                        IncomingPhase::Receiving | IncomingPhase::Extracting
                    )
            })
    }

    /// Clears non-in-flight incoming transfer entries for `server_id` (used when
    /// syncing or deleting a server) so a late `cancel` cannot delete a live
    /// synced server and subsequent `prepare` requests are not blocked.
    pub fn mark_server_finalized(&self, server_id: u64) {
        let mut state = self.lock();
        state
            .incoming
            .retain(|_, entry| entry.server_id != server_id || entry.in_flight);
    }

    fn begin_outbound_archive(
        &self,
        server_id: u64,
        transfer_id: u64,
    ) -> std::result::Result<CancellationToken, (StatusCode, String)> {
        let mut guard = self.lock();
        if guard
            .outbound
            .values()
            .any(|entry| entry.server_id == server_id && !entry.cancel_token.is_cancelled())
        {
            return Err((
                StatusCode::CONFLICT,
                "A transfer is already in progress for this server.".to_string(),
            ));
        }

        let cancel_token = CancellationToken::new();
        guard.outbound.insert(
            transfer_id,
            OutboundTransfer {
                server_id,
                cancel_token: cancel_token.clone(),
                phase: OutboundPhase::Archiving,
            },
        );
        Ok(cancel_token)
    }

    fn mark_outbound_ready(
        &self,
        transfer_id: u64,
        archive_path: PathBuf,
        archive_size: u64,
        archive_sha256: String,
    ) -> bool {
        let mut guard = self.lock();
        let Some(entry) = guard.outbound.get_mut(&transfer_id) else {
            return false;
        };
        if entry.cancel_token.is_cancelled() {
            return false;
        }
        entry.phase = OutboundPhase::Ready {
            archive_path,
            archive_size,
            archive_sha256,
        };
        true
    }

    fn begin_outbound_push(
        &self,
        server_id: u64,
        transfer_id: u64,
    ) -> std::result::Result<ReadyOutbound, (StatusCode, String)> {
        let mut guard = self.lock();
        let entry = guard.outbound.get_mut(&transfer_id).ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                "No archived transfer found for this transfer ID.".to_string(),
            )
        })?;

        if entry.server_id != server_id {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                "Transfer ID does not belong to this server.".to_string(),
            ));
        }

        if entry.cancel_token.is_cancelled() {
            return Err((
                StatusCode::CONFLICT,
                "Transfer has already been cancelled.".to_string(),
            ));
        }

        let (archive_path, archive_size, archive_sha256) = match &entry.phase {
            OutboundPhase::Ready {
                archive_path,
                archive_size,
                archive_sha256,
            } => (archive_path.clone(), *archive_size, archive_sha256.clone()),
            OutboundPhase::Archiving => {
                return Err((
                    StatusCode::CONFLICT,
                    "Transfer archive is still being created.".to_string(),
                ));
            }
            OutboundPhase::Pushing { .. } => {
                return Err((
                    StatusCode::CONFLICT,
                    "Transfer push is already in progress.".to_string(),
                ));
            }
        };

        entry.phase = OutboundPhase::Pushing {
            archive_path: archive_path.clone(),
        };

        Ok(ReadyOutbound {
            archive_path,
            archive_size,
            archive_sha256,
            cancel_token: entry.cancel_token.clone(),
        })
    }

    fn remove_outbound(&self, transfer_id: u64) {
        self.lock().outbound.remove(&transfer_id);
    }

    fn register_incoming(
        &self,
        transfer_id: u64,
        incoming: IncomingTransfer,
    ) -> std::result::Result<(), (StatusCode, String)> {
        let mut guard = self.lock();
        let now = Instant::now();
        guard.incoming.retain(|_, entry| {
            entry.in_flight
                || entry.registered_in_registry
                || entry.phase == IncomingPhase::Extracting
                || entry.expires_at > now
        });

        if guard.incoming.values().any(|entry| {
            entry.server_id == incoming.server_id && !entry.cancel_token.is_cancelled()
        }) {
            return Err((
                StatusCode::CONFLICT,
                "An incoming transfer is already prepared for this server.".to_string(),
            ));
        }

        guard.incoming.insert(transfer_id, incoming);
        Ok(())
    }

    fn authenticate_and_claim_incoming(
        &self,
        server_id: u64,
        transfer_id: u64,
        provided_hash: &[u8; 32],
        chunk: Option<ChunkSpec>,
        now: Instant,
    ) -> std::result::Result<ClaimedIncoming, (StatusCode, String)> {
        let mut guard = self.lock();
        let Some(entry) = guard.incoming.get_mut(&transfer_id) else {
            return Err((
                StatusCode::UNAUTHORIZED,
                "Invalid or expired transfer token.".to_string(),
            ));
        };
        let token_matches = constant_time_eq(provided_hash, &entry.token_hash);

        if entry.server_id != server_id
            || entry.cancel_token.is_cancelled()
            || entry.expires_at < now
            || entry.token_used
            || !token_matches
        {
            return Err((
                StatusCode::UNAUTHORIZED,
                "Invalid or expired transfer token.".to_string(),
            ));
        }

        if entry.in_flight {
            return Err((
                StatusCode::CONFLICT,
                "Another transfer chunk is already in flight.".to_string(),
            ));
        }

        let (offset, is_chunked) = match chunk {
            Some(spec) => {
                if spec.total_size != entry.expected_size {
                    return Err((
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "Transfer archive size does not match expected size.".to_string(),
                    ));
                }
                if spec.offset != entry.bytes_received {
                    return Err((
                        StatusCode::CONFLICT,
                        "Unexpected transfer chunk offset.".to_string(),
                    ));
                }
                (spec.offset, true)
            }
            None => {
                if entry.bytes_received != 0 {
                    return Err((
                        StatusCode::CONFLICT,
                        "Cannot mix single-shot and chunked transfer requests.".to_string(),
                    ));
                }
                // Single-shot mode consumes the single-use token immediately.
                entry.token_used = true;
                (0, false)
            }
        };

        entry.in_flight = true;
        let session = entry.session.take();

        Ok(ClaimedIncoming {
            expected_size: entry.expected_size,
            archive_sha256: entry.archive_sha256.clone(),
            server_record: entry.server_record.clone(),
            cancel_token: entry.cancel_token.clone(),
            volume_path: entry.volume_path.clone(),
            offset,
            is_chunked,
            session,
        })
    }

    fn park_incoming_session(
        &self,
        transfer_id: u64,
        bytes_received: u64,
        session: IncomingSession,
        cancel_token: &CancellationToken,
    ) -> bool {
        let mut guard = self.lock();
        if cancel_token.is_cancelled() {
            return false;
        }
        let Some(entry) = guard.incoming.get_mut(&transfer_id) else {
            return false;
        };
        if entry.cancel_token.is_cancelled() {
            return false;
        }
        entry.bytes_received = bytes_received;
        entry.session = Some(session);
        entry.in_flight = false;
        entry.expires_at = Instant::now() + entry.token_ttl;
        true
    }

    fn incoming_status(
        &self,
        server_id: u64,
        transfer_id: u64,
        provided_hash: &[u8; 32],
    ) -> std::result::Result<IncomingStatus, (StatusCode, String)> {
        let guard = self.lock();
        let entry = guard
            .incoming
            .get(&transfer_id)
            .filter(|entry| {
                entry.server_id == server_id && constant_time_eq(provided_hash, &entry.token_hash)
            })
            .ok_or_else(|| {
                (
                    StatusCode::UNAUTHORIZED,
                    "Invalid or expired transfer token.".to_string(),
                )
            })?;
        let (extract_done, extract_total) = entry.extract_progress.snapshot();

        Ok(IncomingStatus {
            phase: entry.phase.clone(),
            received: entry.bytes_received,
            expected: entry.expected_size,
            in_flight: entry.in_flight,
            extract_done,
            extract_total,
        })
    }

    fn begin_incoming_extraction(
        &self,
        transfer_id: u64,
        cancel_token: &CancellationToken,
    ) -> Option<Arc<ProgressCounter>> {
        let mut guard = self.lock();
        if cancel_token.is_cancelled() {
            return None;
        }
        let entry = guard.incoming.get_mut(&transfer_id)?;
        entry.token_used = true;
        entry.in_flight = false;
        entry.bytes_received = entry.expected_size;
        entry.phase = IncomingPhase::Extracting;
        entry.extract_progress.set_total(entry.expected_size);
        Some(Arc::clone(&entry.extract_progress))
    }

    fn complete_incoming_extraction(&self, transfer_id: u64) {
        let mut guard = self.lock();
        if let Some(entry) = guard.incoming.get_mut(&transfer_id) {
            entry.phase = IncomingPhase::Completed;
        }
    }

    fn consume_incoming_token(&self, transfer_id: u64) {
        let mut guard = self.lock();
        if let Some(entry) = guard.incoming.get_mut(&transfer_id) {
            entry.token_used = true;
        }
    }

    fn mark_incoming_registered(&self, transfer_id: u64, cancel_token: &CancellationToken) -> bool {
        let mut guard = self.lock();
        if cancel_token.is_cancelled() {
            return false;
        }
        let Some(entry) = guard.incoming.get_mut(&transfer_id) else {
            return false;
        };
        entry.token_used = true;
        entry.registered_in_registry = true;
        entry.in_flight = false;
        true
    }

    /// Burns the token and records why the transfer failed, so a source that
    /// lost the original response (e.g. behind a proxy) can still learn it.
    fn finish_incoming_failure(&self, transfer_id: u64, message: &str) {
        let mut guard = self.lock();
        if let Some(entry) = guard.incoming.get_mut(&transfer_id) {
            entry.token_used = true;
            entry.in_flight = false;
            entry.session = None;
            if !entry.registered_in_registry {
                entry.phase = IncomingPhase::Failed(message.to_string());
                entry.cancel_token.cancel();
            }
        }
    }

    fn cancel(&self, server_id: u64, transfer_id: u64) -> CancelPlan {
        let mut guard = self.lock();
        let mut plan = CancelPlan {
            outbound_archive: None,
            removed_incoming_volume: None,
            should_delete_incoming_registry: false,
        };

        if let Some(outbound) = guard.outbound.remove(&transfer_id) {
            if outbound.server_id == server_id {
                outbound.cancel_token.cancel();
                match outbound.phase {
                    OutboundPhase::Ready { archive_path, .. }
                    | OutboundPhase::Pushing { archive_path } => {
                        plan.outbound_archive = Some(archive_path);
                    }
                    OutboundPhase::Archiving => {}
                }
            } else {
                guard.outbound.insert(transfer_id, outbound);
            }
        }

        if let Some(incoming) = guard.incoming.remove(&transfer_id) {
            if incoming.server_id == server_id {
                incoming.cancel_token.cancel();
                if incoming.registered_in_registry {
                    plan.should_delete_incoming_registry = true;
                    plan.removed_incoming_volume = Some(incoming.volume_path.clone());
                }
            } else {
                guard.incoming.insert(transfer_id, incoming);
            }
        }

        plan
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, TransferState> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

pub fn has_active_transfer(server_id: u64) -> bool {
    TransferManager::shared().has_active_server_transfer(server_id)
}

#[cfg(test)]
pub(crate) struct ActiveTransferGuard {
    transfer_id: u64,
}

#[cfg(test)]
impl Drop for ActiveTransferGuard {
    fn drop(&mut self) {
        TransferManager::shared().remove_outbound(self.transfer_id);
    }
}

#[cfg(test)]
pub(crate) fn register_test_active_transfer(
    server_id: u64,
    transfer_id: u64,
) -> ActiveTransferGuard {
    TransferManager::shared()
        .begin_outbound_archive(server_id, transfer_id)
        .expect("register test active transfer");
    ActiveTransferGuard { transfer_id }
}

/// Removes orphaned transfer archives, temporary archive files, and stale
/// staging directories left behind by a previous daemon crash or restart.
pub fn cleanup_orphaned_transfers() {
    let Ok(root) = project_root() else {
        return;
    };
    cleanup_orphaned_transfers_in(&root);
}

pub(super) fn cleanup_orphaned_transfers_in(root: &Path) {
    let transfers_dir = root.join("transfers");
    if transfers_dir.is_dir() {
        if let Ok(entries) = std::fs::read_dir(&transfers_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    let _ = volume_fs::remove_dir_tree(&path);
                } else {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }

    let volumes = root.join("volumes");
    for leftover in [STAGING_DIR_NAME, volume_fs::TRASH_DIR_NAME] {
        if let Err(error) = volume_fs::empty_private_daemon_dir(&volumes, leftover) {
            warn!(directory = leftover, error = %error, "failed to clean up leftover daemon directory");
        }
    }
}

#[derive(Debug, Deserialize)]
struct TransferEnvelope {
    transfer_id: u64,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    uuid: String,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum TransferAction {
    Archive,
    Prepare(PrepareTransferPayload),
    Push(PushTransferPayload),
    Cancel,
}

#[derive(Debug, Deserialize)]
struct PrepareTransferPayload {
    transfer_token: String,
    #[serde(default)]
    token_ttl_seconds: Option<u64>,
    expected_size: u64,
    archive_sha256: String,
    server: ServerPayload,
}

#[derive(Debug, Deserialize)]
struct PushTransferPayload {
    transfer_token: String,
    target_url: String,
    target_protocol_version: u32,
}

pub(super) async fn handle_transfer(
    AxumPath(server_id): AxumPath<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(raw): Json<serde_json::Value>,
) -> std::result::Result<Json<ApiSuccessResponse>, (StatusCode, Json<ApiErrorResponse>)> {
    let config = state.config_rx.borrow().clone();
    authorize_request(&config, &headers)?;

    let envelope: TransferEnvelope = serde_json::from_value(raw.clone()).map_err(|error| {
        error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("Invalid transfer request payload: {error}"),
        )
    })?;
    ensure_compatible_request(&config, &envelope.uuid, envelope.protocol_version)?;

    let action: TransferAction = serde_json::from_value(raw).map_err(|error| {
        error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("Invalid transfer action payload: {error}"),
        )
    })?;

    match action {
        TransferAction::Archive => {
            handle_archive_action(server_id, state, config, envelope.transfer_id).await
        }
        TransferAction::Prepare(payload) => {
            handle_prepare_action(server_id, state, config, envelope.transfer_id, payload).await
        }
        TransferAction::Push(payload) => {
            handle_push_action(server_id, state, config, envelope.transfer_id, payload).await
        }
        TransferAction::Cancel => {
            handle_cancel_action(server_id, state, envelope.transfer_id).await
        }
    }
}

struct ArchiveTaskParams {
    registry: ServerRegistry,
    transfers: TransferManager,
    config: DaemonConfig,
    server: ManagedServerRecord,
    previous_status: String,
    transfer_id: u64,
    volume_path: PathBuf,
    transfers_dir: PathBuf,
    cancel_token: CancellationToken,
}

async fn handle_archive_action(
    server_id: u64,
    state: ApiState,
    config: DaemonConfig,
    transfer_id: u64,
) -> std::result::Result<Json<ApiSuccessResponse>, (StatusCode, Json<ApiErrorResponse>)> {
    let server = load_managed_server(&state.server_registry, &config, server_id)?;
    let volume_path = state
        .transfers
        .volume_path_for(server_id)
        .map_err(internal_error)?;
    let transfers_dir = state.transfers.transfers_dir().map_err(internal_error)?;

    let cancel_token = state
        .transfers
        .begin_outbound_archive(server_id, transfer_id)
        .map_err(|(status, message)| error_response(status, message))?;

    let previous_status = server.status.clone();
    if let Err(error) =
        state
            .server_registry
            .set_server_runtime(server_id, "transferring", None, None)
    {
        state.transfers.remove_outbound(transfer_id);
        return Err(internal_error(error));
    }

    info!(server_id, transfer_id, "starting transfer archive");
    let _ = state.server_registry.append_console_message(
        server_id,
        "system",
        "Transfer started. Stopping server and archiving files...",
    );

    let params = ArchiveTaskParams {
        registry: state.server_registry.clone(),
        transfers: state.transfers.clone(),
        config,
        server,
        previous_status,
        transfer_id,
        volume_path,
        transfers_dir,
        cancel_token,
    };

    tokio::spawn(async move {
        if let Err(error) = run_archive_task(params).await {
            warn!(server_id, transfer_id, error = %error, "transfer archive task ended with error");
        }
    });

    Ok(Json(ApiSuccessResponse { ok: true }))
}

async fn run_archive_task(params: ArchiveTaskParams) -> Result<()> {
    let ArchiveTaskParams {
        registry,
        transfers,
        config,
        server,
        previous_status,
        transfer_id,
        volume_path,
        transfers_dir,
        cancel_token,
    } = params;
    let server_id = server.id;

    if !matches!(previous_status.as_str(), "offline" | "install_failed") {
        if let Err(error) = stop_container_for_transfer(&registry, &server, &cancel_token).await {
            if cancel_token.is_cancelled() {
                cleanup_outbound_source(&registry, &transfers, server_id, transfer_id, None);
                return Ok(());
            }

            let message = format!("Failed to stop server before transfer: {error}");
            cleanup_outbound_source(&registry, &transfers, server_id, transfer_id, None);
            let _ = registry.append_console_message(server_id, "system", &message);
            let _ = notify_transfer_status_with_retry(
                &TransferStatusUpdate {
                    config: &config,
                    server_id,
                    transfer_id,
                    status: "failed",
                    progress: 0,
                    archive_size: 0,
                    archive_sha256: None,
                    error: Some(&message),
                    metrics: None,
                    timeout: STATUS_NOTIFY_TIMEOUT,
                },
                3,
            )
            .await;
            return Err(error);
        }
    }

    if cancel_token.is_cancelled() {
        cleanup_outbound_source(&registry, &transfers, server_id, transfer_id, None);
        return Ok(());
    }

    let _ = registry.append_console_message(server_id, "system", "Archiving server files...");

    let archive_progress = Arc::new(ProgressCounter::default());
    let reporter = ProgressReporter::spawn(
        config.clone(),
        server_id,
        transfer_id,
        ProgressPhase::ARCHIVING,
        Arc::clone(&archive_progress),
    );

    let archive_token = cancel_token.clone();
    let archive_counter = Arc::clone(&archive_progress);
    let archive_join = tokio::task::spawn_blocking(move || {
        create_transfer_archive(
            &volume_path,
            &transfers_dir,
            transfer_id,
            &archive_token,
            Some(&archive_counter),
        )
    })
    .await;

    reporter.stop().await;

    let archive_result = archive_join.context("transfer archive task panicked")?;

    match archive_result {
        Ok((archive_path, size, sha256)) => {
            if cancel_token.is_cancelled()
                || !transfers.mark_outbound_ready(
                    transfer_id,
                    archive_path.clone(),
                    size,
                    sha256.clone(),
                )
            {
                cleanup_outbound_source(
                    &registry,
                    &transfers,
                    server_id,
                    transfer_id,
                    Some(&archive_path),
                );
                return Ok(());
            }

            let _ = registry.append_console_message(
                server_id,
                "system",
                &format!("Archive complete ({size} bytes). Ready for transfer."),
            );

            let ready_update = TransferStatusUpdate {
                config: &config,
                server_id,
                transfer_id,
                status: "transferring",
                progress: ARCHIVE_READY_PROGRESS,
                archive_size: size,
                archive_sha256: Some(&sha256),
                error: None,
                metrics: Some(TransferMetrics {
                    bytes_done: 0,
                    bytes_total: size,
                    bytes_per_second: 0,
                }),
                timeout: READY_NOTIFY_TIMEOUT,
            };

            if let Err(error) = notify_transfer_status_with_retry(&ready_update, 3).await {
                warn!(server_id, transfer_id, error = %error, "failed to notify panel after archiving");
                cleanup_outbound_source(
                    &registry,
                    &transfers,
                    server_id,
                    transfer_id,
                    Some(&archive_path),
                );
                if !cancel_token.is_cancelled() {
                    let message = format!("Failed to notify panel after archiving: {error}");
                    let _ = notify_transfer_status(TransferStatusUpdate {
                        config: &config,
                        server_id,
                        transfer_id,
                        status: "failed",
                        progress: 0,
                        archive_size: 0,
                        archive_sha256: None,
                        error: Some(&message),
                        metrics: None,
                        timeout: STATUS_NOTIFY_TIMEOUT,
                    })
                    .await;
                }
                return Err(error);
            }
        }
        Err(error) => {
            if cancel_token.is_cancelled() {
                cleanup_outbound_source(&registry, &transfers, server_id, transfer_id, None);
                return Ok(());
            }

            let message = format!("Failed to create transfer archive: {error}");
            cleanup_outbound_source(&registry, &transfers, server_id, transfer_id, None);
            let _ = registry.append_console_message(server_id, "system", &message);
            let _ = notify_transfer_status_with_retry(
                &TransferStatusUpdate {
                    config: &config,
                    server_id,
                    transfer_id,
                    status: "failed",
                    progress: 0,
                    archive_size: 0,
                    archive_sha256: None,
                    error: Some(&message),
                    metrics: None,
                    timeout: STATUS_NOTIFY_TIMEOUT,
                },
                3,
            )
            .await;
            return Err(error);
        }
    }

    Ok(())
}

async fn handle_prepare_action(
    server_id: u64,
    state: ApiState,
    config: DaemonConfig,
    transfer_id: u64,
    payload: PrepareTransferPayload,
) -> std::result::Result<Json<ApiSuccessResponse>, (StatusCode, Json<ApiErrorResponse>)> {
    let configured_node_id = config.panel.node_id.ok_or_else(|| {
        error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "This daemon is not enrolled to a node yet.".to_string(),
        )
    })?;

    if payload.server.id != server_id {
        return Err(error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Server payload ID does not match the request path.".to_string(),
        ));
    }

    if payload.server.node_id != configured_node_id {
        return Err(error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "The server does not belong to this node.".to_string(),
        ));
    }

    let transfer_token = payload.transfer_token.trim();
    if transfer_token.len() < MIN_TRANSFER_TOKEN_LEN {
        return Err(error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "A valid transfer token is required.".to_string(),
        ));
    }

    let archive_sha256 = normalize_sha256_hex(&payload.archive_sha256).ok_or_else(|| {
        error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "A valid 64-character SHA-256 checksum is required.".to_string(),
        )
    })?;

    if state
        .server_registry
        .get_server(server_id)
        .map_err(internal_error)?
        .is_some()
    {
        return Err(error_response(
            StatusCode::CONFLICT,
            "A server with this ID already exists on the target node.".to_string(),
        ));
    }

    let volume_path = state
        .transfers
        .volume_path_for(server_id)
        .map_err(internal_error)?;
    if volume_has_existing_files(&volume_path).map_err(internal_error)? {
        return Err(error_response(
            StatusCode::CONFLICT,
            "Target server volume directory already exists and is not empty.".to_string(),
        ));
    }

    let mut server_record = build_managed_server_from_payload(payload.server);
    server_record.status = "offline".to_string();
    server_record.container_id = None;
    server_record.last_error = None;

    let ttl = payload
        .token_ttl_seconds
        .unwrap_or(DEFAULT_TOKEN_TTL_SECONDS)
        .clamp(60, MAX_TOKEN_TTL_SECONDS);
    let token_hash = sha256_bytes(transfer_token.as_bytes());
    let expected_size = payload.expected_size;

    state
        .transfers
        .register_incoming(
            transfer_id,
            IncomingTransfer {
                server_id,
                token_hash,
                token_used: false,
                expires_at: Instant::now() + Duration::from_secs(ttl),
                expected_size,
                archive_sha256,
                server_record,
                cancel_token: CancellationToken::new(),
                in_flight: false,
                registered_in_registry: false,
                volume_path,
                bytes_received: 0,
                session: None,
                token_ttl: Duration::from_secs(ttl),
                phase: IncomingPhase::Receiving,
                extract_progress: Arc::new(ProgressCounter::default()),
            },
        )
        .map_err(|(status, message)| error_response(status, message))?;

    info!(
        server_id,
        transfer_id, expected_size, "target daemon prepared for transfer"
    );

    Ok(Json(ApiSuccessResponse { ok: true }))
}

struct PushTaskParams {
    registry: ServerRegistry,
    transfers: TransferManager,
    config: DaemonConfig,
    server_id: u64,
    transfer_id: u64,
    archive_path: PathBuf,
    archive_size: u64,
    archive_sha256: String,
    target_url: String,
    transfer_token: String,
    cancel_token: CancellationToken,
}

async fn handle_push_action(
    server_id: u64,
    state: ApiState,
    config: DaemonConfig,
    transfer_id: u64,
    payload: PushTransferPayload,
) -> std::result::Result<Json<ApiSuccessResponse>, (StatusCode, Json<ApiErrorResponse>)> {
    let _server = load_managed_server(&state.server_registry, &config, server_id)?;

    if payload.target_protocol_version != PROTOCOL_VERSION {
        return Err(error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!(
                "Target protocol version v{} is incompatible with v{PROTOCOL_VERSION}.",
                payload.target_protocol_version
            ),
        ));
    }

    let target_url = payload.target_url.trim();
    if !is_valid_transfer_target_url(target_url) {
        return Err(error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Invalid transfer target URL.".to_string(),
        ));
    }

    let transfer_token = payload.transfer_token.trim();
    if transfer_token.len() < MIN_TRANSFER_TOKEN_LEN {
        return Err(error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "A valid transfer token is required.".to_string(),
        ));
    }

    let ready = state
        .transfers
        .begin_outbound_push(server_id, transfer_id)
        .map_err(|(status, message)| error_response(status, message))?;

    let params = PushTaskParams {
        registry: state.server_registry.clone(),
        transfers: state.transfers.clone(),
        config,
        server_id,
        transfer_id,
        archive_path: ready.archive_path,
        archive_size: ready.archive_size,
        archive_sha256: ready.archive_sha256,
        target_url: target_url.to_string(),
        transfer_token: transfer_token.to_string(),
        cancel_token: ready.cancel_token,
    };

    tokio::spawn(async move {
        run_push_task(params).await;
    });

    Ok(Json(ApiSuccessResponse { ok: true }))
}

async fn run_push_task(params: PushTaskParams) {
    let _ = params.registry.append_console_message(
        params.server_id,
        "system",
        "Streaming archive to target node...",
    );

    let push_result = stream_archive_to_target(&params).await;

    let _ = std::fs::remove_file(&params.archive_path);
    params.transfers.remove_outbound(params.transfer_id);

    if params.cancel_token.is_cancelled() {
        restore_transferring_status_offline(&params.registry, params.server_id);
        return;
    }

    match push_result {
        Ok(()) => {
            let _ = params.registry.append_console_message(
                params.server_id,
                "system",
                "Transfer archive uploaded to target node.",
            );

            let completed_update = TransferStatusUpdate {
                config: &params.config,
                server_id: params.server_id,
                transfer_id: params.transfer_id,
                status: "completed",
                progress: 100,
                archive_size: params.archive_size,
                archive_sha256: Some(&params.archive_sha256),
                error: None,
                metrics: None,
                timeout: FINALIZE_NOTIFY_TIMEOUT,
            };

            if let Err(error) =
                notify_transfer_status_with_retry(&completed_update, STATUS_NOTIFY_MAX_ATTEMPTS)
                    .await
            {
                warn!(
                    server_id = params.server_id,
                    transfer_id = params.transfer_id,
                    error = %error,
                    "failed to notify panel of completed transfer"
                );
                restore_transferring_status_offline(&params.registry, params.server_id);
            }
        }
        Err(error) => {
            let message = format!("Transfer upload failed: {error}");
            warn!(
                server_id = params.server_id,
                transfer_id = params.transfer_id,
                error = %message,
                "transfer push failed"
            );
            restore_transferring_status_offline(&params.registry, params.server_id);
            let _ = params
                .registry
                .append_console_message(params.server_id, "system", &message);
            let _ = notify_transfer_status_with_retry(
                &TransferStatusUpdate {
                    config: &params.config,
                    server_id: params.server_id,
                    transfer_id: params.transfer_id,
                    status: "failed",
                    progress: 0,
                    archive_size: 0,
                    archive_sha256: None,
                    error: Some(&message),
                    metrics: None,
                    timeout: STATUS_NOTIFY_TIMEOUT,
                },
                3,
            )
            .await;
        }
    }
}

enum ChunkAttempt {
    Accepted { extracting: bool },
    TooLarge,
    EarlyDisconnect(reqwest::Error),
    Failed(ChunkFailure),
}

struct ChunkFailure {
    message: String,
    /// The target rejected the request itself (auth, validation), as opposed
    /// to a network, proxy or gateway failure worth retrying.
    fatal: bool,
}

impl ChunkFailure {
    fn transient(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            fatal: false,
        }
    }
}

enum PushEnd {
    Completed,
    Extracting,
}

enum Resync {
    Offset(u64),
    Extracting,
    Completed,
    Failed(String),
    Unknown,
}

fn is_early_body_rejection(error: &reqwest::Error) -> bool {
    if error.is_connect() || error.is_timeout() {
        return false;
    }

    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(err) = current {
        if let Some(io_err) = err.downcast_ref::<io::Error>() {
            if matches!(
                io_err.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::UnexpectedEof
            ) {
                return true;
            }
        }
        current = err.source();
    }

    false
}

fn build_transfer_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(TRANSFER_CONNECT_TIMEOUT)
        .timeout(TRANSFER_HTTP_TIMEOUT)
        .user_agent(TRANSFER_USER_AGENT)
        .build()
        .context("failed to build transfer HTTP client")
}

fn chunk_retry_delay(failures: u32) -> Duration {
    let seconds = 1_u64 << failures.min(5);
    Duration::from_secs(seconds).min(CHUNK_RETRY_BACKOFF_CAP)
}

async fn sleep_or_cancel(token: &CancellationToken, duration: Duration) -> Result<()> {
    tokio::select! {
        _ = token.cancelled() => bail!("Transfer was cancelled."),
        _ = tokio::time::sleep(duration) => Ok(()),
    }
}

async fn stream_archive_to_target(params: &PushTaskParams) -> Result<()> {
    let client = build_transfer_client()?;
    let progress = Arc::new(ProgressCounter::with_total(params.archive_size));
    let reporter = ProgressReporter::spawn(
        params.config.clone(),
        params.server_id,
        params.transfer_id,
        ProgressPhase::PUSHING,
        Arc::clone(&progress),
    );

    let pushed = push_archive_chunks(&client, params, &progress).await;
    reporter.stop().await;

    match pushed? {
        PushEnd::Completed => Ok(()),
        PushEnd::Extracting => wait_for_remote_extraction(&client, params).await,
    }
}

async fn push_archive_chunks(
    client: &reqwest::Client,
    params: &PushTaskParams,
    progress: &Arc<ProgressCounter>,
) -> Result<PushEnd> {
    let mut offset = 0_u64;
    let mut chunk_limit = INITIAL_TRANSFER_CHUNK_BYTES;
    let mut failures = 0_u32;

    loop {
        if params.cancel_token.is_cancelled() {
            bail!("Transfer was cancelled.");
        }

        let chunk_len = params.archive_size.saturating_sub(offset).min(chunk_limit);
        let started = Instant::now();

        let failure = match send_archive_chunk(client, params, offset, chunk_len, progress).await? {
            ChunkAttempt::Accepted { extracting } => {
                failures = 0;
                offset = offset.saturating_add(chunk_len);
                progress.advance_to(offset);

                if offset >= params.archive_size {
                    return Ok(if extracting {
                        PushEnd::Extracting
                    } else {
                        PushEnd::Completed
                    });
                }

                if started.elapsed() > SLOW_CHUNK_THRESHOLD && chunk_limit > MIN_TRANSFER_CHUNK_BYTES {
                    chunk_limit = (chunk_limit / 2).max(MIN_TRANSFER_CHUNK_BYTES);
                    warn!(
                        server_id = params.server_id,
                        transfer_id = params.transfer_id,
                        next_chunk_bytes = chunk_limit,
                        "transfer chunk was slow; shrinking chunk size to stay under proxy timeouts"
                    );
                }
                continue;
            }
            ChunkAttempt::TooLarge if chunk_len > MIN_TRANSFER_CHUNK_BYTES => {
                chunk_limit = (chunk_len / 2).max(MIN_TRANSFER_CHUNK_BYTES);
                warn!(
                    server_id = params.server_id,
                    transfer_id = params.transfer_id,
                    offset,
                    failed_chunk_bytes = chunk_len,
                    next_chunk_bytes = chunk_limit,
                    "target returned 413 Payload Too Large; retrying chunk with smaller size"
                );
                continue;
            }
            ChunkAttempt::TooLarge => ChunkFailure {
                message: "The target (or a proxy in front of it) rejects even the smallest transfer chunk with HTTP 413.".to_string(),
                fatal: true,
            },
            ChunkAttempt::EarlyDisconnect(error) => {
                if chunk_len > MIN_TRANSFER_CHUNK_BYTES {
                    chunk_limit = (chunk_len / 2).max(MIN_TRANSFER_CHUNK_BYTES);
                    warn!(
                        server_id = params.server_id,
                        transfer_id = params.transfer_id,
                        offset,
                        failed_chunk_bytes = chunk_len,
                        next_chunk_bytes = chunk_limit,
                        error = %error,
                        "target closed connection early during chunk upload; retrying with smaller chunk size"
                    );
                    continue;
                }
                ChunkFailure::transient(format!("Connection closed during upload: {error}"))
            }
            ChunkAttempt::Failed(failure) => failure,
        };

        if failure.fatal {
            if let Ok(Some(status)) = fetch_remote_status(client, params).await {
                if matches!(status.state, ReceiveState::Failed) {
                    if let Some(message) = status.error.filter(|msg| !msg.is_empty()) {
                        bail!("{message}");
                    }
                }
            }
            if params.cancel_token.is_cancelled() {
                bail!("Transfer was cancelled.");
            }
            bail!("{}", failure.message);
        }

        failures += 1;
        if failures > MAX_CONSECUTIVE_CHUNK_FAILURES {
            bail!("{} (gave up after {} attempts)", failure.message, failures);
        }

        let delay = chunk_retry_delay(failures);
        warn!(
            server_id = params.server_id,
            transfer_id = params.transfer_id,
            offset,
            attempt = failures,
            error = %failure.message,
            "transfer chunk failed; resynchronising with target before retrying"
        );
        let _ = params.registry.append_console_message(
            params.server_id,
            "system",
            &format!(
                "Transfer interrupted ({}). Retrying in {}s (attempt {}/{})...",
                failure.message,
                delay.as_secs(),
                failures,
                MAX_CONSECUTIVE_CHUNK_FAILURES
            ),
        );
        sleep_or_cancel(&params.cancel_token, delay).await?;

        match resync_with_target(client, params).await? {
            Resync::Offset(received) => offset = received,
            Resync::Extracting => return Ok(PushEnd::Extracting),
            Resync::Completed => return Ok(PushEnd::Completed),
            Resync::Failed(message) => bail!("{message}"),
            Resync::Unknown => {}
        }
    }
}

/// Authenticates a source request against the target's receive endpoint.
fn transfer_receive_request(
    builder: reqwest::RequestBuilder,
    params: &PushTaskParams,
) -> reqwest::RequestBuilder {
    builder
        .bearer_auth(&params.transfer_token)
        .header("X-Skyport-Transfer-Id", params.transfer_id.to_string())
        .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
        .header(reqwest::header::CACHE_CONTROL, "no-store")
}

async fn fetch_remote_status(
    client: &reqwest::Client,
    params: &PushTaskParams,
) -> std::result::Result<Option<ReceiveStatusResponse>, String> {
    let request = transfer_receive_request(client.get(&params.target_url), params)
        .timeout(Duration::from_secs(20));

    let response = tokio::select! {
        _ = params.cancel_token.cancelled() => return Err("Transfer was cancelled.".to_string()),
        response = request.send() => response.map_err(|error| error.to_string())?,
    };

    let status = response.status();
    if matches!(
        status,
        reqwest::StatusCode::UNAUTHORIZED
            | reqwest::StatusCode::NOT_FOUND
            | reqwest::StatusCode::METHOD_NOT_ALLOWED
    ) {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(format!("Target status endpoint returned HTTP {status}."));
    }

    response
        .json::<ReceiveStatusResponse>()
        .await
        .map(Some)
        .map_err(|error| format!("Invalid target status response: {error}"))
}

/// Asks the target where it actually stands after a failed request, waiting
/// for a chunk the target is still processing (the proxy may have hung up
/// while the target kept going).
async fn resync_with_target(client: &reqwest::Client, params: &PushTaskParams) -> Result<Resync> {
    for _ in 0..RESYNC_MAX_POLLS {
        if params.cancel_token.is_cancelled() {
            bail!("Transfer was cancelled.");
        }

        let status = match fetch_remote_status(client, params).await {
            Ok(Some(status)) => status,
            Ok(None) | Err(_) => return Ok(Resync::Unknown),
        };

        match status.state {
            ReceiveState::Extracting => return Ok(Resync::Extracting),
            ReceiveState::Completed => return Ok(Resync::Completed),
            ReceiveState::Failed => {
                return Ok(Resync::Failed(status.error.unwrap_or_else(|| {
                    "The target node rejected the transfer.".to_string()
                })));
            }
            ReceiveState::Receiving if status.in_flight => {
                sleep_or_cancel(&params.cancel_token, RESYNC_POLL_INTERVAL).await?;
            }
            ReceiveState::Receiving => {
                return Ok(Resync::Offset(status.received.min(params.archive_size)));
            }
        }
    }

    Ok(Resync::Unknown)
}

async fn wait_for_remote_extraction(
    client: &reqwest::Client,
    params: &PushTaskParams,
) -> Result<()> {
    let _ = params.registry.append_console_message(
        params.server_id,
        "system",
        "Archive uploaded. Target node is verifying and unpacking it...",
    );

    let counter = Arc::new(ProgressCounter::default());
    let reporter = ProgressReporter::spawn(
        params.config.clone(),
        params.server_id,
        params.transfer_id,
        ProgressPhase::EXTRACTING,
        Arc::clone(&counter),
    );

    let mut failures = 0_u32;
    let result = loop {
        if let Err(error) = sleep_or_cancel(&params.cancel_token, EXTRACT_POLL_INTERVAL).await {
            break Err(error);
        }

        match fetch_remote_status(client, params).await {
            Ok(Some(status)) => {
                failures = 0;
                match status.state {
                    ReceiveState::Completed => break Ok(()),
                    ReceiveState::Failed => {
                        break Err(anyhow!(
                            "{}",
                            status.error.unwrap_or_else(|| {
                                "The target node failed to unpack the archive.".to_string()
                            })
                        ));
                    }
                    ReceiveState::Receiving | ReceiveState::Extracting => {
                        counter.set_total(status.extract_total);
                        counter.advance_to(status.extract_done);
                    }
                }
            }
            Ok(None) | Err(_) => {
                failures += 1;
                if failures > MAX_EXTRACT_STATUS_FAILURES {
                    break Err(anyhow!(
                        "Lost contact with the target node while it was unpacking the archive."
                    ));
                }
            }
        }
    };

    reporter.stop().await;
    result
}

async fn send_archive_chunk(
    client: &reqwest::Client,
    params: &PushTaskParams,
    offset: u64,
    chunk_len: u64,
    progress: &Arc<ProgressCounter>,
) -> Result<ChunkAttempt> {
    let mut file = tokio::fs::File::open(&params.archive_path)
        .await
        .with_context(|| format!("failed to open archive {}", params.archive_path.display()))?;
    file.seek(SeekFrom::Start(offset))
        .await
        .with_context(|| format!("failed to seek archive {}", params.archive_path.display()))?;

    let reader_stream = ReaderStream::with_capacity(file.take(chunk_len), STREAM_CHUNK_SIZE);
    let progress_cancel = params.cancel_token.clone();
    let mut bytes_sent = offset;
    let progress = Arc::clone(progress);

    let body_stream = reader_stream.map(move |chunk_res| {
        if progress_cancel.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Transfer was cancelled.",
            ));
        }

        let chunk = chunk_res?;
        bytes_sent = bytes_sent.saturating_add(chunk.len() as u64);
        progress.advance_to(bytes_sent);

        Ok(chunk)
    });

    let request = transfer_receive_request(client.post(&params.target_url), params)
        .header("X-Skyport-Transfer-Offset", offset.to_string())
        .header(
            "X-Skyport-Transfer-Total-Size",
            params.archive_size.to_string(),
        )
        .header(ASYNC_EXTRACT_HEADER, "1")
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .header(reqwest::header::CONTENT_LENGTH, chunk_len)
        .body(reqwest::Body::wrap_stream(body_stream));

    let res = tokio::select! {
        _ = params.cancel_token.cancelled() => bail!("Transfer was cancelled."),
        res = request.send() => res,
    };

    let response = match res {
        Ok(response) => response,
        Err(error) if params.cancel_token.is_cancelled() => {
            return Err(error).context("Transfer was cancelled.");
        }
        Err(error) if is_early_body_rejection(&error) => {
            return Ok(ChunkAttempt::EarlyDisconnect(error));
        }
        Err(error) => {
            return Ok(ChunkAttempt::Failed(ChunkFailure::transient(format!(
                "Could not reach the target node: {error}"
            ))));
        }
    };

    let status = response.status();

    if status.is_redirection() {
        return Ok(ChunkAttempt::Failed(ChunkFailure {
            message: format!(
                "Target daemon responded with an unexpected HTTP redirect ({status})."
            ),
            fatal: true,
        }));
    }

    if status == reqwest::StatusCode::PAYLOAD_TOO_LARGE {
        return Ok(ChunkAttempt::TooLarge);
    }

    let body_text = response.text().await.unwrap_or_default();
    let body_json = serde_json::from_str::<serde_json::Value>(&body_text).ok();

    if status.is_success() {
        let extracting = status == reqwest::StatusCode::ACCEPTED
            || body_json.as_ref().and_then(|body| {
                serde_json::from_value::<ReceiveState>(body["state"].clone()).ok()
            }) == Some(ReceiveState::Extracting);
        return Ok(ChunkAttempt::Accepted { extracting });
    }

    let message = body_json
        .as_ref()
        .and_then(|val| val["message"].as_str().map(str::to_string))
        .filter(|msg| !msg.is_empty())
        .unwrap_or_else(|| format!("Target returned HTTP {status}."));

    Ok(ChunkAttempt::Failed(ChunkFailure {
        message,
        fatal: matches!(
            status,
            reqwest::StatusCode::UNAUTHORIZED
                | reqwest::StatusCode::FORBIDDEN
                | reqwest::StatusCode::NOT_FOUND
                | reqwest::StatusCode::UNPROCESSABLE_ENTITY
        ),
    }))
}

struct ReceiveTransferParams<'a> {
    state: &'a ApiState,
    transfer_id: u64,
    server_id: u64,
    claimed: ClaimedIncoming,
    declared_len: Option<u64>,
    async_extract: bool,
    body: Body,
}

fn parse_chunk_headers(
    headers: &HeaderMap,
) -> std::result::Result<Option<ChunkSpec>, (StatusCode, Json<ApiErrorResponse>)> {
    match (
        headers.get("X-Skyport-Transfer-Offset"),
        headers.get("X-Skyport-Transfer-Total-Size"),
    ) {
        (None, None) => Ok(None),
        (Some(offset_hdr), Some(total_hdr)) => {
            let offset = offset_hdr
                .to_str()
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .ok_or_else(|| {
                    error_response(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "Invalid transfer chunk offset header.".to_string(),
                    )
                })?;
            let total_size = total_hdr
                .to_str()
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .ok_or_else(|| {
                    error_response(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "Invalid transfer total size header.".to_string(),
                    )
                })?;
            Ok(Some(ChunkSpec { offset, total_size }))
        }
        _ => Err(error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Incomplete chunked transfer headers.".to_string(),
        )),
    }
}

struct TransferRequestAuth {
    transfer_id: u64,
    token_hash: [u8; 32],
}

fn authenticate_transfer_request(
    headers: &HeaderMap,
) -> std::result::Result<TransferRequestAuth, (StatusCode, Json<ApiErrorResponse>)> {
    let proto_version = headers
        .get("X-Skyport-Protocol-Version")
        .and_then(|val| val.to_str().ok())
        .and_then(|val| val.trim().parse::<u32>().ok());
    if proto_version != Some(PROTOCOL_VERSION) {
        return Err(error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Incompatible transfer protocol version.".to_string(),
        ));
    }

    let provided_token = headers
        .get(header::AUTHORIZATION)
        .and_then(|val| val.to_str().ok())
        .and_then(|val| val.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| {
            error_response(
                StatusCode::UNAUTHORIZED,
                "Missing transfer authorization token.".to_string(),
            )
        })?;

    let transfer_id = headers
        .get("X-Skyport-Transfer-Id")
        .and_then(|val| val.to_str().ok())
        .and_then(|val| val.trim().parse::<u64>().ok())
        .ok_or_else(|| {
            error_response(
                StatusCode::UNAUTHORIZED,
                "Missing or invalid transfer identifier.".to_string(),
            )
        })?;

    Ok(TransferRequestAuth {
        transfer_id,
        token_hash: sha256_bytes(provided_token.as_bytes()),
    })
}

/// Lets a source resynchronise after a dropped or proxied request: how many
/// bytes are committed, whether a chunk is still being processed, and the
/// background extraction state.
pub(super) async fn receive_transfer_status(
    AxumPath(server_id): AxumPath<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> std::result::Result<
    (
        [(header::HeaderName, &'static str); 1],
        Json<ReceiveStatusResponse>,
    ),
    (StatusCode, Json<ApiErrorResponse>),
> {
    let auth = authenticate_transfer_request(&headers)?;
    let status = state
        .transfers
        .incoming_status(server_id, auth.transfer_id, &auth.token_hash)
        .map_err(|(status, message)| error_response(status, message))?;

    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(ReceiveStatusResponse {
            state: status.phase.state(),
            received: status.received,
            expected: status.expected,
            in_flight: status.in_flight,
            extract_done: status.extract_done,
            extract_total: status.extract_total,
            error: status.phase.error(),
        }),
    ))
}

pub(super) async fn receive_transfer(
    AxumPath(server_id): AxumPath<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: Body,
) -> std::result::Result<
    (
        [(header::HeaderName, &'static str); 1],
        (StatusCode, Json<ReceiveChunkResponse>),
    ),
    (StatusCode, Json<ApiErrorResponse>),
> {
    let auth = authenticate_transfer_request(&headers)?;
    let transfer_id = auth.transfer_id;
    let chunk_spec = parse_chunk_headers(&headers)?;
    let claimed = state
        .transfers
        .authenticate_and_claim_incoming(
            server_id,
            transfer_id,
            &auth.token_hash,
            chunk_spec,
            Instant::now(),
        )
        .map_err(|(status, message)| error_response(status, message))?;

    let declared_len = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let async_extract = headers.contains_key(ASYNC_EXTRACT_HEADER);

    // Run detached so a client or proxy hanging up mid-request can never leave
    // the session claimed: the task always parks or fails it.
    let task_state = state.clone();
    let task = tokio::spawn(async move {
        let result = execute_receive_and_extract(ReceiveTransferParams {
            state: &task_state,
            transfer_id,
            server_id,
            claimed,
            declared_len,
            async_extract,
            body,
        })
        .await;

        if let Err(error) = &result {
            if !error.retryable {
                task_state
                    .transfers
                    .finish_incoming_failure(transfer_id, &error.message);
            }
        }

        result
    });

    let result = match task.await {
        Ok(result) => result,
        Err(error) => {
            let message = format!("Transfer receive task failed: {error}");
            state
                .transfers
                .finish_incoming_failure(transfer_id, &message);
            Err(ReceiveError::fatal(
                StatusCode::INTERNAL_SERVER_ERROR,
                message,
            ))
        }
    };

    let (status, state) = match result {
        Ok(ReceiveOutcome::ChunkStored) => (StatusCode::OK, ReceiveState::Receiving),
        Ok(ReceiveOutcome::Completed) => (StatusCode::OK, ReceiveState::Completed),
        Ok(ReceiveOutcome::ExtractionStarted) => (StatusCode::ACCEPTED, ReceiveState::Extracting),
        Err(error) => return Err(error_response(error.status, error.message)),
    };

    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        (status, Json(ReceiveChunkResponse { ok: true, state })),
    ))
}

enum ReceiveOutcome {
    ChunkStored,
    Completed,
    ExtractionStarted,
}

struct ReceiveError {
    status: StatusCode,
    message: String,
    /// The session was rewound to its last committed offset and can be resumed.
    retryable: bool,
}

impl ReceiveError {
    fn fatal(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            retryable: false,
        }
    }

    fn internal(error: impl std::fmt::Display) -> Self {
        Self::fatal(StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
    }

    fn cancelled() -> Self {
        Self::fatal(StatusCode::CONFLICT, "Transfer was cancelled.")
    }
}

async fn execute_receive_and_extract(
    params: ReceiveTransferParams<'_>,
) -> std::result::Result<ReceiveOutcome, ReceiveError> {
    let ReceiveTransferParams {
        state,
        transfer_id,
        server_id,
        claimed,
        declared_len,
        async_extract,
        body,
    } = params;
    let ClaimedIncoming {
        expected_size,
        archive_sha256,
        server_record,
        cancel_token,
        volume_path,
        offset,
        is_chunked,
        session,
    } = claimed;

    if let Some(len) = declared_len {
        if is_chunked {
            if offset.saturating_add(len) > expected_size || (expected_size > 0 && len == 0) {
                return Err(ReceiveError::fatal(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Transfer chunk size is invalid for the expected archive size.",
                ));
            }
        } else if len != expected_size {
            return Err(ReceiveError::fatal(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Transfer archive size does not match expected size.",
            ));
        }
    }

    let archive_name = OsStr::new(".incoming-transfer.tar.gz");
    let (staging, mut archive_file, committed_digest) = match session {
        Some(existing) => (existing.staging, existing.file, existing.digest),
        None => {
            if state
                .server_registry
                .get_server(server_id)
                .map_err(ReceiveError::internal)?
                .is_some()
            {
                return Err(ReceiveError::fatal(
                    StatusCode::CONFLICT,
                    "A server with this ID already exists on the target node.",
                ));
            }

            let volumes_parent = volume_path
                .parent()
                .ok_or_else(|| ReceiveError::internal("volume path has no parent"))?;
            std::fs::create_dir_all(volumes_parent).map_err(ReceiveError::internal)?;

            let staging = StagingDir::new(&volume_path).map_err(ReceiveError::internal)?;
            let archive_std = staging
                .dir()
                .open_file(archive_name, OpenMode::overwrite())
                .map_err(ReceiveError::internal)?;
            (
                staging,
                tokio::fs::File::from_std(archive_std),
                DigestContext::new(&SHA256),
            )
        }
    };

    let mut digest = committed_digest.clone();
    let mut chunk_received = 0_u64;
    let mut interrupted: Option<String> = None;
    let mut stream = body.into_data_stream();

    while let Some(chunk_res) = stream.next().await {
        if cancel_token.is_cancelled() {
            return Err(ReceiveError::cancelled());
        }

        let chunk = match chunk_res {
            Ok(chunk) => chunk,
            Err(error) => {
                interrupted = Some(format!("Failed to read transfer stream: {error}"));
                break;
            }
        };

        chunk_received = chunk_received.saturating_add(chunk.len() as u64);
        if offset.saturating_add(chunk_received) > expected_size {
            return Err(ReceiveError::fatal(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Transfer archive exceeds expected size.",
            ));
        }

        digest.update(&chunk);
        archive_file.write_all(&chunk).await.map_err(|error| {
            ReceiveError::internal(format!("failed to write transfer archive: {error}"))
        })?;
    }

    if interrupted.is_none() {
        if let Some(len) = declared_len {
            if chunk_received != len {
                interrupted =
                    Some("Transfer chunk size does not match Content-Length.".to_string());
            }
        }
    }

    if let Some(message) = interrupted {
        if !is_chunked {
            return Err(ReceiveError::fatal(StatusCode::BAD_REQUEST, message));
        }

        // Drop the partial chunk and keep the session at its committed offset
        // so the source can resend it.
        let _ = archive_file.flush().await;
        archive_file
            .set_len(offset)
            .await
            .map_err(ReceiveError::internal)?;
        archive_file
            .seek(SeekFrom::Start(offset))
            .await
            .map_err(ReceiveError::internal)?;

        if !state.transfers.park_incoming_session(
            transfer_id,
            offset,
            IncomingSession {
                staging,
                file: archive_file,
                digest: committed_digest,
            },
            &cancel_token,
        ) {
            return Err(ReceiveError::cancelled());
        }

        warn!(server_id, transfer_id, offset, error = %message, "transfer chunk interrupted; session rewound for retry");
        return Err(ReceiveError {
            status: StatusCode::BAD_REQUEST,
            message,
            retryable: true,
        });
    }

    archive_file.flush().await.map_err(|error| {
        ReceiveError::internal(format!("failed to flush transfer archive: {error}"))
    })?;

    if cancel_token.is_cancelled() {
        return Err(ReceiveError::cancelled());
    }

    let total_received = offset.saturating_add(chunk_received);

    if is_chunked && total_received < expected_size {
        if expected_size > 0 && chunk_received == 0 {
            return Err(ReceiveError::fatal(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Transfer chunk must not be empty.",
            ));
        }

        if !state.transfers.park_incoming_session(
            transfer_id,
            total_received,
            IncomingSession {
                staging,
                file: archive_file,
                digest,
            },
            &cancel_token,
        ) {
            return Err(ReceiveError::cancelled());
        }

        return Ok(ReceiveOutcome::ChunkStored);
    }

    state.transfers.consume_incoming_token(transfer_id);
    drop(archive_file);

    if total_received != expected_size {
        return Err(ReceiveError::fatal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Transfer archive size does not match expected size.",
        ));
    }

    let computed_sha256 = hex_encode(digest.finish().as_ref());
    if !constant_time_eq(computed_sha256.as_bytes(), archive_sha256.as_bytes()) {
        return Err(ReceiveError::fatal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Transfer archive SHA-256 checksum mismatch.",
        ));
    }

    let finalize = FinalizeIncoming {
        state: state.clone(),
        transfer_id,
        server_id,
        staging,
        archive_name,
        volume_path,
        server_record,
        cancel_token: cancel_token.clone(),
        total_received,
    };

    if !async_extract {
        finalize.run(None).await?;
        return Ok(ReceiveOutcome::Completed);
    }

    let Some(extract_progress) = state
        .transfers
        .begin_incoming_extraction(transfer_id, &cancel_token)
    else {
        return Err(ReceiveError::cancelled());
    };

    tokio::spawn(async move {
        let transfers = finalize.state.transfers.clone();
        match finalize.run(Some(extract_progress)).await {
            Ok(()) => transfers.complete_incoming_extraction(transfer_id),
            Err(error) => {
                warn!(server_id, transfer_id, error = %error.message, "background transfer extraction failed");
                transfers.finish_incoming_failure(transfer_id, &error.message);
            }
        }
    });

    Ok(ReceiveOutcome::ExtractionStarted)
}

struct FinalizeIncoming {
    state: ApiState,
    transfer_id: u64,
    server_id: u64,
    staging: StagingDir,
    archive_name: &'static OsStr,
    volume_path: PathBuf,
    server_record: ManagedServerRecord,
    cancel_token: CancellationToken,
    total_received: u64,
}

impl FinalizeIncoming {
    async fn run(
        self,
        progress: Option<Arc<ProgressCounter>>,
    ) -> std::result::Result<(), ReceiveError> {
        let Self {
            state,
            transfer_id,
            server_id,
            staging,
            archive_name,
            volume_path,
            server_record,
            cancel_token,
            total_received,
        } = self;

        let disk_limit = if server_record.limits.disk_mib > 0 {
            server_record.limits.disk_mib.saturating_mul(1024 * 1024)
        } else {
            u64::MAX
        };

        let volume_path_clone = volume_path.clone();
        let cancel_clone = cancel_token.clone();

        let unpack_res = tokio::task::spawn_blocking(move || {
            extract_staging_into_volume(
                staging,
                archive_name,
                &volume_path_clone,
                disk_limit,
                &cancel_clone,
                progress.as_deref(),
            )
        })
        .await
        .map_err(|e| ReceiveError::internal(format!("failed to join transfer unpack task: {e}")))?;

        if let Err(error) = unpack_res {
            let msg = error.to_string();
            if msg == QUOTA_EXCEEDED_MESSAGE
                || msg.contains("unsafe path")
                || msg.contains("cannot be read")
            {
                return Err(ReceiveError::fatal(StatusCode::UNPROCESSABLE_ENTITY, msg));
            }
            if cancel_token.is_cancelled() {
                return Err(ReceiveError::cancelled());
            }
            return Err(ReceiveError::fatal(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("Failed to extract transfer archive: {error:#}"),
            ));
        }

        if state
            .server_registry
            .get_server(server_id)
            .map_err(ReceiveError::internal)?
            .is_some()
        {
            let _ = volume_fs::remove_dir_tree(&volume_path);
            return Err(ReceiveError::fatal(
                StatusCode::CONFLICT,
                "A server with this ID already exists on the target node.",
            ));
        }

        state
            .server_registry
            .upsert_server(&server_record)
            .map_err(|e| {
                let _ = volume_fs::remove_dir_tree(&volume_path);
                ReceiveError::internal(e)
            })?;

        if !state
            .transfers
            .mark_incoming_registered(transfer_id, &cancel_token)
        {
            let _ = state.server_registry.delete_server(server_id);
            let _ = volume_fs::remove_dir_tree(&volume_path);
            return Err(ReceiveError::cancelled());
        }

        info!(
            server_id,
            transfer_id,
            received = total_received,
            "transfer received and unpacked on target node"
        );

        Ok(())
    }
}

struct CountingReader<'a, R> {
    inner: R,
    progress: Option<&'a ProgressCounter>,
}

impl<R: Read> Read for CountingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buf)?;
        if let Some(progress) = self.progress {
            progress.add(read as u64);
        }
        Ok(read)
    }
}

fn extract_staging_into_volume(
    staging: StagingDir,
    archive_name: &OsStr,
    volume_path: &Path,
    disk_limit: u64,
    cancel_token: &CancellationToken,
    progress: Option<&ProgressCounter>,
) -> Result<()> {
    extract_staging_into_volume_with_hook(
        staging,
        archive_name,
        volume_path,
        disk_limit,
        cancel_token,
        progress,
        |_| {},
    )
}

fn extract_staging_into_volume_with_hook(
    staging: StagingDir,
    archive_name: &OsStr,
    volume_path: &Path,
    disk_limit: u64,
    cancel_token: &CancellationToken,
    progress: Option<&ProgressCounter>,
    mut on_entry_moved: impl FnMut(&OsStr),
) -> Result<()> {
    let extracted_name = OsStr::new("extracted");
    staging.dir().create_dir(extracted_name, 0o755)?;
    let extracted_dir = staging.dir().open_dir(extracted_name)?;
    let archive_file = CountingReader {
        inner: staging.dir().open_file(archive_name, OpenMode::read())?,
        progress,
    };

    unpack_tar_gz_cancellable(archive_file, &extracted_dir, disk_limit, Some(cancel_token))?;

    if cancel_token.is_cancelled() {
        bail!("Transfer was cancelled.");
    }

    let (Some(volumes_parent), Some(volume_name)) = (volume_path.parent(), volume_path.file_name())
    else {
        bail!("Target volume path is invalid.");
    };

    let volumes_dir = Dir::open(volumes_parent)
        .with_context(|| format!("failed to open {}", volumes_parent.display()))?;

    let created_volume = match volumes_dir.try_stat(volume_name)? {
        Some(stat) if stat.kind != EntryKind::Dir => {
            bail!("Target server volume path is not a directory.");
        }
        Some(_) => false,
        None => {
            volumes_dir
                .create_dir(volume_name, 0o755)
                .with_context(|| format!("failed to create {}", volume_path.display()))?;
            true
        }
    };

    let mut verified_empty = false;
    let move_result = (|| -> Result<()> {
        let target_root = volumes_dir
            .open_dir(volume_name)
            .with_context(|| format!("failed to open {}", volume_path.display()))?;

        if !target_root.entries()?.is_empty() {
            bail!("Target server volume directory already exists and is not empty.");
        }
        verified_empty = true;

        for (name, _) in extracted_dir.entries()? {
            if cancel_token.is_cancelled() {
                bail!("Transfer was cancelled.");
            }
            extracted_dir
                .move_entry_exdev_safe(&name, &target_root, &name)
                .with_context(|| format!("failed to move {}", name.to_string_lossy()))?;
            on_entry_moved(&name);
        }
        Ok(())
    })();

    if let Err(error) = move_result {
        if created_volume {
            let _ = volume_fs::remove_dir_tree(volume_path);
        } else if verified_empty {
            if let Ok(target_root) = volumes_dir.open_dir(volume_name) {
                if let Ok(entries) = target_root.entries() {
                    for (name, _) in entries {
                        let _ = target_root.remove_tree(&name);
                    }
                }
            }
        }
        return Err(error);
    }

    Ok(())
}

async fn handle_cancel_action(
    server_id: u64,
    state: ApiState,
    transfer_id: u64,
) -> std::result::Result<Json<ApiSuccessResponse>, (StatusCode, Json<ApiErrorResponse>)> {
    info!(server_id, transfer_id, "transfer cancel requested");

    let plan = state.transfers.cancel(server_id, transfer_id);

    if let Some(archive_path) = plan.outbound_archive {
        let _ = std::fs::remove_file(&archive_path);
    } else if let Ok(transfers_dir) = state.transfers.transfers_dir() {
        let fallback_archive = transfers_dir.join(format!("transfer-{transfer_id}.tar.gz"));
        let _ = std::fs::remove_file(&fallback_archive);
    }

    if plan.should_delete_incoming_registry {
        let _ = state.server_registry.delete_server(server_id);
        if let Some(volume_path) = plan.removed_incoming_volume {
            let _ = volume_fs::remove_dir_tree(&volume_path);
        }
        let _ = remove_runtime_and_install_containers(server_id).await;
    } else {
        restore_transferring_status_offline(&state.server_registry, server_id);
    }

    let _ = state.server_registry.append_console_message(
        server_id,
        "system",
        "Transfer has been cancelled.",
    );

    Ok(Json(ApiSuccessResponse { ok: true }))
}

fn cleanup_outbound_source(
    registry: &ServerRegistry,
    transfers: &TransferManager,
    server_id: u64,
    transfer_id: u64,
    archive_path: Option<&Path>,
) {
    if let Some(path) = archive_path {
        let _ = std::fs::remove_file(path);
    }
    transfers.remove_outbound(transfer_id);
    restore_transferring_status_offline(registry, server_id);
}

fn restore_transferring_status_offline(registry: &ServerRegistry, server_id: u64) {
    if registry
        .get_server_status(server_id)
        .ok()
        .flatten()
        .as_deref()
        == Some("transferring")
    {
        let _ = registry.set_server_runtime(server_id, "offline", None, None);
    }
}

async fn stop_container_for_transfer(
    registry: &ServerRegistry,
    server: &ManagedServerRecord,
    cancel_token: &CancellationToken,
) -> Result<()> {
    let running = match container_is_running(server.id).await {
        Ok(running) => running,
        Err(error) => {
            warn!(
                server_id = server.id,
                error = %error,
                "could not inspect container before transfer; skipping stop"
            );
            return Ok(());
        }
    };

    if !running {
        let _ = remove_runtime_and_install_containers(server.id).await;
        return Ok(());
    }

    let stop_command = server.cargo.config_stop.trim();
    if !stop_command.is_empty() {
        let _ = send_command_to_server(registry, server, stop_command).await;
        for _ in 0..15 {
            if cancel_token.is_cancelled() {
                bail!("Transfer was cancelled.");
            }
            if !container_is_running(server.id).await.unwrap_or(false) {
                remove_runtime_and_install_containers(server.id).await?;
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    if cancel_token.is_cancelled() {
        bail!("Transfer was cancelled.");
    }

    let output = crate::docker::docker_command()
        .arg("stop")
        .arg("-t")
        .arg("10")
        .arg(super::runtime_container_name(server.id))
        .docker_output()
        .await
        .context("failed to issue docker stop")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if !stderr.is_empty() {
            bail!("{stderr}");
        }
    }

    remove_runtime_and_install_containers(server.id).await?;
    Ok(())
}

struct TempFileGuard {
    path: PathBuf,
    defused: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            defused: false,
        }
    }

    fn defuse(&mut self) {
        self.defused = true;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if !self.defused {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

struct HashingWriter<W> {
    inner: W,
    digest: DigestContext,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.digest.update(&buf[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct CancellableReader<'a, R> {
    inner: R,
    cancel_token: &'a CancellationToken,
}

impl<R: Read> Read for CancellableReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel_token.is_cancelled() {
            // Must not be ErrorKind::Interrupted because std::io::copy inside
            // tar::Builder::append_data retries Interrupted in an infinite loop.
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "Transfer was cancelled.",
            ));
        }
        self.inner.read(buf)
    }
}

pub(super) fn create_transfer_archive(
    volume_path: &Path,
    transfers_dir: &Path,
    transfer_id: u64,
    cancel_token: &CancellationToken,
    progress: Option<&ProgressCounter>,
) -> Result<(PathBuf, u64, String)> {
    std::fs::create_dir_all(transfers_dir)
        .with_context(|| format!("failed to create {}", transfers_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(transfers_dir, std::fs::Permissions::from_mode(0o700));
    }

    let archive_path = transfers_dir.join(format!("transfer-{transfer_id}.tar.gz"));
    let temp_path = transfers_dir.join(format!(
        ".tmp-transfer-{transfer_id}-{:016x}.tar.gz",
        rand::random::<u64>()
    ));

    let temp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_path)
        .with_context(|| format!("failed to create temp archive {}", temp_path.display()))?;
    let mut guard = TempFileGuard::new(temp_path.clone());

    let hashing_writer = HashingWriter {
        inner: temp_file,
        digest: DigestContext::new(&SHA256),
    };
    let encoder = GzEncoder::new(hashing_writer, Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    builder.follow_symlinks(false);

    match Dir::open(volume_path) {
        Ok(root) => {
            if let Some(progress) = progress {
                if let Ok(total) = measure_volume_bytes(&root, cancel_token, 0) {
                    progress.set_total(total);
                }
            }
            append_dir_entries(
                &mut builder,
                &root,
                Path::new(""),
                cancel_token,
                progress,
                0,
            )?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to open volume {}", volume_path.display()));
        }
    }

    let encoder = builder.into_inner()?;
    let mut hashing_writer = encoder.finish()?;
    hashing_writer.flush()?;
    hashing_writer.inner.sync_all()?;

    if cancel_token.is_cancelled() {
        bail!("Transfer was cancelled.");
    }

    let HashingWriter {
        inner: temp_file,
        digest,
    } = hashing_writer;
    let sha256_hex = hex_encode(digest.finish().as_ref());
    let archive_size = temp_file.metadata()?.len();
    drop(temp_file);

    std::fs::rename(&temp_path, &archive_path).with_context(|| {
        format!(
            "failed to rename {} to {}",
            temp_path.display(),
            archive_path.display()
        )
    })?;
    guard.defuse();

    Ok((archive_path, archive_size, sha256_hex))
}

/// Sums regular file sizes below `dir` without following symlinks, so the
/// archive phase can report byte-accurate progress.
fn measure_volume_bytes(dir: &Dir, cancel_token: &CancellationToken, depth: usize) -> Result<u64> {
    if depth > MAX_TREE_DEPTH {
        bail!("the volume directory tree is too deep");
    }

    let mut total = 0_u64;
    for (name, stat) in dir.entries()? {
        if cancel_token.is_cancelled() {
            bail!("Transfer was cancelled.");
        }

        match stat.kind {
            EntryKind::Dir => {
                let child = dir.open_dir(&name)?;
                total =
                    total.saturating_add(measure_volume_bytes(&child, cancel_token, depth + 1)?);
            }
            EntryKind::File => total = total.saturating_add(stat.size),
            EntryKind::Symlink | EntryKind::Other => {}
        }
    }

    Ok(total)
}

fn append_dir_entries<W: Write>(
    builder: &mut tar::Builder<W>,
    dir: &Dir,
    prefix: &Path,
    cancel_token: &CancellationToken,
    progress: Option<&ProgressCounter>,
    depth: usize,
) -> Result<()> {
    if depth > MAX_TREE_DEPTH {
        bail!("the volume directory tree is too deep");
    }

    if cancel_token.is_cancelled() {
        bail!("Transfer was cancelled.");
    }

    let mut entries = dir.entries()?;
    entries.sort_by(|(a, _), (b, _)| a.cmp(b));

    for (name, stat) in entries {
        if cancel_token.is_cancelled() {
            bail!("Transfer was cancelled.");
        }

        let rel_path = prefix.join(&name);

        match stat.kind {
            EntryKind::Dir => {
                let child = dir.open_dir(&name)?;
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                header.set_mode(stat.mode & 0o777);
                header.set_uid(u64::from(stat.uid));
                header.set_gid(u64::from(stat.gid));
                header.set_mtime(stat.mtime.max(0) as u64);
                header.set_cksum();
                builder.append_data(&mut header, &rel_path, io::empty())?;

                append_dir_entries(
                    builder,
                    &child,
                    &rel_path,
                    cancel_token,
                    progress,
                    depth + 1,
                )?;
            }
            EntryKind::File => {
                let file = dir.open_file(&name, OpenMode::read())?;
                let fstat = volume_fs::fd_stat(&file)?;
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(fstat.size);
                header.set_mode(fstat.mode & 0o777);
                header.set_uid(u64::from(fstat.uid));
                header.set_gid(u64::from(fstat.gid));
                header.set_mtime(fstat.mtime.max(0) as u64);
                header.set_cksum();

                let reader = CancellableReader {
                    inner: CountingReader {
                        inner: file.take(fstat.size),
                        progress,
                    },
                    cancel_token,
                };
                builder.append_data(&mut header, &rel_path, reader)?;
            }
            EntryKind::Symlink => {
                let link_target = dir.read_link(&name)?;
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                header.set_mode(0o777);
                header.set_uid(u64::from(stat.uid));
                header.set_gid(u64::from(stat.gid));
                header.set_mtime(stat.mtime.max(0) as u64);
                builder.append_link(&mut header, &rel_path, Path::new(&link_target))?;
            }
            EntryKind::Other => {}
        }
    }

    Ok(())
}

struct TransferStatusUpdate<'a> {
    config: &'a DaemonConfig,
    server_id: u64,
    transfer_id: u64,
    status: &'a str,
    progress: u8,
    archive_size: u64,
    archive_sha256: Option<&'a str>,
    error: Option<&'a str>,
    metrics: Option<TransferMetrics>,
    timeout: Duration,
}

#[derive(Clone, Copy)]
struct TransferMetrics {
    bytes_done: u64,
    bytes_total: u64,
    bytes_per_second: u64,
}

/// Byte counter shared between a transfer phase and its progress reporter.
#[derive(Default)]
pub(super) struct ProgressCounter {
    done: AtomicU64,
    total: AtomicU64,
}

impl ProgressCounter {
    fn with_total(total: u64) -> Self {
        let counter = Self::default();
        counter.set_total(total);
        counter
    }

    fn set_total(&self, total: u64) {
        self.total.store(total, Ordering::Relaxed);
    }

    fn add(&self, bytes: u64) {
        self.done.fetch_add(bytes, Ordering::Relaxed);
    }

    fn advance_to(&self, bytes: u64) {
        self.done.fetch_max(bytes, Ordering::Relaxed);
    }

    fn snapshot(&self) -> (u64, u64) {
        let total = self.total.load(Ordering::Relaxed);
        let done = self.done.load(Ordering::Relaxed);
        (if total > 0 { done.min(total) } else { done }, total)
    }
}

/// Maps a phase's byte progress onto the overall 0-100 transfer percentage.
#[derive(Clone, Copy)]
struct ProgressPhase {
    status: &'static str,
    start: u8,
    end: u8,
    finished: Option<(&'static str, u8)>,
}

impl ProgressPhase {
    const ARCHIVING: Self = Self {
        status: "archiving",
        start: 0,
        end: ARCHIVE_READY_PROGRESS - 1,
        finished: None,
    };

    /// Once every byte has been streamed, the target daemon is verifying and
    /// unpacking the archive while the final chunk request is still open.
    const PUSHING: Self = Self {
        status: "transferring",
        start: ARCHIVE_READY_PROGRESS,
        end: 95,
        finished: Some(("extracting", 96)),
    };

    const EXTRACTING: Self = Self {
        status: "extracting",
        start: 96,
        end: 99,
        finished: None,
    };

    fn resolve(&self, done: u64, total: u64) -> (&'static str, u8) {
        if total > 0 && done >= total {
            return self.finished.unwrap_or((self.status, self.end));
        }

        let span = u128::from(self.end.saturating_sub(self.start));
        let advanced = if total == 0 {
            0
        } else {
            (span * u128::from(done) / u128::from(total)) as u8
        };

        (
            self.status,
            self.start.saturating_add(advanced).min(self.end),
        )
    }
}

/// Reports a phase's progress to the panel from a single task, so callbacks
/// are strictly sequential and never arrive out of order.
struct ProgressReporter {
    stop: CancellationToken,
    handle: JoinHandle<()>,
}

impl ProgressReporter {
    fn spawn(
        config: DaemonConfig,
        server_id: u64,
        transfer_id: u64,
        phase: ProgressPhase,
        counter: Arc<ProgressCounter>,
    ) -> Self {
        let stop = CancellationToken::new();
        let task_stop = stop.clone();
        let handle = tokio::spawn(async move {
            run_progress_reporter(config, server_id, transfer_id, phase, counter, task_stop).await;
        });

        Self { stop, handle }
    }

    async fn stop(self) {
        self.stop.cancel();
        let _ = self.handle.await;
    }
}

async fn run_progress_reporter(
    config: DaemonConfig,
    server_id: u64,
    transfer_id: u64,
    phase: ProgressPhase,
    counter: Arc<ProgressCounter>,
    stop: CancellationToken,
) {
    let mut ticker = tokio::time::interval(PROGRESS_REPORT_INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticker.tick().await;

    let mut last_done = counter.snapshot().0;
    let mut last_sample = Instant::now();
    let mut rate = 0.0_f64;
    let mut last_reported: Option<(u64, &'static str)> = None;
    let mut idle_ticks = 0_u32;

    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            _ = ticker.tick() => {}
        }

        let (done, total) = counter.snapshot();
        let now = Instant::now();
        let elapsed = now.duration_since(last_sample).as_secs_f64();
        if elapsed > 0.0 {
            let instant_rate = done.saturating_sub(last_done) as f64 / elapsed;
            rate = if rate == 0.0 {
                instant_rate
            } else {
                PROGRESS_RATE_SMOOTHING * instant_rate + (1.0 - PROGRESS_RATE_SMOOTHING) * rate
            };
        }
        last_done = done;
        last_sample = now;

        if total == 0 {
            continue;
        }

        let (status, progress) = phase.resolve(done, total);
        if last_reported == Some((done, status)) {
            idle_ticks += 1;
            if idle_ticks < PROGRESS_HEARTBEAT_TICKS {
                continue;
            }
        }
        idle_ticks = 0;
        last_reported = Some((done, status));

        if let Err(error) = notify_transfer_status(TransferStatusUpdate {
            config: &config,
            server_id,
            transfer_id,
            status,
            progress,
            archive_size: 0,
            archive_sha256: None,
            error: None,
            metrics: Some(TransferMetrics {
                bytes_done: done,
                bytes_total: total,
                bytes_per_second: rate.round() as u64,
            }),
            timeout: PROGRESS_NOTIFY_TIMEOUT,
        })
        .await
        {
            warn!(server_id, transfer_id, error = %error, "failed to report transfer progress");
        }
    }
}

async fn notify_transfer_status(update: TransferStatusUpdate<'_>) -> Result<()> {
    notify_transfer_status_once(&update)
        .await
        .map_err(|(error, _)| error)
}

async fn notify_transfer_status_with_retry(
    update: &TransferStatusUpdate<'_>,
    max_attempts: u32,
) -> Result<()> {
    let attempts = max_attempts.max(1);
    let mut last_error: Option<anyhow::Error> = None;

    for attempt in 1..=attempts {
        match notify_transfer_status_once(update).await {
            Ok(()) => return Ok(()),
            Err((error, retryable)) => {
                if !retryable || attempt >= attempts {
                    return Err(error);
                }
                warn!(
                    server_id = update.server_id,
                    transfer_id = update.transfer_id,
                    status = update.status,
                    attempt,
                    max_attempts = attempts,
                    error = %error,
                    "retrying panel runtime callback after transient failure"
                );
                last_error = Some(error);
                let delay = Duration::from_secs(u64::from(1_u32 << (attempt - 1)).min(8));
                tokio::time::sleep(delay).await;
            }
        }
    }

    Err(last_error.unwrap_or_else(|| anyhow!("Panel runtime callback failed")))
}

async fn notify_transfer_status_once(
    update: &TransferStatusUpdate<'_>,
) -> std::result::Result<(), (anyhow::Error, bool)> {
    let panel_url = update.config.panel.url.trim_end_matches('/');
    let daemon_secret = update
        .config
        .panel
        .daemon_secret
        .as_deref()
        .context("missing daemon secret")
        .map_err(|error| (error, false))?;

    let response = crate::http::client()
        .post(format!(
            "{panel_url}/api/daemon/servers/{}/runtime",
            update.server_id
        ))
        .bearer_auth(daemon_secret)
        .json(&serde_json::json!({
            "uuid": update.config.daemon.uuid,
            "version": env!("CARGO_PKG_VERSION"),
            "protocol_version": PROTOCOL_VERSION,
            "status": null,
            "transfer_id": update.transfer_id,
            "transfer_status": update.status,
            "transfer_progress": update.progress,
            "transfer_archive_size": (update.archive_size > 0).then_some(update.archive_size),
            "transfer_archive_sha256": update.archive_sha256,
            "transfer_error": update.error,
            "transfer_bytes_done": update.metrics.map(|m| m.bytes_done),
            "transfer_bytes_total": update.metrics.map(|m| m.bytes_total),
            "transfer_bytes_per_second": update.metrics.map(|m| m.bytes_per_second),
        }))
        .timeout(update.timeout)
        .send()
        .await
        .map_err(|error| (anyhow::Error::from(error), true))?;

    let status = response.status();
    if !status.is_success() {
        let retryable = status.is_server_error()
            || matches!(
                status,
                reqwest::StatusCode::REQUEST_TIMEOUT | reqwest::StatusCode::TOO_MANY_REQUESTS
            );
        return Err((
            anyhow!("Panel runtime callback returned HTTP {status}"),
            retryable,
        ));
    }

    Ok(())
}

fn volume_has_existing_files(volume_path: &Path) -> Result<bool> {
    match Dir::open(volume_path) {
        Ok(dir) => Ok(!dir.entries()?.is_empty()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn is_valid_transfer_target_url(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https")
        && parsed.host_str().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.fragment().is_none()
}

fn normalize_sha256_hex(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&SHA256, bytes);
    let mut out = [0_u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::symlink;
    use std::sync::Arc;

    use axum::extract::State as AxumState;
    use axum::routing::{get, post};
    use axum::{Json as AxumJson, Router};
    use serde_json::{Value, json};
    use tempfile::tempdir;
    use tokio::sync::{Mutex as AsyncMutex, watch};

    use super::*;
    use crate::config::{
        DaemonSection, DockerSection, LogFormat, LoggingSection, PanelSection, RuntimeSection,
    };
    use crate::server_registry::{
        ManagedServerAllocation, ManagedServerCargo, ManagedServerLimits, ManagedServerUser,
    };

    fn test_config(node_id: u64, daemon_uuid: &str, panel_url: &str) -> DaemonConfig {
        DaemonConfig {
            daemon: DaemonSection {
                name: format!("node-{node_id}"),
                uuid: daemon_uuid.to_string(),
                tick_interval: Duration::from_secs(30),
                shutdown_timeout: Duration::from_secs(30),
                allow_private_webhooks: false,
                allow_private_downloads: false,
                allowed_origins: Vec::new(),
                trusted_proxies: Vec::new(),
            },
            panel: PanelSection {
                url: panel_url.to_string(),
                configuration_token: None,
                daemon_secret: Some("panel-daemon-secret".to_string()),
                daemon_callback_token: Some(format!("callback-token-{node_id}")),
                node_id: Some(node_id),
            },
            logging: LoggingSection {
                level: "info".to_string(),
                format: LogFormat::Pretty,
                file: String::new(),
                file_max_mib: 20,
                file_keep: 5,
            },
            runtime: RuntimeSection { worker_threads: 1 },
            node: None,
            docker: DockerSection::default(),
        }
    }

    fn test_server_record(
        server_id: u64,
        node_id: u64,
        disk_mib: u64,
        status: &str,
    ) -> ManagedServerRecord {
        ManagedServerRecord {
            id: server_id,
            node_id,
            name: format!("Server {server_id}"),
            status: status.to_string(),
            volume_path: format!("volumes/{server_id}"),
            created_at: "2026-12-01T00:00:00Z".to_string(),
            updated_at: "2026-12-01T00:00:00Z".to_string(),
            docker_image: None,
            allocation: ManagedServerAllocation {
                id: node_id * 100 + 1,
                bind_ip: "0.0.0.0".to_string(),
                port: 25565,
                ip_alias: None,
            },
            allocations: vec![ManagedServerAllocation {
                id: node_id * 100 + 1,
                bind_ip: "0.0.0.0".to_string(),
                port: 25565,
                ip_alias: None,
            }],
            interconnects: vec![],
            firewall_rules: vec![],
            workflows: vec![],
            container_id: None,
            last_error: None,
            suspended: false,
            mounts: Vec::new(),
            user: ManagedServerUser {
                id: 1,
                name: "Test".to_string(),
                email: "test@example.com".to_string(),
            },
            limits: ManagedServerLimits {
                memory_mib: 1024,
                cpu_limit: 100,
                disk_mib,
                cpu_pinning: String::new(),
                io_weight: 0,
            },
            cargo: ManagedServerCargo {
                id: 1,
                name: "Paper".to_string(),
                slug: "paper".to_string(),
                source_type: "pterodactyl".to_string(),
                startup_command: "java -jar server.jar".to_string(),
                config_files: "{}".to_string(),
                config_startup: "{}".to_string(),
                config_logs: "{}".to_string(),
                config_stop: "stop".to_string(),
                install_script: None,
                install_container: None,
                install_entrypoint: None,
                requires_privileged: false,
                features: vec![],
                docker_images: BTreeMap::new(),
                file_denylist: vec![],
                file_hidden_list: vec![],
                variables: vec![],
                definition: Value::Null,
            },
        }
    }

    fn test_server_payload_json(server_id: u64, node_id: u64, disk_mib: u64) -> Value {
        json!({
            "id": server_id,
            "node_id": node_id,
            "name": format!("Server {server_id}"),
            "status": "offline",
            "volume_path": format!("volumes/{server_id}"),
            "created_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-01T00:00:00Z",
            "docker_image": null,
            "allocation": {
                "id": node_id * 100 + 1,
                "bind_ip": "0.0.0.0",
                "port": 25565,
                "ip_alias": null
            },
            "allocations": [{
                "id": node_id * 100 + 1,
                "bind_ip": "0.0.0.0",
                "port": 25565,
                "ip_alias": null
            }],
            "user": {
                "id": 1,
                "name": "Test",
                "email": "test@example.com"
            },
            "limits": {
                "memory_mib": 1024,
                "cpu_limit": 100,
                "disk_mib": disk_mib
            },
            "cargo": {
                "id": 1,
                "name": "Paper",
                "slug": "paper",
                "source_type": "pterodactyl",
                "startup_command": "java -jar server.jar",
                "config_files": "{}",
                "config_startup": "{}",
                "config_logs": "{}",
                "config_stop": "stop",
                "install_script": null,
                "install_container": null,
                "install_entrypoint": null,
                "requires_privileged": false,
                "features": [],
                "docker_images": {},
                "file_denylist": [],
                "file_hidden_list": [],
                "variables": [],
                "definition": null
            },
            "firewall_rules": [],
            "interconnects": [],
            "workflows": []
        })
    }

    async fn spawn_daemon_router(
        root: &Path,
        config: DaemonConfig,
    ) -> (std::net::SocketAddr, ServerRegistry, TransferManager) {
        let registry = ServerRegistry::new(root.join("registry.db"));
        registry.initialize().unwrap();
        let (config_tx, config_rx) = watch::channel(config);
        let transfers = TransferManager::with_root(root.to_path_buf());
        let state = ApiState {
            config_rx,
            config_tx,
            server_registry: registry.clone(),
            transfers: transfers.clone(),
        };
        let router = super::super::build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        (addr, registry, transfers)
    }

    #[test]
    fn create_transfer_archive_preserves_symlinks_without_following_and_computes_sha256() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let secret = outside.path().join("host-secret.txt");
        std::fs::write(&secret, "TOP_SECRET_HOST_DATA").unwrap();
        std::fs::create_dir_all(outside.path().join("etc_dir")).unwrap();
        std::fs::write(outside.path().join("etc_dir/shadow"), "shadow").unwrap();

        let volume = root.path().join("volumes/1");
        let transfers = root.path().join("transfers");
        std::fs::create_dir_all(volume.join("world")).unwrap();
        std::fs::write(volume.join("server.properties"), "motd=Skyport\n").unwrap();
        std::fs::write(volume.join("world/level.dat"), b"level-bytes").unwrap();
        symlink(&secret, volume.join("secret-link")).unwrap();
        symlink(outside.path().join("etc_dir"), volume.join("dir-link")).unwrap();
        symlink(Path::new("../../etc/passwd"), volume.join("rel-link")).unwrap();
        symlink(
            Path::new("../nonexistent-target"),
            volume.join("dangling-link"),
        )
        .unwrap();

        let cancel = CancellationToken::new();
        let (archive_path, size, sha256) =
            create_test_archive(&volume, &transfers, 42, &cancel).unwrap();

        assert!(archive_path.exists());
        assert_eq!(std::fs::metadata(&archive_path).unwrap().len(), size);
        assert_eq!(sha256.len(), 64);

        let raw_bytes = std::fs::read(&archive_path).unwrap();
        assert_eq!(hex_encode(&sha256_bytes(&raw_bytes)), sha256);

        // No temp files remain in transfers/.
        let transfer_entries: Vec<_> = std::fs::read_dir(&transfers)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(transfer_entries, vec!["transfer-42.tar.gz"]);

        // Inspect tar entries: symlinks are stored as symlinks, outside contents never read.
        let file = std::fs::File::open(&archive_path).unwrap();
        let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(file));
        let mut seen = Vec::new();
        for entry in tar.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().to_string_lossy().into_owned();
            let kind = entry.header().entry_type();
            if kind.is_symlink() {
                let target = entry
                    .link_name()
                    .unwrap()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                seen.push((path, "symlink".to_string(), target));
            } else if kind.is_file() {
                let mut content = String::new();
                entry.read_to_string(&mut content).unwrap();
                assert!(!content.contains("TOP_SECRET_HOST_DATA"));
                assert!(!content.contains("shadow"));
                seen.push((path, "file".to_string(), content));
            }
        }

        assert!(
            seen.iter()
                .any(|(p, k, _)| p == "secret-link" && k == "symlink")
        );
        assert!(
            seen.iter()
                .any(|(p, k, _)| p == "dir-link" && k == "symlink")
        );
        assert!(
            seen.iter()
                .any(|(p, k, t)| p == "rel-link" && k == "symlink" && t == "../../etc/passwd")
        );
        assert!(seen.iter().any(|(p, k, t)| p == "dangling-link"
            && k == "symlink"
            && t == "../nonexistent-target"));
        assert!(
            seen.iter()
                .any(|(p, k, c)| p == "server.properties" && k == "file" && c == "motd=Skyport\n")
        );
        assert!(!seen.iter().any(|(p, _, _)| p.contains("dir-link/shadow")));
    }

    #[test]
    fn create_transfer_archive_aborts_on_cancellation_and_leaves_no_files() {
        let root = tempdir().unwrap();
        let volume = root.path().join("volumes/1");
        let transfers = root.path().join("transfers");
        std::fs::create_dir_all(&volume).unwrap();
        std::fs::write(volume.join("data.bin"), vec![1u8; 1024]).unwrap();

        let cancel = CancellationToken::new();
        cancel.cancel();

        let err = create_test_archive(&volume, &transfers, 99, &cancel).unwrap_err();
        assert!(err.to_string().contains("cancelled"));
        assert_eq!(std::fs::read_dir(&transfers).unwrap().count(), 0);
    }

    #[test]
    fn cleanup_orphaned_transfers_removes_stale_archives_and_staging_dirs() {
        let root = tempdir().unwrap();
        let transfers_dir = root.path().join("transfers");
        let staging_dir = root
            .path()
            .join("volumes")
            .join(STAGING_DIR_NAME)
            .join("stage-deadbeef");
        std::fs::create_dir_all(&transfers_dir).unwrap();
        std::fs::create_dir_all(&staging_dir).unwrap();
        std::fs::write(transfers_dir.join("transfer-1.tar.gz"), b"orphan").unwrap();
        std::fs::write(
            transfers_dir.join(".tmp-transfer-2-abcd.tar.gz"),
            b"partial",
        )
        .unwrap();
        std::fs::write(staging_dir.join(".incoming-transfer.tar.gz"), b"staged").unwrap();

        cleanup_orphaned_transfers_in(root.path());

        assert_eq!(std::fs::read_dir(&transfers_dir).unwrap().count(), 0);
        assert_eq!(
            std::fs::read_dir(root.path().join("volumes").join(STAGING_DIR_NAME))
                .unwrap()
                .count(),
            0
        );
    }

    #[tokio::test]
    async fn power_actions_are_rejected_while_server_is_transferring() {
        let root = tempdir().unwrap();
        let uuid = "550e8400-e29b-41d4-a716-446655440001";
        let config = test_config(1, uuid, "http://127.0.0.1:9");
        let (addr, registry, _) = spawn_daemon_router(root.path(), config).await;

        let server = test_server_record(10, 1, 1024, "transferring");
        registry.upsert_server(&server).unwrap();

        let resp = reqwest::Client::new()
            .post(format!("http://{addr}/api/daemon/servers/10/power"))
            .bearer_auth("callback-token-1")
            .json(&json!({
                "uuid": uuid,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "signal": "start"
            }))
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: Value = resp.json().await.unwrap();
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("transfer is in progress")
        );
    }

    #[tokio::test]
    async fn target_receive_enforces_tokens_checksums_zip_slip_quota_and_live_server_protection() {
        let src_root = tempdir().unwrap();
        let dst_root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let dst_uuid = "550e8400-e29b-41d4-a716-446655440002";
        let config = test_config(2, dst_uuid, "http://127.0.0.1:9");
        let (dst_addr, dst_registry, _) = spawn_daemon_router(dst_root.path(), config).await;
        let client = reqwest::Client::new();

        // Prepare a valid archive.
        let src_vol = src_root.path().join("volumes/20");
        std::fs::create_dir_all(&src_vol).unwrap();
        std::fs::write(src_vol.join("hello.txt"), "world").unwrap();
        let (_, archive_size, archive_sha) = create_test_archive(
            &src_vol,
            &src_root.path().join("transfers"),
            501,
            &CancellationToken::new(),
        )
        .unwrap();
        let archive_bytes =
            std::fs::read(src_root.path().join("transfers/transfer-501.tar.gz")).unwrap();

        // 1. Refuse clobbering an already-live server on target node.
        dst_registry
            .upsert_server(&test_server_record(99, 2, 1024, "offline"))
            .unwrap();
        let clash_resp = client
            .post(format!("http://{dst_addr}/api/daemon/servers/99/transfer"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "prepare",
                "transfer_id": 500,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
                "transfer_token": "a".repeat(64),
                "expected_size": archive_size,
                "archive_sha256": archive_sha,
                "server": test_server_payload_json(99, 2, 1024),
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(clash_resp.status(), reqwest::StatusCode::CONFLICT);

        // 2. Prepare server 20 cleanly.
        let token = "tok_0123456789abcdef0123456789abcdef0123456789abcdef";
        let prep_resp = client
            .post(format!("http://{dst_addr}/api/daemon/servers/20/transfer"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "prepare",
                "transfer_id": 501,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
                "transfer_token": token,
                "expected_size": archive_size,
                "archive_sha256": archive_sha,
                "server": test_server_payload_json(20, 2, 1024),
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(prep_resp.status(), reqwest::StatusCode::OK);

        // 3. Missing or mismatched protocol header must fail closed with 422 without burning token.
        let missing_proto_resp = client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/20/transfer/receive"
            ))
            .bearer_auth(token)
            .header("X-Skyport-Transfer-Id", "501")
            .body(archive_bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(
            missing_proto_resp.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );

        let wrong_proto_resp = client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/20/transfer/receive"
            ))
            .bearer_auth(token)
            .header("X-Skyport-Transfer-Id", "501")
            .header(
                "X-Skyport-Protocol-Version",
                (PROTOCOL_VERSION + 1).to_string(),
            )
            .body(archive_bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(
            wrong_proto_resp.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );

        // Invalid token must be rejected without burning the real token.
        let bad_tok_resp = client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/20/transfer/receive"
            ))
            .bearer_auth("wrong-token")
            .header("X-Skyport-Transfer-Id", "501")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .body(archive_bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(bad_tok_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Wrong server_id must be rejected.
        let wrong_srv_resp = client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/21/transfer/receive"
            ))
            .bearer_auth(token)
            .header("X-Skyport-Transfer-Id", "501")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .body(archive_bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_srv_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 4. Valid token with tampered body -> checksum mismatch (422) & single-use token consumed.
        let mut tampered = archive_bytes.clone();
        tampered[0] ^= 0xff;
        let bad_sum_resp = client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/20/transfer/receive"
            ))
            .bearer_auth(token)
            .header("X-Skyport-Transfer-Id", "501")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .body(tampered)
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad_sum_resp.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );
        assert!(dst_registry.get_server(20).unwrap().is_none());
        assert!(!dst_root.path().join("volumes/20").exists());

        // 5. Reusing the single-use token must fail with 401.
        let reuse_resp = client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/20/transfer/receive"
            ))
            .bearer_auth(token)
            .header("X-Skyport-Transfer-Id", "501")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .body(archive_bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(reuse_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 6. Zip-slip / traversal archive must be rejected safely.
        let evil_archive_path = src_root.path().join("evil.tar.gz");
        {
            let encoder = GzEncoder::new(
                std::fs::File::create(&evil_archive_path).unwrap(),
                Compression::fast(),
            );
            let mut builder = tar::Builder::new(encoder);
            let mut header = tar::Header::new_old();
            let p = b"../escaped.txt";
            header.as_old_mut().name[..p.len()].copy_from_slice(p);
            header.set_size(4);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder.append(&header, &b"evil"[..]).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let evil_bytes = std::fs::read(&evil_archive_path).unwrap();
        let evil_sha = hex_encode(&sha256_bytes(&evil_bytes));
        let evil_token = "evil_0123456789abcdef0123456789abcdef0123456789abcdef";

        client
            .post(format!("http://{dst_addr}/api/daemon/servers/22/transfer"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "prepare",
                "transfer_id": 502,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
                "transfer_token": evil_token,
                "expected_size": evil_bytes.len() as u64,
                "archive_sha256": evil_sha,
                "server": test_server_payload_json(22, 2, 1024),
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let evil_resp = client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/22/transfer/receive"
            ))
            .bearer_auth(evil_token)
            .header("X-Skyport-Transfer-Id", "502")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .body(evil_bytes)
            .send()
            .await
            .unwrap();
        assert_eq!(
            evil_resp.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );
        assert!(dst_registry.get_server(22).unwrap().is_none());
        assert!(!outside.path().join("escaped.txt").exists());
        assert!(!dst_root.path().join("volumes/escaped.txt").exists());

        // 7. Quota enforcement: 1 MiB limit rejects > 1 MiB unpacked archive.
        let bomb_vol = src_root.path().join("volumes/23");
        std::fs::create_dir_all(&bomb_vol).unwrap();
        std::fs::write(bomb_vol.join("big.bin"), vec![0u8; 2 * 1024 * 1024]).unwrap();
        let (bomb_path, bomb_size, bomb_sha) = create_test_archive(
            &bomb_vol,
            &src_root.path().join("transfers"),
            503,
            &CancellationToken::new(),
        )
        .unwrap();
        let bomb_bytes = std::fs::read(&bomb_path).unwrap();
        let bomb_token = "bomb_0123456789abcdef0123456789abcdef0123456789abcdef";

        client
            .post(format!("http://{dst_addr}/api/daemon/servers/23/transfer"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "prepare",
                "transfer_id": 503,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
                "transfer_token": bomb_token,
                "expected_size": bomb_size,
                "archive_sha256": bomb_sha,
                "server": test_server_payload_json(23, 2, 1),
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let bomb_resp = client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/23/transfer/receive"
            ))
            .bearer_auth(bomb_token)
            .header("X-Skyport-Transfer-Id", "503")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .body(bomb_bytes)
            .send()
            .await
            .unwrap();
        assert_eq!(
            bomb_resp.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );
        let bomb_json: Value = bomb_resp.json().await.unwrap();
        assert_eq!(bomb_json["message"], QUOTA_EXCEEDED_MESSAGE);
        assert!(dst_registry.get_server(23).unwrap().is_none());
        assert!(!dst_root.path().join("volumes/23").exists());
    }

    #[tokio::test]
    async fn target_cancel_removes_unfinalized_server_but_preserves_finalized_server() {
        let src_root = tempdir().unwrap();
        let dst_root = tempdir().unwrap();
        let dst_uuid = "550e8400-e29b-41d4-a716-446655440003";
        let config = test_config(2, dst_uuid, "http://127.0.0.1:9");
        let (dst_addr, dst_registry, _) = spawn_daemon_router(dst_root.path(), config).await;
        let client = reqwest::Client::new();

        let src_vol = src_root.path().join("volumes/30");
        std::fs::create_dir_all(&src_vol).unwrap();
        std::fs::write(src_vol.join("data.txt"), "payload").unwrap();
        let (archive_path, archive_size, archive_sha) = create_test_archive(
            &src_vol,
            &src_root.path().join("transfers"),
            601,
            &CancellationToken::new(),
        )
        .unwrap();
        let archive_bytes = std::fs::read(&archive_path).unwrap();

        // Unfinalized receive -> cancel removes server & volume.
        let tok1 = "tok1_0123456789abcdef0123456789abcdef0123456789abcdef";
        client
            .post(format!("http://{dst_addr}/api/daemon/servers/30/transfer"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "prepare",
                "transfer_id": 601,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
                "transfer_token": tok1,
                "expected_size": archive_size,
                "archive_sha256": archive_sha,
                "server": test_server_payload_json(30, 2, 1024),
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/30/transfer/receive"
            ))
            .bearer_auth(tok1)
            .header("X-Skyport-Transfer-Id", "601")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .body(archive_bytes.clone())
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        assert!(dst_registry.get_server(30).unwrap().is_some());
        assert!(dst_root.path().join("volumes/30/data.txt").exists());

        client
            .post(format!("http://{dst_addr}/api/daemon/servers/30/transfer"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "cancel",
                "transfer_id": 601,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        assert!(dst_registry.get_server(30).unwrap().is_none());
        assert!(!dst_root.path().join("volumes/30").exists());

        // Finalized via /servers/sync -> late cancel must NOT delete the live server.
        let tok2 = "tok2_0123456789abcdef0123456789abcdef0123456789abcdef";
        client
            .post(format!("http://{dst_addr}/api/daemon/servers/31/transfer"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "prepare",
                "transfer_id": 602,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
                "transfer_token": tok2,
                "expected_size": archive_size,
                "archive_sha256": archive_sha,
                "server": test_server_payload_json(31, 2, 1024),
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/31/transfer/receive"
            ))
            .bearer_auth(tok2)
            .header("X-Skyport-Transfer-Id", "602")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .body(archive_bytes)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        client
            .post(format!("http://{dst_addr}/api/daemon/servers/sync"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "uuid": dst_uuid,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "server": test_server_payload_json(31, 2, 1024),
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        client
            .post(format!("http://{dst_addr}/api/daemon/servers/31/transfer"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "cancel",
                "transfer_id": 602,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        assert!(dst_registry.get_server(31).unwrap().is_some());
        assert!(dst_root.path().join("volumes/31/data.txt").exists());
    }

    #[tokio::test]
    async fn delete_server_clears_completed_incoming_transfer_for_subsequent_prepare() {
        let src_root = tempdir().unwrap();
        let dst_root = tempdir().unwrap();
        let dst_uuid = "550e8400-e29b-41d4-a716-446655440004";
        let config = test_config(2, dst_uuid, "http://127.0.0.1:9");
        let (dst_addr, dst_registry, _) = spawn_daemon_router(dst_root.path(), config).await;
        let client = reqwest::Client::new();

        let src_vol = src_root.path().join("volumes/32");
        std::fs::create_dir_all(&src_vol).unwrap();
        std::fs::write(src_vol.join("data.txt"), "payload").unwrap();
        let (archive_path, archive_size, archive_sha) = create_test_archive(
            &src_vol,
            &src_root.path().join("transfers"),
            603,
            &CancellationToken::new(),
        )
        .unwrap();
        let archive_bytes = std::fs::read(&archive_path).unwrap();

        let tok1 = "tok1_0123456789abcdef0123456789abcdef0123456789abcdef";
        client
            .post(format!("http://{dst_addr}/api/daemon/servers/32/transfer"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "prepare",
                "transfer_id": 603,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
                "transfer_token": tok1,
                "expected_size": archive_size,
                "archive_sha256": archive_sha,
                "server": test_server_payload_json(32, 2, 1024),
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/32/transfer/receive"
            ))
            .bearer_auth(tok1)
            .header("X-Skyport-Transfer-Id", "603")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .body(archive_bytes)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        assert!(dst_registry.get_server(32).unwrap().is_some());
        assert!(dst_root.path().join("volumes/32/data.txt").exists());

        // Delete without calling /api/daemon/servers/sync first.
        client
            .delete(format!("http://{dst_addr}/api/daemon/servers/32"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "uuid": dst_uuid,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        assert!(dst_registry.get_server(32).unwrap().is_none());
        volume_fs::remove_dir_tree(&dst_root.path().join("volumes/32")).unwrap();

        let tok2 = "tok2_0123456789abcdef0123456789abcdef0123456789abcdef";
        let response = client
            .post(format!("http://{dst_addr}/api/daemon/servers/32/transfer"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "prepare",
                "transfer_id": 604,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
                "transfer_token": tok2,
                "expected_size": archive_size,
                "archive_sha256": archive_sha,
                "server": test_server_payload_json(32, 2, 1024),
            }))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn end_to_end_transfer_between_two_daemon_routers_streams_verifies_and_unpacks() {
        let src_root = tempdir().unwrap();
        let dst_root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "do-not-read").unwrap();

        let callbacks: Arc<AsyncMutex<Vec<Value>>> = Arc::new(AsyncMutex::new(Vec::new()));
        let callbacks_clone = Arc::clone(&callbacks);

        let panel_router = Router::new()
            .route(
                "/api/daemon/servers/{server_id}/runtime",
                post(
                    |AxumState(cb): AxumState<Arc<AsyncMutex<Vec<Value>>>>,
                     AxumJson(body): AxumJson<Value>| async move {
                        cb.lock().await.push(body);
                        AxumJson(json!({"ok": true}))
                    },
                ),
            )
            .with_state(callbacks_clone);
        let panel_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let panel_addr = panel_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(panel_listener, panel_router).await.unwrap();
        });

        let panel_url = format!("http://{panel_addr}");
        let src_uuid = "550e8400-e29b-41d4-a716-446655440010";
        let dst_uuid = "550e8400-e29b-41d4-a716-446655440020";

        let (src_addr, src_registry, _) =
            spawn_daemon_router(src_root.path(), test_config(1, src_uuid, &panel_url)).await;
        let (dst_addr, dst_registry, _) =
            spawn_daemon_router(dst_root.path(), test_config(2, dst_uuid, &panel_url)).await;

        let server_id = 77;
        let transfer_id = 9001;
        src_registry
            .upsert_server(&test_server_record(server_id, 1, 1024, "offline"))
            .unwrap();

        let src_vol = src_root.path().join("volumes/77");
        std::fs::create_dir_all(src_vol.join("plugins")).unwrap();
        std::fs::write(src_vol.join("server.properties"), "motd=Transferred\n").unwrap();
        std::fs::write(src_vol.join("plugins/config.yml"), "enabled: true\n").unwrap();
        symlink(outside.path().join("secret"), src_vol.join("host-link")).unwrap();

        let client = reqwest::Client::new();

        // 1. Trigger archive on source daemon.
        client
            .post(format!(
                "http://{src_addr}/api/daemon/servers/{server_id}/transfer"
            ))
            .bearer_auth("callback-token-1")
            .json(&json!({
                "action": "archive",
                "transfer_id": transfer_id,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": src_uuid,
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        // Wait for source daemon to report "transferring" with size + sha256.
        let mut ready_cb: Option<Value> = None;
        for _ in 0..50 {
            let guard = callbacks.lock().await;
            if let Some(found) = guard.iter().find(|cb| {
                cb["transfer_status"] == "transferring" && cb["transfer_archive_sha256"].is_string()
            }) {
                ready_cb = Some(found.clone());
                break;
            }
            drop(guard);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let ready_cb = ready_cb.expect("source daemon did not report transferring callback");
        let expected_size = ready_cb["transfer_archive_size"].as_u64().unwrap();
        let archive_sha256 = ready_cb["transfer_archive_sha256"]
            .as_str()
            .unwrap()
            .to_string();

        // 2. Prepare target daemon with one-time token.
        let one_time_token = "e2e_one_time_token_0123456789abcdef0123456789abcdef";
        client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/{server_id}/transfer"
            ))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "prepare",
                "transfer_id": transfer_id,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
                "transfer_token": one_time_token,
                "expected_size": expected_size,
                "archive_sha256": archive_sha256,
                "server": test_server_payload_json(server_id, 2, 1024),
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        // 3. Instruct source daemon to push to target daemon.
        client
            .post(format!("http://{src_addr}/api/daemon/servers/{server_id}/transfer"))
            .bearer_auth("callback-token-1")
            .json(&json!({
                "action": "push",
                "transfer_id": transfer_id,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": src_uuid,
                "target_url": format!("http://{dst_addr}/api/daemon/servers/{server_id}/transfer/receive"),
                "transfer_token": one_time_token,
                "target_protocol_version": PROTOCOL_VERSION,
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        // 4. Wait for source daemon to report "completed".
        let mut completed = false;
        for _ in 0..50 {
            let guard = callbacks.lock().await;
            if guard.iter().any(|cb| cb["transfer_status"] == "completed") {
                completed = true;
                break;
            }
            drop(guard);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(completed, "source daemon did not report completed transfer");

        // 5. Verify target server registry, target volume contents, symlink preservation, and source cleanup.
        let target_server = dst_registry.get_server(server_id).unwrap().unwrap();
        assert_eq!(target_server.node_id, 2);
        assert_eq!(target_server.status, "offline");

        let dst_vol = dst_root.path().join("volumes/77");
        assert_eq!(
            std::fs::read_to_string(dst_vol.join("server.properties")).unwrap(),
            "motd=Transferred\n"
        );
        assert_eq!(
            std::fs::read_to_string(dst_vol.join("plugins/config.yml")).unwrap(),
            "enabled: true\n"
        );
        assert_eq!(
            std::fs::read_link(dst_vol.join("host-link")).unwrap(),
            outside.path().join("secret")
        );
        assert!(
            !src_root
                .path()
                .join(format!("transfers/transfer-{transfer_id}.tar.gz"))
                .exists()
        );
    }

    #[tokio::test]
    async fn zero_disk_mib_allows_unlimited_receive_and_source_cancel_restores_offline() {
        let src_root = tempdir().unwrap();
        let dst_root = tempdir().unwrap();
        let src_uuid = "550e8400-e29b-41d4-a716-446655440030";
        let dst_uuid = "550e8400-e29b-41d4-a716-446655440031";
        let (src_addr, src_registry, _) = spawn_daemon_router(
            src_root.path(),
            test_config(1, src_uuid, "http://127.0.0.1:9"),
        )
        .await;
        let (dst_addr, dst_registry, _) = spawn_daemon_router(
            dst_root.path(),
            test_config(2, dst_uuid, "http://127.0.0.1:9"),
        )
        .await;

        let client = reqwest::Client::new();

        // disk_mib == 0 allows 2 MiB unpack cleanly.
        let src_vol = src_root.path().join("volumes/88");
        std::fs::create_dir_all(&src_vol).unwrap();
        std::fs::write(src_vol.join("big.bin"), vec![7u8; 2 * 1024 * 1024]).unwrap();
        let (archive_path, archive_size, archive_sha) = create_test_archive(
            &src_vol,
            &src_root.path().join("transfers"),
            801,
            &CancellationToken::new(),
        )
        .unwrap();
        let archive_bytes = std::fs::read(&archive_path).unwrap();
        let token = "unlim_0123456789abcdef0123456789abcdef0123456789abcdef";

        client
            .post(format!("http://{dst_addr}/api/daemon/servers/88/transfer"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "prepare",
                "transfer_id": 801,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
                "transfer_token": token,
                "expected_size": archive_size,
                "archive_sha256": archive_sha,
                "server": test_server_payload_json(88, 2, 0),
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/88/transfer/receive"
            ))
            .bearer_auth(token)
            .header("X-Skyport-Transfer-Id", "801")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .body(archive_bytes)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        assert!(dst_registry.get_server(88).unwrap().is_some());
        assert_eq!(
            std::fs::metadata(dst_root.path().join("volumes/88/big.bin"))
                .unwrap()
                .len(),
            2 * 1024 * 1024
        );

        // Source cancel deletes transfer archive and restores transferring server to offline.
        src_registry
            .upsert_server(&test_server_record(88, 1, 0, "transferring"))
            .unwrap();
        assert!(archive_path.exists());

        client
            .post(format!("http://{src_addr}/api/daemon/servers/88/transfer"))
            .bearer_auth("callback-token-1")
            .json(&json!({
                "action": "cancel",
                "transfer_id": 801,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": src_uuid,
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        assert!(!archive_path.exists());
        assert_eq!(
            src_registry.get_server_status(88).unwrap().as_deref(),
            Some("offline")
        );
    }

    #[tokio::test]
    async fn handle_transfer_rejects_unauthorized_before_action_and_rejects_unknown_action() {
        let root = tempdir().unwrap();
        let uuid = "550e8400-e29b-41d4-a716-446655440040";
        let (addr, _, _) =
            spawn_daemon_router(root.path(), test_config(1, uuid, "http://127.0.0.1:9")).await;
        let client = reqwest::Client::new();

        // Missing auth fails with 401 even if prepare fields are missing.
        let unauth = client
            .post(format!("http://{addr}/api/daemon/servers/1/transfer"))
            .json(&json!({
                "action": "prepare",
                "transfer_id": 1,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": uuid,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Unknown action returns 422 JSON error.
        let unknown = client
            .post(format!("http://{addr}/api/daemon/servers/1/transfer"))
            .bearer_auth("callback-token-1")
            .json(&json!({
                "action": "bogus",
                "transfer_id": 1,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": uuid,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(unknown.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: Value = unknown.json().await.unwrap();
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("Invalid transfer action payload")
        );
    }

    #[tokio::test]
    async fn chunked_transfer_steps_down_on_413_and_validates_chunk_offsets() {
        use axum::extract::Request as AxumRequest;
        use axum::response::IntoResponse;
        use std::sync::atomic::AtomicUsize;

        let src_root = tempdir().unwrap();
        let dst_root = tempdir().unwrap();
        let dst_uuid = "550e8400-e29b-41d4-a716-446655440050";
        let (dst_addr, dst_registry, _) = spawn_daemon_router(
            dst_root.path(),
            test_config(2, dst_uuid, "http://127.0.0.1:9"),
        )
        .await;

        // Build an archive whose compressed size exceeds the simulated 512 KiB proxy limit.
        let src_vol = src_root.path().join("volumes/91");
        std::fs::create_dir_all(&src_vol).unwrap();
        let mut pseudo_random = vec![0_u8; 1500 * 1024];
        let mut state_rng: u64 = 0x9e37_79b9_7f4a_7c15;
        for byte in &mut pseudo_random {
            state_rng ^= state_rng << 13;
            state_rng ^= state_rng >> 7;
            state_rng ^= state_rng << 17;
            *byte = (state_rng >> 24) as u8;
        }
        std::fs::write(src_vol.join("world.bin"), &pseudo_random).unwrap();

        let (archive_path, archive_size, archive_sha) = create_test_archive(
            &src_vol,
            &src_root.path().join("transfers"),
            901,
            &CancellationToken::new(),
        )
        .unwrap();
        assert!(
            archive_size > 512 * 1024,
            "compressed archive ({archive_size} bytes) must exceed 512 KiB proxy cap"
        );

        let client = reqwest::Client::new();
        let token = "chunk_0123456789abcdef0123456789abcdef0123456789abcdef";

        client
            .post(format!("http://{dst_addr}/api/daemon/servers/91/transfer"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "prepare",
                "transfer_id": 901,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
                "transfer_token": token,
                "expected_size": archive_size,
                "archive_sha256": archive_sha,
                "server": test_server_payload_json(91, 2, 0),
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        // Out-of-order chunk offset or mismatched total size must fail without leaking state,
        // so test them against a separate prepared transfer first.
        let bad_token = "badch_0123456789abcdef0123456789abcdef0123456789abcdef";
        client
            .post(format!("http://{dst_addr}/api/daemon/servers/92/transfer"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "prepare",
                "transfer_id": 902,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
                "transfer_token": bad_token,
                "expected_size": archive_size,
                "archive_sha256": archive_sha,
                "server": test_server_payload_json(92, 2, 0),
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let bad_offset_resp = client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/92/transfer/receive"
            ))
            .bearer_auth(bad_token)
            .header("X-Skyport-Transfer-Id", "902")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .header("X-Skyport-Transfer-Offset", "10")
            .header("X-Skyport-Transfer-Total-Size", archive_size.to_string())
            .body(vec![1_u8; 16])
            .send()
            .await
            .unwrap();
        assert_eq!(bad_offset_resp.status(), reqwest::StatusCode::CONFLICT);

        let bad_total_resp = client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/92/transfer/receive"
            ))
            .bearer_auth(bad_token)
            .header("X-Skyport-Transfer-Id", "902")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .header("X-Skyport-Transfer-Offset", "0")
            .header(
                "X-Skyport-Transfer-Total-Size",
                (archive_size + 1).to_string(),
            )
            .body(vec![1_u8; 16])
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad_total_resp.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );

        // Simulate a reverse proxy enforcing a strict 512 KiB request body limit (HTTP 413).
        let rejected_413_count = Arc::new(AtomicUsize::new(0));
        let forwarded_chunk_count = Arc::new(AtomicUsize::new(0));
        let rejected_clone = Arc::clone(&rejected_413_count);
        let forwarded_clone = Arc::clone(&forwarded_chunk_count);

        let proxy_app = Router::new()
            .route(
                "/api/daemon/servers/{server_id}/transfer/receive",
                post(move |AxumPath(srv): AxumPath<u64>, req: AxumRequest| {
                    let rejected = Arc::clone(&rejected_clone);
                    let forwarded = Arc::clone(&forwarded_clone);
                    async move {
                        let content_len = req
                            .headers()
                            .get(header::CONTENT_LENGTH)
                            .and_then(|v| v.to_str().ok())
                            .and_then(|v| v.parse::<u64>().ok())
                            .unwrap_or(0);
                        if content_len > 512 * 1024 {
                            rejected.fetch_add(1, Ordering::Relaxed);
                            return (StatusCode::PAYLOAD_TOO_LARGE, "413 Payload Too Large")
                                .into_response();
                        }
                        forwarded.fetch_add(1, Ordering::Relaxed);
                        let mut fwd_req = reqwest::Client::new().post(format!(
                            "http://{dst_addr}/api/daemon/servers/{srv}/transfer/receive"
                        ));
                        for (name, val) in req.headers() {
                            if name != header::HOST {
                                fwd_req = fwd_req.header(name, val);
                            }
                        }
                        let bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                            .await
                            .unwrap();
                        let resp = fwd_req.body(bytes).send().await.unwrap();
                        let status = resp.status();
                        let text = resp.text().await.unwrap_or_default();
                        (status, text).into_response()
                    }
                }),
            )
            .merge(status_forwarding_routes(dst_addr));
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(proxy_listener, proxy_app).await.unwrap();
        });

        let push_params = PushTaskParams {
            registry: ServerRegistry::new(src_root.path().join("unused.db")),
            transfers: TransferManager::new(),
            config: test_config(
                1,
                "550e8400-e29b-41d4-a716-446655440051",
                "http://127.0.0.1:9",
            ),
            server_id: 91,
            transfer_id: 901,
            archive_path,
            archive_size,
            archive_sha256: archive_sha,
            target_url: format!("http://{proxy_addr}/api/daemon/servers/91/transfer/receive"),
            transfer_token: token.to_string(),
            cancel_token: CancellationToken::new(),
        };

        stream_archive_to_target(&push_params).await.unwrap();

        assert!(
            rejected_413_count.load(Ordering::Relaxed) >= 1,
            "proxy should have returned 413 on the oversized initial chunk"
        );
        assert!(
            forwarded_chunk_count.load(Ordering::Relaxed) >= 3,
            "transfer should have completed in multiple smaller chunks"
        );
        assert!(dst_registry.get_server(91).unwrap().is_some());
        assert_eq!(
            std::fs::read(dst_root.path().join("volumes/91/world.bin")).unwrap(),
            pseudo_random
        );
    }

    #[tokio::test]
    async fn chunked_transfer_steps_down_when_proxy_drains_body_and_returns_413() {
        use axum::extract::Request as AxumRequest;
        use axum::response::IntoResponse;
        use std::sync::atomic::AtomicUsize;

        let src_root = tempdir().unwrap();
        let dst_root = tempdir().unwrap();
        let dst_uuid = "550e8400-e29b-41d4-a716-446655440055";
        let (dst_addr, dst_registry, _) = spawn_daemon_router(
            dst_root.path(),
            test_config(2, dst_uuid, "http://127.0.0.1:9"),
        )
        .await;

        let src_vol = src_root.path().join("volumes/94");
        std::fs::create_dir_all(&src_vol).unwrap();
        let mut pseudo_random = vec![0_u8; 900 * 1024];
        let mut state_rng: u64 = 0x517c_c1b7_2722_0a95;
        for byte in &mut pseudo_random {
            state_rng ^= state_rng << 13;
            state_rng ^= state_rng >> 7;
            state_rng ^= state_rng << 17;
            *byte = (state_rng >> 24) as u8;
        }
        std::fs::write(src_vol.join("data.bin"), &pseudo_random).unwrap();

        let (archive_path, archive_size, archive_sha) = create_test_archive(
            &src_vol,
            &src_root.path().join("transfers"),
            904,
            &CancellationToken::new(),
        )
        .unwrap();
        assert!(archive_size > 512 * 1024);

        let token = "drain_0123456789abcdef0123456789abcdef0123456789abcdef";
        reqwest::Client::new()
            .post(format!("http://{dst_addr}/api/daemon/servers/94/transfer"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "prepare",
                "transfer_id": 904,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
                "transfer_token": token,
                "expected_size": archive_size,
                "archive_sha256": archive_sha,
                "server": test_server_payload_json(94, 2, 0),
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let rejected_413_count = Arc::new(AtomicUsize::new(0));
        let rejected_clone = Arc::clone(&rejected_413_count);

        let proxy_app = Router::new()
            .route(
                "/api/daemon/servers/{server_id}/transfer/receive",
                post(move |AxumPath(srv): AxumPath<u64>, req: AxumRequest| {
                    let rejected = Arc::clone(&rejected_clone);
                    async move {
                        let content_len = req
                            .headers()
                            .get(header::CONTENT_LENGTH)
                            .and_then(|v| v.to_str().ok())
                            .and_then(|v| v.parse::<u64>().ok())
                            .unwrap_or(0);
                        let headers = req.headers().clone();
                        let body_bytes = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
                            .await
                            .unwrap();
                        if content_len > 512 * 1024 {
                            rejected.fetch_add(1, Ordering::Relaxed);
                            return (StatusCode::PAYLOAD_TOO_LARGE, "413 Payload Too Large")
                                .into_response();
                        }
                        let mut fwd_req = reqwest::Client::new().post(format!(
                            "http://{dst_addr}/api/daemon/servers/{srv}/transfer/receive"
                        ));
                        for (name, val) in &headers {
                            if name != header::HOST {
                                fwd_req = fwd_req.header(name, val);
                            }
                        }
                        let resp = fwd_req.body(body_bytes).send().await.unwrap();
                        let status = resp.status();
                        let text = resp.text().await.unwrap_or_default();
                        (status, text).into_response()
                    }
                }),
            )
            .merge(status_forwarding_routes(dst_addr));
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(proxy_listener, proxy_app).await.unwrap();
        });

        let push_params = PushTaskParams {
            registry: ServerRegistry::new(src_root.path().join("unused.db")),
            transfers: TransferManager::new(),
            config: test_config(
                1,
                "550e8400-e29b-41d4-a716-446655440056",
                "http://127.0.0.1:9",
            ),
            server_id: 94,
            transfer_id: 904,
            archive_path,
            archive_size,
            archive_sha256: archive_sha,
            target_url: format!("http://{proxy_addr}/api/daemon/servers/94/transfer/receive"),
            transfer_token: token.to_string(),
            cancel_token: CancellationToken::new(),
        };

        stream_archive_to_target(&push_params).await.unwrap();

        assert!(rejected_413_count.load(Ordering::Relaxed) >= 1);
        assert!(dst_registry.get_server(94).unwrap().is_some());
        assert_eq!(
            std::fs::read(dst_root.path().join("volumes/94/data.bin")).unwrap(),
            pseudo_random
        );
    }

    #[tokio::test]
    async fn receive_transfer_accepts_single_shot_body_larger_than_api_json_limit() {
        let src_root = tempdir().unwrap();
        let dst_root = tempdir().unwrap();
        let dst_uuid = "550e8400-e29b-41d4-a716-446655440060";
        let (dst_addr, dst_registry, _) = spawn_daemon_router(
            dst_root.path(),
            test_config(2, dst_uuid, "http://127.0.0.1:9"),
        )
        .await;

        let src_vol = src_root.path().join("volumes/93");
        std::fs::create_dir_all(&src_vol).unwrap();
        let mut big_incompressible = vec![0_u8; 18 * 1024 * 1024];
        let mut state_rng: u64 = 0x1234_5678_9abc_def0;
        for byte in &mut big_incompressible {
            state_rng ^= state_rng << 13;
            state_rng ^= state_rng >> 7;
            state_rng ^= state_rng << 17;
            *byte = (state_rng >> 24) as u8;
        }
        std::fs::write(src_vol.join("region.mca"), &big_incompressible).unwrap();

        let (archive_path, archive_size, archive_sha) = create_test_archive(
            &src_vol,
            &src_root.path().join("transfers"),
            903,
            &CancellationToken::new(),
        )
        .unwrap();
        assert!(
            archive_size > super::super::MAX_API_JSON_BODY_BYTES as u64,
            "archive ({archive_size} bytes) must exceed 16 MiB JSON body limit"
        );

        let token = "big18_0123456789abcdef0123456789abcdef0123456789abcdef";
        let client = reqwest::Client::new();
        client
            .post(format!("http://{dst_addr}/api/daemon/servers/93/transfer"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "prepare",
                "transfer_id": 903,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
                "transfer_token": token,
                "expected_size": archive_size,
                "archive_sha256": archive_sha,
                "server": test_server_payload_json(93, 2, 0),
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let archive_bytes = std::fs::read(&archive_path).unwrap();
        let resp = client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/93/transfer/receive"
            ))
            .bearer_auth(token)
            .header("X-Skyport-Transfer-Id", "903")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .body(archive_bytes)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert!(dst_registry.get_server(93).unwrap().is_some());
        assert_eq!(
            std::fs::metadata(dst_root.path().join("volumes/93/region.mca"))
                .unwrap()
                .len(),
            big_incompressible.len() as u64
        );
    }

    #[test]
    fn progress_phase_maps_phase_bytes_onto_overall_percentage() {
        assert_eq!(ProgressPhase::ARCHIVING.resolve(0, 1000), ("archiving", 0));
        assert_eq!(
            ProgressPhase::ARCHIVING.resolve(500, 1000),
            ("archiving", 22)
        );
        assert_eq!(
            ProgressPhase::ARCHIVING.resolve(1000, 1000),
            ("archiving", 44)
        );

        assert_eq!(
            ProgressPhase::PUSHING.resolve(0, 1000),
            ("transferring", 45)
        );
        assert_eq!(
            ProgressPhase::PUSHING.resolve(500, 1000),
            ("transferring", 70)
        );
        assert_eq!(
            ProgressPhase::PUSHING.resolve(999, 1000),
            ("transferring", 94)
        );
        assert_eq!(
            ProgressPhase::PUSHING.resolve(1000, 1000),
            ("extracting", 96)
        );

        assert_eq!(
            ProgressPhase::PUSHING.resolve(u64::MAX - 1, u64::MAX),
            ("transferring", 94)
        );
    }

    #[test]
    fn archive_progress_counts_file_bytes_without_following_symlinks() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        std::fs::write(outside.path().join("huge"), vec![7_u8; 4096]).unwrap();

        let volume = root.path().join("volumes/5");
        let transfers = root.path().join("transfers");
        std::fs::create_dir_all(volume.join("world/region")).unwrap();
        std::fs::write(volume.join("server.properties"), vec![1_u8; 100]).unwrap();
        std::fs::write(volume.join("world/region/r.0.0.mca"), vec![2_u8; 2500]).unwrap();
        std::fs::create_dir_all(outside.path().join("plugins")).unwrap();
        std::fs::write(outside.path().join("plugins/host.jar"), vec![9_u8; 8192]).unwrap();

        // Direct file symlink, directory symlink, symlinked parent directory,
        // dangling link and relative traversal links must all be skipped.
        symlink(outside.path().join("huge"), volume.join("host-link")).unwrap();
        symlink(outside.path(), volume.join("dir-link")).unwrap();
        symlink(outside.path().join("plugins"), volume.join("plugins")).unwrap();
        symlink(
            Path::new("../nonexistent-target"),
            volume.join("dangling-link"),
        )
        .unwrap();
        symlink(
            Path::new("../../../etc"),
            volume.join("world/region/etc-link"),
        )
        .unwrap();
        symlink(Path::new("../../.."), volume.join("world/up-link")).unwrap();

        let cancel = CancellationToken::new();
        let root_dir = Dir::open(&volume).unwrap();
        assert_eq!(measure_volume_bytes(&root_dir, &cancel, 0).unwrap(), 2600);

        let progress = ProgressCounter::default();
        let (archive_path, _, _) =
            create_transfer_archive(&volume, &transfers, 5, &cancel, Some(&progress)).unwrap();

        assert_eq!(progress.snapshot(), (2600, 2600));

        let archive = std::fs::File::open(archive_path).unwrap();
        let mut entries = tar::Archive::new(flate2::read::GzDecoder::new(archive));
        let mut links = Vec::new();
        for entry in entries.entries().unwrap() {
            let entry = entry.unwrap();
            if entry.header().entry_type().is_symlink() {
                links.push(entry.path().unwrap().to_string_lossy().into_owned());
            } else {
                assert!(
                    !entry.path().unwrap().starts_with("plugins/"),
                    "archive must not descend through a symlinked parent directory"
                );
            }
        }
        links.sort();
        assert_eq!(
            links,
            [
                "dangling-link",
                "dir-link",
                "host-link",
                "plugins",
                "world/region/etc-link",
                "world/up-link"
            ]
        );
    }

    #[tokio::test]
    async fn progress_reporter_sends_sequential_monotonic_callbacks_with_metrics() {
        let callbacks: Arc<AsyncMutex<Vec<Value>>> = Arc::new(AsyncMutex::new(Vec::new()));
        let panel_router = Router::new()
            .route(
                "/api/daemon/servers/{server_id}/runtime",
                post(
                    |AxumState(cb): AxumState<Arc<AsyncMutex<Vec<Value>>>>,
                     AxumJson(body): AxumJson<Value>| async move {
                        cb.lock().await.push(body);
                        AxumJson(json!({"ok": true}))
                    },
                ),
            )
            .with_state(Arc::clone(&callbacks));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let panel_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, panel_router).await.unwrap();
        });

        let config = test_config(
            1,
            "550e8400-e29b-41d4-a716-446655440030",
            &format!("http://{panel_addr}"),
        );
        let counter = Arc::new(ProgressCounter::with_total(1000));
        let reporter = ProgressReporter::spawn(
            config,
            12,
            345,
            ProgressPhase::PUSHING,
            Arc::clone(&counter),
        );

        for sent in [250_u64, 600, 1000] {
            counter.advance_to(sent);
            tokio::time::sleep(PROGRESS_REPORT_INTERVAL + Duration::from_millis(150)).await;
        }
        reporter.stop().await;

        let received = callbacks.lock().await.clone();
        assert!(
            received.len() >= 3,
            "expected one callback per tick, got {received:?}"
        );

        let progress: Vec<u64> = received
            .iter()
            .map(|cb| cb["transfer_progress"].as_u64().unwrap())
            .collect();
        assert!(
            progress.windows(2).all(|pair| pair[0] <= pair[1]),
            "{progress:?}"
        );

        for cb in &received {
            assert_eq!(cb["transfer_id"], 345);
            assert_eq!(cb["transfer_bytes_total"], 1000);
            assert!(cb["transfer_bytes_per_second"].is_u64());
            assert!(cb["transfer_archive_size"].is_null());
        }

        let last = received.last().unwrap();
        assert_eq!(last["transfer_status"], "extracting");
        assert_eq!(last["transfer_progress"], 96);
        assert_eq!(last["transfer_bytes_done"], 1000);
        assert!(
            received
                .iter()
                .any(|cb| cb["transfer_status"] == "transferring"
                    && cb["transfer_bytes_per_second"].as_u64().unwrap() > 0)
        );
    }

    #[tokio::test]
    async fn completed_notification_retries_transient_panel_errors() {
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let panel_router = Router::new()
            .route(
                "/api/daemon/servers/{server_id}/runtime",
                post(
                    |AxumState(attempts): AxumState<Arc<std::sync::atomic::AtomicUsize>>| async move {
                        let current = attempts.fetch_add(1, Ordering::Relaxed) + 1;
                        if current < 3 {
                            (
                                StatusCode::BAD_GATEWAY,
                                AxumJson(json!({"message": "temporary upstream error"})),
                            )
                        } else {
                            (StatusCode::OK, AxumJson(json!({"ok": "true"})))
                        }
                    },
                ),
            )
            .with_state(Arc::clone(&attempts));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let panel_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, panel_router).await.unwrap();
        });

        let config = test_config(
            1,
            "550e8400-e29b-41d4-a716-446655440031",
            &format!("http://{panel_addr}"),
        );
        let update = TransferStatusUpdate {
            config: &config,
            server_id: 15,
            transfer_id: 400,
            status: "completed",
            progress: 100,
            archive_size: 1024,
            archive_sha256: Some(
                "0000000000000000000000000000000000000000000000000000000000000000",
            ),
            error: None,
            metrics: None,
            timeout: Duration::from_secs(5),
        };

        notify_transfer_status_with_retry(&update, 4)
            .await
            .expect("terminal callback should recover from transient 502 responses");
        assert_eq!(attempts.load(Ordering::Relaxed), 3);
    }

    fn create_test_archive(
        volume_path: &Path,
        transfers_dir: &Path,
        transfer_id: u64,
        cancel_token: &CancellationToken,
    ) -> Result<(PathBuf, u64, String)> {
        create_transfer_archive(volume_path, transfers_dir, transfer_id, cancel_token, None)
    }

    /// Status-probe route that mock reverse proxies mount so they forward
    /// `GET .../transfer/receive` like a real proxy would.
    fn status_forwarding_routes(dst_addr: std::net::SocketAddr) -> Router {
        Router::new().route(
            "/api/daemon/servers/{server_id}/transfer/receive",
            get(
                move |AxumPath(srv): AxumPath<u64>, headers: HeaderMap| async move {
                    forward_status_request(dst_addr, srv, headers).await
                },
            ),
        )
    }

    async fn forward_status_request(
        dst_addr: std::net::SocketAddr,
        server_id: u64,
        headers: HeaderMap,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;

        let mut request = reqwest::Client::new().get(format!(
            "http://{dst_addr}/api/daemon/servers/{server_id}/transfer/receive"
        ));
        for (name, value) in &headers {
            if name != header::HOST {
                request = request.header(name, value);
            }
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        (status, text).into_response()
    }

    /// Writes a pseudo-random (incompressible) file, archives it and prepares
    /// the target daemon. Returns the archive path, size and checksum.
    async fn prepare_proxy_transfer_fixture(
        src_root: &Path,
        dst_addr: std::net::SocketAddr,
        dst_uuid: &str,
        server_id: u64,
        transfer_id: u64,
        token: &str,
        bytes: usize,
    ) -> (PathBuf, u64, String, Vec<u8>) {
        let src_vol = src_root.join(format!("volumes/{server_id}"));
        std::fs::create_dir_all(&src_vol).unwrap();
        let mut data = vec![0_u8; bytes];
        let mut rng: u64 = 0x9e37_79b9_7f4a_7c15 ^ server_id;
        for byte in &mut data {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            *byte = (rng >> 24) as u8;
        }
        std::fs::write(src_vol.join("world.bin"), &data).unwrap();

        let (archive_path, archive_size, archive_sha) = create_test_archive(
            &src_vol,
            &src_root.join("transfers"),
            transfer_id,
            &CancellationToken::new(),
        )
        .unwrap();

        reqwest::Client::new()
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/{server_id}/transfer"
            ))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "prepare",
                "transfer_id": transfer_id,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
                "transfer_token": token,
                "expected_size": archive_size,
                "archive_sha256": archive_sha,
                "server": test_server_payload_json(server_id, 2, 0),
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        (archive_path, archive_size, archive_sha, data)
    }

    #[tokio::test]
    async fn transfer_survives_cloudflare_style_proxy_limits_gateway_errors_and_final_timeout() {
        use axum::extract::Request as AxumRequest;
        use axum::response::IntoResponse;
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        let src_root = tempdir().unwrap();
        let dst_root = tempdir().unwrap();
        let dst_uuid = "550e8400-e29b-41d4-a716-446655440061";
        let (dst_addr, dst_registry, _) = spawn_daemon_router(
            dst_root.path(),
            test_config(2, dst_uuid, "http://127.0.0.1:9"),
        )
        .await;

        let token = "cf_proxy_0123456789abcdef0123456789abcdef0123456789abcd";
        let (archive_path, archive_size, archive_sha, data) = prepare_proxy_transfer_fixture(
            src_root.path(),
            dst_addr,
            dst_uuid,
            95,
            905,
            token,
            2 * 1024 * 1024 + 4321,
        )
        .await;

        let rejected_413 = Arc::new(AtomicUsize::new(0));
        let injected_502 = Arc::new(AtomicBool::new(false));
        let injected_524 = Arc::new(AtomicBool::new(false));
        let (rejected, gateway, timeout) = (
            Arc::clone(&rejected_413),
            Arc::clone(&injected_502),
            Arc::clone(&injected_524),
        );

        let proxy_app = Router::new()
            .route(
                "/api/daemon/servers/{server_id}/transfer/receive",
                post(move |AxumPath(srv): AxumPath<u64>, req: AxumRequest| {
                    let (rejected, gateway, timeout) = (
                        Arc::clone(&rejected),
                        Arc::clone(&gateway),
                        Arc::clone(&timeout),
                    );
                    async move {
                        let headers = req.headers().clone();
                        let header_u64 = |name: &str| -> u64 {
                            headers
                                .get(name)
                                .and_then(|v| v.to_str().ok())
                                .and_then(|v| v.parse::<u64>().ok())
                                .unwrap_or(0)
                        };
                        let (content_len, offset, total) = (
                            header_u64("content-length"),
                            header_u64("x-skyport-transfer-offset"),
                            header_u64("x-skyport-transfer-total-size"),
                        );

                        // Request body limit, like Cloudflare's per-plan upload cap.
                        if content_len > 1024 * 1024 {
                            rejected.fetch_add(1, Ordering::Relaxed);
                            return (StatusCode::PAYLOAD_TOO_LARGE, "<html>413</html>")
                                .into_response();
                        }

                        // One transient gateway error that never reaches the origin.
                        if offset > 0 && !gateway.swap(true, Ordering::Relaxed) {
                            return (StatusCode::BAD_GATEWAY, "<html>502 Bad Gateway</html>")
                                .into_response();
                        }

                        let mut fwd = reqwest::Client::new().post(format!(
                            "http://{dst_addr}/api/daemon/servers/{srv}/transfer/receive"
                        ));
                        for (name, val) in &headers {
                            if name != header::HOST {
                                fwd = fwd.header(name, val);
                            }
                        }
                        let bytes = axum::body::to_bytes(req.into_body(), 2 * 1024 * 1024)
                            .await
                            .unwrap();
                        let resp = fwd.body(bytes).send().await.unwrap();
                        let status = resp.status();
                        let text = resp.text().await.unwrap_or_default();

                        // The origin processed the final chunk, but the proxy gives
                        // up waiting for it (Cloudflare error 524).
                        if offset + content_len >= total && !timeout.swap(true, Ordering::Relaxed) {
                            return (
                                StatusCode::from_u16(524).unwrap(),
                                "<html>A timeout occurred</html>",
                            )
                                .into_response();
                        }

                        (status, text).into_response()
                    }
                }),
            )
            .merge(status_forwarding_routes(dst_addr));
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(proxy_listener, proxy_app).await.unwrap();
        });

        let push_params = PushTaskParams {
            registry: ServerRegistry::new(src_root.path().join("unused.db")),
            transfers: TransferManager::new(),
            config: test_config(
                1,
                "550e8400-e29b-41d4-a716-446655440062",
                "http://127.0.0.1:9",
            ),
            server_id: 95,
            transfer_id: 905,
            archive_path,
            archive_size,
            archive_sha256: archive_sha,
            target_url: format!("http://{proxy_addr}/api/daemon/servers/95/transfer/receive"),
            transfer_token: token.to_string(),
            cancel_token: CancellationToken::new(),
        };

        stream_archive_to_target(&push_params).await.unwrap();

        assert!(rejected_413.load(Ordering::Relaxed) >= 1);
        assert!(injected_502.load(Ordering::Relaxed));
        assert!(injected_524.load(Ordering::Relaxed));
        assert!(dst_registry.get_server(95).unwrap().is_some());
        assert_eq!(
            std::fs::read(dst_root.path().join("volumes/95/world.bin")).unwrap(),
            data
        );
    }

    #[tokio::test]
    async fn target_rewinds_interrupted_chunk_and_accepts_resumed_upload() {
        use tokio::io::AsyncWriteExt as _;

        let src_root = tempdir().unwrap();
        let dst_root = tempdir().unwrap();
        let dst_uuid = "550e8400-e29b-41d4-a716-446655440063";
        let (dst_addr, dst_registry, _) = spawn_daemon_router(
            dst_root.path(),
            test_config(2, dst_uuid, "http://127.0.0.1:9"),
        )
        .await;

        let token = "rewind_0123456789abcdef0123456789abcdef0123456789abcdef";
        let (archive_path, archive_size, archive_sha, data) = prepare_proxy_transfer_fixture(
            src_root.path(),
            dst_addr,
            dst_uuid,
            96,
            906,
            token,
            300 * 1024,
        )
        .await;
        let archive = std::fs::read(&archive_path).unwrap();
        let first = archive_size / 2;

        let client = reqwest::Client::new();
        let receive_url = format!("http://{dst_addr}/api/daemon/servers/96/transfer/receive");
        let send_chunk = |offset: u64, body: Vec<u8>, async_extract: bool| {
            let mut request = client
                .post(&receive_url)
                .bearer_auth(token)
                .header("X-Skyport-Transfer-Id", "906")
                .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
                .header("X-Skyport-Transfer-Offset", offset.to_string())
                .header("X-Skyport-Transfer-Total-Size", archive_size.to_string());
            if async_extract {
                request = request.header(ASYNC_EXTRACT_HEADER, "1");
            }
            request.body(body).send()
        };
        let status = || async {
            client
                .get(&receive_url)
                .bearer_auth(token)
                .header("X-Skyport-Transfer-Id", "906")
                .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        };

        let resp = send_chunk(0, archive[..first as usize].to_vec(), true)
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(status().await["received"], first);

        // A proxy drops the connection halfway through the second chunk.
        let remaining = archive_size - first;
        let mut socket = tokio::net::TcpStream::connect(dst_addr).await.unwrap();
        let head = format!(
            "POST /api/daemon/servers/96/transfer/receive HTTP/1.1\r\nHost: {dst_addr}\r\n\
             Authorization: Bearer {token}\r\nX-Skyport-Transfer-Id: 906\r\n\
             X-Skyport-Protocol-Version: {PROTOCOL_VERSION}\r\nX-Skyport-Transfer-Offset: {first}\r\n\
             X-Skyport-Transfer-Total-Size: {archive_size}\r\nContent-Length: {remaining}\r\n\r\n"
        );
        socket.write_all(head.as_bytes()).await.unwrap();
        socket
            .write_all(&archive[first as usize..(first + remaining / 2) as usize])
            .await
            .unwrap();
        // Drop the connection only once the daemon has claimed the chunk;
        // otherwise the resumed upload below can race the dropped request.
        for _ in 0..100 {
            if status().await["in_flight"] == true {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            status().await["in_flight"],
            true,
            "the interrupted chunk was never claimed"
        );
        socket.shutdown().await.unwrap();
        drop(socket);

        let mut rewound = Value::Null;
        for _ in 0..50 {
            rewound = status().await;
            if rewound["in_flight"] == false {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(rewound["state"], "receiving");
        assert_eq!(rewound["in_flight"], false);
        assert_eq!(
            rewound["received"], first,
            "partial chunk must be discarded"
        );

        let resp = send_chunk(first, archive[first as usize..].to_vec(), true)
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::ACCEPTED);

        let mut done = Value::Null;
        for _ in 0..100 {
            done = status().await;
            if done["state"] != "extracting" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(done["state"], "completed");
        assert_eq!(done["extract_done"], archive_size);
        assert!(dst_registry.get_server(96).unwrap().is_some());
        assert_eq!(
            std::fs::read(dst_root.path().join("volumes/96/world.bin")).unwrap(),
            data
        );
        let _ = archive_sha;
    }

    #[tokio::test]
    async fn delete_with_purge_volume_removes_files_only_when_asked_and_not_mid_transfer() {
        let root = tempdir().unwrap();
        let node_uuid = "550e8400-e29b-41d4-a716-446655440071";
        let (addr, registry, transfers) =
            spawn_daemon_router(root.path(), test_config(1, node_uuid, "http://127.0.0.1:9")).await;
        let client = reqwest::Client::new();
        let delete = |server_id: u64, purge: bool| {
            client
                .delete(format!("http://{addr}/api/daemon/servers/{server_id}"))
                .bearer_auth("callback-token-1")
                .json(&json!({
                    "uuid": node_uuid,
                    "panel_version": "1.0.0-alpha2",
                    "protocol_version": PROTOCOL_VERSION,
                    "purge_volume": purge,
                }))
                .send()
        };

        for server_id in [61_u64, 62, 63, 64, 65] {
            registry
                .upsert_server(&test_server_record(server_id, 1, 1024, "offline"))
                .unwrap();
            let volume = root.path().join(format!("volumes/{server_id}"));
            std::fs::create_dir_all(volume.join("world")).unwrap();
            std::fs::write(volume.join("world/level.dat"), "level").unwrap();
        }

        let legacy = delete(61, false).await.unwrap();
        assert!(legacy.status().is_success());
        assert_eq!(
            legacy.json::<Value>().await.unwrap()["volume_purged"],
            false
        );
        assert!(registry.get_server(61).unwrap().is_none());
        assert!(root.path().join("volumes/61/world/level.dat").exists());

        let purged = delete(62, true).await.unwrap();
        assert!(purged.status().is_success());
        assert_eq!(purged.json::<Value>().await.unwrap()["volume_purged"], true);
        assert!(registry.get_server(62).unwrap().is_none());
        assert!(!root.path().join("volumes/62").exists());
        assert!(delete(62, true).await.unwrap().status().is_success());

        let _cancel = transfers.begin_outbound_archive(63, 7063).unwrap();
        let busy = delete(63, true).await.unwrap();
        assert_eq!(busy.status(), reqwest::StatusCode::CONFLICT);
        assert!(registry.get_server(63).unwrap().is_some());
        assert!(root.path().join("volumes/63/world/level.dat").exists());

        // An incoming transfer counts even between chunks (not in flight).
        transfers
            .register_incoming(
                7064,
                IncomingTransfer {
                    server_id: 64,
                    token_hash: sha256_bytes(b"token"),
                    token_used: false,
                    expires_at: Instant::now() + Duration::from_secs(60),
                    expected_size: 10,
                    archive_sha256: "0".repeat(64),
                    server_record: test_server_record(64, 1, 1024, "offline"),
                    cancel_token: CancellationToken::new(),
                    in_flight: false,
                    registered_in_registry: false,
                    volume_path: root.path().join("volumes/64"),
                    bytes_received: 4,
                    session: None,
                    token_ttl: Duration::from_secs(60),
                    phase: IncomingPhase::Receiving,
                    extract_progress: Arc::new(ProgressCounter::default()),
                },
            )
            .unwrap();
        let incoming_busy = delete(64, true).await.unwrap();
        assert_eq!(incoming_busy.status(), reqwest::StatusCode::CONFLICT);
        assert!(root.path().join("volumes/64/world/level.dat").exists());

        // Files stay when Docker cannot confirm the containers are gone.
        super::super::test_docker::FAILING_CONTAINERS
            .lock()
            .unwrap()
            .insert(super::super::runtime_container_name(65));
        let docker_down = delete(65, true).await.unwrap();
        assert_eq!(
            docker_down.status(),
            reqwest::StatusCode::INTERNAL_SERVER_ERROR
        );
        assert!(root.path().join("volumes/65/world/level.dat").exists());
        super::super::test_docker::FAILING_CONTAINERS
            .lock()
            .unwrap()
            .remove(&super::super::runtime_container_name(65));
        assert!(delete(65, true).await.unwrap().status().is_success());
        assert!(!root.path().join("volumes/65").exists());

        for _ in 0..50 {
            let trash = root.path().join("volumes").join(volume_fs::TRASH_DIR_NAME);
            if std::fs::read_dir(&trash)
                .map(|entries| entries.count())
                .unwrap_or(0)
                == 0
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("trashed volume was not purged in the background");
    }

    #[test]
    fn container_removal_counts_a_missing_container_as_removed() {
        let result = super::super::container_removal_result;
        assert!(result("skyport-server-1", true, "").is_ok());
        assert!(
            result(
                "skyport-server-1",
                false,
                "Error: No such container: skyport-server-1"
            )
            .is_ok()
        );
        let error = result(
            "skyport-server-1",
            false,
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock.",
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Cannot connect to the Docker daemon")
        );
    }

    #[test]
    fn boot_cleanup_empties_trash_and_staging_but_never_follows_a_symlinked_trash() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        std::fs::write(outside.path().join("keep"), "keep").unwrap();

        let volumes = root.path().join("volumes");
        std::fs::create_dir_all(volumes.join(STAGING_DIR_NAME).join("stage-1/world")).unwrap();
        std::fs::write(
            volumes
                .join(STAGING_DIR_NAME)
                .join("stage-1/world/level.dat"),
            "x",
        )
        .unwrap();
        symlink(outside.path(), volumes.join(volume_fs::TRASH_DIR_NAME)).unwrap();

        cleanup_orphaned_transfers_in(root.path());

        assert_eq!(
            std::fs::read_dir(volumes.join(STAGING_DIR_NAME))
                .unwrap()
                .count(),
            0
        );
        assert_eq!(
            std::fs::read_to_string(outside.path().join("keep")).unwrap(),
            "keep"
        );
    }

    #[tokio::test]
    async fn push_aborts_immediately_on_fatal_chunk_error_even_when_target_reports_receiving() {
        use axum::response::IntoResponse;
        use std::sync::atomic::AtomicUsize;

        let src_root = tempdir().unwrap();
        let src_vol = src_root.path().join("volumes/97");
        std::fs::create_dir_all(&src_vol).unwrap();
        std::fs::write(src_vol.join("data.bin"), vec![42_u8; 4096]).unwrap();

        let (archive_path, archive_size, archive_sha) = create_test_archive(
            &src_vol,
            &src_root.path().join("transfers"),
            907,
            &CancellationToken::new(),
        )
        .unwrap();

        for (status_code, body_message) in [
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Transfer archive size does not match expected size.",
            ),
            (StatusCode::FORBIDDEN, "Blocked by upstream WAF."),
            (StatusCode::NOT_FOUND, "Route not found."),
        ] {
            let post_attempts = Arc::new(AtomicUsize::new(0));
            let post_counter = Arc::clone(&post_attempts);

            let target_app = Router::new().route(
                "/api/daemon/servers/{server_id}/transfer/receive",
                post(move || {
                    let post_counter = Arc::clone(&post_counter);
                    async move {
                        post_counter.fetch_add(1, Ordering::Relaxed);
                        (status_code, AxumJson(json!({ "message": body_message }))).into_response()
                    }
                })
                .get(move || async move {
                    AxumJson(json!({
                        "state": "receiving",
                        "received": 0,
                        "expected": archive_size,
                        "in_flight": false,
                        "extract_done": 0,
                        "extract_total": 0,
                        "error": null
                    }))
                }),
            );

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(listener, target_app).await.unwrap();
            });

            let push_params = PushTaskParams {
                registry: ServerRegistry::new(src_root.path().join("unused.db")),
                transfers: TransferManager::new(),
                config: test_config(
                    1,
                    "550e8400-e29b-41d4-a716-446655440064",
                    "http://127.0.0.1:9",
                ),
                server_id: 97,
                transfer_id: 907,
                archive_path: archive_path.clone(),
                archive_size,
                archive_sha256: archive_sha.clone(),
                target_url: format!("http://{addr}/api/daemon/servers/97/transfer/receive"),
                transfer_token: "fatal_0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_string(),
                cancel_token: CancellationToken::new(),
            };

            let err = tokio::time::timeout(
                Duration::from_secs(2),
                stream_archive_to_target(&push_params),
            )
            .await
            .expect("fatal chunk rejection must abort immediately without retry backoff")
            .expect_err("fatal chunk rejection must fail the transfer");

            assert!(
                err.to_string().contains(body_message),
                "expected error containing {body_message:?} for {status_code}, got: {err}"
            );
            assert_eq!(
                post_attempts.load(Ordering::Relaxed),
                1,
                "expected exactly 1 POST attempt for fatal {status_code}"
            );
        }

        // Also verify against a real target daemon returning 422 on mismatched total_size
        // while GET .../transfer/receive still reports ReceiveState::Receiving.
        let dst_root = tempdir().unwrap();
        let dst_uuid = "550e8400-e29b-41d4-a716-446655440065";
        let (dst_addr, _, _) = spawn_daemon_router(
            dst_root.path(),
            test_config(2, dst_uuid, "http://127.0.0.1:9"),
        )
        .await;
        let token = "real422_0123456789abcdef0123456789abcdef0123456789abcd";
        reqwest::Client::new()
            .post(format!("http://{dst_addr}/api/daemon/servers/98/transfer"))
            .bearer_auth("callback-token-2")
            .json(&json!({
                "action": "prepare",
                "transfer_id": 908,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": dst_uuid,
                "transfer_token": token,
                "expected_size": archive_size + 1,
                "archive_sha256": archive_sha,
                "server": test_server_payload_json(98, 2, 0),
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let real_post_attempts = Arc::new(AtomicUsize::new(0));
        let real_post_counter = Arc::clone(&real_post_attempts);
        let counting_proxy = Router::new()
            .route(
                "/api/daemon/servers/{server_id}/transfer/receive",
                post(
                    move |AxumPath(srv): AxumPath<u64>, req: axum::extract::Request| {
                        let real_post_counter = Arc::clone(&real_post_counter);
                        async move {
                            real_post_counter.fetch_add(1, Ordering::Relaxed);
                            let mut fwd = reqwest::Client::new().post(format!(
                                "http://{dst_addr}/api/daemon/servers/{srv}/transfer/receive"
                            ));
                            for (name, val) in req.headers() {
                                if name != header::HOST {
                                    fwd = fwd.header(name, val);
                                }
                            }
                            let body = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                                .await
                                .unwrap();
                            let resp = fwd.body(body).send().await.unwrap();
                            let status = resp.status();
                            let text = resp.text().await.unwrap_or_default();
                            (status, text).into_response()
                        }
                    },
                ),
            )
            .merge(status_forwarding_routes(dst_addr));
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(proxy_listener, counting_proxy).await.unwrap();
        });

        let real_push_params = PushTaskParams {
            registry: ServerRegistry::new(src_root.path().join("unused.db")),
            transfers: TransferManager::new(),
            config: test_config(
                1,
                "550e8400-e29b-41d4-a716-446655440066",
                "http://127.0.0.1:9",
            ),
            server_id: 98,
            transfer_id: 908,
            archive_path,
            archive_size,
            archive_sha256: archive_sha,
            target_url: format!("http://{proxy_addr}/api/daemon/servers/98/transfer/receive"),
            transfer_token: token.to_string(),
            cancel_token: CancellationToken::new(),
        };

        let err = tokio::time::timeout(
            Duration::from_secs(2),
            stream_archive_to_target(&real_push_params),
        )
        .await
        .expect("real 422 rejection must abort immediately without retry backoff")
        .expect_err("real 422 rejection must fail the transfer");

        assert!(
            err.to_string()
                .contains("Transfer archive size does not match expected size."),
            "unexpected error: {err}"
        );
        assert_eq!(real_post_attempts.load(Ordering::Relaxed), 1);
    }

    fn write_test_staging_archive(
        staging: &StagingDir,
        archive_name: &OsStr,
        entries: &[(&str, &[u8])],
    ) {
        let encoder = GzEncoder::new(
            staging
                .dir()
                .open_file(archive_name, OpenMode::overwrite())
                .unwrap(),
            Compression::fast(),
        );
        let mut builder = tar::Builder::new(encoder);
        for &(name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
    }

    #[test]
    fn extract_staging_into_volume_cleans_up_preexisting_empty_volume_on_mid_move_cancel() {
        let root = tempdir().unwrap();
        let volume_path = root.path().join("volumes/42");
        std::fs::create_dir_all(&volume_path).unwrap();

        let staging = StagingDir::new(&volume_path).unwrap();
        let archive_name = OsStr::new("incoming.tar.gz");
        write_test_staging_archive(
            &staging,
            archive_name,
            &[("first.txt", b"one"), ("nested/second.txt", b"two")],
        );

        let cancel_token = CancellationToken::new();
        let mut moved_count = 0usize;
        let result = extract_staging_into_volume_with_hook(
            staging,
            archive_name,
            &volume_path,
            u64::MAX,
            &cancel_token,
            None,
            |_| {
                moved_count += 1;
                cancel_token.cancel();
            },
        );

        assert!(result.is_err());
        assert_eq!(moved_count, 1);
        assert!(volume_path.is_dir());
        assert!(!volume_has_existing_files(&volume_path).unwrap());
        assert!(std::fs::read_dir(&volume_path).unwrap().next().is_none());
    }

    #[test]
    fn extract_staging_into_volume_preserves_preexisting_nonempty_volume_on_error() {
        let root = tempdir().unwrap();
        let volume_path = root.path().join("volumes/43");
        std::fs::create_dir_all(&volume_path).unwrap();
        std::fs::write(volume_path.join("keep.txt"), b"existing-data").unwrap();

        let staging = StagingDir::new(&volume_path).unwrap();
        let archive_name = OsStr::new("incoming.tar.gz");
        write_test_staging_archive(&staging, archive_name, &[("new.txt", b"new")]);

        let cancel_token = CancellationToken::new();
        let result = extract_staging_into_volume(
            staging,
            archive_name,
            &volume_path,
            u64::MAX,
            &cancel_token,
            None,
        );

        assert!(result.is_err());
        assert_eq!(
            std::fs::read(volume_path.join("keep.txt")).unwrap(),
            b"existing-data"
        );
        assert!(!volume_path.join("new.txt").exists());
    }

    #[test]
    fn create_transfer_archive_handles_missing_and_empty_volume_dirs() {
        let root = tempdir().unwrap();
        let transfers_dir = root.path().join("transfers");
        let cancel = CancellationToken::new();

        // Missing volume directory.
        let missing_volume = root.path().join("volumes/missing");
        let (missing_archive, missing_size, missing_sha) =
            create_test_archive(&missing_volume, &transfers_dir, 101, &cancel).unwrap();
        assert!(missing_archive.exists());
        assert_eq!(
            std::fs::metadata(&missing_archive).unwrap().len(),
            missing_size
        );
        assert!(missing_size > 0);
        assert_eq!(missing_sha.len(), 64);
        assert_eq!(
            hex_encode(&sha256_bytes(&std::fs::read(&missing_archive).unwrap())),
            missing_sha
        );
        {
            let file = std::fs::File::open(&missing_archive).unwrap();
            let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(file));
            assert_eq!(archive.entries().unwrap().count(), 0);
        }

        // Empty existing volume directory.
        let empty_volume = root.path().join("volumes/empty");
        std::fs::create_dir_all(&empty_volume).unwrap();
        let progress = ProgressCounter::default();
        let (empty_archive, empty_size, empty_sha) =
            create_transfer_archive(&empty_volume, &transfers_dir, 102, &cancel, Some(&progress))
                .unwrap();
        assert!(empty_archive.exists());
        assert_eq!(std::fs::metadata(&empty_archive).unwrap().len(), empty_size);
        assert_eq!(
            hex_encode(&sha256_bytes(&std::fs::read(&empty_archive).unwrap())),
            empty_sha
        );
        assert_eq!(progress.snapshot(), (0, 0));
        {
            let file = std::fs::File::open(&empty_archive).unwrap();
            let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(file));
            assert_eq!(archive.entries().unwrap().count(), 0);
        }

        let mut names: Vec<String> = std::fs::read_dir(&transfers_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["transfer-101.tar.gz", "transfer-102.tar.gz"]);
    }

    #[test]
    fn create_transfer_archive_preserves_modes_nested_and_empty_subdirectories() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempdir().unwrap();
        let volume = root.path().join("volumes/103");
        let transfers_dir = root.path().join("transfers");

        std::fs::create_dir_all(volume.join("empty_dir")).unwrap();
        std::fs::create_dir_all(volume.join("nested/sub/empty_leaf")).unwrap();
        std::fs::write(volume.join("nested/sub/run.sh"), b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::write(volume.join("nested/secret.env"), b"SECRET=1\n").unwrap();

        std::fs::set_permissions(
            volume.join("nested/sub/run.sh"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::set_permissions(
            volume.join("nested/secret.env"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        std::fs::set_permissions(
            volume.join("empty_dir"),
            std::fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        std::fs::set_permissions(
            volume.join("nested/sub/empty_leaf"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::set_permissions(
            volume.join("nested/sub"),
            std::fs::Permissions::from_mode(0o710),
        )
        .unwrap();
        std::fs::set_permissions(
            volume.join("nested"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        let progress = ProgressCounter::default();
        let (archive_path, _, _) = create_transfer_archive(
            &volume,
            &transfers_dir,
            103,
            &CancellationToken::new(),
            Some(&progress),
        )
        .unwrap();

        let expected_bytes = (b"#!/bin/sh\nexit 0\n".len() + b"SECRET=1\n".len()) as u64;
        assert_eq!(progress.snapshot(), (expected_bytes, expected_bytes));

        let file = std::fs::File::open(&archive_path).unwrap();
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(file));
        let mut dirs: BTreeMap<String, u32> = BTreeMap::new();
        let mut files: BTreeMap<String, (u32, Vec<u8>)> = BTreeMap::new();

        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry
                .path()
                .unwrap()
                .to_string_lossy()
                .trim_end_matches('/')
                .to_string();
            let mode = entry.header().mode().unwrap() & 0o777;
            if entry.header().entry_type().is_dir() {
                dirs.insert(path, mode);
            } else if entry.header().entry_type().is_file() {
                let mut content = Vec::new();
                entry.read_to_end(&mut content).unwrap();
                files.insert(path, (mode, content));
            }
        }

        assert_eq!(dirs.get("empty_dir"), Some(&0o750));
        assert_eq!(dirs.get("nested"), Some(&0o755));
        assert_eq!(dirs.get("nested/sub"), Some(&0o710));
        assert_eq!(dirs.get("nested/sub/empty_leaf"), Some(&0o700));
        assert_eq!(
            files.get("nested/sub/run.sh"),
            Some(&(0o755, b"#!/bin/sh\nexit 0\n".to_vec()))
        );
        assert_eq!(
            files.get("nested/secret.env"),
            Some(&(0o600, b"SECRET=1\n".to_vec()))
        );
    }

    #[tokio::test]
    async fn handle_archive_action_rejects_concurrent_archive_with_conflict() {
        let root = tempdir().unwrap();
        let panel_app = Router::new().route(
            "/api/daemon/servers/{server_id}/runtime",
            post(|| async { AxumJson(json!({ "ok": true })) }),
        );
        let panel_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let panel_addr = panel_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(panel_listener, panel_app).await.unwrap();
        });

        let uuid = "550e8400-e29b-41d4-a716-446655440081";
        let config = test_config(1, uuid, &format!("http://{panel_addr}"));
        let (addr, registry, transfers) = spawn_daemon_router(root.path(), config).await;

        registry
            .upsert_server(&test_server_record(55, 1, 1024, "offline"))
            .unwrap();
        let vol = root.path().join("volumes/55");
        std::fs::create_dir_all(&vol).unwrap();
        std::fs::write(vol.join("world.dat"), b"hello").unwrap();

        let client = reqwest::Client::new();
        let first = client
            .post(format!("http://{addr}/api/daemon/servers/55/transfer"))
            .bearer_auth("callback-token-1")
            .json(&json!({
                "action": "archive",
                "transfer_id": 1001,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": uuid,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);

        let second = client
            .post(format!("http://{addr}/api/daemon/servers/55/transfer"))
            .bearer_auth("callback-token-1")
            .json(&json!({
                "action": "archive",
                "transfer_id": 1002,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": uuid,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::CONFLICT);
        let body: Value = second.json().await.unwrap();
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("already in progress"),
            "unexpected conflict message: {body}"
        );
        assert!(transfers.has_active_server_transfer(55));
        assert!(!transfers.has_active_server_transfer(56));

        // Clean up outbound transfer cleanly.
        let cancel = client
            .post(format!("http://{addr}/api/daemon/servers/55/transfer"))
            .bearer_auth("callback-token-1")
            .json(&json!({
                "action": "cancel",
                "transfer_id": 1001,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": uuid,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(cancel.status(), StatusCode::OK);
        assert!(!transfers.has_active_server_transfer(55));
    }

    #[tokio::test]
    async fn run_archive_task_cancelled_during_archive_cleans_up_and_skips_transferring_callback() {
        let root = tempdir().unwrap();
        let callbacks: Arc<AsyncMutex<Vec<Value>>> = Arc::new(AsyncMutex::new(Vec::new()));
        let recorded = Arc::clone(&callbacks);

        let panel_app = Router::new().route(
            "/api/daemon/servers/{server_id}/runtime",
            post(move |AxumJson(payload): AxumJson<Value>| {
                let recorded = Arc::clone(&recorded);
                async move {
                    recorded.lock().await.push(payload);
                    AxumJson(json!({ "ok": true }))
                }
            }),
        );
        let panel_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let panel_addr = panel_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(panel_listener, panel_app).await.unwrap();
        });

        let registry = ServerRegistry::new(root.path().join("registry.db"));
        registry.initialize().unwrap();
        let server = test_server_record(57, 1, 1024, "transferring");
        registry.upsert_server(&server).unwrap();

        let volume_path = root.path().join("volumes/57");
        let transfers_dir = root.path().join("transfers");
        std::fs::create_dir_all(&volume_path).unwrap();

        // Write 16 MiB of incompressible data so archiving takes long enough to observe the temp file
        // and cancel mid-stream deterministically.
        let mut data = vec![0_u8; 16 * 1024 * 1024];
        let mut rng: u64 = 0x517c_c1b7_2722_0a95;
        for byte in &mut data {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            *byte = (rng >> 24) as u8;
        }
        std::fs::write(volume_path.join("world.bin"), &data).unwrap();

        let transfers = TransferManager::with_root(root.path().to_path_buf());
        let cancel_token = transfers.begin_outbound_archive(57, 1057).unwrap();
        let config = test_config(
            1,
            "550e8400-e29b-41d4-a716-446655440082",
            &format!("http://{panel_addr}"),
        );

        let params = ArchiveTaskParams {
            registry: registry.clone(),
            transfers: transfers.clone(),
            config,
            server,
            previous_status: "offline".to_string(),
            transfer_id: 1057,
            volume_path,
            transfers_dir: transfers_dir.clone(),
            cancel_token: cancel_token.clone(),
        };

        let task = tokio::spawn(run_archive_task(params));

        // Wait until create_transfer_archive has created the temp archive file, then cancel.
        let mut saw_temp = false;
        for _ in 0..5000 {
            if let Ok(entries) = std::fs::read_dir(&transfers_dir) {
                if entries.flatten().any(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .starts_with(".tmp-transfer-1057-")
                }) {
                    saw_temp = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_micros(200)).await;
        }
        assert!(
            saw_temp,
            "expected temp archive file to appear before cancellation"
        );
        cancel_token.cancel();

        let task_result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("cancelled archive task must finish promptly")
            .expect("archive task must not panic");
        assert!(task_result.is_ok());

        assert_eq!(
            std::fs::read_dir(&transfers_dir).unwrap().count(),
            0,
            "cancelled archive task must leave no temp or final archive files"
        );
        assert_eq!(
            registry.get_server_status(57).unwrap().as_deref(),
            Some("offline")
        );
        assert!(!transfers.has_active_server_transfer(57));
        assert!(!transfers.has_pending_server_transfer(57));

        let sent = callbacks.lock().await;
        assert!(
            !sent
                .iter()
                .any(|cb| cb["transfer_status"] == "transferring"
                    || cb["transfer_status"] == "failed"),
            "cancelled archive task must not emit transferring or failed callback: {:?}",
            *sent
        );
    }

    #[test]
    fn transfer_manager_tracks_active_and_pending_across_all_phases_and_cancellations() {
        let root = tempdir().unwrap();
        let manager = TransferManager::with_root(root.path().to_path_buf());

        let make_incoming = |server_id: u64| IncomingTransfer {
            server_id,
            token_hash: sha256_bytes(b"secret-token-value"),
            token_used: false,
            expires_at: Instant::now() + Duration::from_secs(60),
            expected_size: 100,
            archive_sha256: "a".repeat(64),
            server_record: test_server_record(server_id, 1, 1024, "offline"),
            cancel_token: CancellationToken::new(),
            in_flight: false,
            registered_in_registry: false,
            volume_path: root.path().join(format!("volumes/{server_id}")),
            bytes_received: 0,
            session: None,
            token_ttl: Duration::from_secs(60),
            phase: IncomingPhase::Receiving,
            extract_progress: Arc::new(ProgressCounter::default()),
        };

        // Outbound phases: Archiving -> Ready -> Pushing -> cancelled.
        assert!(!manager.has_active_server_transfer(10));
        assert!(!manager.has_pending_server_transfer(10));

        let outbound_cancel = manager.begin_outbound_archive(10, 1).unwrap();
        assert!(manager.has_active_server_transfer(10));
        assert!(manager.has_pending_server_transfer(10));
        assert!(!manager.has_active_server_transfer(11));
        assert!(!manager.has_pending_server_transfer(11));

        assert!(manager.mark_outbound_ready(
            1,
            root.path().join("transfers/transfer-1.tar.gz"),
            64,
            "b".repeat(64),
        ));
        assert!(manager.has_active_server_transfer(10));
        assert!(manager.has_pending_server_transfer(10));

        manager.begin_outbound_push(10, 1).unwrap();
        assert!(manager.has_active_server_transfer(10));
        assert!(manager.has_pending_server_transfer(10));

        outbound_cancel.cancel();
        assert!(!manager.has_active_server_transfer(10));
        assert!(!manager.has_pending_server_transfer(10));

        manager.cancel(10, 1);
        assert!(!manager.has_active_server_transfer(10));
        assert!(!manager.has_pending_server_transfer(10));

        // Incoming phases: Receiving (idle -> in_flight) -> Extracting -> Completed.
        let token_hash = sha256_bytes(b"secret-token-value");
        manager.register_incoming(2, make_incoming(20)).unwrap();
        assert!(!manager.has_active_server_transfer(20));
        assert!(manager.has_pending_server_transfer(20));

        let claimed = manager
            .authenticate_and_claim_incoming(
                20,
                2,
                &token_hash,
                Some(ChunkSpec {
                    offset: 0,
                    total_size: 100,
                }),
                Instant::now(),
            )
            .unwrap();
        assert!(manager.has_active_server_transfer(20));
        assert!(manager.has_pending_server_transfer(20));

        assert!(
            manager
                .begin_incoming_extraction(2, &claimed.cancel_token)
                .is_some()
        );
        assert!(!manager.has_active_server_transfer(20));
        assert!(manager.has_pending_server_transfer(20));

        manager.complete_incoming_extraction(2);
        assert!(!manager.has_active_server_transfer(20));
        assert!(!manager.has_pending_server_transfer(20));

        // IncomingPhase::Failed clears both active and pending.
        manager.register_incoming(3, make_incoming(21)).unwrap();
        manager
            .authenticate_and_claim_incoming(21, 3, &token_hash, None, Instant::now())
            .unwrap();
        assert!(manager.has_active_server_transfer(21));
        assert!(manager.has_pending_server_transfer(21));

        manager.finish_incoming_failure(3, "checksum mismatch");
        assert!(!manager.has_active_server_transfer(21));
        assert!(!manager.has_pending_server_transfer(21));

        // Cancelled incoming transfers (both in-flight and idle).
        manager.register_incoming(4, make_incoming(22)).unwrap();
        manager
            .authenticate_and_claim_incoming(22, 4, &token_hash, None, Instant::now())
            .unwrap();
        assert!(manager.has_active_server_transfer(22));
        manager.cancel(22, 4);
        assert!(!manager.has_active_server_transfer(22));
        assert!(!manager.has_pending_server_transfer(22));

        let idle_incoming = make_incoming(23);
        let idle_cancel = idle_incoming.cancel_token.clone();
        manager.register_incoming(5, idle_incoming).unwrap();
        assert!(manager.has_pending_server_transfer(23));
        idle_cancel.cancel();
        assert!(!manager.has_active_server_transfer(23));
        assert!(!manager.has_pending_server_transfer(23));
    }

    async fn post_transfer_action(
        client: &reqwest::Client,
        addr: std::net::SocketAddr,
        node_id: u64,
        server_id: u64,
        body: Value,
    ) -> reqwest::Response {
        client
            .post(format!(
                "http://{addr}/api/daemon/servers/{server_id}/transfer"
            ))
            .bearer_auth(format!("callback-token-{node_id}"))
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    fn valid_transfer_token(prefix: &str) -> String {
        format!("{prefix}_{}", "0123456789abcdef".repeat(3))
    }

    fn prepare_payload(
        uuid: &str,
        transfer_id: u64,
        server_id: u64,
        node_id: u64,
        token: &str,
        expected_size: u64,
        archive_sha256: &str,
    ) -> Value {
        json!({
            "action": "prepare",
            "transfer_id": transfer_id,
            "panel_version": "1.0.0-alpha2",
            "protocol_version": PROTOCOL_VERSION,
            "uuid": uuid,
            "transfer_token": token,
            "expected_size": expected_size,
            "archive_sha256": archive_sha256,
            "server": test_server_payload_json(server_id, node_id, 1024),
        })
    }

    #[tokio::test]
    async fn handle_prepare_action_validates_enrollment_ids_token_and_checksum() {
        let client = reqwest::Client::new();
        let valid_sha = "a".repeat(64);
        let valid_tok = valid_transfer_token("prep");

        // Unenrolled daemon (panel.node_id == None) -> 422.
        let unenrolled_root = tempdir().unwrap();
        let unenrolled_uuid = "550e8400-e29b-41d4-a716-446655440100";
        let mut unenrolled_cfg = test_config(1, unenrolled_uuid, "http://127.0.0.1:9");
        unenrolled_cfg.panel.node_id = None;
        let (unenrolled_addr, _, _) =
            spawn_daemon_router(unenrolled_root.path(), unenrolled_cfg).await;

        let resp = post_transfer_action(
            &client,
            unenrolled_addr,
            1,
            10,
            prepare_payload(unenrolled_uuid, 100, 10, 1, &valid_tok, 128, &valid_sha),
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: Value = resp.json().await.unwrap();
        assert!(body["message"].as_str().unwrap().contains("not enrolled"));

        // Enrolled daemon on node 2.
        let root = tempdir().unwrap();
        let uuid = "550e8400-e29b-41d4-a716-446655440101";
        let (addr, _, _) =
            spawn_daemon_router(root.path(), test_config(2, uuid, "http://127.0.0.1:9")).await;

        // Mismatched payload.server.id != server_id -> 422.
        let resp = post_transfer_action(
            &client,
            addr,
            2,
            10,
            prepare_payload(uuid, 101, 99, 2, &valid_tok, 128, &valid_sha),
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: Value = resp.json().await.unwrap();
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("does not match the request path")
        );

        // Mismatched payload.server.node_id != configured_node_id -> 422.
        let resp = post_transfer_action(
            &client,
            addr,
            2,
            10,
            prepare_payload(uuid, 102, 10, 3, &valid_tok, 128, &valid_sha),
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: Value = resp.json().await.unwrap();
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("does not belong to this node")
        );

        // Short / whitespace transfer_token (< 32 trimmed chars) -> 422.
        for bad_token in ["short-token", "   short   ", &" ".repeat(40)] {
            let resp = post_transfer_action(
                &client,
                addr,
                2,
                10,
                prepare_payload(uuid, 103, 10, 2, bad_token, 128, &valid_sha),
            )
            .await;
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::UNPROCESSABLE_ENTITY,
                "expected 422 for transfer_token {bad_token:?}"
            );
            let body: Value = resp.json().await.unwrap();
            assert!(body["message"].as_str().unwrap().contains("transfer token"));
        }

        // Invalid archive_sha256 (wrong length or non-hex) -> 422.
        let too_short = "a".repeat(63);
        let too_long = "a".repeat(65);
        let non_hex = "g".repeat(64);
        for bad_sha in [too_short.as_str(), too_long.as_str(), non_hex.as_str(), ""] {
            let resp = post_transfer_action(
                &client,
                addr,
                2,
                10,
                prepare_payload(uuid, 104, 10, 2, &valid_tok, 128, bad_sha),
            )
            .await;
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::UNPROCESSABLE_ENTITY,
                "expected 422 for archive_sha256 {bad_sha:?}"
            );
            let body: Value = resp.json().await.unwrap();
            assert!(body["message"].as_str().unwrap().contains("SHA-256"));
        }
    }

    #[tokio::test]
    async fn handle_prepare_action_enforces_volume_and_duplicate_conflicts_and_recovers_after_expiry_or_cancel()
     {
        let root = tempdir().unwrap();
        let uuid = "550e8400-e29b-41d4-a716-446655440102";
        let (addr, _, transfers) =
            spawn_daemon_router(root.path(), test_config(2, uuid, "http://127.0.0.1:9")).await;
        let client = reqwest::Client::new();
        let valid_sha = "b".repeat(64);

        // Non-empty target volume directory -> 409 Conflict.
        let nonempty_vol = root.path().join("volumes/11");
        std::fs::create_dir_all(&nonempty_vol).unwrap();
        std::fs::write(nonempty_vol.join("leftover.txt"), "data").unwrap();

        let resp = post_transfer_action(
            &client,
            addr,
            2,
            11,
            prepare_payload(
                uuid,
                1000,
                11,
                2,
                &valid_transfer_token("vol"),
                128,
                &valid_sha,
            ),
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
        let body: Value = resp.json().await.unwrap();
        assert!(body["message"].as_str().unwrap().contains("not empty"));

        // Empty target volume directory is allowed; duplicate active prepare -> 409 Conflict.
        std::fs::create_dir_all(root.path().join("volumes/12")).unwrap();
        let resp = post_transfer_action(
            &client,
            addr,
            2,
            12,
            prepare_payload(
                uuid,
                1001,
                12,
                2,
                &valid_transfer_token("dup1"),
                128,
                &valid_sha,
            ),
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        let dup_resp = post_transfer_action(
            &client,
            addr,
            2,
            12,
            prepare_payload(
                uuid,
                1002,
                12,
                2,
                &valid_transfer_token("dup2"),
                128,
                &valid_sha,
            ),
        )
        .await;
        assert_eq!(dup_resp.status(), reqwest::StatusCode::CONFLICT);
        let body: Value = dup_resp.json().await.unwrap();
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("already prepared")
        );

        // Prepare succeeds again after previous prepare expired.
        {
            let mut state = transfers.lock();
            state.incoming.get_mut(&1001).unwrap().expires_at =
                Instant::now() - Duration::from_secs(1);
        }
        let after_expiry = post_transfer_action(
            &client,
            addr,
            2,
            12,
            prepare_payload(
                uuid,
                1003,
                12,
                2,
                &valid_transfer_token("exp"),
                128,
                &valid_sha,
            ),
        )
        .await;
        assert_eq!(after_expiry.status(), reqwest::StatusCode::OK);

        // Prepare succeeds again after previous prepare was cancelled.
        let cancel_resp = post_transfer_action(
            &client,
            addr,
            2,
            12,
            json!({
                "action": "cancel",
                "transfer_id": 1003,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": uuid,
            }),
        )
        .await;
        assert_eq!(cancel_resp.status(), reqwest::StatusCode::OK);

        let after_cancel = post_transfer_action(
            &client,
            addr,
            2,
            12,
            prepare_payload(
                uuid,
                1004,
                12,
                2,
                &valid_transfer_token("can"),
                128,
                &valid_sha,
            ),
        )
        .await;
        assert_eq!(after_cancel.status(), reqwest::StatusCode::OK);
    }

    #[tokio::test]
    async fn handle_push_action_validates_server_protocol_url_token_and_outbound_state() {
        let root = tempdir().unwrap();
        let uuid = "550e8400-e29b-41d4-a716-446655440103";
        let (addr, registry, transfers) =
            spawn_daemon_router(root.path(), test_config(1, uuid, "http://127.0.0.1:9")).await;
        let client = reqwest::Client::new();
        let valid_url = "https://127.0.0.1:8443/api/daemon/servers/10/transfer/receive";
        let valid_tok = valid_transfer_token("push");

        let push_body = |transfer_id: u64, target_url: &str, token: &str, target_proto: u32| {
            json!({
                "action": "push",
                "transfer_id": transfer_id,
                "panel_version": "1.0.0-alpha2",
                "protocol_version": PROTOCOL_VERSION,
                "uuid": uuid,
                "target_url": target_url,
                "transfer_token": token,
                "target_protocol_version": target_proto,
            })
        };

        // Unknown server_id -> 404.
        let resp = post_transfer_action(
            &client,
            addr,
            1,
            999,
            push_body(2000, valid_url, &valid_tok, PROTOCOL_VERSION),
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);

        registry
            .upsert_server(&test_server_record(10, 1, 1024, "transferring"))
            .unwrap();
        registry
            .upsert_server(&test_server_record(11, 1, 1024, "transferring"))
            .unwrap();

        // Mismatched target_protocol_version -> 422.
        let resp = post_transfer_action(
            &client,
            addr,
            1,
            10,
            push_body(2000, valid_url, &valid_tok, PROTOCOL_VERSION + 1),
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: Value = resp.json().await.unwrap();
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("protocol version")
        );

        // Invalid target_url variants -> 422.
        for bad_url in [
            "ftp://127.0.0.1:8443/api/daemon/servers/10/transfer/receive",
            "https://user:pass@127.0.0.1:8443/api/daemon/servers/10/transfer/receive",
            "https://user@127.0.0.1:8443/api/daemon/servers/10/transfer/receive",
            "https://127.0.0.1:8443/api/daemon/servers/10/transfer/receive#foo",
            "/api/daemon/servers/10/transfer/receive",
            "http://",
        ] {
            let resp = post_transfer_action(
                &client,
                addr,
                1,
                10,
                push_body(2000, bad_url, &valid_tok, PROTOCOL_VERSION),
            )
            .await;
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::UNPROCESSABLE_ENTITY,
                "expected 422 for target_url {bad_url:?}"
            );
            let body: Value = resp.json().await.unwrap();
            assert_eq!(body["message"], "Invalid transfer target URL.");
        }

        // Short transfer_token -> 422.
        for bad_tok in ["short", "   abc   ", &" ".repeat(40)] {
            let resp = post_transfer_action(
                &client,
                addr,
                1,
                10,
                push_body(2000, valid_url, bad_tok, PROTOCOL_VERSION),
            )
            .await;
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::UNPROCESSABLE_ENTITY,
                "expected 422 for short token {bad_tok:?}"
            );
            let body: Value = resp.json().await.unwrap();
            assert!(body["message"].as_str().unwrap().contains("transfer token"));
        }

        // Missing outbound archive -> 404.
        let resp = post_transfer_action(
            &client,
            addr,
            1,
            10,
            push_body(2000, valid_url, &valid_tok, PROTOCOL_VERSION),
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
        let body: Value = resp.json().await.unwrap();
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("No archived transfer")
        );

        // Wrong server_id for transfer_id -> 422.
        let _other_cancel = transfers.begin_outbound_archive(11, 2001).unwrap();
        let resp = post_transfer_action(
            &client,
            addr,
            1,
            10,
            push_body(2001, valid_url, &valid_tok, PROTOCOL_VERSION),
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: Value = resp.json().await.unwrap();
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("does not belong to this server")
        );

        // Still Archiving -> 409.
        let cancel_archiving = transfers.begin_outbound_archive(10, 2002).unwrap();
        let resp = post_transfer_action(
            &client,
            addr,
            1,
            10,
            push_body(2002, valid_url, &valid_tok, PROTOCOL_VERSION),
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
        let body: Value = resp.json().await.unwrap();
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("still being created")
        );

        // Already cancelled -> 409.
        cancel_archiving.cancel();
        let resp = post_transfer_action(
            &client,
            addr,
            1,
            10,
            push_body(2002, valid_url, &valid_tok, PROTOCOL_VERSION),
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
        let body: Value = resp.json().await.unwrap();
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("already been cancelled")
        );
        transfers.remove_outbound(2002);

        // Already Pushing -> 409.
        let dummy_archive = root.path().join("dummy-2003.tar.gz");
        std::fs::write(&dummy_archive, b"dummy").unwrap();
        let _push_cancel = transfers.begin_outbound_archive(10, 2003).unwrap();
        assert!(transfers.mark_outbound_ready(2003, dummy_archive, 5, "c".repeat(64)));
        let _ready = transfers.begin_outbound_push(10, 2003).unwrap();

        let resp = post_transfer_action(
            &client,
            addr,
            1,
            10,
            push_body(2003, valid_url, &valid_tok, PROTOCOL_VERSION),
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
        let body: Value = resp.json().await.unwrap();
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("already in progress")
        );
    }

    #[tokio::test]
    async fn receive_transfer_rejects_expired_token_concurrent_chunk_and_mode_mixing() {
        let src_root = tempdir().unwrap();
        let dst_root = tempdir().unwrap();
        let dst_uuid = "550e8400-e29b-41d4-a716-446655440104";
        let (dst_addr, _, transfers) = spawn_daemon_router(
            dst_root.path(),
            test_config(2, dst_uuid, "http://127.0.0.1:9"),
        )
        .await;
        let client = reqwest::Client::new();

        // 1. Expired transfer token (expires_at < now) -> 401.
        let expired_tok = valid_transfer_token("expired");
        let resp = post_transfer_action(
            &client,
            dst_addr,
            2,
            30,
            prepare_payload(dst_uuid, 3001, 30, 2, &expired_tok, 64, &"d".repeat(64)),
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        {
            let mut state = transfers.lock();
            state.incoming.get_mut(&3001).unwrap().expires_at =
                Instant::now() - Duration::from_secs(1);
        }
        let expired_resp = client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/30/transfer/receive"
            ))
            .bearer_auth(&expired_tok)
            .header("X-Skyport-Transfer-Id", "3001")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .body(vec![1_u8; 64])
            .send()
            .await
            .unwrap();
        assert_eq!(expired_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 2. Concurrent chunk when in_flight == true -> 409, then single-shot after chunked -> 409.
        let inflight_tok = valid_transfer_token("inflight");
        let resp = post_transfer_action(
            &client,
            dst_addr,
            2,
            31,
            prepare_payload(dst_uuid, 3002, 31, 2, &inflight_tok, 128, &"e".repeat(64)),
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        let (tx, rx) = tokio::sync::mpsc::channel::<std::result::Result<Vec<u8>, io::Error>>(4);
        tx.send(Ok(vec![1_u8; 16])).await.unwrap();
        let body_stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });

        let receive_url = format!("http://{dst_addr}/api/daemon/servers/31/transfer/receive");
        let first_req = client
            .post(&receive_url)
            .bearer_auth(&inflight_tok)
            .header("X-Skyport-Transfer-Id", "3002")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .header("X-Skyport-Transfer-Offset", "0")
            .header("X-Skyport-Transfer-Total-Size", "128")
            .header(reqwest::header::CONTENT_LENGTH, "64")
            .body(reqwest::Body::wrap_stream(body_stream))
            .send();
        let first_handle = tokio::spawn(first_req);

        // Wait deterministically until the daemon marks the first chunk in flight.
        let mut seen_in_flight = false;
        for _ in 0..100 {
            let status: Value = client
                .get(&receive_url)
                .bearer_auth(&inflight_tok)
                .header("X-Skyport-Transfer-Id", "3002")
                .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if status["in_flight"] == true {
                seen_in_flight = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(seen_in_flight, "first chunk never entered in_flight state");

        let concurrent_resp = client
            .post(&receive_url)
            .bearer_auth(&inflight_tok)
            .header("X-Skyport-Transfer-Id", "3002")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .header("X-Skyport-Transfer-Offset", "0")
            .header("X-Skyport-Transfer-Total-Size", "128")
            .body(vec![2_u8; 16])
            .send()
            .await
            .unwrap();
        assert_eq!(concurrent_resp.status(), reqwest::StatusCode::CONFLICT);
        let body: Value = concurrent_resp.json().await.unwrap();
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("already in flight")
        );

        // Finish first chunk cleanly.
        tx.send(Ok(vec![1_u8; 48])).await.unwrap();
        drop(tx);
        let first_resp = first_handle.await.unwrap().unwrap();
        assert_eq!(first_resp.status(), reqwest::StatusCode::OK);

        // Mixing single-shot after chunked -> 409 Conflict.
        let mix_resp = client
            .post(&receive_url)
            .bearer_auth(&inflight_tok)
            .header("X-Skyport-Transfer-Id", "3002")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .body(vec![3_u8; 128])
            .send()
            .await
            .unwrap();
        assert_eq!(mix_resp.status(), reqwest::StatusCode::CONFLICT);
        let body: Value = mix_resp.json().await.unwrap();
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("Cannot mix single-shot and chunked")
        );

        // 3. Vice versa: chunked request after single-shot consumes token -> 401 Unauthorized.
        let src_vol = src_root.path().join("volumes/32");
        std::fs::create_dir_all(&src_vol).unwrap();
        std::fs::write(src_vol.join("ok.txt"), "ok").unwrap();
        let (archive_path, archive_size, archive_sha) = create_test_archive(
            &src_vol,
            &src_root.path().join("transfers"),
            3003,
            &CancellationToken::new(),
        )
        .unwrap();
        let archive_bytes = std::fs::read(&archive_path).unwrap();
        let single_tok = valid_transfer_token("single");

        post_transfer_action(
            &client,
            dst_addr,
            2,
            32,
            prepare_payload(
                dst_uuid,
                3003,
                32,
                2,
                &single_tok,
                archive_size,
                &archive_sha,
            ),
        )
        .await
        .error_for_status()
        .unwrap();

        let single_url = format!("http://{dst_addr}/api/daemon/servers/32/transfer/receive");
        let single_resp = client
            .post(&single_url)
            .bearer_auth(&single_tok)
            .header("X-Skyport-Transfer-Id", "3003")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .body(archive_bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(single_resp.status(), reqwest::StatusCode::OK);

        let chunk_after_single = client
            .post(&single_url)
            .bearer_auth(&single_tok)
            .header("X-Skyport-Transfer-Id", "3003")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .header("X-Skyport-Transfer-Offset", "0")
            .header("X-Skyport-Transfer-Total-Size", archive_size.to_string())
            .body(archive_bytes)
            .send()
            .await
            .unwrap();
        assert_eq!(
            chunk_after_single.status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn receive_transfer_validates_chunk_headers_content_length_and_streaming_overflow() {
        let dst_root = tempdir().unwrap();
        let dst_uuid = "550e8400-e29b-41d4-a716-446655440105";
        let (dst_addr, _, _) = spawn_daemon_router(
            dst_root.path(),
            test_config(2, dst_uuid, "http://127.0.0.1:9"),
        )
        .await;
        let client = reqwest::Client::new();
        let dummy_sha = "f".repeat(64);

        // 1. Incomplete / non-numeric chunk headers -> 422 without burning token.
        let hdr_tok = valid_transfer_token("hdrs");
        post_transfer_action(
            &client,
            dst_addr,
            2,
            40,
            prepare_payload(dst_uuid, 4001, 40, 2, &hdr_tok, 64, &dummy_sha),
        )
        .await
        .error_for_status()
        .unwrap();
        let url_40 = format!("http://{dst_addr}/api/daemon/servers/40/transfer/receive");

        let only_offset = client
            .post(&url_40)
            .bearer_auth(&hdr_tok)
            .header("X-Skyport-Transfer-Id", "4001")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .header("X-Skyport-Transfer-Offset", "0")
            .body(vec![1_u8; 16])
            .send()
            .await
            .unwrap();
        assert_eq!(
            only_offset.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            only_offset.json::<Value>().await.unwrap()["message"],
            "Incomplete chunked transfer headers."
        );

        let only_total = client
            .post(&url_40)
            .bearer_auth(&hdr_tok)
            .header("X-Skyport-Transfer-Id", "4001")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .header("X-Skyport-Transfer-Total-Size", "64")
            .body(vec![1_u8; 16])
            .send()
            .await
            .unwrap();
        assert_eq!(
            only_total.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            only_total.json::<Value>().await.unwrap()["message"],
            "Incomplete chunked transfer headers."
        );

        let bad_offset_hdr = client
            .post(&url_40)
            .bearer_auth(&hdr_tok)
            .header("X-Skyport-Transfer-Id", "4001")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .header("X-Skyport-Transfer-Offset", "not-a-u64")
            .header("X-Skyport-Transfer-Total-Size", "64")
            .body(vec![1_u8; 16])
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad_offset_hdr.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            bad_offset_hdr.json::<Value>().await.unwrap()["message"],
            "Invalid transfer chunk offset header."
        );

        let bad_total_hdr = client
            .post(&url_40)
            .bearer_auth(&hdr_tok)
            .header("X-Skyport-Transfer-Id", "4001")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .header("X-Skyport-Transfer-Offset", "0")
            .header("X-Skyport-Transfer-Total-Size", "not-a-u64")
            .body(vec![1_u8; 16])
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad_total_hdr.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            bad_total_hdr.json::<Value>().await.unwrap()["message"],
            "Invalid transfer total size header."
        );

        // 2. Chunk Content-Length with offset + len > expected_size (at offset 0) -> 422.
        let overflow_len = client
            .post(&url_40)
            .bearer_auth(&hdr_tok)
            .header("X-Skyport-Transfer-Id", "4001")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .header("X-Skyport-Transfer-Offset", "0")
            .header("X-Skyport-Transfer-Total-Size", "64")
            .body(vec![1_u8; 65])
            .send()
            .await
            .unwrap();
        assert_eq!(
            overflow_len.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            overflow_len.json::<Value>().await.unwrap()["message"],
            "Transfer chunk size is invalid for the expected archive size."
        );

        // 3. Chunk Content-Length with offset + len > expected_size (at non-zero offset) -> 422.
        let tok_41 = valid_transfer_token("ovf2");
        post_transfer_action(
            &client,
            dst_addr,
            2,
            41,
            prepare_payload(dst_uuid, 4002, 41, 2, &tok_41, 64, &dummy_sha),
        )
        .await
        .error_for_status()
        .unwrap();
        let url_41 = format!("http://{dst_addr}/api/daemon/servers/41/transfer/receive");

        let chunk0 = client
            .post(&url_41)
            .bearer_auth(&tok_41)
            .header("X-Skyport-Transfer-Id", "4002")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .header("X-Skyport-Transfer-Offset", "0")
            .header("X-Skyport-Transfer-Total-Size", "64")
            .body(vec![1_u8; 32])
            .send()
            .await
            .unwrap();
        assert_eq!(chunk0.status(), reqwest::StatusCode::OK);

        let chunk1_overflow = client
            .post(&url_41)
            .bearer_auth(&tok_41)
            .header("X-Skyport-Transfer-Id", "4002")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .header("X-Skyport-Transfer-Offset", "32")
            .header("X-Skyport-Transfer-Total-Size", "64")
            .body(vec![1_u8; 33])
            .send()
            .await
            .unwrap();
        assert_eq!(
            chunk1_overflow.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            chunk1_overflow.json::<Value>().await.unwrap()["message"],
            "Transfer chunk size is invalid for the expected archive size."
        );

        // 4. Chunk Content-Length == 0 when expected_size > 0 -> 422.
        let tok_42 = valid_transfer_token("zero");
        post_transfer_action(
            &client,
            dst_addr,
            2,
            42,
            prepare_payload(dst_uuid, 4003, 42, 2, &tok_42, 64, &dummy_sha),
        )
        .await
        .error_for_status()
        .unwrap();
        let zero_chunk = client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/42/transfer/receive"
            ))
            .bearer_auth(&tok_42)
            .header("X-Skyport-Transfer-Id", "4003")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .header("X-Skyport-Transfer-Offset", "0")
            .header("X-Skyport-Transfer-Total-Size", "64")
            .header(reqwest::header::CONTENT_LENGTH, "0")
            .body(Vec::<u8>::new())
            .send()
            .await
            .unwrap();
        assert_eq!(
            zero_chunk.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            zero_chunk.json::<Value>().await.unwrap()["message"],
            "Transfer chunk size is invalid for the expected archive size."
        );

        // 4b. Empty chunk without Content-Length when expected_size > 0 -> 422.
        let tok_42b = valid_transfer_token("zerob");
        post_transfer_action(
            &client,
            dst_addr,
            2,
            44,
            prepare_payload(dst_uuid, 4005, 44, 2, &tok_42b, 64, &dummy_sha),
        )
        .await
        .error_for_status()
        .unwrap();
        let empty_stream = reqwest::Body::wrap_stream(futures_util::stream::empty::<
            std::result::Result<Vec<u8>, io::Error>,
        >());
        let zero_stream_chunk = client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/44/transfer/receive"
            ))
            .bearer_auth(&tok_42b)
            .header("X-Skyport-Transfer-Id", "4005")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .header("X-Skyport-Transfer-Offset", "0")
            .header("X-Skyport-Transfer-Total-Size", "64")
            .body(empty_stream)
            .send()
            .await
            .unwrap();
        assert_eq!(
            zero_stream_chunk.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            zero_stream_chunk.json::<Value>().await.unwrap()["message"],
            "Transfer chunk must not be empty."
        );

        // 5. Streaming body without Content-Length exceeding expected_size -> 422.
        let tok_43 = valid_transfer_token("stream");
        post_transfer_action(
            &client,
            dst_addr,
            2,
            43,
            prepare_payload(dst_uuid, 4004, 43, 2, &tok_43, 32, &dummy_sha),
        )
        .await
        .error_for_status()
        .unwrap();
        let stream_body = reqwest::Body::wrap_stream(futures_util::stream::iter(vec![
            Ok::<_, io::Error>(vec![9_u8; 20]),
            Ok::<_, io::Error>(vec![9_u8; 20]),
        ]));
        let stream_overflow = client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/43/transfer/receive"
            ))
            .bearer_auth(&tok_43)
            .header("X-Skyport-Transfer-Id", "4004")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .body(stream_body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            stream_overflow.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            stream_overflow.json::<Value>().await.unwrap()["message"],
            "Transfer archive exceeds expected size."
        );

        // 6. Chunked streaming body without Content-Length exceeding expected_size -> 422.
        let tok_45 = valid_transfer_token("cstream");
        post_transfer_action(
            &client,
            dst_addr,
            2,
            45,
            prepare_payload(dst_uuid, 4006, 45, 2, &tok_45, 32, &dummy_sha),
        )
        .await
        .error_for_status()
        .unwrap();
        let chunk_stream_body = reqwest::Body::wrap_stream(futures_util::stream::iter(vec![
            Ok::<_, io::Error>(vec![8_u8; 16]),
            Ok::<_, io::Error>(vec![8_u8; 24]),
        ]));
        let chunk_stream_overflow = client
            .post(format!(
                "http://{dst_addr}/api/daemon/servers/45/transfer/receive"
            ))
            .bearer_auth(&tok_45)
            .header("X-Skyport-Transfer-Id", "4006")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .header("X-Skyport-Transfer-Offset", "0")
            .header("X-Skyport-Transfer-Total-Size", "32")
            .body(chunk_stream_body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            chunk_stream_overflow.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            chunk_stream_overflow.json::<Value>().await.unwrap()["message"],
            "Transfer archive exceeds expected size."
        );
    }

    #[tokio::test]
    async fn receive_transfer_status_enforces_auth_cache_headers_and_exposes_failure_errors() {
        let src_root = tempdir().unwrap();
        let dst_root = tempdir().unwrap();
        let dst_uuid = "550e8400-e29b-41d4-a716-446655440106";
        let (dst_addr, _, _) = spawn_daemon_router(
            dst_root.path(),
            test_config(2, dst_uuid, "http://127.0.0.1:9"),
        )
        .await;
        let client = reqwest::Client::new();

        let src_vol = src_root.path().join("volumes/50");
        std::fs::create_dir_all(&src_vol).unwrap();
        std::fs::write(src_vol.join("file.txt"), "hello").unwrap();
        let (archive_path, archive_size, archive_sha) = create_test_archive(
            &src_vol,
            &src_root.path().join("transfers"),
            5001,
            &CancellationToken::new(),
        )
        .unwrap();
        let archive_bytes = std::fs::read(&archive_path).unwrap();

        let tok = valid_transfer_token("status");
        post_transfer_action(
            &client,
            dst_addr,
            2,
            50,
            prepare_payload(dst_uuid, 5001, 50, 2, &tok, archive_size, &archive_sha),
        )
        .await
        .error_for_status()
        .unwrap();

        let status_url = format!("http://{dst_addr}/api/daemon/servers/50/transfer/receive");

        // Missing or wrong protocol version -> 422.
        let missing_proto = client
            .get(&status_url)
            .bearer_auth(&tok)
            .header("X-Skyport-Transfer-Id", "5001")
            .send()
            .await
            .unwrap();
        assert_eq!(
            missing_proto.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );

        let wrong_proto = client
            .get(&status_url)
            .bearer_auth(&tok)
            .header("X-Skyport-Transfer-Id", "5001")
            .header(
                "X-Skyport-Protocol-Version",
                (PROTOCOL_VERSION + 1).to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(
            wrong_proto.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );

        // Missing bearer auth, wrong token, missing/bad transfer ID, wrong server ID -> 401.
        let missing_auth = client
            .get(&status_url)
            .header("X-Skyport-Transfer-Id", "5001")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(missing_auth.status(), reqwest::StatusCode::UNAUTHORIZED);

        let wrong_tok = client
            .get(&status_url)
            .bearer_auth(valid_transfer_token("wrong"))
            .header("X-Skyport-Transfer-Id", "5001")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_tok.status(), reqwest::StatusCode::UNAUTHORIZED);

        let bad_id = client
            .get(&status_url)
            .bearer_auth(&tok)
            .header("X-Skyport-Transfer-Id", "abc")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(bad_id.status(), reqwest::StatusCode::UNAUTHORIZED);

        let wrong_server = client
            .get(format!(
                "http://{dst_addr}/api/daemon/servers/51/transfer/receive"
            ))
            .bearer_auth(&tok)
            .header("X-Skyport-Transfer-Id", "5001")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_server.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Valid GET sets Cache-Control: no-store and returns initial receiving status.
        let initial = client
            .get(&status_url)
            .bearer_auth(&tok)
            .header("X-Skyport-Transfer-Id", "5001")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(initial.status(), reqwest::StatusCode::OK);
        assert_eq!(
            initial
                .headers()
                .get(reqwest::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let initial_json: Value = initial.json().await.unwrap();
        assert_eq!(initial_json["state"], "receiving");
        assert_eq!(initial_json["received"], 0);
        assert_eq!(initial_json["expected"], archive_size);
        assert_eq!(initial_json["in_flight"], false);
        assert!(initial_json["error"].is_null());

        // Trigger checksum mismatch -> GET exposes state: "failed" + error + Cache-Control: no-store.
        let mut tampered = archive_bytes;
        tampered[0] ^= 0xff;
        let fail_post = client
            .post(&status_url)
            .bearer_auth(&tok)
            .header("X-Skyport-Transfer-Id", "5001")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .body(tampered)
            .send()
            .await
            .unwrap();
        assert_eq!(
            fail_post.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );

        let failed_status = client
            .get(&status_url)
            .bearer_auth(&tok)
            .header("X-Skyport-Transfer-Id", "5001")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(failed_status.status(), reqwest::StatusCode::OK);
        assert_eq!(
            failed_status
                .headers()
                .get(reqwest::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let failed_json: Value = failed_status.json().await.unwrap();
        assert_eq!(failed_json["state"], "failed");
        assert_eq!(
            failed_json["error"],
            "Transfer archive SHA-256 checksum mismatch."
        );

        // Async extraction failure (valid checksum, corrupt archive) -> GET exposes state: "failed" + error.
        let corrupt_bytes = b"not-a-valid-tar-gz-payload".to_vec();
        let corrupt_sha = hex_encode(&sha256_bytes(&corrupt_bytes));
        let corrupt_tok = valid_transfer_token("extractfail");
        post_transfer_action(
            &client,
            dst_addr,
            2,
            52,
            prepare_payload(
                dst_uuid,
                5002,
                52,
                2,
                &corrupt_tok,
                corrupt_bytes.len() as u64,
                &corrupt_sha,
            ),
        )
        .await
        .error_for_status()
        .unwrap();

        let extract_url = format!("http://{dst_addr}/api/daemon/servers/52/transfer/receive");
        let accepted = client
            .post(&extract_url)
            .bearer_auth(&corrupt_tok)
            .header("X-Skyport-Transfer-Id", "5002")
            .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
            .header(ASYNC_EXTRACT_HEADER, "1")
            .body(corrupt_bytes)
            .send()
            .await
            .unwrap();
        assert_eq!(accepted.status(), reqwest::StatusCode::ACCEPTED);
        assert_eq!(
            accepted
                .headers()
                .get(reqwest::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        let mut extract_failed = Value::Null;
        for _ in 0..100 {
            let resp = client
                .get(&extract_url)
                .bearer_auth(&corrupt_tok)
                .header("X-Skyport-Transfer-Id", "5002")
                .header("X-Skyport-Protocol-Version", PROTOCOL_VERSION.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                resp.headers()
                    .get(reqwest::header::CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok()),
                Some("no-store")
            );
            extract_failed = resp.json().await.unwrap();
            if extract_failed["state"] != "extracting" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(extract_failed["state"], "failed");
        assert!(
            extract_failed["error"]
                .as_str()
                .is_some_and(|msg| msg.contains("Failed to extract transfer archive")),
            "expected extraction failure error, got: {extract_failed:?}"
        );
    }

    fn incompressible_bytes(len: usize, mut seed: u64) -> Vec<u8> {
        let mut data = vec![0_u8; len];
        for byte in &mut data {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *byte = (seed >> 24) as u8;
        }
        data
    }

    fn build_mock_push_fixture(
        root: &Path,
        server_id: u64,
        transfer_id: u64,
        target_url: String,
        panel_url: &str,
        payload: &[u8],
    ) -> (PushTaskParams, Vec<u8>) {
        let vol = root.join(format!("volumes/{server_id}"));
        std::fs::create_dir_all(&vol).unwrap();
        std::fs::write(vol.join("payload.bin"), payload).unwrap();

        let (archive_path, archive_size, archive_sha) = create_test_archive(
            &vol,
            &root.join("transfers"),
            transfer_id,
            &CancellationToken::new(),
        )
        .unwrap();
        let archive_bytes = std::fs::read(&archive_path).unwrap();

        let params = PushTaskParams {
            registry: ServerRegistry::new(root.join("registry.db")),
            transfers: TransferManager::with_root(root.to_path_buf()),
            config: test_config(1, "550e8400-e29b-41d4-a716-446655440099", panel_url),
            server_id,
            transfer_id,
            archive_path,
            archive_size,
            archive_sha256: archive_sha,
            target_url,
            transfer_token: format!("tok_{transfer_id}_0123456789abcdef0123456789abcdef0123456789"),
            cancel_token: CancellationToken::new(),
        };

        (params, archive_bytes)
    }

    #[tokio::test]
    async fn is_early_body_rejection_matches_disconnect_io_errors_and_rejects_others() {
        use std::fmt;

        #[derive(Debug)]
        struct WrappedIoError(io::Error);

        impl fmt::Display for WrappedIoError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "wrapped error")
            }
        }

        impl std::error::Error for WrappedIoError {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }

        // Listener that reads the request head and waits for the client to drop.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0_u8; 512];
                    while let Ok(n) = stream.read(&mut tmp).await {
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    // Keep socket open until the client tears it down on stream error.
                    let mut drain = [0_u8; 64];
                    while stream.read(&mut drain).await.unwrap_or(0) > 0 {}
                });
            }
        });

        let client = build_transfer_client().unwrap();
        let send_body_error = |err: Box<dyn std::error::Error + Send + Sync>| {
            let client = client.clone();
            async move {
                let stream = futures_util::stream::once(async move { Err::<Vec<u8>, _>(err) });
                client
                    .post(format!("http://{addr}/upload"))
                    .header(reqwest::header::CONTENT_LENGTH, 1024)
                    .body(reqwest::Body::wrap_stream(stream))
                    .send()
                    .await
                    .expect_err("stream error should fail request")
            }
        };

        for kind in [
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::UnexpectedEof,
        ] {
            let err = send_body_error(Box::new(io::Error::new(kind, "simulated"))).await;
            assert!(
                is_early_body_rejection(&err),
                "expected true for io::ErrorKind::{kind:?}, got false (err={err:?})"
            );
        }

        let wrapped_disconnect = send_body_error(Box::new(WrappedIoError(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "wrapped reset",
        ))))
        .await;
        assert!(is_early_body_rejection(&wrapped_disconnect));

        let non_disconnect = send_body_error(Box::new(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad data",
        )))
        .await;
        assert!(!is_early_body_rejection(&non_disconnect));

        let wrapped_non_disconnect = send_body_error(Box::new(WrappedIoError(io::Error::new(
            io::ErrorKind::InvalidData,
            "wrapped invalid",
        ))))
        .await;
        assert!(!is_early_body_rejection(&wrapped_non_disconnect));

        // Connect error must return false.
        let unused_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = unused_listener.local_addr().unwrap();
        drop(unused_listener);
        let connect_err = client
            .post(format!("http://{closed_addr}/upload"))
            .send()
            .await
            .unwrap_err();
        assert!(connect_err.is_connect());
        assert!(!is_early_body_rejection(&connect_err));

        // Timeout error must return false even if a timeout wraps an io error.
        let silent_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = silent_listener.accept().await {
                held.push(stream);
            }
        });
        let timeout_err = client
            .get(format!("http://{silent_addr}/status"))
            .timeout(Duration::from_millis(30))
            .send()
            .await
            .unwrap_err();
        assert!(timeout_err.is_timeout());
        assert!(!is_early_body_rejection(&timeout_err));
    }

    #[tokio::test]
    async fn chunked_transfer_steps_down_on_early_disconnect_and_completes_on_real_target() {
        use std::sync::atomic::AtomicUsize;

        let src_root = tempdir().unwrap();
        let dst_root = tempdir().unwrap();
        let dst_uuid = "550e8400-e29b-41d4-a716-446655440072";
        let (dst_addr, dst_registry, _) = spawn_daemon_router(
            dst_root.path(),
            test_config(2, dst_uuid, "http://127.0.0.1:9"),
        )
        .await;

        let token = "edisc_0123456789abcdef0123456789abcdef0123456789abcdef";
        let (archive_path, archive_size, archive_sha, data) = prepare_proxy_transfer_fixture(
            src_root.path(),
            dst_addr,
            dst_uuid,
            101,
            951,
            token,
            900 * 1024,
        )
        .await;
        assert!(archive_size > 512 * 1024);

        // Raw TCP proxy that forcibly drops/resets the socket mid-body whenever
        // a POST has Content-Length > 512 KiB, and forwards smaller chunks/GETs
        // to the real target daemon.
        let early_disconnects = Arc::new(AtomicUsize::new(0));
        let forwarded_posts = Arc::new(AtomicUsize::new(0));
        let ed_clone = Arc::clone(&early_disconnects);
        let fp_clone = Arc::clone(&forwarded_posts);

        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut client_stream, _)) = proxy_listener.accept().await else {
                    break;
                };
                let ed = Arc::clone(&ed_clone);
                let fp = Arc::clone(&fp_clone);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(4096);
                    let mut tmp = [0_u8; 2048];
                    let header_end = loop {
                        let n = client_stream.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };

                    let head_str = String::from_utf8_lossy(&buf[..header_end]);
                    let is_post = head_str.starts_with("POST ");
                    let content_length = head_str
                        .lines()
                        .find_map(|line| {
                            let (name, val) = line.split_once(':')?;
                            if name.trim().eq_ignore_ascii_case("content-length") {
                                val.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);

                    if is_post && content_length > 512 * 1024 {
                        ed.fetch_add(1, Ordering::Relaxed);
                        // Read a small fragment of the body if not already buffered,
                        // then drop the socket without a response to force a mid-body
                        // disconnect/reset on the sender.
                        if buf.len() == header_end {
                            let mut junk = [0_u8; 1024];
                            let _ = client_stream.read(&mut junk).await;
                        }
                        drop(client_stream);
                        return;
                    }

                    if is_post {
                        fp.fetch_add(1, Ordering::Relaxed);
                    }

                    // Rewrite Connection header to close so axum closes dst_stream
                    // immediately after sending the full response.
                    let mut rewritten_head = String::new();
                    for (idx, line) in head_str.split("\r\n").enumerate() {
                        if line.is_empty() {
                            continue;
                        }
                        if idx > 0
                            && line
                                .split_once(':')
                                .is_some_and(|(n, _)| n.trim().eq_ignore_ascii_case("connection"))
                        {
                            continue;
                        }
                        rewritten_head.push_str(line);
                        rewritten_head.push_str("\r\n");
                    }
                    rewritten_head.push_str("Connection: close\r\n\r\n");

                    let mut dst_stream = tokio::net::TcpStream::connect(dst_addr).await.unwrap();
                    dst_stream
                        .write_all(rewritten_head.as_bytes())
                        .await
                        .unwrap();

                    let buffered_body = &buf[header_end..];
                    let to_write = buffered_body.len().min(content_length);
                    if to_write > 0 {
                        dst_stream
                            .write_all(&buffered_body[..to_write])
                            .await
                            .unwrap();
                    }

                    let mut remaining = content_length.saturating_sub(to_write);
                    while remaining > 0 {
                        let chunk = remaining.min(tmp.len());
                        let n = client_stream.read(&mut tmp[..chunk]).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        dst_stream.write_all(&tmp[..n]).await.unwrap();
                        remaining -= n;
                    }
                    let _ = dst_stream.flush().await;
                    let _ = tokio::io::copy(&mut dst_stream, &mut client_stream).await;
                    let _ = client_stream.shutdown().await;
                });
            }
        });

        let push_params = PushTaskParams {
            registry: ServerRegistry::new(src_root.path().join("unused.db")),
            transfers: TransferManager::new(),
            config: test_config(
                1,
                "550e8400-e29b-41d4-a716-446655440073",
                "http://127.0.0.1:9",
            ),
            server_id: 101,
            transfer_id: 951,
            archive_path,
            archive_size,
            archive_sha256: archive_sha,
            target_url: format!("http://{proxy_addr}/api/daemon/servers/101/transfer/receive"),
            transfer_token: token.to_string(),
            cancel_token: CancellationToken::new(),
        };

        stream_archive_to_target(&push_params).await.unwrap();

        assert!(
            early_disconnects.load(Ordering::Relaxed) >= 1,
            "proxy should have triggered at least one mid-body disconnect"
        );
        assert!(
            forwarded_posts.load(Ordering::Relaxed) >= 2,
            "transfer should have completed across stepped-down chunks"
        );
        assert!(dst_registry.get_server(101).unwrap().is_some());
        assert_eq!(
            std::fs::read(dst_root.path().join("volumes/101/world.bin")).unwrap(),
            data
        );
    }

    #[tokio::test]
    async fn too_large_at_min_chunk_size_aborts_immediately_without_retry_loop() {
        use axum::extract::Request as AxumRequest;
        use axum::response::IntoResponse;
        use std::sync::atomic::AtomicUsize;

        let src_root = tempdir().unwrap();
        let payload = incompressible_bytes(600 * 1024, 0xdead_beef_cafe_babe);

        let post_attempts = Arc::new(AtomicUsize::new(0));
        let post_counter = Arc::clone(&post_attempts);

        let target_app = Router::new().route(
            "/api/daemon/servers/{server_id}/transfer/receive",
            post(move |req: AxumRequest| {
                let post_counter = Arc::clone(&post_counter);
                async move {
                    post_counter.fetch_add(1, Ordering::Relaxed);
                    // Drain the body so the client reliably reads HTTP 413 instead of
                    // hitting an early socket close mid-stream.
                    let _ = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024).await;
                    (StatusCode::PAYLOAD_TOO_LARGE, "413 Payload Too Large").into_response()
                }
            })
            .get(|| async {
                AxumJson(json!({
                    "state": "receiving",
                    "received": 0,
                    "expected": 0,
                    "in_flight": false,
                    "extract_done": 0,
                    "extract_total": 0,
                    "error": null
                }))
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, target_app).await.unwrap();
        });

        let (push_params, _) = build_mock_push_fixture(
            src_root.path(),
            102,
            952,
            format!("http://{addr}/api/daemon/servers/102/transfer/receive"),
            "http://127.0.0.1:9",
            &payload,
        );
        assert!(push_params.archive_size > MIN_TRANSFER_CHUNK_BYTES * 2);

        let err = tokio::time::timeout(
            Duration::from_secs(2),
            stream_archive_to_target(&push_params),
        )
        .await
        .expect("413 at MIN_TRANSFER_CHUNK_BYTES must abort immediately without retry backoff")
        .expect_err("413 at MIN_TRANSFER_CHUNK_BYTES must fail");

        assert!(
            err.to_string()
                .contains("rejects even the smallest transfer chunk with HTTP 413"),
            "unexpected error: {err}"
        );
        // ~600 KiB -> ~300 KiB -> 256 KiB (MIN_TRANSFER_CHUNK_BYTES) -> fatal abort on 3rd POST.
        assert_eq!(post_attempts.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn http_redirect_aborts_immediately_without_following_or_leaking_token() {
        use axum::response::IntoResponse;
        use std::sync::atomic::AtomicUsize;

        let src_root = tempdir().unwrap();
        let leaked_hits = Arc::new(AtomicUsize::new(0));
        let leaked_hits_clone = Arc::clone(&leaked_hits);

        let redirect_target_app = Router::new().route(
            "/stolen",
            post(move || {
                let hits = Arc::clone(&leaked_hits_clone);
                async move {
                    hits.fetch_add(1, Ordering::Relaxed);
                    StatusCode::OK
                }
            })
            .get({
                let hits = Arc::clone(&leaked_hits);
                move || {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::Relaxed);
                        StatusCode::OK
                    }
                }
            }),
        );
        let redirect_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(redirect_listener, redirect_target_app)
                .await
                .unwrap();
        });

        let post_attempts = Arc::new(AtomicUsize::new(0));
        let post_counter = Arc::clone(&post_attempts);
        let redirect_location = format!("http://{redirect_addr}/stolen");

        let target_app = Router::new().route(
            "/api/daemon/servers/{server_id}/transfer/receive",
            post(move || {
                let post_counter = Arc::clone(&post_counter);
                let location = redirect_location.clone();
                async move {
                    post_counter.fetch_add(1, Ordering::Relaxed);
                    (StatusCode::FOUND, [(header::LOCATION, location)], "").into_response()
                }
            })
            .get(|| async {
                AxumJson(json!({
                    "state": "receiving",
                    "received": 0,
                    "expected": 0,
                    "in_flight": false,
                    "extract_done": 0,
                    "extract_total": 0,
                    "error": null
                }))
            }),
        );
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(target_listener, target_app).await.unwrap();
        });

        let (push_params, _) = build_mock_push_fixture(
            src_root.path(),
            103,
            953,
            format!("http://{target_addr}/api/daemon/servers/103/transfer/receive"),
            "http://127.0.0.1:9",
            b"redirect-test-payload",
        );

        let err = tokio::time::timeout(
            Duration::from_secs(2),
            stream_archive_to_target(&push_params),
        )
        .await
        .expect("HTTP 302 redirect must abort immediately without retry backoff")
        .expect_err("HTTP 302 redirect must fail");

        assert!(
            err.to_string()
                .contains("unexpected HTTP redirect (302 Found)"),
            "unexpected error: {err}"
        );
        assert_eq!(post_attempts.load(Ordering::Relaxed), 1);
        assert_eq!(
            leaked_hits.load(Ordering::Relaxed),
            0,
            "redirect location must never be contacted or receive transfer_token"
        );
    }

    #[tokio::test]
    async fn resync_waits_while_in_flight_then_resumes_from_reported_offset() {
        use axum::extract::Request as AxumRequest;
        use axum::response::IntoResponse;
        use std::sync::atomic::AtomicUsize;

        let src_root = tempdir().unwrap();
        let resume_offset: u64 = 1024;
        let payload = incompressible_bytes(8192, 0x1234_5678_9abc_def1);

        let post_calls = Arc::new(AtomicUsize::new(0));
        let get_calls = Arc::new(AtomicUsize::new(0));
        type ResumedUpload = Arc<AsyncMutex<Option<(u64, Vec<u8>)>>>;
        let resumed_upload: ResumedUpload = Arc::new(AsyncMutex::new(None));

        let post_counter = Arc::clone(&post_calls);
        let get_counter = Arc::clone(&get_calls);
        let resumed_clone = Arc::clone(&resumed_upload);

        let target_app = Router::new().route(
            "/api/daemon/servers/{server_id}/transfer/receive",
            post(move |req: AxumRequest| {
                let post_counter = Arc::clone(&post_counter);
                let resumed = Arc::clone(&resumed_clone);
                async move {
                    let call = post_counter.fetch_add(1, Ordering::Relaxed) + 1;
                    let offset = req
                        .headers()
                        .get("x-skyport-transfer-offset")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(u64::MAX);
                    let body = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                        .await
                        .unwrap()
                        .to_vec();

                    if call == 1 {
                        return (StatusCode::BAD_GATEWAY, "502 Bad Gateway").into_response();
                    }

                    *resumed.lock().await = Some((offset, body));
                    AxumJson(json!({ "ok": true, "state": "completed" })).into_response()
                }
            })
            .get(move || {
                let get_counter = Arc::clone(&get_counter);
                async move {
                    let poll = get_counter.fetch_add(1, Ordering::Relaxed) + 1;
                    if poll <= 2 {
                        AxumJson(json!({
                            "state": "receiving",
                            "received": 0,
                            "expected": 0,
                            "in_flight": true,
                            "extract_done": 0,
                            "extract_total": 0,
                            "error": null
                        }))
                    } else {
                        AxumJson(json!({
                            "state": "receiving",
                            "received": resume_offset,
                            "expected": 0,
                            "in_flight": false,
                            "extract_done": 0,
                            "extract_total": 0,
                            "error": null
                        }))
                    }
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, target_app).await.unwrap();
        });

        let (push_params, archive_bytes) = build_mock_push_fixture(
            src_root.path(),
            104,
            954,
            format!("http://{addr}/api/daemon/servers/104/transfer/receive"),
            "http://127.0.0.1:9",
            &payload,
        );
        assert!(push_params.archive_size > resume_offset);

        stream_archive_to_target(&push_params).await.unwrap();

        assert_eq!(get_calls.load(Ordering::Relaxed), 3);
        assert_eq!(post_calls.load(Ordering::Relaxed), 2);
        let (seen_offset, seen_body) = resumed_upload
            .lock()
            .await
            .clone()
            .expect("second chunk upload should have been recorded");
        assert_eq!(seen_offset, resume_offset);
        assert_eq!(seen_body, archive_bytes[resume_offset as usize..]);
    }

    #[tokio::test]
    async fn resync_transitions_to_extraction_polling_without_reuploading_chunks() {
        use axum::response::IntoResponse;
        use std::sync::atomic::AtomicUsize;

        let src_root = tempdir().unwrap();
        let post_calls = Arc::new(AtomicUsize::new(0));
        let get_calls = Arc::new(AtomicUsize::new(0));

        let post_counter = Arc::clone(&post_calls);
        let get_counter = Arc::clone(&get_calls);

        let target_app = Router::new().route(
            "/api/daemon/servers/{server_id}/transfer/receive",
            post(move || {
                let post_counter = Arc::clone(&post_counter);
                async move {
                    post_counter.fetch_add(1, Ordering::Relaxed);
                    (StatusCode::BAD_GATEWAY, "502 Bad Gateway").into_response()
                }
            })
            .get(move || {
                let get_counter = Arc::clone(&get_counter);
                async move {
                    let poll = get_counter.fetch_add(1, Ordering::Relaxed) + 1;
                    if poll == 1 {
                        // Resync sees target already extracting.
                        AxumJson(json!({
                            "state": "extracting",
                            "received": 100,
                            "expected": 100,
                            "in_flight": false,
                            "extract_done": 40,
                            "extract_total": 100,
                            "error": null
                        }))
                    } else if poll == 2 {
                        // First wait_for_remote_extraction poll.
                        AxumJson(json!({
                            "state": "extracting",
                            "received": 100,
                            "expected": 100,
                            "in_flight": false,
                            "extract_done": 80,
                            "extract_total": 100,
                            "error": null
                        }))
                    } else {
                        AxumJson(json!({
                            "state": "completed",
                            "received": 100,
                            "expected": 100,
                            "in_flight": false,
                            "extract_done": 100,
                            "extract_total": 100,
                            "error": null
                        }))
                    }
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, target_app).await.unwrap();
        });

        let (push_params, _) = build_mock_push_fixture(
            src_root.path(),
            105,
            955,
            format!("http://{addr}/api/daemon/servers/105/transfer/receive"),
            "http://127.0.0.1:9",
            b"resync-extracting-payload",
        );

        stream_archive_to_target(&push_params).await.unwrap();

        assert_eq!(
            post_calls.load(Ordering::Relaxed),
            1,
            "must not re-upload chunks once resync reports extracting"
        );
        assert_eq!(get_calls.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn resync_succeeds_immediately_when_target_reports_completed() {
        use axum::response::IntoResponse;
        use std::sync::atomic::AtomicUsize;

        let src_root = tempdir().unwrap();
        let post_calls = Arc::new(AtomicUsize::new(0));
        let get_calls = Arc::new(AtomicUsize::new(0));

        let post_counter = Arc::clone(&post_calls);
        let get_counter = Arc::clone(&get_calls);

        let target_app = Router::new().route(
            "/api/daemon/servers/{server_id}/transfer/receive",
            post(move || {
                let post_counter = Arc::clone(&post_counter);
                async move {
                    post_counter.fetch_add(1, Ordering::Relaxed);
                    (StatusCode::BAD_GATEWAY, "502 Bad Gateway").into_response()
                }
            })
            .get(move || {
                let get_counter = Arc::clone(&get_counter);
                async move {
                    get_counter.fetch_add(1, Ordering::Relaxed);
                    AxumJson(json!({
                        "state": "completed",
                        "received": 100,
                        "expected": 100,
                        "in_flight": false,
                        "extract_done": 100,
                        "extract_total": 100,
                        "error": null
                    }))
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, target_app).await.unwrap();
        });

        let (push_params, _) = build_mock_push_fixture(
            src_root.path(),
            106,
            956,
            format!("http://{addr}/api/daemon/servers/106/transfer/receive"),
            "http://127.0.0.1:9",
            b"resync-completed-payload",
        );

        stream_archive_to_target(&push_params).await.unwrap();

        assert_eq!(post_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            get_calls.load(Ordering::Relaxed),
            1,
            "should succeed immediately without polling extraction"
        );
    }

    #[tokio::test]
    async fn resync_aborts_with_target_error_when_target_reports_failed() {
        use axum::response::IntoResponse;
        use std::sync::atomic::AtomicUsize;

        let src_root = tempdir().unwrap();
        let post_calls = Arc::new(AtomicUsize::new(0));
        let get_calls = Arc::new(AtomicUsize::new(0));

        let post_counter = Arc::clone(&post_calls);
        let get_counter = Arc::clone(&get_calls);

        let target_app = Router::new().route(
            "/api/daemon/servers/{server_id}/transfer/receive",
            post(move || {
                let post_counter = Arc::clone(&post_counter);
                async move {
                    post_counter.fetch_add(1, Ordering::Relaxed);
                    (StatusCode::BAD_GATEWAY, "502 Bad Gateway").into_response()
                }
            })
            .get(move || {
                let get_counter = Arc::clone(&get_counter);
                async move {
                    get_counter.fetch_add(1, Ordering::Relaxed);
                    AxumJson(json!({
                        "state": "failed",
                        "received": 0,
                        "expected": 100,
                        "in_flight": false,
                        "extract_done": 0,
                        "extract_total": 0,
                        "error": "Archive checksum verification failed on target."
                    }))
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, target_app).await.unwrap();
        });

        let (push_params, _) = build_mock_push_fixture(
            src_root.path(),
            107,
            957,
            format!("http://{addr}/api/daemon/servers/107/transfer/receive"),
            "http://127.0.0.1:9",
            b"resync-failed-payload",
        );

        let err = stream_archive_to_target(&push_params)
            .await
            .expect_err("resync failed state must abort push");

        assert!(
            err.to_string()
                .contains("Archive checksum verification failed on target."),
            "unexpected error: {err}"
        );
        assert_eq!(post_calls.load(Ordering::Relaxed), 1);
        assert_eq!(get_calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn wait_for_remote_extraction_aborts_immediately_on_cancellation() {
        let src_root = tempdir().unwrap();
        let target_app = Router::new().route(
            "/api/daemon/servers/{server_id}/transfer/receive",
            get(|| async {
                AxumJson(json!({
                    "state": "extracting",
                    "received": 100,
                    "expected": 100,
                    "in_flight": false,
                    "extract_done": 10,
                    "extract_total": 100,
                    "error": null
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, target_app).await.unwrap();
        });

        let (push_params, _) = build_mock_push_fixture(
            src_root.path(),
            108,
            958,
            format!("http://{addr}/api/daemon/servers/108/transfer/receive"),
            "http://127.0.0.1:9",
            b"cancel-extraction-payload",
        );

        let cancel_clone = push_params.cancel_token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel_clone.cancel();
        });

        let client = build_transfer_client().unwrap();
        let err = tokio::time::timeout(
            Duration::from_millis(500),
            wait_for_remote_extraction(&client, &push_params),
        )
        .await
        .expect("wait_for_remote_extraction must abort immediately on cancel")
        .expect_err("cancelled extraction wait must return error");

        assert!(
            err.to_string().contains("cancelled"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn run_push_task_cleans_archive_restores_offline_and_notifies_panel_on_failure() {
        use axum::response::IntoResponse;

        let src_root = tempdir().unwrap();
        let callbacks: Arc<AsyncMutex<Vec<Value>>> = Arc::new(AsyncMutex::new(Vec::new()));
        let callbacks_clone = Arc::clone(&callbacks);

        let panel_router = Router::new()
            .route(
                "/api/daemon/servers/{server_id}/runtime",
                post(
                    |AxumState(cb): AxumState<Arc<AsyncMutex<Vec<Value>>>>,
                     AxumJson(body): AxumJson<Value>| async move {
                        cb.lock().await.push(body);
                        AxumJson(json!({ "ok": true }))
                    },
                ),
            )
            .with_state(callbacks_clone);
        let panel_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let panel_addr = panel_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(panel_listener, panel_router).await.unwrap();
        });

        let target_app = Router::new().route(
            "/api/daemon/servers/{server_id}/transfer/receive",
            post(|| async {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    AxumJson(json!({ "message": "Simulated target rejection." })),
                )
                    .into_response()
            })
            .get(|| async {
                AxumJson(json!({
                    "state": "receiving",
                    "received": 0,
                    "expected": 0,
                    "in_flight": false,
                    "extract_done": 0,
                    "extract_total": 0,
                    "error": null
                }))
            }),
        );
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(target_listener, target_app).await.unwrap();
        });

        let server_id = 109;
        let transfer_id = 959;
        let (mut push_params, _) = build_mock_push_fixture(
            src_root.path(),
            server_id,
            transfer_id,
            format!("http://{target_addr}/api/daemon/servers/{server_id}/transfer/receive"),
            &format!("http://{panel_addr}"),
            b"run-push-task-failure-payload",
        );

        push_params.registry.initialize().unwrap();
        push_params
            .registry
            .upsert_server(&test_server_record(server_id, 1, 1024, "transferring"))
            .unwrap();

        let _cancel = push_params
            .transfers
            .begin_outbound_archive(server_id, transfer_id)
            .unwrap();
        assert!(push_params.transfers.mark_outbound_ready(
            transfer_id,
            push_params.archive_path.clone(),
            push_params.archive_size,
            push_params.archive_sha256.clone(),
        ));
        let ready = push_params
            .transfers
            .begin_outbound_push(server_id, transfer_id)
            .unwrap();
        push_params.cancel_token = ready.cancel_token;

        let archive_path = push_params.archive_path.clone();
        let registry = push_params.registry.clone();
        let transfers = push_params.transfers.clone();
        assert!(archive_path.exists());
        assert!(transfers.has_active_server_transfer(server_id));

        run_push_task(push_params).await;

        assert!(
            !archive_path.exists(),
            "source archive must be deleted on failure"
        );
        assert!(
            !transfers.has_active_server_transfer(server_id),
            "outbound transfer entry must be removed"
        );
        assert_eq!(
            registry.get_server_status(server_id).unwrap().as_deref(),
            Some("offline"),
            "source server status must be restored from transferring to offline"
        );

        let recorded = callbacks.lock().await.clone();
        let failed_cb = recorded
            .iter()
            .find(|cb| cb["transfer_status"] == "failed")
            .unwrap_or_else(|| panic!("expected failed callback, got: {recorded:?}"));
        assert_eq!(failed_cb["transfer_id"], transfer_id);
        assert_eq!(failed_cb["transfer_progress"], 0);
        assert!(
            failed_cb["transfer_error"]
                .as_str()
                .unwrap_or("")
                .contains("Simulated target rejection."),
            "unexpected failed callback payload: {failed_cb:?}"
        );
    }
}
