mod backups;
mod filesystem;
mod transfers;
mod websocket;

use backups::*;
use filesystem::*;
use transfers::*;
use websocket::*;

#[cfg(test)]
pub(crate) use transfers::register_test_active_transfer;
pub use transfers::{cleanup_orphaned_transfers, has_active_transfer};

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path as StdPath, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
#[cfg(test)]
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

#[cfg(test)]
use crate::config::project_root;
use crate::config::{DaemonConfig, NodeSection, managed_server_volume_path};
use crate::configuration;
use crate::docker::{DockerOutput, docker_command};
#[cfg(test)]
use crate::server_registry::ConsoleMessageRecord;
use crate::server_registry::{
    ManagedServerAllocation, ManagedServerCargo, ManagedServerFirewallRule,
    ManagedServerInterconnect, ManagedServerLimits, ManagedServerMount, ManagedServerRecord,
    ManagedServerUser, ManagedServerVariable, ManagedServerWorkflow, ManagedServerWorkflowStep,
    ServerRegistry,
};

use crate::configuration::PROTOCOL_VERSION;
use crate::quota::QUOTA_EXCEEDED_MESSAGE;

#[derive(Clone)]
struct ApiState {
    config_rx: watch::Receiver<DaemonConfig>,
    config_tx: watch::Sender<DaemonConfig>,
    server_registry: ServerRegistry,
    transfers: TransferManager,
}

#[derive(Debug, Deserialize)]
struct ConfigurationSyncRequest {
    uuid: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    name: String,
    fqdn: String,
    daemon_port: u16,
    sftp_port: u16,
    use_ssl: bool,
    location_name: String,
    location_country: String,
    updated_at: String,
}

#[derive(Debug, Deserialize)]
struct ServerSyncRequest {
    uuid: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    server: ServerPayload,
}

#[derive(Debug, Deserialize)]
struct ServerDeleteRequest {
    uuid: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    /// Also delete the server's volume. Sent when the panel cleans up the
    /// node a server was transferred away from. Absent in older panels, so
    /// it defaults to keeping the files.
    #[serde(default)]
    purge_volume: bool,
}

#[derive(Debug, Deserialize)]
struct ServerPowerRequest {
    uuid: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    signal: PowerSignal,
}

#[derive(Debug, Deserialize)]
struct WsAuthorizationQuery {
    uuid: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
}

#[derive(Debug, Deserialize)]
struct ServerFilesystemQuery {
    uuid: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    path: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ServerFileContentsRequest {
    uuid: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    path: String,
    contents: String,
}

#[derive(Debug, Deserialize)]
struct ServerCreateFilesystemEntryRequest {
    uuid: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    path: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct ServerDeleteFilesRequest {
    uuid: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    paths: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ServerRenameFilesystemEntryRequest {
    uuid: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    path: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct ServerTransferFilesRequest {
    uuid: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    paths: Vec<String>,
    destination: String,
}

#[derive(Debug, Deserialize)]
struct ServerUpdatePermissionsRequest {
    uuid: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    paths: Vec<String>,
    permissions: String,
}

#[derive(Debug, Deserialize)]
struct ServerArchiveFilesRequest {
    uuid: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    paths: Vec<String>,
    path: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct ServerExtractArchiveRequest {
    uuid: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    path: String,
    destination: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ServerPullFileRequest {
    uuid: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    url: String,
    #[serde(default)]
    path: Option<String>,
    /// Saved under this name; defaults to the URL's last path segment.
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    overwrite: bool,
}

#[derive(Debug, Deserialize)]
struct ServerUploadFileQuery {
    uuid: String,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    path: Option<String>,
    name: String,
    /// `overwrite=true` lets the upload replace an existing regular file.
    /// The panel only sends it for users with `file.update`; without it an
    /// existing target is refused with 409.
    #[serde(default)]
    overwrite: Option<String>,
}

fn query_flag(value: Option<&str>) -> bool {
    matches!(
        value
            .map(|value| value.trim().to_ascii_lowercase())
            .as_deref(),
        Some("true" | "1" | "yes" | "on")
    )
}

/// Upload errors become 409 when they mean "the file already exists".
fn upload_error(error: anyhow::Error) -> (StatusCode, Json<ApiErrorResponse>) {
    if error.downcast_ref::<UploadConflict>().is_some() {
        return error_response(StatusCode::CONFLICT, UPLOAD_CONFLICT_MESSAGE.to_string());
    }
    filesystem_error(error)
}

#[derive(Debug, Serialize)]
pub(super) struct FilesystemEntryPayload {
    kind: String,
    last_modified_at: Option<u64>,
    name: String,
    path: String,
    permissions: Option<String>,
    size_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
pub(super) struct DirectoryListingPayload {
    entries: Vec<FilesystemEntryPayload>,
    parent_path: Option<String>,
    path: String,
}

#[derive(Debug, Serialize)]
pub(super) struct FileContentsPayload {
    contents: String,
    last_modified_at: Option<u64>,
    path: String,
    permissions: Option<String>,
    size_bytes: u64,
}

#[derive(Debug, Serialize)]
struct ServerFilesystemMutationResponse {
    message: String,
    ok: bool,
}

#[derive(Debug, Deserialize)]
struct WsClientEvent {
    event: String,
    #[serde(default)]
    args: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct WsTokenPayload {
    daemon_uuid: String,
    exp: u64,
    #[allow(dead_code)]
    panel_version: String,
    protocol_version: u32,
    #[serde(default)]
    permissions: Vec<String>,
    server_id: u64,
    /// The panel user the token was issued to, for the activity log.
    #[serde(default)]
    user_id: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum PowerSignal {
    Start,
    Stop,
    Restart,
    Kill,
    Reinstall,
}

#[derive(Debug, Deserialize)]
pub(super) struct ServerPayload {
    pub(super) id: u64,
    pub(super) node_id: u64,
    name: String,
    status: String,
    #[serde(rename = "volume_path")]
    _volume_path: String,
    created_at: String,
    updated_at: String,
    docker_image: Option<String>,
    allocation: ServerAllocationPayload,
    #[serde(default)]
    allocations: Vec<ServerAllocationPayload>,
    user: ServerUserPayload,
    limits: ServerLimitsPayload,
    cargo: ServerCargoPayload,
    #[serde(default)]
    firewall_rules: Vec<ServerFirewallRulePayload>,
    #[serde(default)]
    interconnects: Vec<ServerInterconnectPayload>,
    #[serde(default)]
    workflows: Vec<ServerWorkflowPayload>,
    #[serde(default)]
    suspended: bool,
    #[serde(default)]
    mounts: Vec<ManagedServerMount>,
}

#[derive(Debug, Deserialize)]
struct ServerWorkflowPayload {
    id: u64,
    name: String,
    #[serde(default)]
    nodes: Vec<ServerWorkflowStepPayload>,
}

#[derive(Debug, Deserialize)]
struct ServerWorkflowStepPayload {
    id: String,
    #[serde(rename = "type")]
    step_type: String,
    kind: String,
    #[serde(default)]
    config: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct ServerInterconnectPayload {
    id: u64,
    name: String,
}

#[derive(Debug, Deserialize)]
struct ServerFirewallRulePayload {
    id: u64,
    direction: String,
    action: String,
    protocol: String,
    source: String,
    port_start: Option<u64>,
    port_end: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ServerAllocationPayload {
    id: u64,
    bind_ip: String,
    port: u64,
    ip_alias: Option<String>,
}

impl From<ServerAllocationPayload> for ManagedServerAllocation {
    fn from(payload: ServerAllocationPayload) -> Self {
        Self {
            id: payload.id,
            bind_ip: payload.bind_ip,
            port: payload.port,
            ip_alias: payload.ip_alias,
        }
    }
}

#[derive(Debug, Deserialize)]
struct ServerUserPayload {
    id: u64,
    name: String,
    email: String,
}

#[derive(Debug, Deserialize)]
struct ServerLimitsPayload {
    memory_mib: u64,
    cpu_limit: u64,
    disk_mib: u64,
    #[serde(default)]
    cpu_pinning: String,
    #[serde(default)]
    io_weight: u64,
}

#[derive(Debug, Deserialize)]
struct ServerCargoPayload {
    id: u64,
    name: String,
    slug: String,
    source_type: String,
    startup_command: String,
    config_files: String,
    config_startup: String,
    config_logs: String,
    config_stop: String,
    install_script: Option<String>,
    install_container: Option<String>,
    install_entrypoint: Option<String>,
    #[serde(default)]
    requires_privileged: bool,
    features: Vec<String>,
    docker_images: BTreeMap<String, String>,
    file_denylist: Vec<String>,
    file_hidden_list: Vec<String>,
    variables: Vec<ManagedServerVariable>,
    definition: Value,
}

#[derive(Debug, Serialize)]
struct ApiSuccessResponse {
    ok: bool,
}

/// `volume_purged` lets the panel tell a daemon that removed the files from
/// an older one that ignored `purge_volume` and kept them.
#[derive(Debug, Serialize)]
struct ServerDeleteResponse {
    ok: bool,
    volume_purged: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct ApiErrorResponse {
    message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ListenerSpec {
    address: SocketAddr,
    tls: Option<TlsPaths>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TlsPaths {
    cert_path: String,
    key_path: String,
}

struct RunningServer {
    handle: Handle,
    spec: ListenerSpec,
    task: JoinHandle<Result<()>>,
}

pub struct ApiService {
    config_rx: watch::Receiver<DaemonConfig>,
    config_tx: watch::Sender<DaemonConfig>,
    server_registry: ServerRegistry,
    cancellation: CancellationToken,
}

impl ApiService {
    pub fn new(
        config_rx: watch::Receiver<DaemonConfig>,
        config_tx: watch::Sender<DaemonConfig>,
        server_registry: ServerRegistry,
        cancellation: CancellationToken,
    ) -> Self {
        Self {
            config_rx,
            config_tx,
            server_registry,
            cancellation,
        }
    }

    pub async fn run(mut self) -> Result<()> {
        let state = ApiState {
            config_rx: self.config_rx.clone(),
            config_tx: self.config_tx.clone(),
            server_registry: self.server_registry.clone(),
            transfers: TransferManager::shared(),
        };
        let mut running: Option<RunningServer> = None;

        self.reconcile_server(&state, &mut running).await?;

        loop {
            tokio::select! {
                _ = self.cancellation.cancelled() => {
                    self.stop_server(&mut running).await?;
                    break;
                }
                changed = self.config_rx.changed() => {
                    if changed.is_err() {
                        self.stop_server(&mut running).await?;
                        break;
                    }

                    self.reconcile_server(&state, &mut running).await?;
                }
            }
        }

        Ok(())
    }

    async fn reconcile_server(
        &self,
        state: &ApiState,
        running: &mut Option<RunningServer>,
    ) -> Result<()> {
        let desired = listener_spec(&self.config_rx.borrow())?;

        if running.as_ref().map(|server| &server.spec) == desired.as_ref() {
            return Ok(());
        }

        self.stop_server(running).await?;

        if let Some(spec) = desired {
            *running = Some(start_server(spec, state.clone())?);
        } else {
            info!("api server waiting for node configuration");
        }

        Ok(())
    }

    async fn stop_server(&self, running: &mut Option<RunningServer>) -> Result<()> {
        let Some(server) = running.take() else {
            return Ok(());
        };

        server
            .handle
            .graceful_shutdown(Some(Duration::from_secs(5)));
        server
            .task
            .await
            .context("failed to join api server task")??;

        Ok(())
    }
}

/// Maximum request body size buffered by JSON/API extractors after auth.
/// Covers 2 MiB editor writes (with JSON escaping overhead) and server sync payloads.
const MAX_API_JSON_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Rejects unauthenticated daemon HTTP requests before body extractors (`Json<T>`)
/// can buffer or parse the request body.
async fn require_bearer_auth(
    State(state): State<ApiState>,
    request: Request,
    next: Next,
) -> Response {
    let config = state.config_rx.borrow().clone();
    if let Err(error) = authorize_request(&config, request.headers()) {
        return error.into_response();
    }
    next.run(request).await
}

fn build_router(state: ApiState) -> Router {
    let authenticated_routes = Router::new()
        .route("/api/daemon/configuration/sync", post(sync_configuration))
        .route("/api/daemon/servers/sync", post(sync_server))
        .route("/api/daemon/servers/{server_id}", delete(delete_server))
        .route(
            "/api/daemon/servers/{server_id}/files",
            get(list_server_files)
                .post(create_server_file)
                .delete(delete_server_files),
        )
        .route(
            "/api/daemon/servers/{server_id}/files/contents",
            get(read_server_file).put(write_server_file),
        )
        .route(
            "/api/daemon/servers/{server_id}/files/directories",
            post(create_server_directory),
        )
        .route(
            "/api/daemon/servers/{server_id}/files/rename",
            patch(rename_server_file),
        )
        .route(
            "/api/daemon/servers/{server_id}/files/move",
            post(move_server_files),
        )
        .route(
            "/api/daemon/servers/{server_id}/files/copy",
            post(copy_server_files),
        )
        .route(
            "/api/daemon/servers/{server_id}/files/permissions",
            patch(update_server_file_permissions),
        )
        .route(
            "/api/daemon/servers/{server_id}/files/archive",
            post(create_server_archive),
        )
        .route(
            "/api/daemon/servers/{server_id}/files/extract",
            post(extract_server_archive),
        )
        .route(
            "/api/daemon/servers/{server_id}/files/upload",
            // `upload_server_file` streams `axum::body::Body` directly to disk and
            // enforces `MAX_UPLOAD_BYTES` + disk quota in `stream_body_to_file`.
            post(upload_server_file).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/api/daemon/servers/{server_id}/files/pull",
            post(pull_server_file),
        )
        .route("/api/daemon/servers/{server_id}/power", post(power_server))
        .route(
            "/api/daemon/servers/{server_id}/backups",
            post(handle_backup),
        )
        .route(
            "/api/daemon/servers/{server_id}/transfer",
            post(handle_transfer),
        )
        .route(
            "/api/daemon/servers/{server_id}/backups/{backup_uuid}/download",
            get(download_backup),
        )
        .route(
            "/api/daemon/servers/{server_id}/install-log",
            get(download_install_log),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_bearer_auth,
        ));

    Router::new()
        .merge(authenticated_routes)
        // Target transfer receive authenticates via a single-use transfer token and streams large archives.
        .route(
            "/api/daemon/servers/{server_id}/transfer/receive",
            post(receive_transfer)
                .layer(DefaultBodyLimit::disable())
                .get(receive_transfer_status),
        )
        // WebSocket upgrades authenticate inside WS frames (`authorize_ws`), not via Bearer header.
        .route("/api/daemon/servers/{server_id}/ws", get(server_ws))
        .layer(DefaultBodyLimit::max(MAX_API_JSON_BODY_BYTES))
        .with_state(state)
}

fn start_server(spec: ListenerSpec, state: ApiState) -> Result<RunningServer> {
    let handle = Handle::new();
    let app = build_router(state);
    let server_handle = handle.clone();
    let server_spec = spec.clone();

    let task = tokio::spawn(async move {
        let result = match &server_spec.tls {
            Some(tls) => {
                let config = RustlsConfig::from_pem_file(&tls.cert_path, &tls.key_path)
                    .await
                    .context("failed to load tls certificate files")?;

                info!(
                    address = %server_spec.address,
                    cert_path = %tls.cert_path,
                    key_path = %tls.key_path,
                    "api server listening with tls"
                );

                axum_server::bind_rustls(server_spec.address, config)
                    .handle(server_handle)
                    .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
                    .await
                    .context("tls api server stopped")
            }
            None => {
                info!(address = %server_spec.address, "api server listening without tls");

                axum_server::bind(server_spec.address)
                    .handle(server_handle)
                    .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
                    .await
                    .context("api server stopped")
            }
        };

        if let Err(error) = &result {
            warn!(error = %error, "api server exited with error");
        }

        result
    });

    Ok(RunningServer { handle, spec, task })
}

fn listener_spec(config: &DaemonConfig) -> Result<Option<ListenerSpec>> {
    let Some(node) = &config.node else {
        return Ok(None);
    };

    let address = SocketAddr::from((Ipv4Addr::UNSPECIFIED, node.daemon_port));
    let tls = if node.use_ssl {
        let cert_path = node
            .tls_cert_path
            .clone()
            .context("tls_cert_path is required when SSL is enabled")?;
        let key_path = node
            .tls_key_path
            .clone()
            .context("tls_key_path is required when SSL is enabled")?;

        Some(TlsPaths {
            cert_path,
            key_path,
        })
    } else {
        None
    };

    Ok(Some(ListenerSpec { address, tls }))
}

async fn sync_configuration(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<ConfigurationSyncRequest>,
) -> std::result::Result<Json<ApiSuccessResponse>, (StatusCode, Json<ApiErrorResponse>)> {
    let mut config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &payload.uuid, payload.protocol_version)?;

    let tls_cert_path = config
        .node
        .as_ref()
        .and_then(|node| node.tls_cert_path.clone());
    let tls_key_path = config
        .node
        .as_ref()
        .and_then(|node| node.tls_key_path.clone());

    config.node = Some(NodeSection {
        name: payload.name,
        fqdn: payload.fqdn,
        daemon_port: payload.daemon_port,
        sftp_port: payload.sftp_port,
        use_ssl: payload.use_ssl,
        location_name: payload.location_name,
        location_country: payload.location_country,
        updated_at: payload.updated_at,
        tls_cert_path,
        tls_key_path,
    });

    configuration::ensure_node_runtime_configuration(&mut config)
        .map_err(|error| error_response(StatusCode::UNPROCESSABLE_ENTITY, error.to_string()))?;

    if let Some(node) = &config.node {
        config.persist_node_configuration(node).map_err(|error| {
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to persist node configuration: {error}"),
            )
        })?;
    }

    let _ = state.config_tx.send(config);

    Ok(Json(ApiSuccessResponse { ok: true }))
}

async fn sync_server(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<ServerSyncRequest>,
) -> std::result::Result<Json<ApiSuccessResponse>, (StatusCode, Json<ApiErrorResponse>)> {
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &payload.uuid, payload.protocol_version)?;

    let configured_node_id = config.panel.node_id.ok_or_else(|| {
        error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "This daemon is not enrolled to a node yet.".to_string(),
        )
    })?;

    if payload.server.node_id != configured_node_id {
        return Err(error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "The server does not belong to this node.".to_string(),
        ));
    }

    managed_server_volume_path(payload.server.id).map_err(internal_error)?;

    let existing = state
        .server_registry
        .get_server(payload.server.id)
        .map_err(|error| {
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to load existing server state: {error}"),
            )
        })?;

    let existing = match existing {
        Some(previous) if is_replaced_by(&previous, &payload.server) => {
            retire_replaced_server(&state, &previous).await?;
            None
        }
        existing => existing,
    };

    let keep_creation_time = trusted_creation_time(&payload.server).is_none();
    let mut server = build_managed_server_from_payload(payload.server);
    // A placeholder creation time must not replace the one already known.
    if let Some(previous) = existing.as_ref().filter(|_| keep_creation_time) {
        server.created_at.clone_from(&previous.created_at);
    }

    state
        .server_registry
        .upsert_server(&server)
        .map_err(|error| {
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to persist server state: {error}"),
            )
        })?;

    state.transfers.mark_server_finalized(server.id);

    handle_synced_server_update(&state.server_registry, existing.as_ref(), &server)
        .await
        .map_err(internal_error)?;

    info!(server_id = server.id, node_id = server.node_id, name = %server.name, "server state synced");

    Ok(Json(ApiSuccessResponse { ok: true }))
}

/// Whether `incoming` is a different server than `previous` that reuses its
/// id: it was created later. Server ids restart at 1 when a node is enrolled
/// with a new panel, and the new server must not inherit the old one's
/// container or files.
///
/// Only the seconds of the timestamps are compared, so formatting changes
/// between panel versions do not count. A payload whose creation time is
/// after its own update time (an old panel sends the current time for a
/// server without one) is never treated as a replacement.
fn is_replaced_by(previous: &ManagedServerRecord, incoming: &ServerPayload) -> bool {
    let (Some(before), Some(created)) = (
        timestamp_seconds(&previous.created_at),
        trusted_creation_time(incoming),
    ) else {
        return false;
    };

    created > before
}

/// The payload's creation time, unless it is after its own update time.
fn trusted_creation_time(payload: &ServerPayload) -> Option<String> {
    let created = timestamp_seconds(&payload.created_at)?;
    let updated = timestamp_seconds(&payload.updated_at)?;
    (created <= updated).then_some(created)
}

/// `YYYY-MM-DDTHH:MM:SS` from the start of an ISO 8601 or SQL timestamp.
fn timestamp_seconds(timestamp: &str) -> Option<String> {
    let prefix = timestamp.get(..19)?;
    let shape_ok = prefix.bytes().enumerate().all(|(index, byte)| match index {
        4 | 7 => byte == b'-',
        10 => byte == b'T' || byte == b' ',
        13 | 16 => byte == b':',
        _ => byte.is_ascii_digit(),
    });
    shape_ok.then(|| prefix.replace(' ', "T"))
}

/// Stops and removes what is left of `previous`, a server that was replaced
/// by a different server with the same id, and moves its files aside into
/// the retired directory next to the volumes instead of handing them to the
/// new server. Nothing is deleted.
async fn retire_replaced_server(
    state: &ApiState,
    previous: &ManagedServerRecord,
) -> std::result::Result<(), (StatusCode, Json<ApiErrorResponse>)> {
    let server_id = previous.id;
    warn!(
        server_id,
        name = %previous.name,
        created_at = %previous.created_at,
        "the panel sent a different server with the id of an existing one; retiring the old server"
    );

    crate::server_lifecycle::cancel_server_work(
        server_id,
        crate::server_lifecycle::IN_FLIGHT_CANCEL_TIMEOUT,
    )
    .await;

    // Its files may only move once no container can still write to them.
    remove_server_containers_strictly(server_id)
        .await
        .map_err(|error| {
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to remove the containers of the replaced server: {error:#}"),
            )
        })?;
    forget_resource_snapshot(server_id);
    crate::firewall::forget_server_firewall_lock(server_id);

    let volume_path = state
        .transfers
        .volume_path_for(server_id)
        .map_err(internal_error)?;
    let retired =
        tokio::task::spawn_blocking(move || crate::volume_fs::retire_volume(&volume_path))
            .await
            .context("failed to join volume retire task")
            .map_err(internal_error)?
            .map_err(|error| {
                error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to move the replaced server's files aside: {error}"),
                )
            })?;

    state
        .server_registry
        .delete_server(server_id)
        .map_err(internal_error)?;

    if let Some(name) = retired {
        warn!(
            server_id,
            retired_as = %name.to_string_lossy(),
            "the replaced server's files were moved to {}",
            crate::volume_fs::RETIRED_DIR_NAME
        );
    }

    Ok(())
}

/// Stores a server the panel expects on this node but the daemon does not
/// know, from the panel's `GET /api/daemon/servers/{id}/sync` answer.
/// `false` when the payload is for another node. A server that was pushed in
/// the meantime is left as it is.
pub(crate) fn adopt_server_from_panel(
    registry: &ServerRegistry,
    node_id: u64,
    payload: Value,
) -> Result<bool> {
    #[derive(Deserialize)]
    struct Envelope {
        server: ServerPayload,
    }

    let envelope: Envelope =
        serde_json::from_value(payload).context("the panel sent an invalid server")?;
    if envelope.server.node_id != node_id {
        return Ok(false);
    }
    managed_server_volume_path(envelope.server.id)?;
    if registry.get_server(envelope.server.id)?.is_some() {
        return Ok(true);
    }

    registry.upsert_server(&build_managed_server_from_payload(envelope.server))?;

    Ok(true)
}

pub(super) fn build_managed_server_from_payload(payload: ServerPayload) -> ManagedServerRecord {
    let expected_volume_path = format!("volumes/{}", payload.id);

    ManagedServerRecord {
        id: payload.id,
        node_id: payload.node_id,
        name: payload.name,
        status: payload.status,
        volume_path: expected_volume_path,
        created_at: payload.created_at,
        updated_at: payload.updated_at,
        docker_image: payload.docker_image,
        allocation: payload.allocation.into(),
        allocations: payload.allocations.into_iter().map(Into::into).collect(),
        firewall_rules: payload
            .firewall_rules
            .into_iter()
            .map(|rule| ManagedServerFirewallRule {
                id: rule.id,
                direction: rule.direction,
                action: rule.action,
                protocol: rule.protocol,
                source: rule.source,
                port_start: rule.port_start,
                port_end: rule.port_end,
            })
            .collect(),
        interconnects: payload
            .interconnects
            .into_iter()
            .map(|ic| ManagedServerInterconnect {
                id: ic.id,
                name: ic.name,
            })
            .collect(),
        workflows: payload
            .workflows
            .into_iter()
            .map(|w| ManagedServerWorkflow {
                id: w.id,
                name: w.name,
                nodes: w
                    .nodes
                    .into_iter()
                    .map(|n| ManagedServerWorkflowStep {
                        id: n.id,
                        step_type: n.step_type,
                        kind: n.kind,
                        config: n.config,
                    })
                    .collect(),
            })
            .collect(),
        container_id: None,
        last_error: None,
        suspended: payload.suspended,
        mounts: payload.mounts,
        user: ManagedServerUser {
            id: payload.user.id,
            name: payload.user.name,
            email: payload.user.email,
        },
        limits: ManagedServerLimits {
            memory_mib: payload.limits.memory_mib,
            cpu_limit: payload.limits.cpu_limit,
            disk_mib: payload.limits.disk_mib,
            cpu_pinning: payload.limits.cpu_pinning,
            io_weight: payload.limits.io_weight,
        },
        cargo: ManagedServerCargo {
            id: payload.cargo.id,
            name: payload.cargo.name,
            slug: payload.cargo.slug,
            source_type: payload.cargo.source_type,
            startup_command: payload.cargo.startup_command,
            config_files: payload.cargo.config_files,
            config_startup: payload.cargo.config_startup,
            config_logs: payload.cargo.config_logs,
            config_stop: payload.cargo.config_stop,
            install_script: payload.cargo.install_script,
            install_container: payload.cargo.install_container,
            install_entrypoint: payload.cargo.install_entrypoint,
            requires_privileged: payload.cargo.requires_privileged,
            features: payload.cargo.features,
            docker_images: payload.cargo.docker_images,
            file_denylist: payload.cargo.file_denylist,
            file_hidden_list: payload.cargo.file_hidden_list,
            variables: payload.cargo.variables,
            definition: payload.cargo.definition,
        },
    }
}

async fn delete_server(
    Path(server_id): Path<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<ServerDeleteRequest>,
) -> std::result::Result<Json<ServerDeleteResponse>, (StatusCode, Json<ApiErrorResponse>)> {
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &payload.uuid, payload.protocol_version)?;

    if payload.purge_volume && state.transfers.has_pending_server_transfer(server_id) {
        return Err(error_response(
            StatusCode::CONFLICT,
            "A transfer is still in progress for this server.".to_string(),
        ));
    }

    // An install or boot still running would otherwise go on writing to the
    // volume and could start the container again after it is removed.
    crate::server_lifecycle::cancel_server_work(
        server_id,
        crate::server_lifecycle::IN_FLIGHT_CANCEL_TIMEOUT,
    )
    .await;

    let deleted = state
        .server_registry
        .delete_server(server_id)
        .map_err(|error| {
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to delete server state: {error}"),
            )
        })?;

    state.transfers.mark_server_finalized(server_id);

    if payload.purge_volume {
        // Files are only deleted once Docker confirms no container can still
        // have them bind-mounted; otherwise the panel retries later.
        remove_server_containers_strictly(server_id)
            .await
            .map_err(|error| {
                error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to remove server containers: {error:#}"),
                )
            })?;
    } else if let Err(error) = remove_runtime_and_install_containers(server_id).await {
        warn!(
            server_id,
            error = %error,
            "failed to remove containers during server deletion"
        );
    }

    forget_resource_snapshot(server_id);
    crate::firewall::forget_server_firewall_lock(server_id);

    if payload.purge_volume {
        purge_server_volume(&state, server_id).await?;
    }

    if deleted {
        info!(server_id, "server state deleted");
    } else {
        warn!(
            server_id,
            "server state delete requested for missing record"
        );
    }

    Ok(Json(ServerDeleteResponse {
        ok: true,
        volume_purged: payload.purge_volume,
    }))
}

/// Detaches the volume immediately (so the path is free again) and deletes it
/// in the background. Idempotent: a missing volume is not an error.
async fn purge_server_volume(
    state: &ApiState,
    server_id: u64,
) -> std::result::Result<(), (StatusCode, Json<ApiErrorResponse>)> {
    let volume_path = state
        .transfers
        .volume_path_for(server_id)
        .map_err(internal_error)?;

    let trashed = tokio::task::spawn_blocking(move || crate::volume_fs::trash_volume(&volume_path))
        .await
        .context("failed to join volume trash task")
        .map_err(internal_error)?
        .map_err(|error| {
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to remove server files: {error}"),
            )
        })?;

    let Some(trashed) = trashed else {
        return Ok(());
    };

    info!(
        server_id,
        "server volume detached; deleting in the background"
    );
    tokio::task::spawn_blocking(move || {
        if let Err(error) = trashed.purge() {
            warn!(server_id, error = %error, "failed to delete trashed server volume; it will be retried on restart");
        }
    });

    Ok(())
}

async fn list_server_files(
    Path(server_id): Path<u64>,
    Query(query): Query<ServerFilesystemQuery>,
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> std::result::Result<Json<DirectoryListingPayload>, (StatusCode, Json<ApiErrorResponse>)> {
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &query.uuid, query.protocol_version)?;
    let server = load_managed_server(&state.server_registry, &config, server_id)?;
    let requested_path = query.path.unwrap_or_default();

    let listing = tokio::task::spawn_blocking(move || list_directory(&server, &requested_path))
        .await
        .context("failed to join files listing task")
        .map_err(internal_error)?
        .map_err(filesystem_error)?;

    Ok(Json(listing))
}

async fn read_server_file(
    Path(server_id): Path<u64>,
    Query(query): Query<ServerFilesystemQuery>,
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> std::result::Result<Json<FileContentsPayload>, (StatusCode, Json<ApiErrorResponse>)> {
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &query.uuid, query.protocol_version)?;
    let server = load_managed_server(&state.server_registry, &config, server_id)?;
    let requested_path = query.path.unwrap_or_default();

    let file = tokio::task::spawn_blocking(move || read_text_file(&server, &requested_path))
        .await
        .context("failed to join file read task")
        .map_err(internal_error)?
        .map_err(filesystem_error)?;

    Ok(Json(file))
}

async fn write_server_file(
    Path(server_id): Path<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<ServerFileContentsRequest>,
) -> std::result::Result<Json<ServerFilesystemMutationResponse>, (StatusCode, Json<ApiErrorResponse>)>
{
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &payload.uuid, payload.protocol_version)?;
    let server = load_managed_server(&state.server_registry, &config, server_id)?;

    tokio::task::spawn_blocking(move || write_text_file(&server, &payload.path, &payload.contents))
        .await
        .context("failed to join file write task")
        .map_err(internal_error)?
        .map_err(filesystem_error)?;

    Ok(Json(ServerFilesystemMutationResponse {
        message: "File saved successfully.".to_string(),
        ok: true,
    }))
}

async fn create_server_file(
    Path(server_id): Path<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<ServerCreateFilesystemEntryRequest>,
) -> std::result::Result<Json<ServerFilesystemMutationResponse>, (StatusCode, Json<ApiErrorResponse>)>
{
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &payload.uuid, payload.protocol_version)?;
    let server = load_managed_server(&state.server_registry, &config, server_id)?;

    tokio::task::spawn_blocking(move || create_file(&server, &payload.path, &payload.name))
        .await
        .context("failed to join file creation task")
        .map_err(internal_error)?
        .map_err(filesystem_error)?;

    Ok(Json(ServerFilesystemMutationResponse {
        message: "File created successfully.".to_string(),
        ok: true,
    }))
}

async fn create_server_directory(
    Path(server_id): Path<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<ServerCreateFilesystemEntryRequest>,
) -> std::result::Result<Json<ServerFilesystemMutationResponse>, (StatusCode, Json<ApiErrorResponse>)>
{
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &payload.uuid, payload.protocol_version)?;
    let server = load_managed_server(&state.server_registry, &config, server_id)?;

    tokio::task::spawn_blocking(move || create_directory(&server, &payload.path, &payload.name))
        .await
        .context("failed to join directory creation task")
        .map_err(internal_error)?
        .map_err(filesystem_error)?;

    Ok(Json(ServerFilesystemMutationResponse {
        message: "Directory created successfully.".to_string(),
        ok: true,
    }))
}

async fn delete_server_files(
    Path(server_id): Path<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<ServerDeleteFilesRequest>,
) -> std::result::Result<Json<ServerFilesystemMutationResponse>, (StatusCode, Json<ApiErrorResponse>)>
{
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &payload.uuid, payload.protocol_version)?;
    let server = load_managed_server(&state.server_registry, &config, server_id)?;
    let deleted_count = payload.paths.len();

    tokio::task::spawn_blocking(move || delete_files(&server, &payload.paths))
        .await
        .context("failed to join file deletion task")
        .map_err(internal_error)?
        .map_err(filesystem_error)?;

    Ok(Json(ServerFilesystemMutationResponse {
        message: if deleted_count == 1 {
            "Deleted 1 item.".to_string()
        } else {
            format!("Deleted {deleted_count} items.")
        },
        ok: true,
    }))
}

async fn rename_server_file(
    Path(server_id): Path<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<ServerRenameFilesystemEntryRequest>,
) -> std::result::Result<Json<ServerFilesystemMutationResponse>, (StatusCode, Json<ApiErrorResponse>)>
{
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &payload.uuid, payload.protocol_version)?;
    let server = load_managed_server(&state.server_registry, &config, server_id)?;

    tokio::task::spawn_blocking(move || {
        rename_filesystem_entry(&server, &payload.path, &payload.name)
    })
    .await
    .context("failed to join file rename task")
    .map_err(internal_error)?
    .map_err(filesystem_error)?;

    Ok(Json(ServerFilesystemMutationResponse {
        message: "Item renamed successfully.".to_string(),
        ok: true,
    }))
}

async fn move_server_files(
    Path(server_id): Path<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<ServerTransferFilesRequest>,
) -> std::result::Result<Json<ServerFilesystemMutationResponse>, (StatusCode, Json<ApiErrorResponse>)>
{
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &payload.uuid, payload.protocol_version)?;
    let server = load_managed_server(&state.server_registry, &config, server_id)?;
    let moved_count = payload.paths.len();

    tokio::task::spawn_blocking(move || move_files(&server, &payload.paths, &payload.destination))
        .await
        .context("failed to join file move task")
        .map_err(internal_error)?
        .map_err(filesystem_error)?;

    Ok(Json(ServerFilesystemMutationResponse {
        message: if moved_count == 1 {
            "Moved 1 item.".to_string()
        } else {
            format!("Moved {moved_count} items.")
        },
        ok: true,
    }))
}

async fn copy_server_files(
    Path(server_id): Path<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<ServerTransferFilesRequest>,
) -> std::result::Result<Json<ServerFilesystemMutationResponse>, (StatusCode, Json<ApiErrorResponse>)>
{
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &payload.uuid, payload.protocol_version)?;
    let server = load_managed_server(&state.server_registry, &config, server_id)?;
    let copied_count = payload.paths.len();

    tokio::task::spawn_blocking(move || copy_files(&server, &payload.paths, &payload.destination))
        .await
        .context("failed to join file copy task")
        .map_err(internal_error)?
        .map_err(filesystem_error)?;

    Ok(Json(ServerFilesystemMutationResponse {
        message: if copied_count == 1 {
            "Copied 1 item.".to_string()
        } else {
            format!("Copied {copied_count} items.")
        },
        ok: true,
    }))
}

async fn update_server_file_permissions(
    Path(server_id): Path<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<ServerUpdatePermissionsRequest>,
) -> std::result::Result<Json<ServerFilesystemMutationResponse>, (StatusCode, Json<ApiErrorResponse>)>
{
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &payload.uuid, payload.protocol_version)?;
    let server = load_managed_server(&state.server_registry, &config, server_id)?;

    tokio::task::spawn_blocking(move || {
        update_file_permissions(&server, &payload.paths, &payload.permissions)
    })
    .await
    .context("failed to join permissions update task")
    .map_err(internal_error)?
    .map_err(filesystem_error)?;

    Ok(Json(ServerFilesystemMutationResponse {
        message: "Permissions updated successfully.".to_string(),
        ok: true,
    }))
}

async fn create_server_archive(
    Path(server_id): Path<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<ServerArchiveFilesRequest>,
) -> std::result::Result<Json<ServerFilesystemMutationResponse>, (StatusCode, Json<ApiErrorResponse>)>
{
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &payload.uuid, payload.protocol_version)?;
    let server = load_managed_server(&state.server_registry, &config, server_id)?;

    tokio::task::spawn_blocking(move || {
        create_archive(&server, &payload.paths, &payload.path, &payload.name)
    })
    .await
    .context("failed to join archive creation task")
    .map_err(internal_error)?
    .map_err(filesystem_error)?;

    Ok(Json(ServerFilesystemMutationResponse {
        message: "Archive created successfully.".to_string(),
        ok: true,
    }))
}

async fn extract_server_archive(
    Path(server_id): Path<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<ServerExtractArchiveRequest>,
) -> std::result::Result<Json<ServerFilesystemMutationResponse>, (StatusCode, Json<ApiErrorResponse>)>
{
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &payload.uuid, payload.protocol_version)?;
    let server = load_managed_server(&state.server_registry, &config, server_id)?;
    let destination = payload.destination.unwrap_or_default();

    tokio::task::spawn_blocking(move || extract_archive(&server, &payload.path, &destination))
        .await
        .context("failed to join archive extraction task")
        .map_err(internal_error)?
        .map_err(filesystem_error)?;

    Ok(Json(ServerFilesystemMutationResponse {
        message: "Archive extracted successfully.".to_string(),
        ok: true,
    }))
}

/// Maximum size of a file accepted by the upload endpoint.
const MAX_UPLOAD_BYTES: u64 = 1024 * 1024 * 1024;

async fn upload_server_file(
    Path(server_id): Path<u64>,
    Query(query): Query<ServerUploadFileQuery>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> std::result::Result<Json<ServerFilesystemMutationResponse>, (StatusCode, Json<ApiErrorResponse>)>
{
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &query.uuid, query.protocol_version)?;
    let server = load_managed_server(&state.server_registry, &config, server_id)?;
    let target_path = query.path.unwrap_or_default();
    let file_name = query.name;

    // The body is streamed into a private staging file (outside the volume)
    // so memory stays flat, the tenant cannot race the partial file, and a
    // failed transfer never leaves a truncated file under its real name.
    let overwrite = query_flag(query.overwrite.as_deref());
    let (mut upload, file) = tokio::task::spawn_blocking(move || {
        begin_upload(&server, &target_path, &file_name, overwrite)
    })
    .await
    .context("failed to join file upload task")
    .map_err(internal_error)?
    .map_err(upload_error)?;

    // Refuse early when the declared length already exceeds the disk limit;
    // the streamed bytes are counted too, since the header may be absent or wrong.
    let allowance = upload.allowance();
    let declared_length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if declared_length.is_some_and(|length| length > allowance) {
        return Err(error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            QUOTA_EXCEEDED_MESSAGE.to_string(),
        ));
    }

    let (limit, limit_message) = if allowance < MAX_UPLOAD_BYTES {
        (allowance, QUOTA_EXCEEDED_MESSAGE)
    } else {
        (
            MAX_UPLOAD_BYTES,
            "Uploaded files may not be larger than 1 GB.",
        )
    };
    let size = stream_body_to_file_with_reserve(
        body,
        tokio::fs::File::from_std(file),
        limit,
        limit_message,
        Some(&mut upload),
    )
    .await
    .map_err(filesystem_error)?;

    tokio::task::spawn_blocking(move || upload.finish(size))
        .await
        .context("failed to join file upload task")
        .map_err(internal_error)?
        .map_err(upload_error)?;

    Ok(Json(ServerFilesystemMutationResponse {
        message: "File uploaded successfully.".to_string(),
        ok: true,
    }))
}

/// Redirects followed by a pull; each hop is vetted like the first URL.
const PULL_MAX_REDIRECTS: usize = 5;
const PULL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound on a whole pull, so a trickling server cannot pin a task forever.
const PULL_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Downloads a URL into the server's volume (Wings' "pull"). The URL and every
/// redirect are vetted against private addresses with DNS pinned, the body is
/// staged outside the volume like an upload, and the size is held to the
/// lower of the disk allowance and `MAX_UPLOAD_BYTES`.
async fn pull_server_file(
    Path(server_id): Path<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<ServerPullFileRequest>,
) -> std::result::Result<Json<ServerFilesystemMutationResponse>, (StatusCode, Json<ApiErrorResponse>)>
{
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &payload.uuid, payload.protocol_version)?;
    let server = load_managed_server(&state.server_registry, &config, server_id)?;

    let refuse = |message: String| error_response(StatusCode::UNPROCESSABLE_ENTITY, message);
    let started = Instant::now();
    let mut url = payload.url.trim().to_string();
    let mut hops = 0;
    let (response, final_url) = loop {
        let target = crate::workflow::vet_outbound_url(
            &url,
            config.daemon.allow_private_downloads,
            "download",
            "daemon.allow_private_downloads",
        )
        .await
        .map_err(|error| refuse(format!("{error:#}")))?;
        let client = crate::workflow::outbound_client(
            reqwest::Client::builder()
                .connect_timeout(PULL_CONNECT_TIMEOUT)
                .timeout(PULL_TIMEOUT.saturating_sub(started.elapsed())),
            &target,
        )
        .map_err(internal_error)?;
        let response = client
            .get(target.url.clone())
            .header(header::USER_AGENT, "skyportd")
            .send()
            .await
            .map_err(|error| refuse(format!("The download failed: {}", without_url(&error))))?;

        if response.status().is_redirection() {
            hops += 1;
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .filter(|_| hops <= PULL_MAX_REDIRECTS)
                .ok_or_else(|| refuse("The download redirected too many times.".to_string()))?;
            url = target
                .url
                .join(location)
                .map_err(|_| refuse("The download redirected to an invalid URL.".to_string()))?
                .to_string();
            continue;
        }

        if !response.status().is_success() {
            return Err(refuse(format!(
                "The remote server answered {}.",
                response.status()
            )));
        }

        break (response, target.url);
    };

    let file_name = match payload
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        Some(name) => name.to_string(),
        None => pull_file_name(&final_url)
            .ok_or_else(|| refuse("Give the downloaded file a name.".to_string()))?,
    };

    let target_path = payload.path.unwrap_or_default();
    let overwrite = payload.overwrite;
    let (mut upload, file) = tokio::task::spawn_blocking(move || {
        begin_upload(&server, &target_path, &file_name, overwrite)
    })
    .await
    .context("failed to join file pull task")
    .map_err(internal_error)?
    .map_err(upload_error)?;

    let allowance = upload.allowance();
    if response
        .content_length()
        .is_some_and(|length| length > allowance)
    {
        return Err(error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            QUOTA_EXCEEDED_MESSAGE.to_string(),
        ));
    }
    let (limit, limit_message) = if allowance < MAX_UPLOAD_BYTES {
        (allowance, QUOTA_EXCEEDED_MESSAGE)
    } else {
        (
            MAX_UPLOAD_BYTES,
            "Downloaded files may not be larger than 1 GB.",
        )
    };
    if response
        .content_length()
        .is_some_and(|length| length > limit)
    {
        return Err(error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            limit_message.to_string(),
        ));
    }

    let body = axum::body::Body::from_stream(response.bytes_stream());
    let size = stream_body_to_file_with_reserve(
        body,
        tokio::fs::File::from_std(file),
        limit,
        limit_message,
        Some(&mut upload),
    )
    .await
    .map_err(filesystem_error)?;

    tokio::task::spawn_blocking(move || upload.finish(size))
        .await
        .context("failed to join file pull task")
        .map_err(internal_error)?
        .map_err(upload_error)?;

    Ok(Json(ServerFilesystemMutationResponse {
        message: "File downloaded successfully.".to_string(),
        ok: true,
    }))
}

/// A reqwest error's message without the URL, which may carry credentials.
fn without_url(error: &reqwest::Error) -> String {
    let mut message = error.to_string();
    if let Some(url) = error.url() {
        message = message
            .replace(&format!(" ({url})"), "")
            .replace(url.as_str(), "the URL");
    }
    if error.is_timeout() {
        return "the remote server took too long to respond.".to_string();
    }
    if error.is_connect() {
        return "could not connect to the remote server.".to_string();
    }
    message
}

/// The file name a pulled URL implies: its last path segment, percent-decoded.
fn pull_file_name(url: &url::Url) -> Option<String> {
    let segment = url.path_segments()?.next_back()?;
    let mut bytes = Vec::with_capacity(segment.len());
    let raw = segment.as_bytes();
    let mut index = 0;
    while index < raw.len() {
        let decoded = (raw[index] == b'%' && index + 2 < raw.len())
            .then(|| std::str::from_utf8(&raw[index + 1..index + 3]).ok())
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match decoded {
            Some(byte) => {
                bytes.push(byte);
                index += 3;
            }
            None => {
                bytes.push(raw[index]);
                index += 1;
            }
        }
    }
    let name = String::from_utf8(bytes).ok()?;
    let name = name.trim();
    (!name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\0']))
        .then(|| name.to_string())
}

/// Streams the body into `file`, failing with `limit_message` once more than
/// `max_bytes` arrive. Returns the number of bytes written.
#[cfg_attr(not(test), allow(dead_code))]
async fn stream_body_to_file(
    body: axum::body::Body,
    file: tokio::fs::File,
    max_bytes: u64,
    limit_message: &str,
) -> Result<u64> {
    stream_body_to_file_with_reserve(body, file, max_bytes, limit_message, None).await
}

async fn stream_body_to_file_with_reserve(
    body: axum::body::Body,
    mut file: tokio::fs::File,
    max_bytes: u64,
    limit_message: &str,
    mut upload: Option<&mut filesystem::PendingUpload>,
) -> Result<u64> {
    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;

    let mut stream = body.into_data_stream();
    let mut written = 0_u64;

    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("failed to read the upload body")?;

        written = written
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| anyhow::anyhow!("{limit_message}"))?;

        if written > max_bytes {
            bail!("{limit_message}");
        }

        if let Some(upload) = upload.as_deref_mut() {
            upload.reserve_written(written).await?;
        }

        file.write_all(&chunk)
            .await
            .context("failed to write the upload")?;
    }

    file.flush().await?;

    Ok(written)
}

async fn power_server(
    Path(server_id): Path<u64>,
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<ServerPowerRequest>,
) -> std::result::Result<Json<ApiSuccessResponse>, (StatusCode, Json<ApiErrorResponse>)> {
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &payload.uuid, payload.protocol_version)?;

    let mut server = load_managed_server(&state.server_registry, &config, server_id)?;

    if server.status == "transferring" || state.transfers.has_active_server_transfer(server_id) {
        return Err(error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Power actions are disabled while a server transfer is in progress.".to_string(),
        ));
    }

    apply_power_signal(&state.server_registry, &server, payload.signal)
        .await
        .map_err(|error| match error.downcast_ref::<PowerRefusal>() {
            Some(refusal) => error_response(StatusCode::CONFLICT, refusal.0.to_string()),
            None => internal_error(error),
        })?;

    server = load_managed_server(&state.server_registry, &config, server_id)?;
    info!(server_id = server.id, status = %server.status, "power action processed");

    Ok(Json(ApiSuccessResponse { ok: true }))
}

async fn download_install_log(
    Path(server_id): Path<u64>,
    Query(query): Query<WsAuthorizationQuery>,
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> std::result::Result<Response, (StatusCode, Json<ApiErrorResponse>)> {
    let config = state.config_rx.borrow().clone();

    authorize_request(&config, &headers)?;
    ensure_compatible_request(&config, &query.uuid, query.protocol_version)?;
    let server = load_managed_server(&state.server_registry, &config, server_id)?;
    let volume_path = resolve_volume_path(&server).map_err(internal_error)?;
    let file = crate::volume_fs::open(
        &volume_path,
        StdPath::new("install.log"),
        crate::volume_fs::OpenMode::read(),
    )
    .map(tokio::fs::File::from_std)
    .map_err(|error| {
        error_response(
            StatusCode::NOT_FOUND,
            format!("failed to read install log: {error}"),
        )
    })?;

    // Streamed so a large log never has to fit in memory.
    let mut response =
        axum::body::Body::from_stream(tokio_util::io::ReaderStream::new(file)).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!(
            "attachment; filename=server-{server_id}-install.log"
        ))
        .map_err(|error| internal_error(error.into()))?,
    );

    Ok(response)
}

async fn handle_synced_server_update(
    registry: &ServerRegistry,
    existing: Option<&ManagedServerRecord>,
    server: &ManagedServerRecord,
) -> Result<()> {
    let requires_recreate = existing.is_some_and(|prev| server_requires_recreate(prev, server));

    if requires_recreate && existing.is_some_and(|prev| prev.status == "offline") {
        remove_runtime_and_install_containers(server.id).await?;
        registry.set_server_runtime(
            server.id,
            "offline",
            None,
            existing.and_then(|prev| prev.last_error.as_deref()),
        )?;
        registry.append_console_message(
            server.id,
            "system",
            "Server settings were updated while offline. The container was removed and the new settings will apply on the next start.",
        )?;

        return Ok(());
    }

    if requires_recreate {
        registry.append_console_message(
            server.id,
            "system",
            "Server settings were updated and queued. They will apply on the next restart or start.",
        )?;
    }

    if matches!(container_is_running(server.id).await, Ok(true)) {
        crate::firewall::sync_server_firewall(server).await;
    } else {
        crate::firewall::cleanup_server_firewall(server.id).await;
    }

    Ok(())
}

fn server_requires_recreate(existing: &ManagedServerRecord, server: &ManagedServerRecord) -> bool {
    existing.limits != server.limits
        || existing.allocation != server.allocation
        || existing.docker_image != server.docker_image
        || existing.normalized_endpoints() != server.normalized_endpoints()
}

/// A stats sample older than this is not trusted.
const STATS_SAMPLE_MAX_AGE: Duration = Duration::from_secs(5);
/// How long a caller waits for the first sample of a fresh collector.
const STATS_FIRST_SAMPLE_WAIT: Duration = Duration::from_secs(4);
/// A collector stops when nobody asked for its numbers for this long.
const STATS_COLLECTOR_IDLE: Duration = Duration::from_secs(20);
/// Minimum delay before restarting a collector that just died, so a stopped
/// container does not spawn a failing `docker stats` on every request.
const STATS_COLLECTOR_RESTART_DELAY: Duration = Duration::from_secs(2);
/// A `docker stats` stream keeps following the container it was started for.
/// Once that container is removed and recreated under the same name, the
/// stream only prints placeholders, so a stream that has shown nothing but
/// placeholders for this long is restarted to pick up the current container.
const STATS_PLACEHOLDER_LIMIT: Duration = Duration::from_secs(10);
/// Disk usage is recomputed in the background once it is older than this.
/// Walking a large volume is expensive, so readers never wait for it after
/// the first computation.
const DISK_CACHE_TTL: Duration = Duration::from_secs(180);

/// State shared between a stats collector task and the requests reading it.
struct StatsCollector {
    state: std::sync::Mutex<CollectorState>,
    updated: tokio::sync::Notify,
}

struct CollectorState {
    /// `Some(None)` is a sample saying the container is not running.
    sample: Option<(Instant, Option<Value>)>,
    last_read: Instant,
    alive: bool,
    died_at: Option<Instant>,
    /// Set when the container was recreated: the stream watches a container
    /// that no longer exists and must end.
    retired: bool,
}

impl StatsCollector {
    fn lock(&self) -> std::sync::MutexGuard<'_, CollectorState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[derive(Default)]
struct DiskCache {
    value: std::sync::Mutex<Option<(Instant, u64)>>,
    refreshing: std::sync::atomic::AtomicBool,
}

#[derive(Default)]
struct ResourceEntry {
    collector: Option<Arc<StatsCollector>>,
    disk: Arc<DiskCache>,
}

static RESOURCE_CACHE: LazyLock<std::sync::Mutex<HashMap<u64, ResourceEntry>>> =
    LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

/// Drops the cached state of a server that no longer exists. Its collector
/// stops by itself once it has been idle.
pub(crate) fn forget_resource_snapshot(server_id: u64) {
    RESOURCE_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&server_id);
}

/// Ends the stats stream of a server whose container was just (re)created, so
/// the next reader starts one that follows the new container at once.
pub(crate) fn reset_stats_collector(server_id: u64) {
    let mut cache = RESOURCE_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    if let Some(collector) = cache
        .get_mut(&server_id)
        .and_then(|entry| entry.collector.take())
    {
        collector.lock().retired = true;
        collector.updated.notify_waiters();
    }
}

/// Whether a `docker stats` sample describes a running container. A stopped
/// or removed container keeps printing placeholders ("--") or all zeros.
fn stats_sample_is_running(stats: &Value) -> bool {
    !stats["MemUsage"]
        .as_str()
        .is_some_and(|usage| usage.starts_with("--") || usage.starts_with("0B /"))
}

/// Returns the running collector of a server, starting one if needed.
fn collector_for(server_id: u64) -> Option<Arc<StatsCollector>> {
    let mut cache = RESOURCE_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let entry = cache.entry(server_id).or_default();

    if let Some(collector) = &entry.collector {
        let mut state = collector.lock();

        if state.alive {
            state.last_read = Instant::now();
            return Some(Arc::clone(collector));
        }

        if state
            .died_at
            .is_some_and(|at| at.elapsed() < STATS_COLLECTOR_RESTART_DELAY)
        {
            return None;
        }
    }

    let collector = Arc::new(StatsCollector {
        state: std::sync::Mutex::new(CollectorState {
            sample: None,
            last_read: Instant::now(),
            alive: true,
            died_at: None,
            retired: false,
        }),
        updated: tokio::sync::Notify::new(),
    });

    entry.collector = Some(Arc::clone(&collector));
    tokio::spawn(run_stats_collector(server_id, Arc::clone(&collector)));

    Some(collector)
}

/// Keeps ONE persistent `docker stats` process per watched server. It prints a
/// sample every second, so any number of clients cost a single process and no
/// process is spawned per sample.
async fn run_stats_collector(server_id: u64, collector: Arc<StatsCollector>) {
    use tokio::io::{AsyncBufReadExt, BufReader};

    let spawned = docker_command()
        .arg("stats")
        .arg("--format")
        .arg("{{json .}}")
        .arg(runtime_container_name(server_id))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn();

    if let Ok(mut child) = spawned {
        if let Some(stdout) = child.stdout.take() {
            let mut lines = BufReader::new(stdout).lines();
            let mut idle_check = time::interval(Duration::from_secs(1));
            let mut placeholders_since: Option<Instant> = None;

            loop {
                tokio::select! {
                    line = lines.next_line() => {
                        let Ok(Some(line)) = line else { break };

                        // The client redraws the terminal with escape codes
                        // around the JSON object.
                        let (Some(start), Some(end)) = (line.find('{'), line.rfind('}')) else {
                            continue;
                        };

                        if let Ok(stats) = serde_json::from_str::<Value>(&line[start..=end]) {
                            let running = stats_sample_is_running(&stats);

                            collector.lock().sample =
                                Some((Instant::now(), running.then_some(stats)));
                            collector.updated.notify_waiters();

                            if running {
                                placeholders_since = None;
                            } else if placeholders_since
                                .get_or_insert_with(Instant::now)
                                .elapsed()
                                >= STATS_PLACEHOLDER_LIMIT
                            {
                                break;
                            }
                        }
                    }
                    _ = idle_check.tick() => {
                        let state = collector.lock();

                        if state.retired || state.last_read.elapsed() > STATS_COLLECTOR_IDLE {
                            break;
                        }
                    }
                }
            }
        }

        // `kill_on_drop` ends the process when `child` goes out of scope.
    }

    {
        let mut state = collector.lock();
        state.alive = false;
        state.died_at = Some(Instant::now());
        state.sample = None;
    }
    collector.updated.notify_waiters();
}

/// Latest stats of a server. `None` means the container is not running.
async fn latest_container_stats(server_id: u64) -> Option<Value> {
    let collector = collector_for(server_id)?;
    let deadline = Instant::now() + STATS_FIRST_SAMPLE_WAIT;

    loop {
        // Register for the notification before reading to not miss it.
        let notified = collector.updated.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        {
            let state = collector.lock();

            if let Some((at, stats)) = &state.sample {
                if at.elapsed() < STATS_SAMPLE_MAX_AGE {
                    return stats.clone();
                }
            }

            if !state.alive || state.retired {
                return None;
            }
        }

        let remaining = deadline.saturating_duration_since(Instant::now());

        if remaining.is_zero() || tokio::time::timeout(remaining, notified).await.is_err() {
            return None;
        }
    }
}

/// Disk usage of a volume. The first call computes it; later calls return the
/// cached value at once and refresh it in the background when it is stale.
async fn cached_disk_usage(server: &ManagedServerRecord) -> u64 {
    use std::sync::atomic::Ordering;

    let cache = {
        let mut cache = RESOURCE_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        Arc::clone(&cache.entry(server.id).or_default().disk)
    };

    let cached = *cache
        .value
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    match cached {
        None => {
            let bytes = current_disk_usage_bytes(server).await.unwrap_or(0);
            *cache
                .value
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((Instant::now(), bytes));
            bytes
        }
        Some((at, bytes)) => {
            if at.elapsed() >= DISK_CACHE_TTL && !cache.refreshing.swap(true, Ordering::AcqRel) {
                let server = server.clone();

                tokio::spawn(async move {
                    let bytes = current_disk_usage_bytes(&server).await.unwrap_or(0);
                    *cache
                        .value
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                        Some((Instant::now(), bytes));
                    cache.refreshing.store(false, Ordering::Release);
                });
            }

            bytes
        }
    }
}

pub(super) async fn current_resource_snapshot(server: &ManagedServerRecord) -> Result<Value> {
    let (stats, disk_bytes) =
        tokio::join!(latest_container_stats(server.id), cached_disk_usage(server));

    Ok(match stats {
        Some(stats) => json!({
            "disk_bytes": disk_bytes,
            "server": server.id,
            "running": true,
            "state": server.status,
            "stats": stats,
        }),
        None => json!({
            "disk_bytes": disk_bytes,
            "server": server.id,
            "running": false,
            "state": server.status,
        }),
    })
}

/// Applies a workflow's power action with the same rules as a power request
/// from the panel: refused during a transfer, an install or a reinstall.
pub async fn request_server_power(
    registry: &ServerRegistry,
    server: &ManagedServerRecord,
    signal: &str,
) -> Result<()> {
    let signal = match signal {
        "start" => PowerSignal::Start,
        "stop" => PowerSignal::Stop,
        "restart" => PowerSignal::Restart,
        "kill" => PowerSignal::Kill,
        other => bail!("Unknown power action: {other}"),
    };
    apply_power_signal(registry, server, signal).await
}

/// Gracefully stops a server, as a panel stop request would.
pub async fn request_server_stop(
    registry: &ServerRegistry,
    server: &ManagedServerRecord,
) -> Result<()> {
    apply_power_signal(registry, server, PowerSignal::Stop).await
}

pub(super) async fn apply_power_signal(
    registry: &ServerRegistry,
    server: &ManagedServerRecord,
    signal: PowerSignal,
) -> Result<()> {
    if server.status == "transferring" || has_active_transfer(server.id) {
        bail!("Power actions are disabled while a server transfer is in progress.");
    }
    if crate::server_lifecycle::server_work(server.id)
        == Some(crate::server_lifecycle::ServerWork::Reinstall)
    {
        return Err(PowerRefusal(REINSTALLING_REFUSAL).into());
    }
    if server.suspended
        && matches!(
            signal,
            PowerSignal::Start | PowerSignal::Restart | PowerSignal::Reinstall
        )
    {
        return Err(PowerRefusal(SUSPENDED_REFUSAL).into());
    }
    if signal != PowerSignal::Reinstall
        && matches!(server.status.as_str(), "pending" | "installing")
    {
        return Err(PowerRefusal(INSTALLING_REFUSAL).into());
    }
    if matches!(
        signal,
        PowerSignal::Stop | PowerSignal::Kill | PowerSignal::Restart
    ) && server.status == "starting"
    {
        // A boot may be pulling the image or creating the container: stop it
        // first, or it would bring the server up after this action.
        crate::server_lifecycle::cancel_server_work(
            server.id,
            crate::server_lifecycle::IN_FLIGHT_CANCEL_TIMEOUT,
        )
        .await;
    }

    match signal {
        PowerSignal::Start => {
            let is_running = container_is_running(server.id).await?;
            registry.set_server_runtime(
                server.id,
                runtime_status_after_start_request(is_running),
                None,
                None,
            )?;

            if is_running {
                registry.append_console_message(
                    server.id,
                    "system",
                    "Start requested, but the server is already running.",
                )?;
            }
        }
        PowerSignal::Stop => {
            if !container_is_running(server.id).await? {
                if server.status != "offline" {
                    registry.set_server_runtime(server.id, "offline", None, None)?;
                    registry.append_console_message(
                        server.id,
                        "system",
                        "Stop requested, but the server was already offline.",
                    )?;
                }
            } else {
                registry.set_server_runtime(server.id, "stopping", None, None)?;
                registry.append_console_message(
                    server.id,
                    "system",
                    "Stop requested. The server is shutting down.",
                )?;

                let registry = registry.clone();
                let server = server.clone();
                tokio::spawn(async move {
                    if let Err(error) = graceful_stop(&registry, &server, "offline").await {
                        let _ = registry.set_server_runtime(
                            server.id,
                            "running",
                            None,
                            Some(&error.to_string()),
                        );
                        let _ = registry.append_console_message(
                            server.id,
                            "system",
                            &format!("Stop failed: {error}"),
                        );
                    }
                });
            }
        }
        PowerSignal::Restart => {
            if !container_is_running(server.id).await? {
                registry.set_server_runtime(server.id, "starting", None, None)?;
                registry.append_console_message(
                    server.id,
                    "system",
                    "Restart requested while offline. The server will be started by the lifecycle worker.",
                )?;
            } else {
                registry.set_server_runtime(server.id, "restarting", None, None)?;
                registry.append_console_message(
                    server.id,
                    "system",
                    "Restart requested. The server is shutting down before restart.",
                )?;

                let registry = registry.clone();
                let server = server.clone();
                tokio::spawn(async move {
                    if let Err(error) = graceful_stop(&registry, &server, "restarting").await {
                        let _ = registry.set_server_runtime(
                            server.id,
                            "running",
                            None,
                            Some(&error.to_string()),
                        );
                        let _ = registry.append_console_message(
                            server.id,
                            "system",
                            &format!("Restart failed: {error}"),
                        );
                    }
                });
            }
        }
        PowerSignal::Kill => {
            kill_server(registry, server).await?;
        }
        PowerSignal::Reinstall => {
            start_reinstall(registry, server).await?;
        }
    }

    Ok(())
}

/// A power action the server's state does not allow right now; the panel
/// gets it as a `409` with the reason.
#[derive(Debug)]
pub(super) struct PowerRefusal(&'static str);

impl std::fmt::Display for PowerRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for PowerRefusal {}

const INSTALLING_REFUSAL: &str =
    "The server is installing. Wait for the installation to finish, or reinstall it.";
const REINSTALLING_REFUSAL: &str = "The server is being reinstalled. Try again in a moment.";
pub(crate) const SUSPENDED_REFUSAL: &str = "This server is suspended and cannot be started.";

/// Stops whatever the daemon is doing with the server (an install, a boot),
/// then, in the background, stops the server gracefully, clears its files and
/// hands it to the lifecycle worker to install again. The server is held for
/// the reinstall meanwhile, so neither the worker nor power actions touch it.
async fn start_reinstall(registry: &ServerRegistry, server: &ManagedServerRecord) -> Result<()> {
    use crate::server_lifecycle::{
        IN_FLIGHT_CANCEL_TIMEOUT, ServerWork, cancel_server_work, claim_server,
    };

    if !cancel_server_work(server.id, IN_FLIGHT_CANCEL_TIMEOUT).await {
        return Err(PowerRefusal(
            "The server is busy and could not be reinstalled. Try again in a moment.",
        )
        .into());
    }
    let Some(guard) = claim_server(server.id, ServerWork::Reinstall, CancellationToken::new())
    else {
        return Err(PowerRefusal(REINSTALLING_REFUSAL).into());
    };
    registry.append_console_message(
        server.id,
        "system",
        "Reinstall requested. Stopping the server and clearing its files...",
    )?;

    let registry = registry.clone();
    let server = server.clone();
    tokio::spawn(async move {
        let result = reinstall(&registry, &server).await;
        if let Err(error) = &result {
            warn!(server_id = server.id, error = %error, "reinstall failed");
            let message = format!("Reinstall failed: {error:#}");
            let _ = registry.set_server_runtime(server.id, "install_failed", None, Some(&message));
            let _ = registry.append_console_message(server.id, "system", &message);
        }
        drop(guard);
    });

    Ok(())
}

async fn reinstall(registry: &ServerRegistry, server: &ManagedServerRecord) -> Result<()> {
    if container_is_running(server.id).await.unwrap_or(false) {
        // Give the server its stop command first so it can save; a server
        // that will not stop is removed below anyway.
        if let Err(error) = graceful_stop(registry, server, "offline").await {
            registry.append_console_message(
                server.id,
                "system",
                &format!("Graceful stop failed, forcing the server down: {error}"),
            )?;
        }
    }
    remove_runtime_and_install_containers(server.id).await?;
    crate::firewall::cleanup_server_firewall(server.id).await;
    clear_server_volume(server).await?;
    registry.set_server_runtime(server.id, "pending", None, None)?;
    registry.append_console_message(
        server.id,
        "system",
        "Existing files were cleared. The server will now be installed again.",
    )?;

    Ok(())
}

/// Upper bound for forwarding one console command into a container.
const SEND_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn send_command_to_server(
    _registry: &ServerRegistry,
    server: &ManagedServerRecord,
    command: &str,
) -> Result<()> {
    if !container_is_running(server.id).await? {
        bail!("The server is not running.");
    }

    // Use `docker exec -i` and pipe the command through stdin so it reaches
    // PID 1's fd/0 reliably. The previous approach used a shell script that
    // wrote to /proc/pid/fd/0 directly, but this breaks after a daemon
    // reboot because the original stdin pipe from `docker run -i` is dead.
    let mut child = docker_command()
        .arg("exec")
        .arg("-i")
        .arg(runtime_container_name(server.id))
        .arg("sh")
        .arg("-c")
        .arg("cat > /proc/1/fd/0")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("failed to exec into the runtime container")?;

    // A container that stops reading its stdin must not block the caller
    // (a websocket or the workflow engine) forever. The future owns `child`,
    // which is `kill_on_drop`, so the exec is killed when the timeout fires.
    let forward = async move {
        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            let _ = stdin.write_all(format!("{command}\n").as_bytes()).await;
            drop(stdin);
        }

        child.wait_with_output().await
    };
    let output = time::timeout(SEND_COMMAND_TIMEOUT, forward)
        .await
        .map_err(|_| anyhow!("Timed out sending the command to the server process."))?
        .context("failed to forward command to the runtime container")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

        if stderr.is_empty() {
            bail!("Failed to send the command to the server process.");
        }

        bail!("Failed to send the command to the server process: {stderr}");
    }

    Ok(())
}

/// Signals a stop command can name, Pterodactyl style: `^C` is SIGINT, and
/// `^SIGTERM` (or `^TERM`, with one or two carets) names one directly.
const STOP_SIGNALS: [&str; 8] = [
    "SIGINT", "SIGTERM", "SIGKILL", "SIGHUP", "SIGQUIT", "SIGUSR1", "SIGUSR2", "SIGABRT",
];

/// The signal a stop command asks for, if it is a signal rather than console
/// input. An unknown `^` name falls back to SIGINT, the usual interrupt.
fn stop_signal(command: &str) -> Option<&'static str> {
    let name = command.trim().strip_prefix('^')?;
    let name = name
        .strip_prefix('^')
        .unwrap_or(name)
        .trim()
        .to_ascii_uppercase();

    if name == "C" {
        return Some("SIGINT");
    }

    let name = if name.starts_with("SIG") {
        name
    } else {
        format!("SIG{name}")
    };

    Some(
        STOP_SIGNALS
            .into_iter()
            .find(|known| *known == name)
            .unwrap_or("SIGINT"),
    )
}

async fn signal_runtime_container(server_id: u64, signal: &str) -> Result<()> {
    let output = docker_command()
        .arg("kill")
        .arg("--signal")
        .arg(signal)
        .arg(runtime_container_name(server_id))
        .docker_output()
        .await
        .context("failed to signal the server container")?;

    if !output.status.success() {
        bail!(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }

    Ok(())
}

async fn graceful_stop(
    registry: &ServerRegistry,
    server: &ManagedServerRecord,
    final_status: &str,
) -> Result<()> {
    if !container_is_running(server.id).await? {
        crate::firewall::cleanup_server_firewall(server.id).await;
        if server.status != "offline" {
            registry.set_server_runtime(server.id, "offline", None, None)?;
            registry.append_console_message(
                server.id,
                "system",
                "Stop requested, but the server was already offline.",
            )?;
        }
        return Ok(());
    }

    let stop_command = server.cargo.config_stop.trim();
    let mut graceful_command_sent = false;

    if let Some(signal) = stop_signal(stop_command) {
        match signal_runtime_container(server.id, signal).await {
            Ok(()) => {
                graceful_command_sent = true;
            }
            Err(error) => {
                registry.append_console_message(
                    server.id,
                    "system",
                    &format!(
                        "Failed to send the {signal} stop signal. Falling back to docker stop: {error}"
                    ),
                )?;
            }
        }
    } else if !stop_command.is_empty() {
        match send_command_to_server(registry, server, stop_command).await {
            Ok(()) => {
                graceful_command_sent = true;
            }
            Err(error) => {
                registry.append_console_message(
                    server.id,
                    "system",
                    &format!(
                        "Failed to send graceful stop command. Falling back to docker stop: {error}"
                    ),
                )?;
            }
        }
    }

    if graceful_command_sent {
        for _ in 0..15 {
            if !container_is_running(server.id).await? {
                remove_runtime_and_install_containers(server.id).await?;
                registry.set_server_runtime(server.id, final_status, None, None)?;
                registry.append_console_message(
                    server.id,
                    "system",
                    stop_completion_message(final_status),
                )?;
                return Ok(());
            }

            time::sleep(Duration::from_secs(1)).await;
        }
    }

    let output = docker_command()
        .arg("stop")
        .arg("-t")
        .arg("10")
        .arg(runtime_container_name(server.id))
        .docker_output()
        .await
        .context("failed to issue docker stop")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if !stderr.is_empty() {
            bail!(stderr);
        }
    }

    remove_runtime_and_install_containers(server.id).await?;
    registry.set_server_runtime(server.id, final_status, None, None)?;
    registry.append_console_message(server.id, "system", stop_completion_message(final_status))?;

    Ok(())
}

fn stop_completion_message(final_status: &str) -> &'static str {
    match final_status {
        "restarting" => "Server stopped successfully. Restart pending.",
        _ => "Server stopped successfully.",
    }
}

async fn kill_server(registry: &ServerRegistry, server: &ManagedServerRecord) -> Result<()> {
    if !container_is_running(server.id).await? {
        crate::firewall::cleanup_server_firewall(server.id).await;
        // Only set offline if not already offline to avoid spamming console
        // when the panel sends repeated kill signals.
        if server.status != "offline" {
            registry.set_server_runtime(server.id, "offline", None, None)?;
            registry.append_console_message(
                server.id,
                "system",
                "Kill requested, but the server was already offline.",
            )?;
        }
        return Ok(());
    }

    let output = docker_command()
        .arg("kill")
        .arg(runtime_container_name(server.id))
        .docker_output()
        .await
        .context("failed to issue docker kill")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if !stderr.is_empty() {
            bail!(stderr);
        }
    }

    remove_runtime_and_install_containers(server.id).await?;
    registry.set_server_runtime(server.id, "offline", None, None)?;
    registry.append_console_message(server.id, "system", "Server killed successfully.")?;

    Ok(())
}

/// Empties the server's volume: the old files are moved aside at once (so a
/// large volume does not hold up the reinstall) and deleted in the
/// background, without following links.
async fn clear_server_volume(server: &ManagedServerRecord) -> Result<()> {
    let volume_path = resolve_volume_path(server)?;

    let trash_path = volume_path.clone();
    let trashed = tokio::task::spawn_blocking(move || crate::volume_fs::trash_volume(&trash_path))
        .await
        .context("failed to join volume trash task")?
        .with_context(|| format!("failed to clear {}", volume_path.display()))?;
    if let Some(trashed) = trashed {
        let server_id = server.id;
        tokio::task::spawn_blocking(move || {
            if let Err(error) = trashed.purge() {
                warn!(server_id, error = %error, "failed to delete old server files; they will be removed on restart");
            }
        });
    }

    tokio::fs::create_dir_all(&volume_path)
        .await
        .with_context(|| format!("failed to recreate {}", volume_path.display()))?;

    Ok(())
}

pub(super) fn load_managed_server(
    registry: &ServerRegistry,
    config: &DaemonConfig,
    server_id: u64,
) -> std::result::Result<ManagedServerRecord, (StatusCode, Json<ApiErrorResponse>)> {
    let configured_node_id = config.panel.node_id.ok_or_else(|| {
        error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "This daemon is not enrolled to a node yet.".to_string(),
        )
    })?;

    let server = registry
        .get_server(server_id)
        .map_err(internal_error)?
        .ok_or_else(|| {
            error_response(
                StatusCode::NOT_FOUND,
                "The requested server could not be found.".to_string(),
            )
        })?;

    if server.node_id != configured_node_id {
        return Err(error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "The server does not belong to this node.".to_string(),
        ));
    }

    Ok(server)
}

pub(super) fn ensure_compatible_request(
    config: &DaemonConfig,
    request_uuid: &str,
    panel_protocol_version: u32,
) -> std::result::Result<(), (StatusCode, Json<ApiErrorResponse>)> {
    if panel_protocol_version != PROTOCOL_VERSION {
        return Err(error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!(
                "This version of skyportd isn't compatible with Skyport panel protocol v{panel_protocol_version}."
            ),
        ));
    }

    if request_uuid != config.daemon.uuid {
        return Err(error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "The daemon identity does not match this configuration.".to_string(),
        ));
    }

    Ok(())
}

fn authorize_request(
    config: &DaemonConfig,
    headers: &HeaderMap,
) -> std::result::Result<(), (StatusCode, Json<ApiErrorResponse>)> {
    let expected = config
        .panel
        .daemon_callback_token
        .as_deref()
        .filter(|token| !token.is_empty())
        .ok_or_else(|| {
            error_response(
                StatusCode::UNAUTHORIZED,
                "Missing daemon callback token.".to_string(),
            )
        })?;

    let provided = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or_else(|| {
            error_response(
                StatusCode::UNAUTHORIZED,
                "Missing callback authorization token.".to_string(),
            )
        })?;

    if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "The callback token is invalid.".to_string(),
        ));
    }

    Ok(())
}

/// Compares secrets without an early exit on the first differing byte.
pub(super) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    use subtle::ConstantTimeEq;

    left.ct_eq(right).into()
}

pub async fn container_is_running(server_id: u64) -> Result<bool> {
    let output = docker_command()
        .arg("inspect")
        .arg("-f")
        .arg("{{.State.Running}}")
        .arg(runtime_container_name(server_id))
        .docker_output()
        .await
        .context("failed to inspect runtime container")?;

    if !output.status.success() {
        return Ok(false);
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim() == "true")
}

async fn remove_runtime_and_install_containers(server_id: u64) -> Result<()> {
    crate::firewall::cleanup_server_firewall(server_id).await;
    remove_container(&runtime_container_name(server_id)).await?;
    remove_container(&install_container_name(server_id)).await?;

    Ok(())
}

/// Removes a server's runtime and install containers (best effort).
pub(crate) async fn remove_server_containers(server_id: u64) -> Result<()> {
    remove_runtime_and_install_containers(server_id).await
}

/// Like [`remove_runtime_and_install_containers`], but fails unless Docker
/// confirms each container is gone (removed now, or never existed).
async fn remove_server_containers_strictly(server_id: u64) -> Result<()> {
    crate::firewall::cleanup_server_firewall(server_id).await;
    force_remove_container(&runtime_container_name(server_id)).await?;
    force_remove_container(&install_container_name(server_id)).await?;

    Ok(())
}

#[cfg(not(test))]
async fn force_remove_container(name: &str) -> Result<()> {
    let output = docker_command()
        .arg("rm")
        .arg("-f")
        .arg(name)
        .docker_output()
        .await
        .with_context(|| format!("failed to run docker rm for {name}"))?;

    container_removal_result(
        name,
        output.status.success(),
        &String::from_utf8_lossy(&output.stderr),
    )
}

#[cfg(test)]
async fn force_remove_container(name: &str) -> Result<()> {
    if test_docker::FAILING_CONTAINERS
        .lock()
        .unwrap()
        .contains(name)
    {
        bail!("Cannot connect to the Docker daemon (test)");
    }
    Ok(())
}

/// Docker reports a missing container as an error; for removal it is success.
fn container_removal_result(name: &str, success: bool, stderr: &str) -> Result<()> {
    if success || stderr.contains("No such container") {
        return Ok(());
    }

    bail!("docker could not remove {name}: {}", stderr.trim())
}

/// Test-only switch to simulate Docker failing to remove a container.
#[cfg(test)]
pub(crate) mod test_docker {
    use std::collections::HashSet;
    use std::sync::{LazyLock, Mutex};

    pub(crate) static FAILING_CONTAINERS: LazyLock<Mutex<HashSet<String>>> =
        LazyLock::new(|| Mutex::new(HashSet::new()));
}

async fn remove_container(name: &str) -> Result<()> {
    let _ = docker_command()
        .arg("rm")
        .arg("-f")
        .arg(name)
        .docker_output()
        .await;

    Ok(())
}

pub fn runtime_container_name(server_id: u64) -> String {
    format!("skyport-server-{server_id}")
}

fn install_container_name(server_id: u64) -> String {
    format!("skyport-install-{server_id}")
}

pub(super) fn resolve_volume_path(server: &ManagedServerRecord) -> Result<PathBuf> {
    managed_server_volume_path(server.id)
}

async fn current_disk_usage_bytes(server: &ManagedServerRecord) -> Result<u64> {
    let volume_path = resolve_volume_path(server)?;

    tokio::task::spawn_blocking(move || directory_size(&volume_path))
        .await
        .context("failed to join disk usage task")?
}

/// Size of a volume, walked through `O_NOFOLLOW` descriptors so a directory
/// swapped for a symlink mid-walk cannot make the daemon traverse the host.
fn directory_size(path: &StdPath) -> Result<u64> {
    if !path.exists() {
        return Ok(0);
    }

    let directory = crate::volume_fs::Dir::open(path)
        .with_context(|| format!("failed to read {}", path.display()))?;

    crate::quota::tree_size(&directory)
        .with_context(|| format!("failed to read {}", path.display()))
}

fn internal_error(error: anyhow::Error) -> (StatusCode, Json<ApiErrorResponse>) {
    error_response(StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
}

fn filesystem_error(error: anyhow::Error) -> (StatusCode, Json<ApiErrorResponse>) {
    error_response(StatusCode::UNPROCESSABLE_ENTITY, error.to_string())
}

fn error_response(status: StatusCode, message: String) -> (StatusCode, Json<ApiErrorResponse>) {
    (status, Json(ApiErrorResponse { message }))
}

#[cfg(test)]
mod tests {
    mod docker_tests;
    mod http_tests;

    use axum::body::Body;
    use serde_json::json;
    use tempfile::tempdir;

    use super::websocket::{
        authenticate_ws_event, console_event_name, hex_encode, parse_power_signal,
        parse_ws_client_event, runtime_status_after_start_request, ws_event_payload,
    };
    use super::*;

    fn ws_test_config(node_id: u64) -> DaemonConfig {
        DaemonConfig {
            daemon: crate::config::DaemonSection {
                name: "skyportd".to_string(),
                uuid: "550e8400-e29b-41d4-a716-446655440000".to_string(),
                tick_interval: Duration::from_secs(30),
                shutdown_timeout: Duration::from_secs(30),
                allow_private_webhooks: false,
                allow_private_downloads: false,
                allowed_origins: Vec::new(),
                trusted_proxies: Vec::new(),
            },
            panel: crate::config::PanelSection {
                url: "http://localhost".to_string(),
                configuration_token: None,
                daemon_secret: None,
                daemon_callback_token: Some("ws-secret".to_string()),
                node_id: Some(node_id),
            },
            logging: crate::config::LoggingSection {
                level: "info".to_string(),
                format: crate::config::LogFormat::Pretty,
                file: String::new(),
                file_max_mib: 20,
                file_keep: 5,
            },
            runtime: crate::config::RuntimeSection { worker_threads: 1 },
            node: None,
            docker: Default::default(),
        }
    }

    fn ws_token(config: &DaemonConfig, server_id: u64) -> String {
        let payload = WsTokenPayload {
            daemon_uuid: config.daemon.uuid.clone(),
            exp: current_unix_timestamp() + 600,
            panel_version: "1.0.0-alpha2".to_string(),
            permissions: vec!["*".to_string()],
            protocol_version: PROTOCOL_VERSION,
            server_id,
            user_id: None,
        };
        let payload_hex = hex_encode(serde_json::to_string(&payload).unwrap().as_bytes());
        let signature = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, b"ws-secret"),
            payload_hex.as_bytes(),
        );

        format!("{payload_hex}.{}", hex_encode(signature.as_ref()))
    }

    /// Reads websocket events until `predicate` matches or `wait` elapses.
    async fn next_ws_event<S>(stream: &mut S, wait: Duration) -> Option<(String, Vec<Value>)>
    where
        S: futures_util::Stream<
                Item = std::result::Result<
                    tokio_tungstenite::tungstenite::Message,
                    tokio_tungstenite::tungstenite::Error,
                >,
            > + Unpin,
    {
        use futures_util::StreamExt;

        loop {
            let message = tokio::time::timeout(wait, stream.next())
                .await
                .ok()??
                .ok()?;

            if let tokio_tungstenite::tungstenite::Message::Text(text) = message {
                let value: Value = serde_json::from_str(text.as_str()).unwrap();

                return Some((
                    value["event"].as_str().unwrap().to_string(),
                    value["args"].as_array().cloned().unwrap_or_default(),
                ));
            }
        }
    }

    #[tokio::test]
    async fn websocket_streams_live_console_without_replaying_history() {
        use futures_util::SinkExt;
        use tokio_tungstenite::tungstenite::Message;

        let directory = tempdir().unwrap();
        let registry = ServerRegistry::new(directory.path().join("registry.db"));
        registry.initialize().unwrap();
        let server = sample_managed_server();
        registry.upsert_server(&server).unwrap();

        // A long history that used to be replayed on every connection.
        for index in 0..300 {
            registry
                .append_console_message(server.id, "stdout", &format!("old {index}"))
                .unwrap();
        }

        let config = ws_test_config(server.node_id);
        let (config_tx, config_rx) = watch::channel(config.clone());
        let state = ApiState {
            config_rx,
            config_tx,
            server_registry: registry.clone(),
            transfers: TransferManager::new(),
        };
        let router = Router::new()
            .route("/api/daemon/servers/{server_id}/ws", get(server_ws))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let url = format!(
            "ws://{address}/api/daemon/servers/{}/ws?uuid={}&panel_version=1.0.0-alpha2&protocol_version={PROTOCOL_VERSION}",
            server.id, config.daemon.uuid
        );
        let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();

        socket
            .send(Message::Text(
                json!({"event": "auth", "args": [ws_token(&config, server.id)]})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();

        let (event, _) = next_ws_event(&mut socket, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(event, "auth success");

        // Only status events and no history: the next console event must be
        // the live line we append now.
        registry
            .append_console_message(server.id, "stdout", "live line")
            .unwrap();

        let mut saw_status = false;
        let begin = Instant::now();
        loop {
            let (event, args) = next_ws_event(&mut socket, Duration::from_secs(2))
                .await
                .expect("timed out waiting for the live console line");

            match event.as_str() {
                "status" => saw_status = true,
                "console output" => {
                    assert_eq!(args[0], "live line", "history was replayed on connect");
                    break;
                }
                other => panic!("unexpected event {other}"),
            }
        }
        assert!(saw_status);
        assert!(
            begin.elapsed() < Duration::from_millis(600),
            "live delivery was slow"
        );

        // History is delivered on request, last 50 lines only.
        socket
            .send(Message::Text(
                json!({"event": "send logs", "args": []}).to_string().into(),
            ))
            .await
            .unwrap();

        let mut lines = Vec::new();
        while let Some((event, args)) = next_ws_event(&mut socket, Duration::from_millis(500)).await
        {
            if event == "console output" {
                lines.push(args[0].as_str().unwrap().to_string());
            }
        }
        assert_eq!(lines.len(), 50);
        assert_eq!(lines.last().unwrap(), "live line");

        // A burst larger than the broadcast buffer while the client is not
        // reading must still end with the newest line delivered.
        for index in 0..3000 {
            registry
                .append_console_message(server.id, "stdout", &format!("burst {index}"))
                .unwrap();
        }

        // Every hole in the stream must be announced by a skip notice.
        let mut last = String::new();
        let mut previous: Option<u64> = None;
        let mut gap_announced = true;
        while let Some((event, args)) = next_ws_event(&mut socket, Duration::from_secs(2)).await {
            match event.as_str() {
                "daemon message" => {
                    assert!(args[0].as_str().unwrap().contains("skipped"));
                    gap_announced = true;
                }
                "console output" => {
                    last = args[0].as_str().unwrap().to_string();

                    if let Some(index) = last
                        .strip_prefix("burst ")
                        .and_then(|n| n.parse::<u64>().ok())
                    {
                        if let Some(previous) = previous {
                            if index != previous + 1 {
                                assert!(
                                    gap_announced,
                                    "silent gap between burst {previous} and {index}"
                                );
                            }
                        }
                        previous = Some(index);
                        gap_announced = false;
                    }
                }
                _ => {}
            }
        }
        assert_eq!(last, "burst 2999");

        // Status changes are pushed without polling.
        registry
            .set_server_runtime(server.id, "running", None, None)
            .unwrap();
        let (event, args) = next_ws_event(&mut socket, Duration::from_millis(500))
            .await
            .expect("status change was not pushed");
        assert_eq!(event, "status");
        assert_eq!(args[0], "running");

        let _ = socket.close(None).await;
    }

    fn ws_token_with(
        config: &DaemonConfig,
        server_id: u64,
        exp: u64,
        permissions: &[&str],
    ) -> String {
        let payload = WsTokenPayload {
            daemon_uuid: config.daemon.uuid.clone(),
            exp,
            panel_version: "1.0.0-alpha2".to_string(),
            permissions: permissions.iter().map(|key| key.to_string()).collect(),
            protocol_version: PROTOCOL_VERSION,
            server_id,
            user_id: None,
        };
        let payload_hex = hex_encode(serde_json::to_string(&payload).unwrap().as_bytes());
        let signature = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, b"ws-secret"),
            payload_hex.as_bytes(),
        );

        format!("{payload_hex}.{}", hex_encode(signature.as_ref()))
    }

    async fn spawn_ws_test_server(
        registry: &ServerRegistry,
        config: &DaemonConfig,
    ) -> std::net::SocketAddr {
        let (config_tx, config_rx) = watch::channel(config.clone());
        let state = ApiState {
            config_rx,
            config_tx,
            server_registry: registry.clone(),
            transfers: TransferManager::new(),
        };
        let router = Router::new()
            .route("/api/daemon/servers/{server_id}/ws", get(server_ws))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        address
    }

    #[tokio::test]
    async fn websocket_enforces_token_expiry_on_the_live_socket() {
        use futures_util::SinkExt;
        use tokio_tungstenite::tungstenite::Message;

        let directory = tempdir().unwrap();
        let registry = ServerRegistry::new(directory.path().join("registry.db"));
        registry.initialize().unwrap();
        let server = sample_managed_server();
        registry.upsert_server(&server).unwrap();
        let config = ws_test_config(server.node_id);
        let address = spawn_ws_test_server(&registry, &config).await;

        let url = format!(
            "ws://{address}/api/daemon/servers/{}/ws?uuid={}&panel_version=1.0.0-alpha2&protocol_version={PROTOCOL_VERSION}",
            server.id, config.daemon.uuid
        );
        let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        let auth = |token: String| {
            Message::Text(json!({"event": "auth", "args": [token]}).to_string().into())
        };

        let short_lived = ws_token_with(&config, server.id, current_unix_timestamp() + 2, &["*"]);
        socket.send(auth(short_lived)).await.unwrap();

        let mut events = Vec::new();
        while let Some((event, _)) = next_ws_event(&mut socket, Duration::from_secs(5)).await {
            let done = event == "token expired";
            events.push(event);
            if done {
                break;
            }
        }
        assert_eq!(events.first().map(String::as_str), Some("auth success"));
        let expiring = events.iter().position(|event| event == "token expiring");
        let expired = events.iter().position(|event| event == "token expired");
        assert!(expiring.is_some(), "no expiring warning: {events:?}");
        assert!(
            expired > expiring,
            "no expiry event after the warning: {events:?}"
        );

        // Privileged events are refused once the token has expired.
        socket
            .send(Message::Text(
                json!({"event": "send command", "args": ["say hi"]})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        let (event, _) = next_ws_event(&mut socket, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(event, "jwt error");

        // A fresh token re-authorizes the same socket.
        let fresh = ws_token_with(&config, server.id, current_unix_timestamp() + 600, &["*"]);
        socket.send(auth(fresh)).await.unwrap();
        let (event, _) = next_ws_event(&mut socket, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(event, "auth success");

        let _ = socket.close(None).await;
    }

    #[tokio::test]
    async fn websocket_rejects_unknown_servers_and_bad_tokens_identically() {
        use futures_util::SinkExt;
        use tokio_tungstenite::tungstenite::Message;

        let directory = tempdir().unwrap();
        let registry = ServerRegistry::new(directory.path().join("registry.db"));
        registry.initialize().unwrap();
        let server = sample_managed_server();
        registry.upsert_server(&server).unwrap();
        let config = ws_test_config(server.node_id);
        let address = spawn_ws_test_server(&registry, &config).await;

        // (server id in the URL, daemon uuid in the URL, token)
        let cases = [
            (999_u64, config.daemon.uuid.clone(), ws_token(&config, 999)),
            (
                server.id,
                "not-this-daemon".to_string(),
                ws_token(&config, server.id),
            ),
            (server.id, config.daemon.uuid.clone(), "00.00".to_string()),
            (999_u64, config.daemon.uuid.clone(), "00.00".to_string()),
        ];

        let mut responses = Vec::new();
        for (server_id, uuid, token) in cases {
            let url = format!(
                "ws://{address}/api/daemon/servers/{server_id}/ws?uuid={uuid}&panel_version=1.0.0-alpha2&protocol_version={PROTOCOL_VERSION}",
            );
            // The upgrade itself never reveals whether the server exists.
            let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
            socket
                .send(Message::Text(
                    json!({"event": "auth", "args": [token]}).to_string().into(),
                ))
                .await
                .unwrap();
            responses.push(
                next_ws_event(&mut socket, Duration::from_secs(2))
                    .await
                    .unwrap(),
            );
            let _ = socket.close(None).await;
        }

        for response in &responses {
            assert_eq!(response.0, "jwt error");
            assert_eq!(
                response.1,
                vec![Value::String("Authentication failed.".to_string())]
            );
        }
        assert!(registry.get_server(999).unwrap().is_none());
    }

    #[tokio::test]
    async fn upload_stream_is_written_to_disk_in_chunks() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("upload.bin");
        let chunks = (0..64).map(|index| Ok::<_, std::io::Error>(vec![index as u8; 4096]));
        let body = Body::from_stream(futures_util::stream::iter(chunks));
        let file = tokio::fs::File::create(&path).await.unwrap();

        stream_body_to_file(body, file, 1024 * 1024, "too big")
            .await
            .unwrap();

        let written = std::fs::read(&path).unwrap();
        assert_eq!(written.len(), 64 * 4096);
        assert_eq!(written[4096], 1);
    }

    #[tokio::test]
    async fn upload_stream_rejects_oversized_bodies() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("too-big.bin");
        let chunks = (0..8).map(|_| Ok::<_, std::io::Error>(vec![0u8; 1024]));
        let body = Body::from_stream(futures_util::stream::iter(chunks));
        let file = tokio::fs::File::create(&path).await.unwrap();

        let error = stream_body_to_file(body, file, 4096, QUOTA_EXCEEDED_MESSAGE)
            .await
            .unwrap_err();

        assert_eq!(error.to_string(), QUOTA_EXCEEDED_MESSAGE);
    }

    #[test]
    fn install_console_messages_use_install_output_events() {
        let message = ConsoleMessageRecord {
            id: 1,
            server_id: 42,
            source: "install".to_string(),
            message: "Downloading files...".to_string(),
            created_at: "2026-04-06T00:00:00Z".to_string(),
        };

        let payload = ws_event_payload(
            console_event_name(&message.source),
            vec![Value::String(message.message.clone())],
        );

        expect_json(
            &payload,
            json!({
                "event": "install output",
                "args": ["Downloading files..."],
            }),
        );
    }

    #[test]
    fn non_install_console_messages_use_console_output_events() {
        let payload = ws_event_payload(
            console_event_name("stdout"),
            vec![Value::String("Server started".to_string())],
        );

        expect_json(
            &payload,
            json!({
                "event": "console output",
                "args": ["Server started"],
            }),
        );
    }

    #[test]
    fn system_console_messages_use_daemon_message_events() {
        let payload = ws_event_payload(
            console_event_name("system"),
            vec![Value::String("Pulling runtime image...".to_string())],
        );

        expect_json(
            &payload,
            json!({
                "event": "daemon message",
                "args": ["Pulling runtime image..."],
            }),
        );
    }

    #[test]
    fn status_events_use_wings_style_envelope() {
        let payload = ws_event_payload("status", vec![Value::String("running".to_string())]);

        expect_json(
            &payload,
            json!({
                "event": "status",
                "args": ["running"],
            }),
        );
    }

    #[test]
    fn websocket_client_payloads_parse_like_wings_events() {
        let event = parse_ws_client_event(r#"{"event":"set state","args":["restart"]}"#)
            .expect("valid websocket payload");

        assert_eq!(event.event, "set state");
        assert_eq!(event.args, vec!["restart"]);
    }

    #[test]
    fn directory_size_returns_zero_for_missing_paths() {
        let missing =
            std::env::temp_dir().join(format!("skyportd-api-missing-{}", current_unix_timestamp()));

        assert_eq!(directory_size(&missing).expect("directory size"), 0);
    }

    #[test]
    fn resolve_volume_path_uses_server_id_instead_of_payload_path() {
        let mut server = sample_managed_server();
        server.volume_path = "../../etc".to_string();

        let path = resolve_volume_path(&server).expect("volume path should resolve");

        assert!(path.ends_with("volumes/1"));
    }

    #[test]
    fn auth_event_requires_matching_token() {
        let payload_hex = hex_encode(
            serde_json::to_string(&WsTokenPayload {
                daemon_uuid: "550e8400-e29b-41d4-a716-446655440000".to_string(),
                exp: current_unix_timestamp() + 60,
                panel_version: "1.0.0-alpha2".to_string(),
                permissions: vec!["console".to_string()],
                protocol_version: PROTOCOL_VERSION,
                server_id: 42,
                user_id: None,
            })
            .expect("token payload json")
            .as_bytes(),
        );
        let signature = hex_encode(
            hmac::sign(
                &hmac::Key::new(hmac::HMAC_SHA256, b"callback-token"),
                payload_hex.as_bytes(),
            )
            .as_ref(),
        );
        let event = WsClientEvent {
            event: "auth".to_string(),
            args: vec![format!("{payload_hex}.{signature}")],
        };

        assert!(
            authenticate_ws_event(
                Some("callback-token"),
                &event,
                42,
                "550e8400-e29b-41d4-a716-446655440000",
                PROTOCOL_VERSION,
            )
            .is_ok()
        );
        assert!(
            authenticate_ws_event(
                Some("other-token"),
                &event,
                42,
                "550e8400-e29b-41d4-a716-446655440000",
                PROTOCOL_VERSION,
            )
            .is_err()
        );
        assert!(
            authenticate_ws_event(
                Some("callback-token"),
                &event,
                42,
                "550e8400-e29b-41d4-a716-446655440000",
                PROTOCOL_VERSION + 1,
            )
            .is_err()
        );
    }

    #[test]
    fn ws_permission_check_matches_power_and_wildcard() {
        use super::websocket::has_permission;

        assert!(has_permission(&["*".to_string()], "power"));
        assert!(has_permission(
            &["power".to_string(), "console".to_string()],
            "power"
        ));
        assert!(!has_permission(&["console".to_string()], "power"));
        assert!(!has_permission(&[], "power"));
    }

    #[test]
    fn set_state_accepts_only_supported_power_actions() {
        assert!(matches!(
            parse_power_signal(Some(&"start".to_string())).expect("start accepted"),
            PowerSignal::Start
        ));
        assert!(matches!(
            parse_power_signal(Some(&"kill".to_string())).expect("kill accepted"),
            PowerSignal::Kill
        ));
        assert!(matches!(
            parse_power_signal(Some(&"reinstall".to_string())).expect("reinstall accepted"),
            PowerSignal::Reinstall
        ));
    }

    #[test]
    fn start_requests_keep_running_servers_in_running_state() {
        assert_eq!(runtime_status_after_start_request(true), "running");
        assert_eq!(runtime_status_after_start_request(false), "starting");
    }

    #[test]
    fn synced_server_recreate_detection_tracks_limits_allocations_and_docker_image() {
        let existing = sample_managed_server();
        let mut updated_limits = sample_managed_server();
        updated_limits.limits.memory_mib = 2048;
        let mut updated_allocation = sample_managed_server();
        updated_allocation.allocation.port = 25566;
        let mut updated_extra_allocation = sample_managed_server();
        updated_extra_allocation
            .allocations
            .push(ManagedServerAllocation {
                id: 2,
                bind_ip: "0.0.0.0".to_string(),
                port: 25567,
                ip_alias: None,
            });
        let mut legacy_primary_only = sample_managed_server();
        legacy_primary_only.allocations = vec![legacy_primary_only.allocation.clone()];
        let mut updated_docker_image = sample_managed_server();
        updated_docker_image.docker_image = Some("ghcr.io/skyportsh/yolks:java_21".to_string());

        assert!(server_requires_recreate(&existing, &updated_limits));
        assert!(server_requires_recreate(&existing, &updated_allocation));
        assert!(server_requires_recreate(
            &existing,
            &updated_extra_allocation
        ));
        assert!(server_requires_recreate(
            &updated_extra_allocation,
            &existing
        ));
        assert!(!server_requires_recreate(&existing, &legacy_primary_only));
        assert!(server_requires_recreate(&existing, &updated_docker_image));
        assert!(!server_requires_recreate(
            &existing,
            &sample_managed_server()
        ));
    }

    #[test]
    fn daemon_console_text_omits_start_and_graceful_stop_noise() {
        let source = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/api/mod.rs"));
        let removed_start_message = [
            "Start requested.",
            " The server will be booted by the lifecycle worker.",
        ]
        .concat();
        let removed_stop_message = ["Sending graceful stop", " command..."].concat();

        assert!(!source.contains(&removed_start_message));
        assert!(!source.contains(&removed_stop_message));
    }

    #[test]
    fn upload_overwrite_flag_defaults_to_false() {
        assert!(!query_flag(None));
        assert!(!query_flag(Some("false")));
        assert!(!query_flag(Some("")));
        assert!(query_flag(Some("true")));
        assert!(query_flag(Some("1")));

        let error = upload_error(anyhow::Error::new(UploadConflict));
        assert_eq!(error.0, StatusCode::CONFLICT);
        assert_eq!(error.1.message, "A file with that name already exists.");
    }

    #[test]
    fn permission_modes_accept_three_digit_octal_values() {
        assert_eq!(normalize_permissions("755").unwrap(), 0o755);
        assert_eq!(normalize_permissions("0644").unwrap(), 0o644);
        assert!(normalize_permissions("999").is_err());
    }

    #[test]
    fn archive_entries_require_safe_relative_paths() {
        assert!(archive_entry_components("plugins/WorldEdit.jar").is_ok());
        let error = archive_entry_components("../../etc/passwd")
            .expect_err("unsafe archive entries should be rejected")
            .to_string();

        assert!(error.contains("within the server volume"));
    }

    #[test]
    fn create_archive_creates_zip_from_selected_paths() {
        let server_id = current_unix_timestamp();
        let mut server = sample_managed_server();
        server.id = server_id;

        let volume_path = resolve_volume_path(&server).expect("volume path should resolve");
        let _ = std::fs::remove_dir_all(&volume_path);
        std::fs::create_dir_all(volume_path.join("plugins")).unwrap();
        std::fs::write(volume_path.join("server.properties"), "motd=Hello").unwrap();
        std::fs::write(volume_path.join("plugins/plugin.jar"), "jar").unwrap();

        create_archive(
            &server,
            &["server.properties".to_string(), "plugins".to_string()],
            "",
            "backup.zip",
        )
        .expect("archive should be created");

        let archive_path = volume_path.join("backup.zip");
        assert!(archive_path.exists());

        let mut archive =
            zip::ZipArchive::new(std::fs::File::open(&archive_path).unwrap()).unwrap();
        let entries = (0..archive.len())
            .map(|index| archive.by_index(index).unwrap().name().to_string())
            .collect::<Vec<_>>();
        assert!(entries.iter().any(|entry| entry == "server.properties"));
        assert!(entries.iter().any(|entry| entry == "plugins/plugin.jar"));

        let _ = std::fs::remove_dir_all(&volume_path);
    }

    fn current_unix_timestamp() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("valid system time")
            .as_secs()
    }

    fn sample_managed_server() -> ManagedServerRecord {
        ManagedServerRecord {
            id: 1,
            node_id: 1,
            name: "Paper".to_string(),
            status: "offline".to_string(),
            volume_path: "volumes/1".to_string(),
            created_at: "2026-04-06T00:00:00Z".to_string(),
            updated_at: "2026-04-06T00:00:00Z".to_string(),
            docker_image: None,
            allocation: ManagedServerAllocation {
                id: 1,
                bind_ip: "0.0.0.0".to_string(),
                port: 25565,
                ip_alias: None,
            },
            allocations: vec![],
            firewall_rules: vec![],
            interconnects: vec![],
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
                disk_mib: 10240,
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

    #[test]
    fn ensure_compatible_request_validates_protocol_version_and_uuid() {
        let config = ws_test_config(1);

        assert!(ensure_compatible_request(&config, &config.daemon.uuid, PROTOCOL_VERSION).is_ok());

        let (status, body) =
            ensure_compatible_request(&config, &config.daemon.uuid, PROTOCOL_VERSION + 1)
                .expect_err("mismatched protocol version should fail");
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            body.0.message,
            format!(
                "This version of skyportd isn't compatible with Skyport panel protocol v{}.",
                PROTOCOL_VERSION + 1
            )
        );

        let (status, _) = ensure_compatible_request(&config, "wrong-uuid", PROTOCOL_VERSION)
            .expect_err("mismatched uuid should fail");
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    fn expect_json(actual: &str, expected: Value) {
        let parsed: Value = serde_json::from_str(actual).expect("valid websocket json");

        assert_eq!(parsed, expected);
    }

    async fn spawn_api_test_server(
        registry: &ServerRegistry,
        config: &DaemonConfig,
    ) -> std::net::SocketAddr {
        let (config_tx, config_rx) = watch::channel(config.clone());
        let state = ApiState {
            config_rx,
            config_tx,
            server_registry: registry.clone(),
            transfers: TransferManager::new(),
        };
        let router = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        address
    }

    #[tokio::test]
    async fn unauthenticated_requests_are_rejected_before_json_body_parsing_or_buffering() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let directory = tempdir().unwrap();
        let registry = ServerRegistry::new(directory.path().join("registry.db"));
        registry.initialize().unwrap();
        let config = ws_test_config(1);
        let address = spawn_api_test_server(&registry, &config).await;
        let client = reqwest::Client::new();
        let sync_url = format!("http://{address}/api/daemon/servers/sync");

        // Missing Authorization header + invalid JSON must fail with 401 (not 400 from Json<T>).
        let missing_auth = client
            .post(&sync_url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body("{not valid json")
            .send()
            .await
            .unwrap();
        assert_eq!(missing_auth.status(), StatusCode::UNAUTHORIZED);

        // Invalid Bearer token + oversized body (> MAX_API_JSON_BODY_BYTES) must fail with 401
        // before Json<T> buffers or checks the body limit (which would otherwise return 413).
        // The server answers before reading the body, so the client may see
        // the connection reset or closed while it is still writing the body.
        // That is also a rejection without buffering; a 413 is not.
        let oversized_body = vec![b' '; MAX_API_JSON_BODY_BYTES + 1024];
        let invalid_auth = client
            .post(&sync_url)
            .bearer_auth("wrong-token")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(oversized_body)
            .send()
            .await;
        match invalid_auth {
            Ok(response) => assert_eq!(response.status(), StatusCode::UNAUTHORIZED),
            // hyper reports a reset or broken pipe while sending as BodyWrite.
            Err(error) => assert!(
                error.is_request() && format!("{error:?}").contains("BodyWrite"),
                "unexpected error: {error:?}"
            ),
        }

        // Declared 1.1 GB Content-Length with invalid token must immediately reject with 401
        // without waiting for or buffering the body.
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let raw_request = concat!(
            "POST /api/daemon/servers/sync HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "Authorization: Bearer wrong-token\r\n",
            "Content-Type: application/json\r\n",
            "Content-Length: 1153433600\r\n",
            "Connection: close\r\n\r\n",
            "{\"partial\":"
        );
        stream.write_all(raw_request.as_bytes()).await.unwrap();
        let mut response_buf = vec![0u8; 4096];
        let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut response_buf))
            .await
            .expect("server should reject unauthenticated huge request immediately")
            .unwrap();
        let response_text = String::from_utf8_lossy(&response_buf[..read]);
        assert!(
            response_text.starts_with("HTTP/1.1 401 Unauthorized"),
            "unexpected response: {response_text}"
        );
    }

    #[tokio::test]
    async fn oversized_json_payload_on_regular_endpoints_returns_413() {
        let directory = tempdir().unwrap();
        let registry = ServerRegistry::new(directory.path().join("registry.db"));
        registry.initialize().unwrap();
        let config = ws_test_config(1);
        let address = spawn_api_test_server(&registry, &config).await;
        let client = reqwest::Client::new();

        let padding = "x".repeat(MAX_API_JSON_BODY_BYTES + 1024);
        let oversized_json = format!(r#"{{"uuid":"{}","pad":"{padding}"}}"#, config.daemon.uuid);

        let sync_response = client
            .post(format!("http://{address}/api/daemon/servers/sync"))
            .bearer_auth("ws-secret")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(oversized_json.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(sync_response.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let write_response = client
            .put(format!(
                "http://{address}/api/daemon/servers/1/files/contents"
            ))
            .bearer_auth("ws-secret")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(oversized_json)
            .send()
            .await
            .unwrap();
        assert_eq!(write_response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn upload_route_allows_streaming_past_json_body_limit() {
        let directory = tempdir().unwrap();
        let registry = ServerRegistry::new(directory.path().join("registry.db"));
        registry.initialize().unwrap();

        let mut server = sample_managed_server();
        server.id = 987_654_321;
        registry.upsert_server(&server).unwrap();

        let volume_path = resolve_volume_path(&server).unwrap();
        let _ = std::fs::remove_dir_all(&volume_path);

        let config = ws_test_config(server.node_id);
        let address = spawn_api_test_server(&registry, &config).await;
        let client = reqwest::Client::new();

        let payload_len = MAX_API_JSON_BODY_BYTES + 1024;
        let upload_url = format!(
            "http://{address}/api/daemon/servers/{}/files/upload?uuid={}&panel_version=1.0.0-alpha2&protocol_version={PROTOCOL_VERSION}&name=large.bin",
            server.id, config.daemon.uuid
        );
        let response = client
            .post(upload_url)
            .bearer_auth("ws-secret")
            .body(vec![b'a'; payload_len])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            std::fs::metadata(volume_path.join("large.bin"))
                .unwrap()
                .len(),
            payload_len as u64
        );

        let _ = std::fs::remove_dir_all(&volume_path);
    }

    #[tokio::test]
    async fn websocket_route_allows_http_upgrade_without_bearer_header() {
        use futures_util::SinkExt;
        use tokio_tungstenite::tungstenite::Message;

        let directory = tempdir().unwrap();
        let registry = ServerRegistry::new(directory.path().join("registry.db"));
        registry.initialize().unwrap();
        let server = sample_managed_server();
        registry.upsert_server(&server).unwrap();

        let config = ws_test_config(server.node_id);
        let address = spawn_api_test_server(&registry, &config).await;

        let url = format!(
            "ws://{address}/api/daemon/servers/{}/ws?uuid={}&panel_version=1.0.0-alpha2&protocol_version={PROTOCOL_VERSION}",
            server.id, config.daemon.uuid
        );
        let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        socket
            .send(Message::Text(
                json!({"event": "auth", "args": [ws_token(&config, server.id)]})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();

        let (event, _) = next_ws_event(&mut socket, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(event, "auth success");
        let _ = socket.close(None).await;
    }

    #[tokio::test]
    async fn websocket_upgrades_from_foreign_browser_origins_are_refused() {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let directory = tempdir().unwrap();
        let registry = ServerRegistry::new(directory.path().join("registry.db"));
        registry.initialize().unwrap();
        let server = sample_managed_server();
        registry.upsert_server(&server).unwrap();

        let mut config = ws_test_config(server.node_id);
        config.daemon.allowed_origins = vec!["https://console.example.com".to_string()];
        let panel_origin = url::Url::parse(&config.panel.url)
            .unwrap()
            .origin()
            .ascii_serialization();
        let address = spawn_api_test_server(&registry, &config).await;
        let url = format!(
            "ws://{address}/api/daemon/servers/{}/ws?uuid={}&panel_version=1.0.0-alpha2&protocol_version={PROTOCOL_VERSION}",
            server.id, config.daemon.uuid
        );

        for (origin, allowed) in [
            ("https://evil.example.com", false),
            (panel_origin.as_str(), true),
            ("https://console.example.com", true),
        ] {
            let mut request = url.clone().into_client_request().unwrap();
            request
                .headers_mut()
                .insert("origin", origin.parse().unwrap());
            match tokio_tungstenite::connect_async(request).await {
                Ok((mut socket, _)) => {
                    assert!(allowed, "{origin} was let in");
                    let _ = socket.close(None).await;
                }
                Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
                    assert!(!allowed, "{origin} was refused");
                    assert_eq!(response.status(), StatusCode::FORBIDDEN);
                }
                Err(error) => panic!("unexpected error for {origin}: {error}"),
            }
        }
    }

    fn test_collector() -> Arc<StatsCollector> {
        Arc::new(StatsCollector {
            state: std::sync::Mutex::new(CollectorState {
                sample: Some((Instant::now(), Some(json!({ "MemUsage": "870MiB / 2GiB" })))),
                last_read: Instant::now(),
                alive: true,
                died_at: None,
                retired: false,
            }),
            updated: tokio::sync::Notify::new(),
        })
    }

    #[test]
    fn resetting_the_stats_collector_retires_the_stream_of_the_old_container() {
        let server_id = 990_001;
        let collector = test_collector();
        let disk = {
            let mut cache = RESOURCE_CACHE.lock().unwrap();
            let entry = cache.entry(server_id).or_default();
            entry.collector = Some(Arc::clone(&collector));
            Arc::clone(&entry.disk)
        };

        reset_stats_collector(server_id);

        assert!(collector.lock().retired, "the old stream must end");
        {
            let cache = RESOURCE_CACHE.lock().unwrap();
            let entry = cache.get(&server_id).expect("entry kept");
            assert!(
                entry.collector.is_none(),
                "the next reader starts a new stream"
            );
            assert!(
                Arc::ptr_eq(&entry.disk, &disk),
                "the disk cache survives a recreate"
            );
        }

        forget_resource_snapshot(server_id);
    }

    #[test]
    fn resetting_the_stats_collector_of_an_unknown_server_does_nothing() {
        reset_stats_collector(990_002);

        assert!(!RESOURCE_CACHE.lock().unwrap().contains_key(&990_002));
    }

    #[test]
    fn placeholder_stats_samples_are_not_running() {
        assert!(stats_sample_is_running(
            &json!({ "MemUsage": "870.2MiB / 2GiB" })
        ));
        assert!(!stats_sample_is_running(&json!({ "MemUsage": "-- / --" })));
        assert!(!stats_sample_is_running(&json!({ "MemUsage": "0B / 0B" })));
        assert!(stats_sample_is_running(&json!({})));
    }

    #[test]
    fn stop_commands_with_a_caret_are_signals() {
        assert_eq!(stop_signal("^C"), Some("SIGINT"));
        assert_eq!(stop_signal(" ^c "), Some("SIGINT"));
        assert_eq!(stop_signal("^SIGTERM"), Some("SIGTERM"));
        assert_eq!(stop_signal("^^SIGKILL"), Some("SIGKILL"));
        assert_eq!(stop_signal("^hup"), Some("SIGHUP"));
        assert_eq!(stop_signal("^SIGNOPE"), Some("SIGINT"));
        assert_eq!(stop_signal("stop"), None);
        assert_eq!(stop_signal("end"), None);
        assert_eq!(stop_signal(""), None);
    }
}
