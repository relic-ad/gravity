use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use axum::extract::ws::{Message, WebSocket};
use ring::hmac;
use serde_json::{Value, json};
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::sync::watch;
use tracing::debug;

use crate::config::DaemonConfig;
use tokio::time::{self, MissedTickBehavior};

use super::{
    ApiState, PowerSignal, WsAuthorizationQuery, WsClientEvent, WsTokenPayload, apply_power_signal,
    current_resource_snapshot, ensure_compatible_request, load_managed_server,
    send_command_to_server,
};
use crate::server_registry::{ConsoleMessageRecord, ManagedServerRecord, ServerRegistry};
use axum::Json;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};

/// The only error an unauthenticated client ever sees. Unknown servers,
/// foreign servers, protocol or identity mismatches and bad tokens all look
/// the same so the endpoint cannot be used to enumerate servers.
const WS_AUTH_FAILED: &str = "Authentication failed.";

pub(super) async fn server_ws(
    ws: WebSocketUpgrade,
    Path(server_id): Path<u64>,
    Query(query): Query<WsAuthorizationQuery>,
    State(state): State<ApiState>,
    request: axum::http::request::Parts,
) -> Response {
    let config = state.config_rx.borrow().clone();
    let origin = request
        .headers
        .get(axum::http::header::ORIGIN)
        .map(|value| value.to_str().unwrap_or("\u{0}"));
    if !crate::activity::origin_allowed(origin, &config.panel.url, &config.daemon.allowed_origins) {
        debug!(server_id, origin = ?origin, "websocket refused: origin not allowed");
        return (
            axum::http::StatusCode::FORBIDDEN,
            "This origin may not open a console websocket.",
        )
            .into_response();
    }
    let peer = request
        .extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0.ip());
    let client_ip =
        crate::activity::client_ip(peer, &request.headers, &config.daemon.trusted_proxies);

    // Nothing about the server or this daemon is checked before the client
    // authenticates: see `authorize_ws`.
    ws.on_upgrade(move |socket| {
        handle_server_ws(
            socket,
            state.server_registry,
            state.config_rx,
            server_id,
            query.uuid,
            query.protocol_version,
            client_ip,
        )
    })
}

/// Validates the request identity, the server and the auth token. Every
/// failure is reported with the same generic message; the reason is logged.
fn authorize_ws(
    registry: &ServerRegistry,
    config: &DaemonConfig,
    event: &WsClientEvent,
    server_id: u64,
    request_uuid: &str,
    request_protocol_version: u32,
) -> Result<WsTokenPayload> {
    let result = (|| -> Result<WsTokenPayload> {
        ensure_compatible_request(config, request_uuid, request_protocol_version)
            .map_err(|(_, Json(error))| anyhow!(error.message))?;
        let payload = authenticate_ws_event(
            config.panel.daemon_callback_token.as_deref(),
            event,
            server_id,
            request_uuid,
            request_protocol_version,
        )?;
        load_managed_server(registry, config, server_id)
            .map_err(|(_, Json(error))| anyhow!(error.message))?;

        Ok(payload)
    })();

    result.map_err(|error| {
        debug!(server_id, error = %error, "websocket authentication failed");
        anyhow!(WS_AUTH_FAILED)
    })
}

/// Receives from a subscription that only exists once authenticated.
async fn recv_console(
    receiver: &mut Option<broadcast::Receiver<ConsoleMessageRecord>>,
) -> std::result::Result<ConsoleMessageRecord, RecvError> {
    match receiver {
        Some(receiver) => receiver.recv().await,
        None => std::future::pending().await,
    }
}

async fn status_changed(
    receiver: &mut Option<watch::Receiver<Option<String>>>,
) -> std::result::Result<(), watch::error::RecvError> {
    match receiver {
        Some(receiver) => receiver.changed().await,
        None => std::future::pending().await,
    }
}

pub(super) async fn handle_server_ws(
    mut socket: WebSocket,
    registry: ServerRegistry,
    config_rx: watch::Receiver<DaemonConfig>,
    server_id: u64,
    request_uuid: String,
    request_protocol_version: u32,
    client_ip: Option<std::net::IpAddr>,
) {
    let mut authenticated = false;
    let mut actor = crate::activity::Actor {
        user_id: None,
        ip: client_ip,
    };
    // Like Wings: a client may send a few messages a second, and only a few
    // authentication attempts, so a broken or hostile client can't make the
    // daemon spin on HMAC checks and Docker calls.
    let mut message_limit = TokenBucket::new(WS_MESSAGE_BURST, WS_MESSAGES_PER_SECOND);
    let mut auth_limit = TokenBucket::new(WS_AUTH_BURST, WS_AUTHS_PER_SECOND);
    let mut token_permissions: Vec<String> = Vec::new();
    // Expiry of the token the socket is currently authorized with.
    let mut token_exp: Option<u64> = None;
    let mut expiring_sent = false;
    // While unauthenticated (fresh socket or expired token) the client must
    // (re-)authenticate before this instant or the socket is closed.
    let mut auth_deadline: Option<time::Instant> = Some(time::Instant::now() + WS_AUTH_GRACE);
    let mut expiry_check = time::interval(Duration::from_secs(1));
    expiry_check.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut stats_subscribed = false;
    let mut last_id = 0_u64;
    let mut last_status: Option<String> = None;

    // Live console lines and status changes are pushed by the registry;
    // nothing is polled. Both are subscribed only after authentication so an
    // anonymous client cannot probe or allocate anything for a server id.
    let mut console_rx: Option<broadcast::Receiver<ConsoleMessageRecord>> = None;
    let mut status_rx: Option<watch::Receiver<Option<String>>> = None;

    let mut stats_interval = time::interval(Duration::from_secs(2));
    stats_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            message = recv_console(&mut console_rx), if authenticated && has_permission(&token_permissions, PERMISSION_CONTROL_CONSOLE) => {
                match message {
                    Ok(message) => {
                        if message.id > last_id {
                            last_id = message.id;

                            if send_console_event(&mut socket, &message).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(RecvError::Lagged(_)) => {
                        // The client was too slow: catch up from the buffer.
                        let messages = match registry.console_messages_since(server_id, last_id, 1000) {
                            Ok(messages) => messages,
                            Err(_) => return,
                        };

                        // Lines older than the buffer are gone: say so instead of
                        // silently showing a console with a hole in it.
                        if let Some(first) = messages.first() {
                            let skipped = first.id.saturating_sub(last_id + 1);

                            if skipped > 0 {
                                let notice = format!(
                                    "{skipped} console lines were skipped because the connection was too slow."
                                );

                                if send_ws_event(&mut socket, "daemon message", vec![Value::String(notice)]).await.is_err() {
                                    return;
                                }
                            }
                        }

                        for message in messages {
                            last_id = message.id;

                            if send_console_event(&mut socket, &message).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(RecvError::Closed) => return,
                }
            }
            _ = stats_interval.tick(), if authenticated && stats_subscribed && has_permission(&token_permissions, PERMISSION_CONTROL_CONSOLE) => {
                let server = match registry.get_server(server_id) {
                    Ok(Some(server)) => server,
                    _ => return,
                };

                if send_stats_event(&mut socket, &server).await.is_err() {
                    return;
                }
            }
            changed = status_changed(&mut status_rx), if authenticated => {
                // The channel closes when the server is deleted.
                if changed.is_err() {
                    return;
                }

                let Some(status) = status_rx.as_mut().and_then(|receiver| receiver.borrow_and_update().clone()) else {
                    continue;
                };

                if last_status.as_deref() != Some(status.as_str()) {
                    let previous_status = last_status.replace(status.clone());

                    if send_status_event(&mut socket, &status).await.is_err() {
                        return;
                    }

                    if send_install_state_event(&mut socket, previous_status.as_deref(), &status).await.is_err() {
                        return;
                    }
                }
            }
            _ = expiry_check.tick(), if token_exp.is_some() || auth_deadline.is_some() => {
                if let Some(deadline) = auth_deadline {
                    if time::Instant::now() >= deadline {
                        let _ = send_ws_event(&mut socket, "jwt error", vec![Value::String("The websocket was not authenticated in time.".to_string())]).await;
                        let _ = socket.send(Message::Close(None)).await;
                        return;
                    }
                }

                let Some(exp) = token_exp else {
                    continue;
                };

                match token_expiry_action(unix_now(), exp, expiring_sent) {
                    TokenExpiryAction::None => {}
                    TokenExpiryAction::Expiring => {
                        expiring_sent = true;

                        if send_ws_event(&mut socket, "token expiring", Vec::new()).await.is_err() {
                            return;
                        }
                    }
                    TokenExpiryAction::Expired => {
                        // Stop every privileged stream and event until the
                        // client authenticates again with a fresh token.
                        authenticated = false;
                        token_permissions.clear();
                        stats_subscribed = false;
                        console_rx = None;
                        token_exp = None;
                        auth_deadline = Some(time::Instant::now() + WS_AUTH_GRACE);

                        if send_ws_event(&mut socket, "token expired", Vec::new()).await.is_err() {
                            return;
                        }
                    }
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => return,
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            return;
                        }
                    }
                    Some(Ok(Message::Text(payload))) => {
                        if !message_limit.allow(time::Instant::now()) {
                            if send_ws_event(&mut socket, "throttled", vec![Value::String("global".to_string())]).await.is_err() {
                                return;
                            }
                            continue;
                        }

                        let event = match parse_ws_client_event(payload.as_str()) {
                            Ok(event) => event,
                            Err(error) => {
                                if send_ws_event(&mut socket, "daemon error", vec![Value::String(error.to_string())]).await.is_err() {
                                    return;
                                }
                                continue;
                            }
                        };

                        if event.event == "auth" {
                            if !auth_limit.allow(time::Instant::now()) {
                                if send_ws_event(&mut socket, "throttled", vec![Value::String("auth".to_string())]).await.is_err() {
                                    return;
                                }
                                continue;
                            }

                            let config = config_rx.borrow().clone();

                            match authorize_ws(
                                &registry,
                                &config,
                                &event,
                                server_id,
                                &request_uuid,
                                request_protocol_version,
                            ) {
                                Ok(payload) => {
                                    authenticated = true;
                                    token_permissions = payload.permissions;
                                    token_exp = Some(payload.exp);
                                    actor.user_id = payload.user_id;
                                    expiring_sent = false;
                                    auth_deadline = None;
                                    if !has_permission(&token_permissions, PERMISSION_CONTROL_CONSOLE) {
                                        stats_subscribed = false;
                                    }

                                    if send_ws_event(&mut socket, "auth success", Vec::new()).await.is_err() {
                                        return;
                                    }

                                    // Subscribe first so a change right after the read
                                    // below is still delivered.
                                    match registry.subscribe_status(server_id) {
                                        Ok(receiver) => status_rx = Some(receiver),
                                        Err(_) => return,
                                    }

                                    if let Ok(Some(server)) = registry.get_server(server_id) {
                                        last_status = Some(server.status.clone());

                                        if send_status_event(&mut socket, &server.status).await.is_err() {
                                            return;
                                        }
                                    }

                                    // Start from the live edge: history is only sent when
                                    // the client asks for it with "send logs". (Replaying
                                    // from id 0 used to stream the whole history.)
                                    if has_permission(&token_permissions, PERMISSION_CONTROL_CONSOLE) {
                                        console_rx = Some(registry.subscribe_console(server_id));
                                        last_id = registry.latest_console_id(server_id);
                                    } else {
                                        console_rx = None;
                                    }
                                }
                                Err(error) => {
                                    if send_ws_event(&mut socket, "jwt error", vec![Value::String(error.to_string())]).await.is_err() {
                                        return;
                                    }
                                }
                            }

                            continue;
                        }

                        if !authenticated {
                            if send_ws_event(&mut socket, "jwt error", vec![Value::String("You must authenticate the websocket before sending commands.".to_string())]).await.is_err() {
                                return;
                            }
                            continue;
                        }

                        match handle_ws_client_event(
                            &registry,
                            server_id,
                            &mut socket,
                            event,
                            &token_permissions,
                            &mut stats_subscribed,
                            &mut last_id,
                            actor,
                        ).await {
                            Ok(()) => {}
                            Err(error) => {
                                if send_ws_event(&mut socket, "daemon error", vec![Value::String(error.to_string())]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                    Some(Err(_)) => return,
                    _ => {}
                }
            }
        }
    }
}

/// How long a socket may stay unauthenticated (after connecting or after its
/// token expired) before it is closed.
const WS_AUTH_GRACE: Duration = Duration::from_secs(30);
/// Messages a client may send in a burst, and refilled per second after.
const WS_MESSAGE_BURST: f64 = 10.0;
const WS_MESSAGES_PER_SECOND: f64 = 5.0;
/// Authentication attempts in a burst, and refilled per second (one per 5s).
const WS_AUTH_BURST: f64 = 3.0;
const WS_AUTHS_PER_SECOND: f64 = 0.2;

/// A token bucket: `capacity` actions at once, refilled at `per_second`.
#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    capacity: f64,
    per_second: f64,
    last: Option<time::Instant>,
}

impl TokenBucket {
    fn new(capacity: f64, per_second: f64) -> Self {
        Self {
            tokens: capacity,
            capacity,
            per_second,
            last: None,
        }
    }

    /// Takes a token if one is left at `now`.
    fn allow(&mut self, now: time::Instant) -> bool {
        if let Some(last) = self.last {
            let elapsed = now.saturating_duration_since(last).as_secs_f64();
            self.tokens = (self.tokens + elapsed * self.per_second).min(self.capacity);
        }
        self.last = Some(now);

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// "token expiring" is sent this many seconds before the token expires so the
/// client can fetch a new one and re-authenticate without interruption.
const WS_TOKEN_EXPIRING_WINDOW_SECS: u64 = 60;

#[derive(Debug, PartialEq, Eq)]
enum TokenExpiryAction {
    None,
    Expiring,
    Expired,
}

fn token_expiry_action(now: u64, exp: u64, expiring_sent: bool) -> TokenExpiryAction {
    if now >= exp {
        TokenExpiryAction::Expired
    } else if !expiring_sent && exp - now <= WS_TOKEN_EXPIRING_WINDOW_SECS {
        TokenExpiryAction::Expiring
    } else {
        TokenExpiryAction::None
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(u64::MAX)
}

pub(super) async fn send_ws_event(
    socket: &mut WebSocket,
    event: &str,
    args: Vec<Value>,
) -> Result<()> {
    socket
        .send(Message::Text(ws_event_payload(event, args).into()))
        .await
        .with_context(|| format!("failed to send {event} websocket event"))
}

pub(super) async fn send_status_event(socket: &mut WebSocket, status: &str) -> Result<()> {
    send_ws_event(socket, "status", vec![Value::String(status.to_string())]).await
}

pub(super) async fn send_console_event(
    socket: &mut WebSocket,
    message: &ConsoleMessageRecord,
) -> Result<()> {
    send_ws_event(
        socket,
        console_event_name(&message.source),
        vec![Value::String(message.message.clone())],
    )
    .await
}

pub(super) async fn send_stats_event(
    socket: &mut WebSocket,
    server: &ManagedServerRecord,
) -> Result<()> {
    let payload = match current_resource_snapshot(server).await {
        Ok(payload) => payload,
        Err(error) => json!({
            "server": server.id,
            "running": false,
            "state": server.status,
            "error": error.to_string(),
        }),
    };

    send_ws_event(socket, "stats", vec![payload]).await
}

pub(super) async fn send_install_state_event(
    socket: &mut WebSocket,
    previous_status: Option<&str>,
    current_status: &str,
) -> Result<()> {
    if current_status == "installing" && previous_status != Some("installing") {
        return send_ws_event(socket, "install started", Vec::new()).await;
    }

    if previous_status == Some("installing") && current_status != "installing" {
        return send_ws_event(socket, "install completed", Vec::new()).await;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_ws_client_event(
    registry: &ServerRegistry,
    server_id: u64,
    socket: &mut WebSocket,
    event: WsClientEvent,
    permissions: &[String],
    stats_subscribed: &mut bool,
    last_id: &mut u64,
    actor: crate::activity::Actor,
) -> Result<()> {
    let server = registry
        .get_server(server_id)?
        .context("The requested server could not be found.")?;

    match event.event.as_str() {
        "send logs" => {
            if !has_permission(permissions, PERMISSION_CONTROL_CONSOLE) {
                bail!("You do not have permission to view console logs for this server.");
            }

            let backlog = registry.recent_console_messages(server_id, 50)?;

            for message in backlog {
                *last_id = (*last_id).max(message.id);
                send_console_event(socket, &message).await?;
            }
        }
        "send stats" => {
            if !has_permission(permissions, PERMISSION_CONTROL_CONSOLE) {
                bail!("You do not have permission to view resource stats for this server.");
            }

            *stats_subscribed = true;
            send_stats_event(socket, &server).await?;
        }
        "set state" => {
            let signal = parse_power_signal(event.args.first())?;

            if !has_permission(permissions, power_signal_permission(signal)) {
                bail!("You do not have permission to perform this power action.");
            }

            apply_power_signal(registry, &server, signal).await?;
            crate::activity::record(
                server_id,
                actor,
                &format!(
                    "server:power.{}",
                    event
                        .args
                        .first()
                        .map(String::as_str)
                        .unwrap_or_default()
                        .trim()
                        .to_ascii_lowercase()
                ),
                Value::Object(Default::default()),
            );
        }
        "send command" => {
            if !has_permission(permissions, PERMISSION_CONTROL_CONSOLE) {
                bail!("You do not have permission to send console commands to this server.");
            }

            let command = event
                .args
                .first()
                .map(String::as_str)
                .filter(|value| !value.trim().is_empty())
                .context("The send command event requires a command string.")?;

            send_command_to_server(registry, &server, command).await?;
            crate::activity::record(
                server_id,
                actor,
                "server:console.command",
                serde_json::json!({ "command": command }),
            );
        }
        _ => {
            bail!("Unsupported websocket event: {}", event.event);
        }
    }

    Ok(())
}

pub fn parse_ws_client_event(payload: &str) -> Result<WsClientEvent> {
    serde_json::from_str::<WsClientEvent>(payload).context("Invalid websocket payload.")
}

pub fn authenticate_ws_event(
    expected_token: Option<&str>,
    event: &WsClientEvent,
    server_id: u64,
    request_uuid: &str,
    request_protocol_version: u32,
) -> Result<WsTokenPayload> {
    let secret = expected_token
        .filter(|token| !token.is_empty())
        .context("Missing daemon callback token.")?;
    let provided = event
        .args
        .first()
        .map(String::as_str)
        .filter(|value| !value.trim().is_empty())
        .context("The auth event requires a token.")?;
    let (payload_hex, signature_hex) = provided
        .split_once('.')
        .context("The websocket token is malformed.")?;

    // `hmac::verify` compares the tag in constant time.
    let signature = hex_decode(signature_hex)
        .ok()
        .context("The websocket token signature is invalid.")?;
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
        payload_hex.as_bytes(),
        &signature,
    )
    .ok()
    .context("The websocket token signature is invalid.")?;

    let payload_json = String::from_utf8(hex_decode(payload_hex)?)
        .context("The websocket token payload is invalid UTF-8.")?;
    let payload = serde_json::from_str::<WsTokenPayload>(&payload_json)
        .context("The websocket token payload is invalid JSON.")?;

    if payload.server_id != server_id {
        bail!("The websocket token does not belong to this server.");
    }

    if payload.daemon_uuid != request_uuid {
        bail!("The websocket token daemon identity is invalid.");
    }

    if payload.protocol_version != request_protocol_version {
        bail!("The websocket token protocol version is invalid.");
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("The system clock is invalid.")?
        .as_secs();

    if payload.exp <= now {
        bail!("The websocket token has expired.");
    }

    Ok(payload)
}

pub const PERMISSION_CONTROL_CONSOLE: &str = "control.console";
pub const PERMISSION_CONTROL_START: &str = "control.start";
pub const PERMISSION_CONTROL_STOP: &str = "control.stop";
pub const PERMISSION_CONTROL_RESTART: &str = "control.restart";
pub const PERMISSION_CONTROL_KILL: &str = "control.kill";
pub const PERMISSION_CONTROL_REINSTALL: &str = "control.reinstall";

/// Legacy umbrella keys and the granular keys they still grant. Destructive
/// actions (`control.reinstall`) are never granted by an umbrella key: they
/// need the exact key or `*`.
const LEGACY_UMBRELLA_KEYS: &[(&str, &[&str])] = &[
    (
        "power",
        &[
            PERMISSION_CONTROL_START,
            PERMISSION_CONTROL_STOP,
            PERMISSION_CONTROL_RESTART,
            PERMISSION_CONTROL_KILL,
        ],
    ),
    ("console", &[PERMISSION_CONTROL_CONSOLE]),
];

/// Whether the token `permissions` grant `permission`: `*`, the exact key, or
/// a legacy umbrella key that covers it.
pub fn has_permission(permissions: &[String], permission: &str) -> bool {
    permissions.iter().any(|granted| {
        granted == "*"
            || granted == permission
            || LEGACY_UMBRELLA_KEYS
                .iter()
                .any(|(umbrella, covered)| granted == umbrella && covered.contains(&permission))
    })
}

/// The granular permission a websocket `set state` signal requires.
pub(super) fn power_signal_permission(signal: PowerSignal) -> &'static str {
    match signal {
        PowerSignal::Start => PERMISSION_CONTROL_START,
        PowerSignal::Stop => PERMISSION_CONTROL_STOP,
        PowerSignal::Restart => PERMISSION_CONTROL_RESTART,
        PowerSignal::Kill => PERMISSION_CONTROL_KILL,
        PowerSignal::Reinstall => PERMISSION_CONTROL_REINSTALL,
    }
}

pub fn runtime_status_after_start_request(is_running: bool) -> &'static str {
    if is_running { "running" } else { "starting" }
}

pub fn parse_power_signal(signal: Option<&String>) -> Result<PowerSignal> {
    match signal.map(String::as_str) {
        Some("start") => Ok(PowerSignal::Start),
        Some("stop") => Ok(PowerSignal::Stop),
        Some("restart") => Ok(PowerSignal::Restart),
        Some("kill") => Ok(PowerSignal::Kill),
        Some("reinstall") => Ok(PowerSignal::Reinstall),
        Some(value) => bail!("Unsupported power state: {value}"),
        None => bail!("The set state event requires a power state."),
    }
}

pub(super) fn hex_decode(value: &str) -> Result<Vec<u8>> {
    if value.len() % 2 != 0 {
        bail!("The websocket token payload is malformed.");
    }

    let mut bytes = Vec::with_capacity(value.len() / 2);
    let mut index = 0;

    while index < value.len() {
        let byte = u8::from_str_radix(&value[index..index + 2], 16).with_context(|| {
            format!("The websocket token payload contains invalid hex at byte {index}.")
        })?;
        bytes.push(byte);
        index += 2;
    }

    Ok(bytes)
}

#[cfg(test)]
pub fn hex_encode(value: &[u8]) -> String {
    use std::fmt::Write as _;

    value
        .iter()
        .fold(String::with_capacity(value.len() * 2), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

pub fn ws_event_payload(event: &str, args: Vec<Value>) -> String {
    json!({
        "event": event,
        "args": args,
    })
    .to_string()
}

pub fn console_event_name(source: &str) -> &'static str {
    match source {
        "install" => "install output",
        "system" => "daemon message",
        _ => "console output",
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_token_bucket_allows_a_burst_then_the_refill_rate() {
        let start = tokio::time::Instant::now();
        let mut bucket = super::TokenBucket::new(3.0, 0.5);

        assert!((0..3).all(|_| bucket.allow(start)));
        assert!(!bucket.allow(start));
        assert!(!bucket.allow(start + Duration::from_millis(1500)));
        assert!(bucket.allow(start + Duration::from_millis(2100)));
        assert!(!bucket.allow(start + Duration::from_millis(2200)));
        // A long pause refills to the burst size, not beyond.
        let later = start + Duration::from_secs(600);
        assert!((0..3).all(|_| bucket.allow(later)));
        assert!(!bucket.allow(later));
    }

    use super::*;

    fn perms(keys: &[&str]) -> Vec<String> {
        keys.iter().map(|key| key.to_string()).collect()
    }

    #[test]
    fn secrets_are_compared_by_value() {
        assert!(super::super::constant_time_eq(b"secret", b"secret"));
        assert!(!super::super::constant_time_eq(b"secret", b"secreT"));
        assert!(!super::super::constant_time_eq(b"secret", b"secret-longer"));
        assert!(!super::super::constant_time_eq(b"", b"secret"));
    }

    #[test]
    fn token_signature_is_verified_from_its_hex_encoding() {
        let event = |token: &str| WsClientEvent {
            event: "auth".to_string(),
            args: vec![token.to_string()],
        };
        let payload_hex = hex_encode(
            json!({
                "daemon_uuid": "daemon",
                "exp": unix_now() + 600,
                "panel_version": "test",
                "permissions": ["*"],
                "protocol_version": crate::configuration::PROTOCOL_VERSION,
                "server_id": 7,
            })
            .to_string()
            .as_bytes(),
        );
        let tag = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, b"secret"),
            payload_hex.as_bytes(),
        );
        let signature = hex_encode(tag.as_ref());

        let valid = format!("{payload_hex}.{signature}");
        assert!(
            authenticate_ws_event(
                Some("secret"),
                &event(&valid),
                7,
                "daemon",
                crate::configuration::PROTOCOL_VERSION
            )
            .is_ok()
        );
        // Upper-case hex encodes the same signature bytes.
        let upper = format!("{payload_hex}.{}", signature.to_uppercase());
        assert!(
            authenticate_ws_event(
                Some("secret"),
                &event(&upper),
                7,
                "daemon",
                crate::configuration::PROTOCOL_VERSION
            )
            .is_ok()
        );

        let mut tampered = signature.clone();
        tampered.replace_range(0..2, if &signature[0..2] == "00" { "01" } else { "00" });
        for bad in [
            format!("{payload_hex}.{tampered}"),
            format!("{payload_hex}.{}", &signature[..signature.len() - 2]),
            format!("{payload_hex}.zz"),
            format!("{payload_hex}."),
        ] {
            assert!(
                authenticate_ws_event(
                    Some("secret"),
                    &event(&bad),
                    7,
                    "daemon",
                    crate::configuration::PROTOCOL_VERSION
                )
                .is_err()
            );
        }
        assert!(
            authenticate_ws_event(
                Some("other"),
                &event(&valid),
                7,
                "daemon",
                crate::configuration::PROTOCOL_VERSION
            )
            .is_err()
        );
    }

    #[test]
    fn token_expiry_warns_once_then_expires() {
        assert_eq!(
            token_expiry_action(1_000, 2_000, false),
            TokenExpiryAction::None
        );
        assert_eq!(
            token_expiry_action(1_940, 2_000, false),
            TokenExpiryAction::Expiring
        );
        assert_eq!(
            token_expiry_action(1_950, 2_000, true),
            TokenExpiryAction::None
        );
        assert_eq!(
            token_expiry_action(2_000, 2_000, true),
            TokenExpiryAction::Expired
        );
        assert_eq!(
            token_expiry_action(2_500, 2_000, false),
            TokenExpiryAction::Expired
        );
    }

    #[test]
    fn wildcard_grants_every_power_signal_including_reinstall() {
        let all = perms(&["*"]);

        for signal in [
            PowerSignal::Start,
            PowerSignal::Stop,
            PowerSignal::Restart,
            PowerSignal::Kill,
            PowerSignal::Reinstall,
        ] {
            assert!(has_permission(&all, power_signal_permission(signal)));
        }
        assert!(has_permission(&all, PERMISSION_CONTROL_CONSOLE));
    }

    #[test]
    fn legacy_power_key_never_grants_reinstall() {
        let legacy = perms(&["power"]);

        assert!(has_permission(
            &legacy,
            power_signal_permission(PowerSignal::Start)
        ));
        assert!(has_permission(
            &legacy,
            power_signal_permission(PowerSignal::Stop)
        ));
        assert!(has_permission(
            &legacy,
            power_signal_permission(PowerSignal::Restart)
        ));
        assert!(has_permission(
            &legacy,
            power_signal_permission(PowerSignal::Kill)
        ));
        assert!(!has_permission(
            &legacy,
            power_signal_permission(PowerSignal::Reinstall)
        ));
        assert!(!has_permission(&legacy, PERMISSION_CONTROL_CONSOLE));
    }

    #[test]
    fn granular_keys_only_grant_themselves() {
        let start_only = perms(&["control.start"]);

        assert!(has_permission(
            &start_only,
            power_signal_permission(PowerSignal::Start)
        ));
        assert!(!has_permission(
            &start_only,
            power_signal_permission(PowerSignal::Stop)
        ));
        assert!(!has_permission(
            &start_only,
            power_signal_permission(PowerSignal::Kill)
        ));
        assert!(!has_permission(
            &start_only,
            power_signal_permission(PowerSignal::Reinstall)
        ));

        let reinstall = perms(&["control.reinstall"]);
        assert!(has_permission(
            &reinstall,
            power_signal_permission(PowerSignal::Reinstall)
        ));
        assert!(!has_permission(
            &reinstall,
            power_signal_permission(PowerSignal::Start)
        ));
    }

    #[test]
    fn console_commands_need_control_console() {
        assert!(has_permission(
            &perms(&["control.console"]),
            PERMISSION_CONTROL_CONSOLE
        ));
        assert!(has_permission(
            &perms(&["console"]),
            PERMISSION_CONTROL_CONSOLE
        ));
        assert!(!has_permission(
            &perms(&["control.start"]),
            PERMISSION_CONTROL_CONSOLE
        ));
        assert!(!has_permission(&[], PERMISSION_CONTROL_CONSOLE));
    }

    fn test_ws_config(node_id: u64) -> DaemonConfig {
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

    fn test_server_record() -> ManagedServerRecord {
        use crate::server_registry::{
            ManagedServerAllocation, ManagedServerCargo, ManagedServerLimits, ManagedServerUser,
        };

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
                features: vec![],
                docker_images: std::collections::BTreeMap::new(),
                file_denylist: vec![],
                file_hidden_list: vec![],
                requires_privileged: false,
                variables: vec![],
                definition: Value::Null,
            },
        }
    }

    fn signed_ws_token(config: &DaemonConfig, server_id: u64, permissions: &[&str]) -> String {
        let payload = WsTokenPayload {
            daemon_uuid: config.daemon.uuid.clone(),
            exp: unix_now() + 600,
            panel_version: "1.0.0-alpha2".to_string(),
            permissions: perms(permissions),
            protocol_version: crate::configuration::PROTOCOL_VERSION,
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

    async fn spawn_ws_router(
        registry: &ServerRegistry,
        config: &DaemonConfig,
    ) -> std::net::SocketAddr {
        let (config_tx, config_rx) = watch::channel(config.clone());
        let state = ApiState {
            config_rx,
            config_tx,
            server_registry: registry.clone(),
            transfers: super::super::transfers::TransferManager::new(),
        };
        let router = axum::Router::new()
            .route(
                "/api/daemon/servers/{server_id}/ws",
                axum::routing::get(server_ws),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        address
    }

    async fn read_ws_event<S>(stream: &mut S, wait: Duration) -> Option<(String, Vec<Value>)>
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

    async fn send_client_event<S>(stream: &mut S, event: &str, args: Vec<Value>)
    where
        S: futures_util::Sink<
                tokio_tungstenite::tungstenite::Message,
                Error = tokio_tungstenite::tungstenite::Error,
            > + Unpin,
    {
        use futures_util::SinkExt;

        stream
            .send(tokio_tungstenite::tungstenite::Message::Text(
                json!({"event": event, "args": args}).to_string().into(),
            ))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn send_logs_and_send_stats_enforce_console_permission() {
        let directory = tempfile::tempdir().unwrap();
        let registry = ServerRegistry::new(directory.path().join("registry.db"));
        registry.initialize().unwrap();
        let server = test_server_record();
        registry.upsert_server(&server).unwrap();
        registry
            .append_console_message(server.id, "stdout", "backlog line")
            .unwrap();

        let config = test_ws_config(server.node_id);
        let address = spawn_ws_router(&registry, &config).await;

        let cases: &[(&[&str], bool)] = &[
            (&[], false),
            (&["control.start"], false),
            (&["control.console"], true),
            (&["console"], true),
            (&["*"], true),
        ];

        for (index, (permissions, allowed)) in cases.iter().enumerate() {
            let url = format!(
                "ws://{address}/api/daemon/servers/{}/ws?uuid={}&panel_version=1.0.0-alpha2&protocol_version={}",
                server.id,
                config.daemon.uuid,
                crate::configuration::PROTOCOL_VERSION
            );
            let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
            let token = signed_ws_token(&config, server.id, permissions);
            send_client_event(&mut socket, "auth", vec![Value::String(token)]).await;

            assert_eq!(
                read_ws_event(&mut socket, Duration::from_secs(2))
                    .await
                    .unwrap()
                    .0,
                "auth success"
            );
            assert_eq!(
                read_ws_event(&mut socket, Duration::from_secs(2))
                    .await
                    .unwrap()
                    .0,
                "status"
            );

            // Live console output must only reach sockets with console permission.
            let live_line = format!("live line {index}");
            registry
                .append_console_message(server.id, "stdout", &live_line)
                .unwrap();

            if *allowed {
                let (event, args) = read_ws_event(&mut socket, Duration::from_secs(2))
                    .await
                    .expect("expected live console event");
                assert_eq!(event, "console output", "permissions={permissions:?}");
                assert_eq!(args[0], live_line);
            } else {
                let unexpected = read_ws_event(&mut socket, Duration::from_millis(150)).await;
                assert!(
                    unexpected.is_none(),
                    "unauthorized socket with {permissions:?} received live event: {unexpected:?}"
                );
            }

            // "send logs"
            send_client_event(&mut socket, "send logs", Vec::new()).await;
            let (logs_event, logs_args) = read_ws_event(&mut socket, Duration::from_secs(2))
                .await
                .expect("expected response to send logs");
            if *allowed {
                assert_eq!(logs_event, "console output", "permissions={permissions:?}");
                assert_eq!(logs_args[0], "backlog line");
                while let Some((event, _)) =
                    read_ws_event(&mut socket, Duration::from_millis(100)).await
                {
                    assert_ne!(event, "daemon error");
                }
            } else {
                assert_eq!(logs_event, "daemon error", "permissions={permissions:?}");
            }

            // "send stats"
            send_client_event(&mut socket, "send stats", Vec::new()).await;
            let (stats_event, _) = read_ws_event(&mut socket, Duration::from_secs(2))
                .await
                .expect("expected response to send stats");
            if *allowed {
                assert_eq!(stats_event, "stats", "permissions={permissions:?}");
            } else {
                assert_eq!(stats_event, "daemon error", "permissions={permissions:?}");
            }

            let _ = socket.close(None).await;
        }
    }

    #[tokio::test]
    async fn downgraded_reauth_stops_live_console_and_stats_streams() {
        let directory = tempfile::tempdir().unwrap();
        let registry = ServerRegistry::new(directory.path().join("registry.db"));
        registry.initialize().unwrap();
        let server = test_server_record();
        registry.upsert_server(&server).unwrap();

        let config = test_ws_config(server.node_id);
        let address = spawn_ws_router(&registry, &config).await;
        let url = format!(
            "ws://{address}/api/daemon/servers/{}/ws?uuid={}&panel_version=1.0.0-alpha2&protocol_version={}",
            server.id,
            config.daemon.uuid,
            crate::configuration::PROTOCOL_VERSION
        );
        let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();

        let admin_token = signed_ws_token(&config, server.id, &["*"]);
        send_client_event(&mut socket, "auth", vec![Value::String(admin_token)]).await;
        assert_eq!(
            read_ws_event(&mut socket, Duration::from_secs(2))
                .await
                .unwrap()
                .0,
            "auth success"
        );
        assert_eq!(
            read_ws_event(&mut socket, Duration::from_secs(2))
                .await
                .unwrap()
                .0,
            "status"
        );

        send_client_event(&mut socket, "send stats", Vec::new()).await;
        assert_eq!(
            read_ws_event(&mut socket, Duration::from_secs(2))
                .await
                .unwrap()
                .0,
            "stats"
        );

        // Re-authenticate with a power-only token on the same connection.
        let power_token = signed_ws_token(&config, server.id, &["control.start"]);
        send_client_event(&mut socket, "auth", vec![Value::String(power_token)]).await;
        // Drain any pre-downgrade "stats" tick that raced with the auth frame.
        loop {
            let (event, _) = read_ws_event(&mut socket, Duration::from_secs(2))
                .await
                .expect("expected auth success after re-auth");
            if event == "auth success" {
                break;
            }
            assert_eq!(event, "stats");
        }
        assert_eq!(
            read_ws_event(&mut socket, Duration::from_secs(2))
                .await
                .unwrap()
                .0,
            "status"
        );

        registry
            .append_console_message(server.id, "stdout", "after downgrade")
            .unwrap();
        let unexpected = read_ws_event(&mut socket, Duration::from_millis(150)).await;
        assert!(
            unexpected.is_none(),
            "downgraded socket received live event: {unexpected:?}"
        );

        send_client_event(&mut socket, "send logs", Vec::new()).await;
        assert_eq!(
            read_ws_event(&mut socket, Duration::from_secs(2))
                .await
                .unwrap()
                .0,
            "daemon error"
        );

        send_client_event(&mut socket, "send stats", Vec::new()).await;
        assert_eq!(
            read_ws_event(&mut socket, Duration::from_secs(2))
                .await
                .unwrap()
                .0,
            "daemon error"
        );

        let _ = socket.close(None).await;
    }
}
