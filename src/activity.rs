//! Server activity the daemon sees first-hand: console commands and power
//! actions sent over the websocket, and changes made over SFTP. Events are
//! queued in memory and sent to the panel in batches, which adds them to the
//! server's activity log.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::config::DaemonConfig;

/// Events kept while the panel can't be reached; the oldest are dropped first.
const MAX_QUEUED: usize = 5_000;
/// Events sent in one request.
const BATCH_SIZE: usize = 200;
const FLUSH_INTERVAL: Duration = Duration::from_secs(10);

/// Who performed an action, as far as the daemon knows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Actor {
    pub user_id: Option<u64>,
    pub ip: Option<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ActivityEvent {
    pub server_id: u64,
    pub user_id: Option<u64>,
    pub event: String,
    pub ip: Option<String>,
    pub metadata: Value,
    /// Unix seconds.
    pub timestamp: u64,
}

#[derive(Default)]
pub struct ActivityQueue {
    events: Mutex<VecDeque<ActivityEvent>>,
}

static QUEUE: LazyLock<ActivityQueue> = LazyLock::new(ActivityQueue::default);

/// Queues an event for the panel.
pub fn record(server_id: u64, actor: Actor, event: &str, metadata: Value) {
    QUEUE.push(ActivityEvent {
        server_id,
        user_id: actor.user_id,
        event: event.to_string(),
        ip: actor.ip.map(|ip| ip.to_canonical().to_string()),
        metadata,
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or_default(),
    });
}

/// What is queued for `server_id`, for tests elsewhere in the daemon.
#[cfg(test)]
pub fn queued_for(server_id: u64) -> Vec<ActivityEvent> {
    QUEUE
        .lock()
        .iter()
        .filter(|event| event.server_id == server_id)
        .cloned()
        .collect()
}

impl ActivityQueue {
    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<ActivityEvent>> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn push(&self, event: ActivityEvent) {
        let mut events = self.lock();
        if events.len() >= MAX_QUEUED {
            events.pop_front();
        }
        events.push_back(event);
    }

    fn take(&self, max: usize) -> Vec<ActivityEvent> {
        let mut events = self.lock();
        let count = events.len().min(max);
        events.drain(..count).collect()
    }

    /// Puts events that could not be sent back in front of newer ones.
    fn restore(&self, batch: Vec<ActivityEvent>) {
        let mut events = self.lock();
        for event in batch.into_iter().rev() {
            if events.len() >= MAX_QUEUED {
                break;
            }
            events.push_front(event);
        }
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Sends everything queued, a batch at a time. A batch the panel did not
    /// take stays queued for the next attempt.
    pub async fn flush(&self, config: &DaemonConfig) -> Result<usize> {
        let mut sent = 0;

        loop {
            let batch = self.take(BATCH_SIZE);
            if batch.is_empty() {
                return Ok(sent);
            }

            if let Err(error) = send_batch(config, &batch).await {
                self.restore(batch);
                return Err(error);
            }
            sent += batch.len();
        }
    }
}

async fn send_batch(config: &DaemonConfig, batch: &[ActivityEvent]) -> Result<()> {
    let secret = config
        .panel
        .daemon_secret
        .as_deref()
        .filter(|secret| !secret.is_empty())
        .context("the daemon is not enrolled yet")?;
    let panel_url = config.panel.url.trim_end_matches('/');

    let response = crate::http::client()
        .post(format!("{panel_url}/api/daemon/activity"))
        .bearer_auth(secret)
        .json(&serde_json::json!({
            "uuid": config.daemon.uuid,
            "version": env!("CARGO_PKG_VERSION"),
            "protocol_version": crate::configuration::PROTOCOL_VERSION,
            "events": batch,
        }))
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .context("the panel could not be reached")?;

    if !response.status().is_success() {
        bail!("the panel answered {}", response.status());
    }

    Ok(())
}

/// Sends queued activity to the panel every few seconds, and once more on
/// shutdown.
pub struct ActivityService {
    config_rx: watch::Receiver<DaemonConfig>,
    cancellation: CancellationToken,
}

impl ActivityService {
    pub fn new(config_rx: watch::Receiver<DaemonConfig>, cancellation: CancellationToken) -> Self {
        Self {
            config_rx,
            cancellation,
        }
    }

    pub async fn run(self) -> Result<()> {
        let mut interval = tokio::time::interval(FLUSH_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = self.cancellation.cancelled() => {
                    let config = self.config_rx.borrow().clone();
                    let _ = tokio::time::timeout(Duration::from_secs(5), QUEUE.flush(&config)).await;
                    return Ok(());
                }
                _ = interval.tick() => {
                    if QUEUE.len() == 0 {
                        continue;
                    }
                    let config = self.config_rx.borrow().clone();
                    if let Err(error) = QUEUE.flush(&config).await {
                        warn!(error = %format!("{error:#}"), queued = QUEUE.len(), "could not send server activity to the panel");
                    }
                }
            }
        }
    }
}

/// The address of the client behind `peer`. `X-Forwarded-For` is only
/// believed when `peer` is one of `trusted_proxies`; the address taken is the
/// last one in the chain that is not itself a trusted proxy.
pub fn client_ip(
    peer: Option<IpAddr>,
    headers: &http::HeaderMap,
    trusted_proxies: &[String],
) -> Option<IpAddr> {
    let peer = peer?.to_canonical();
    if !is_trusted(peer, trusted_proxies) {
        return Some(peer);
    }

    let forwarded: Vec<IpAddr> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|candidate| candidate.trim().parse::<IpAddr>())
        .collect::<std::result::Result<_, _>>()
        .unwrap_or_default();

    Some(
        forwarded
            .into_iter()
            .rev()
            .map(|ip| ip.to_canonical())
            .find(|ip| !is_trusted(*ip, trusted_proxies))
            .unwrap_or(peer),
    )
}

fn is_trusted(ip: IpAddr, trusted_proxies: &[String]) -> bool {
    trusted_proxies
        .iter()
        .any(|entry| cidr_contains(entry.trim(), ip))
}

/// Whether `ip` is `entry` (an address) or inside it (a CIDR).
fn cidr_contains(entry: &str, ip: IpAddr) -> bool {
    let (address, prefix) = match entry.split_once('/') {
        Some((address, prefix)) => match prefix.parse::<u8>() {
            Ok(prefix) => (address, Some(prefix)),
            Err(_) => return false,
        },
        None => (entry, None),
    };
    let Ok(network) = address.parse::<IpAddr>() else {
        return false;
    };

    match (network.to_canonical(), ip) {
        (IpAddr::V4(network), IpAddr::V4(ip)) => {
            let prefix = prefix.unwrap_or(32);
            prefix <= 32
                && mask_matches(u32::from(network).into(), u32::from(ip).into(), prefix, 32)
        }
        (IpAddr::V6(network), IpAddr::V6(ip)) => {
            let prefix = prefix.unwrap_or(128);
            prefix <= 128 && mask_matches(u128::from(network), u128::from(ip), prefix, 128)
        }
        _ => false,
    }
}

fn mask_matches(network: u128, ip: u128, prefix: u8, bits: u32) -> bool {
    if prefix == 0 {
        return true;
    }
    let shift = bits - u32::from(prefix);
    (network >> shift) == (ip >> shift)
}

/// Whether a browser at `origin` may open a console websocket: the panel's
/// own origin and those in `allowed_origins` may; `*` allows any. Requests
/// without an `Origin` header don't come from a browser page and are left to
/// token authentication.
pub fn origin_allowed(origin: Option<&str>, panel_url: &str, allowed_origins: &[String]) -> bool {
    let Some(origin) = origin else {
        return true;
    };
    let origin = origin.trim().trim_end_matches('/');
    let panel_origin = url::Url::parse(panel_url)
        .ok()
        .map(|url| url.origin().ascii_serialization());

    panel_origin.as_deref() == Some(origin)
        || allowed_origins.iter().any(|allowed| {
            let allowed = allowed.trim().trim_end_matches('/');
            allowed == "*" || allowed.eq_ignore_ascii_case(origin)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(server_id: u64) -> ActivityEvent {
        ActivityEvent {
            server_id,
            user_id: Some(7),
            event: "server:console.command".to_string(),
            ip: None,
            metadata: serde_json::json!({ "command": "say hi" }),
            timestamp: 1,
        }
    }

    #[test]
    fn the_queue_is_bounded_and_keeps_order_when_batches_come_back() {
        let queue = ActivityQueue::default();
        for id in 0..(MAX_QUEUED as u64 + 3) {
            queue.push(event(id));
        }
        assert_eq!(queue.len(), MAX_QUEUED);

        let batch = queue.take(2);
        assert_eq!(
            batch
                .iter()
                .map(|event| event.server_id)
                .collect::<Vec<_>>(),
            vec![3, 4]
        );
        queue.restore(batch);
        assert_eq!(queue.take(1)[0].server_id, 3);
    }

    #[tokio::test]
    async fn queued_events_are_posted_to_the_panel_and_kept_when_it_fails() {
        use axum::{Json, Router, routing::post};
        use std::sync::Arc;

        let received: Arc<Mutex<Vec<Value>>> = Arc::default();
        let status = Arc::new(Mutex::new(axum::http::StatusCode::INTERNAL_SERVER_ERROR));
        let app = Router::new().route(
            "/api/daemon/activity",
            post({
                let received = received.clone();
                let status = status.clone();
                move |headers: axum::http::HeaderMap, Json(body): Json<Value>| async move {
                    assert_eq!(headers["authorization"], "Bearer secret");
                    received.lock().unwrap().push(body);
                    *status.lock().unwrap()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move { axum::serve(listener, app).await });

        let mut config = crate::test_support::config(&format!("http://{address}"));
        config.panel.daemon_secret = Some("secret".to_string());

        let queue = ActivityQueue::default();
        for id in 0..(BATCH_SIZE as u64 + 1) {
            queue.push(event(id));
        }

        assert!(queue.flush(&config).await.is_err());
        assert_eq!(queue.len(), BATCH_SIZE + 1);

        *status.lock().unwrap() = axum::http::StatusCode::NO_CONTENT;
        assert_eq!(queue.flush(&config).await.expect("sent"), BATCH_SIZE + 1);
        assert_eq!(queue.len(), 0);

        let bodies = received.lock().unwrap().clone();
        assert_eq!(bodies.len(), 3);
        assert_eq!(
            bodies[1]["events"].as_array().expect("events").len(),
            BATCH_SIZE
        );
        assert_eq!(bodies[2]["events"][0]["server_id"], BATCH_SIZE as u64);
        assert_eq!(bodies[2]["events"][0]["metadata"]["command"], "say hi");
        assert_eq!(bodies[2]["uuid"], config.daemon.uuid);

        config.panel.daemon_secret = None;
        queue.push(event(1));
        assert!(queue.flush(&config).await.is_err());
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn forwarded_addresses_are_only_believed_from_trusted_proxies() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.9, 10.0.0.5".parse().unwrap());
        let peer: IpAddr = "10.0.0.2".parse().unwrap();

        assert_eq!(client_ip(Some(peer), &headers, &[]), Some(peer));
        assert_eq!(
            client_ip(Some(peer), &headers, &["10.0.0.0/8".to_string()]),
            Some("203.0.113.9".parse().unwrap())
        );
        assert_eq!(
            client_ip(Some(peer), &headers, &["10.0.0.2".to_string()]),
            Some("10.0.0.5".parse().unwrap())
        );
        headers.insert("x-forwarded-for", "nonsense".parse().unwrap());
        assert_eq!(
            client_ip(Some(peer), &headers, &["10.0.0.0/8".to_string()]),
            Some(peer)
        );
        assert_eq!(client_ip(None, &headers, &[]), None);

        let mapped: IpAddr = "::ffff:10.1.2.3".parse().unwrap();
        assert_eq!(
            client_ip(Some(mapped), &http::HeaderMap::new(), &[]),
            Some("10.1.2.3".parse().unwrap())
        );
    }

    #[test]
    fn cidrs_match_by_prefix() {
        let ip = |value: &str| value.parse::<IpAddr>().unwrap();
        assert!(cidr_contains("192.168.0.0/16", ip("192.168.4.1")));
        assert!(!cidr_contains("192.168.0.0/16", ip("192.169.0.1")));
        assert!(cidr_contains("0.0.0.0/0", ip("8.8.8.8")));
        assert!(cidr_contains("fd00::/8", ip("fd12::1")));
        assert!(!cidr_contains("fd00::/8", ip("fe80::1")));
        assert!(!cidr_contains("10.0.0.0/33", ip("10.0.0.1")));
        assert!(!cidr_contains("10.0.0.0/8", ip("fd00::1")));
        assert!(!cidr_contains("garbage", ip("10.0.0.1")));
    }

    #[test]
    fn websocket_origins_must_be_the_panel_or_allowed() {
        let panel = "https://panel.example.com/";
        assert!(origin_allowed(None, panel, &[]));
        assert!(origin_allowed(
            Some("https://panel.example.com"),
            panel,
            &[]
        ));
        assert!(!origin_allowed(
            Some("https://evil.example.com"),
            panel,
            &[]
        ));
        assert!(!origin_allowed(
            Some("http://panel.example.com"),
            panel,
            &[]
        ));
        assert!(origin_allowed(
            Some("http://localhost:5173"),
            panel,
            &["http://localhost:5173/".to_string()]
        ));
        assert!(origin_allowed(
            Some("https://evil.example.com"),
            panel,
            &["*".to_string()]
        ));
        assert!(origin_allowed(
            Some("http://127.0.0.1:8000"),
            "http://127.0.0.1:8000",
            &[]
        ));
    }
}
