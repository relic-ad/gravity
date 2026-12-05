use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::select;
use tokio::sync::watch;
use tokio::time::{self, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::config::DaemonConfig;
use crate::config::NodeSection;
use crate::configuration::{self, PROTOCOL_VERSION};
use crate::docker::docker_command;
use crate::server_registry::ServerRegistry;

const SYSTEM_INFO_REFRESH_INTERVAL: Duration = Duration::from_secs(300);
const DOCKER_INFO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TELEMETRY_STRING_LEN: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SystemTelemetry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_version: Option<String>,
    pub arch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_threads: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub docker_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_driver: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_driver: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub containers_running: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub containers_stopped: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub containers_total: Option<u64>,
}

#[derive(Serialize)]
struct HeartbeatRequest<'a> {
    uuid: &'a str,
    version: &'static str,
    protocol_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    system: Option<&'a SystemTelemetry>,
}

#[derive(Debug, Deserialize)]
struct HeartbeatResponse {
    configuration: Option<NodeSection>,
    #[serde(default)]
    server_ids: Vec<u64>,
}

pub struct HeartbeatService {
    config: DaemonConfig,
    config_updates: watch::Sender<DaemonConfig>,
    server_registry: ServerRegistry,
    cancellation: CancellationToken,
    cached_system: Option<SystemTelemetry>,
    last_system_refresh: Option<Instant>,
    /// Servers missing from the panel's list at the previous heartbeat. A
    /// server is only removed once two heartbeats in a row leave it out, so a
    /// single odd answer from the panel cannot remove a live server.
    missing_from_panel: std::sync::Mutex<std::collections::HashSet<u64>>,
}

impl HeartbeatService {
    pub fn new(
        config: DaemonConfig,
        config_updates: watch::Sender<DaemonConfig>,
        server_registry: ServerRegistry,
        cancellation: CancellationToken,
    ) -> Self {
        Self {
            config,
            config_updates,
            server_registry,
            cancellation,
            cached_system: None,
            last_system_refresh: None,
            missing_from_panel: std::sync::Mutex::new(std::collections::HashSet::new()),
        }
    }

    pub async fn run(mut self) -> Result<()> {
        let mut interval = time::interval(self.config.daemon.tick_interval);
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let client = crate::http::client();

        info!(
            tick_interval_seconds = self.config.daemon.tick_interval.as_secs(),
            "heartbeat service started"
        );

        loop {
            select! {
                _ = self.cancellation.cancelled() => {
                    info!("heartbeat service stopping");
                    break;
                }
                _ = interval.tick() => {
                    debug!(uuid = %self.config.daemon.uuid, "heartbeat tick");

                    match self.send_heartbeat(&client).await {
                        Ok(response) => {
                            if let Some(configuration) = response.configuration {
                                if let Err(error) = self.apply_node_configuration(configuration) {
                                    warn!(error = %error, "failed to apply node configuration update");
                                }
                            }

                            if !response.server_ids.is_empty() {
                                self.reconcile_server_list(&response.server_ids, &client).await;
                            }
                        }
                        Err(error) => {
                            warn!(error = %error, "heartbeat request failed");
                        }
                    }
                }
            }
        }

        Ok(())
    }

    async fn refresh_system_telemetry_if_stale(&mut self) -> Option<&SystemTelemetry> {
        let is_stale = self
            .last_system_refresh
            .map(|t| t.elapsed() >= SYSTEM_INFO_REFRESH_INTERVAL)
            .unwrap_or(true);

        if is_stale {
            self.cached_system = Some(collect_system_telemetry().await);
            self.last_system_refresh = Some(Instant::now());
        }

        self.cached_system.as_ref()
    }

    async fn send_heartbeat(&mut self, client: &reqwest::Client) -> Result<HeartbeatResponse> {
        let daemon_secret = match self.config.panel.daemon_secret.as_deref() {
            Some(secret) if !secret.is_empty() => secret.to_string(),
            _ => {
                warn!("missing daemon secret, skipping heartbeat");

                return Ok(HeartbeatResponse {
                    configuration: None,
                    server_ids: vec![],
                });
            }
        };

        let system = self.refresh_system_telemetry_if_stale().await.cloned();
        let base_url = self.config.panel.url.trim_end_matches('/');

        let response = client
            .post(format!("{base_url}/api/daemon/heartbeat"))
            .bearer_auth(&daemon_secret)
            .json(&HeartbeatRequest {
                uuid: &self.config.daemon.uuid,
                version: env!("CARGO_PKG_VERSION"),
                protocol_version: PROTOCOL_VERSION,
                system: system.as_ref(),
            })
            .send()
            .await?
            .error_for_status()?;

        let payload = response
            .json::<HeartbeatResponse>()
            .await
            .context("failed to parse heartbeat response")?;

        Ok(payload)
    }

    async fn reconcile_server_list(&self, panel_server_ids: &[u64], client: &reqwest::Client) {
        let node_id = match self.config.panel.node_id {
            Some(id) => id,
            None => return,
        };

        let local_servers = match self.server_registry.list_servers_for_node(node_id) {
            Ok(servers) => servers,
            Err(_) => return,
        };

        // Remove servers that exist locally but not on the panel: stop their
        // containers too, or they would keep running (and holding their
        // ports) with nothing managing them. Their files are kept.
        let missing: std::collections::HashSet<u64> = local_servers
            .iter()
            .map(|server| server.id)
            .filter(|id| !panel_server_ids.contains(id) && !crate::api::has_active_transfer(*id))
            .collect();
        let orphans: Vec<u64> = {
            let mut previous = self
                .missing_from_panel
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let orphans = missing.intersection(&previous).copied().collect();
            *previous = missing;
            orphans
        };

        for server_id in orphans {
            info!(server_id, "removing orphaned server not found on panel");
            crate::server_lifecycle::cancel_server_work(
                server_id,
                crate::server_lifecycle::IN_FLIGHT_CANCEL_TIMEOUT,
            )
            .await;
            if let Err(error) = crate::api::remove_server_containers(server_id).await {
                warn!(server_id, error = %error, "failed to remove the containers of an orphaned server");
            }
            let _ = self.server_registry.delete_server(server_id);
            crate::firewall::cleanup_server_firewall(server_id).await;
            crate::firewall::forget_server_firewall_lock(server_id);
            crate::api::forget_resource_snapshot(server_id);
        }

        // Request sync for servers that exist on the panel but not locally.
        let local_ids: std::collections::HashSet<u64> =
            local_servers.iter().map(|s| s.id).collect();
        let daemon_secret = match self.config.panel.daemon_secret.as_deref() {
            Some(secret) if !secret.is_empty() => secret,
            _ => return,
        };
        let base_url = self.config.panel.url.trim_end_matches('/');

        for &server_id in panel_server_ids {
            if local_ids.contains(&server_id) {
                continue;
            }

            info!(
                server_id,
                "server exists on panel but not locally, fetching"
            );

            let url = format!("{base_url}/api/daemon/servers/{server_id}/sync");

            let protocol_version = PROTOCOL_VERSION.to_string();
            let result = client
                .get(&url)
                .bearer_auth(daemon_secret)
                .query(&[
                    ("uuid", self.config.daemon.uuid.as_str()),
                    ("version", env!("CARGO_PKG_VERSION")),
                    ("protocol_version", protocol_version.as_str()),
                ])
                .timeout(std::time::Duration::from_secs(10))
                .send()
                .await;

            match result {
                Ok(response) if response.status().is_success() => {
                    let stored = match response.json::<serde_json::Value>().await {
                        Ok(payload) => crate::api::adopt_server_from_panel(
                            &self.server_registry,
                            node_id,
                            payload,
                        ),
                        Err(error) => Err(error.into()),
                    };
                    match stored {
                        Ok(true) => info!(server_id, "fetched missing server from panel"),
                        Ok(false) => warn!(server_id, "panel sent a server of another node"),
                        Err(error) => {
                            warn!(server_id, error = %error, "failed to store server fetched from panel");
                        }
                    }
                }
                Ok(response) => {
                    warn!(server_id, status = %response.status(), "failed to fetch server from panel");
                }
                Err(error) => {
                    warn!(server_id, error = %error, "failed to reach panel for server sync");
                }
            }
        }
    }

    fn apply_node_configuration(&mut self, mut configuration: NodeSection) -> Result<()> {
        if let Some(current) = &self.config.node {
            configuration.tls_cert_path = current.tls_cert_path.clone();
            configuration.tls_key_path = current.tls_key_path.clone();
        }

        // The panel's `updated_at` changes on every heartbeat (it records when the node was last
        // seen), so it alone doesn't make a new configuration worth saving and logging.
        let unchanged = self.config.node.as_ref().is_some_and(|current| {
            *current
                == NodeSection {
                    updated_at: current.updated_at.clone(),
                    ..configuration.clone()
                }
        });
        if unchanged {
            return Ok(());
        }

        self.config.node = Some(configuration);
        configuration::ensure_node_runtime_configuration(&mut self.config)?;

        if let Some(node) = &self.config.node {
            self.config.persist_node_configuration(node)?;

            info!(
                name = %node.name,
                fqdn = %node.fqdn,
                daemon_port = node.daemon_port,
                sftp_port = node.sftp_port,
                use_ssl = node.use_ssl,
                "node configuration updated"
            );
        }

        let _ = self.config_updates.send(self.config.clone());

        Ok(())
    }
}

fn truncate_telemetry_str(value: &str) -> Option<String> {
    let cleaned: String = value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }

    Some(trimmed.chars().take(MAX_TELEMETRY_STRING_LEN).collect())
}

fn parse_os_release_pretty_name(contents: &str) -> Option<String> {
    for line in contents.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("PRETTY_NAME=") {
            let unquoted = rest.trim().trim_matches('"').trim_matches('\'');
            if let Some(val) = truncate_telemetry_str(unquoted) {
                return Some(val);
            }
        }
    }

    None
}

fn parse_meminfo_total_mb(contents: &str) -> Option<u64> {
    for line in contents.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("MemTotal:") {
            let kb_str = rest.split_whitespace().next()?;
            let kb = kb_str.parse::<u64>().ok()?;
            return Some(kb / 1024);
        }
    }

    None
}

fn merge_docker_info_json(telemetry: &mut SystemTelemetry, raw_json: &str) {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return;
    };

    telemetry.docker_version = value
        .get("ServerVersion")
        .and_then(|v| v.as_str())
        .and_then(truncate_telemetry_str);
    telemetry.cgroup_driver = value
        .get("CgroupDriver")
        .and_then(|v| v.as_str())
        .and_then(truncate_telemetry_str);
    telemetry.cgroup_version = value.get("CgroupVersion").and_then(|v| {
        v.as_str()
            .and_then(truncate_telemetry_str)
            .or_else(|| v.as_u64().map(|n| n.to_string()))
    });
    telemetry.storage_driver = value
        .get("Driver")
        .and_then(|v| v.as_str())
        .and_then(truncate_telemetry_str);
    telemetry.containers_running = value.get("ContainersRunning").and_then(|v| v.as_u64());
    telemetry.containers_stopped = value.get("ContainersStopped").and_then(|v| v.as_u64());
    telemetry.containers_total = value.get("Containers").and_then(|v| v.as_u64());
}

async fn collect_system_telemetry() -> SystemTelemetry {
    let os = tokio::fs::read_to_string("/etc/os-release")
        .await
        .ok()
        .and_then(|contents| parse_os_release_pretty_name(&contents))
        .or_else(|| truncate_telemetry_str(std::env::consts::OS));

    let kernel_version = tokio::fs::read_to_string("/proc/sys/kernel/osrelease")
        .await
        .ok()
        .and_then(|contents| truncate_telemetry_str(&contents));

    let memory_mb = tokio::fs::read_to_string("/proc/meminfo")
        .await
        .ok()
        .and_then(|contents| parse_meminfo_total_mb(&contents));

    let cpu_threads = std::thread::available_parallelism()
        .ok()
        .and_then(|n| u32::try_from(n.get()).ok());

    let mut telemetry = SystemTelemetry {
        os,
        kernel_version,
        arch: std::env::consts::ARCH.to_string(),
        cpu_threads,
        memory_mb,
        docker_version: None,
        cgroup_driver: None,
        cgroup_version: None,
        storage_driver: None,
        containers_running: None,
        containers_stopped: None,
        containers_total: None,
    };

    if let Ok(Ok(output)) = time::timeout(
        DOCKER_INFO_TIMEOUT,
        docker_command()
            .args(["info", "--format", "{{json .}}"])
            .output(),
    )
    .await
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            merge_docker_info_json(&mut telemetry, &stdout);
        }
    }

    telemetry
}

#[cfg(test)]
mod tests {
    use super::*;

    mod heartbeat_tests;
    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::routing::post;
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    #[test]
    fn parses_os_release_pretty_name() {
        let sample = "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\n";
        assert_eq!(
            parse_os_release_pretty_name(sample),
            Some("Ubuntu 24.04.1 LTS".to_string())
        );
        assert_eq!(parse_os_release_pretty_name("ID=alpine\n"), None);
    }

    #[test]
    fn parses_meminfo_total_mb() {
        let sample = "MemTotal:       32768000 kB\nMemFree:        1234567 kB\n";
        assert_eq!(parse_meminfo_total_mb(sample), Some(32000));
        assert_eq!(parse_meminfo_total_mb("MemFree: 100 kB\n"), None);
    }

    #[test]
    fn merges_docker_info_json_fields() {
        let mut telemetry = SystemTelemetry {
            os: Some("Debian GNU/Linux 12".to_string()),
            kernel_version: Some("6.1.0-25-amd64".to_string()),
            arch: "x86_64".to_string(),
            cpu_threads: Some(8),
            memory_mb: Some(16384),
            docker_version: None,
            cgroup_driver: None,
            cgroup_version: None,
            storage_driver: None,
            containers_running: None,
            containers_stopped: None,
            containers_total: None,
        };

        let docker_json = r#"{
            "ServerVersion": "27.1.1",
            "CgroupDriver": "systemd",
            "CgroupVersion": "2",
            "Driver": "overlay2",
            "ContainersRunning": 5,
            "ContainersStopped": 2,
            "Containers": 7
        }"#;

        merge_docker_info_json(&mut telemetry, docker_json);

        assert_eq!(telemetry.docker_version.as_deref(), Some("27.1.1"));
        assert_eq!(telemetry.cgroup_driver.as_deref(), Some("systemd"));
        assert_eq!(telemetry.cgroup_version.as_deref(), Some("2"));
        assert_eq!(telemetry.storage_driver.as_deref(), Some("overlay2"));
        assert_eq!(telemetry.containers_running, Some(5));
        assert_eq!(telemetry.containers_stopped, Some(2));
        assert_eq!(telemetry.containers_total, Some(7));
    }

    /// The authorization header and body of the last heartbeat the fake panel received.
    type CapturedHeartbeat = Arc<Mutex<Option<(String, serde_json::Value)>>>;

    #[tokio::test]
    async fn send_heartbeat_includes_system_telemetry_without_breaking_contract() {
        let captured: Arc<Mutex<Option<(String, serde_json::Value)>>> = Arc::new(Mutex::new(None));
        let captured_clone = Arc::clone(&captured);

        let app = Router::new()
            .route(
                "/api/daemon/heartbeat",
                post(
                    |State(state): State<CapturedHeartbeat>,
                     headers: HeaderMap,
                     Json(body): Json<serde_json::Value>| async move {
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        *state.lock().unwrap() = Some((auth, body));
                        Json(serde_json::json!({
                            "ok": true,
                            "server_ids": []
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

        let dir = tempdir().unwrap();
        let registry = ServerRegistry::new(dir.path().join("skyportd.sqlite"));
        let mut config = DaemonConfig::load().unwrap();
        config.panel.url = format!("http://{addr}");
        config.panel.daemon_secret = Some("secret-token".to_string());
        config.daemon.uuid = "11111111-1111-4111-8111-111111111111".to_string();

        let (tx, _rx) = watch::channel(config.clone());
        let mut service = HeartbeatService::new(config, tx, registry, CancellationToken::new());
        service.cached_system = Some(SystemTelemetry {
            os: Some("Ubuntu 24.04 LTS".to_string()),
            kernel_version: Some("6.8.0-31-generic".to_string()),
            arch: "x86_64".to_string(),
            cpu_threads: Some(16),
            memory_mb: Some(65536),
            docker_version: Some("27.0.0".to_string()),
            cgroup_driver: Some("systemd".to_string()),
            cgroup_version: Some("2".to_string()),
            storage_driver: Some("overlay2".to_string()),
            containers_running: Some(3),
            containers_stopped: Some(1),
            containers_total: Some(4),
        });
        service.last_system_refresh = Some(Instant::now());

        let client = crate::http::client();
        service.send_heartbeat(&client).await.unwrap();

        let (auth, body) = captured.lock().unwrap().clone().unwrap();
        assert_eq!(auth, "Bearer secret-token");
        assert_eq!(body["uuid"], "11111111-1111-4111-8111-111111111111");
        assert_eq!(body["protocol_version"], PROTOCOL_VERSION);
        assert_eq!(body["system"]["os"], "Ubuntu 24.04 LTS");
        assert_eq!(body["system"]["cpu_threads"], 16);
        assert_eq!(body["system"]["memory_mb"], 65536);
        assert_eq!(body["system"]["docker_version"], "27.0.0");
        assert_eq!(body["system"]["containers_running"], 3);
    }
}
