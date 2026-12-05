//! The heartbeat loop against a fake panel: telemetry, node configuration
//! updates and reconciling the server list.

use serde_json::{Value, json};

use super::*;
use crate::test_support::{
    self as support, DAEMON_SECRET, DAEMON_UUID, NODE_ID, Panel, fake_docker, global_docker_lock,
    local_config_lock,
};

const HEARTBEAT: &str = "/api/daemon/heartbeat";

struct Running {
    cancellation: CancellationToken,
    handle: tokio::task::JoinHandle<Result<()>>,
    updates: watch::Receiver<DaemonConfig>,
}

impl Running {
    async fn stop(self) -> watch::Receiver<DaemonConfig> {
        self.cancellation.cancel();
        tokio::time::timeout(Duration::from_secs(5), self.handle)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        self.updates
    }
}

fn start(config: DaemonConfig, registry: &ServerRegistry) -> Running {
    let (updates_tx, updates) = watch::channel(config.clone());
    let cancellation = CancellationToken::new();
    let mut service =
        HeartbeatService::new(config, updates_tx, registry.clone(), cancellation.clone());
    // Telemetry is collected (with `docker info`) only by the tests that
    // look at it.
    service.last_system_refresh = Some(Instant::now());
    service.cached_system = Some(SystemTelemetry {
        os: Some("TestOS".to_string()),
        kernel_version: None,
        arch: "test".to_string(),
        cpu_threads: None,
        memory_mb: None,
        docker_version: None,
        cgroup_driver: None,
        cgroup_version: None,
        storage_driver: None,
        containers_running: None,
        containers_stopped: None,
        containers_total: None,
    });
    let handle = tokio::spawn(service.run());
    Running {
        cancellation,
        handle,
        updates,
    }
}

fn fast_config(panel: &Panel) -> DaemonConfig {
    let mut config = support::config(&panel.url);
    config.daemon.tick_interval = Duration::from_millis(50);
    config
}

fn node(name: &str) -> Value {
    json!({
        "name": name,
        "fqdn": "node.skyport.test",
        "daemon_port": 2800,
        "sftp_port": 2022,
        "use_ssl": false,
        "location_name": "Home",
        "location_country": "GB",
        "updated_at": "2026-01-01T00:00:00Z",
    })
}

#[tokio::test]
async fn heartbeats_carry_the_daemon_identity_and_cached_telemetry() {
    let panel = Panel::spawn().await;
    panel.respond(HEARTBEAT, 200, json!({"server_ids": []}));
    let (_dir, registry) = support::registry();

    let running = start(fast_config(&panel), &registry);
    let requests = panel.wait_for(HEARTBEAT, 2).await;
    running.stop().await;

    for request in &requests[..2] {
        assert_eq!(request.method, "POST");
        assert_eq!(
            request.authorization.as_deref(),
            Some(format!("Bearer {DAEMON_SECRET}").as_str())
        );
        assert_eq!(request.body["uuid"], DAEMON_UUID);
        assert_eq!(request.body["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(request.body["protocol_version"], PROTOCOL_VERSION);
        assert_eq!(
            request.body["system"],
            json!({"os": "TestOS", "arch": "test"})
        );
    }
}

#[tokio::test]
async fn telemetry_is_collected_from_the_host_and_docker() {
    let _docker = global_docker_lock().await;
    let docker = fake_docker("global");
    docker.on(
        "info",
        r#"echo '{"ServerVersion":"27.0.1","CgroupDriver":"systemd","CgroupVersion":2,"Driver":"overlay2","ContainersRunning":1,"ContainersStopped":2,"Containers":3}'"#,
    );
    let panel = Panel::spawn().await;
    let (_dir, registry) = support::registry();
    let (updates_tx, _updates) = watch::channel(support::config(&panel.url));
    let mut service = HeartbeatService::new(
        support::config(&panel.url),
        updates_tx,
        registry,
        CancellationToken::new(),
    );

    let telemetry = service
        .refresh_system_telemetry_if_stale()
        .await
        .cloned()
        .unwrap();
    // Fresh telemetry is reused rather than collected again.
    service.refresh_system_telemetry_if_stale().await;

    assert_eq!(
        docker.calls_starting("info"),
        vec!["info --format {{json .}}"]
    );
    assert_eq!(telemetry.arch, std::env::consts::ARCH);
    assert!(telemetry.os.is_some());
    assert!(telemetry.cpu_threads.unwrap() >= 1);
    assert_eq!(telemetry.docker_version.as_deref(), Some("27.0.1"));
    assert_eq!(telemetry.cgroup_driver.as_deref(), Some("systemd"));
    assert_eq!(telemetry.cgroup_version.as_deref(), Some("2"));
    assert_eq!(telemetry.storage_driver.as_deref(), Some("overlay2"));
    assert_eq!(telemetry.containers_running, Some(1));
    assert_eq!(telemetry.containers_stopped, Some(2));
    assert_eq!(telemetry.containers_total, Some(3));

    // Stale telemetry is collected again; a failing `docker info` leaves the
    // docker fields empty.
    docker.off("info");
    service.last_system_refresh = Some(Instant::now() - SYSTEM_INFO_REFRESH_INTERVAL);
    let telemetry = service
        .refresh_system_telemetry_if_stale()
        .await
        .cloned()
        .unwrap();
    assert_eq!(docker.calls_starting("info").len(), 2);
    assert_eq!(telemetry.docker_version, None);
    assert_eq!(telemetry.containers_total, None);
}

#[tokio::test]
async fn node_configuration_updates_are_applied_once() {
    let _lock = local_config_lock().await;
    let panel = Panel::spawn().await;
    panel.respond(
        HEARTBEAT,
        200,
        json!({"configuration": node("Renamed node"), "server_ids": []}),
    );
    let (_dir, registry) = support::registry();
    let mut config = fast_config(&panel);
    let mut current: NodeSection = serde_json::from_value(node("Old node")).unwrap();
    current.tls_cert_path = Some("/certs/cert.pem".to_string());
    current.tls_key_path = Some("/certs/key.pem".to_string());
    config.node = Some(current);

    let running = start(config, &registry);
    let mut updates = running.updates.clone();
    tokio::time::timeout(Duration::from_secs(5), updates.changed())
        .await
        .unwrap()
        .unwrap();
    let updated = updates.borrow_and_update().clone();
    let seen = panel.requests_to(HEARTBEAT).len();
    panel.wait_for(HEARTBEAT, seen + 2).await;
    // Later heartbeats with the same configuration change nothing.
    assert!(!updates.has_changed().unwrap());
    running.stop().await;

    let node = updated.node.unwrap();
    assert_eq!(node.name, "Renamed node");
    // The local TLS paths are kept.
    assert_eq!(node.tls_cert_path.as_deref(), Some("/certs/cert.pem"));
    assert_eq!(node.tls_key_path.as_deref(), Some("/certs/key.pem"));
    let persisted = std::fs::read_to_string(support::root().join("config/local.toml")).unwrap();
    assert!(persisted.contains("Renamed node"), "{persisted}");
}

#[tokio::test]
async fn a_newer_updated_at_alone_is_not_a_configuration_change() {
    let _lock = local_config_lock().await;
    let panel = Panel::spawn().await;
    // The panel bumps the node's `updated_at` on every heartbeat it records.
    let mut seen_again = node("Same node");
    seen_again["updated_at"] = json!("2026-06-01T12:00:00Z");
    panel.respond(
        HEARTBEAT,
        200,
        json!({"configuration": seen_again, "server_ids": []}),
    );
    let (_dir, registry) = support::registry();
    let mut config = fast_config(&panel);
    config.node = Some(serde_json::from_value(node("Same node")).unwrap());

    let running = start(config, &registry);
    panel.wait_for(HEARTBEAT, 3).await;
    assert!(!running.updates.has_changed().unwrap());
    let updates = running.stop().await;
    assert_eq!(
        updates.borrow().node.as_ref().unwrap().updated_at,
        "2026-01-01T00:00:00Z"
    );
}

#[tokio::test]
async fn node_configuration_that_cannot_be_applied_is_skipped() {
    let _lock = local_config_lock().await;
    let panel = Panel::spawn().await;
    let mut ssl_node = node("TLS node");
    ssl_node["use_ssl"] = json!(true);
    ssl_node["fqdn"] = json!("tls.skyport.test");
    panel.respond(HEARTBEAT, 200, json!({"configuration": ssl_node}));
    let (_dir, registry) = support::registry();

    let running = start(fast_config(&panel), &registry);
    panel.wait_for(HEARTBEAT, 2).await;
    // TLS is required but no certificate exists and no terminal is attached.
    assert!(!running.updates.has_changed().unwrap());
    let updates = running.stop().await;
    assert!(updates.borrow().node.is_none());
}

#[tokio::test]
async fn the_server_list_is_reconciled_with_the_panel() {
    let panel = Panel::spawn().await;
    panel.respond(
        HEARTBEAT,
        200,
        json!({"server_ids": [600_002, 600_003, 600_004]}),
    );
    panel.respond(
        "/api/daemon/servers/600004/sync",
        500,
        json!({"message": "nope"}),
    );
    panel.respond(
        "/api/daemon/servers/600003/sync",
        200,
        json!({"server": support::server_payload(600_003, NODE_ID)}),
    );
    let (_dir, registry) = support::registry();
    registry.upsert_server(&support::server(600_001)).unwrap();
    registry.upsert_server(&support::server(600_002)).unwrap();
    let mut elsewhere = support::server(600_005);
    elsewhere.node_id = NODE_ID + 1;
    registry.upsert_server(&elsewhere).unwrap();
    let docker = fake_docker(600_001);
    docker.on("rm", "exit 0");

    let running = start(fast_config(&panel), &registry);
    let syncs = panel.wait_for("/api/daemon/servers/600003/sync", 1).await;
    panel.wait_for("/api/daemon/servers/600004/sync", 1).await;
    panel.wait_for(HEARTBEAT, 3).await;
    running.stop().await;

    // The orphan is removed with its container, the server the panel still
    // has is kept, the missing one is fetched and stored, and a server of
    // another node is not this node's business.
    assert!(registry.get_server(600_001).unwrap().is_none());
    assert!(
        docker
            .calls()
            .contains(&"rm -f skyport-server-600001".to_string()),
        "{:?}",
        docker.calls()
    );
    let fetched = registry.get_server(600_003).unwrap().unwrap();
    assert_eq!(fetched.name, "Synced");
    assert_eq!(fetched.status, "offline");
    assert!(registry.get_server(600_004).unwrap().is_none());
    assert!(registry.get_server(600_002).unwrap().is_some());
    assert!(registry.get_server(600_005).unwrap().is_some());
    assert!(
        panel
            .requests_to("/api/daemon/servers/600002/sync")
            .is_empty()
    );
    assert_eq!(syncs[0].method, "GET");
    assert_eq!(
        syncs[0].authorization.as_deref(),
        Some(format!("Bearer {DAEMON_SECRET}").as_str())
    );
}

#[tokio::test]
async fn unenrolled_daemons_do_not_reconcile() {
    let panel = Panel::spawn().await;
    panel.respond(HEARTBEAT, 200, json!({"server_ids": [600_011]}));
    let (_dir, registry) = support::registry();
    registry.upsert_server(&support::server(600_010)).unwrap();
    let mut config = fast_config(&panel);
    config.panel.node_id = None;

    let running = start(config, &registry);
    panel.wait_for(HEARTBEAT, 2).await;
    running.stop().await;

    assert!(registry.get_server(600_010).unwrap().is_some());
    assert!(
        panel
            .requests_to("/api/daemon/servers/600011/sync")
            .is_empty()
    );
}

#[tokio::test]
async fn heartbeats_need_a_daemon_secret() {
    let panel = Panel::spawn().await;
    let (_dir, registry) = support::registry();
    for secret in [None, Some(String::new())] {
        let mut config = fast_config(&panel);
        config.panel.daemon_secret = secret;

        let running = start(config, &registry);
        tokio::time::sleep(Duration::from_millis(200)).await;
        running.stop().await;
    }

    assert!(panel.requests().is_empty());
}

#[tokio::test]
async fn failed_heartbeats_are_retried_on_the_next_tick() {
    for response in [
        (500, json!({"message": "down"})),
        (200, json!({"server_ids": "not a list"})),
    ] {
        let panel = Panel::spawn().await;
        panel.respond(HEARTBEAT, response.0, response.1);
        let (_dir, registry) = support::registry();
        registry.upsert_server(&support::server(600_020)).unwrap();

        let running = start(fast_config(&panel), &registry);
        panel.wait_for(HEARTBEAT, 3).await;
        running.stop().await;

        assert!(registry.get_server(600_020).unwrap().is_some());
    }
}

#[tokio::test]
async fn unreachable_panels_do_not_stop_the_loop() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let (_dir, registry) = support::registry();
    let mut config = support::config(&format!("http://{address}"));
    config.daemon.tick_interval = Duration::from_millis(20);

    let running = start(config, &registry);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!running.handle.is_finished());
    running.stop().await;
}

#[tokio::test]
async fn sync_requests_that_cannot_reach_the_panel_are_skipped() {
    let (_dir, registry) = support::registry();
    let address = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let config = support::config(&format!("http://{address}"));
    let (updates_tx, _updates) = watch::channel(config.clone());
    let service = HeartbeatService::new(
        config,
        updates_tx,
        registry.clone(),
        CancellationToken::new(),
    );

    tokio::time::timeout(
        Duration::from_secs(15),
        service.reconcile_server_list(&[600_030], &crate::http::client()),
    )
    .await
    .unwrap();

    assert!(registry.list_servers_for_node(NODE_ID).unwrap().is_empty());
}

#[tokio::test]
async fn reconciling_without_a_secret_only_removes_orphans() {
    let panel = Panel::spawn().await;
    let (_dir, registry) = support::registry();
    registry.upsert_server(&support::server(600_040)).unwrap();
    let mut config = support::config(&panel.url);
    config.panel.daemon_secret = None;
    let (updates_tx, _updates) = watch::channel(config.clone());
    let service = HeartbeatService::new(
        config,
        updates_tx,
        registry.clone(),
        CancellationToken::new(),
    );

    // One heartbeat without the server is not enough to remove it.
    service
        .reconcile_server_list(&[600_041], &crate::http::client())
        .await;
    assert!(registry.get_server(600_040).unwrap().is_some());

    service
        .reconcile_server_list(&[600_041], &crate::http::client())
        .await;
    assert!(registry.get_server(600_040).unwrap().is_none());
    assert!(panel.requests().is_empty());
}

#[tokio::test]
async fn a_server_back_on_the_panel_list_is_not_removed() {
    let (_dir, registry) = support::registry();
    registry.upsert_server(&support::server(600_050)).unwrap();
    let mut config = support::config("http://127.0.0.1:9");
    config.panel.daemon_secret = None;
    let (updates_tx, _updates) = watch::channel(config.clone());
    let service = HeartbeatService::new(
        config,
        updates_tx,
        registry.clone(),
        CancellationToken::new(),
    );
    let client = crate::http::client();

    service.reconcile_server_list(&[], &client).await;
    service.reconcile_server_list(&[600_050], &client).await;
    service.reconcile_server_list(&[], &client).await;

    assert!(registry.get_server(600_050).unwrap().is_some());
}
