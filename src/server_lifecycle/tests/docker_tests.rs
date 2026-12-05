//! Tests that need a real Docker daemon (and, for `depot_*`, the depot
//! images). They are `#[ignore]`d and run with `cargo test -- --ignored`;
//! this file is excluded from the coverage report because it cannot run
//! without Docker.

use super::*;

async fn docker(args: &[&str]) -> std::process::Output {
    tokio::process::Command::new("docker")
        .args(args)
        .output()
        .await
        .expect("docker must be installed for this test")
}

async fn wait_for_console(registry: &ServerRegistry, server_id: u64, needle: &str) -> bool {
    for _ in 0..100 {
        let found = registry
            .recent_console_messages(server_id, 1000)
            .unwrap()
            .iter()
            .any(|message| message.message.contains(needle));

        if found {
            return true;
        }

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    false
}

/// Needs a running docker daemon: `cargo test -- --ignored`.
#[tokio::test]
#[ignore = "requires docker"]
async fn adopting_a_running_container_keeps_it_alive_and_wires_the_console() {
    crate::test_support::use_real_docker();
    let server_id = 987_001;
    let name = super::runtime_container_name(server_id);
    let mut server = sample_server();
    server.id = server_id;
    server.status = "running".to_string();

    docker(&["rm", "-f", &name]).await;
    let started = docker(&[
        "run",
        "-d",
        "-i",
        "--name",
        &name,
        "alpine:3.20",
        "sh",
        "-c",
        "echo booted; while read l; do echo \"got:$l\"; done",
    ])
    .await;
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    let container_id = String::from_utf8_lossy(&started.stdout).trim().to_string();

    let directory = tempfile::tempdir().unwrap();
    let registry = ServerRegistry::new(directory.path().join("registry.db"));
    registry.initialize().unwrap();

    // Discovery uses one `docker ps` for the whole node.
    assert!(
        crate::docker::running_runtime_containers()
            .await
            .unwrap()
            .contains(&name)
    );
    assert!(super::runtime_container_is_running(&server).await.unwrap());
    assert!(!super::is_followed(server_id));

    let cancellation = CancellationToken::new();
    super::adopt_running_server(&registry, &server, &cancellation);

    assert!(
        wait_for_console(&registry, server_id, "booted").await,
        "history was not replayed"
    );
    assert!(super::is_followed(server_id));

    // Adopting twice must not create a second follower (duplicate lines).
    super::adopt_running_server(&registry, &server, &cancellation);

    // Console input reaches the container without it being recreated.
    crate::api::send_command_to_server(&registry, &server, "ping")
        .await
        .unwrap();
    assert!(wait_for_console(&registry, server_id, "got:ping").await);
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let pings = registry
        .recent_console_messages(server_id, 1000)
        .unwrap()
        .iter()
        .filter(|message| message.message == "got:ping")
        .count();
    assert_eq!(pings, 1, "console line was duplicated");

    // The container was not restarted by adoption.
    let inspect = docker(&["inspect", "-f", "{{.Id}}", &name]).await;
    assert_eq!(
        String::from_utf8_lossy(&inspect.stdout).trim(),
        container_id
    );

    // The follower releases its claim once the container is gone.
    docker(&["rm", "-f", &name]).await;
    let mut released = false;
    for _ in 0..100 {
        if !super::is_followed(server_id) {
            released = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(released, "follower did not stop after the container exited");
    assert!(!super::runtime_container_is_running(&server).await.unwrap());
}

/// End to end: a container that survived a daemon restart must be adopted
/// by the real reconciliation loop without being recreated.
#[tokio::test]
#[ignore = "requires docker"]
async fn daemon_restart_does_not_restart_running_servers() {
    crate::test_support::use_real_docker();
    use crate::config::{DaemonSection, LogFormat, LoggingSection, PanelSection, RuntimeSection};

    let server_id = 987_002;
    let name = super::runtime_container_name(server_id);
    let mut server = sample_server();
    server.id = server_id;
    server.node_id = 5;
    server.status = "running".to_string();

    docker(&["rm", "-f", &name]).await;
    let started = docker(&[
        "run",
        "-d",
        "-i",
        "--name",
        &name,
        "alpine:3.20",
        "sh",
        "-c",
        "echo survivor; while read l; do echo \"got:$l\"; done",
    ])
    .await;
    assert!(started.status.success());
    let container_id = String::from_utf8_lossy(&started.stdout).trim().to_string();

    let directory = tempfile::tempdir().unwrap();
    let registry = ServerRegistry::new(directory.path().join("registry.db"));
    registry.initialize().unwrap();
    registry.upsert_server(&server).unwrap();
    registry
        .set_server_runtime(server_id, "running", Some(&container_id), None)
        .unwrap();

    let config = DaemonConfig {
        daemon: DaemonSection {
            name: "skyportd".to_string(),
            uuid: "00000000-0000-0000-0000-000000000000".to_string(),
            tick_interval: Duration::from_secs(5),
            shutdown_timeout: Duration::from_secs(30),
            allow_private_webhooks: false,
            allow_private_downloads: false,
            allowed_origins: Vec::new(),
            trusted_proxies: Vec::new(),
        },
        panel: PanelSection {
            url: "http://127.0.0.1:1".to_string(),
            configuration_token: None,
            daemon_secret: None,
            daemon_callback_token: None,
            node_id: Some(5),
        },
        logging: LoggingSection {
            level: "info".to_string(),
            format: LogFormat::Pretty,
            file: String::new(),
            file_max_mib: 20,
            file_keep: 5,
        },
        runtime: RuntimeSection { worker_threads: 0 },
        node: None,
        docker: Default::default(),
    };
    let (_config_tx, config_rx) = watch::channel(config);
    let cancellation = CancellationToken::new();
    let service = ServerLifecycleService::new(config_rx, registry.clone(), cancellation.clone());
    let handle = tokio::spawn(service.run());

    assert!(wait_for_console(&registry, server_id, "survivor").await);
    // Let several reconciliation ticks pass.
    tokio::time::sleep(Duration::from_secs(8)).await;

    let inspect = docker(&["inspect", "-f", "{{.Id}} {{.State.Running}}", &name]).await;
    assert_eq!(
        String::from_utf8_lossy(&inspect.stdout).trim(),
        format!("{container_id} true"),
        "the running container was recreated or stopped"
    );
    assert_eq!(
        registry.get_server_status(server_id).unwrap().as_deref(),
        Some("running")
    );
    assert!(super::is_followed(server_id));

    let survivors = registry
        .recent_console_messages(server_id, 1000)
        .unwrap()
        .iter()
        .filter(|message| message.message == "survivor")
        .count();
    assert_eq!(survivors, 1, "logs were replayed more than once");

    cancellation.cancel();
    let _ = handle.await;
    docker(&["rm", "-f", &name]).await;
}

/// End to end: install-less servers go from `pending` to `running`
/// through the real boot path, and a crashed container is brought back.
#[tokio::test]
#[ignore = "requires docker"]
async fn pending_servers_boot_and_crashed_containers_are_restarted() {
    crate::test_support::use_real_docker();
    use crate::config::{DaemonSection, LogFormat, LoggingSection, PanelSection, RuntimeSection};
    use std::io::Write as _;

    // A local-only image: the pull fails and the local copy is used.
    let mut build = std::process::Command::new("docker")
        .args(["build", "-q", "-t", "skyport-test-boot:local", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    build.stdin.take().unwrap().write_all(
        b"FROM alpine:3.20\nCMD [\"sh\",\"-c\",\"echo ready-marker; while read l; do echo got:$l; done\"]\n",
    ).unwrap();
    assert!(build.wait().unwrap().success());

    let ids = [987_003_u64, 987_004_u64];
    let directory = tempfile::tempdir().unwrap();
    let registry = ServerRegistry::new(directory.path().join("registry.db"));
    registry.initialize().unwrap();

    for (index, id) in ids.iter().enumerate() {
        docker(&["rm", "-f", &super::runtime_container_name(*id)]).await;

        let mut server = sample_server();
        server.id = *id;
        server.node_id = 5;
        server.status = "pending".to_string();
        server.allocation.bind_ip = "127.0.0.1".to_string();
        server.allocation.port = 45_987 + index as u64;
        server.limits.memory_mib = 128;
        server.limits.disk_mib = 100;
        server.cargo.install_script = None;
        server.cargo.install_container = None;
        server.cargo.config_startup = "ready-marker".to_string();
        server.cargo.docker_images =
            BTreeMap::from([("test".to_string(), "skyport-test-boot:local".to_string())]);
        registry.upsert_server(&server).unwrap();
    }

    let config = DaemonConfig {
        daemon: DaemonSection {
            name: "skyportd".to_string(),
            uuid: "00000000-0000-0000-0000-000000000000".to_string(),
            tick_interval: Duration::from_secs(5),
            shutdown_timeout: Duration::from_secs(30),
            allow_private_webhooks: false,
            allow_private_downloads: false,
            allowed_origins: Vec::new(),
            trusted_proxies: Vec::new(),
        },
        panel: PanelSection {
            url: "http://127.0.0.1:1".to_string(),
            configuration_token: None,
            daemon_secret: None,
            daemon_callback_token: None,
            node_id: Some(5),
        },
        logging: LoggingSection {
            level: "info".to_string(),
            format: LogFormat::Pretty,
            file: String::new(),
            file_max_mib: 20,
            file_keep: 5,
        },
        runtime: RuntimeSection { worker_threads: 0 },
        node: None,
        docker: Default::default(),
    };
    let (_config_tx, config_rx) = watch::channel(config);
    let cancellation = CancellationToken::new();
    let service = ServerLifecycleService::new(config_rx, registry.clone(), cancellation.clone());
    let handle = tokio::spawn(service.run());

    async fn wait_running(registry: &ServerRegistry, id: u64) -> bool {
        for _ in 0..300 {
            if registry.get_server_status(id).unwrap().as_deref() == Some("running") {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        false
    }

    for id in ids {
        assert!(
            wait_running(&registry, id).await,
            "server {id} never became running"
        );
        assert!(wait_for_console(&registry, id, "ready-marker").await);
        assert!(wait_for_console(&registry, id, "using the local copy").await);
    }

    // Crash one container: the reconciler must boot it again.
    let victim = super::runtime_container_name(ids[0]);
    let before = docker(&["inspect", "-f", "{{.Id}}", &victim]).await;
    docker(&["kill", &victim]).await;

    let mut restarted = false;
    for _ in 0..150 {
        let after = docker(&["inspect", "-f", "{{.Id}} {{.State.Running}}", &victim]).await;
        let after = String::from_utf8_lossy(&after.stdout).trim().to_string();
        let before = String::from_utf8_lossy(&before.stdout).trim().to_string();

        if after.ends_with("true") && !after.starts_with(&before) {
            restarted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(restarted, "crashed container was not restarted");
    assert!(wait_running(&registry, ids[0]).await);

    cancellation.cancel();
    let _ = handle.await;
    for id in ids {
        docker(&["rm", "-f", &super::runtime_container_name(id)]).await;
        let _ = std::fs::remove_dir_all(crate::config::managed_server_volume_path(id).unwrap());
    }
}
