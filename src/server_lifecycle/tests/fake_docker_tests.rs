//! Lifecycle orchestration against the fake docker CLI
//! (`test_support::fake_docker`): the exact docker commands issued, the
//! status transitions, console output and panel notifications.

use super::*;
use crate::test_support::{
    self as support, FakeDocker, Panel, console_contains, eventually, fake_docker, fresh_volume,
};

/// `logs -f` (startup) prints `lines`; `inspect` reports running until
/// `$dir/stopped` exists; `inspect -f {{.Id}}` prints an id.
fn healthy_runtime(id: u64, startup_lines: &str) -> FakeDocker {
    let docker = fake_docker(id);
    docker
        .on("pull", "echo pulled")
        .on("rm", "exit 0")
        .on(
            "run",
            r#"case "$*" in *--rm*) echo installing; echo 'apt warning' >&2; exit 0;; esac; echo container-abc"#,
        )
        .on(
            "inspect",
            r#"case "$*" in *.Id*) echo container-abc;; *) if [ -f "$dir/stopped" ]; then echo false; else echo true; fi;; esac"#,
        )
        .on(
            "logs",
            &format!(
                r#"case "$2" in -f) printf '{startup_lines}';; *) echo 'after start'; echo 'warn after start' >&2;; esac"#
            ),
        );
    docker
}

fn with_startup_marker(mut server: ManagedServerRecord) -> ManagedServerRecord {
    server.cargo.config_startup = r#"{"done": "Done ("}"#.to_string();
    server
}

struct Fixture {
    panel: Panel,
    config: DaemonConfig,
    registry: ServerRegistry,
    _directory: tempfile::TempDir,
}

async fn fixture() -> Fixture {
    let panel = Panel::spawn().await;
    let config = support::config(&panel.url);
    let (directory, registry) = support::registry();
    Fixture {
        panel,
        config,
        registry,
        _directory: directory,
    }
}

impl Fixture {
    fn add(&self, server: &ManagedServerRecord) -> PathBuf {
        self.registry.upsert_server(server).unwrap();
        fresh_volume(server.id)
    }

    fn status(&self, id: u64) -> String {
        self.registry
            .get_server_status(id)
            .unwrap()
            .unwrap_or_default()
    }

    fn reported_statuses(&self, id: u64) -> Vec<String> {
        self.panel
            .requests_to(&format!("/api/daemon/servers/{id}/runtime"))
            .into_iter()
            .map(|request| {
                request.body["status"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string()
            })
            .collect()
    }
}

#[tokio::test]
async fn a_server_without_an_install_script_boots_until_the_startup_marker() {
    let f = fixture().await;
    let mut server = with_startup_marker(support::server(200_001));
    server.status = "pending".to_string();
    server.cargo.features = vec!["eula".to_string()];
    server.cargo.config_files = r#"{"server.properties": {"parser": "properties", "find": {"server-port": "{{server.build.default.port}}"}}, "x.cfg": {"parser": "toml"}, "config.yml": {"parser": "yaml", "find": {"listeners[0].host": "0.0.0.0:{{server.build.default.port}}"}}}"#.to_string();
    server.interconnects = vec![crate::server_registry::ManagedServerInterconnect {
        id: 7,
        name: "lan".to_string(),
    }];
    let volume = f.add(&server);
    std::fs::write(
        volume.join("config.yml"),
        "listeners:\n- host: 0.0.0.0:25577\n",
    )
    .unwrap();
    let docker = healthy_runtime(server.id, "Loading\\nDone (3.2s)!\\n");
    docker.on("network-connect", "exit 0");

    reconcile_one(
        f.registry.clone(),
        server.id,
        f.config.clone(),
        CancellationToken::new(),
    )
    .await;

    assert_eq!(f.status(server.id), "running");
    let record = f.registry.get_server(server.id).unwrap().unwrap();
    assert_eq!(record.container_id.as_deref(), Some("container-abc"));
    assert_eq!(
        std::fs::read_to_string(volume.join("eula.txt")).unwrap(),
        "eula=true\n"
    );
    assert_eq!(
        std::fs::read_to_string(volume.join("server.properties")).unwrap(),
        format!("server-port={}\n", server.allocation.port)
    );
    assert_eq!(
        std::fs::read_to_string(volume.join("config.yml")).unwrap(),
        format!("listeners:\n- host: 0.0.0.0:{}\n", server.allocation.port)
    );
    for line in [
        "No install container configured. Skipping installation.",
        "Pulling runtime image skyport-image-200001...",
        "pulled",
        "Skipping unsupported config parser 'toml' for x.cfg.",
        "All systems ready! Starting server...",
        "Connected to private network 'lan' (reachable as 'server-200001')",
        "Loading",
        "Startup matcher detected. Marking server running.",
    ] {
        assert!(
            console_contains(&f.registry, server.id, line),
            "missing {line:?}: {:?}",
            support::console(&f.registry, server.id)
        );
    }
    assert_eq!(
        f.reported_statuses(server.id),
        vec!["installing", "offline", "starting", "running"]
    );
    let run = docker.calls_starting("run -d").pop().unwrap();
    assert!(run.contains("--name skyport-server-200001"), "{run}");
    assert!(run.ends_with("skyport-image-200001"), "{run}");
    assert!(
        docker
            .calls()
            .contains(&"rm -f skyport-server-200001".to_string())
    );

    // The log follower attaches after startup.
    assert!(
        eventually(Duration::from_secs(5), || console_contains(
            &f.registry,
            server.id,
            "after start"
        ))
        .await
    );
    assert!(
        eventually(Duration::from_secs(5), || console_contains(
            &f.registry,
            server.id,
            "warn after start"
        ))
        .await
    );
    std::fs::write(docker.dir.join("stopped"), "").unwrap();
    assert!(eventually(Duration::from_secs(5), || !is_followed(server.id)).await);
}

#[tokio::test]
async fn install_output_is_logged_and_failures_mark_the_install_failed() {
    let f = fixture().await;
    let mut server = with_startup_marker(support::server(200_011));
    server.status = "pending".to_string();
    server.cargo.install_script = Some("echo hi\r\napt-get install -y curl\r\n".to_string());
    server.cargo.install_container = Some("debian:bookworm".to_string());
    server.cargo.install_entrypoint = Some("bash".to_string());
    server.cargo.requires_privileged = true;
    server.cargo.variables = vec![crate::server_registry::ManagedServerVariable {
        name: "Version".to_string(),
        description: String::new(),
        env_variable: "VERSION".to_string(),
        default_value: "1.21".to_string(),
        user_viewable: true,
        user_editable: true,
        rules: String::new(),
        field_type: "text".to_string(),
    }];
    let volume = f.add(&server);
    let docker = healthy_runtime(server.id, "Done (1s)\\n");
    docker.on(
        "run",
        r#"case "$*" in *--rm*) echo installing; echo 'apt warning' >&2; exit 3;; esac; echo container-abc"#,
    );

    // Privileged installs need the operator's consent.
    reconcile_one(
        f.registry.clone(),
        server.id,
        f.config.clone(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(f.status(server.id), "install_failed");
    assert!(console_contains(&f.registry, server.id, "privileged"));
    assert!(docker.calls_starting("run").is_empty());

    let mut config = f.config.clone();
    config.docker.allow_privileged_installs = true;
    f.registry
        .set_server_runtime(server.id, "pending", None, None)
        .unwrap();
    reconcile_one(
        f.registry.clone(),
        server.id,
        config.clone(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(f.status(server.id), "install_failed");
    let record = f.registry.get_server(server.id).unwrap().unwrap();
    assert_eq!(
        record.last_error.as_deref(),
        Some("Installation failed with exit code 3.")
    );
    let log = std::fs::read_to_string(volume.join("install.log")).unwrap();
    assert!(
        log.contains("[system] Running install container debian:bookworm..."),
        "{log}"
    );
    assert!(log.contains("[install] installing"), "{log}");
    assert!(log.contains("[install] apt warning"), "{log}");
    assert!(
        log.contains("[system] Installation failed with exit code 3."),
        "{log}"
    );
    let install = docker.calls_starting("run --rm").pop().unwrap();
    for part in [
        "--name skyport-install-200011",
        "--privileged",
        "--entrypoint bash",
        "-e VERSION=1.21",
        "debian:bookworm -c echo hi",
    ] {
        assert!(install.contains(part), "{part} missing from {install}");
    }
    assert!(!install.contains('\r'));

    // A successful install boots the server.
    docker.on(
        "run",
        r#"case "$*" in *--rm*) echo installed; exit 0;; esac; echo container-abc"#,
    );
    f.registry
        .set_server_runtime(server.id, "installing", None, None)
        .unwrap();
    reconcile_one(
        f.registry.clone(),
        server.id,
        config.clone(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(f.status(server.id), "running");
    let log = std::fs::read_to_string(volume.join("install.log")).unwrap();
    assert!(
        log.starts_with("[system] Preparing volume directory..."),
        "the log is reset: {log}"
    );
    assert!(
        log.contains("Installation completed successfully."),
        "{log}"
    );

    // A failing first boot leaves the installed server offline.
    docker.on("pull", "exit 1").on("image-inspect", "exit 1");
    f.registry
        .set_server_runtime(server.id, "installing", None, None)
        .unwrap();
    reconcile_one(
        f.registry.clone(),
        server.id,
        config,
        CancellationToken::new(),
    )
    .await;
    assert!(console_contains(
        &f.registry,
        server.id,
        "Initial startup failed after installation"
    ));
    assert_eq!(f.status(server.id), "offline");
}

#[tokio::test]
async fn image_pull_failures_fall_back_to_a_local_copy() {
    let f = fixture().await;
    let mut server = with_startup_marker(support::server(200_021));
    server.status = "starting".to_string();
    server.cargo.docker_images =
        BTreeMap::from([("Default".to_string(), "skyport-image-200021".to_string())]);
    f.add(&server);
    let docker = healthy_runtime(server.id, "Done (1s)\\n");
    docker.on("pull", "echo 'registry down' >&2; exit 1");

    // No local copy either: the boot fails and the server goes offline.
    docker.on("inspect", "echo 'Error: No such object' >&2; exit 1");
    reconcile_one(
        f.registry.clone(),
        server.id,
        f.config.clone(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(f.status(server.id), "offline");
    assert!(console_contains(
        &f.registry,
        server.id,
        "Reconciliation failed: failed to pull runtime image"
    ));

    // With a local copy the boot continues.
    let docker = healthy_runtime(server.id, "Done (1s)\\n");
    docker
        .on("pull", "exit 1")
        .on("image-inspect", "echo sha256:abc");
    // Not running yet when the reconciler looks, running once started.
    docker.on(
        "inspect",
        r#"case "$*" in *.Id*) echo container-abc;; *) if [ -f "$dir/started" ]; then echo true; else echo false; fi;; esac"#,
    );
    docker.on("run", r#"touch "$dir/started"; echo container-abc"#);
    f.registry
        .set_server_runtime(server.id, "starting", None, None)
        .unwrap();
    reconcile_one(
        f.registry.clone(),
        server.id,
        f.config.clone(),
        CancellationToken::new(),
    )
    .await;
    assert!(console_contains(
        &f.registry,
        server.id,
        "Could not pull the runtime image, using the local copy."
    ));
    assert_eq!(f.status(server.id), "running");
    std::fs::remove_file(docker.dir.join("started")).unwrap();
}

#[tokio::test]
async fn run_failures_are_reported_and_port_conflicts_are_retried() {
    // The stale container is removed by id, which the fake docker files under `global`.
    let _global = support::global_docker_lock().await;
    let f = fixture().await;
    let mut server = with_startup_marker(support::server(200_031));
    server.status = "starting".to_string();
    f.add(&server);
    let docker = healthy_runtime(server.id, "Done (1s)\\n");
    docker.on("inspect", "echo false");
    docker.on("run", "echo 'invalid reference format' >&2; exit 125");

    reconcile_one(
        f.registry.clone(),
        server.id,
        f.config.clone(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(f.status(server.id), "offline");
    let record = f.registry.get_server(server.id).unwrap().unwrap();
    assert_eq!(
        record.last_error.as_deref(),
        Some("Failed to start runtime container: invalid reference format")
    );

    // Silent failure.
    docker.on("run", "exit 125");
    f.registry
        .set_server_runtime(server.id, "starting", None, None)
        .unwrap();
    reconcile_one(
        f.registry.clone(),
        server.id,
        f.config.clone(),
        CancellationToken::new(),
    )
    .await;
    let record = f.registry.get_server(server.id).unwrap().unwrap();
    assert_eq!(
        record.last_error.as_deref(),
        Some("Failed to start runtime container.")
    );

    // A port held by a stale container: cleaned up and retried once.
    let port = fake_docker(format!("port-{}", server.allocation.port));
    port.on(
        "ps",
        r#"case "$*" in *label=*) echo stale123;; *) echo stale123; echo foreign456;; esac"#,
    );
    docker.on(
        "run",
        r#"if [ -f "$dir/retried" ]; then echo container-retry; else touch "$dir/retried"; echo 'Bind for 0.0.0.0 failed: port is already allocated' >&2; exit 125; fi"#,
    );
    let mut starting = server.clone();
    starting.status = "starting".to_string();
    let container = start_runtime_container(
        &f.registry,
        &mut starting,
        &f.config,
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(container.as_deref(), Some("container-retry"));
    assert_eq!(f.status(server.id), "starting");
    assert!(console_contains(
        &f.registry,
        server.id,
        "Port conflict detected"
    ));
    assert!(port.calls().len() >= 4, "{:?}", port.calls());
}

#[tokio::test]
async fn a_server_that_exits_during_startup_goes_offline() {
    let f = fixture().await;
    let server = with_startup_marker(support::server(200_041));
    f.add(&server);
    let docker = healthy_runtime(server.id, "crashing\\n");
    docker.on("inspect", "echo false");

    let error = wait_for_startup(
        &f.registry,
        &server,
        &f.config,
        "abc",
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(error.to_string(), "Server exited before startup completed.");
    assert_eq!(f.status(server.id), "offline");
    assert!(console_contains(&f.registry, server.id, "crashing"));

    // Streams that end while the container still runs are an error too.
    docker.on("inspect", "echo true").on("logs", "exit 0");
    let error = wait_for_startup(
        &f.registry,
        &server,
        &f.config,
        "abc",
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "Runtime log streams ended before startup completed."
    );

    // The marker may also appear on stderr.
    docker.on("logs", "echo 'Done (2s)' >&2; sleep 5");
    wait_for_startup(
        &f.registry,
        &server,
        &f.config,
        "abc",
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(f.status(server.id), "running");
    fake_docker(server.id).on("inspect", "echo false");
    assert!(eventually(Duration::from_secs(5), || !is_followed(server.id)).await);

    // Cancellation stops waiting.
    docker.on("logs", "sleep 5").on("inspect", "echo true");
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    wait_for_startup(&f.registry, &server, &f.config, "abc", &cancellation)
        .await
        .unwrap();
}

#[tokio::test]
async fn reconciliation_resumes_adopts_and_finishes_stops() {
    let f = fixture().await;

    // A server that was starting when the daemon went away: resume waiting.
    let mut starting = with_startup_marker(support::server(200_051));
    starting.status = "starting".to_string();
    f.add(&starting);
    healthy_runtime(starting.id, "Done (1s)\\n");
    reconcile_one(
        f.registry.clone(),
        starting.id,
        f.config.clone(),
        CancellationToken::new(),
    )
    .await;
    assert!(console_contains(
        &f.registry,
        starting.id,
        "Resuming startup monitoring"
    ));
    assert_eq!(f.status(starting.id), "running");

    // A running container without a follower is adopted, not restarted.
    let mut running = support::server(200_052);
    running.status = "running".to_string();
    f.add(&running);
    let docker = healthy_runtime(running.id, "");
    reconcile_one(
        f.registry.clone(),
        running.id,
        f.config.clone(),
        CancellationToken::new(),
    )
    .await;
    assert!(console_contains(
        &f.registry,
        running.id,
        "Reattached to the running server"
    ));
    assert!(
        eventually(Duration::from_secs(5), || console_contains(
            &f.registry,
            running.id,
            "after start"
        ))
        .await
    );
    assert!(docker.calls_starting("run").is_empty());
    assert!(
        docker
            .calls()
            .iter()
            .any(|call| call.starts_with("logs --follow --tail 200"))
    );
    // Already followed: nothing to do.
    if is_followed(running.id) {
        reconcile_server(
            f.registry.clone(),
            running.clone(),
            f.config.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert!(docker.calls_starting("run").is_empty());
        assert_eq!(f.status(running.id), "running");
    }
    std::fs::write(docker.dir.join("stopped"), "").unwrap();
    assert!(eventually(Duration::from_secs(5), || !is_followed(running.id)).await);

    // An adopted server whose follower died keeps its console history.
    std::fs::remove_file(docker.dir.join("stopped")).unwrap();
    adopt_running_server(&f.registry, &running, &CancellationToken::new());
    assert!(
        eventually(Duration::from_secs(5), || docker
            .calls()
            .iter()
            .any(|call| call.starts_with("logs --follow --since")))
        .await
    );
    std::fs::write(docker.dir.join("stopped"), "").unwrap();
    assert!(eventually(Duration::from_secs(5), || !is_followed(running.id)).await);

    // A stopping server whose container is gone is offline.
    let mut stopping = support::server(200_053);
    stopping.status = "stopping".to_string();
    f.add(&stopping);
    fake_docker(stopping.id);
    reconcile_one(
        f.registry.clone(),
        stopping.id,
        f.config.clone(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(f.status(stopping.id), "offline");

    // A restarting server whose container is gone boots again.
    let mut restarting = with_startup_marker(support::server(200_054));
    restarting.status = "restarting".to_string();
    f.add(&restarting);
    let docker = healthy_runtime(restarting.id, "Done (1s)\\n");
    docker.on(
        "inspect",
        r#"case "$*" in *.Id*) echo id;; *) if [ -f "$dir/started" ]; then echo true; else echo false; fi;; esac"#,
    );
    docker.on("run", r#"touch "$dir/started"; echo container-abc"#);
    reconcile_one(
        f.registry.clone(),
        restarting.id,
        f.config.clone(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(f.status(restarting.id), "running");
    std::fs::remove_file(docker.dir.join("started")).unwrap();
}

#[tokio::test]
async fn servers_that_need_no_work_are_left_alone() {
    let f = fixture().await;

    for (id, status) in [
        (200_061, "offline"),
        (200_062, "install_failed"),
        (200_063, "transferring"),
    ] {
        let mut server = support::server(id);
        server.status = status.to_string();
        f.add(&server);
        let docker = fake_docker(id);
        reconcile_one(
            f.registry.clone(),
            id,
            f.config.clone(),
            CancellationToken::new(),
        )
        .await;
        reconcile_server(
            f.registry.clone(),
            server,
            f.config.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert!(docker.calls().is_empty(), "{status}: {:?}", docker.calls());
        assert_eq!(f.status(id), status);
    }

    // Unknown servers and servers of another node are ignored.
    reconcile_one(
        f.registry.clone(),
        200_069,
        f.config.clone(),
        CancellationToken::new(),
    )
    .await;
    let mut foreign = support::server(200_064);
    foreign.node_id = 99;
    foreign.status = "pending".to_string();
    f.add(&foreign);
    let docker = fake_docker(foreign.id);
    reconcile_one(
        f.registry.clone(),
        foreign.id,
        f.config.clone(),
        CancellationToken::new(),
    )
    .await;
    assert!(docker.calls().is_empty());
    assert_eq!(f.status(foreign.id), "pending");

    // A cancelled reconciliation does nothing.
    let mut pending = support::server(200_065);
    pending.status = "pending".to_string();
    f.add(&pending);
    let docker = fake_docker(pending.id);
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    reconcile_server(f.registry.clone(), pending, f.config.clone(), cancellation)
        .await
        .unwrap();
    assert!(docker.calls().is_empty());
}

#[tokio::test]
async fn an_unreachable_docker_daemon_leaves_the_server_state_alone() {
    let f = fixture().await;
    let mut server = support::server(200_071);
    server.status = "running".to_string();
    f.add(&server);
    let docker = fake_docker(server.id);
    docker.on(
        "inspect",
        "echo 'Cannot connect to the Docker daemon at unix:///var/run/docker.sock' >&2; exit 1",
    );

    reconcile_one(
        f.registry.clone(),
        server.id,
        f.config.clone(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(f.status(server.id), "running");
    assert!(!console_contains(
        &f.registry,
        server.id,
        "Reconciliation failed"
    ));

    // Any other inspect failure is a real failure.
    docker.on("inspect", "echo 'permission denied' >&2; exit 1");
    reconcile_one(
        f.registry.clone(),
        server.id,
        f.config.clone(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(f.status(server.id), "offline");
    assert!(console_contains(
        &f.registry,
        server.id,
        "docker inspect failed: permission denied"
    ));
}

#[tokio::test]
async fn servers_over_their_disk_limit_are_stopped() {
    let f = fixture().await;
    let mut server = support::server(200_081);
    server.status = "running".to_string();
    server.limits.disk_mib = 1;
    let volume = f.add(&server);
    std::fs::write(volume.join("big.bin"), vec![0_u8; 3 * 1024 * 1024]).unwrap();
    let mut fine = support::server(200_082);
    fine.status = "running".to_string();
    f.add(&fine);
    let mut unlimited = support::server(200_083);
    unlimited.status = "running".to_string();
    unlimited.limits.disk_mib = 0;
    f.add(&unlimited);
    let mut offline = support::server(200_084);
    offline.limits.disk_mib = 1;
    let offline_volume = f.add(&offline);
    std::fs::write(offline_volume.join("big.bin"), vec![0_u8; 3 * 1024 * 1024]).unwrap();
    fake_docker(server.id);
    let fine_docker = fake_docker(fine.id);
    let offline_docker = fake_docker(offline.id);

    enforce_disk_limits(&f.registry, support::NODE_ID).await;

    assert!(console_contains(
        &f.registry,
        server.id,
        "exceeds its disk limit (used 3 MiB, limit 1 MiB)"
    ));
    // Its container was not running, so the stop just marks it offline.
    assert_eq!(f.status(server.id), "offline");
    assert!(fine_docker.calls().is_empty());
    assert!(offline_docker.calls().is_empty());
    assert_eq!(f.status(fine.id), "running");

    // The boot check refuses a volume over the limit.
    let error = ensure_disk_limit(&volume, 1).unwrap_err().to_string();
    assert_eq!(
        error,
        "Server volume exceeds disk limit: used 3 MiB, limit 1 MiB."
    );
    ensure_disk_limit(&volume, 3).unwrap();
}

#[tokio::test]
async fn panel_runtime_updates_are_best_effort() {
    let f = fixture().await;
    let server = support::server(200_091);
    f.add(&server);
    f.panel.respond(
        "/api/daemon/servers/200091/runtime",
        500,
        serde_json::json!({}),
    );

    set_runtime_state(
        &f.registry,
        &f.config,
        server.id,
        "starting",
        Some("c1"),
        Some("boom"),
    )
    .await
    .unwrap();
    let record = f.registry.get_server(server.id).unwrap().unwrap();
    assert_eq!(record.status, "starting");
    assert_eq!(record.container_id.as_deref(), Some("c1"));
    assert_eq!(record.last_error.as_deref(), Some("boom"));
    let request = &f.panel.requests_to("/api/daemon/servers/200091/runtime")[0];
    assert_eq!(
        request.authorization.as_deref(),
        Some("Bearer daemon-secret")
    );
    assert_eq!(request.body["status"], "starting");
    assert_eq!(request.body["last_error"], "boom");
    assert_eq!(request.body["uuid"], support::DAEMON_UUID);
    assert_eq!(
        request.body["protocol_version"],
        crate::configuration::PROTOCOL_VERSION
    );

    let error = notify_panel_runtime_update(&f.config, server.id, "x", None)
        .await
        .unwrap_err();
    assert!(
        matches!(error, PanelNotifyError::Unreachable(_)),
        "{error:?}"
    );

    // Without a daemon secret nothing is sent.
    let mut config = f.config.clone();
    config.panel.daemon_secret = None;
    notify_panel_runtime_update(&config, server.id, "x", None)
        .await
        .unwrap();
    assert_eq!(f.panel.requests().len(), 2);
}

#[tokio::test]
async fn runtime_updates_the_panel_missed_are_sent_again() {
    let f = fixture().await;
    let server = support::server(200_092);
    f.add(&server);
    let path = "/api/daemon/servers/200092/runtime";
    f.panel.respond(path, 503, serde_json::json!({}));

    set_runtime_state(
        &f.registry,
        &f.config,
        server.id,
        "install_failed",
        None,
        Some("exit 1"),
    )
    .await
    .unwrap();
    assert_eq!(
        f.registry.list_unreported_for_node(server.node_id).unwrap(),
        vec![(
            server.id,
            "install_failed".to_string(),
            Some("exit 1".to_string())
        )]
    );

    // Still down: the sweep tries once and keeps the change.
    report_unreported_states(&f.registry, &f.config, server.node_id).await;
    assert_eq!(f.panel.requests_to(path).len(), 2);
    assert_eq!(
        f.registry
            .list_unreported_for_node(server.node_id)
            .unwrap()
            .len(),
        1
    );

    // Back up: the change is delivered once and then forgotten.
    f.panel
        .respond(path, 200, serde_json::json!({ "ok": true }));
    report_unreported_states(&f.registry, &f.config, server.node_id).await;
    report_unreported_states(&f.registry, &f.config, server.node_id).await;
    let requests = f.panel.requests_to(path);
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[2].body["status"], "install_failed");
    assert_eq!(requests[2].body["last_error"], "exit 1");
    assert!(
        f.registry
            .list_unreported_for_node(server.node_id)
            .unwrap()
            .is_empty()
    );

    // A change made without a callback (a power action) is picked up too, and
    // the panel hears `installing` for the daemon's own `pending`.
    f.registry
        .set_server_runtime(server.id, "pending", None, None)
        .unwrap();
    report_unreported_states(&f.registry, &f.config, server.node_id).await;
    let requests = f.panel.requests_to(path);
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[3].body["status"], "installing");
    assert!(requests[3].body["last_error"].is_null());
    assert!(
        f.registry
            .list_unreported_for_node(server.node_id)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn runtime_updates_the_panel_refuses_are_not_retried() {
    let f = fixture().await;
    let server = support::server(200_093);
    f.add(&server);
    let path = "/api/daemon/servers/200093/runtime";
    f.panel.respond(path, 404, serde_json::json!({}));

    set_runtime_state(&f.registry, &f.config, server.id, "offline", None, None)
        .await
        .unwrap();
    report_unreported_states(&f.registry, &f.config, server.node_id).await;

    assert_eq!(f.panel.requests_to(path).len(), 1);
    assert!(
        f.registry
            .list_unreported_for_node(server.node_id)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn interconnect_failures_are_not_fatal() {
    let (_directory, registry) = support::registry();
    let mut server = support::server(200_101);
    server.name = "My  Server!".to_string();
    server.interconnects = vec![
        crate::server_registry::ManagedServerInterconnect {
            id: 1,
            name: "a".to_string(),
        },
        crate::server_registry::ManagedServerInterconnect {
            id: 2,
            name: "b".to_string(),
        },
    ];
    let docker = fake_docker(server.id);
    docker.on(
        "network-connect",
        r#"case "$*" in *skyport-ic-1*) echo 'endpoint already exists' >&2; exit 1;; *) echo 'network not found' >&2; exit 1;; esac"#,
    );

    connect_interconnect_networks(&registry, &server, "abc").await;

    assert_eq!(
        docker.calls_starting("network connect"),
        vec![
            "network connect --alias my--server skyport-ic-1 skyport-server-200101",
            "network connect --alias my--server skyport-ic-2 skyport-server-200101",
        ]
    );
    assert!(!console_contains(&registry, server.id, "Connected"));
    assert_eq!(slugify_server_name("!!!"), "server");
    assert_eq!(interconnect_network_name(3), "skyport-ic-3");
}

#[tokio::test]
async fn streaming_commands_report_both_streams_and_stop_on_cancel() {
    let (_directory, registry) = support::registry();
    let volume = fresh_volume(200_111);
    reset_install_log(&volume).unwrap();
    let docker = fake_docker(200_111);
    docker.on("run", "echo out; echo err >&2; printf '\\377\\n'; exit 4");

    let mut command = docker_command();
    command.args(["run", "skyport-server-200111"]);
    let status = run_streaming_command(
        command,
        &registry,
        200_111,
        "install",
        &CancellationToken::new(),
        Some(&volume),
    )
    .await
    .unwrap();
    assert_eq!(status.code(), Some(4));
    assert!(console_contains(&registry, 200_111, "out"));
    assert!(console_contains(
        &registry,
        200_111,
        "[binary output skipped]"
    ));
    let log = std::fs::read_to_string(volume.join("install.log")).unwrap();
    assert!(log.contains("[install] out"), "{log}");

    docker.on("run", "sleep 30");
    let cancellation = CancellationToken::new();
    let mut command = docker_command();
    command.args(["run", "skyport-server-200111"]);
    let canceller = {
        let cancellation = cancellation.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            cancellation.cancel();
        })
    };
    let started = std::time::Instant::now();
    let status = run_streaming_command(command, &registry, 200_111, "system", &cancellation, None)
        .await
        .unwrap();
    canceller.await.unwrap();
    assert!(!status.success());
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[tokio::test]
async fn the_lifecycle_service_reconciles_servers_on_each_tick() {
    let _global = support::global_docker_lock().await;
    let f = fixture().await;
    let mut pending = with_startup_marker(support::server(200_121));
    pending.status = "pending".to_string();
    f.add(&pending);
    let docker = healthy_runtime(pending.id, "Done (1s)\\n");
    docker.on(
        "inspect",
        r#"case "$*" in *.Id*) echo id;; *) if [ -f "$dir/started" ]; then echo true; else echo false; fi;; esac"#,
    );
    docker.on("run", r#"touch "$dir/started"; echo container-abc"#);
    let global = fake_docker("global");
    global.on("ps", "echo skyport-server-200121");

    let (config_tx, config_rx) = watch::channel(f.config.clone());
    let cancellation = CancellationToken::new();
    let service = ServerLifecycleService::new(config_rx, f.registry.clone(), cancellation.clone());
    let task = tokio::spawn(service.run());

    assert!(
        eventually(Duration::from_secs(10), || f.status(pending.id)
            == "running")
        .await
    );

    // Docker unavailable: ticks are skipped.
    global.on(
        "ps",
        "echo 'Cannot connect to the Docker daemon' >&2; exit 1",
    );
    // Unenrolled: nothing happens.
    let mut unenrolled = f.config.clone();
    unenrolled.panel.node_id = None;
    config_tx.send(unenrolled).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    cancellation.cancel();
    task.await.unwrap().unwrap();
    std::fs::remove_file(docker.dir.join("started")).unwrap();
    global.off("ps");
}

#[tokio::test]
async fn the_boot_sweep_removes_containers_of_unknown_servers_and_stale_installs() {
    let _global = support::global_docker_lock().await;
    let (_directory, registry) = support::registry();
    let global = fake_docker("global");

    // An empty registry never sweeps: it may simply not be synced yet.
    global.on("ps", "printf 'skyport-server-200141\\t200141\\n'");
    assert_eq!(
        sweep_orphan_containers(&registry, support::NODE_ID)
            .await
            .unwrap(),
        0
    );
    assert!(global.calls().is_empty());

    registry.upsert_server(&support::server(200_140)).unwrap();
    global.on(
        "ps",
        r#"case "$*" in
  *label=*) printf 'skyport-server-200140\t200140\nskyport-server-200141\t200141\nunrelated\t200142\n';;
  *) printf 'skyport-install-200143\t\n';;
esac"#,
    );
    let orphan = fake_docker(200_141);
    orphan.on("rm", "exit 0");
    let kept = fake_docker(200_140);
    kept.on("rm", "exit 0");
    let install = fake_docker(200_143);
    install.on("rm", "echo 'busy' >&2; exit 1");

    assert_eq!(
        sweep_orphan_containers(&registry, support::NODE_ID)
            .await
            .unwrap(),
        1
    );
    assert_eq!(orphan.calls(), vec!["rm -f skyport-server-200141"]);
    assert_eq!(install.calls(), vec!["rm -f skyport-install-200143"]);
    assert!(kept.calls().is_empty());
    assert_eq!(global.calls_starting("ps -a --filter").len(), 2);

    global.on("ps", "echo 'daemon down' >&2; exit 1");
    assert!(
        sweep_orphan_containers(&registry, support::NODE_ID)
            .await
            .is_err()
    );
    global.off("ps");
}

#[tokio::test]
async fn running_container_listing_uses_one_docker_ps() {
    let _global = support::global_docker_lock().await;
    let global = fake_docker("global");
    global.on(
        "ps",
        "echo skyport-server-1; echo; echo ' skyport-server-2 '",
    );
    let running = crate::docker::running_runtime_containers().await.unwrap();
    assert_eq!(running.len(), 2);
    assert!(running.contains("skyport-server-2"));
    assert_eq!(
        global.calls(),
        vec!["ps --filter name=^skyport-server- --format {{.Names}}"]
    );

    global.on("ps", "echo 'daemon down' >&2; exit 1");
    let error = crate::docker::running_runtime_containers()
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "docker ps failed: daemon down");
    global.off("ps");
}

#[tokio::test]
async fn stderr_written_after_stdout_closes_is_still_logged() {
    let (_directory, registry) = support::registry();
    let volume = fresh_volume(200_131);
    reset_install_log(&volume).unwrap();
    let docker = fake_docker(200_131);
    // Like an install script whose last words go to stderr after its stdout
    // is already closed.
    docker.on(
        "run",
        "echo step; exec 1>&-; sleep 0.3; echo 'fatal: checksum mismatch' >&2; exit 1",
    );

    let mut command = docker_command();
    command.args(["run", "skyport-install-200131"]);
    let status = run_streaming_command(
        command,
        &registry,
        200_131,
        "install",
        &CancellationToken::new(),
        Some(&volume),
    )
    .await
    .unwrap();

    assert_eq!(status.code(), Some(1));
    assert!(console_contains(&registry, 200_131, "step"));
    assert!(
        console_contains(&registry, 200_131, "fatal: checksum mismatch"),
        "{:?}",
        support::console(&registry, 200_131)
    );
    let log = std::fs::read_to_string(volume.join("install.log")).unwrap();
    assert!(log.contains("[install] fatal: checksum mismatch"), "{log}");
}
