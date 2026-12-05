use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;
use serde_json::json;
use tokio::process::Command;
use tokio::select;
use tokio::sync::{Semaphore, watch};
use tokio::time::{self, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::bounded_lines::BoundedLines;
use crate::config::{DaemonConfig, DockerSection, managed_server_volume_path};
use crate::docker::{DockerOutput, docker_command, running_runtime_containers};
use crate::server_registry::{ManagedServerCargo, ManagedServerRecord, ServerRegistry};
use crate::volume_fs::{self, OpenMode};

/// `uid:gid` that owns the server volumes and runs the runtime containers.
const CONTAINER_USER: &str = "1000:1000";
const MIN_INSTALL_MEMORY_MIB: u64 = 2048;
const SKYPORT_SERVER_ID_LABEL: &str = "skyport.server_id";
const INSTALL_LOG: &str = "install.log";
/// How often running servers are checked against their disk limit.
const DISK_USAGE_CHECK_INTERVAL: Duration = Duration::from_secs(120);
/// Largest volume file the config parser will load and rewrite.
const MAX_CONFIG_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum number of servers preparing to start (pull, permissions, install)
/// at the same time. Without a limit a node reboot would pull and start every
/// server at once and saturate the disk and the network.
const MAX_CONCURRENT_BOOTS: usize = 4;
static BOOT_SLOTS: Semaphore = Semaphore::const_new(MAX_CONCURRENT_BOOTS);

/// Number of past log lines replayed when the daemon attaches to a container
/// it did not start.
const ADOPTED_LOG_TAIL_LINES: u32 = 200;

/// Servers that currently have a live `docker logs --follow` task.
static FOLLOWED_SERVERS: LazyLock<std::sync::Mutex<HashSet<u64>>> =
    LazyLock::new(|| std::sync::Mutex::new(HashSet::new()));

struct FollowerGuard(u64);

impl Drop for FollowerGuard {
    fn drop(&mut self) {
        FOLLOWED_SERVERS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.0);
    }
}

fn claim_follower(server_id: u64) -> Option<FollowerGuard> {
    let mut followed = FOLLOWED_SERVERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    followed.insert(server_id).then(|| FollowerGuard(server_id))
}

fn is_followed(server_id: u64) -> bool {
    FOLLOWED_SERVERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains(&server_id)
}

/// Work the daemon is doing on a server that a power action, a reinstall or a
/// delete has to wait for: a lifecycle reconciliation (install, boot) or a
/// reinstall clearing the files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServerWork {
    Reconcile,
    Reinstall,
}

struct InFlightEntry {
    work: ServerWork,
    cancellation: CancellationToken,
}

static IN_FLIGHT: LazyLock<std::sync::Mutex<std::collections::HashMap<u64, InFlightEntry>>> =
    LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// Holds a server's in-flight slot; dropping it frees the slot.
pub(crate) struct InFlightGuard(u64);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        IN_FLIGHT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.0);
    }
}

/// Claims the server for `work`, cancellable through `cancellation`. `None`
/// while other work holds it.
pub(crate) fn claim_server(
    server_id: u64,
    work: ServerWork,
    cancellation: CancellationToken,
) -> Option<InFlightGuard> {
    let mut in_flight = IN_FLIGHT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if in_flight.contains_key(&server_id) {
        return None;
    }
    in_flight.insert(server_id, InFlightEntry { work, cancellation });

    Some(InFlightGuard(server_id))
}

/// The work in flight on the server, if any.
pub(crate) fn server_work(server_id: u64) -> Option<ServerWork> {
    IN_FLIGHT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&server_id)
        .map(|entry| entry.work)
}

/// How long a power action, reinstall or delete waits for cancelled work to
/// wind down (a `docker run` being killed, a boot giving up).
pub(crate) const IN_FLIGHT_CANCEL_TIMEOUT: Duration = Duration::from_secs(20);

/// Cancels the work in flight on the server and waits until it has let go,
/// up to `timeout`. Whether the server is free.
pub(crate) async fn cancel_server_work(server_id: u64, timeout: Duration) -> bool {
    let cancelled = {
        let in_flight = IN_FLIGHT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match in_flight.get(&server_id) {
            Some(entry) => {
                entry.cancellation.cancel();
                true
            }
            None => false,
        }
    };
    if !cancelled {
        return true;
    }

    let deadline = Instant::now() + timeout;
    while server_work(server_id).is_some() {
        if Instant::now() >= deadline {
            return false;
        }
        time::sleep(Duration::from_millis(100)).await;
    }

    true
}

/// Where a log follower starts reading the container output.
#[derive(Clone, Copy, Debug)]
enum LogStart {
    /// Only output produced from now on.
    Now,
    /// The last `n` lines, then everything new.
    Tail(u32),
}

pub struct ServerLifecycleService {
    config_rx: watch::Receiver<DaemonConfig>,
    server_registry: ServerRegistry,
    cancellation: CancellationToken,
}

impl ServerLifecycleService {
    pub fn new(
        config_rx: watch::Receiver<DaemonConfig>,
        server_registry: ServerRegistry,
        cancellation: CancellationToken,
    ) -> Self {
        Self {
            config_rx,
            server_registry,
            cancellation,
        }
    }

    pub async fn run(self) -> Result<()> {
        let mut interval = time::interval(Duration::from_secs(3));
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut disk_interval = time::interval(DISK_USAGE_CHECK_INTERVAL);
        disk_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let disk_check_running = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut report_interval = time::interval(REPORT_RETRY_INTERVAL);
        report_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let report_running = Arc::new(std::sync::atomic::AtomicBool::new(false));

        info!("server lifecycle service started");

        let node_id = self.config_rx.borrow().panel.node_id;
        if let Some(node_id) = node_id {
            if let Err(error) = sweep_orphan_containers(&self.server_registry, node_id).await {
                warn!(error = %error, "failed to sweep orphaned containers");
            }
        }

        loop {
            select! {
                _ = self.cancellation.cancelled() => {
                    info!("server lifecycle service stopping");
                    break;
                }
                _ = report_interval.tick() => {
                    let config = self.config_rx.borrow().clone();
                    let Some(node_id) = config.panel.node_id else {
                        continue;
                    };

                    if report_running.swap(true, std::sync::atomic::Ordering::AcqRel) {
                        continue;
                    }

                    let registry = self.server_registry.clone();
                    let running = Arc::clone(&report_running);
                    tokio::spawn(async move {
                        report_unreported_states(&registry, &config, node_id).await;
                        running.store(false, std::sync::atomic::Ordering::Release);
                    });
                }
                _ = disk_interval.tick() => {
                    let Some(node_id) = self.config_rx.borrow().panel.node_id else {
                        continue;
                    };

                    // One sweep at a time: scanning large volumes can be slow.
                    if disk_check_running.swap(true, std::sync::atomic::Ordering::AcqRel) {
                        continue;
                    }

                    let registry = self.server_registry.clone();
                    let running = Arc::clone(&disk_check_running);
                    tokio::spawn(async move {
                        enforce_disk_limits(&registry, node_id).await;
                        running.store(false, std::sync::atomic::Ordering::Release);
                    });
                }
                _ = interval.tick() => {
                    let config = self.config_rx.borrow().clone();
                    let Some(node_id) = config.panel.node_id else {
                        continue;
                    };

                    let statuses = match self.server_registry.list_server_statuses_for_node(node_id) {
                        Ok(statuses) => statuses,
                        Err(error) => {
                            warn!(error = %error, "failed to list servers, retrying next tick");
                            continue;
                        }
                    };

                    // One `docker ps` for the whole node instead of one
                    // `docker inspect` per server. If docker cannot answer we
                    // skip the tick rather than guess that servers are down.
                    let running = match running_runtime_containers().await {
                        Ok(running) => running,
                        Err(error) => {
                            warn!(error = %error, "docker is unavailable, skipping reconciliation tick");
                            continue;
                        }
                    };

                    for (server_id, status) in statuses {
                        if !should_reconcile_status(&status) {
                            continue;
                        }

                        // Fast path: a healthy server we already follow needs nothing.
                        if status == "running"
                            && running.contains(&runtime_container_name(server_id))
                            && is_followed(server_id)
                        {
                            continue;
                        }

                        let cancellation = self.cancellation.child_token();
                        let Some(guard) =
                            claim_server(server_id, ServerWork::Reconcile, cancellation.clone())
                        else {
                            continue;
                        };

                        let registry = self.server_registry.clone();
                        let config = config.clone();

                        tokio::spawn(async move {
                            reconcile_one(registry, server_id, config, cancellation).await;
                            drop(guard);
                        });
                    }
                }
            }
        }

        Ok(())
    }
}

async fn reconcile_one(
    registry: ServerRegistry,
    server_id: u64,
    config: DaemonConfig,
    cancellation: CancellationToken,
) {
    let server = match registry.get_server(server_id) {
        Ok(Some(server)) => server,
        Ok(None) => return,
        Err(error) => {
            warn!(server_id, error = %error, "failed to load server for reconciliation");
            return;
        }
    };

    if !should_reconcile(&server, &config).await {
        return;
    }

    let failure_status = reconciliation_failure_status(&server.status).to_string();

    if let Err(error) =
        reconcile_server(registry.clone(), server, config.clone(), cancellation).await
    {
        // A hung or unreachable docker daemon says nothing about the server
        // itself; leave its state alone and retry on the next tick.
        if is_transient_docker_error(&error) {
            warn!(server_id, error = %error, "docker is not responding, will retry reconciliation");
            return;
        }

        warn!(server_id, error = %error, "server reconciliation failed");
        let _ = set_runtime_state(
            &registry,
            &config,
            server_id,
            &failure_status,
            None,
            Some(&error.to_string()),
        )
        .await;
        let _ = registry.append_console_message(
            server_id,
            "system",
            &format!("Reconciliation failed: {error}"),
        );
    }
}

fn is_transient_docker_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
            || cause
                .to_string()
                .contains("Cannot connect to the Docker daemon")
    })
}

/// Whether the lifecycle worker acts on a server in `status`. A status it
/// does not know is left alone: treating it as an install would run the
/// install script over the server's files.
fn should_reconcile_status(status: &str) -> bool {
    matches!(
        status,
        "pending" | "installing" | "starting" | "running" | "stopping" | "restarting"
    )
}

async fn should_reconcile(server: &ManagedServerRecord, config: &DaemonConfig) -> bool {
    if config.panel.node_id != Some(server.node_id) {
        return false;
    }

    if crate::api::has_active_transfer(server.id) {
        return false;
    }

    should_reconcile_status(&server.status)
}

fn reconciliation_failure_status(status: &str) -> &'static str {
    match status {
        "pending" | "installing" => "install_failed",
        _ => "offline",
    }
}

async fn reconcile_server(
    registry: ServerRegistry,
    mut server: ManagedServerRecord,
    config: DaemonConfig,
    cancellation: CancellationToken,
) -> Result<()> {
    if cancellation.is_cancelled()
        || server.status == "transferring"
        || crate::api::has_active_transfer(server.id)
    {
        return Ok(());
    }

    match server.status.as_str() {
        "transferring" | "offline" | "install_failed" => return Ok(()),
        "pending" | "installing" => {
            provision_and_install(&registry, &mut server, &config, &cancellation).await?;
        }
        "starting" | "running" | "restarting" if server.suspended => {
            // Suspended by an administrator: keep it down, whatever started it.
            crate::api::remove_server_containers(server.id).await?;
            crate::firewall::cleanup_server_firewall(server.id).await;
            registry.append_console_message(server.id, "system", SUSPENDED_MESSAGE)?;
            set_runtime_state(&registry, &config, server.id, "offline", None, None).await?;
        }
        "starting" | "running" => {
            if runtime_container_is_running(&server).await? {
                if is_followed(server.id) {
                    return Ok(());
                }

                crate::firewall::sync_server_firewall(&server).await;

                if server.status == "starting" {
                    // The daemon went away while the server was booting:
                    // resume waiting for the startup marker.
                    let container_id = runtime_container_id(server.id).await?.unwrap_or_default();
                    registry.append_console_message(
                        server.id,
                        "system",
                        "Resuming startup monitoring after a daemon restart.",
                    )?;
                    wait_for_startup(&registry, &server, &config, &container_id, &cancellation)
                        .await?;
                } else {
                    adopt_running_server(&registry, &server, &cancellation);
                }
            } else {
                if server.status == "running" {
                    // Nobody asked it to stop: the server process exited.
                    if runtime_container_oom_killed(server.id).await {
                        registry.append_console_message(server.id, "system", OOM_MESSAGE)?;
                    }
                    match record_crash(server.id, Instant::now()) {
                        CrashResponse::Restart => {
                            registry.append_console_message(
                                server.id,
                                "system",
                                "The server stopped unexpectedly. Restarting it...",
                            )?;
                        }
                        CrashResponse::GiveUp => {
                            registry.append_console_message(
                                server.id,
                                "system",
                                CRASH_LOOP_MESSAGE,
                            )?;
                            crate::firewall::cleanup_server_firewall(server.id).await;
                            set_runtime_state(
                                &registry,
                                &config,
                                server.id,
                                "offline",
                                None,
                                Some(CRASH_LOOP_MESSAGE),
                            )
                            .await?;
                            return Ok(());
                        }
                    }
                }
                boot_server(&registry, &mut server, &config, &cancellation).await?;
            }
        }
        "stopping" => {
            if !runtime_container_is_running(&server).await? {
                crate::firewall::cleanup_server_firewall(server.id).await;
                set_runtime_state(&registry, &config, server.id, "offline", None, None).await?;
            }
        }
        "restarting" => {
            if !runtime_container_is_running(&server).await? {
                server.status = "offline".to_string();
                boot_server(&registry, &mut server, &config, &cancellation).await?;
            }
        }
        other => {
            warn!(
                server_id = server.id,
                status = other,
                "leaving a server with an unknown status alone"
            );
        }
    }

    Ok(())
}

const OOM_MESSAGE: &str = "The server ran out of memory and was stopped by the kernel. Raise its memory limit if this keeps happening.";

/// Whether the kernel's out-of-memory killer ended the runtime container.
/// Unknown (no container, Docker error) counts as no.
async fn runtime_container_oom_killed(server_id: u64) -> bool {
    docker_command()
        .arg("inspect")
        .arg("--format")
        .arg("{{.State.OOMKilled}}")
        .arg(runtime_container_name(server_id))
        .docker_output()
        .await
        .is_ok_and(|output| {
            output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "true"
        })
}

const SUSPENDED_MESSAGE: &str = "This server is suspended, so it was stopped.";

/// A server that crashes again within this long of its last crash is left
/// offline instead of being restarted, like Wings' crash detection.
const CRASH_LOOP_WINDOW: Duration = Duration::from_secs(60);
const CRASH_LOOP_MESSAGE: &str = "The server crashed twice within 60 seconds, so it was not restarted. Check the console output, then start it again.";

/// When each server last crashed.
static LAST_CRASHES: LazyLock<std::sync::Mutex<std::collections::HashMap<u64, Instant>>> =
    LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

#[derive(Debug, PartialEq, Eq)]
enum CrashResponse {
    Restart,
    GiveUp,
}

/// Records a crash of the server at `now` and says whether to restart it.
fn record_crash(server_id: u64, now: Instant) -> CrashResponse {
    let mut crashes = LAST_CRASHES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match crashes.get(&server_id) {
        Some(previous) if now.saturating_duration_since(*previous) < CRASH_LOOP_WINDOW => {
            crashes.remove(&server_id);
            CrashResponse::GiveUp
        }
        _ => {
            crashes.insert(server_id, now);
            CrashResponse::Restart
        }
    }
}

/// Attaches to a container that is already running (for example after the
/// daemon was restarted) without touching it. Console input keeps working
/// because commands are written through `docker exec` into the container's
/// own stdin, which does not depend on the daemon process.
fn adopt_running_server(
    registry: &ServerRegistry,
    server: &ManagedServerRecord,
    cancellation: &CancellationToken,
) {
    let start = if registry.latest_console_id(server.id) == 0 {
        let _ = registry.append_console_message(
            server.id,
            "system",
            "Reattached to the running server after a daemon restart.",
        );
        LogStart::Tail(ADOPTED_LOG_TAIL_LINES)
    } else {
        // The follower died but the console history is intact.
        LogStart::Now
    };

    info!(server_id = server.id, "adopting running container");
    spawn_runtime_log_follower(
        registry.clone(),
        server.clone(),
        cancellation.child_token(),
        start,
    );
}

async fn provision_and_install(
    registry: &ServerRegistry,
    server: &mut ManagedServerRecord,
    config: &DaemonConfig,
    cancellation: &CancellationToken,
) -> Result<()> {
    let volume_path = resolve_volume_path(config, server)?;

    tokio::fs::create_dir_all(&volume_path)
        .await
        .with_context(|| format!("failed to create {}", volume_path.display()))?;

    reset_install_log(&volume_path)?;

    set_runtime_state(registry, config, server.id, "installing", None, None).await?;
    registry.append_console_message(server.id, "system", "Preparing volume directory...")?;
    append_install_log(&volume_path, "system", "Preparing volume directory...")?;

    let install_script = normalize_shell_script(
        server
            .cargo
            .install_script
            .as_deref()
            .map(str::trim)
            .unwrap_or(""),
    );
    let install_image = server
        .cargo
        .install_container
        .as_deref()
        .map(str::trim)
        .unwrap_or("");

    if install_script.is_empty() || install_image.is_empty() {
        registry.append_console_message(
            server.id,
            "system",
            "No install container configured. Skipping installation.",
        )?;
        append_install_log(
            &volume_path,
            "system",
            "No install container configured. Skipping installation.",
        )?;
        set_runtime_state(registry, config, server.id, "offline", None, None).await?;
        server.status = "offline".to_string();

        return boot_server(registry, server, config, cancellation).await;
    }

    if let Some(message) = privileged_install_refusal(server, &config.docker) {
        registry.append_console_message(server.id, "system", &message)?;
        append_install_log(&volume_path, "system", &message)?;
        set_runtime_state(
            registry,
            config,
            server.id,
            "install_failed",
            None,
            Some(&message),
        )
        .await?;
        bail!(message);
    }

    registry.append_console_message(
        server.id,
        "system",
        &format!("Running install container {install_image}..."),
    )?;
    append_install_log(
        &volume_path,
        "system",
        &format!("Running install container {install_image}..."),
    )?;
    remove_container(&install_container_name(server.id)).await?;

    let entrypoint = server
        .cargo
        .install_entrypoint
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("sh");

    let mut command = docker_command();
    command
        .arg("run")
        .arg("--rm")
        .arg("--name")
        .arg(install_container_name(server.id));

    // Note: requires_privileged only applies to the install container.
    // Runtime containers (runtime_container_run_args) intentionally always
    // use Docker defaults without --privileged, since game server processes
    // should never require full host access during normal operation.
    if server.cargo.requires_privileged {
        command.arg("--privileged");
    }

    command.args(install_container_limit_args(server, &config.docker));

    command
        .arg("-v")
        .arg(format!("{}:/mnt/server", volume_path.display()))
        .arg("-w")
        .arg("/mnt/server")
        .arg("--entrypoint")
        .arg(entrypoint);

    for (key, value) in default_environment(&server.cargo) {
        command.arg("-e").arg(format!("{key}={value}"));
    }

    command.arg(install_image).arg("-c").arg(&install_script);
    // `docker run` pulls a missing install image with this login.
    let _registry_auth =
        crate::docker::apply_registry_auth(&mut command, &config.docker.registries, install_image)?;

    let install_permit = select! {
        _ = cancellation.cancelled() => return Ok(()),
        permit = BOOT_SLOTS.acquire() => permit.context("boot slots closed")?,
    };
    // The install stops on a daemon shutdown, a reinstall or a delete (all
    // through `cancellation`) or when it runs past the node's time limit.
    let install_cancellation = cancellation.child_token();
    let timeout = config.docker.install_timeout();
    let timer = timeout.map(|limit| {
        let token = install_cancellation.clone();
        tokio::spawn(async move {
            time::sleep(limit).await;
            token.cancel();
        })
    });
    let status = run_streaming_command(
        command,
        registry,
        server.id,
        "install",
        &install_cancellation,
        Some(&volume_path),
    )
    .await;
    if let Some(timer) = timer {
        timer.abort();
    }
    // `boot_server` below takes its own slot.
    drop(install_permit);

    if install_cancellation.is_cancelled() {
        // Killing `docker run` leaves the container running: remove it so it
        // stops writing to the volume.
        remove_container(&install_container_name(server.id)).await?;

        if cancellation.is_cancelled() {
            // Shutdown, reinstall or delete: the status stays `installing`,
            // so the install runs again from the start when the daemon is
            // back, and a reinstall or delete takes over from here.
            let _ =
                registry.append_console_message(server.id, "system", "Installation interrupted.");
            let _ = append_install_log(&volume_path, "system", "Installation interrupted.");
            return Ok(());
        }

        let minutes = config.docker.install_timeout_minutes;
        let message = format!("Installation timed out after {minutes} minutes and was stopped.");
        registry.append_console_message(server.id, "system", &message)?;
        let _ = append_install_log(&volume_path, "system", &message);
        set_runtime_state(
            registry,
            config,
            server.id,
            "install_failed",
            None,
            Some(&message),
        )
        .await?;
        bail!(message);
    }
    let status = status?;

    if !status.success() {
        let code = status.code().unwrap_or_default();
        let message = format!("Installation failed with exit code {code}.");
        registry.append_console_message(server.id, "system", &message)?;
        append_install_log(&volume_path, "system", &message)?;
        set_runtime_state(
            registry,
            config,
            server.id,
            "install_failed",
            None,
            Some(&message),
        )
        .await?;
        bail!(message);
    }

    registry.append_console_message(server.id, "system", "Installation completed successfully.")?;
    append_install_log(
        &volume_path,
        "system",
        "Installation completed successfully.",
    )?;
    set_runtime_state(registry, config, server.id, "offline", None, None).await?;
    server.status = "offline".to_string();

    match boot_server(registry, server, config, cancellation).await {
        Ok(()) => Ok(()),
        Err(error) => {
            registry.append_console_message(
                server.id,
                "system",
                &format!(
                    "Initial startup failed after installation. The server remains offline: {error}"
                ),
            )?;
            Ok(())
        }
    }
}

fn is_server_transferring(registry: &ServerRegistry, server_id: u64) -> Result<bool> {
    Ok(crate::api::has_active_transfer(server_id)
        || registry.get_server_status(server_id)?.as_deref() == Some("transferring"))
}

async fn boot_server(
    registry: &ServerRegistry,
    server: &mut ManagedServerRecord,
    config: &DaemonConfig,
    cancellation: &CancellationToken,
) -> Result<()> {
    if is_server_transferring(registry, server.id)? {
        return Ok(());
    }

    // The heavy preparation (permissions, quota scan, image pull, container
    // creation) is limited to a few servers at a time. The slot is released
    // before waiting for the startup marker, which is cheap.
    let permit = select! {
        _ = cancellation.cancelled() => return Ok(()),
        permit = BOOT_SLOTS.acquire() => permit.context("boot slots closed")?,
    };

    if is_server_transferring(registry, server.id)? {
        return Ok(());
    }

    let container_id = start_runtime_container(registry, server, config, cancellation).await?;
    drop(permit);

    let Some(container_id) = container_id else {
        return Ok(());
    };

    wait_for_startup(registry, server, config, &container_id, cancellation).await
}

/// Prepares the volume and creates the runtime container. Returns its id, or
/// `None` when the operation was cancelled.
async fn start_runtime_container(
    registry: &ServerRegistry,
    server: &mut ManagedServerRecord,
    config: &DaemonConfig,
    cancellation: &CancellationToken,
) -> Result<Option<String>> {
    let volume_path = resolve_volume_path(config, server)?;
    tokio::fs::create_dir_all(&volume_path)
        .await
        .with_context(|| format!("failed to create {}", volume_path.display()))?;
    ensure_server_boot_prerequisites(server, &volume_path)?;
    registry.append_console_message(server.id, "system", "Checking disk space limits...")?;
    {
        let volume_path = volume_path.clone();
        let disk_limit_mib = server.limits.disk_mib;

        tokio::task::spawn_blocking(move || ensure_disk_limit(&volume_path, disk_limit_mib))
            .await
            .context("disk limit check was interrupted")??;
    }

    let image = select_runtime_image(server)?;
    registry.append_console_message(
        server.id,
        "system",
        &format!("Pulling runtime image {image}..."),
    )?;
    let mut pull_command = docker_command();
    pull_command.arg("pull").arg(&image);
    let _registry_auth =
        crate::docker::apply_registry_auth(&mut pull_command, &config.docker.registries, &image)?;
    let pull_status = run_streaming_command(
        pull_command,
        registry,
        server.id,
        "system",
        cancellation,
        None,
    )
    .await?;

    if !pull_status.success() {
        // A registry outage must not stop a server whose image is already
        // on this machine.
        if runtime_image_exists_locally(&image).await {
            registry.append_console_message(
                server.id,
                "system",
                "Could not pull the runtime image, using the local copy.",
            )?;
        } else {
            bail!("failed to pull runtime image");
        }
    }

    apply_config_file_actions(registry, server, &volume_path).await?;
    // Last write to the volume before the container starts: the files created
    // above belong to the daemon and must be handed over to the container user.
    fix_volume_permissions(&volume_path).await;
    remove_container(&runtime_container_name(server.id)).await?;
    crate::firewall::cleanup_server_firewall(server.id).await;

    // Release ports if stale containers from a different server are
    // still holding them. This can happen when a previous server was
    // removed from the panel but its container wasn't cleaned up.
    release_server_ports_if_occupied(server).await;

    for refusal in resolve_mounts(server, &config.docker).1 {
        registry.append_console_message(server.id, "system", &refusal)?;
    }

    registry.append_console_message(
        server.id,
        "system",
        "All systems ready! Starting server...",
    )?;

    let mut command = docker_command();
    command.args(runtime_container_run_args(
        server,
        &volume_path,
        &image,
        &config.docker,
    ));

    let output = command
        .docker_output()
        .await
        .context("failed to start runtime container")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

        // If the port is still occupied after cleanup, try once more.
        if stderr.contains("port is already allocated") || stderr.contains("address already in use")
        {
            registry.append_console_message(
                server.id,
                "system",
                "Port conflict detected. Cleaning up stale containers and retrying...",
            )?;
            release_server_ports_if_occupied(server).await;
            time::sleep(Duration::from_secs(2)).await;

            let mut retry_command = docker_command();
            retry_command.args(runtime_container_run_args(
                server,
                &volume_path,
                &image,
                &config.docker,
            ));
            let retry_output = retry_command
                .docker_output()
                .await
                .context("failed to start runtime container on retry")?;

            if retry_output.status.success() {
                let container_id = String::from_utf8_lossy(&retry_output.stdout)
                    .trim()
                    .to_string();
                crate::api::reset_stats_collector(server.id);
                connect_interconnect_networks(registry, server, &container_id).await;
                crate::firewall::sync_server_firewall(server).await;
                set_runtime_state(
                    registry,
                    config,
                    server.id,
                    "starting",
                    Some(&container_id),
                    None,
                )
                .await?;
                return Ok(Some(container_id));
            }
        }

        let message = if stderr.is_empty() {
            "Failed to start runtime container.".to_string()
        } else {
            format!("Failed to start runtime container: {stderr}")
        };

        registry.append_console_message(server.id, "system", &message)?;
        set_runtime_state(registry, config, server.id, "offline", None, Some(&message)).await?;
        bail!(message);
    }

    let container_id = String::from_utf8_lossy(&output.stdout).trim().to_string();
    crate::api::reset_stats_collector(server.id);

    connect_interconnect_networks(registry, server, &container_id).await;
    crate::firewall::sync_server_firewall(server).await;

    set_runtime_state(
        registry,
        config,
        server.id,
        "starting",
        Some(&container_id),
        None,
    )
    .await?;

    Ok(Some(container_id))
}

async fn wait_for_startup(
    registry: &ServerRegistry,
    server: &ManagedServerRecord,
    config: &DaemonConfig,
    container_id: &str,
    cancellation: &CancellationToken,
) -> Result<()> {
    let matchers = startup_matchers(&server.cargo.config_startup);
    let deadline = Instant::now() + Duration::from_secs(300);
    let mut command = docker_command();
    command
        .arg("logs")
        .arg("-f")
        .arg(runtime_container_name(server.id))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = command.spawn().context("failed to follow runtime logs")?;
    let stdout = child.stdout.take().context("missing runtime stdout")?;
    let stderr = child.stderr.take().context("missing runtime stderr")?;
    let mut stdout_lines = BoundedLines::new(stdout);
    let mut stderr_lines = BoundedLines::new(stderr);
    let mut stdout_open = true;
    let mut stderr_open = true;

    loop {
        if cancellation.is_cancelled() {
            let _ = child.kill().await;
            return Ok(());
        }

        if Instant::now() >= deadline {
            let _ = child.kill().await;
            registry.append_console_message(
                server.id,
                "system",
                "Startup matcher timeout reached after 5 minutes. Marking server running.",
            )?;
            set_runtime_state(
                registry,
                config,
                server.id,
                "running",
                Some(container_id),
                None,
            )
            .await?;
            spawn_runtime_log_follower(
                registry.clone(),
                server.clone(),
                cancellation.child_token(),
                LogStart::Now,
            );
            return Ok(());
        }

        select! {
            line = stdout_lines.next_line(), if stdout_open => {
                match tolerate_invalid_utf8(line).context("failed to read runtime stdout")? {
                    Some(line) => {
                        registry.append_console_message(server.id, "stdout", &line)?;

                        if matches_startup(&line, &matchers) {
                            let _ = child.kill().await;
                            registry.append_console_message(server.id, "system", "Startup matcher detected. Marking server running.")?;
                            set_runtime_state(registry, config, server.id, "running", Some(container_id), None).await?;
                            spawn_runtime_log_follower(
                                registry.clone(),
                                server.clone(),
                                cancellation.child_token(),
                LogStart::Now,
                            );
                            return Ok(());
                        }
                    }
                    None => {
                        stdout_open = false;

                        if !runtime_container_is_running(server).await? {
                            let _ = child.wait().await;
                            crate::firewall::cleanup_server_firewall(server.id).await;
                            let message = "Server exited before startup completed.";
                            registry.append_console_message(server.id, "system", message)?;
                            set_runtime_state(registry, config, server.id, "offline", None, Some(message)).await?;
                            bail!(message);
                        }
                    }
                }
            }
            line = stderr_lines.next_line(), if stderr_open => {
                match tolerate_invalid_utf8(line).context("failed to read runtime stderr")? {
                    Some(line) => {
                        registry.append_console_message(server.id, "stderr", &line)?;

                        if matches_startup(&line, &matchers) {
                            let _ = child.kill().await;
                            registry.append_console_message(server.id, "system", "Startup matcher detected. Marking server running.")?;
                            set_runtime_state(registry, config, server.id, "running", Some(container_id), None).await?;
                            spawn_runtime_log_follower(
                                registry.clone(),
                                server.clone(),
                                cancellation.child_token(),
                LogStart::Now,
                            );
                            return Ok(());
                        }
                    }
                    None => {
                        stderr_open = false;
                    }
                }
            }
            _ = time::sleep(Duration::from_millis(250)) => {}
        }

        if !stdout_open && !stderr_open {
            if !runtime_container_is_running(server).await? {
                let _ = child.wait().await;
                crate::firewall::cleanup_server_firewall(server.id).await;
                let message = "Server exited before startup completed.";
                registry.append_console_message(server.id, "system", message)?;
                set_runtime_state(registry, config, server.id, "offline", None, Some(message))
                    .await?;
                bail!(message);
            }

            bail!("Runtime log streams ended before startup completed.");
        }
    }
}

/// Game servers sometimes print binary garbage. A line that is not valid
/// UTF-8 must not stop the log stream, so it is replaced by a marker.
fn tolerate_invalid_utf8(line: std::io::Result<Option<String>>) -> std::io::Result<Option<String>> {
    match line {
        Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
            Ok(Some("[binary output skipped]".to_string()))
        }
        other => other,
    }
}

fn spawn_runtime_log_follower(
    registry: ServerRegistry,
    server: ManagedServerRecord,
    cancellation: CancellationToken,
    start: LogStart,
) {
    // Only one follower per server; a second one would duplicate every line.
    let Some(guard) = claim_follower(server.id) else {
        return;
    };

    tokio::spawn(async move {
        // Releasing the claim when the task ends lets the reconciler
        // re-attach if the follower stopped while the container still runs.
        let _guard = guard;

        if let Err(error) = follow_runtime_logs(registry, server, cancellation, start).await {
            warn!(error = %error, "runtime log follower stopped unexpectedly");
        }
    });
}

async fn follow_runtime_logs(
    registry: ServerRegistry,
    server: ManagedServerRecord,
    cancellation: CancellationToken,
    start: LogStart,
) -> Result<()> {
    let mut command = docker_command();
    command.arg("logs").arg("--follow");

    match start {
        LogStart::Now => {
            let since = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                .to_string();

            command.arg("--since").arg(since);
        }
        LogStart::Tail(lines) => {
            command.arg("--tail").arg(lines.to_string());
        }
    }

    command
        .arg(runtime_container_name(server.id))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = command
        .spawn()
        .context("failed to follow runtime logs after startup")?;
    let stdout = child.stdout.take().context("missing runtime log stdout")?;
    let stderr = child.stderr.take().context("missing runtime log stderr")?;
    let mut stdout_lines = BoundedLines::new(stdout);
    let mut stderr_lines = BoundedLines::new(stderr);
    let mut stdout_open = true;
    let mut stderr_open = true;

    loop {
        if cancellation.is_cancelled() {
            let _ = child.kill().await;
            return Ok(());
        }

        select! {
            line = stdout_lines.next_line(), if stdout_open => {
                match tolerate_invalid_utf8(line).context("failed to read runtime stdout after startup")? {
                    Some(line) => {
                        registry.append_console_message(server.id, "stdout", &line)?;
                    }
                    None => {
                        stdout_open = false;

                        if !runtime_container_is_running(&server).await? {
                            let _ = child.wait().await;
                            crate::firewall::cleanup_server_firewall(server.id).await;
                            return Ok(());
                        }
                    }
                }
            }
            line = stderr_lines.next_line(), if stderr_open => {
                match tolerate_invalid_utf8(line).context("failed to read runtime stderr after startup")? {
                    Some(line) => {
                        registry.append_console_message(server.id, "stderr", &line)?;
                    }
                    None => {
                        stderr_open = false;

                        if !runtime_container_is_running(&server).await? {
                            let _ = child.wait().await;
                            crate::firewall::cleanup_server_firewall(server.id).await;
                            return Ok(());
                        }
                    }
                }
            }
            _ = time::sleep(Duration::from_millis(250)) => {}
        }

        if !stdout_open && !stderr_open {
            if !runtime_container_is_running(&server).await? {
                let _ = child.wait().await;
                crate::firewall::cleanup_server_firewall(server.id).await;
                return Ok(());
            }

            bail!("Runtime log follower lost both streams while the container is still running.");
        }
    }
}

async fn apply_config_file_actions(
    registry: &ServerRegistry,
    server: &ManagedServerRecord,
    volume_path: &Path,
) -> Result<()> {
    let raw = server.cargo.config_files.trim();

    if raw.is_empty() || raw == "{}" {
        return Ok(());
    }

    let config: Value =
        serde_json::from_str(raw).context("failed to parse cargo config.files JSON")?;
    let Some(files) = config.as_object() else {
        bail!("cargo config.files must be a JSON object");
    };

    for (relative_path, rule) in files {
        let parser = rule
            .get("parser")
            .and_then(Value::as_str)
            .unwrap_or_default();

        match parser {
            "properties" => {
                apply_properties_replacements(
                    volume_path,
                    relative_path,
                    &config_replacements(rule, server),
                )?;
            }
            "file" => {
                apply_line_replacements(
                    volume_path,
                    relative_path,
                    &config_replacements(rule, server),
                )?;
            }
            "json" | "yaml" | "yml" | "ini" | "xml" => {
                let replacements = config_replacements(rule, server);
                let existing = read_volume_file(volume_path, relative_path)?.unwrap_or_default();
                let updated = match parser {
                    "json" => crate::config_parsers::apply_json(&existing, &replacements),
                    "ini" => Ok(crate::config_parsers::apply_ini(&existing, &replacements)),
                    "xml" => crate::config_parsers::apply_xml(&existing, &replacements),
                    _ => crate::config_parsers::apply_yaml(&existing, &replacements),
                };

                match updated {
                    Ok(contents) if contents != existing => {
                        write_volume_file(volume_path, relative_path, &contents)?;
                    }
                    Ok(_) => {}
                    // A file the server owner broke must not keep the server
                    // from starting.
                    Err(error) => {
                        registry.append_console_message(
                            server.id,
                            "system",
                            &format!(
                                "Couldn't update {relative_path}: {error:#}. It was left as it is."
                            ),
                        )?;
                    }
                }
            }
            _ => {
                registry.append_console_message(
                    server.id,
                    "system",
                    &format!(
                        "Skipping unsupported config parser '{}' for {}.",
                        parser, relative_path
                    ),
                )?;
            }
        }
    }

    Ok(())
}

fn config_replacements(rule: &Value, server: &ManagedServerRecord) -> BTreeMap<String, String> {
    rule.get("find")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| {
            // Numbers and booleans are written as they are; anything else
            // (such as Pterodactyl's match-and-replace objects) is skipped
            // rather than blanking the key.
            let value = match value {
                Value::String(text) => text.clone(),
                Value::Number(number) => number.to_string(),
                Value::Bool(boolean) => boolean.to_string(),
                _ => return None,
            };
            Some((key.clone(), interpolate_config_value(&value, server)))
        })
        .collect()
}

/// Replaces every line starting with one of the keys by its value, keeping the
/// indentation and YAML list marker. Used for YAML, TOML and other formats
/// without a dedicated parser. A missing file is left for the server to create,
/// and keys without a matching line are not appended.
fn apply_line_replacements(
    volume_path: &Path,
    relative_path: &str,
    replacements: &BTreeMap<String, String>,
) -> Result<()> {
    let Some(existing) = read_volume_file(volume_path, relative_path)? else {
        return Ok(());
    };

    let lines: Vec<String> = existing
        .lines()
        .map(|line| {
            let mut content = line.trim_start();

            while let Some(item) = content.strip_prefix("- ") {
                content = item.trim_start();
            }

            replacements
                .iter()
                .find(|(key, _)| !key.is_empty() && content.starts_with(key.as_str()))
                .map(|(_, value)| format!("{}{value}", &line[..line.len() - content.len()]))
                .unwrap_or_else(|| line.to_string())
        })
        .collect();

    write_volume_file(volume_path, relative_path, &(lines.join("\n") + "\n"))
}

fn apply_properties_replacements(
    volume_path: &Path,
    relative_path: &str,
    replacements: &BTreeMap<String, String>,
) -> Result<()> {
    let existing = read_volume_file(volume_path, relative_path)?.unwrap_or_default();
    let mut lines: Vec<String> = if existing.is_empty() {
        Vec::new()
    } else {
        existing.lines().map(str::to_string).collect()
    };

    for (key, value) in replacements {
        let mut updated = false;

        for line in &mut lines {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }

            if let Some((current_key, _)) = line.split_once('=') {
                if current_key.trim() == key {
                    *line = format!("{key}={value}");
                    updated = true;
                    break;
                }
            }
        }

        if !updated {
            lines.push(format!("{key}={value}"));
        }
    }

    write_volume_file(volume_path, relative_path, &(lines.join("\n") + "\n"))
}

fn validate_config_relative_path(relative_path: &str) -> Result<()> {
    if relative_path.trim().is_empty() {
        bail!("path cannot be empty");
    }

    Ok(())
}

/// Reads a text file of a server volume, `None` when it does not exist.
fn read_volume_file(volume_path: &Path, relative_path: &str) -> Result<Option<String>> {
    validate_config_relative_path(relative_path)?;

    let file = match volume_fs::open(volume_path, Path::new(relative_path), OpenMode::read()) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            let detail = error.to_string();
            return Err(error).with_context(|| {
                format!("failed to read {relative_path} (symlinks are refused): {detail}")
            });
        }
    };

    // The volume belongs to the tenant: never load an arbitrarily large file
    // into the daemon's memory.
    let size = file
        .metadata()
        .with_context(|| format!("failed to read {relative_path}"))?
        .len();

    if size > MAX_CONFIG_FILE_BYTES {
        warn!(
            path = relative_path,
            size,
            limit = MAX_CONFIG_FILE_BYTES,
            "refusing to parse an oversized config file"
        );
        bail!(
            "{relative_path} is too large to be updated ({size} bytes, limit {MAX_CONFIG_FILE_BYTES} bytes)."
        );
    }

    let mut contents = String::new();
    // `take` also bounds a file that grows after the size check.
    file.take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_string(&mut contents)
        .with_context(|| format!("failed to read {relative_path}"))?;

    if contents.len() as u64 > MAX_CONFIG_FILE_BYTES {
        warn!(
            path = relative_path,
            "config file grew past the size limit while being read"
        );
        bail!("{relative_path} is too large to be updated (limit {MAX_CONFIG_FILE_BYTES} bytes).");
    }

    Ok(Some(contents))
}

fn write_volume_file(volume_path: &Path, relative_path: &str, contents: &str) -> Result<()> {
    validate_config_relative_path(relative_path)?;

    let mode = OpenMode {
        create_parents: true,
        ..OpenMode::overwrite()
    };

    match volume_fs::open(volume_path, Path::new(relative_path), mode)
        .and_then(|mut file| file.write_all(contents.as_bytes()))
    {
        Ok(()) => Ok(()),
        Err(error) => {
            let detail = error.to_string();
            Err(error).with_context(|| {
                format!("failed to write {relative_path} (symlinks are refused): {detail}")
            })
        }
    }
}

fn interpolate_config_value(value: &str, server: &ManagedServerRecord) -> String {
    interpolate_runtime_string(value, server)
}

fn interpolate_runtime_string(value: &str, server: &ManagedServerRecord) -> String {
    let interpolated = value
        .replace(
            "{{server.memory_limit}}",
            &server.limits.memory_mib.to_string(),
        )
        .replace("{{server.disk_limit}}", &server.limits.disk_mib.to_string())
        .replace("{{server.cpu_limit}}", &server.limits.cpu_limit.to_string())
        .replace("{{server.id}}", &server.id.to_string())
        .replace(
            "{{server.build.default.port}}",
            &server.allocation.port.to_string(),
        )
        .replace("{{server.build.default.ip}}", &server.allocation.bind_ip)
        .replace(
            "{{server.build.default.host}}",
            server
                .allocation
                .ip_alias
                .as_deref()
                .unwrap_or(server.allocation.bind_ip.as_str()),
        );

    default_environment(&server.cargo)
        .into_iter()
        .fold(interpolated, |result, (key, value)| {
            result.replace(&format!("{{{{{key}}}}}"), &value)
        })
}

fn startup_matchers(config_startup: &str) -> Vec<String> {
    let trimmed = config_startup.trim();

    if trimmed.is_empty() || trimmed == "{}" {
        return Vec::new();
    }

    match serde_json::from_str::<Value>(trimmed) {
        Ok(value) => collect_string_values(&value),
        Err(_) => vec![trimmed.to_string()],
    }
}

fn collect_string_values(value: &Value) -> Vec<String> {
    match value {
        Value::String(value) => vec![value.clone()],
        Value::Array(values) => values.iter().flat_map(collect_string_values).collect(),
        Value::Object(values) => values.values().flat_map(collect_string_values).collect(),
        _ => Vec::new(),
    }
}

fn matches_startup(line: &str, matchers: &[String]) -> bool {
    matchers
        .iter()
        .any(|matcher| !matcher.is_empty() && line.contains(matcher))
}

fn ensure_server_boot_prerequisites(
    server: &ManagedServerRecord,
    volume_path: &Path,
) -> Result<()> {
    if cargo_has_feature(&server.cargo, "eula") {
        write_eula_file(volume_path)?;
    }

    Ok(())
}

fn cargo_has_feature(cargo: &ManagedServerCargo, feature: &str) -> bool {
    cargo.features.iter().any(|value| value == feature)
}

fn write_eula_file(volume_path: &Path) -> Result<()> {
    write_volume_file(volume_path, "eula.txt", "eula=true\n")
}

fn default_environment(cargo: &ManagedServerCargo) -> BTreeMap<String, String> {
    cargo
        .variables
        .iter()
        .map(|variable| {
            (
                variable.env_variable.clone(),
                variable.default_value.clone(),
            )
        })
        .collect()
}

fn runtime_environment(server: &ManagedServerRecord) -> BTreeMap<String, String> {
    let mut environment = default_environment(&server.cargo);

    environment.insert(
        "STARTUP".to_string(),
        interpolate_runtime_string(&server.cargo.startup_command, server),
    );
    environment.insert(
        "SERVER_MEMORY".to_string(),
        server.limits.memory_mib.to_string(),
    );
    environment.insert(
        "SERVER_CPU".to_string(),
        server.limits.cpu_limit.to_string(),
    );
    environment.insert(
        "SERVER_DISK".to_string(),
        server.limits.disk_mib.to_string(),
    );
    environment.insert("SERVER_IP".to_string(), server.allocation.bind_ip.clone());
    environment.insert(
        "SERVER_PORT".to_string(),
        server.allocation.port.to_string(),
    );

    environment
}

fn runtime_container_run_args(
    server: &ManagedServerRecord,
    volume_path: &Path,
    image: &str,
    docker: &DockerSection,
) -> Vec<String> {
    let mut args = vec![
        "run".to_string(),
        "-d".to_string(),
        "-i".to_string(),
        "--name".to_string(),
        runtime_container_name(server.id),
        // Images do not agree on the uid of their user, so the volume owner is
        // enforced. HOME is set for images that rely on their passwd entry.
        "--user".to_string(),
        CONTAINER_USER.to_string(),
        "-e".to_string(),
        "HOME=/home/container".to_string(),
        "--label".to_string(),
        format!("{SKYPORT_SERVER_ID_LABEL}={}", server.id),
        "-v".to_string(),
        format!("{}:/home/container", volume_path.display()),
        "-w".to_string(),
        "/home/container".to_string(),
        "--cap-drop=ALL".to_string(),
        "--security-opt=no-new-privileges".to_string(),
        docker.pids_limit_arg(),
        "-e".to_string(),
        format!("TZ={}", docker.timezone()),
    ];

    args.extend(docker.memory_args(server.limits.memory_mib));
    args.extend(docker.tmpfs_args());

    // Unbounded container logs would fill the Docker data directory.
    args.extend(docker.container_log_args());

    // Docker publishes TCP only unless told otherwise, and many games use UDP.
    for allocation in server.effective_allocations() {
        for protocol in ["tcp", "udp"] {
            args.push("-p".to_string());
            args.push(published_port(allocation, protocol));
        }
    }

    if server.limits.cpu_limit > 0 {
        args.push("--cpus".to_string());
        args.push(format!("{:.2}", server.limits.cpu_limit as f64 / 100.0));
    }

    if is_valid_cpuset(&server.limits.cpu_pinning) {
        args.push(format!(
            "--cpuset-cpus={}",
            server.limits.cpu_pinning.trim()
        ));
    }

    if server.limits.io_weight > 0 {
        args.push(format!(
            "--blkio-weight={}",
            server.limits.io_weight.clamp(10, 1000)
        ));
    }

    for mount in resolve_mounts(server, docker).0 {
        args.push("--mount".to_string());
        args.push(mount.docker_arg());
    }

    for (key, value) in runtime_environment(server) {
        args.push("-e".to_string());
        args.push(format!("{key}={value}"));
    }

    args.push(image.to_string());

    args
}

/// Whether `value` is a non-empty `--cpuset-cpus` list such as `0-3,6`.
fn is_valid_cpuset(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value.len() <= 256
        && value.split(',').all(|part| {
            let mut bounds = part.splitn(2, '-');
            let low = bounds.next().and_then(|cpu| cpu.parse::<u16>().ok());
            match (low, bounds.next()) {
                (Some(_), None) => true,
                (Some(low), Some(high)) => high.parse::<u16>().is_ok_and(|high| high >= low),
                _ => false,
            }
        })
}

#[derive(Debug, PartialEq, Eq)]
struct ResolvedMount {
    source: PathBuf,
    target: String,
    read_only: bool,
}

impl ResolvedMount {
    fn docker_arg(&self) -> String {
        let mut arg = format!(
            "type=bind,source={},target={}",
            self.source.display(),
            self.target
        );
        if self.read_only {
            arg.push_str(",readonly");
        }
        arg
    }
}

/// The mounts of `server` the node allows, and why each other one was
/// refused. A source must resolve (symlinks followed) to a directory or file
/// inside one of `docker.allowed_mounts`.
fn resolve_mounts(
    server: &ManagedServerRecord,
    docker: &DockerSection,
) -> (Vec<ResolvedMount>, Vec<String>) {
    let allowed: Vec<PathBuf> = docker
        .allowed_mounts
        .iter()
        .filter(|root| Path::new(root.as_str()).is_absolute())
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .collect();
    let mut mounts = Vec::new();
    let mut refusals = Vec::new();

    for mount in &server.mounts {
        match resolve_mount(mount, &allowed) {
            Ok(resolved) => mounts.push(resolved),
            Err(reason) => refusals.push(format!("Mount {} was skipped: {reason}", mount.target)),
        }
    }

    (mounts, refusals)
}

fn resolve_mount(
    mount: &crate::server_registry::ManagedServerMount,
    allowed: &[PathBuf],
) -> std::result::Result<ResolvedMount, &'static str> {
    // `--mount` separates its options with commas.
    let unsafe_path = |path: &str| path.contains([',', '"', '\n', '\0']);
    let target = mount.target.trim_end_matches('/');

    if unsafe_path(&mount.source) || unsafe_path(&mount.target) {
        return Err("paths may not contain commas, quotes or control characters.");
    }
    if !mount.target.starts_with('/')
        || Path::new(target)
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err("the target must be an absolute path without '..'.");
    }
    if target.is_empty() || target == "/home/container" {
        return Err("the target may not replace / or the server's own files.");
    }

    let source = std::fs::canonicalize(&mount.source)
        .map_err(|_| "the source does not exist on this node.")?;
    if !allowed.iter().any(|root| source.starts_with(root)) {
        return Err(
            "the source is not inside a directory this node allows (docker.allowed_mounts).",
        );
    }

    Ok(ResolvedMount {
        source,
        target: target.to_string(),
        read_only: mount.read_only,
    })
}

fn published_port(
    allocation: &crate::server_registry::ManagedServerAllocation,
    protocol: &str,
) -> String {
    format!(
        "{}:{}:{}/{protocol}",
        allocation.bind_ip, allocation.port, allocation.port
    )
}

/// Restrictions of the install container. It runs as root to install packages,
/// so it keeps only what `apt` and file ownership changes require.
fn install_container_limit_args(
    server: &ManagedServerRecord,
    docker: &DockerSection,
) -> Vec<String> {
    let memory_mib = server.limits.memory_mib.max(MIN_INSTALL_MEMORY_MIB);
    let mut args = vec![docker.pids_limit_arg(), format!("--memory={memory_mib}m")];

    if !server.cargo.requires_privileged {
        args.push("--cap-drop=ALL".to_string());
        // FOWNER: apt chmods files it has already handed to the `_apt` user.
        args.extend(
            ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"]
                .map(|capability| format!("--cap-add={capability}")),
        );
    }

    args
}

/// Why the install container of `server` may not run, if it asks for
/// `--privileged` and the node operator has not allowed that.
fn privileged_install_refusal(
    server: &ManagedServerRecord,
    docker: &DockerSection,
) -> Option<String> {
    (server.cargo.requires_privileged && !docker.allow_privileged_installs).then(|| {
        "Installation refused: this cargo requires a privileged install container, which this \
         node does not allow. The node operator can enable docker.allow_privileged_installs in \
         the daemon config."
            .to_string()
    })
}

fn normalize_shell_script(script: &str) -> String {
    script.replace("\r\n", "\n").replace('\r', "\n")
}

fn reset_install_log(volume_path: &Path) -> Result<()> {
    // A link left behind by the server is removed, never followed.
    volume_fs::remove_symlink_if_present(volume_path, Path::new(INSTALL_LOG))
        .with_context(|| format!("failed to remove symlink {INSTALL_LOG}"))?;

    write_volume_file(volume_path, INSTALL_LOG, "")
}

fn append_install_log(volume_path: &Path, source: &str, message: &str) -> Result<()> {
    let mut file = volume_fs::open(volume_path, Path::new(INSTALL_LOG), OpenMode::append())
        .context("failed to open the install log")?;

    writeln!(file, "[{source}] {message}").context("failed to write the install log")
}

async fn set_runtime_state(
    registry: &ServerRegistry,
    config: &DaemonConfig,
    server_id: u64,
    status: &str,
    container_id: Option<&str>,
    last_error: Option<&str>,
) -> Result<()> {
    registry.set_server_runtime(server_id, status, container_id, last_error)?;
    report_runtime_state(registry, config, server_id, status, last_error).await;

    Ok(())
}

/// Sends one server's state to the panel and records it as acknowledged when
/// the panel took it. A change the panel did not get stays unreported and is
/// sent again by [`report_unreported_states`].
async fn report_runtime_state(
    registry: &ServerRegistry,
    config: &DaemonConfig,
    server_id: u64,
    status: &str,
    last_error: Option<&str>,
) -> bool {
    match notify_panel_runtime_update(config, server_id, status, last_error).await {
        Ok(()) => {}
        Err(PanelNotifyError::Rejected(code)) => {
            // The panel refused this state for good (the server is gone, or
            // it is mid-transfer there); sending it again would not help.
            warn!(server_id, status, code, "panel refused runtime update");
        }
        Err(PanelNotifyError::Unreachable(error)) => {
            warn!(server_id, status, error = %error, "failed to notify panel about runtime update, will retry");
            return false;
        }
    }

    if let Err(error) = registry.mark_reported(server_id, status, last_error) {
        warn!(server_id, error = %error, "failed to record the reported runtime state");
    }

    true
}

/// How often states the panel has not acknowledged are sent again.
const REPORT_RETRY_INTERVAL: Duration = Duration::from_secs(15);

/// Sends every state of the node's servers that the panel has not
/// acknowledged: callbacks that failed, and changes made outside the
/// lifecycle worker (power actions, workflows) that never sent one. Stops at
/// the first unreachable panel so an outage costs one request per sweep.
pub(crate) async fn report_unreported_states(
    registry: &ServerRegistry,
    config: &DaemonConfig,
    node_id: u64,
) {
    let pending = match registry.list_unreported_for_node(node_id) {
        Ok(pending) => pending,
        Err(error) => {
            warn!(error = %error, "failed to list unreported server states");
            return;
        }
    };

    for (server_id, status, last_error) in pending {
        if !report_runtime_state(registry, config, server_id, &status, last_error.as_deref()).await
        {
            return;
        }
    }
}

#[derive(Debug)]
enum PanelNotifyError {
    /// The panel answered with a client error other than 429.
    Rejected(u16),
    /// No answer, a timeout, a server error or a 429: worth retrying.
    Unreachable(anyhow::Error),
}

/// The status the panel understands for a daemon status: the panel has no
/// `pending`, which the daemon uses for an install it has not started yet.
fn panel_status(status: &str) -> &str {
    match status {
        "pending" => "installing",
        other => other,
    }
}

async fn notify_panel_runtime_update(
    config: &DaemonConfig,
    server_id: u64,
    status: &str,
    last_error: Option<&str>,
) -> std::result::Result<(), PanelNotifyError> {
    let Some(daemon_secret) = config.panel.daemon_secret.as_deref() else {
        return Ok(());
    };

    let response = crate::http::client()
        .post(format!(
            "{}/api/daemon/servers/{server_id}/runtime",
            config.panel.url.trim_end_matches('/'),
        ))
        .bearer_auth(daemon_secret)
        .json(&json!({
            "uuid": config.daemon.uuid,
            "version": env!("CARGO_PKG_VERSION"),
            "protocol_version": crate::configuration::PROTOCOL_VERSION,
            "status": panel_status(status),
            "last_error": last_error,
        }))
        .send()
        .await
        .map_err(|error| PanelNotifyError::Unreachable(error.into()))?;

    let code = response.status();
    if code.is_success() {
        return Ok(());
    }
    if code.is_client_error() && code != reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Err(PanelNotifyError::Rejected(code.as_u16()));
    }

    Err(PanelNotifyError::Unreachable(anyhow!(
        "panel answered {code} to a runtime update"
    )))
}

fn resolve_volume_path(_config: &DaemonConfig, server: &ManagedServerRecord) -> Result<PathBuf> {
    managed_server_volume_path(server.id)
}

/// Whether `used_bytes` exceeds a disk limit of `disk_limit_mib` (0 means no
/// limit for the runtime check).
fn exceeds_disk_limit(used_bytes: u64, disk_limit_mib: u64) -> bool {
    disk_limit_mib > 0 && used_bytes / (1024 * 1024) > disk_limit_mib
}

/// Stops (never deletes data of) running servers whose volume grew past
/// their disk limit while running. Boot already refuses to start them.
async fn enforce_disk_limits(registry: &ServerRegistry, node_id: u64) {
    let servers = match registry.list_servers_for_node(node_id) {
        Ok(servers) => servers,
        Err(error) => {
            warn!(error = %error, "failed to list servers for the disk usage check");
            return;
        }
    };

    for server in servers {
        if !matches!(server.status.as_str(), "running" | "starting") || server.limits.disk_mib == 0
        {
            continue;
        }

        let Ok(volume_path) = managed_server_volume_path(server.id) else {
            continue;
        };
        let used_bytes = match tokio::task::spawn_blocking(move || directory_size(&volume_path))
            .await
        {
            Ok(Ok(used_bytes)) => used_bytes,
            Ok(Err(error)) => {
                warn!(server_id = server.id, error = %error, "failed to measure server disk usage");
                continue;
            }
            Err(_) => continue,
        };

        if !exceeds_disk_limit(used_bytes, server.limits.disk_mib) {
            continue;
        }

        let message = format!(
            "Server volume exceeds its disk limit (used {} MiB, limit {} MiB). Stopping the server; free up space before starting it again.",
            used_bytes / (1024 * 1024),
            server.limits.disk_mib,
        );
        warn!(
            server_id = server.id,
            used_bytes,
            limit_mib = server.limits.disk_mib,
            "server exceeded its disk limit, stopping it"
        );
        let _ = registry.append_console_message(server.id, "system", &message);

        if let Err(error) = crate::api::request_server_stop(registry, &server).await {
            warn!(server_id = server.id, error = %error, "failed to stop server over its disk limit");
        }
    }
}

fn ensure_disk_limit(path: &Path, disk_limit_mib: u64) -> Result<()> {
    let used_bytes = directory_size(path)?;
    let used_mib = used_bytes / (1024 * 1024);

    if used_mib > disk_limit_mib {
        bail!(
            "Server volume exceeds disk limit: used {} MiB, limit {} MiB.",
            used_mib,
            disk_limit_mib,
        );
    }

    Ok(())
}

fn directory_size(path: &Path) -> Result<u64> {
    if !path.exists() {
        return Ok(0);
    }

    let mut total = 0_u64;

    for entry in
        std::fs::read_dir(path).with_context(|| format!("failed to read {}", path.display()))?
    {
        let entry = entry?;
        let entry_path = entry.path();
        let metadata = std::fs::symlink_metadata(&entry_path)
            .with_context(|| format!("failed to read metadata for {}", entry_path.display()))?;

        if metadata.file_type().is_symlink() {
            continue;
        }

        if metadata.is_dir() {
            total += directory_size(&entry_path)?;
        } else {
            total += metadata.len();
        }
    }

    Ok(total)
}

fn select_runtime_image(server: &ManagedServerRecord) -> Result<String> {
    if let Some(image) = &server.docker_image {
        if server
            .cargo
            .docker_images
            .values()
            .any(|value| value == image)
        {
            return Ok(image.clone());
        }
    }

    if let Some(image) = highest_java_runtime_image(&server.cargo.docker_images) {
        return Ok(image);
    }

    server
        .cargo
        .docker_images
        .values()
        .next()
        .cloned()
        .ok_or_else(|| anyhow!("cargo does not define a runtime docker image"))
}

fn highest_java_runtime_image(images: &BTreeMap<String, String>) -> Option<String> {
    images
        .iter()
        .filter_map(|(label, image)| {
            parse_java_major_version(label).map(|version| (version, image))
        })
        .max_by_key(|(version, _)| *version)
        .map(|(_, image)| image.clone())
}

fn parse_java_major_version(label: &str) -> Option<u64> {
    label
        .split(|character: char| !character.is_ascii_digit())
        .find(|segment| !segment.is_empty())
        .and_then(|segment| segment.parse::<u64>().ok())
}

async fn runtime_container_is_running(server: &ManagedServerRecord) -> Result<bool> {
    let output = docker_command()
        .arg("inspect")
        .arg("-f")
        .arg("{{.State.Running}}")
        .arg(runtime_container_name(server.id))
        .docker_output()
        .await
        .context("failed to inspect runtime container")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);

        // A missing container simply is not running. Any other failure (for
        // example an unreachable docker daemon) is not an answer. The casing
        // of the message differs between docker versions.
        if is_missing_object_error(&stderr) {
            return Ok(false);
        }

        bail!("docker inspect failed: {}", stderr.trim());
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim() == "true")
}

fn is_missing_object_error(stderr: &str) -> bool {
    let stderr = stderr.to_ascii_lowercase();

    stderr.contains("no such object") || stderr.contains("no such container")
}

async fn runtime_container_id(server_id: u64) -> Result<Option<String>> {
    let output = docker_command()
        .arg("inspect")
        .arg("-f")
        .arg("{{.Id}}")
        .arg(runtime_container_name(server_id))
        .docker_output()
        .await
        .context("failed to inspect runtime container")?;

    if !output.status.success() {
        return Ok(None);
    }

    Ok(Some(
        String::from_utf8_lossy(&output.stdout).trim().to_string(),
    ))
}

async fn runtime_image_exists_locally(image: &str) -> bool {
    docker_command()
        .args(["image", "inspect", "--format", "{{.Id}}", image])
        .docker_output()
        .await
        .is_ok_and(|output| output.status.success())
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

async fn release_server_ports_if_occupied(server: &ManagedServerRecord) {
    let mut seen_ports = std::collections::HashSet::new();

    for allocation in server.effective_allocations() {
        if seen_ports.insert(allocation.port) {
            release_port_if_occupied(allocation.port).await;
        }
    }
}

/// Removes containers this daemon created but no longer tracks: runtime
/// containers labelled with a server id the registry does not know (the
/// server was deleted while the daemon was down), and install containers,
/// which cannot be running legitimately before the lifecycle loop starts.
/// Skipped when the registry has no servers at all, so a wiped or not yet
/// synced registry never takes running servers down. Returns the number of
/// containers removed.
async fn sweep_orphan_containers(registry: &ServerRegistry, node_id: u64) -> Result<usize> {
    let known: HashSet<u64> = registry
        .list_server_statuses_for_node(node_id)?
        .into_iter()
        .map(|(server_id, _)| server_id)
        .collect();
    if known.is_empty() {
        return Ok(0);
    }

    let mut orphans = Vec::new();
    for filter in [
        format!("label={SKYPORT_SERVER_ID_LABEL}"),
        "name=^skyport-install-".to_string(),
    ] {
        let output = docker_command()
            .args(["ps", "-a", "--filter", &filter, "--format"])
            .arg(format!(
                "{{{{.Names}}}}\t{{{{.Label \"{SKYPORT_SERVER_ID_LABEL}\"}}}}"
            ))
            .docker_output()
            .await
            .context("failed to list containers")?;
        if !output.status.success() {
            bail!(
                "docker ps failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        orphans.extend(orphan_containers(
            &String::from_utf8_lossy(&output.stdout),
            &known,
        ));
    }
    orphans.sort();
    orphans.dedup();

    let mut removed = 0;
    for name in orphans {
        let output = docker_command()
            .args(["rm", "-f", &name])
            .docker_output()
            .await;
        if output.is_ok_and(|output| output.status.success()) {
            info!(container = %name, "removed an orphaned container");
            removed += 1;
        } else {
            warn!(container = %name, "failed to remove an orphaned container");
        }
    }

    Ok(removed)
}

/// Picks orphans from `docker ps` lines of `<name>\t<server id label>`.
fn orphan_containers(listing: &str, known: &HashSet<u64>) -> Vec<String> {
    listing
        .lines()
        .filter_map(|line| {
            let (name, label) = line.trim().split_once('\t').unwrap_or((line.trim(), ""));
            let install = name.starts_with("skyport-install-");
            let runtime = name.starts_with("skyport-server-")
                && label
                    .trim()
                    .parse::<u64>()
                    .is_ok_and(|id| !known.contains(&id));
            (install || runtime).then(|| name.to_string())
        })
        .collect()
}

fn release_port_ps_args(port: u64) -> Vec<String> {
    vec![
        "ps".to_string(),
        "-aq".to_string(),
        "--filter".to_string(),
        format!("publish={port}"),
        "--filter".to_string(),
        format!("label={SKYPORT_SERVER_ID_LABEL}"),
    ]
}

fn occupied_port_ps_args(port: u64) -> Vec<String> {
    vec![
        "ps".to_string(),
        "-q".to_string(),
        "--filter".to_string(),
        format!("publish={port}"),
    ]
}

fn unmanaged_occupying_containers<'a>(
    occupying_stdout: &'a str,
    managed_ids: &HashSet<String>,
) -> Vec<&'a str> {
    occupying_stdout
        .lines()
        .map(str::trim)
        .filter(|id| !id.is_empty() && !managed_ids.contains(*id))
        .collect()
}

/// Find and force-remove any Skyport-managed Docker container that has bound
/// the given port. This handles stale containers from deleted servers or
/// crashed daemons that are still holding a port, without touching unrelated
/// containers on the host.
async fn release_port_if_occupied(port: u64) {
    // Scope the removal query to containers carrying `skyport.server_id` so
    // unrelated host or third-party containers binding the port are untouched.
    let output = docker_command()
        .args(release_port_ps_args(port))
        .docker_output()
        .await;

    let Ok(output) = output else {
        return;
    };

    if !output.status.success() {
        return;
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut managed_ids = HashSet::new();
    for container_id in stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        managed_ids.insert(container_id.to_string());
        let _ = docker_command()
            .args(["rm", "-f", container_id])
            .docker_output()
            .await;
    }

    let Ok(remaining) = docker_command()
        .args(occupied_port_ps_args(port))
        .docker_output()
        .await
    else {
        return;
    };

    if !remaining.status.success() {
        return;
    }

    let remaining_stdout = String::from_utf8_lossy(&remaining.stdout);
    for container_id in unmanaged_occupying_containers(&remaining_stdout, &managed_ids) {
        warn!(
            port,
            container_id,
            "port is occupied by an unmanaged container without label {SKYPORT_SERVER_ID_LABEL}; skipping removal"
        );
    }
}

async fn fix_volume_permissions(volume_path: &Path) {
    // On Linux, ensure the volume is owned by the user the runtime container
    // runs as, with permissions that let the process read and write files.
    // On macOS this is a no-op since Docker Desktop handles file sharing
    // differently.
    if !cfg!(target_os = "linux") {
        return;
    }

    let path = volume_path.to_string_lossy().to_string();

    let _ = tokio::process::Command::new("chown")
        .args(["-Rh", CONTAINER_USER, &path])
        .output()
        .await;

    // Ensure the directory itself is accessible
    let _ = tokio::process::Command::new("chmod")
        .args(["755", &path])
        .output()
        .await;
}

fn slugify_server_name(name: &str) -> String {
    let slug: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();

    let trimmed = slug.trim_matches('-').to_string();

    if trimmed.is_empty() {
        "server".to_string()
    } else {
        trimmed
    }
}

fn interconnect_network_name(interconnect_id: u64) -> String {
    format!("skyport-ic-{interconnect_id}")
}

async fn connect_interconnect_networks(
    registry: &ServerRegistry,
    server: &ManagedServerRecord,
    container_id: &str,
) {
    if server.interconnects.is_empty() {
        return;
    }

    let container_name = runtime_container_name(server.id);

    for ic in &server.interconnects {
        let network_name = interconnect_network_name(ic.id);

        // Create the network if it doesn't exist (ignore errors if it already exists).
        let _ = docker_command()
            .args(["network", "create", "--driver", "bridge", &network_name])
            .docker_output()
            .await;

        // Connect the container to the network with a human-friendly alias.
        let alias = slugify_server_name(&server.name);
        let result = docker_command()
            .args([
                "network",
                "connect",
                "--alias",
                &alias,
                &network_name,
                &container_name,
            ])
            .docker_output()
            .await;

        match result {
            Ok(output) if output.status.success() => {
                let _ = registry.append_console_message(
                    server.id,
                    "system",
                    &format!(
                        "Connected to private network '{}' (reachable as '{}')",
                        ic.name, alias
                    ),
                );
            }
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                if !stderr.contains("already exists") {
                    warn!(
                        server_id = server.id,
                        network = %ic.name,
                        container = %container_id,
                        error = %stderr,
                        "failed to connect container to interconnect network"
                    );
                }
            }
            Err(error) => {
                warn!(
                    server_id = server.id,
                    network = %ic.name,
                    error = %error,
                    "failed to run docker network connect"
                );
            }
        }
    }
}

fn runtime_container_name(server_id: u64) -> String {
    format!("skyport-server-{server_id}")
}

fn install_container_name(server_id: u64) -> String {
    format!("skyport-install-{server_id}")
}

async fn run_streaming_command(
    mut command: Command,
    registry: &ServerRegistry,
    server_id: u64,
    source: &str,
    cancellation: &CancellationToken,
    install_log_volume: Option<&Path>,
) -> Result<std::process::ExitStatus> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().context("failed to spawn docker command")?;
    let stdout = child.stdout.take().context("missing child stdout")?;
    let stderr = child.stderr.take().context("missing child stderr")?;
    let mut stdout_lines = BoundedLines::new(stdout);
    let mut stderr_lines = BoundedLines::new(stderr);
    let mut stdout_open = true;
    let mut stderr_open = true;

    // Read until both streams end: a command may close one stream and keep
    // writing to the other (e.g. a final error on stderr).
    while stdout_open || stderr_open {
        select! {
            _ = cancellation.cancelled() => {
                let _ = child.kill().await;
                return child.wait().await.context("failed to stop docker command");
            }
            line = stdout_lines.next_line(), if stdout_open => {
                match tolerate_invalid_utf8(line).context("failed to read command stdout")? {
                    Some(line) => {
                        registry.append_console_message(server_id, source, &line)?;
                        if let Some(volume_path) = install_log_volume {
                            if let Err(error) = append_install_log(volume_path, source, &line) {
                                warn!(server_id, error = %error, "failed to write the install log");
                            }
                        }
                    }
                    None => stdout_open = false,
                }
            }
            line = stderr_lines.next_line(), if stderr_open => {
                match tolerate_invalid_utf8(line).context("failed to read command stderr")? {
                    Some(line) => {
                        registry.append_console_message(server_id, source, &line)?;
                        if let Some(volume_path) = install_log_volume {
                            if let Err(error) = append_install_log(volume_path, source, &line) {
                                warn!(server_id, error = %error, "failed to write the install log");
                            }
                        }
                    }
                    None => stderr_open = false,
                }
            }
        }
    }

    child
        .wait()
        .await
        .context("failed to wait for docker command")
}

#[cfg(test)]
mod tests {
    mod docker_tests;
    mod fake_docker_tests;

    #[test]
    fn follower_claim_is_exclusive_and_released_on_drop() {
        let id = u64::MAX - 1;

        let first = super::claim_follower(id).expect("first claim");
        assert!(super::is_followed(id));
        assert!(super::claim_follower(id).is_none());

        drop(first);
        assert!(!super::is_followed(id));
        assert!(super::claim_follower(id).is_some());
    }

    #[test]
    fn invalid_utf8_lines_do_not_stop_the_stream() {
        let invalid = Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad"));
        let other = Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe"));

        assert_eq!(
            super::tolerate_invalid_utf8(invalid).unwrap().as_deref(),
            Some("[binary output skipped]")
        );
        assert!(super::tolerate_invalid_utf8(other).is_err());
        assert_eq!(
            super::tolerate_invalid_utf8(Ok(Some("ok".into())))
                .unwrap()
                .as_deref(),
            Some("ok")
        );
    }

    #[test]
    fn timeouts_and_unreachable_docker_are_transient() {
        let timeout = anyhow::Error::new(std::io::Error::new(std::io::ErrorKind::TimedOut, "slow"))
            .context("failed to inspect runtime container");
        let unreachable =
            anyhow::anyhow!("docker inspect failed: Cannot connect to the Docker daemon");
        let real = anyhow::anyhow!("failed to pull runtime image");

        assert!(super::is_transient_docker_error(&timeout));
        assert!(super::is_transient_docker_error(&unreachable));
        assert!(!super::is_transient_docker_error(&real));
    }

    #[test]
    fn missing_container_errors_are_recognised_whatever_the_casing() {
        assert!(super::is_missing_object_error(
            "Error: No such object: skyport-server-1"
        ));
        assert!(super::is_missing_object_error(
            "error: no such object: skyport-server-1"
        ));
        assert!(super::is_missing_object_error(
            "Error response from daemon: No such container: x"
        ));
        assert!(!super::is_missing_object_error(
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock"
        ));
    }

    #[test]
    fn offline_statuses_are_not_reconciled() {
        assert!(super::should_reconcile_status("running"));
        assert!(super::should_reconcile_status("starting"));
        assert!(!super::should_reconcile_status("offline"));
        assert!(!super::should_reconcile_status("install_failed"));
        assert!(!super::should_reconcile_status("transferring"));
        assert!(super::should_reconcile_status("pending"));
        assert!(super::should_reconcile_status("installing"));
        // An unknown status must never be mistaken for an install.
        assert!(!super::should_reconcile_status("suspended"));
        assert!(!super::should_reconcile_status(""));
    }

    #[test]
    fn a_second_crash_within_a_minute_stops_the_restarts() {
        let id = u64::MAX - 9;
        let start = std::time::Instant::now();
        assert_eq!(
            super::record_crash(id, start),
            super::CrashResponse::Restart
        );
        assert_eq!(
            super::record_crash(id, start + std::time::Duration::from_secs(30)),
            super::CrashResponse::GiveUp
        );
        // Giving up starts over: the next crash restarts again.
        assert_eq!(
            super::record_crash(id, start + std::time::Duration::from_secs(40)),
            super::CrashResponse::Restart
        );
        // Crashes far apart keep restarting.
        assert_eq!(
            super::record_crash(id, start + std::time::Duration::from_secs(200)),
            super::CrashResponse::Restart
        );
    }

    #[tokio::test]
    async fn in_flight_work_is_exclusive_and_cancellable() {
        let id = u64::MAX - 7;
        let token = tokio_util::sync::CancellationToken::new();
        let guard = super::claim_server(id, super::ServerWork::Reconcile, token.clone()).unwrap();
        assert_eq!(super::server_work(id), Some(super::ServerWork::Reconcile));
        assert!(
            super::claim_server(
                id,
                super::ServerWork::Reinstall,
                tokio_util::sync::CancellationToken::new()
            )
            .is_none()
        );

        // Work that never lets go makes the wait give up.
        assert!(!super::cancel_server_work(id, std::time::Duration::from_millis(150)).await);
        assert!(token.is_cancelled());

        // Work that winds down frees the server.
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            drop(guard);
        });
        assert!(super::cancel_server_work(id, std::time::Duration::from_secs(5)).await);
        assert_eq!(super::server_work(id), None);
        // Nothing in flight: nothing to wait for.
        assert!(super::cancel_server_work(id, std::time::Duration::from_millis(10)).await);
    }
    use super::*;
    use crate::server_registry::ServerRegistry;
    use tempfile::tempdir;

    #[test]
    fn startup_matchers_collect_string_values() {
        let matchers = startup_matchers(r#"{"done":")! For help, type "}"#);

        assert_eq!(matchers, vec![")! For help, type "]);
    }

    #[test]
    fn highest_java_runtime_image_uses_newest_java_label() {
        let images = BTreeMap::from([
            ("Java 25".to_string(), "java-25".to_string()),
            ("Java 11".to_string(), "java-11".to_string()),
            ("Java 21".to_string(), "java-21".to_string()),
        ]);

        assert_eq!(
            highest_java_runtime_image(&images),
            Some("java-25".to_string())
        );
    }

    #[test]
    fn select_runtime_image_prefers_the_server_override() {
        let mut server = sample_server();
        server.cargo.docker_images = BTreeMap::from([
            ("Java 21".to_string(), "java-21".to_string()),
            ("Java 17".to_string(), "java-17".to_string()),
        ]);
        server.docker_image = Some("java-17".to_string());

        assert_eq!(select_runtime_image(&server).unwrap(), "java-17");
    }

    #[test]
    fn daemon_console_text_uses_updated_boot_messages() {
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/server_lifecycle.rs"
        ));
        let removed_start_message = ["Starting server", " container..."].concat();
        let removed_config_action_message = ["Applied config file actions", " to"].concat();
        let system_source = ["\"system\"", ",\n        cancellation,"].concat();

        assert!(source.contains("All systems ready! Starting server..."));
        assert!(!source.contains(&removed_start_message));
        assert!(!source.contains(&removed_config_action_message));
        assert!(source.contains("Pulling runtime image {image}..."));
        assert!(source.contains("run_streaming_command("));
        assert!(source.contains(&system_source));
    }

    #[test]
    fn ensure_server_boot_prerequisites_accepts_eula_when_required() {
        let tempdir = tempdir().unwrap();
        let mut server = sample_server();
        server.cargo.features = vec!["eula".to_string()];

        ensure_server_boot_prerequisites(&server, tempdir.path()).unwrap();

        let eula = std::fs::read_to_string(tempdir.path().join("eula.txt")).unwrap();
        assert_eq!(eula, "eula=true\n");
    }

    #[test]
    fn properties_replacements_update_existing_and_new_keys() {
        let tempdir = tempdir().unwrap();
        let file = tempdir.path().join("server.properties");
        std::fs::write(&file, "server-ip=127.0.0.1\nmotd=Hello\n").unwrap();

        let replacements = BTreeMap::from([
            ("server-ip".to_string(), "0.0.0.0".to_string()),
            ("server-port".to_string(), "25565".to_string()),
        ]);

        apply_properties_replacements(tempdir.path(), "server.properties", &replacements).unwrap();

        let contents = std::fs::read_to_string(file).unwrap();
        assert!(contents.contains("server-ip=0.0.0.0"));
        assert!(contents.contains("server-port=25565"));
    }

    #[tokio::test]
    async fn config_file_actions_reject_paths_outside_the_server_volume() {
        let tempdir = tempdir().unwrap();
        let registry = ServerRegistry::new(tempdir.path().join("skyportd.db"));
        registry.initialize().unwrap();

        let mut server = sample_server();
        server.cargo.config_files =
            r#"{"../../host.properties":{"parser":"properties","find":{"motd":"Hello"}}}"#
                .to_string();

        let error = apply_config_file_actions(&registry, &server, tempdir.path())
            .await
            .expect_err("path traversal should be rejected")
            .to_string();

        assert!(error.contains("within the server volume"));
        assert!(!tempdir.path().join("../../host.properties").exists());
    }

    #[tokio::test]
    async fn file_parser_rewrites_matching_lines_and_keeps_their_prefix() {
        let tempdir = tempdir().unwrap();
        let registry = ServerRegistry::new(tempdir.path().join("skyportd.db"));
        registry.initialize().unwrap();
        let path = tempdir.path().join("config.yml");
        std::fs::write(
            &path,
            "# host: comment\nlisteners:\n- query_port: 25577\n  motd: hi\n  host: 0.0.0.0:25577\n",
        )
        .unwrap();

        let mut server = sample_server();
        server.cargo.config_files = r#"{"config.yml":{"parser":"file","find":{"host:":"host: 0.0.0.0:{{server.build.default.port}}","query_port:":"query_port: {{server.build.default.port}}"}}}"#.to_string();
        server.allocation.port = 25600;

        apply_config_file_actions(&registry, &server, tempdir.path())
            .await
            .unwrap();

        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "# host: comment\nlisteners:\n- query_port: 25600\n  motd: hi\n  host: 0.0.0.0:25600\n"
        );
    }

    #[tokio::test]
    async fn config_parser_refuses_oversized_files() {
        let tempdir = tempdir().unwrap();
        let registry = ServerRegistry::new(tempdir.path().join("skyportd.db"));
        registry.initialize().unwrap();
        let path = tempdir.path().join("server.properties");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(super::MAX_CONFIG_FILE_BYTES + 1).unwrap();
        drop(file);

        let mut server = sample_server();
        server.cargo.config_files =
            r#"{"server.properties":{"parser":"properties","find":{"server-port":"1"}}}"#
                .to_string();

        let error = apply_config_file_actions(&registry, &server, tempdir.path())
            .await
            .expect_err("oversized file must be refused")
            .to_string();

        assert!(error.contains("too large"), "{error}");
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            super::MAX_CONFIG_FILE_BYTES + 1,
            "the file must be left untouched"
        );

        // Right at the limit is still accepted.
        std::fs::File::create(&path)
            .unwrap()
            .set_len(super::MAX_CONFIG_FILE_BYTES)
            .unwrap();
        assert!(
            super::read_volume_file(tempdir.path(), "server.properties")
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn file_parser_leaves_a_missing_file_to_the_server() {
        let tempdir = tempdir().unwrap();
        let registry = ServerRegistry::new(tempdir.path().join("skyportd.db"));
        registry.initialize().unwrap();

        let mut server = sample_server();
        server.cargo.config_files =
            r#"{"config.yml":{"parser":"file","find":{"host:":"host: x"}}}"#.to_string();

        apply_config_file_actions(&registry, &server, tempdir.path())
            .await
            .unwrap();

        assert!(!tempdir.path().join("config.yml").exists());
    }

    #[test]
    fn runtime_interpolation_replaces_cargo_variable_placeholders() {
        let server = sample_server();

        assert_eq!(
            interpolate_runtime_string(&server.cargo.startup_command, &server),
            "java -jar server.jar",
        );
    }

    #[test]
    fn runtime_environment_includes_pterodactyl_style_values() {
        let server = sample_server();
        let environment = runtime_environment(&server);

        assert_eq!(
            environment.get("SERVER_JARFILE"),
            Some(&"server.jar".to_string())
        );
        assert_eq!(
            environment.get("STARTUP"),
            Some(&"java -jar server.jar".to_string())
        );
        assert_eq!(environment.get("SERVER_MEMORY"), Some(&"1024".to_string()));
        assert_eq!(environment.get("SERVER_CPU"), Some(&"100".to_string()));
        assert_eq!(environment.get("SERVER_DISK"), Some(&"10240".to_string()));
        assert_eq!(environment.get("SERVER_IP"), Some(&"0.0.0.0".to_string()));
        assert_eq!(environment.get("SERVER_PORT"), Some(&"25565".to_string()));
    }

    #[test]
    fn runtime_container_runs_as_the_volume_owner() {
        let args = runtime_container_run_args(
            &sample_server(),
            Path::new("/tmp/server"),
            "ghcr.io/example/runtime:latest",
            &crate::config::DockerSection::default(),
        );
        let image = args
            .iter()
            .position(|arg| arg == "ghcr.io/example/runtime:latest")
            .expect("image argument");
        let user = args
            .iter()
            .position(|arg| arg == "--user")
            .expect("user flag");

        // Docker options placed after the image would be passed to the container.
        assert!(user < image);
        assert_eq!(args[user + 1], super::CONTAINER_USER);
        assert!(
            args.windows(2)
                .any(|pair| pair == ["-e", "HOME=/home/container"])
        );
    }

    #[test]
    fn cpu_pinning_and_io_weight_become_docker_flags() {
        let mut server = sample_server();
        let docker = crate::config::DockerSection::default();
        let args = runtime_container_run_args(&server, Path::new("/tmp/server"), "image", &docker);
        assert!(
            !args
                .iter()
                .any(|arg| arg.starts_with("--cpuset-cpus") || arg.starts_with("--blkio-weight"))
        );

        server.limits.cpu_pinning = " 0-3,6 ".to_string();
        server.limits.io_weight = 5000;
        let args = runtime_container_run_args(&server, Path::new("/tmp/server"), "image", &docker);
        let image = args.iter().position(|arg| arg == "image").expect("image");
        let cpuset = args
            .iter()
            .position(|arg| arg == "--cpuset-cpus=0-3,6")
            .expect("cpuset flag");
        assert!(cpuset < image);
        assert!(args.iter().any(|arg| arg == "--blkio-weight=1000"));

        server.limits.cpu_pinning = "3-1".to_string();
        let args = runtime_container_run_args(&server, Path::new("/tmp/server"), "image", &docker);
        assert!(!args.iter().any(|arg| arg.starts_with("--cpuset-cpus")));
    }

    #[test]
    fn cpusets_are_validated() {
        for valid in ["0", "0-3", "0,2,4-7", " 1 "] {
            assert!(super::is_valid_cpuset(valid), "{valid}");
        }
        for invalid in ["", "a", "1-", "-1", "3-1", "0,,1", "0;rm", "1-2-3", "99999"] {
            assert!(!super::is_valid_cpuset(invalid), "{invalid}");
        }
    }

    #[test]
    fn mounts_must_resolve_inside_an_allowed_directory() {
        use crate::server_registry::ManagedServerMount;

        let root = tempfile::tempdir().expect("tempdir");
        let allowed = root.path().join("shared");
        let outside = root.path().join("private");
        std::fs::create_dir_all(allowed.join("maps")).expect("allowed dir");
        std::fs::create_dir_all(&outside).expect("outside dir");
        std::os::unix::fs::symlink(&outside, allowed.join("escape")).expect("symlink");

        let mount = |source: &std::path::Path, target: &str, read_only| ManagedServerMount {
            source: source.display().to_string(),
            target: target.to_string(),
            read_only,
        };
        let mut server = sample_server();
        server.mounts = vec![
            mount(&allowed.join("maps"), "/mnt/maps/", true),
            mount(&outside, "/mnt/private", false),
            mount(&allowed.join("escape"), "/mnt/escape", false),
            mount(&allowed.join("missing"), "/mnt/missing", false),
            mount(&allowed, "relative", false),
            mount(&allowed, "/mnt/../etc", false),
            mount(&allowed, "/home/container", false),
            mount(&allowed, "/", false),
            mount(&allowed, "/mnt/a,readonly=false", false),
        ];
        let docker = crate::config::DockerSection {
            allowed_mounts: vec![allowed.display().to_string(), "relative/dir".to_string()],
            ..Default::default()
        };

        let (mounts, refusals) = super::resolve_mounts(&server, &docker);
        let canonical_maps = std::fs::canonicalize(allowed.join("maps")).expect("canonical");
        assert_eq!(
            mounts,
            vec![super::ResolvedMount {
                source: canonical_maps.clone(),
                target: "/mnt/maps".to_string(),
                read_only: true
            }]
        );
        assert_eq!(refusals.len(), 8, "{refusals:?}");
        assert!(refusals[0].contains("not inside a directory"));
        assert!(refusals[1].contains("not inside a directory"));
        assert!(refusals[2].contains("does not exist"));

        let args = runtime_container_run_args(&server, Path::new("/tmp/server"), "image", &docker);
        let expected = format!(
            "type=bind,source={},target=/mnt/maps,readonly",
            canonical_maps.display()
        );
        assert!(
            args.windows(2)
                .any(|pair| pair[0] == "--mount" && pair[1] == expected),
            "{args:?}"
        );
        assert_eq!(args.iter().filter(|arg| *arg == "--mount").count(), 1);

        let (mounts, refusals) =
            super::resolve_mounts(&server, &crate::config::DockerSection::default());
        assert!(mounts.is_empty());
        assert_eq!(refusals.len(), 9);
    }

    #[test]
    fn runtime_container_args_keep_stdin_open_for_console_commands() {
        let server = sample_server();
        let args = runtime_container_run_args(
            &server,
            Path::new("/tmp/server"),
            "ghcr.io/example/runtime:latest",
            &crate::config::DockerSection::default(),
        );

        assert!(args.iter().any(|arg| arg == "-i"));
        assert_eq!(args.first(), Some(&"run".to_string()));
        assert!(
            args.iter()
                .any(|arg| arg == "ghcr.io/example/runtime:latest")
        );
    }

    #[test]
    fn runtime_container_publishes_tcp_and_udp_with_restrictions() {
        let server = sample_server();
        let args = runtime_container_run_args(
            &server,
            Path::new("/tmp/server"),
            "image",
            &crate::config::DockerSection::default(),
        );
        let port = server.allocation.port;
        let address = format!("{}:{port}:{port}", server.allocation.bind_ip);

        for protocol in ["tcp", "udp"] {
            let published = format!("{address}/{protocol}");
            assert!(
                args.windows(2)
                    .any(|pair| pair[0] == "-p" && pair[1] == published)
            );
        }
        assert!(args.contains(&"--cap-drop=ALL".to_string()));
        assert!(args.contains(&"--security-opt=no-new-privileges".to_string()));
    }

    #[test]
    fn runtime_container_gets_the_node_container_limits() {
        let server = sample_server();
        let docker = crate::config::DockerSection {
            container_timezone: "Europe/Berlin".to_string(),
            ..crate::config::DockerSection::default()
        };

        let args = runtime_container_run_args(&server, Path::new("/tmp/server"), "image", &docker);
        let memory = server.limits.memory_mib;

        assert!(args.contains(&format!("--memory={memory}m")));
        assert!(args.contains(&format!("--memory-swap={memory}m")));
        assert!(
            args.windows(2)
                .any(|pair| pair[0] == "--tmpfs" && pair[1].starts_with("/tmp:"))
        );
        assert!(args.contains(&"--pids-limit=4096".to_string()));
        assert!(
            args.windows(2)
                .any(|pair| pair[0] == "-e" && pair[1] == "TZ=Europe/Berlin")
        );
        assert_eq!(args.last().map(String::as_str), Some("image"));
    }

    #[test]
    fn runtime_container_publishes_extra_allocations_without_duplicates() {
        let mut server = sample_server();
        server.allocations = vec![
            server.allocation.clone(),
            crate::server_registry::ManagedServerAllocation {
                id: 2,
                bind_ip: "0.0.0.0".to_string(),
                port: 25566,
                ip_alias: None,
            },
            crate::server_registry::ManagedServerAllocation {
                id: 3,
                bind_ip: "127.0.0.1".to_string(),
                port: 25567,
                ip_alias: None,
            },
        ];

        let args = runtime_container_run_args(
            &server,
            Path::new("/tmp/server"),
            "image",
            &crate::config::DockerSection::default(),
        );

        for expected in [
            "0.0.0.0:25565:25565/tcp",
            "0.0.0.0:25565:25565/udp",
            "0.0.0.0:25566:25566/tcp",
            "0.0.0.0:25566:25566/udp",
            "127.0.0.1:25567:25567/tcp",
            "127.0.0.1:25567:25567/udp",
        ] {
            let count = args
                .windows(2)
                .filter(|pair| pair[0] == "-p" && pair[1] == expected)
                .count();
            assert_eq!(count, 1, "expected exactly one -p {expected}");
        }
    }

    #[test]
    fn install_container_keeps_only_the_capabilities_apt_needs() {
        let mut server = sample_server();
        server.limits.memory_mib = 512;

        let args =
            super::install_container_limit_args(&server, &crate::config::DockerSection::default());

        assert!(args.contains(&"--cap-add=FOWNER".to_string()));
        assert!(args.contains(&"--memory=2048m".to_string()));
        assert!(!args.iter().any(|arg| arg.contains("NET_ADMIN")
            || arg.contains("SYS_PTRACE")
            || arg.contains("unconfined")));

        server.cargo.requires_privileged = true;
        let privileged =
            super::install_container_limit_args(&server, &crate::config::DockerSection::default());
        assert!(!privileged.iter().any(|arg| arg.starts_with("--cap-")));
    }

    #[cfg(unix)]
    #[test]
    fn daemon_writes_never_follow_links_planted_in_the_volume() {
        use std::os::unix::fs::symlink;

        let volume = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let target = outside.path().join("host-file");
        std::fs::write(&target, "host").unwrap();
        for name in ["eula.txt", "server.properties", "config.yml", "install.log"] {
            symlink(&target, volume.path().join(name)).unwrap();
        }
        let replacements = BTreeMap::from([("host".to_string(), "changed".to_string())]);

        super::write_eula_file(volume.path()).expect_err("eula link");
        apply_properties_replacements(volume.path(), "server.properties", &replacements)
            .expect_err("properties link");
        super::apply_line_replacements(volume.path(), "config.yml", &replacements)
            .expect_err("config link");
        append_install_log(volume.path(), "system", "line").expect_err("log link");
        reset_install_log(volume.path()).unwrap();

        assert_eq!(std::fs::read_to_string(target).unwrap(), "host");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn config_file_actions_and_eula_reject_nested_dangling_and_relative_symlinks() {
        use std::os::unix::fs::symlink;

        let volume = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let registry = ServerRegistry::new(volume.path().join("skyportd.db"));
        registry.initialize().unwrap();

        let outside_dir = outside.path().join("etc");
        std::fs::create_dir_all(&outside_dir).unwrap();
        let outside_prop = outside_dir.join("server.properties");
        let outside_cfg = outside_dir.join("config.yml");
        std::fs::write(&outside_prop, "motd=host\n").unwrap();
        std::fs::write(&outside_cfg, "host: original\n").unwrap();

        // Symlinked directory inside the volume pointing outside.
        symlink(&outside_dir, volume.path().join("configs")).unwrap();

        let mut server = sample_server();
        server.cargo.config_files = r#"{
            "configs/server.properties":{"parser":"properties","find":{"motd":"owned"}},
            "configs/config.yml":{"parser":"file","find":{"host:":"host: owned"}}
        }"#
        .to_string();

        apply_config_file_actions(&registry, &server, volume.path())
            .await
            .expect_err("symlinked parent dir must be rejected");
        assert_eq!(
            std::fs::read_to_string(&outside_prop).unwrap(),
            "motd=host\n"
        );
        assert_eq!(
            std::fs::read_to_string(&outside_cfg).unwrap(),
            "host: original\n"
        );

        // Dangling symlink for eula.txt and config file must not create targets.
        let dangling_eula = outside.path().join("created-eula");
        let dangling_prop = outside.path().join("created-prop");
        symlink(&dangling_eula, volume.path().join("eula.txt")).unwrap();
        symlink(&dangling_prop, volume.path().join("new.properties")).unwrap();

        super::write_eula_file(volume.path()).expect_err("dangling eula symlink");
        server.cargo.config_files =
            r#"{"new.properties":{"parser":"properties","find":{"motd":"owned"}}}"#.to_string();
        apply_config_file_actions(&registry, &server, volume.path())
            .await
            .expect_err("dangling config symlink");

        assert!(!dangling_eula.exists());
        assert!(!dangling_prop.exists());

        // Relative symlink traversal must also be refused.
        std::fs::remove_file(volume.path().join("eula.txt")).unwrap();
        symlink("../outside-relative", volume.path().join("eula.txt")).unwrap();
        super::write_eula_file(volume.path()).expect_err("relative symlink");
    }

    #[tokio::test]
    async fn config_file_actions_reject_empty_whitespace_and_trailing_slash_paths() {
        let volume = tempdir().unwrap();
        let registry = ServerRegistry::new(volume.path().join("skyportd.db"));
        registry.initialize().unwrap();

        for bad_path in ["", "   ", "/etc/passwd", "configs/"] {
            let mut server = sample_server();
            server.cargo.config_files = serde_json::json!({
                bad_path: {
                    "parser": "properties",
                    "find": { "motd": "Hello" }
                }
            })
            .to_string();

            apply_config_file_actions(&registry, &server, volume.path())
                .await
                .expect_err("invalid relative path must be rejected");
        }
    }

    #[cfg(unix)]
    #[test]
    fn directory_size_ignores_symlinks_to_outside_paths() {
        use std::os::unix::fs::symlink;

        let volume = tempdir().unwrap();
        let outside = tempdir().unwrap();
        std::fs::write(outside.path().join("big.bin"), vec![b'a'; 4096]).unwrap();
        std::fs::write(volume.path().join("local.txt"), b"hello").unwrap();
        symlink(outside.path(), volume.path().join("escape_dir")).unwrap();
        symlink(
            outside.path().join("big.bin"),
            volume.path().join("escape_file"),
        )
        .unwrap();

        let size = super::directory_size(volume.path()).unwrap();
        assert_eq!(size, 5);
    }

    fn sample_server() -> ManagedServerRecord {
        ManagedServerRecord {
            id: 1,
            node_id: 1,
            name: "Paper".to_string(),
            status: "offline".to_string(),
            volume_path: "volumes/1".to_string(),
            created_at: "2026-04-06T00:00:00Z".to_string(),
            updated_at: "2026-04-06T00:00:00Z".to_string(),
            docker_image: None,
            allocation: crate::server_registry::ManagedServerAllocation {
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
            user: crate::server_registry::ManagedServerUser {
                id: 1,
                name: "Test".to_string(),
                email: "test@example.com".to_string(),
            },
            limits: crate::server_registry::ManagedServerLimits {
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
                startup_command: "java -jar {{SERVER_JARFILE}}".to_string(),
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
                variables: vec![crate::server_registry::ManagedServerVariable {
                    name: "Server Jar File".to_string(),
                    description: "".to_string(),
                    env_variable: "SERVER_JARFILE".to_string(),
                    default_value: "server.jar".to_string(),
                    user_viewable: true,
                    user_editable: true,
                    rules: "required".to_string(),
                    field_type: "text".to_string(),
                }],
                definition: Value::Null,
            },
        }
    }

    #[tokio::test]
    async fn offline_servers_with_last_error_do_not_reconcile_automatically() {
        let config = DaemonConfig {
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
                daemon_callback_token: None,
                node_id: Some(1),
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
        };
        let mut server = sample_server();
        server.last_error = Some("Server exited before startup completed.".to_string());

        assert!(!should_reconcile(&server, &config).await);
    }

    #[test]
    fn reconciliation_failures_only_mark_install_failed_during_installation() {
        assert_eq!(reconciliation_failure_status("pending"), "install_failed");
        assert_eq!(
            reconciliation_failure_status("installing"),
            "install_failed"
        );
        assert_eq!(reconciliation_failure_status("offline"), "offline");
        assert_eq!(reconciliation_failure_status("starting"), "offline");
        assert_eq!(reconciliation_failure_status("running"), "offline");
    }

    #[test]
    fn privileged_installs_are_refused_unless_the_operator_allows_them() {
        let mut server = sample_server();
        let mut docker = crate::config::DockerSection::default();

        assert!(super::privileged_install_refusal(&server, &docker).is_none());

        server.cargo.requires_privileged = true;
        let refusal = super::privileged_install_refusal(&server, &docker).expect("refused");
        assert!(refusal.contains("allow_privileged_installs"));

        docker.allow_privileged_installs = true;
        assert!(super::privileged_install_refusal(&server, &docker).is_none());
    }

    #[test]
    fn runtime_disk_limit_check_treats_zero_as_unlimited() {
        const MIB: u64 = 1024 * 1024;

        assert!(!super::exceeds_disk_limit(100 * MIB, 100));
        assert!(!super::exceeds_disk_limit(100 * MIB + MIB - 1, 100));
        assert!(super::exceeds_disk_limit(101 * MIB, 100));
        assert!(!super::exceeds_disk_limit(u64::MAX, 0));
    }

    #[test]
    fn runtime_container_logs_are_rotated() {
        let args = runtime_container_run_args(
            &sample_server(),
            Path::new("/tmp/server"),
            "image",
            &crate::config::DockerSection::default(),
        );
        let image = args.iter().position(|arg| arg == "image").unwrap();
        let max_size = args
            .iter()
            .position(|arg| arg == "--log-opt=max-size=10m")
            .expect("max-size");

        assert!(max_size < image);
        assert!(args.contains(&"--log-driver=json-file".to_string()));
        assert!(args.contains(&"--log-opt=max-file=3".to_string()));
    }

    #[test]
    fn directory_size_returns_zero_for_missing_paths() {
        let tempdir = tempdir().unwrap();
        let missing = tempdir.path().join("missing");

        assert_eq!(directory_size(&missing).unwrap(), 0);
    }

    #[test]
    fn normalize_shell_script_removes_windows_line_endings() {
        assert_eq!(
            normalize_shell_script("echo test\r\nif true; then\r\n  echo ok\r\nfi\r\n"),
            "echo test\nif true; then\n  echo ok\nfi\n",
        );
    }

    #[test]
    fn append_install_log_writes_prefixed_lines() {
        let tempdir = tempdir().unwrap();
        let log_path = tempdir.path().join("install.log");

        reset_install_log(tempdir.path()).unwrap();
        append_install_log(tempdir.path(), "system", "Preparing volume directory...").unwrap();
        append_install_log(tempdir.path(), "install", "Downloading files...").unwrap();

        let contents = std::fs::read_to_string(log_path).unwrap();
        assert!(contents.contains("[system] Preparing volume directory..."));
        assert!(contents.contains("[install] Downloading files..."));
    }

    #[test]
    fn release_port_ps_args_scopes_to_skyport_server_id_label() {
        let args = super::release_port_ps_args(25565);

        assert_eq!(args.first().map(String::as_str), Some("ps"));
        assert!(args.iter().any(|arg| arg == "-aq"));
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--filter", "publish=25565"])
        );
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--filter", "label=skyport.server_id"])
        );

        let server = sample_server();
        let run_args = runtime_container_run_args(
            &server,
            Path::new("/tmp/server"),
            "image",
            &crate::config::DockerSection::default(),
        );
        let expected_label = format!("skyport.server_id={}", server.id);
        assert!(
            run_args
                .windows(2)
                .any(|pair| pair[0] == "--label" && pair[1] == expected_label)
        );
    }

    #[test]
    fn unmanaged_occupying_containers_excludes_managed_ids() {
        let managed = HashSet::from(["abc123def456".to_string()]);
        let occupying = "abc123def456\n\n  999888777666 \n";

        assert_eq!(
            super::unmanaged_occupying_containers(occupying, &managed),
            vec!["999888777666"]
        );
    }

    fn test_lifecycle_config(node_id: Option<u64>) -> DaemonConfig {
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
                daemon_callback_token: None,
                node_id,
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

    #[tokio::test]
    async fn should_reconcile_and_reconcile_server_skip_servers_with_active_transfer() {
        let tempdir = tempdir().unwrap();
        let registry = ServerRegistry::new(tempdir.path().join("registry.db"));
        registry.initialize().unwrap();
        let config = test_lifecycle_config(Some(1));

        for (idx, status) in ["running", "starting"].iter().enumerate() {
            let server_id = 991_001 + idx as u64;
            let mut server = sample_server();
            server.id = server_id;
            server.node_id = 1;
            server.status = (*status).to_string();
            registry.upsert_server(&server).unwrap();

            assert!(should_reconcile(&server, &config).await);

            let _guard = crate::api::register_test_active_transfer(server_id, 880_000 + server_id);
            assert!(
                !should_reconcile(&server, &config).await,
                "should_reconcile must return false for {status} server during active transfer"
            );

            reconcile_server(
                registry.clone(),
                server.clone(),
                config.clone(),
                CancellationToken::new(),
            )
            .await
            .expect("reconcile_server must skip without invoking docker when transfer is active");

            assert_eq!(
                registry.get_server_status(server_id).unwrap().as_deref(),
                Some(*status)
            );
            assert!(
                registry
                    .recent_console_messages(server_id, 50)
                    .unwrap()
                    .is_empty(),
                "skipped reconciliation must not append console messages"
            );

            drop(_guard);
            assert!(should_reconcile(&server, &config).await);
        }

        // Mismatched node_id also skips reconciliation.
        let mut wrong_node_server = sample_server();
        wrong_node_server.id = 991_010;
        wrong_node_server.node_id = 2;
        wrong_node_server.status = "running".to_string();
        assert!(!should_reconcile(&wrong_node_server, &config).await);
    }

    #[test]
    fn is_server_transferring_detects_transferring_status_and_active_transfer() {
        let tempdir = tempdir().unwrap();
        let registry = ServerRegistry::new(tempdir.path().join("registry.db"));
        registry.initialize().unwrap();

        let server_id = 991_003;
        let mut server = sample_server();
        server.id = server_id;
        server.status = "running".to_string();
        registry.upsert_server(&server).unwrap();

        assert!(!is_server_transferring(&registry, server_id).unwrap());

        // Status == "transferring" in registry without an entry in TransferManager.
        registry
            .set_server_runtime(server_id, "transferring", None, None)
            .unwrap();
        assert!(is_server_transferring(&registry, server_id).unwrap());

        // Status == "running" in registry WITH an active transfer in TransferManager.
        registry
            .set_server_runtime(server_id, "running", None, None)
            .unwrap();
        assert!(!is_server_transferring(&registry, server_id).unwrap());

        let guard = crate::api::register_test_active_transfer(server_id, 880_003);
        assert!(is_server_transferring(&registry, server_id).unwrap());

        drop(guard);
        assert!(!is_server_transferring(&registry, server_id).unwrap());
    }

    #[tokio::test]
    async fn boot_server_skips_when_server_is_transferring() {
        let tempdir = tempdir().unwrap();
        let registry = ServerRegistry::new(tempdir.path().join("registry.db"));
        registry.initialize().unwrap();
        let config = test_lifecycle_config(Some(1));

        let server_id = 991_004;
        let mut server = sample_server();
        server.id = server_id;
        server.status = "transferring".to_string();
        registry.upsert_server(&server).unwrap();

        boot_server(&registry, &mut server, &config, &CancellationToken::new())
            .await
            .expect("boot_server must return early when status is transferring");
        assert!(
            registry
                .recent_console_messages(server_id, 50)
                .unwrap()
                .is_empty()
        );

        server.status = "offline".to_string();
        registry.upsert_server(&server).unwrap();
        let _guard = crate::api::register_test_active_transfer(server_id, 880_004);

        boot_server(&registry, &mut server, &config, &CancellationToken::new())
            .await
            .expect("boot_server must return early when active transfer exists");
        assert!(
            registry
                .recent_console_messages(server_id, 50)
                .unwrap()
                .is_empty()
        );
    }
}
