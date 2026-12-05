use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use reqwest::Client;
use tokio::select;
use tokio::sync::{Mutex, watch};
use tokio::time::{self, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use url::{Host, Url};

use crate::api::send_command_to_server;
use crate::config::DaemonConfig;
use crate::server_registry::{
    ManagedServerRecord, ManagedServerWorkflow, ManagedServerWorkflowStep, ServerRegistry,
};

/// Tracks per-workflow state between ticks.
struct WorkflowState {
    /// workflow_id -> when the daemon first saw it. A schedule trigger waits a
    /// full interval from here before its first run.
    first_seen: HashMap<u64, u64>,
    last_server_status: Option<String>,
    cooldowns: HashMap<u64, u64>, // workflow_id -> last_trigger_time
}

impl WorkflowState {
    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

pub struct WorkflowService {
    config_rx: watch::Receiver<DaemonConfig>,
    server_registry: ServerRegistry,
    cancellation: CancellationToken,
}

impl WorkflowService {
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
        let mut interval = time::interval(Duration::from_secs(5));
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

        // Per-server workflow state, owned by at most one evaluation task at
        // a time.
        let mut states: HashMap<u64, Arc<Mutex<WorkflowState>>> = HashMap::new();
        let in_flight = InFlight::default();

        info!("workflow engine started");

        loop {
            select! {
                _ = self.cancellation.cancelled() => {
                    info!("workflow engine stopping");
                    break;
                }
                _ = interval.tick() => {
                    let config = self.config_rx.borrow().clone();
                    let Some(node_id) = config.panel.node_id else {
                        continue;
                    };

                    let servers = match self.server_registry.list_servers_for_node(node_id) {
                        Ok(servers) => servers,
                        Err(_) => continue,
                    };

                    states.retain(|id, _| servers.iter().any(|server| server.id == *id));

                    for server in servers {
                        if server.workflows.is_empty() {
                            continue;
                        }

                        let state = Arc::clone(states.entry(server.id).or_insert_with(|| {
                            Arc::new(Mutex::new(WorkflowState {
                                first_seen: HashMap::new(),
                                last_server_status: Some(server.status.clone()),
                                cooldowns: HashMap::new(),
                            }))
                        }));

                        // Each server is evaluated in its own task so a slow
                        // workflow (delays, unresponsive containers, slow
                        // webhooks) only delays that server. A server whose
                        // previous evaluation is still running is skipped.
                        let config = config.clone();
                        let registry = self.server_registry.clone();
                        let cancellation = self.cancellation.clone();
                        in_flight.spawn_exclusive(server.id, async move {
                            select! {
                                _ = cancellation.cancelled() => {}
                                _ = evaluate_server_workflows(&config, &registry, &server, &state) => {}
                            }
                        });
                    }
                }
            }
        }

        Ok(())
    }
}

/// Servers with a workflow evaluation task currently running.
#[derive(Clone, Default)]
struct InFlight(Arc<std::sync::Mutex<HashSet<u64>>>);

struct InFlightGuard {
    in_flight: InFlight,
    server_id: u64,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.in_flight.lock().remove(&self.server_id);
    }
}

impl InFlight {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashSet<u64>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Spawns `task` for `server_id` unless one is already running for that
    /// server. Returns whether it was spawned.
    fn spawn_exclusive<F>(&self, server_id: u64, task: F) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if !self.lock().insert(server_id) {
            return false;
        }

        let guard = InFlightGuard {
            in_flight: self.clone(),
            server_id,
        };

        tokio::spawn(async move {
            let _guard = guard;
            task.await;
        });

        true
    }
}

async fn evaluate_server_workflows(
    config: &DaemonConfig,
    registry: &ServerRegistry,
    server: &ManagedServerRecord,
    state: &Mutex<WorkflowState>,
) {
    let mut state = state.lock().await;

    for workflow in &server.workflows {
        if let Err(error) = evaluate_workflow(config, registry, server, workflow, &mut state).await
        {
            debug!(
                server_id = server.id,
                workflow_id = workflow.id,
                error = %error,
                "workflow evaluation failed"
            );
        }
    }

    state.last_server_status = Some(server.status.clone());
}

/// How long a webhook host may take to resolve.
const WEBHOOK_DNS_TIMEOUT: Duration = Duration::from_secs(5);
const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(10);

/// Whether `ip` is a publicly routable unicast address. Everything else
/// (loopback, private, link-local, CGNAT, multicast, documentation, IPv4
/// embedded in IPv6, ...) is refused as a webhook target.
fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => is_public_ipv6(ip),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();

    !(a == 0 // 0.0.0.0/8 "this network"
        || a == 10 // 10.0.0.0/8 private
        || (a == 100 && (64..128).contains(&b)) // 100.64.0.0/10 CGNAT
        || a == 127 // loopback
        || (a == 169 && b == 254) // link-local, cloud metadata
        || (a == 172 && (16..32).contains(&b)) // 172.16.0.0/12 private
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // 192.0.2.0/24 TEST-NET-1
        || (a == 192 && b == 88 && c == 99) // 192.88.99.0/24 6to4 relay
        || (a == 192 && b == 168) // 192.168.0.0/16 private
        || (a == 198 && (18..20).contains(&b)) // 198.18.0.0/15 benchmarking
        || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 TEST-NET-3
        || a >= 224) // multicast 224/4, reserved 240/4, broadcast
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    let in_prefix = |prefix: [u16; 8], bits: u32| {
        let value = u128::from(ip);
        let prefix = u128::from(Ipv6Addr::from(prefix));
        let mask = if bits == 0 {
            0
        } else {
            u128::MAX << (128 - bits)
        };
        value & mask == prefix & mask
    };

    !(ip.is_unspecified()
        || ip.is_loopback()
        || in_prefix([0, 0, 0, 0, 0, 0xffff, 0, 0], 96) // ::ffff:0:0/96 IPv4-mapped
        || in_prefix([0; 8], 96) // ::/96 IPv4-compatible (deprecated)
        || in_prefix([0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96) // NAT64 well-known prefix
        || in_prefix([0x64, 0xff9b, 1, 0, 0, 0, 0, 0], 48) // NAT64 local-use
        || in_prefix([0x100, 0, 0, 0, 0, 0, 0, 0], 64) // discard-only
        || in_prefix([0x2001, 0, 0, 0, 0, 0, 0, 0], 32) // Teredo (embeds IPv4)
        || in_prefix([0x2001, 2, 0, 0, 0, 0, 0, 0], 48) // benchmarking
        || in_prefix([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32) // documentation
        || in_prefix([0x2002, 0, 0, 0, 0, 0, 0, 0], 16) // 6to4 (embeds IPv4)
        || in_prefix([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20) // documentation
        || segments[0] & 0xfe00 == 0xfc00 // fc00::/7 unique local
        || segments[0] & 0xffc0 == 0xfe80 // fe80::/10 link-local
        || segments[0] & 0xffc0 == 0xfec0 // fec0::/10 site-local (deprecated)
        || segments[0] & 0xff00 == 0xff00) // ff00::/8 multicast
}

/// A webhook URL whose host has been resolved and vetted. Requests must go to
/// `addrs` and nowhere else.
#[derive(Debug)]
pub(crate) struct WebhookTarget {
    pub(crate) url: Url,
    /// Set when the host is a domain: the vetted addresses it is pinned to.
    pinned: Option<(String, Vec<SocketAddr>)>,
}

/// Parses and resolves a webhook URL. Unless `allow_private`, every address
/// the host resolves to must be public; resolution failures are refused
/// (fail closed).
async fn vet_webhook_url(url: &str, allow_private: bool) -> Result<WebhookTarget> {
    vet_outbound_url(
        url,
        allow_private,
        "webhook",
        "daemon.allow_private_webhooks",
    )
    .await
}

/// Vets any URL the daemon is asked to contact on a tenant's behalf: http or
/// https only, and (unless `allow_private`) every resolved address public.
/// `what` names the URL in errors and `setting` is the config key that lifts
/// the private-address restriction.
pub(crate) async fn vet_outbound_url(
    url: &str,
    allow_private: bool,
    what: &str,
    setting: &str,
) -> Result<WebhookTarget> {
    let url = Url::parse(url).with_context(|| format!("invalid {what} URL"))?;

    if !matches!(url.scheme(), "http" | "https") {
        bail!("{what} URL must use http or https");
    }

    let port = url
        .port_or_known_default()
        .with_context(|| format!("{what} URL is missing a port"))?;
    let private_error = || {
        anyhow!(
            "{what} URL targets a private or internal address. \
             Set {setting}=true in config to allow this."
        )
    };

    let (domain, addrs) = match url
        .host()
        .with_context(|| format!("{what} URL missing host"))?
    {
        Host::Ipv4(ip) => (None, vec![SocketAddr::new(IpAddr::V4(ip), port)]),
        Host::Ipv6(ip) => (None, vec![SocketAddr::new(IpAddr::V6(ip), port)]),
        Host::Domain(domain) => {
            let domain = domain.to_string();
            let lookup = domain.clone();
            let resolved = time::timeout(
                WEBHOOK_DNS_TIMEOUT,
                tokio::task::spawn_blocking(move || {
                    (lookup.as_str(), port)
                        .to_socket_addrs()
                        .map(Iterator::collect::<Vec<_>>)
                }),
            )
            .await
            .with_context(|| format!("{what} host resolution timed out"))?
            .with_context(|| format!("{what} host resolution was interrupted"))?
            .with_context(|| format!("failed to resolve {what} host {domain}"))?;

            if resolved.is_empty() {
                bail!("{what} host {domain} did not resolve to any address");
            }

            (Some(domain), resolved)
        }
    };

    if !allow_private && !addrs.iter().all(|addr| is_public_ip(addr.ip())) {
        return Err(private_error());
    }

    Ok(WebhookTarget {
        url,
        pinned: domain.map(|domain| (domain, addrs)),
    })
}

/// Client for one webhook call: no redirects (a redirect could point
/// anywhere), no proxy, and the host pinned to the vetted addresses so a DNS
/// rebind between the check and the connection cannot change the target.
fn webhook_client(target: &WebhookTarget) -> Result<Client> {
    outbound_client(Client::builder().timeout(WEBHOOK_TIMEOUT), target)
}

/// Finishes `builder` for a request to a vetted `target`: no redirects, no
/// proxy, and the host pinned to the vetted addresses.
pub(crate) fn outbound_client(
    builder: reqwest::ClientBuilder,
    target: &WebhookTarget,
) -> Result<Client> {
    let mut builder = builder
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();

    if let Some((domain, addrs)) = &target.pinned {
        builder = builder.resolve_to_addrs(domain, addrs);
    }

    builder
        .build()
        .context("failed to build an outbound HTTP client")
}

async fn evaluate_workflow(
    config: &DaemonConfig,
    registry: &ServerRegistry,
    server: &ManagedServerRecord,
    workflow: &ManagedServerWorkflow,
    state: &mut WorkflowState,
) -> Result<()> {
    let triggers: Vec<&ManagedServerWorkflowStep> = workflow
        .nodes
        .iter()
        .filter(|n| n.step_type == "trigger")
        .collect();
    let conditions: Vec<&ManagedServerWorkflowStep> = workflow
        .nodes
        .iter()
        .filter(|n| n.step_type == "condition")
        .collect();
    let actions: Vec<&ManagedServerWorkflowStep> = workflow
        .nodes
        .iter()
        .filter(|n| n.step_type == "action")
        .collect();

    if triggers.is_empty() || actions.is_empty() {
        return Ok(());
    }

    // Check if any trigger fires
    let mut triggered = false;
    let now = WorkflowState::now_secs();
    state.first_seen.entry(workflow.id).or_insert(now);

    for trigger in &triggers {
        if check_trigger(trigger, workflow.id, server, state, now)? {
            triggered = true;
            break;
        }
    }

    if !triggered {
        return Ok(());
    }

    // Check all conditions
    for condition in &conditions {
        if !check_condition(condition, workflow.id, server, state, now)? {
            return Ok(());
        }
    }

    // Record this run
    state.cooldowns.insert(workflow.id, now);

    info!(
        server_id = server.id,
        workflow = %workflow.name,
        "workflow triggered"
    );

    let _ = registry.append_console_message(
        server.id,
        "system",
        &format!("Workflow '{}' triggered.", workflow.name),
    );

    // Execute actions in order
    for action in &actions {
        if let Err(error) = execute_action(action, config, registry, server).await {
            warn!(
                server_id = server.id,
                workflow = %workflow.name,
                action = %action.kind,
                error = %error,
                "workflow action failed"
            );
            let _ = registry.append_console_message(
                server.id,
                "system",
                &format!(
                    "Workflow '{}' action '{}' failed: {error}",
                    workflow.name, action.kind
                ),
            );
            break;
        }
    }

    Ok(())
}

fn check_trigger(
    trigger: &ManagedServerWorkflowStep,
    workflow_id: u64,
    server: &ManagedServerRecord,
    state: &WorkflowState,
    now: u64,
) -> Result<bool> {
    match trigger.kind.as_str() {
        "schedule" => Ok(schedule_due(trigger, workflow_id, state, now)),
        "state_change" => {
            let target = trigger
                .config
                .get("target_state")
                .map(|s| s.as_str())
                .unwrap_or("");
            let prev = state.last_server_status.as_deref().unwrap_or("");
            Ok(!target.is_empty() && server.status == target && prev != target)
        }
        "startup" => {
            let prev = state.last_server_status.as_deref().unwrap_or("");
            Ok(server.status == "running" && prev != "running")
        }
        "shutdown" => {
            let prev = state.last_server_status.as_deref().unwrap_or("");
            Ok(server.status == "offline" && prev != "offline")
        }
        "crash" => {
            let prev = state.last_server_status.as_deref().unwrap_or("");
            Ok(server.status == "offline" && prev == "running")
        }
        "high_cpu" | "high_memory" | "disk_full" => {
            // These would need runtime stats — for now, always false
            Ok(false)
        }
        "backup_complete" | "backup_failed" | "console_match" => {
            // Event-driven triggers handled elsewhere
            Ok(false)
        }
        _ => Ok(false),
    }
}

/// Whether a schedule trigger is due: a full interval has passed since the
/// workflow last ran (any trigger) or, before its first run, since the daemon
/// first saw it.
fn schedule_due(
    trigger: &ManagedServerWorkflowStep,
    workflow_id: u64,
    state: &WorkflowState,
    now: u64,
) -> bool {
    let interval_mins: u64 = trigger
        .config
        .get("interval")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if interval_mins == 0 {
        return false;
    }

    let last = state
        .cooldowns
        .get(&workflow_id)
        .or_else(|| state.first_seen.get(&workflow_id))
        .copied()
        .unwrap_or(now);

    now.saturating_sub(last) >= interval_mins.saturating_mul(60)
}

fn check_condition(
    condition: &ManagedServerWorkflowStep,
    workflow_id: u64,
    server: &ManagedServerRecord,
    state: &WorkflowState,
    now: u64,
) -> Result<bool> {
    match condition.kind.as_str() {
        "server_online" => Ok(server.status == "running"),
        "server_offline" => Ok(server.status == "offline"),
        "cpu_above" | "cpu_below" | "memory_above" | "memory_below" => {
            // Would need runtime stats
            Ok(true)
        }
        "time_between" => {
            let start = condition
                .config
                .get("start")
                .map(|s| s.as_str())
                .unwrap_or("");
            let end = condition
                .config
                .get("end")
                .map(|s| s.as_str())
                .unwrap_or("");
            if start.is_empty() || end.is_empty() {
                return Ok(true);
            }
            let now_time = chrono_now_hhmm(now);
            let now_time = now_time.as_str();
            if start <= end {
                Ok(start <= now_time && now_time <= end)
            } else {
                // The window wraps past midnight, e.g. 22:00-06:00.
                Ok(now_time >= start || now_time <= end)
            }
        }
        "day_of_week" => {
            let days = condition
                .config
                .get("days")
                .map(|s| s.as_str())
                .unwrap_or("");
            if days.is_empty() {
                return Ok(true);
            }
            let today = chrono_today_abbrev(now);
            Ok(days
                .split(',')
                .any(|d| d.trim().eq_ignore_ascii_case(&today)))
        }
        "cooldown" => {
            let minutes: u64 = condition
                .config
                .get("minutes")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            if minutes == 0 {
                return Ok(true);
            }
            // Holds once `minutes` have passed since the workflow last ran.
            Ok(state
                .cooldowns
                .get(&workflow_id)
                .is_none_or(|last| now.saturating_sub(*last) >= minutes.saturating_mul(60)))
        }
        _ => Ok(true),
    }
}

/// `HH:MM` (UTC) of the unix time `now`.
fn chrono_now_hhmm(now: u64) -> String {
    let secs_in_day = now % 86400;
    let hours = secs_in_day / 3600;
    let minutes = (secs_in_day % 3600) / 60;
    format!("{hours:02}:{minutes:02}")
}

/// Weekday abbreviation (UTC) of the unix time `now`.
fn chrono_today_abbrev(now: u64) -> String {
    // 1 January 1970 was a Thursday.
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    WEEKDAYS[((now / 86_400) % 7) as usize].to_string()
}

async fn execute_action(
    action: &ManagedServerWorkflowStep,
    config: &DaemonConfig,
    registry: &ServerRegistry,
    server: &ManagedServerRecord,
) -> Result<()> {
    match action.kind.as_str() {
        "run_command" => {
            let command = action.config.get("command").context("missing command")?;
            send_command_to_server(registry, server, command).await?;
        }
        "broadcast" => {
            let message = action.config.get("message").context("missing message")?;
            let command = format!("say {message}");
            send_command_to_server(registry, server, &command).await?;
        }
        "run_multiple_commands" => {
            let commands = action.config.get("commands").context("missing commands")?;
            for line in commands.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    let _ = send_command_to_server(registry, server, trimmed).await;
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
        "power_start" | "power_stop" | "power_restart" | "power_kill" => {
            let signal = action.kind.strip_prefix("power_").unwrap_or("stop");
            // The record may be stale by the time the action runs.
            let current = registry
                .get_server(server.id)?
                .unwrap_or_else(|| server.clone());
            crate::api::request_server_power(registry, &current, signal).await?;
        }
        "create_backup" => {
            let _ = registry.append_console_message(
                server.id,
                "system",
                "Workflow requested a backup (manual trigger via panel required).",
            );
        }
        "delete_oldest_backup" => {
            let _ = registry.append_console_message(
                server.id,
                "system",
                "Workflow requested oldest backup deletion (manual trigger via panel required).",
            );
        }
        "webhook" => {
            let url_str = action.config.get("url").context("missing URL")?;
            let method = action
                .config
                .get("method")
                .unwrap_or(&"POST".to_string())
                .to_ascii_uppercase();

            // Block SSRF to private/internal networks unless explicitly allowed.
            let target = vet_webhook_url(url_str, config.daemon.allow_private_webhooks).await?;
            let client = webhook_client(&target)?;
            let request = if method == "GET" {
                client.get(target.url.clone())
            } else {
                client.post(target.url.clone()).json(&serde_json::json!({
                    "server_id": server.id,
                    "server_name": server.name,
                    "server_status": server.status,
                }))
            };

            request.send().await?;
        }
        "delay" => {
            let seconds: u64 = action
                .config
                .get("seconds")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            if seconds > 0 && seconds <= 300 {
                tokio::time::sleep(Duration::from_secs(seconds)).await;
            }
        }
        _ => {}
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    mod engine_tests;

    #[test]
    fn schedule_triggers_fire_once_per_interval() {
        let trigger = ManagedServerWorkflowStep {
            id: "t".to_string(),
            step_type: "trigger".to_string(),
            kind: "schedule".to_string(),
            config: [("interval".to_string(), "10".to_string())].into(),
        };
        let mut state = WorkflowState {
            first_seen: HashMap::from([(7, 1_000)]),
            last_server_status: None,
            cooldowns: HashMap::new(),
        };

        // Not before a full interval since the workflow was first seen.
        assert!(!schedule_due(&trigger, 7, &state, 1_005));
        assert!(!schedule_due(&trigger, 7, &state, 1_599));
        assert!(schedule_due(&trigger, 7, &state, 1_600));

        // After running, the next tick (5s later) must not fire again.
        state.cooldowns.insert(7, 1_600);
        assert!(!schedule_due(&trigger, 7, &state, 1_605));
        assert!(!schedule_due(&trigger, 7, &state, 2_199));
        assert!(schedule_due(&trigger, 7, &state, 2_200));

        // Unknown workflow: waits a full interval rather than firing.
        assert!(!schedule_due(&trigger, 8, &state, 5_000));
    }

    #[tokio::test]
    async fn a_stalled_server_does_not_block_others_or_pile_up() {
        let in_flight = InFlight::default();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

        // Server 1 is stuck (e.g. a 300s delay or an unresponsive container).
        assert!(in_flight.spawn_exclusive(1, async move {
            let _ = release_rx.await;
        }));
        // A second evaluation of server 1 is not queued behind it.
        assert!(!in_flight.spawn_exclusive(1, async {}));

        // Server 2 still runs and finishes.
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        assert!(in_flight.spawn_exclusive(2, async move {
            let _ = done_tx.send(());
        }));
        time::timeout(Duration::from_secs(1), done_rx)
            .await
            .unwrap()
            .unwrap();

        // Once server 1 finishes it can be evaluated again.
        release_tx.send(()).unwrap();
        for _ in 0..100 {
            if !in_flight.lock().contains(&1) {
                break;
            }
            time::sleep(Duration::from_millis(10)).await;
        }
        assert!(in_flight.spawn_exclusive(1, async {}));
    }

    async fn refused(url: &str) -> bool {
        vet_webhook_url(url, false).await.is_err()
    }

    #[tokio::test]
    async fn bracketed_ipv6_literals_are_checked_not_allowed() {
        // host_str() returns "[::1]", which used to fail resolution and fail open.
        for url in [
            "http://[::1]/",
            "http://[::]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[::127.0.0.1]/",
            "http://[64:ff9b::a9fe:a9fe]/",
            "http://[fc00::1]/",
            "http://[fd12:3456::1]/",
            "http://[fe80::1]/",
            "http://[ff02::1]/",
            "http://[2001:db8::1]/",
            "http://[2002:7f00:1::]/",
            "http://[2001::1]/",
        ] {
            assert!(refused(url).await, "{url} was allowed");
        }
    }

    #[tokio::test]
    async fn reserved_ipv4_ranges_are_refused() {
        for url in [
            "http://127.0.0.1/",
            "http://0.0.0.0/",
            "http://0.1.2.3/",
            "http://10.1.2.3/",
            "http://100.64.0.1/",
            "http://100.127.255.255/",
            "http://169.254.169.254/latest/meta-data/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://192.0.0.8/",
            "http://192.0.2.1/",
            "http://198.18.0.1/",
            "http://198.51.100.1/",
            "http://203.0.113.1/",
            "http://224.0.0.1/",
            "http://255.255.255.255/",
            // Alternative IPv4 spellings are normalised by the URL parser.
            "http://2130706433/",
            "http://0x7f.1/",
        ] {
            assert!(refused(url).await, "{url} was allowed");
        }
    }

    #[test]
    fn public_addresses_are_allowed() {
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "100.128.0.1",
            "172.32.0.1",
            "2606:4700:4700::1111",
        ] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip} was refused");
        }
    }

    #[tokio::test]
    async fn literal_public_ips_need_no_resolution() {
        let target = vet_webhook_url("https://1.1.1.1/hook", false)
            .await
            .unwrap();
        assert!(target.pinned.is_none());
    }

    #[tokio::test]
    async fn resolution_failures_fail_closed() {
        // `.invalid` never resolves (RFC 6761).
        assert!(refused("http://skyport-webhook-test.invalid/").await);
        assert!(
            vet_webhook_url("http://skyport-webhook-test.invalid/", true)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn localhost_names_are_refused() {
        assert!(refused("http://localhost/").await);
        assert!(refused("http://localhost:8080/").await);
    }

    #[tokio::test]
    async fn non_http_schemes_are_refused() {
        assert!(vet_webhook_url("file:///etc/passwd", true).await.is_err());
        assert!(vet_webhook_url("ftp://1.1.1.1/", true).await.is_err());
    }

    /// Serves one canned HTTP response per connection and counts requests.
    async fn canned_server(
        response: &'static str,
    ) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&hits);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buffer = [0_u8; 4096];
                let _ = stream.read(&mut buffer).await;
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });

        (address, hits)
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let (address, hits) = canned_server(
            "HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;

        let target = vet_webhook_url(&format!("http://{address}/hook"), true)
            .await
            .unwrap();
        let response = webhook_client(&target)
            .unwrap()
            .get(target.url.clone())
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), reqwest::StatusCode::FOUND);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn connections_are_pinned_to_the_vetted_address() {
        let (address, hits) = canned_server(
            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;

        // The domain does not resolve at all: the request can only succeed if
        // the client connects to the pinned (vetted) address.
        let target = WebhookTarget {
            url: Url::parse(&format!(
                "http://rebind.skyport-test.invalid:{}/",
                address.port()
            ))
            .unwrap(),
            pinned: Some(("rebind.skyport-test.invalid".to_string(), vec![address])),
        };
        let response = webhook_client(&target)
            .unwrap()
            .get(target.url.clone())
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), reqwest::StatusCode::NO_CONTENT);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
