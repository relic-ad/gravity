//! Per-server Linux firewall enforcement (`iptables` / `ip6tables` `DOCKER-USER` chains).

use std::collections::{BTreeMap, HashMap};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tokio::process::Command;
use tokio::sync::Mutex;
use tokio::time;
use tracing::{debug, info, warn};

use crate::docker::{DockerOutput, docker_command};
use crate::server_registry::{ManagedServerFirewallRule, ManagedServerRecord};

pub const DOCKER_USER_CHAIN: &str = "DOCKER-USER";
pub const INBOUND_CHAIN_PREFIX: &str = "SKYPORT-SRV-";
pub const OUTBOUND_CHAIN_PREFIX: &str = "SKYPORT-OUT-";

const IPTABLES_BIN: &str = "iptables";
const IP6TABLES_BIN: &str = "ip6tables";
/// Linux netfilter chain names are capped at `XT_EXTENSION_MAXNAMELEN - 1` (29 bytes).
const IPTABLES_MAX_CHAIN_LEN: usize = 29;
const IPTABLES_LOCK_WAIT_SECS: &str = "5";
const FIREWALL_COMMAND_TIMEOUT: Duration = Duration::from_secs(15);

static SERVER_FIREWALL_LOCKS: LazyLock<std::sync::Mutex<HashMap<u64, Arc<Mutex<()>>>>> =
    LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

fn server_firewall_lock(server_id: u64) -> Arc<Mutex<()>> {
    let mut locks = SERVER_FIREWALL_LOCKS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Arc::clone(
        locks
            .entry(server_id)
            .or_insert_with(|| Arc::new(Mutex::new(()))),
    )
}

pub fn forget_server_firewall_lock(server_id: u64) {
    let mut locks = SERVER_FIREWALL_LOCKS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    locks.remove(&server_id);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    pub fn binary(self) -> &'static str {
        match self {
            Self::V4 => IPTABLES_BIN,
            Self::V6 => IP6TABLES_BIN,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleDirection {
    Inbound,
    Outbound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleAction {
    Allow,
    Deny,
}

impl RuleAction {
    pub fn iptables_target(self) -> &'static str {
        match self {
            // Return to DOCKER-USER so Docker's FORWARD/DOCKER chains continue
            // enforcing published-port mapping instead of bypassing them with ACCEPT.
            Self::Allow => "RETURN",
            Self::Deny => "DROP",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleProtocol {
    Tcp,
    Udp,
    Icmp,
}

impl RuleProtocol {
    pub fn iptables_protocol(self, family: IpFamily) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => match family {
                IpFamily::V4 => "icmp",
                IpFamily::V6 => "ipv6-icmp",
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortSpec {
    Any,
    Single(u16),
    Range(u16, u16),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidatedSource {
    V4(String),
    V6(String),
}

impl ValidatedSource {
    pub fn family(&self) -> IpFamily {
        match self {
            Self::V4(_) => IpFamily::V4,
            Self::V6(_) => IpFamily::V6,
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::V4(value) | Self::V6(value) => value,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedFirewallRule {
    pub id: u64,
    pub direction: RuleDirection,
    pub action: RuleAction,
    pub protocol: RuleProtocol,
    pub source: ValidatedSource,
    pub ports: PortSpec,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContainerIps {
    pub ipv4: Vec<Ipv4Addr>,
    pub ipv6: Vec<Ipv6Addr>,
}

/// Deterministic per-server inbound chain name (`SKYPORT-SRV-<id>`, <= 29 chars).
pub fn inbound_chain_name(server_id: u64) -> String {
    bounded_chain_name(INBOUND_CHAIN_PREFIX, server_id)
}

/// Deterministic per-server outbound chain name (`SKYPORT-OUT-<id>`, <= 29 chars).
pub fn outbound_chain_name(server_id: u64) -> String {
    bounded_chain_name(OUTBOUND_CHAIN_PREFIX, server_id)
}

fn bounded_chain_name(prefix: &str, server_id: u64) -> String {
    let candidate = format!("{prefix}{server_id}");
    if candidate.len() <= IPTABLES_MAX_CHAIN_LEN {
        return candidate;
    }

    let hash = fnv1a_64(&server_id.to_be_bytes());
    let max_hex = IPTABLES_MAX_CHAIN_LEN.saturating_sub(prefix.len());
    let hex = format!("{hash:016x}");
    let suffix = &hex[..hex.len().min(max_hex)];
    format!("{prefix}{suffix}")
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Strictly validates an IPv4/IPv6 address or CIDR block and returns its canonical representation.
pub fn validate_source(raw: &str) -> Result<ValidatedSource> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("firewall rule source cannot be empty");
    }

    if let Some((addr_str, prefix_str)) = trimmed.split_once('/') {
        if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid CIDR prefix in firewall source: {trimmed}");
        }

        let prefix: u8 = prefix_str
            .parse()
            .with_context(|| format!("invalid CIDR prefix in firewall source: {trimmed}"))?;
        let addr: IpAddr = addr_str
            .parse()
            .with_context(|| format!("invalid IP address in firewall source: {trimmed}"))?;

        return match addr {
            IpAddr::V4(v4) if prefix <= 32 => Ok(ValidatedSource::V4(format!("{v4}/{prefix}"))),
            IpAddr::V6(v6) if prefix <= 128 => Ok(ValidatedSource::V6(format!("{v6}/{prefix}"))),
            _ => bail!("CIDR prefix out of range in firewall source: {trimmed}"),
        };
    }

    let addr: IpAddr = trimmed
        .parse()
        .with_context(|| format!("invalid IP address in firewall source: {trimmed}"))?;

    Ok(match addr {
        IpAddr::V4(v4) => ValidatedSource::V4(v4.to_string()),
        IpAddr::V6(v6) => ValidatedSource::V6(v6.to_string()),
    })
}

pub fn validate_port_spec(port_start: Option<u64>, port_end: Option<u64>) -> Result<PortSpec> {
    let validate_port = |port: u64| -> Result<u16> {
        if !(1..=65535).contains(&port) {
            bail!("firewall port out of valid range 1..=65535: {port}");
        }
        Ok(port as u16)
    };

    match (port_start, port_end) {
        (None, None) => Ok(PortSpec::Any),
        (None, Some(_)) => bail!("firewall port_end cannot be specified without port_start"),
        (Some(start), None) => Ok(PortSpec::Single(validate_port(start)?)),
        (Some(start), Some(end)) => {
            let start = validate_port(start)?;
            let end = validate_port(end)?;
            if start > end {
                bail!("firewall port_start ({start}) cannot exceed port_end ({end})");
            }
            if start == end {
                Ok(PortSpec::Single(start))
            } else {
                Ok(PortSpec::Range(start, end))
            }
        }
    }
}

pub fn validate_firewall_rule(rule: &ManagedServerFirewallRule) -> Result<ValidatedFirewallRule> {
    let direction = match rule.direction.trim().to_ascii_lowercase().as_str() {
        "inbound" | "ingress" => RuleDirection::Inbound,
        "outbound" | "egress" => RuleDirection::Outbound,
        other => bail!("unsupported firewall direction: {other}"),
    };

    let action = match rule.action.trim().to_ascii_lowercase().as_str() {
        "allow" => RuleAction::Allow,
        "deny" => RuleAction::Deny,
        other => bail!("unsupported firewall action: {other}"),
    };

    let protocol = match rule.protocol.trim().to_ascii_lowercase().as_str() {
        "tcp" => RuleProtocol::Tcp,
        "udp" => RuleProtocol::Udp,
        "icmp" => RuleProtocol::Icmp,
        other => bail!("unsupported firewall protocol: {other}"),
    };

    let source = validate_source(&rule.source)?;
    let ports = validate_port_spec(rule.port_start, rule.port_end)?;
    if protocol == RuleProtocol::Icmp && ports != PortSpec::Any {
        bail!("firewall ports are not supported for icmp protocol");
    }

    Ok(ValidatedFirewallRule {
        id: rule.id,
        direction,
        action,
        protocol,
        source,
        ports,
    })
}

pub fn build_rule_append_args(chain: &str, rule: &ValidatedFirewallRule) -> Vec<String> {
    let mut args = vec!["-A".to_string(), chain.to_string()];

    match rule.direction {
        RuleDirection::Inbound => {
            args.push("-s".to_string());
            args.push(rule.source.as_str().to_string());
        }
        RuleDirection::Outbound => {
            args.push("-d".to_string());
            args.push(rule.source.as_str().to_string());
        }
    }

    args.push("-p".to_string());
    args.push(
        rule.protocol
            .iptables_protocol(rule.source.family())
            .to_string(),
    );

    match rule.ports {
        PortSpec::Any => {}
        PortSpec::Single(port) => {
            args.push("--dport".to_string());
            args.push(port.to_string());
        }
        PortSpec::Range(start, end) => {
            args.push("--dport".to_string());
            args.push(format!("{start}:{end}"));
        }
    }

    args.push("-j".to_string());
    args.push(rule.action.iptables_target().to_string());
    args
}

pub fn build_return_rule_args(chain: &str) -> Vec<String> {
    vec![
        "-A".to_string(),
        chain.to_string(),
        "-j".to_string(),
        "RETURN".to_string(),
    ]
}

pub fn build_docker_user_jump_args(
    direction: RuleDirection,
    container_ip: IpAddr,
    target_chain: &str,
) -> Vec<String> {
    let ip_flag = match direction {
        RuleDirection::Inbound => "-d",
        RuleDirection::Outbound => "-s",
    };

    vec![
        "-I".to_string(),
        DOCKER_USER_CHAIN.to_string(),
        "1".to_string(),
        ip_flag.to_string(),
        container_ip.to_string(),
        "-j".to_string(),
        target_chain.to_string(),
    ]
}

pub fn build_chain_create_args(chain: &str) -> Vec<String> {
    vec!["-N".to_string(), chain.to_string()]
}

pub fn build_chain_teardown_args(chain: &str) -> [Vec<String>; 2] {
    [
        vec!["-F".to_string(), chain.to_string()],
        vec!["-X".to_string(), chain.to_string()],
    ]
}

/// Parses `iptables -S DOCKER-USER` output and returns `-D DOCKER-USER ...` argument vectors
/// for every rule jumping to `target_chain`.
pub fn parse_docker_user_jump_delete_args(
    chain_listing: &str,
    target_chain: &str,
) -> Vec<Vec<String>> {
    let mut deletes = Vec::new();

    for line in chain_listing.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 4 || tokens[0] != "-A" || tokens[1] != DOCKER_USER_CHAIN {
            continue;
        }

        let jumps_to_target = tokens
            .windows(2)
            .any(|pair| pair[0] == "-j" && pair[1] == target_chain);
        if !jumps_to_target {
            continue;
        }

        let mut args = Vec::with_capacity(tokens.len());
        args.push("-D".to_string());
        args.push(DOCKER_USER_CHAIN.to_string());
        args.extend(tokens[2..].iter().map(|token| (*token).to_string()));
        deletes.push(args);
    }

    deletes
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallOp {
    /// Create chain; ignore "Chain already exists".
    CreateChain(Vec<String>),
    /// Flush or delete chain; ignore missing-chain errors during cleanup.
    TeardownStep(Vec<String>),
    /// Apply a rule or jump operation that is expected to succeed.
    Apply(Vec<String>),
}

/// Builds the exact command sequence for reconciling one server chain (`Inbound` or `Outbound`).
pub fn plan_chain_reconcile(
    chain: &str,
    direction: RuleDirection,
    rules: &[&ValidatedFirewallRule],
    container_ips: &[IpAddr],
    docker_user_listing: &str,
) -> Vec<FirewallOp> {
    let mut ops = Vec::new();

    for delete_args in parse_docker_user_jump_delete_args(docker_user_listing, chain) {
        ops.push(FirewallOp::TeardownStep(delete_args));
    }

    if rules.is_empty() || container_ips.is_empty() {
        for arg_vec in build_chain_teardown_args(chain) {
            ops.push(FirewallOp::TeardownStep(arg_vec));
        }
        return ops;
    }

    ops.push(FirewallOp::CreateChain(build_chain_create_args(chain)));
    let [flush_args, _delete_args] = build_chain_teardown_args(chain);
    ops.push(FirewallOp::Apply(flush_args));

    for rule in rules {
        ops.push(FirewallOp::Apply(build_rule_append_args(chain, rule)));
    }
    ops.push(FirewallOp::Apply(build_return_rule_args(chain)));

    for &ip in container_ips {
        ops.push(FirewallOp::Apply(build_docker_user_jump_args(
            direction, ip, chain,
        )));
    }

    ops
}

/// Builds the teardown command sequence for a server across both inbound and outbound chains.
pub fn plan_server_teardown(server_id: u64, docker_user_listing: &str) -> Vec<FirewallOp> {
    let mut ops = Vec::new();

    for chain in [
        inbound_chain_name(server_id),
        outbound_chain_name(server_id),
    ] {
        for delete_args in parse_docker_user_jump_delete_args(docker_user_listing, &chain) {
            ops.push(FirewallOp::TeardownStep(delete_args));
        }
        for arg_vec in build_chain_teardown_args(&chain) {
            ops.push(FirewallOp::TeardownStep(arg_vec));
        }
    }

    ops
}

#[derive(Deserialize)]
struct DockerNetworkEndpoint {
    #[serde(rename = "IPAddress", default)]
    ip_address: String,
    #[serde(rename = "GlobalIPv6Address", default)]
    global_ipv6_address: String,
}

/// Parses `docker inspect -f '{{json .NetworkSettings.Networks}}' <container>` output.
pub fn parse_container_ips_from_networks_json(json_str: &str) -> Result<ContainerIps> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(ContainerIps::default());
    }

    let networks: BTreeMap<String, DockerNetworkEndpoint> = serde_json::from_str(trimmed)
        .context("failed to parse docker container network settings JSON")?;

    let mut ips = ContainerIps::default();

    for endpoint in networks.values() {
        let v4_raw = endpoint.ip_address.trim();
        if !v4_raw.is_empty() {
            let v4: Ipv4Addr = v4_raw
                .parse()
                .with_context(|| format!("invalid container IPv4 from docker inspect: {v4_raw}"))?;
            if !ips.ipv4.contains(&v4) {
                ips.ipv4.push(v4);
            }
        }

        let v6_raw = endpoint.global_ipv6_address.trim();
        if !v6_raw.is_empty() {
            let v6: Ipv6Addr = v6_raw
                .parse()
                .with_context(|| format!("invalid container IPv6 from docker inspect: {v6_raw}"))?;
            if !ips.ipv6.contains(&v6) {
                ips.ipv6.push(v6);
            }
        }
    }

    Ok(ips)
}

/// Applies (or cleans up if empty) the firewall rules for a running server container.
///
/// Always non-fatal: invalid rules are logged and skipped, and hosts lacking `iptables`
/// or `DOCKER-USER` (e.g. non-Linux dev setups) log a clean warning without failing boot/sync.
pub async fn sync_server_firewall(server: &ManagedServerRecord) {
    if server.firewall_rules.is_empty() {
        cleanup_server_firewall(server.id).await;
        return;
    }

    if !firewall_supported() {
        warn!(
            server_id = server.id,
            rule_count = server.firewall_rules.len(),
            "host is not Linux; skipping iptables firewall enforcement"
        );
        return;
    }

    let lock = server_firewall_lock(server.id);
    let _guard = lock.lock().await;

    let mut validated = Vec::with_capacity(server.firewall_rules.len());
    for raw_rule in &server.firewall_rules {
        match validate_firewall_rule(raw_rule) {
            Ok(rule) => validated.push(rule),
            Err(error) => {
                warn!(
                    server_id = server.id,
                    rule_id = raw_rule.id,
                    error = %error,
                    "ignoring invalid firewall rule"
                );
            }
        }
    }

    if validated.is_empty() {
        cleanup_server_firewall_locked(server.id).await;
        return;
    }

    let container_ips = match inspect_container_ips(server.id).await {
        Ok(ips) => ips,
        Err(error) => {
            warn!(
                server_id = server.id,
                error = %error,
                "failed to inspect container IPs for firewall enforcement"
            );
            return;
        }
    };

    reconcile_family(server.id, IpFamily::V4, &validated, &container_ips).await;
    reconcile_family(server.id, IpFamily::V6, &validated, &container_ips).await;
}

/// Removes any per-server firewall chains and `DOCKER-USER` jumps for `server_id`.
pub async fn cleanup_server_firewall(server_id: u64) {
    if !firewall_supported() {
        return;
    }

    let lock = server_firewall_lock(server_id);
    let _guard = lock.lock().await;
    cleanup_server_firewall_locked(server_id).await;
}

async fn cleanup_server_firewall_locked(server_id: u64) {
    teardown_family(server_id, IpFamily::V4, false).await;
    teardown_family(server_id, IpFamily::V6, false).await;
}

async fn reconcile_family(
    server_id: u64,
    family: IpFamily,
    all_rules: &[ValidatedFirewallRule],
    container_ips: &ContainerIps,
) {
    let inbound_rules: Vec<&ValidatedFirewallRule> = all_rules
        .iter()
        .filter(|rule| rule.source.family() == family && rule.direction == RuleDirection::Inbound)
        .collect();
    let outbound_rules: Vec<&ValidatedFirewallRule> = all_rules
        .iter()
        .filter(|rule| rule.source.family() == family && rule.direction == RuleDirection::Outbound)
        .collect();

    if inbound_rules.is_empty() && outbound_rules.is_empty() {
        teardown_family(server_id, family, false).await;
        return;
    }

    let target_ips: Vec<IpAddr> = match family {
        IpFamily::V4 => container_ips.ipv4.iter().copied().map(IpAddr::V4).collect(),
        IpFamily::V6 => container_ips.ipv6.iter().copied().map(IpAddr::V6).collect(),
    };

    if target_ips.is_empty() {
        warn!(
            server_id,
            binary = family.binary(),
            "container has no IP address for firewall rule family; cleaning up stale chains"
        );
        teardown_family(server_id, family, false).await;
        return;
    }

    let Some(listing) = fetch_docker_user_listing(family, true).await else {
        return;
    };

    let mut ops = plan_chain_reconcile(
        &inbound_chain_name(server_id),
        RuleDirection::Inbound,
        &inbound_rules,
        &target_ips,
        &listing,
    );
    ops.extend(plan_chain_reconcile(
        &outbound_chain_name(server_id),
        RuleDirection::Outbound,
        &outbound_rules,
        &target_ips,
        &listing,
    ));

    if execute_firewall_ops(server_id, family, &ops).await {
        info!(
            server_id,
            binary = family.binary(),
            inbound = inbound_rules.len(),
            outbound = outbound_rules.len(),
            "applied container firewall rules"
        );
    }
}

async fn teardown_family(server_id: u64, family: IpFamily, warn_if_unavailable: bool) {
    let Some(listing) = fetch_docker_user_listing(family, warn_if_unavailable).await else {
        return;
    };

    let ops = plan_server_teardown(server_id, &listing);
    execute_firewall_ops(server_id, family, &ops).await;
}

async fn inspect_container_ips(server_id: u64) -> Result<ContainerIps> {
    let container_name = format!("skyport-server-{server_id}");
    let output = docker_command()
        .args([
            "inspect",
            "-f",
            "{{json .NetworkSettings.Networks}}",
            &container_name,
        ])
        .docker_output()
        .await
        .context("failed to execute docker inspect for container IPs")?;

    if !output.status.success() {
        bail!(
            "docker inspect failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    parse_container_ips_from_networks_json(&String::from_utf8_lossy(&output.stdout))
}

async fn fetch_docker_user_listing(family: IpFamily, warn_if_unavailable: bool) -> Option<String> {
    match run_xtables(family, &["-S".to_string(), DOCKER_USER_CHAIN.to_string()]).await {
        Ok(output) if output.status.success() => {
            Some(String::from_utf8_lossy(&output.stdout).into_owned())
        }
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            if warn_if_unavailable {
                warn!(
                    binary = family.binary(),
                    error = %stderr,
                    "DOCKER-USER chain unavailable; skipping firewall enforcement"
                );
            } else {
                debug!(
                    binary = family.binary(),
                    error = %stderr,
                    "DOCKER-USER chain unavailable during firewall cleanup"
                );
            }
            None
        }
        Err(error) => {
            if warn_if_unavailable {
                warn!(
                    binary = family.binary(),
                    error = %error,
                    "failed to invoke firewall binary; skipping firewall enforcement"
                );
            } else {
                debug!(
                    binary = family.binary(),
                    error = %error,
                    "firewall binary unavailable during cleanup"
                );
            }
            None
        }
    }
}

async fn execute_firewall_ops(server_id: u64, family: IpFamily, ops: &[FirewallOp]) -> bool {
    let mut all_ok = true;

    for op in ops {
        let args = match op {
            FirewallOp::CreateChain(args)
            | FirewallOp::TeardownStep(args)
            | FirewallOp::Apply(args) => args,
        };

        match run_xtables(family, args).await {
            Ok(output) if output.status.success() => {}
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let tolerated = match op {
                    FirewallOp::CreateChain(_) => is_chain_exists_error(&stderr),
                    FirewallOp::TeardownStep(_) => is_missing_chain_or_rule_error(&stderr),
                    FirewallOp::Apply(_) => false,
                };

                if !tolerated {
                    all_ok = false;
                    warn!(
                        server_id,
                        binary = family.binary(),
                        args = ?args,
                        error = %stderr,
                        "firewall command failed"
                    );
                }
            }
            Err(error) => {
                all_ok = false;
                warn!(
                    server_id,
                    binary = family.binary(),
                    args = ?args,
                    error = %error,
                    "failed to execute firewall command"
                );
                break;
            }
        }
    }

    all_ok
}

/// Whether this host enforces firewall rules (iptables is Linux-only). Tests
/// run the Linux code paths against a fake `iptables`.
#[cfg(not(test))]
fn firewall_supported() -> bool {
    cfg!(target_os = "linux")
}

#[cfg(test)]
fn firewall_supported() -> bool {
    true
}

#[cfg(not(test))]
fn xtables_command(family: IpFamily) -> std::io::Result<Command> {
    Ok(Command::new(family.binary()))
}

/// In tests, `iptables`/`ip6tables` is the script in [`tests::FAKE_XTABLES`]
/// (called with the binary name first); outside such a scope it is missing,
/// as on a host without iptables.
#[cfg(test)]
fn xtables_command(family: IpFamily) -> std::io::Result<Command> {
    tests::FAKE_XTABLES
        .try_with(|script| {
            let mut command = Command::new("/bin/sh");
            command.arg(script).arg(family.binary());
            command
        })
        .map_err(|_| {
            std::io::Error::new(
                ErrorKind::NotFound,
                format!("{} is not installed", family.binary()),
            )
        })
}

async fn run_xtables(family: IpFamily, args: &[String]) -> std::io::Result<std::process::Output> {
    let mut command = xtables_command(family)?;
    command.kill_on_drop(true);
    command.arg("-w").arg(IPTABLES_LOCK_WAIT_SECS);
    command.args(args);

    match time::timeout(FIREWALL_COMMAND_TIMEOUT, command.output()).await {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::new(
            ErrorKind::TimedOut,
            format!(
                "{} timed out after {}s",
                family.binary(),
                FIREWALL_COMMAND_TIMEOUT.as_secs()
            ),
        )),
    }
}

fn is_chain_exists_error(stderr: &str) -> bool {
    stderr.to_ascii_lowercase().contains("chain already exists")
}

fn is_missing_chain_or_rule_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no chain/target/match by that name")
        || lower.contains("chain does not exist")
        || lower.contains("doesn't exist")
        || lower.contains("does a matching rule exist")
        || lower.contains("bad rule")
}

#[cfg(test)]
mod tests {
    use super::*;

    mod xtables_tests;

    tokio::task_local! {
        /// The fake iptables script used by firewall commands in this task.
        pub(super) static FAKE_XTABLES: std::path::PathBuf;
    }

    fn sample_rule(
        direction: &str,
        action: &str,
        protocol: &str,
        source: &str,
        port_start: Option<u64>,
        port_end: Option<u64>,
    ) -> ManagedServerFirewallRule {
        ManagedServerFirewallRule {
            id: 1,
            direction: direction.to_string(),
            action: action.to_string(),
            protocol: protocol.to_string(),
            source: source.to_string(),
            port_start,
            port_end,
        }
    }

    #[test]
    fn validates_ipv4_and_ipv6_allow_and_deny_rules_and_builds_argv() {
        let allow_v4 = validate_firewall_rule(&sample_rule(
            "inbound",
            "allow",
            "tcp",
            "10.0.0.0/8",
            Some(25565),
            None,
        ))
        .expect("valid v4 allow rule");
        assert_eq!(
            build_rule_append_args("SKYPORT-SRV-42", &allow_v4),
            vec![
                "-A",
                "SKYPORT-SRV-42",
                "-s",
                "10.0.0.0/8",
                "-p",
                "tcp",
                "--dport",
                "25565",
                "-j",
                "RETURN",
            ]
        );

        let deny_v4_range = validate_firewall_rule(&sample_rule(
            "inbound",
            "deny",
            "UDP",
            "192.0.2.55",
            Some(19132),
            Some(19135),
        ))
        .expect("valid v4 range deny rule");
        assert_eq!(
            build_rule_append_args("SKYPORT-SRV-42", &deny_v4_range),
            vec![
                "-A",
                "SKYPORT-SRV-42",
                "-s",
                "192.0.2.55",
                "-p",
                "udp",
                "--dport",
                "19132:19135",
                "-j",
                "DROP",
            ]
        );

        let deny_v6 = validate_firewall_rule(&sample_rule(
            "outbound",
            "deny",
            "tcp",
            "2001:0db8::/32",
            Some(443),
            Some(443),
        ))
        .expect("valid v6 outbound deny rule");
        assert_eq!(deny_v6.source.family(), IpFamily::V6);
        assert_eq!(
            build_rule_append_args("SKYPORT-OUT-42", &deny_v6),
            vec![
                "-A",
                "SKYPORT-OUT-42",
                "-d",
                "2001:db8::/32",
                "-p",
                "tcp",
                "--dport",
                "443",
                "-j",
                "DROP",
            ]
        );

        let any_port_v6 =
            validate_firewall_rule(&sample_rule("ingress", "allow", "udp", "::1", None, None))
                .expect("valid v6 any-port allow rule");
        assert_eq!(
            build_rule_append_args("SKYPORT-SRV-42", &any_port_v6),
            vec![
                "-A",
                "SKYPORT-SRV-42",
                "-s",
                "::1",
                "-p",
                "udp",
                "-j",
                "RETURN"
            ]
        );

        let icmp_v4 = validate_firewall_rule(&sample_rule(
            "inbound", "deny", "icmp", "1.2.3.4", None, None,
        ))
        .expect("valid v4 icmp deny rule");
        assert_eq!(
            build_rule_append_args("SKYPORT-SRV-42", &icmp_v4),
            vec![
                "-A",
                "SKYPORT-SRV-42",
                "-s",
                "1.2.3.4",
                "-p",
                "icmp",
                "-j",
                "DROP"
            ]
        );

        let icmp_v6 = validate_firewall_rule(&sample_rule(
            "outbound",
            "allow",
            "ICMP",
            "2001:db8::/32",
            None,
            None,
        ))
        .expect("valid v6 icmp allow rule");
        assert_eq!(
            build_rule_append_args("SKYPORT-OUT-42", &icmp_v6),
            vec![
                "-A",
                "SKYPORT-OUT-42",
                "-d",
                "2001:db8::/32",
                "-p",
                "ipv6-icmp",
                "-j",
                "RETURN",
            ]
        );
    }

    #[test]
    fn rejects_invalid_or_injected_sources_ports_protocols_actions_and_directions() {
        let invalid_sources = [
            "",
            "   ",
            "*",
            "any",
            "0.0.0.0/0 -j ACCEPT",
            "1.2.3.4; rm -rf /",
            "1.2.3.4\n-A DOCKER-USER -j ACCEPT",
            "999.0.0.1",
            "10.0.0.0/33",
            "10.0.0.0/+24",
            "10.0.0.0/-1",
            "10.0.0.0/",
            "2001:db8::/129",
            "2001:db8::/abc",
            "fe80::1%eth0",
        ];
        for bad in invalid_sources {
            assert!(
                validate_source(bad).is_err(),
                "expected source `{bad}` to be rejected"
            );
        }

        // Invalid ports and port ranges
        assert!(validate_port_spec(Some(0), None).is_err());
        assert!(validate_port_spec(Some(65536), None).is_err());
        assert!(validate_port_spec(None, Some(80)).is_err());
        assert!(validate_port_spec(Some(2000), Some(1000)).is_err());

        // Invalid protocol, icmp with ports, action, direction
        assert!(
            validate_firewall_rule(&sample_rule(
                "inbound", "deny", "sctp", "1.2.3.4", None, None
            ))
            .is_err()
        );
        assert!(
            validate_firewall_rule(&sample_rule(
                "inbound",
                "deny",
                "icmp",
                "1.2.3.4",
                Some(80),
                None
            ))
            .is_err()
        );
        assert!(
            validate_firewall_rule(&sample_rule(
                "inbound",
                "accept",
                "tcp",
                "1.2.3.4",
                Some(80),
                None
            ))
            .is_err()
        );
        assert!(
            validate_firewall_rule(&sample_rule(
                "forward",
                "deny",
                "tcp",
                "1.2.3.4",
                Some(80),
                None
            ))
            .is_err()
        );
    }

    #[test]
    fn plans_ipv4_vs_ipv6_and_teardown_cleanup_args() {
        let v4_rule = validate_firewall_rule(&sample_rule(
            "inbound",
            "deny",
            "tcp",
            "203.0.113.0/24",
            Some(25565),
            None,
        ))
        .unwrap();
        let v6_rule = validate_firewall_rule(&sample_rule(
            "inbound",
            "allow",
            "tcp",
            "2001:db8::/32",
            Some(25565),
            None,
        ))
        .unwrap();

        let existing_listing = "\
-N DOCKER-USER
-A DOCKER-USER -d 172.17.0.99/32 -j SKYPORT-SRV-7
-A DOCKER-USER -d 172.17.0.10/32 -j SKYPORT-SRV-70
-A DOCKER-USER -j RETURN
";

        let ops = plan_chain_reconcile(
            "SKYPORT-SRV-7",
            RuleDirection::Inbound,
            &[&v4_rule],
            &[IpAddr::V4(Ipv4Addr::new(172, 17, 0, 2))],
            existing_listing,
        );

        assert_eq!(
            ops,
            vec![
                FirewallOp::TeardownStep(vec![
                    "-D".into(),
                    "DOCKER-USER".into(),
                    "-d".into(),
                    "172.17.0.99/32".into(),
                    "-j".into(),
                    "SKYPORT-SRV-7".into(),
                ]),
                FirewallOp::CreateChain(vec!["-N".into(), "SKYPORT-SRV-7".into()]),
                FirewallOp::Apply(vec!["-F".into(), "SKYPORT-SRV-7".into()]),
                FirewallOp::Apply(vec![
                    "-A".into(),
                    "SKYPORT-SRV-7".into(),
                    "-s".into(),
                    "203.0.113.0/24".into(),
                    "-p".into(),
                    "tcp".into(),
                    "--dport".into(),
                    "25565".into(),
                    "-j".into(),
                    "DROP".into(),
                ]),
                FirewallOp::Apply(vec![
                    "-A".into(),
                    "SKYPORT-SRV-7".into(),
                    "-j".into(),
                    "RETURN".into(),
                ]),
                FirewallOp::Apply(vec![
                    "-I".into(),
                    "DOCKER-USER".into(),
                    "1".into(),
                    "-d".into(),
                    "172.17.0.2".into(),
                    "-j".into(),
                    "SKYPORT-SRV-7".into(),
                ]),
            ]
        );

        // IPv6 uses ip6tables binary and IPv6 target address without colliding with IPv4.
        assert_eq!(IpFamily::V4.binary(), "iptables");
        assert_eq!(IpFamily::V6.binary(), "ip6tables");
        let v6_ops = plan_chain_reconcile(
            "SKYPORT-SRV-7",
            RuleDirection::Inbound,
            &[&v6_rule],
            &[IpAddr::V6("fd00::2".parse().unwrap())],
            "-N DOCKER-USER\n-A DOCKER-USER -j RETURN\n",
        );
        assert_eq!(
            v6_ops.last().unwrap(),
            &FirewallOp::Apply(vec![
                "-I".into(),
                "DOCKER-USER".into(),
                "1".into(),
                "-d".into(),
                "fd00::2".into(),
                "-j".into(),
                "SKYPORT-SRV-7".into(),
            ])
        );

        // Full teardown removes only matching server jumps (never SKYPORT-SRV-70) and flushes+deletes both chains.
        let teardown = plan_server_teardown(
            7,
            "\
-N DOCKER-USER
-A DOCKER-USER -d 172.17.0.2/32 -j SKYPORT-SRV-7
-A DOCKER-USER -s 172.17.0.2/32 -j SKYPORT-OUT-7
-A DOCKER-USER -d 172.17.0.10/32 -j SKYPORT-SRV-70
-A DOCKER-USER -j RETURN
",
        );
        assert_eq!(
            teardown,
            vec![
                FirewallOp::TeardownStep(vec![
                    "-D".into(),
                    "DOCKER-USER".into(),
                    "-d".into(),
                    "172.17.0.2/32".into(),
                    "-j".into(),
                    "SKYPORT-SRV-7".into(),
                ]),
                FirewallOp::TeardownStep(vec!["-F".into(), "SKYPORT-SRV-7".into()]),
                FirewallOp::TeardownStep(vec!["-X".into(), "SKYPORT-SRV-7".into()]),
                FirewallOp::TeardownStep(vec![
                    "-D".into(),
                    "DOCKER-USER".into(),
                    "-s".into(),
                    "172.17.0.2/32".into(),
                    "-j".into(),
                    "SKYPORT-OUT-7".into(),
                ]),
                FirewallOp::TeardownStep(vec!["-F".into(), "SKYPORT-OUT-7".into()]),
                FirewallOp::TeardownStep(vec!["-X".into(), "SKYPORT-OUT-7".into()]),
            ]
        );
    }

    #[test]
    fn empty_ruleset_plans_teardown() {
        let ops = plan_chain_reconcile(
            "SKYPORT-SRV-9",
            RuleDirection::Inbound,
            &[],
            &[IpAddr::V4(Ipv4Addr::new(172, 17, 0, 5))],
            "-A DOCKER-USER -d 172.17.0.5/32 -j SKYPORT-SRV-9\n",
        );
        assert_eq!(
            ops,
            vec![
                FirewallOp::TeardownStep(vec![
                    "-D".into(),
                    "DOCKER-USER".into(),
                    "-d".into(),
                    "172.17.0.5/32".into(),
                    "-j".into(),
                    "SKYPORT-SRV-9".into(),
                ]),
                FirewallOp::TeardownStep(vec!["-F".into(), "SKYPORT-SRV-9".into()]),
                FirewallOp::TeardownStep(vec!["-X".into(), "SKYPORT-SRV-9".into()]),
            ]
        );
    }

    #[test]
    fn parses_container_ips_from_docker_inspect_networks_json() {
        let json = r#"{
            "bridge": {"IPAddress": "172.17.0.4", "GlobalIPv6Address": ""},
            "skyport-ic-12": {"IPAddress": "172.19.0.2", "GlobalIPv6Address": "fd00:12::2"}
        }"#;
        let ips = parse_container_ips_from_networks_json(json).unwrap();
        assert_eq!(
            ips,
            ContainerIps {
                ipv4: vec![Ipv4Addr::new(172, 17, 0, 4), Ipv4Addr::new(172, 19, 0, 2)],
                ipv6: vec!["fd00:12::2".parse().unwrap()],
            }
        );

        assert_eq!(
            parse_container_ips_from_networks_json("null").unwrap(),
            ContainerIps::default()
        );
    }

    #[test]
    fn chain_names_never_exceed_iptables_limit() {
        assert_eq!(inbound_chain_name(42), "SKYPORT-SRV-42");
        assert_eq!(outbound_chain_name(42), "SKYPORT-OUT-42");
        assert!(inbound_chain_name(u64::MAX).len() <= IPTABLES_MAX_CHAIN_LEN);
        assert!(outbound_chain_name(u64::MAX).len() <= IPTABLES_MAX_CHAIN_LEN);
    }

    #[test]
    fn outbound_rules_jump_on_source_ip_and_match_destination_cidr() {
        let out_rule = validate_firewall_rule(&sample_rule(
            "egress",
            "deny",
            "tcp",
            "198.51.100.0/24",
            Some(25),
            None,
        ))
        .unwrap();

        let ops = plan_chain_reconcile(
            "SKYPORT-OUT-5",
            RuleDirection::Outbound,
            &[&out_rule],
            &[IpAddr::V4(Ipv4Addr::new(172, 17, 0, 8))],
            "-N DOCKER-USER\n-A DOCKER-USER -j RETURN\n",
        );

        assert_eq!(
            ops,
            vec![
                FirewallOp::CreateChain(vec!["-N".into(), "SKYPORT-OUT-5".into()]),
                FirewallOp::Apply(vec!["-F".into(), "SKYPORT-OUT-5".into()]),
                FirewallOp::Apply(vec![
                    "-A".into(),
                    "SKYPORT-OUT-5".into(),
                    "-d".into(),
                    "198.51.100.0/24".into(),
                    "-p".into(),
                    "tcp".into(),
                    "--dport".into(),
                    "25".into(),
                    "-j".into(),
                    "DROP".into(),
                ]),
                FirewallOp::Apply(vec![
                    "-A".into(),
                    "SKYPORT-OUT-5".into(),
                    "-j".into(),
                    "RETURN".into(),
                ]),
                FirewallOp::Apply(vec![
                    "-I".into(),
                    "DOCKER-USER".into(),
                    "1".into(),
                    "-s".into(),
                    "172.17.0.8".into(),
                    "-j".into(),
                    "SKYPORT-OUT-5".into(),
                ]),
            ]
        );
    }

    #[tokio::test]
    async fn cleanup_is_non_fatal_when_host_lacks_docker_or_iptables() {
        cleanup_server_firewall(999_999).await;
        forget_server_firewall_lock(999_999);
    }
}
