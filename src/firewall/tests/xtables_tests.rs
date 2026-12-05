//! Firewall sync and cleanup against a fake `iptables`/`ip6tables` and the
//! fake docker CLI (for the container addresses).

use std::path::PathBuf;

use super::*;
use crate::test_support::{self as support, fake_docker};

/// A fake `iptables`/`ip6tables`. Every call is logged as
/// `<binary> <args...>`; `handler` is a shell snippet that sees the binary
/// in `$bin` and the arguments in `$@`.
struct Xtables {
    directory: tempfile::TempDir,
}

impl Xtables {
    fn new(handler: &str) -> Xtables {
        let directory = tempfile::tempdir().unwrap();
        let calls = directory.path().join("calls");
        std::fs::write(
            directory.path().join("xtables.sh"),
            format!(
                "bin=\"$1\"; shift\nprintf '%s %s\\n' \"$bin\" \"$*\" >> '{}'\n{handler}\n",
                calls.display()
            ),
        )
        .unwrap();
        Xtables { directory }
    }

    fn script(&self) -> PathBuf {
        self.directory.path().join("xtables.sh")
    }

    fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.directory.path().join("calls"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    async fn run<F: Future>(&self, future: F) -> F::Output {
        FAKE_XTABLES.scope(self.script(), future).await
    }
}

fn rule(
    id: u64,
    direction: &str,
    action: &str,
    source: &str,
    port: Option<u64>,
) -> ManagedServerFirewallRule {
    ManagedServerFirewallRule {
        id,
        direction: direction.to_string(),
        action: action.to_string(),
        protocol: "tcp".to_string(),
        source: source.to_string(),
        port_start: port,
        port_end: None,
    }
}

fn call(binary: &str, args: &[String]) -> String {
    format!("{binary} -w 5 {}", args.join(" "))
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| arg.to_string()).collect()
}

/// Docker reports these networks for the container of `server_id`.
fn container_networks(server_id: u64, networks: &str) {
    fake_docker(server_id).on("inspect", &format!("echo '{networks}'"));
}

#[tokio::test]
async fn rules_are_applied_per_family_to_the_container_addresses() {
    let mut server = support::server(500_001);
    let inbound = rule(1, "inbound", "allow", "203.0.113.0/24", Some(25565));
    let outbound = rule(2, "egress", "deny", "198.51.100.7", None);
    let inbound_v6 = rule(3, "inbound", "deny", "2001:db8::/32", None);
    server.firewall_rules = vec![inbound.clone(), outbound.clone(), inbound_v6];
    container_networks(
        server.id,
        r#"{"bridge":{"IPAddress":"172.17.0.9","GlobalIPv6Address":""}}"#,
    );
    let chain_in = inbound_chain_name(server.id);
    let chain_out = outbound_chain_name(server.id);
    let xtables = Xtables::new(&format!(
        r#"case "$bin $*" in
  "iptables -w 5 -S DOCKER-USER")
    echo "-N DOCKER-USER"
    echo "-A DOCKER-USER -d 172.17.0.3/32 -j {chain_in}"
    echo "-A DOCKER-USER -j RETURN" ;;
  "ip6tables -w 5 -S DOCKER-USER")
    echo "-N DOCKER-USER" ;;
esac"#
    ));

    xtables.run(sync_server_firewall(&server)).await;

    let append = |rule: &ManagedServerFirewallRule, chain: &str| {
        call(
            "iptables",
            &build_rule_append_args(chain, &validate_firewall_rule(rule).unwrap()),
        )
    };
    assert_eq!(
        xtables.calls(),
        vec![
            "iptables -w 5 -S DOCKER-USER".to_string(),
            call(
                "iptables",
                &strings(&["-D", "DOCKER-USER", "-d", "172.17.0.3/32", "-j", &chain_in])
            ),
            call("iptables", &strings(&["-N", &chain_in])),
            call("iptables", &strings(&["-F", &chain_in])),
            append(&inbound, &chain_in),
            call("iptables", &strings(&["-A", &chain_in, "-j", "RETURN"])),
            call(
                "iptables",
                &strings(&[
                    "-I",
                    "DOCKER-USER",
                    "1",
                    "-d",
                    "172.17.0.9",
                    "-j",
                    &chain_in
                ])
            ),
            call("iptables", &strings(&["-N", &chain_out])),
            call("iptables", &strings(&["-F", &chain_out])),
            append(&outbound, &chain_out),
            call("iptables", &strings(&["-A", &chain_out, "-j", "RETURN"])),
            call(
                "iptables",
                &strings(&[
                    "-I",
                    "DOCKER-USER",
                    "1",
                    "-s",
                    "172.17.0.9",
                    "-j",
                    &chain_out
                ])
            ),
            // The container has no IPv6 address: stale IPv6 chains go.
            "ip6tables -w 5 -S DOCKER-USER".to_string(),
            call("ip6tables", &strings(&["-F", &chain_in])),
            call("ip6tables", &strings(&["-X", &chain_in])),
            call("ip6tables", &strings(&["-F", &chain_out])),
            call("ip6tables", &strings(&["-X", &chain_out])),
        ]
    );
    assert!(
        append(&inbound, &chain_in).ends_with("-s 203.0.113.0/24 -p tcp --dport 25565 -j RETURN")
    );
}

#[tokio::test]
async fn families_without_rules_are_torn_down() {
    let mut server = support::server(500_002);
    server.firewall_rules = vec![rule(1, "inbound", "allow", "2001:db8::1", Some(22))];
    container_networks(
        server.id,
        r#"{"bridge":{"IPAddress":"172.17.0.4","GlobalIPv6Address":"2001:db8::4"}}"#,
    );
    let chain_in = inbound_chain_name(server.id);
    let chain_out = outbound_chain_name(server.id);
    let xtables = Xtables::new("");

    xtables.run(sync_server_firewall(&server)).await;

    let calls = xtables.calls();
    assert_eq!(
        calls[..5],
        [
            "iptables -w 5 -S DOCKER-USER".to_string(),
            call("iptables", &strings(&["-F", &chain_in])),
            call("iptables", &strings(&["-X", &chain_in])),
            call("iptables", &strings(&["-F", &chain_out])),
            call("iptables", &strings(&["-X", &chain_out])),
        ]
    );
    assert_eq!(calls[5], "ip6tables -w 5 -S DOCKER-USER");
    assert!(calls.contains(&call(
        "ip6tables",
        &strings(&[
            "-I",
            "DOCKER-USER",
            "1",
            "-d",
            "2001:db8::4",
            "-j",
            &chain_in
        ])
    )));
    // Outbound has no IPv6 rules either: its chain is flushed and deleted.
    assert!(calls.contains(&call("ip6tables", &strings(&["-X", &chain_out]))));
}

#[tokio::test]
async fn servers_without_valid_rules_are_cleaned_up() {
    for rules in [vec![], vec![rule(1, "sideways", "allow", "10.0.0.1", None)]] {
        let mut server = support::server(500_003);
        server.firewall_rules = rules;
        let docker = fake_docker(server.id);
        let chain_in = inbound_chain_name(server.id);
        let xtables = Xtables::new(&format!(
            r#"case "$bin $*" in
  "iptables -w 5 -S DOCKER-USER") echo "-A DOCKER-USER -d 172.17.0.3/32 -j {chain_in}" ;;
  "ip6tables -w 5 -S DOCKER-USER") echo "ip6tables: No chain/target/match by that name." >&2; exit 1 ;;
  *" -X "*) echo "iptables: No chain/target/match by that name." >&2; exit 1 ;;
esac"#
        ));

        xtables.run(sync_server_firewall(&server)).await;

        assert_eq!(
            xtables.calls(),
            vec![
                "iptables -w 5 -S DOCKER-USER".to_string(),
                call(
                    "iptables",
                    &strings(&["-D", "DOCKER-USER", "-d", "172.17.0.3/32", "-j", &chain_in])
                ),
                call("iptables", &strings(&["-F", &chain_in])),
                call("iptables", &strings(&["-X", &chain_in])),
                call(
                    "iptables",
                    &strings(&["-F", &outbound_chain_name(server.id)])
                ),
                call(
                    "iptables",
                    &strings(&["-X", &outbound_chain_name(server.id)])
                ),
                "ip6tables -w 5 -S DOCKER-USER".to_string(),
            ]
        );
        // The container is not inspected when nothing is enforced.
        assert!(docker.calls().is_empty());
    }
}

#[tokio::test]
async fn cleanup_removes_both_families() {
    let server_id = 500_004;
    let xtables = Xtables::new("");

    xtables.run(cleanup_server_firewall(server_id)).await;

    let calls = xtables.calls();
    assert_eq!(calls.len(), 10, "{calls:?}");
    assert_eq!(calls[0], "iptables -w 5 -S DOCKER-USER");
    assert_eq!(calls[5], "ip6tables -w 5 -S DOCKER-USER");
}

#[tokio::test]
async fn existing_chains_and_failed_rules_do_not_stop_the_sync() {
    let mut server = support::server(500_005);
    server.firewall_rules = vec![
        rule(1, "inbound", "allow", "203.0.113.1", Some(1)),
        rule(2, "inbound", "deny", "203.0.113.2", Some(2)),
    ];
    container_networks(server.id, r#"{"bridge":{"IPAddress":"172.17.0.5"}}"#);
    let xtables = Xtables::new(
        r#"case "$*" in
  "-w 5 -N "*) echo "iptables: Chain already exists." >&2; exit 1 ;;
  *"--dport 1 "*) echo "iptables: Bad argument" >&2; exit 2 ;;
esac"#,
    );

    xtables.run(sync_server_firewall(&server)).await;

    let calls = xtables.calls();
    let chain_in = inbound_chain_name(server.id);
    // Every command still ran after the tolerated and the failed one.
    assert!(
        calls.iter().any(|call| call.contains("--dport 2 ")),
        "{calls:?}"
    );
    assert!(calls.contains(&call(
        "iptables",
        &strings(&[
            "-I",
            "DOCKER-USER",
            "1",
            "-d",
            "172.17.0.5",
            "-j",
            &chain_in
        ])
    )));
}

#[tokio::test]
async fn unknown_containers_are_not_firewalled() {
    let mut server = support::server(500_006);
    server.firewall_rules = vec![rule(1, "inbound", "allow", "203.0.113.1", None)];
    // No inspect handler: docker reports the container does not exist.
    let docker = fake_docker(server.id);
    let xtables = Xtables::new("");

    xtables.run(sync_server_firewall(&server)).await;

    assert_eq!(docker.calls().len(), 1);
    assert!(xtables.calls().is_empty());

    container_networks(server.id, "not json");
    xtables.run(sync_server_firewall(&server)).await;
    assert!(xtables.calls().is_empty());
}

#[tokio::test]
async fn a_missing_docker_user_chain_skips_enforcement() {
    let mut server = support::server(500_007);
    server.firewall_rules = vec![rule(1, "inbound", "allow", "203.0.113.1", None)];
    container_networks(server.id, r#"{"bridge":{"IPAddress":"172.17.0.7"}}"#);
    let xtables =
        Xtables::new(r#"echo "iptables: No chain/target/match by that name." >&2; exit 1"#);

    xtables.run(sync_server_firewall(&server)).await;

    // Nothing beyond the listings: IPv4 is skipped, IPv6 has nothing to clean.
    assert_eq!(
        xtables.calls(),
        vec![
            "iptables -w 5 -S DOCKER-USER".to_string(),
            "ip6tables -w 5 -S DOCKER-USER".to_string(),
        ]
    );
}

#[tokio::test]
async fn containers_without_addresses_get_their_chains_removed() {
    let mut server = support::server(500_008);
    server.firewall_rules = vec![rule(1, "inbound", "allow", "203.0.113.1", None)];
    container_networks(server.id, "null");
    let xtables = Xtables::new("");

    xtables.run(sync_server_firewall(&server)).await;

    let calls = xtables.calls();
    assert_eq!(calls.len(), 10, "{calls:?}");
    assert!(calls.iter().all(|call| !call.contains(" -N ")), "{calls:?}");
}

#[test]
fn firewall_errors_are_classified() {
    assert!(is_chain_exists_error("iptables: Chain already exists."));
    assert!(!is_chain_exists_error("iptables: Bad argument"));

    for missing in [
        "iptables: No chain/target/match by that name.",
        "ip6tables: Chain does not exist",
        "iptables v1.8: Chain 'X' doesn't exist.",
        "iptables: Bad rule (does a matching rule exist in that chain?).",
        "Bad rule",
    ] {
        assert!(is_missing_chain_or_rule_error(missing), "{missing}");
    }
    assert!(!is_missing_chain_or_rule_error(
        "Permission denied (you must be root)"
    ));
}

#[tokio::test]
async fn missing_iptables_is_reported_as_not_found() {
    let error = run_xtables(IpFamily::V4, &["-S".to_string()])
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound);
    assert_eq!(IpFamily::V6.binary(), "ip6tables");
}

#[test]
fn jump_deletes_are_parsed_from_short_and_long_rules() {
    let listing = "-N DOCKER-USER\n-A DOCKER-USER -j SKYPORT-SRV-1\n-A DOCKER-USER -j\n-A OTHER -s 10.0.0.1 -j SKYPORT-SRV-1\n-A DOCKER-USER -d 172.17.0.2/32 -j SKYPORT-SRV-1\n";

    assert_eq!(
        parse_docker_user_jump_delete_args(listing, "SKYPORT-SRV-1"),
        vec![
            strings(&["-D", "DOCKER-USER", "-j", "SKYPORT-SRV-1"]),
            strings(&[
                "-D",
                "DOCKER-USER",
                "-d",
                "172.17.0.2/32",
                "-j",
                "SKYPORT-SRV-1"
            ]),
        ]
    );
    assert!(parse_docker_user_jump_delete_args(listing, "SKYPORT-SRV-2").is_empty());
}
