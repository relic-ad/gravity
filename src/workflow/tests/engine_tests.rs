//! Triggers, conditions, actions and the engine loop, driven against a real
//! registry, the fake docker CLI and a local HTTP server for webhooks.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::*;
use crate::test_support::{
    self as support, FakeDocker, Panel, console, console_contains, eventually, fake_docker,
};

fn step(step_type: &str, kind: &str, config: &[(&str, &str)]) -> ManagedServerWorkflowStep {
    ManagedServerWorkflowStep {
        id: format!("{step_type}-{kind}"),
        step_type: step_type.to_string(),
        kind: kind.to_string(),
        config: config
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect::<BTreeMap<_, _>>(),
    }
}

fn trigger(kind: &str, config: &[(&str, &str)]) -> ManagedServerWorkflowStep {
    step("trigger", kind, config)
}

fn condition(kind: &str, config: &[(&str, &str)]) -> ManagedServerWorkflowStep {
    step("condition", kind, config)
}

fn action(kind: &str, config: &[(&str, &str)]) -> ManagedServerWorkflowStep {
    step("action", kind, config)
}

fn workflow(id: u64, nodes: Vec<ManagedServerWorkflowStep>) -> ManagedServerWorkflow {
    ManagedServerWorkflow {
        id,
        name: format!("Workflow {id}"),
        nodes,
    }
}

fn state(previous_status: Option<&str>) -> WorkflowState {
    WorkflowState {
        first_seen: HashMap::new(),
        last_server_status: previous_status.map(str::to_string),
        cooldowns: HashMap::new(),
    }
}

fn server_with_status(id: u64, status: &str) -> ManagedServerRecord {
    let mut server = support::server(id);
    server.status = status.to_string();
    server
}

/// Fake docker handlers for a running container that records what reaches
/// its stdin.
fn running_container(id: u64) -> FakeDocker {
    let docker = fake_docker(id);
    docker
        .on(
            "inspect",
            r#"if [ -f "$dir/stopped" ]; then echo false; else echo true; fi"#,
        )
        .on("kill", r#"touch "$dir/stopped""#)
        .on("exec", r#"cat >> "$dir/stdin""#);
    docker
}

fn fires(kind: &str, config: &[(&str, &str)], previous: Option<&str>, current: &str) -> bool {
    let server = server_with_status(1, current);
    check_trigger(&trigger(kind, config), 1, &server, &state(previous), 0).unwrap()
}

#[test]
fn state_triggers_fire_on_the_transition_only() {
    let target = [("target_state", "running")];
    assert!(fires("state_change", &target, Some("starting"), "running"));
    assert!(fires("state_change", &target, None, "running"));
    assert!(!fires("state_change", &target, Some("running"), "running"));
    assert!(!fires("state_change", &target, Some("offline"), "starting"));
    assert!(!fires("state_change", &[], Some("offline"), "running"));
    assert!(!fires(
        "state_change",
        &[("target_state", "")],
        Some("offline"),
        ""
    ));

    assert!(fires("startup", &[], Some("starting"), "running"));
    assert!(fires("startup", &[], None, "running"));
    assert!(!fires("startup", &[], Some("running"), "running"));
    assert!(!fires("startup", &[], Some("offline"), "starting"));

    assert!(fires("shutdown", &[], Some("stopping"), "offline"));
    assert!(fires("shutdown", &[], Some("running"), "offline"));
    assert!(!fires("shutdown", &[], Some("offline"), "offline"));
    assert!(!fires("shutdown", &[], Some("running"), "stopping"));

    assert!(fires("crash", &[], Some("running"), "offline"));
    assert!(!fires("crash", &[], Some("stopping"), "offline"));
    assert!(!fires("crash", &[], None, "offline"));
    assert!(!fires("crash", &[], Some("running"), "running"));
}

#[test]
fn unsupported_triggers_never_fire() {
    for kind in [
        "high_cpu",
        "high_memory",
        "disk_full",
        "backup_complete",
        "backup_failed",
        "console_match",
        "unknown",
    ] {
        assert!(!fires(kind, &[], Some("running"), "offline"), "{kind}");
        assert!(!fires(kind, &[], Some("offline"), "running"), "{kind}");
    }
}

#[test]
fn schedule_triggers_need_a_positive_interval() {
    let mut state = state(None);
    state.first_seen.insert(1, 0);
    let server = support::server(1);

    for interval in ["0", "", "soon", "-5"] {
        let trigger = trigger("schedule", &[("interval", interval)]);
        assert!(!check_trigger(&trigger, 1, &server, &state, 1_000_000).unwrap());
    }
    assert!(!check_trigger(&trigger("schedule", &[]), 1, &server, &state, 1_000_000).unwrap());

    let trigger = trigger("schedule", &[("interval", "1")]);
    assert!(!check_trigger(&trigger, 1, &server, &state, 59).unwrap());
    assert!(check_trigger(&trigger, 1, &server, &state, 60).unwrap());
}

fn holds(kind: &str, config: &[(&str, &str)], status: &str) -> bool {
    let server = server_with_status(1, status);
    check_condition(&condition(kind, config), 1, &server, &state(None), 0).unwrap()
}

#[test]
fn status_conditions_follow_the_server_status() {
    assert!(holds("server_online", &[], "running"));
    assert!(!holds("server_online", &[], "starting"));
    assert!(!holds("server_online", &[], "offline"));

    assert!(holds("server_offline", &[], "offline"));
    assert!(!holds("server_offline", &[], "running"));
    assert!(!holds("server_offline", &[], "stopping"));
}

#[test]
fn conditions_without_data_or_configuration_pass() {
    for kind in [
        "cpu_above",
        "cpu_below",
        "memory_above",
        "memory_below",
        "unknown",
    ] {
        assert!(holds(kind, &[], "offline"), "{kind}");
    }
    assert!(holds("time_between", &[], "offline"));
    assert!(holds("time_between", &[("start", "10:00")], "offline"));
    assert!(holds("time_between", &[("end", "10:00")], "offline"));
    assert!(holds("day_of_week", &[], "offline"));
    assert!(holds("day_of_week", &[("days", "")], "offline"));
    assert!(holds("cooldown", &[], "offline"));
    assert!(holds("cooldown", &[("minutes", "0")], "offline"));
}

fn holds_at(kind: &str, config: &[(&str, &str)], now: u64) -> bool {
    let server = support::server(1);
    check_condition(&condition(kind, config), 1, &server, &state(None), now).unwrap()
}

/// Unix time of `hh:mm` UTC on Thursday 1 January 1970 plus `days`.
fn at(days: u64, hours: u64, minutes: u64) -> u64 {
    days * 86_400 + hours * 3_600 + minutes * 60
}

#[test]
fn day_of_week_conditions_match_the_day() {
    // 1 January 1970 was a Thursday.
    let thursday = at(0, 12, 0);
    let monday = at(4, 0, 0);

    assert!(holds_at("day_of_week", &[("days", "Thu")], thursday));
    assert!(holds_at("day_of_week", &[("days", "mon, thu")], thursday));
    assert!(!holds_at("day_of_week", &[("days", "Fri")], thursday));
    assert!(holds_at("day_of_week", &[("days", "Mon")], monday));
    assert!(!holds_at("day_of_week", &[("days", "Thu")], monday));
}

#[test]
fn time_between_conditions_compare_against_the_tick_time() {
    let day = [("start", "09:00"), ("end", "17:30")];
    assert!(holds_at("time_between", &day, at(3, 9, 0)));
    assert!(holds_at("time_between", &day, at(3, 12, 0)));
    assert!(holds_at("time_between", &day, at(3, 17, 30)));
    assert!(!holds_at("time_between", &day, at(3, 8, 59)));
    assert!(!holds_at("time_between", &day, at(3, 17, 31)));
}

#[test]
fn time_between_windows_may_wrap_past_midnight() {
    let night = [("start", "22:00"), ("end", "06:00")];
    assert!(holds_at("time_between", &night, at(9, 22, 0)));
    assert!(holds_at("time_between", &night, at(9, 23, 30)));
    assert!(holds_at("time_between", &night, at(9, 0, 0)));
    assert!(holds_at("time_between", &night, at(9, 6, 0)));
    assert!(!holds_at("time_between", &night, at(9, 6, 1)));
    assert!(!holds_at("time_between", &night, at(9, 12, 0)));
    assert!(!holds_at("time_between", &night, at(9, 21, 59)));
}

#[test]
fn clock_helpers_format_utc_time() {
    assert_eq!(chrono_now_hhmm(0), "00:00");
    assert_eq!(chrono_now_hhmm(at(400, 7, 5) + 59), "07:05");
    assert_eq!(chrono_now_hhmm(at(1, 23, 59)), "23:59");

    let names: Vec<String> = (0..7)
        .map(|day| chrono_today_abbrev(at(day, 1, 0)))
        .collect();
    assert_eq!(names, ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"]);
    assert_eq!(chrono_today_abbrev(at(7, 23, 59)), "Thu");
}

#[test]
fn now_secs_tracks_the_system_clock() {
    let now = WorkflowState::now_secs();
    let expected = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(now.abs_diff(expected) <= 1, "{now} vs {expected}");
}

async fn evaluate(
    registry: &ServerRegistry,
    server: &ManagedServerRecord,
    workflow: &ManagedServerWorkflow,
    state: &mut WorkflowState,
) {
    let config = support::config("http://127.0.0.1:9");
    evaluate_workflow(&config, registry, server, workflow, state)
        .await
        .unwrap();
}

#[tokio::test]
async fn workflows_without_triggers_or_actions_do_nothing() {
    let (_dir, registry) = support::registry();
    let server = server_with_status(300_001, "running");
    registry.upsert_server(&server).unwrap();
    let mut state = state(Some("offline"));

    let only_trigger = workflow(1, vec![trigger("startup", &[])]);
    evaluate(&registry, &server, &only_trigger, &mut state).await;
    let only_action = workflow(2, vec![action("create_backup", &[])]);
    evaluate(&registry, &server, &only_action, &mut state).await;

    assert!(console(&registry, server.id).is_empty());
    assert!(state.cooldowns.is_empty());
    // A workflow is only "seen" once it can actually run.
    assert!(state.first_seen.is_empty());
}

#[tokio::test]
async fn workflows_run_their_actions_once_triggered() {
    let (_dir, registry) = support::registry();
    let server = server_with_status(300_002, "running");
    registry.upsert_server(&server).unwrap();
    let mut state = state(Some("starting"));
    let workflow = workflow(
        9,
        vec![
            trigger("crash", &[]),
            trigger("startup", &[]),
            condition("server_online", &[]),
            action("create_backup", &[]),
            action("delete_oldest_backup", &[]),
        ],
    );

    evaluate(&registry, &server, &workflow, &mut state).await;

    assert_eq!(
        console(&registry, server.id),
        vec![
            "Workflow 'Workflow 9' triggered.".to_string(),
            "Workflow requested a backup (manual trigger via panel required).".to_string(),
            "Workflow requested oldest backup deletion (manual trigger via panel required)."
                .to_string(),
        ]
    );
    assert!(state.cooldowns.contains_key(&9));
    assert!(state.first_seen.contains_key(&9));
}

#[tokio::test]
async fn a_failing_condition_stops_the_workflow() {
    let (_dir, registry) = support::registry();
    let server = server_with_status(300_003, "running");
    registry.upsert_server(&server).unwrap();
    let mut state = state(Some("starting"));
    let workflow = workflow(
        3,
        vec![
            trigger("startup", &[]),
            condition("server_online", &[]),
            condition("server_offline", &[]),
            action("create_backup", &[]),
        ],
    );

    evaluate(&registry, &server, &workflow, &mut state).await;

    assert!(console(&registry, server.id).is_empty());
    assert!(state.cooldowns.is_empty());
}

#[tokio::test]
async fn an_untriggered_workflow_does_not_run() {
    let (_dir, registry) = support::registry();
    let server = server_with_status(300_004, "running");
    registry.upsert_server(&server).unwrap();
    let mut state = state(Some("running"));
    let workflow = workflow(
        4,
        vec![trigger("startup", &[]), action("create_backup", &[])],
    );

    evaluate(&registry, &server, &workflow, &mut state).await;

    assert!(console(&registry, server.id).is_empty());
    assert!(state.cooldowns.is_empty());
}

#[tokio::test]
async fn a_failing_action_is_reported_and_stops_the_rest() {
    let (_dir, registry) = support::registry();
    let server = server_with_status(300_005, "running");
    registry.upsert_server(&server).unwrap();
    fake_docker(server.id).on("inspect", "echo false");
    let mut state = state(Some("starting"));
    let workflow = workflow(
        5,
        vec![
            trigger("startup", &[]),
            action("run_command", &[("command", "say hi")]),
            action("create_backup", &[]),
        ],
    );

    evaluate(&registry, &server, &workflow, &mut state).await;

    assert_eq!(
        console(&registry, server.id),
        vec![
            "Workflow 'Workflow 5' triggered.".to_string(),
            "Workflow 'Workflow 5' action 'run_command' failed: The server is not running."
                .to_string(),
        ]
    );
}

async fn run(action: &ManagedServerWorkflowStep, server: &ManagedServerRecord) -> Result<()> {
    run_with(action, server, false).await
}

async fn run_with(
    action: &ManagedServerWorkflowStep,
    server: &ManagedServerRecord,
    allow_private_webhooks: bool,
) -> Result<()> {
    let (_dir, registry) = support::registry();
    registry.upsert_server(server).unwrap();
    let mut config = support::config("http://127.0.0.1:9");
    config.daemon.allow_private_webhooks = allow_private_webhooks;
    execute_action(action, &config, &registry, server).await
}

#[tokio::test]
async fn command_actions_reach_the_server_console() {
    let server = server_with_status(300_010, "running");
    let docker = running_container(server.id);

    run(
        &action("run_command", &[("command", "time set day")]),
        &server,
    )
    .await
    .unwrap();
    run(
        &action("broadcast", &[("message", "Restarting soon")]),
        &server,
    )
    .await
    .unwrap();
    run(
        &action(
            "run_multiple_commands",
            &[("commands", "save-all\n\n  list  \n")],
        ),
        &server,
    )
    .await
    .unwrap();

    assert_eq!(
        docker.read("stdin"),
        "time set day\nsay Restarting soon\nsave-all\nlist\n"
    );
    assert!(
        docker
            .calls_starting("exec")
            .iter()
            .all(|call| call.contains("-i skyport-server-300010 sh -c cat > /proc/1/fd/0")),
        "{:?}",
        docker.calls()
    );
}

#[tokio::test]
async fn command_actions_need_their_configuration() {
    let server = server_with_status(300_011, "running");
    let docker = running_container(server.id);

    for kind in ["run_command", "broadcast", "run_multiple_commands"] {
        let error = run(&action(kind, &[]), &server).await.unwrap_err();
        assert!(error.to_string().starts_with("missing "), "{kind}: {error}");
    }
    assert!(docker.calls().is_empty());
}

#[tokio::test]
async fn multiple_commands_continue_past_failures() {
    let server = server_with_status(300_012, "offline");
    fake_docker(server.id).on("inspect", "echo false");

    run(
        &action("run_multiple_commands", &[("commands", "a\nb")]),
        &server,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn power_actions_change_the_runtime_state() {
    let (_dir, registry) = support::registry();
    let server = server_with_status(300_013, "offline");
    registry.upsert_server(&server).unwrap();
    let docker = fake_docker(server.id);
    docker.on("inspect", "echo false");
    let config = support::config("http://127.0.0.1:9");
    let status = || registry.get_server_status(server.id).unwrap().unwrap();

    // Start and restart hand an offline server to the lifecycle worker.
    execute_action(&action("power_start", &[]), &config, &registry, &server)
        .await
        .unwrap();
    assert_eq!(status(), "starting");
    registry
        .set_server_runtime(server.id, "offline", None, None)
        .unwrap();
    execute_action(&action("power_restart", &[]), &config, &registry, &server)
        .await
        .unwrap();
    assert_eq!(status(), "starting");

    // Kill settles a server whose container is gone.
    execute_action(&action("power_kill", &[]), &config, &registry, &server)
        .await
        .unwrap();
    assert_eq!(status(), "offline");

    // A running container is killed.
    docker
        .on("inspect", "echo true")
        .on("kill", "exit 0")
        .on("rm", "exit 0");
    registry
        .set_server_runtime(server.id, "running", None, None)
        .unwrap();
    execute_action(&action("power_kill", &[]), &config, &registry, &server)
        .await
        .unwrap();
    assert_eq!(status(), "offline");
    assert_eq!(
        docker.calls_starting("kill"),
        vec!["kill skyport-server-300013"]
    );
}

#[tokio::test]
async fn power_actions_follow_the_same_rules_as_the_panel() {
    let (_dir, registry) = support::registry();
    let server = server_with_status(300_019, "offline");
    registry.upsert_server(&server).unwrap();
    fake_docker(server.id).on("inspect", "echo false");
    let config = support::config("http://127.0.0.1:9");

    // A workflow can't start a server that is still installing...
    registry
        .set_server_runtime(server.id, "installing", None, None)
        .unwrap();
    let error = execute_action(&action("power_start", &[]), &config, &registry, &server)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("installing"), "{error}");
    assert_eq!(
        registry.get_server_status(server.id).unwrap().as_deref(),
        Some("installing")
    );

    // ...nor overwrite a transfer.
    registry
        .set_server_runtime(server.id, "transferring", None, None)
        .unwrap();
    let error = execute_action(&action("power_restart", &[]), &config, &registry, &server)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("transfer"), "{error}");
    assert_eq!(
        registry.get_server_status(server.id).unwrap().as_deref(),
        Some("transferring")
    );
}

#[tokio::test]
async fn stop_actions_without_a_stop_command_send_nothing() {
    let mut server = server_with_status(300_014, "running");
    server.cargo.config_stop = String::new();
    let docker = running_container(server.id);

    run(&action("power_stop", &[]), &server).await.unwrap();

    assert!(docker.calls_starting("exec").is_empty());
}

#[tokio::test]
async fn stop_actions_skip_containers_docker_does_not_know() {
    let server = server_with_status(300_015, "running");
    // The inspect handler is missing, so docker reports "No such object" and
    // the container counts as stopped.
    let docker = fake_docker(server.id);

    run(&action("power_stop", &[]), &server).await.unwrap();

    assert_eq!(docker.calls().len(), 1);
}

#[tokio::test]
async fn delay_actions_wait_within_bounds() {
    let server = support::server(300_016);

    let started = std::time::Instant::now();
    run(&action("delay", &[("seconds", "1")]), &server)
        .await
        .unwrap();
    assert!(started.elapsed() >= Duration::from_secs(1));

    // Zero, out of range and malformed delays are skipped.
    let started = std::time::Instant::now();
    for seconds in ["0", "301", "soon"] {
        run(&action("delay", &[("seconds", seconds)]), &server)
            .await
            .unwrap();
    }
    run(&action("delay", &[]), &server).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn delays_cap_at_five_minutes() {
    tokio::time::pause();
    let server = support::server(300_017);

    let started = tokio::time::Instant::now();
    run(&action("delay", &[("seconds", "300")]), &server)
        .await
        .unwrap();
    assert_eq!(started.elapsed().as_secs(), 300);
}

#[tokio::test]
async fn unknown_actions_are_ignored() {
    let server = support::server(300_018);
    let docker = fake_docker(server.id);

    run(&action("launch_rocket", &[]), &server).await.unwrap();
    run(&action("power_dance", &[]), &server).await.unwrap();

    assert!(docker.calls().is_empty());
}

#[tokio::test]
async fn webhooks_post_the_server_state() {
    let panel = Panel::spawn().await;
    let server = server_with_status(300_020, "running");

    run_with(
        &action("webhook", &[("url", &format!("{}/hooks/a", panel.url))]),
        &server,
        true,
    )
    .await
    .unwrap();

    let requests = panel.requests_to("/hooks/a");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "POST");
    assert_eq!(
        requests[0].body,
        json!({
            "server_id": 300_020,
            "server_name": "Server 300020",
            "server_status": "running",
        })
    );
}

#[tokio::test]
async fn webhooks_can_use_get() {
    let panel = Panel::spawn().await;
    let server = support::server(300_021);

    for method in ["get", "GET"] {
        run_with(
            &action(
                "webhook",
                &[
                    ("url", &format!("{}/hooks/b", panel.url)),
                    ("method", method),
                ],
            ),
            &server,
            true,
        )
        .await
        .unwrap();
    }
    run_with(
        &action(
            "webhook",
            &[
                ("url", &format!("{}/hooks/b", panel.url)),
                ("method", "put"),
            ],
        ),
        &server,
        true,
    )
    .await
    .unwrap();

    let methods: Vec<_> = panel
        .requests_to("/hooks/b")
        .into_iter()
        .map(|request| (request.method, request.body))
        .collect();
    assert_eq!(methods.len(), 3);
    assert_eq!(methods[0], ("GET".to_string(), Value::Null));
    assert_eq!(methods[1], ("GET".to_string(), Value::Null));
    assert_eq!(methods[2].0, "POST");
}

#[tokio::test]
async fn private_webhooks_are_refused_by_default() {
    let panel = Panel::spawn().await;
    let server = support::server(300_022);

    let error = run(
        &action("webhook", &[("url", &format!("{}/hooks/c", panel.url))]),
        &server,
    )
    .await
    .unwrap_err();

    assert!(error.to_string().contains("private or internal"), "{error}");
    assert!(panel.requests().is_empty());

    let error = run(&action("webhook", &[]), &server).await.unwrap_err();
    assert_eq!(error.to_string(), "missing URL");
}

#[tokio::test]
async fn webhook_hosts_by_name_are_pinned() {
    let panel = Panel::spawn().await;
    let port = panel.url.rsplit(':').next().unwrap();
    let target = vet_webhook_url(&format!("http://localhost:{port}/x"), true)
        .await
        .unwrap();

    let (domain, addresses) = target.pinned.clone().unwrap();
    assert_eq!(domain, "localhost");
    assert!(addresses.iter().all(|address| address.ip().is_loopback()));
    assert!(
        addresses
            .iter()
            .all(|address| address.port().to_string() == port)
    );

    // Without the opt-in, a name resolving to loopback is refused.
    assert!(
        vet_webhook_url(&format!("http://localhost:{port}/x"), false)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn unreachable_webhooks_fail_the_action() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let server = support::server(300_023);

    assert!(
        run_with(
            &action("webhook", &[("url", &format!("http://{address}/gone"))]),
            &server,
            true,
        )
        .await
        .is_err()
    );
}

fn service(
    registry: &ServerRegistry,
    config: DaemonConfig,
) -> (
    CancellationToken,
    watch::Sender<DaemonConfig>,
    tokio::task::JoinHandle<Result<()>>,
) {
    let (config_tx, config_rx) = watch::channel(config);
    let cancellation = CancellationToken::new();
    let handle =
        tokio::spawn(WorkflowService::new(config_rx, registry.clone(), cancellation.clone()).run());
    (cancellation, config_tx, handle)
}

#[tokio::test]
async fn the_engine_runs_workflows_on_status_changes() {
    let (_dir, registry) = support::registry();
    let mut server = server_with_status(300_030, "offline");
    server.workflows = vec![workflow(
        30,
        vec![trigger("startup", &[]), action("create_backup", &[])],
    )];
    registry.upsert_server(&server).unwrap();
    // A server without workflows on the same node is skipped.
    registry.upsert_server(&support::server(300_031)).unwrap();

    let (cancellation, _config_tx, handle) =
        service(&registry, support::config("http://127.0.0.1:9"));

    // The first tick only records the current status.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(console(&registry, server.id).is_empty());

    registry
        .set_server_runtime(server.id, "running", None, None)
        .unwrap();
    assert!(
        eventually(Duration::from_secs(12), || console_contains(
            &registry,
            server.id,
            "Workflow 'Workflow 30' triggered."
        ))
        .await
    );

    cancellation.cancel();
    handle.await.unwrap().unwrap();
    assert!(console(&registry, 300_031).is_empty());
    assert_eq!(
        console(&registry, server.id)
            .iter()
            .filter(|line| line.contains("triggered"))
            .count(),
        1
    );
}

#[tokio::test]
async fn the_engine_idles_until_the_daemon_is_enrolled() {
    let (_dir, registry) = support::registry();
    let mut server = server_with_status(300_032, "running");
    server.workflows = vec![workflow(
        32,
        vec![
            trigger("state_change", &[("target_state", "running")]),
            action("create_backup", &[]),
        ],
    )];
    registry.upsert_server(&server).unwrap();
    registry
        .set_server_runtime(server.id, "offline", None, None)
        .unwrap();

    let mut config = support::config("http://127.0.0.1:9");
    config.panel.node_id = None;
    let (cancellation, _config_tx, handle) = service(&registry, config);

    tokio::time::sleep(Duration::from_millis(300)).await;
    registry
        .set_server_runtime(server.id, "running", None, None)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    cancellation.cancel();
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(console(&registry, server.id).is_empty());
}

#[tokio::test]
async fn cooldown_conditions_hold_back_repeat_runs() {
    let (_dir, registry) = support::registry();
    let server = server_with_status(300_040, "running");
    registry.upsert_server(&server).unwrap();
    let workflow = workflow(
        40,
        vec![
            trigger("startup", &[]),
            condition("cooldown", &[("minutes", "10")]),
            action("create_backup", &[]),
        ],
    );
    let runs = || {
        console(&registry, server.id)
            .iter()
            .filter(|line| line.contains("triggered"))
            .count()
    };

    // The first start runs the workflow.
    let mut state = state(Some("starting"));
    evaluate(&registry, &server, &workflow, &mut state).await;
    assert_eq!(runs(), 1);

    // The server restarts right away: still cooling down.
    state.last_server_status = Some("offline".to_string());
    evaluate(&registry, &server, &workflow, &mut state).await;
    assert_eq!(runs(), 1);

    // Ten minutes after the last run it may run again.
    let last = state.cooldowns[&40];
    state.cooldowns.insert(40, last - 600);
    state.last_server_status = Some("offline".to_string());
    evaluate(&registry, &server, &workflow, &mut state).await;
    assert_eq!(runs(), 2);
}

#[test]
fn cooldowns_count_from_the_last_run_of_that_workflow() {
    let server = support::server(1);
    let cooldown = condition("cooldown", &[("minutes", "2")]);
    let mut state = state(None);

    assert!(check_condition(&cooldown, 7, &server, &state, 1_000).unwrap());
    state.cooldowns.insert(7, 1_000);
    assert!(!check_condition(&cooldown, 7, &server, &state, 1_000).unwrap());
    assert!(!check_condition(&cooldown, 7, &server, &state, 1_119).unwrap());
    assert!(check_condition(&cooldown, 7, &server, &state, 1_120).unwrap());
    // Another workflow's runs do not count.
    assert!(check_condition(&cooldown, 8, &server, &state, 1_000).unwrap());
    // A malformed duration means no cooldown.
    let malformed = condition("cooldown", &[("minutes", "soon")]);
    assert!(check_condition(&malformed, 7, &server, &state, 1_000).unwrap());
}

#[test]
fn addresses_next_to_reserved_ranges_are_public() {
    // Each address shares a prefix with a refused range but lies outside it.
    for ip in [
        "1.0.0.1",
        "11.0.0.1",
        "100.63.255.255",
        "126.255.255.255",
        "128.0.0.1",
        "169.253.0.1",
        "169.255.0.1",
        "172.15.255.255",
        "192.0.1.1",
        "192.0.3.1",
        "192.1.0.1",
        "192.88.98.1",
        "192.88.100.1",
        "192.89.99.1",
        "192.167.0.1",
        "192.169.0.1",
        "198.17.0.1",
        "198.20.0.1",
        "198.51.99.1",
        "198.51.101.1",
        "198.52.100.1",
        "203.0.112.1",
        "203.0.114.1",
        "203.1.113.1",
        "223.255.255.255",
    ] {
        assert!(is_public_ip(ip.parse().unwrap()), "{ip} was refused");
    }
    for ip in [
        "0.1.2.3",
        "10.1.2.3",
        "100.64.0.1",
        "127.1.2.3",
        "169.254.169.254",
        "172.16.0.1",
        "172.31.255.255",
        "192.0.0.9",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.19.255.255",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "255.255.255.255",
    ] {
        assert!(!is_public_ip(ip.parse().unwrap()), "{ip} was allowed");
    }
}
