//! Enrollment against a local fake panel, interactive setup through a
//! scripted terminal, and TLS path discovery.

use serde_json::{Value, json};

use super::super::*;
use super::{Terminal, sample_config};
use crate::test_support::{self as support, Panel, local_config_lock, local_config_lock_blocking};

const ENROLL: &str = "/api/daemon/enroll";

fn node(use_ssl: bool) -> Value {
    json!({
        "name": "Node 1",
        "fqdn": "node.skyport.test",
        "daemon_port": 2800,
        "sftp_port": 2022,
        "use_ssl": use_ssl,
        "location_name": "Home",
        "location_country": "GB",
        "updated_at": "2026-01-01T00:00:00Z",
    })
}

fn enrollment(protocol_version: u32, node: Value) -> Value {
    json!({
        "configuration": node,
        "daemon_callback_token": "issued-callback",
        "daemon_secret": "issued-secret",
        "daemon_uuid": "11111111-2222-3333-4444-555555555555",
        "heartbeat_interval_seconds": 30,
        "node_id": 42,
        "panel_time": "2026-01-01T00:00:00Z",
        "panel_version": "1.2.3",
        "protocol_version": protocol_version,
        "task_poll_interval_seconds": 5,
    })
}

fn local_toml() -> String {
    std::fs::read_to_string(support::root().join("config/local.toml")).unwrap_or_default()
}

fn dead_url() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    format!("http://{address}")
}

#[tokio::test]
async fn enrolled_daemons_skip_enrollment() {
    let _lock = local_config_lock().await;
    let panel = Panel::spawn().await;
    let mut config = sample_config(&panel.url, None);
    config.panel.daemon_secret = Some("secret".to_string());

    let configured = ensure_configured(config).await.unwrap();

    assert_eq!(configured.panel.daemon_secret.as_deref(), Some("secret"));
    assert!(panel.requests().is_empty());
    assert_eq!(local_toml(), "");
}

#[tokio::test]
async fn enrollment_stores_the_issued_identity() {
    let _lock = local_config_lock().await;
    let panel = Panel::spawn().await;
    panel.respond(ENROLL, 200, enrollment(PROTOCOL_VERSION, node(false)));

    let configured = ensure_configured(sample_config(&format!("{}/", panel.url), Some("tok")))
        .await
        .unwrap();

    assert_eq!(
        configured.panel.daemon_secret.as_deref(),
        Some("issued-secret")
    );
    assert_eq!(
        configured.panel.daemon_callback_token.as_deref(),
        Some("issued-callback")
    );
    assert_eq!(configured.panel.node_id, Some(42));
    assert_eq!(configured.panel.configuration_token, None);
    assert_eq!(
        configured.daemon.uuid,
        "11111111-2222-3333-4444-555555555555"
    );
    let node = configured.node.unwrap();
    assert_eq!(node.fqdn, "node.skyport.test");
    assert_eq!(node.daemon_port, 2800);

    let requests = panel.requests_to(ENROLL);
    assert_eq!(requests.len(), 1);
    let body = &requests[0].body;
    assert_eq!(requests[0].method, "POST");
    assert_eq!(body["token"], "tok");
    assert_eq!(body["uuid"], "00000000-0000-0000-0000-000000000000");
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(body["protocol_version"], PROTOCOL_VERSION);
    assert_eq!(body["os"], std::env::consts::OS);
    assert_eq!(body["arch"], std::env::consts::ARCH);
    assert_eq!(body["reported_ip"], Value::Null);
    assert_eq!(
        body["capabilities"],
        json!({"docker": true, "metrics": true, "sftp": true})
    );
    assert_eq!(body["docker"], json!({"version": "unknown"}));
    assert!(!body["hostname"].as_str().unwrap().is_empty());

    let persisted = local_toml();
    for expected in [
        "issued-secret",
        "issued-callback",
        "11111111-2222-3333-4444-555555555555",
        "node.skyport.test",
    ] {
        assert!(
            persisted.contains(expected),
            "{expected} missing from {persisted}"
        );
    }
}

#[tokio::test]
async fn panels_with_another_protocol_are_refused() {
    let _lock = local_config_lock().await;
    let panel = Panel::spawn().await;
    panel.respond(ENROLL, 200, enrollment(PROTOCOL_VERSION + 1, node(false)));

    let error = ensure_configured(sample_config(&panel.url, Some("tok")))
        .await
        .unwrap_err();

    assert_eq!(
        error.to_string(),
        incompatible_panel_message(PROTOCOL_VERSION + 1)
    );
    assert!(!local_toml().contains("issued-secret"));
}

async fn failure(config: DaemonConfig) -> String {
    let _lock = local_config_lock().await;
    ensure_configured(config).await.unwrap_err().to_string()
}

#[tokio::test]
async fn rejected_enrollments_report_the_panel_message() {
    let panel = Panel::spawn().await;
    panel.respond(
        ENROLL,
        401,
        json!({"message": "The enrollment token is invalid."}),
    );

    assert_eq!(
        failure(sample_config(&panel.url, Some("tok"))).await,
        "The enrollment token is invalid."
    );
}

#[tokio::test]
async fn rejected_enrollments_without_a_message_explain_the_status() {
    let panel = Panel::spawn().await;
    panel.respond(ENROLL, 500, json!("boom"));

    assert_eq!(
        failure(sample_config(&panel.url, Some("tok"))).await,
        "Panel configuration failed with status 500 Internal Server Error. Check the panel URL and configuration token, then try again."
    );
}

#[tokio::test]
async fn malformed_enrollments_are_rejected() {
    let panel = Panel::spawn().await;
    panel.respond(ENROLL, 200, json!({"node_id": 1}));

    assert_eq!(
        failure(sample_config(&panel.url, Some("tok"))).await,
        format!(
            "The panel at {} returned an invalid configuration response. Double-check the panel URL and try again.",
            panel.url
        )
    );
}

#[tokio::test]
async fn unreachable_and_invalid_panels_are_reported() {
    let url = dead_url();
    let message = failure(sample_config(&url, Some("tok"))).await;
    assert!(
        message.starts_with(&format!("Could not reach the panel at {url}: ")),
        "{message}"
    );

    assert_eq!(
        failure(sample_config("ftp://panel.skyport.test", Some("tok"))).await,
        "The panel URL is invalid. Enter a full http:// or https:// URL."
    );
}

#[tokio::test]
async fn enrollment_needs_a_terminal_without_bootstrap_values() {
    let message = failure(sample_config("https://panel.skyport.test", None)).await;
    assert!(
        message.starts_with("daemon requires interactive setup but no terminal is attached"),
        "{message}"
    );
}

#[tokio::test]
async fn compatibility_errors_are_fatal_even_interactively() {
    let _lock = local_config_lock().await;
    let panel = Panel::spawn().await;
    let message = incompatible_panel_message(PROTOCOL_VERSION + 7);
    panel.respond(ENROLL, 426, json!({ "message": message }));
    let terminal = Terminal::attach(&["unused"]);

    let error = ensure_configured(sample_config(&panel.url, Some("tok")))
        .await
        .unwrap_err();

    assert_eq!(error.to_string(), message);
    assert_eq!(terminal.remaining(), vec!["unused".to_string()]);
}

#[tokio::test]
async fn interactive_setup_prompts_until_enrollment_succeeds() {
    let _lock = local_config_lock().await;
    let panel = Panel::spawn().await;
    panel.respond(ENROLL, 200, enrollment(PROTOCOL_VERSION, node(false)));
    let dead = dead_url();
    let terminal = Terminal::attach(&[
        // Panel URL: empty (no default), invalid, then unreachable.
        "",
        "not a url",
        &format!("{dead}/"),
        // Configuration token: required, then given (trimmed).
        "",
        "  first-token  ",
        // Second round: the panel answers; keep the saved token.
        &panel.url,
        "",
    ]);

    let configured = ensure_configured(sample_config("", None)).await.unwrap();

    assert!(
        terminal.remaining().is_empty(),
        "{:?}",
        terminal.remaining()
    );
    assert_eq!(configured.panel.url, panel.url);
    assert_eq!(
        configured.panel.daemon_secret.as_deref(),
        Some("issued-secret")
    );
    let requests = panel.requests_to(ENROLL);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].body["token"], "first-token");
    assert!(local_toml().contains(&panel.url));
}

#[tokio::test]
async fn interactive_setup_offers_the_configured_panel_url() {
    let _lock = local_config_lock().await;
    let panel = Panel::spawn().await;
    panel.respond(ENROLL, 200, enrollment(PROTOCOL_VERSION, node(false)));
    let terminal = Terminal::attach(&["", "token"]);

    let configured = ensure_configured(sample_config(&format!(" {}/ ", panel.url), Some(" ")))
        .await
        .unwrap();

    assert!(terminal.remaining().is_empty());
    assert_eq!(configured.panel.url, panel.url);
    assert_eq!(panel.requests_to(ENROLL)[0].body["token"], "token");
}

#[tokio::test]
async fn interactive_setup_fails_when_input_ends() {
    let _lock = local_config_lock().await;
    let _terminal = Terminal::attach(&["https://panel.skyport.test"]);

    let error = ensure_configured(sample_config("", None))
        .await
        .unwrap_err();

    assert_eq!(error.to_string(), "failed to read setup input");
}

fn tls_files() -> (tempfile::TempDir, String, String) {
    let directory = tempfile::tempdir().unwrap();
    let cert = directory.path().join("cert.pem");
    let key = directory.path().join("key.pem");
    std::fs::write(&cert, "cert").unwrap();
    std::fs::write(&key, "key").unwrap();
    (
        directory,
        cert.to_string_lossy().into_owned(),
        key.to_string_lossy().into_owned(),
    )
}

#[tokio::test]
async fn ssl_nodes_prompt_for_missing_certificates() {
    let _lock = local_config_lock().await;
    let panel = Panel::spawn().await;
    panel.respond(ENROLL, 200, enrollment(PROTOCOL_VERSION, node(true)));
    let (_files, cert, key) = tls_files();
    let terminal = Terminal::attach(&["/nonexistent/cert.pem", &cert, &key]);

    let configured = ensure_configured(sample_config(&panel.url, Some("tok")))
        .await
        .unwrap();

    assert!(terminal.remaining().is_empty());
    let node = configured.node.unwrap();
    assert_eq!(node.tls_cert_path.as_deref(), Some(cert.as_str()));
    assert_eq!(node.tls_key_path.as_deref(), Some(key.as_str()));
    let persisted = local_toml();
    assert!(
        persisted.contains(&cert) && persisted.contains(&key),
        "{persisted}"
    );
}

fn ssl_config(cert: Option<&str>, key: Option<&str>) -> DaemonConfig {
    let mut config = sample_config("https://panel.skyport.test", None);
    let mut node: NodeSection = serde_json::from_value(node(true)).unwrap();
    node.tls_cert_path = cert.map(str::to_string);
    node.tls_key_path = key.map(str::to_string);
    config.node = Some(node);
    config
}

#[test]
fn nodes_without_ssl_or_with_certificates_need_nothing() {
    let _lock = local_config_lock_blocking();

    let mut config = sample_config("https://panel.skyport.test", None);
    ensure_node_runtime_configuration(&mut config).unwrap();
    assert!(config.node.is_none());

    let mut config = ssl_config(None, None);
    config.node.as_mut().unwrap().use_ssl = false;
    ensure_node_runtime_configuration(&mut config).unwrap();
    assert_eq!(config.node.unwrap().tls_cert_path, None);

    let (_files, cert, key) = tls_files();
    let mut config = ssl_config(Some(&cert), Some(&key));
    ensure_node_runtime_configuration(&mut config).unwrap();
    assert_eq!(config.node.unwrap().tls_cert_path, Some(cert));
    assert_eq!(local_toml(), "");
}

#[test]
fn missing_certificates_need_a_terminal() {
    let _lock = local_config_lock_blocking();
    let (_files, cert, _key) = tls_files();

    for config in [
        ssl_config(None, None),
        ssl_config(Some(&cert), None),
        ssl_config(Some(&cert), Some("/nonexistent/key.pem")),
        ssl_config(Some("/nonexistent/cert.pem"), Some(&cert)),
    ] {
        let mut config = config;
        let error = ensure_node_runtime_configuration(&mut config).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("daemon requires interactive setup"),
            "{error}"
        );
    }
}

#[tokio::test]
async fn enrolled_daemons_still_check_their_certificates() {
    let _lock = local_config_lock().await;
    let mut config = ssl_config(None, None);
    config.panel.daemon_secret = Some("secret".to_string());

    assert!(ensure_configured(config).await.is_err());
}

#[test]
fn prompts_fall_back_to_their_default() {
    let _terminal = Terminal::attach(&["", "  typed  "]);

    assert_eq!(prompt_line("Label", Some("fallback")).unwrap(), "fallback");
    assert_eq!(prompt_line("Label", Some("fallback")).unwrap(), "typed");
    assert!(prompt_line("Label", None).is_err());
}

#[test]
fn blank_defaults_are_not_offered() {
    let _terminal = Terminal::attach(&[""]);

    assert_eq!(prompt_line("Label", Some("   ")).unwrap(), "   ");
}
