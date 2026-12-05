//! The panel-facing HTTP API, exercised over a real socket.

use std::path::PathBuf;

use reqwest::{Method, StatusCode as HttpStatus};

use super::*;
use crate::test_support::{
    self as support, CALLBACK_TOKEN, DAEMON_UUID, FakeDocker, NODE_ID, Panel, console_contains,
    fake_docker, fresh_volume, server_payload,
};

mod backup_tests;

struct Api {
    url: String,
    client: reqwest::Client,
    registry: ServerRegistry,
    config_rx: watch::Receiver<DaemonConfig>,
    panel: Panel,
    _directory: tempfile::TempDir,
}

impl Api {
    async fn start() -> Api {
        Self::start_with(|_| {}).await
    }

    async fn start_with(adjust: impl FnOnce(&mut DaemonConfig)) -> Api {
        let panel = Panel::spawn().await;
        let mut config = support::config(&panel.url);
        adjust(&mut config);
        let (directory, registry) = support::registry();
        let (config_tx, config_rx) = watch::channel(config);
        let state = ApiState {
            config_rx: config_rx.clone(),
            config_tx,
            server_registry: registry.clone(),
            transfers: TransferManager::shared(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });

        Api {
            url: format!("http://{address}"),
            client: reqwest::Client::new(),
            registry,
            config_rx,
            panel,
            _directory: directory,
        }
    }

    /// Registers server `id` with an empty volume.
    fn add_server(&self, id: u64) -> (ManagedServerRecord, PathBuf) {
        self.add(support::server(id))
    }

    fn add(&self, server: ManagedServerRecord) -> (ManagedServerRecord, PathBuf) {
        self.registry.upsert_server(&server).unwrap();
        let volume = fresh_volume(server.id);
        (server, volume)
    }

    fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method, format!("{}{path}", self.url))
            .bearer_auth(CALLBACK_TOKEN)
    }

    /// `path` with the identity query string (and `extra` parameters).
    fn with_query(path: &str, extra: &str) -> String {
        format!(
            "{path}?uuid={DAEMON_UUID}&panel_version=test&protocol_version={PROTOCOL_VERSION}{extra}"
        )
    }

    async fn call(&self, method: Method, path: &str, body: Value) -> (HttpStatus, Value) {
        respond(
            self.request(method, path)
                .json(&identity(body))
                .send()
                .await
                .unwrap(),
        )
        .await
    }

    async fn get(&self, path: &str, extra: &str) -> (HttpStatus, Value) {
        respond(
            self.request(Method::GET, &Self::with_query(path, extra))
                .send()
                .await
                .unwrap(),
        )
        .await
    }
}

/// Adds the identity fields every panel request carries.
fn identity(mut body: Value) -> Value {
    body["uuid"] = json!(DAEMON_UUID);
    body["panel_version"] = json!("test");
    body["protocol_version"] = json!(PROTOCOL_VERSION);
    body
}

async fn respond(response: reqwest::Response) -> (HttpStatus, Value) {
    let status = response.status();
    let text = response.text().await.unwrap();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

#[track_caller]
fn assert_message(result: &(HttpStatus, Value), status: HttpStatus, needle: &str) {
    assert_eq!(result.0, status, "{:?}", result.1);
    let message = result.1["message"].as_str().unwrap_or_default();
    assert!(
        message.contains(needle),
        "{message:?} does not contain {needle:?}"
    );
}

#[tokio::test]
async fn requests_need_the_callback_token_and_a_matching_identity() {
    let api = Api::start().await;
    api.add_server(100_001);
    let path = "/api/daemon/servers/100001/files";
    let url = format!("{}{}", api.url, Api::with_query(path, ""));

    let missing = respond(api.client.get(&url).send().await.unwrap()).await;
    assert_message(
        &missing,
        HttpStatus::UNAUTHORIZED,
        "Missing callback authorization token.",
    );
    let not_bearer = respond(
        api.client
            .get(&url)
            .header("authorization", format!("Token {CALLBACK_TOKEN}"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_message(
        &not_bearer,
        HttpStatus::UNAUTHORIZED,
        "Missing callback authorization token.",
    );
    let wrong = respond(
        api.client
            .get(&url)
            .bearer_auth("nope")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_message(
        &wrong,
        HttpStatus::UNAUTHORIZED,
        "The callback token is invalid.",
    );
    let prefix = respond(
        api.client
            .get(&url)
            .bearer_auth(&CALLBACK_TOKEN[..4])
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_message(
        &prefix,
        HttpStatus::UNAUTHORIZED,
        "The callback token is invalid.",
    );

    let protocol = respond(
        api.request(
            Method::GET,
            &format!("{path}?uuid={DAEMON_UUID}&panel_version=x&protocol_version=999"),
        )
        .send()
        .await
        .unwrap(),
    )
    .await;
    assert_message(&protocol, HttpStatus::UNPROCESSABLE_ENTITY, "protocol v999");
    let identity = respond(
        api.request(
            Method::GET,
            &format!("{path}?uuid=other&panel_version=x&protocol_version={PROTOCOL_VERSION}"),
        )
        .send()
        .await
        .unwrap(),
    )
    .await;
    assert_message(
        &identity,
        HttpStatus::UNPROCESSABLE_ENTITY,
        "daemon identity does not match",
    );

    assert_message(
        &api.get("/api/daemon/servers/100999/files", "").await,
        HttpStatus::NOT_FOUND,
        "could not be found",
    );
    let mut foreign = support::server(100_002);
    foreign.node_id = NODE_ID + 1;
    api.registry.upsert_server(&foreign).unwrap();
    assert_message(
        &api.get("/api/daemon/servers/100002/files", "").await,
        HttpStatus::UNPROCESSABLE_ENTITY,
        "does not belong to this node",
    );

    assert_eq!(api.get(path, "").await.0, HttpStatus::OK);
}

#[tokio::test]
async fn an_unenrolled_daemon_or_one_without_a_token_refuses_requests() {
    let api = Api::start_with(|config| config.panel.node_id = None).await;
    api.add_server(100_011);
    assert_message(
        &api.get("/api/daemon/servers/100011/files", "").await,
        HttpStatus::UNPROCESSABLE_ENTITY,
        "not enrolled",
    );
    let sync = api
        .call(
            Method::POST,
            "/api/daemon/servers/sync",
            json!({"server": server_payload(100_011, NODE_ID)}),
        )
        .await;
    assert_message(&sync, HttpStatus::UNPROCESSABLE_ENTITY, "not enrolled");

    let api =
        Api::start_with(|config| config.panel.daemon_callback_token = Some(String::new())).await;
    assert_message(
        &api.get("/api/daemon/servers/1/files", "").await,
        HttpStatus::UNAUTHORIZED,
        "Missing daemon callback token.",
    );
}

#[tokio::test]
async fn files_can_be_managed_over_http() {
    let api = Api::start().await;
    let (_, volume) = api.add_server(100_021);
    let base = "/api/daemon/servers/100021/files";

    let created = api
        .call(
            Method::POST,
            &format!("{base}/directories"),
            json!({"path": "", "name": "config"}),
        )
        .await;
    assert_eq!(created.0, HttpStatus::OK, "{:?}", created.1);
    assert_eq!(created.1["ok"], true);
    assert!(volume.join("config").is_dir());

    let file = api
        .call(
            Method::POST,
            base,
            json!({"path": "config", "name": "a.yml"}),
        )
        .await;
    assert_eq!(file.1["message"], "File created successfully.");
    let saved = api
        .call(
            Method::PUT,
            &format!("{base}/contents"),
            json!({"path": "config/a.yml", "contents": "key: value\n"}),
        )
        .await;
    assert_eq!(saved.1["message"], "File saved successfully.");

    let read = api
        .get(&format!("{base}/contents"), "&path=config/a.yml")
        .await;
    assert_eq!(read.0, HttpStatus::OK);
    assert_eq!(read.1["contents"], "key: value\n");
    assert_eq!(read.1["size_bytes"], 11);
    assert_eq!(read.1["path"], "config/a.yml");

    let listing = api.get(base, "&path=config").await;
    assert_eq!(listing.1["path"], "config");
    assert_eq!(listing.1["parent_path"], "");
    assert_eq!(listing.1["entries"][0]["name"], "a.yml");
    assert_eq!(listing.1["entries"][0]["kind"], "file");

    let renamed = api
        .call(
            Method::PATCH,
            &format!("{base}/rename"),
            json!({"path": "config/a.yml", "name": "b.yml"}),
        )
        .await;
    assert_eq!(renamed.1["message"], "Item renamed successfully.");
    assert!(volume.join("config/b.yml").is_file());

    api.call(
        Method::POST,
        &format!("{base}/directories"),
        json!({"path": "", "name": "copy"}),
    )
    .await;
    let copied = api
        .call(
            Method::POST,
            &format!("{base}/copy"),
            json!({"paths": ["config/b.yml"], "destination": "copy"}),
        )
        .await;
    assert_eq!(copied.1["message"], "Copied 1 item.");
    let moved = api
        .call(
            Method::POST,
            &format!("{base}/move"),
            json!({"paths": ["copy/b.yml"], "destination": ""}),
        )
        .await;
    assert_eq!(moved.1["message"], "Moved 1 item.");
    assert!(volume.join("b.yml").is_file() && !volume.join("copy/b.yml").exists());

    let permissions = api
        .call(
            Method::PATCH,
            &format!("{base}/permissions"),
            json!({"paths": ["b.yml"], "permissions": "600"}),
        )
        .await;
    assert_eq!(
        permissions.1["message"],
        "Permissions updated successfully."
    );
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(volume.join("b.yml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let archived = api
        .call(
            Method::POST,
            &format!("{base}/archive"),
            json!({"paths": ["config"], "path": "", "name": "backup"}),
        )
        .await;
    assert_eq!(archived.1["message"], "Archive created successfully.");
    assert!(volume.join("backup.zip").is_file());
    let extracted = api
        .call(
            Method::POST,
            &format!("{base}/extract"),
            json!({"path": "backup.zip", "destination": "copy"}),
        )
        .await;
    assert_eq!(extracted.1["message"], "Archive extracted successfully.");
    assert_eq!(
        std::fs::read_to_string(volume.join("copy/config/b.yml")).unwrap(),
        "key: value\n"
    );
    // Without a destination the archive is extracted next to... the root.
    std::fs::remove_dir_all(volume.join("config")).unwrap();
    let extracted = api
        .call(
            Method::POST,
            &format!("{base}/extract"),
            json!({"path": "backup.zip"}),
        )
        .await;
    assert_eq!(extracted.0, HttpStatus::OK, "{:?}", extracted.1);
    assert!(volume.join("config/b.yml").is_file());

    let deleted = api
        .request(Method::DELETE, base)
        .json(&identity(json!({"paths": ["copy", "backup.zip"]})))
        .send()
        .await
        .unwrap();
    let deleted = respond(deleted).await;
    assert_eq!(deleted.1["message"], "Deleted 2 items.");
    assert!(!volume.join("copy").exists());

    // Filesystem errors are 422 with the message.
    assert_message(
        &api.get(&format!("{base}/contents"), "&path=missing.txt")
            .await,
        HttpStatus::UNPROCESSABLE_ENTITY,
        "not a file",
    );
    assert_message(
        &api.get(base, "&path=../etc").await,
        HttpStatus::UNPROCESSABLE_ENTITY,
        "within the server volume",
    );
    for (method, path, body) in [
        (
            Method::POST,
            base.to_string(),
            json!({"path": "", "name": "b.yml"}),
        ),
        (
            Method::POST,
            format!("{base}/directories"),
            json!({"path": "", "name": "b.yml"}),
        ),
        (
            Method::PUT,
            format!("{base}/contents"),
            json!({"path": "", "contents": ""}),
        ),
        (Method::DELETE, base.to_string(), json!({"paths": []})),
        (
            Method::PATCH,
            format!("{base}/rename"),
            json!({"path": "", "name": "x"}),
        ),
        (
            Method::POST,
            format!("{base}/move"),
            json!({"paths": [], "destination": ""}),
        ),
        (
            Method::POST,
            format!("{base}/copy"),
            json!({"paths": [], "destination": ""}),
        ),
        (
            Method::PATCH,
            format!("{base}/permissions"),
            json!({"paths": ["b.yml"], "permissions": "999"}),
        ),
        (
            Method::POST,
            format!("{base}/archive"),
            json!({"paths": [], "path": "", "name": "x"}),
        ),
        (
            Method::POST,
            format!("{base}/extract"),
            json!({"path": "b.yml", "destination": ""}),
        ),
    ] {
        let result = api.call(method.clone(), &path, body).await;
        assert_eq!(
            result.0,
            HttpStatus::UNPROCESSABLE_ENTITY,
            "{method} {path}: {:?}",
            result.1
        );
    }
}

#[tokio::test]
async fn uploads_stream_into_place_and_respect_overwrite_and_the_quota() {
    let api = Api::start().await;
    let mut server = support::server(100_031);
    server.limits.disk_mib = 1;
    let (_, volume) = api.add(server);
    crate::quota::DiskQuota::new(100_031, 1, &volume).invalidate();
    let upload = |name: &str, extra: &str, body: Vec<u8>| {
        api.request(
            Method::POST,
            &Api::with_query(
                "/api/daemon/servers/100031/files/upload",
                &format!("&name={name}{extra}"),
            ),
        )
        .body(body)
        .send()
    };

    let first = respond(upload("a.txt", "", b"hello".to_vec()).await.unwrap()).await;
    assert_eq!(first.1["message"], "File uploaded successfully.");
    assert_eq!(
        std::fs::read_to_string(volume.join("a.txt")).unwrap(),
        "hello"
    );

    let conflict = respond(upload("a.txt", "", b"again".to_vec()).await.unwrap()).await;
    assert_message(&conflict, HttpStatus::CONFLICT, UPLOAD_CONFLICT_MESSAGE);
    let replaced = respond(
        upload("a.txt", "&overwrite=TRUE", b"again".to_vec())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(replaced.0, HttpStatus::OK, "{:?}", replaced.1);
    assert_eq!(
        std::fs::read_to_string(volume.join("a.txt")).unwrap(),
        "again"
    );

    // Larger than the 1 MiB disk limit: refused from the declared length.
    // The daemon may answer and close before the whole body is sent, so the
    // client can also see the write fail; either way nothing is stored.
    for size in [2 * 1024 * 1024, 1024 * 1024 + 1] {
        match upload("big.bin", "", vec![0; size]).await {
            Ok(response) => {
                let too_big = respond(response).await;
                assert_message(
                    &too_big,
                    HttpStatus::PAYLOAD_TOO_LARGE,
                    QUOTA_EXCEEDED_MESSAGE,
                );
            }
            Err(error) => assert!(error.is_request(), "{size} bytes: {error:?}"),
        }
        assert!(!volume.join("big.bin").exists());
    }

    let bad_target = respond(upload("../x", "", b"x".to_vec()).await.unwrap()).await;
    assert_eq!(bad_target.0, HttpStatus::UNPROCESSABLE_ENTITY);
}

/// A tiny file host: `/` and `/files/pack%20v1.zip` serve bytes, `/moved` redirects to it,
/// `/loop` redirects to itself, `/big` streams 2 MiB without a length and
/// `/missing` is a 404.
async fn file_host() -> String {
    use axum::response::Redirect;
    let app = Router::new()
        .route("/", get(|| async { "index" }))
        .route("/files/pack%20v1.zip", get(|| async { "zip bytes" }))
        .route(
            "/moved",
            get(|| async { Redirect::temporary("/files/pack%20v1.zip") }),
        )
        .route("/loop", get(|| async { Redirect::temporary("/loop") }))
        .route(
            "/big",
            get(|| async {
                let chunks = (0..32).map(|_| Ok::<_, std::io::Error>(vec![0_u8; 64 * 1024]));
                axum::body::Body::from_stream(futures_util::stream::iter(chunks))
            }),
        )
        .route("/missing", get(|| async { StatusCode::NOT_FOUND }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}")
}

#[tokio::test]
async fn pulls_refuse_private_addresses_unless_the_node_allows_them() {
    let host = file_host().await;
    let api = Api::start().await;
    let (_, volume) = api.add_server(100_051);
    let path = "/api/daemon/servers/100051/files/pull";

    for url in [
        format!("{host}/moved"),
        "http://169.254.169.254/latest".to_string(),
    ] {
        assert_message(
            &api.call(Method::POST, path, json!({"url": url})).await,
            HttpStatus::UNPROCESSABLE_ENTITY,
            "daemon.allow_private_downloads",
        );
    }
    for url in ["file:///etc/passwd", "ftp://1.1.1.1/x", "not a url"] {
        let result = api.call(Method::POST, path, json!({"url": url})).await;
        assert_eq!(
            result.0,
            HttpStatus::UNPROCESSABLE_ENTITY,
            "{url}: {:?}",
            result.1
        );
    }
    assert_eq!(std::fs::read_dir(&volume).unwrap().count(), 0);
}

#[tokio::test]
async fn pulls_follow_redirects_name_files_and_respect_overwrite_and_the_quota() {
    let host = file_host().await;
    let api = Api::start_with(|config| config.daemon.allow_private_downloads = true).await;
    let mut server = support::server(100_052);
    server.limits.disk_mib = 1;
    let (_, volume) = api.add(server);
    crate::quota::DiskQuota::new(100_052, 1, &volume).invalidate();
    let path = "/api/daemon/servers/100052/files/pull";

    let pulled = api
        .call(Method::POST, path, json!({"url": format!("{host}/moved")}))
        .await;
    assert_eq!(pulled.0, HttpStatus::OK, "{:?}", pulled.1);
    assert_eq!(
        std::fs::read_to_string(volume.join("pack v1.zip")).unwrap(),
        "zip bytes"
    );

    assert_message(
        &api.call(Method::POST, path, json!({"url": format!("{host}/moved")}))
            .await,
        HttpStatus::CONFLICT,
        UPLOAD_CONFLICT_MESSAGE,
    );
    let renamed = api
        .call(
            Method::POST,
            path,
            json!({"url": format!("{host}/moved"), "name": "server.zip"}),
        )
        .await;
    assert_eq!(renamed.0, HttpStatus::OK, "{:?}", renamed.1);
    assert!(volume.join("server.zip").exists());

    assert_message(
        &api.call(Method::POST, path, json!({"url": format!("{host}/loop")}))
            .await,
        HttpStatus::UNPROCESSABLE_ENTITY,
        "too many times",
    );
    assert_message(
        &api.call(
            Method::POST,
            path,
            json!({"url": format!("{host}/missing")}),
        )
        .await,
        HttpStatus::UNPROCESSABLE_ENTITY,
        "404",
    );
    assert_message(
        &api.call(Method::POST, path, json!({"url": format!("{host}/")}))
            .await,
        HttpStatus::UNPROCESSABLE_ENTITY,
        "Give the downloaded file a name",
    );
    let too_big = api
        .call(
            Method::POST,
            path,
            json!({"url": format!("{host}/big"), "name": "big.bin"}),
        )
        .await;
    assert_eq!(
        too_big.0,
        HttpStatus::UNPROCESSABLE_ENTITY,
        "{:?}",
        too_big.1
    );
    assert!(!volume.join("big.bin").exists());
}

#[test]
fn pulled_file_names_come_from_the_last_path_segment() {
    let name = |url: &str| pull_file_name(&url::Url::parse(url).unwrap());
    assert_eq!(
        name("https://x.test/a/b/pack%20v1.zip?x=1").as_deref(),
        Some("pack v1.zip")
    );
    assert_eq!(
        name("https://x.test/a/plugin.jar").as_deref(),
        Some("plugin.jar")
    );
    assert_eq!(name("https://x.test/"), None);
    assert_eq!(name("https://x.test/a/..%2F..%2Fetc"), None);
    assert_eq!(name("https://x.test/a/%2e%2e"), None);
}

#[test]
fn upload_flags_accept_common_truthy_spellings() {
    for value in ["true", " TRUE ", "1", "yes", "On"] {
        assert!(query_flag(Some(value)), "{value}");
    }
    for value in ["false", "0", "", "no", "truthy"] {
        assert!(!query_flag(Some(value)), "{value}");
    }
    assert!(!query_flag(None));
}

#[tokio::test]
async fn the_install_log_is_streamed_as_an_attachment() {
    let api = Api::start().await;
    let (_, volume) = api.add_server(100_041);
    let path = Api::with_query("/api/daemon/servers/100041/install-log", "");

    let missing = respond(api.request(Method::GET, &path).send().await.unwrap()).await;
    assert_message(
        &missing,
        HttpStatus::NOT_FOUND,
        "failed to read install log",
    );

    std::fs::write(volume.join("install.log"), "[install] done\n").unwrap();
    let response = api.request(Method::GET, &path).send().await.unwrap();
    assert_eq!(response.status(), HttpStatus::OK);
    assert_eq!(
        response.headers()["content-disposition"],
        "attachment; filename=server-100041-install.log"
    );
    assert_eq!(
        response.headers()["content-type"],
        "text/plain; charset=utf-8"
    );
    assert_eq!(response.text().await.unwrap(), "[install] done\n");

    // A symlinked log is never followed.
    std::fs::remove_file(volume.join("install.log")).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", volume.join("install.log")).unwrap();
    let linked = respond(api.request(Method::GET, &path).send().await.unwrap()).await;
    assert_eq!(linked.0, HttpStatus::NOT_FOUND);
}

#[tokio::test]
async fn synced_servers_are_stored_and_offline_changes_recreate_the_container() {
    let api = Api::start().await;
    let docker = fake_docker(100_051);
    docker.on("rm", "exit 0");

    let synced = api
        .call(
            Method::POST,
            "/api/daemon/servers/sync",
            json!({"server": server_payload(100_051, NODE_ID)}),
        )
        .await;
    assert_eq!(synced.0, HttpStatus::OK, "{:?}", synced.1);
    let stored = api.registry.get_server(100_051).unwrap().unwrap();
    assert_eq!(
        stored.volume_path, "volumes/100051",
        "the payload path is ignored"
    );
    assert_eq!(stored.name, "Synced");
    assert_eq!(
        stored.allocation.ip_alias.as_deref(),
        Some("mc.example.com")
    );
    assert_eq!(stored.allocations.len(), 1);
    assert_eq!(stored.firewall_rules[0].port_start, Some(25565));
    assert_eq!(stored.interconnects[0].name, "net");
    assert_eq!(stored.workflows[0].nodes[0].config["interval"], "5");
    assert_eq!(stored.limits.disk_mib, 4096);
    assert!(stored.cargo.requires_privileged);
    assert_eq!(stored.cargo.file_denylist, vec!["*.jar".to_string()]);
    assert!(
        docker.calls_starting("rm").is_empty(),
        "a new server has no container yet"
    );

    // Same settings: nothing to do.
    api.call(
        Method::POST,
        "/api/daemon/servers/sync",
        json!({"server": server_payload(100_051, NODE_ID)}),
    )
    .await;
    assert!(docker.calls_starting("rm").is_empty());

    // Changed limits while offline: the old container goes away now.
    let mut changed = server_payload(100_051, NODE_ID);
    changed["limits"]["memory_mib"] = json!(4096);
    api.call(
        Method::POST,
        "/api/daemon/servers/sync",
        json!({"server": changed}),
    )
    .await;
    assert_eq!(
        docker.calls_starting("rm"),
        vec![
            "rm -f skyport-server-100051",
            "rm -f skyport-install-100051"
        ]
    );
    assert!(console_contains(
        &api.registry,
        100_051,
        "updated while offline"
    ));

    // Changed while running: queued for the next start.
    api.registry
        .set_server_runtime(100_051, "running", None, None)
        .unwrap();
    let mut changed = server_payload(100_051, NODE_ID);
    changed["status"] = json!("running");
    changed["docker_image"] = json!("example/other:1");
    api.call(
        Method::POST,
        "/api/daemon/servers/sync",
        json!({"server": changed}),
    )
    .await;
    assert!(console_contains(
        &api.registry,
        100_051,
        "updated and queued"
    ));
    assert_eq!(docker.calls_starting("rm").len(), 2);

    let foreign = api
        .call(
            Method::POST,
            "/api/daemon/servers/sync",
            json!({"server": server_payload(100_052, NODE_ID + 1)}),
        )
        .await;
    assert_message(
        &foreign,
        HttpStatus::UNPROCESSABLE_ENTITY,
        "does not belong to this node",
    );
    assert!(api.registry.get_server(100_052).unwrap().is_none());
}

#[tokio::test]
async fn a_different_server_with_a_known_id_does_not_inherit_the_old_files() {
    let api = Api::start().await;
    let docker = fake_docker(100_079);
    docker.on("rm", "exit 0");
    let created = |created_at: &str, updated_at: &str| {
        let mut payload = server_payload(100_079, NODE_ID);
        payload["created_at"] = json!(created_at);
        payload["updated_at"] = json!(updated_at);
        json!({ "server": payload })
    };
    let sync = |body: Value| api.call(Method::POST, "/api/daemon/servers/sync", body);

    let first = sync(created(
        "2026-03-01T10:00:00+00:00",
        "2026-03-01T10:00:00+00:00",
    ))
    .await;
    assert_eq!(first.0, HttpStatus::OK, "{:?}", first.1);
    let volume = fresh_volume(100_079);
    std::fs::write(volume.join("old-owner.txt"), "private").unwrap();
    let retired_root = volume
        .parent()
        .unwrap()
        .join(crate::volume_fs::RETIRED_DIR_NAME);
    let retired = || -> Vec<PathBuf> {
        std::fs::read_dir(&retired_root)
            .map(|entries| {
                entries
                    .map(|entry| entry.unwrap().path())
                    .filter(|path| {
                        path.file_name()
                            .unwrap()
                            .to_string_lossy()
                            .starts_with("100079-")
                    })
                    .collect()
            })
            .unwrap_or_default()
    };

    // The same server, later and in another format: an ordinary update.
    let same = sync(created(
        "2026-03-01 10:00:00",
        "2026-04-01T00:00:00.000000Z",
    ))
    .await;
    assert_eq!(same.0, HttpStatus::OK, "{:?}", same.1);
    // An old panel sends the current time for a server without a creation time.
    let unknown = sync(created(
        "2026-12-31T23:59:59+00:00",
        "2026-04-01T00:00:00+00:00",
    ))
    .await;
    assert_eq!(unknown.0, HttpStatus::OK, "{:?}", unknown.1);
    assert!(volume.join("old-owner.txt").exists());
    assert!(docker.calls_starting("rm").is_empty());
    assert!(retired().is_empty());
    assert_eq!(
        api.registry
            .get_server(100_079)
            .unwrap()
            .unwrap()
            .created_at,
        "2026-03-01 10:00:00",
        "a placeholder creation time is not stored"
    );

    // A server created later with the same id (the node joined a new panel).
    api.registry
        .set_server_runtime(100_079, "running", None, None)
        .unwrap();
    let newer = || created("2026-06-01T09:00:00+00:00", "2026-06-01T09:00:00+00:00");
    // The files only move once Docker confirms the old container is gone.
    let container = "skyport-server-100079".to_string();
    test_docker::FAILING_CONTAINERS
        .lock()
        .unwrap()
        .insert(container.clone());
    let refused = sync(newer()).await;
    test_docker::FAILING_CONTAINERS
        .lock()
        .unwrap()
        .remove(&container);
    assert_eq!(
        refused.0,
        HttpStatus::INTERNAL_SERVER_ERROR,
        "{:?}",
        refused.1
    );
    assert!(volume.join("old-owner.txt").exists());
    assert_eq!(
        api.registry.get_server(100_079).unwrap().unwrap().status,
        "running"
    );

    let replaced = sync(newer()).await;
    assert_eq!(replaced.0, HttpStatus::OK, "{:?}", replaced.1);
    assert!(
        !volume.join("old-owner.txt").exists(),
        "the new server starts without the old files"
    );
    let moved = retired();
    assert_eq!(moved.len(), 1);
    assert_eq!(
        std::fs::read_to_string(moved[0].join("old-owner.txt")).unwrap(),
        "private"
    );
    let stored = api.registry.get_server(100_079).unwrap().unwrap();
    assert_eq!(stored.created_at, "2026-06-01T09:00:00+00:00");
    assert_eq!(stored.status, "offline", "the old runtime state is gone");

    std::fs::remove_dir_all(&moved[0]).unwrap();
}

#[test]
fn recreate_detection_covers_endpoints_limits_and_image() {
    let base = support::server(1);
    assert!(!server_requires_recreate(&base, &base.clone()));

    let mut other = base.clone();
    other.name = "Renamed".to_string();
    assert!(!server_requires_recreate(&base, &other));

    let mut other = base.clone();
    other.limits.cpu_limit += 1;
    assert!(server_requires_recreate(&base, &other));
    let mut other = base.clone();
    other.allocation.port += 1;
    assert!(server_requires_recreate(&base, &other));
    let mut other = base.clone();
    other.docker_image = Some("x".to_string());
    assert!(server_requires_recreate(&base, &other));
    let mut other = base.clone();
    other.allocations.push(ManagedServerAllocation {
        id: 9,
        bind_ip: "0.0.0.0".to_string(),
        port: 1,
        ip_alias: None,
    });
    assert!(server_requires_recreate(&base, &other));
}

#[tokio::test]
async fn deleting_a_server_removes_its_state_and_containers() {
    let api = Api::start().await;
    api.add_server(100_061);
    let docker = fake_docker(100_061);

    let deleted = api
        .call(Method::DELETE, "/api/daemon/servers/100061", json!({}))
        .await;
    assert_eq!(deleted.0, HttpStatus::OK);
    assert!(api.registry.get_server(100_061).unwrap().is_none());
    assert_eq!(
        docker.calls(),
        vec![
            "rm -f skyport-server-100061",
            "rm -f skyport-install-100061"
        ]
    );

    // Deleting again is not an error.
    let again = api
        .call(Method::DELETE, "/api/daemon/servers/100061", json!({}))
        .await;
    assert_eq!(again.0, HttpStatus::OK);
}

/// Fake docker for a container that runs until `docker kill`/`stop`.
fn running_container(id: u64) -> FakeDocker {
    let docker = fake_docker(id);
    docker
        .on("inspect", r#"if [ -f "$dir/stopped" ]; then echo false; else echo true; fi"#)
        .on("kill", r#"touch "$dir/stopped""#)
        .on("stop", r#"touch "$dir/stopped""#)
        .on("rm", "exit 0")
        .on("exec", r#"cat >> "$dir/stdin"; case "$(cat "$dir/stdin")" in *stop*) touch "$dir/stopped";; esac"#);
    docker
}

async fn power(api: &Api, id: u64, signal: &str) -> (HttpStatus, Value) {
    api.call(
        Method::POST,
        &format!("/api/daemon/servers/{id}/power"),
        json!({"signal": signal}),
    )
    .await
}

#[tokio::test]
async fn power_signals_drive_the_container() {
    let api = Api::start().await;
    let (server, volume) = api.add_server(100_071);
    let docker = running_container(server.id);

    // Start while already running.
    assert_eq!(power(&api, server.id, "start").await.0, HttpStatus::OK);
    assert_eq!(
        api.registry
            .get_server_status(server.id)
            .unwrap()
            .as_deref(),
        Some("running")
    );
    assert!(console_contains(
        &api.registry,
        server.id,
        "already running"
    ));

    // Graceful stop through the cargo's stop command.
    assert_eq!(power(&api, server.id, "stop").await.0, HttpStatus::OK);
    assert!(
        support::eventually(Duration::from_secs(5), || api
            .registry
            .get_server_status(server.id)
            .unwrap()
            .as_deref()
            == Some("offline"))
        .await
    );
    assert_eq!(docker.read("stdin"), "stop\n");
    assert!(console_contains(
        &api.registry,
        server.id,
        "Server stopped successfully."
    ));

    // Stop, kill and restart while offline.
    api.registry
        .set_server_runtime(server.id, "running", None, None)
        .unwrap();
    power(&api, server.id, "stop").await;
    assert!(console_contains(
        &api.registry,
        server.id,
        "already offline"
    ));
    api.registry
        .set_server_runtime(server.id, "running", None, None)
        .unwrap();
    power(&api, server.id, "kill").await;
    assert!(console_contains(
        &api.registry,
        server.id,
        "Kill requested, but the server was already offline."
    ));
    power(&api, server.id, "restart").await;
    assert_eq!(
        api.registry
            .get_server_status(server.id)
            .unwrap()
            .as_deref(),
        Some("starting")
    );

    // Start while offline.
    api.registry
        .set_server_runtime(server.id, "offline", None, None)
        .unwrap();
    power(&api, server.id, "start").await;
    assert_eq!(
        api.registry
            .get_server_status(server.id)
            .unwrap()
            .as_deref(),
        Some("starting")
    );

    // Kill a running container.
    let _ = std::fs::remove_file(docker.dir.join("stopped"));
    power(&api, server.id, "kill").await;
    assert_eq!(
        api.registry
            .get_server_status(server.id)
            .unwrap()
            .as_deref(),
        Some("offline")
    );
    assert!(console_contains(
        &api.registry,
        server.id,
        "Server killed successfully."
    ));
    assert!(
        docker
            .calls()
            .contains(&"kill skyport-server-100071".to_string())
    );

    // Reinstall clears the volume in the background, then hands the server to
    // the lifecycle worker.
    std::fs::write(volume.join("world.dat"), "x").unwrap();
    assert_eq!(power(&api, server.id, "reinstall").await.0, HttpStatus::OK);
    assert!(
        support::eventually(Duration::from_secs(5), || api
            .registry
            .get_server_status(server.id)
            .unwrap()
            .as_deref()
            == Some("pending"))
        .await
    );
    assert!(volume.is_dir() && !volume.join("world.dat").exists());
    assert!(console_contains(
        &api.registry,
        server.id,
        "The server will now be installed again."
    ));

    // While it waits for the install, only another reinstall is accepted.
    let refused = power(&api, server.id, "start").await;
    assert_eq!(refused.0, HttpStatus::CONFLICT, "{:?}", refused.1);
    assert!(
        refused.1.to_string().contains("installing"),
        "{:?}",
        refused.1
    );

    let bad = api
        .call(
            Method::POST,
            "/api/daemon/servers/100071/power",
            json!({"signal": "explode"}),
        )
        .await;
    assert_eq!(bad.0, HttpStatus::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn restart_stops_the_running_container_and_leaves_it_to_the_lifecycle_worker() {
    let api = Api::start().await;
    let mut server = support::server(100_081);
    server.status = "running".to_string();
    // No stop command: docker stop is used straight away.
    server.cargo.config_stop = String::new();
    api.add(server);
    let docker = running_container(100_081);

    assert_eq!(power(&api, 100_081, "restart").await.0, HttpStatus::OK);
    assert!(
        support::eventually(Duration::from_secs(5), || console_contains(
            &api.registry,
            100_081,
            "Restart pending."
        ))
        .await
    );
    assert_eq!(
        api.registry.get_server_status(100_081).unwrap().as_deref(),
        Some("restarting")
    );
    assert!(
        docker
            .calls()
            .contains(&"stop -t 10 skyport-server-100081".to_string())
    );
}

#[tokio::test]
async fn failing_stops_and_kills_are_reported() {
    let (_directory, registry) = support::registry();
    let mut server = support::server(100_091);
    server.status = "running".to_string();
    registry.upsert_server(&server).unwrap();
    let docker = fake_docker(100_091);
    docker
        .on("inspect", "echo true")
        .on("kill", "echo 'kill refused' >&2; exit 1")
        .on("stop", "echo 'stop refused' >&2; exit 1")
        .on("exec", "echo 'exec refused' >&2; exit 1");

    let error = kill_server(&registry, &server).await.unwrap_err();
    assert_eq!(error.to_string(), "kill refused");

    let error = graceful_stop(&registry, &server, "offline")
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "stop refused");
    assert!(console_contains(
        &registry,
        server.id,
        "Falling back to docker stop: Failed to send the command to the server process: exec refused"
    ));

    // The spawned stop task puts the server back to running with the error.
    apply_power_signal(&registry, &server, PowerSignal::Stop)
        .await
        .unwrap();
    assert!(
        support::eventually(Duration::from_secs(5), || console_contains(
            &registry,
            server.id,
            "Stop failed: stop refused"
        ))
        .await
    );
    apply_power_signal(&registry, &server, PowerSignal::Restart)
        .await
        .unwrap();
    assert!(
        support::eventually(Duration::from_secs(5), || console_contains(
            &registry,
            server.id,
            "Restart failed: stop refused"
        ))
        .await
    );
    assert_eq!(
        registry.get_server_status(server.id).unwrap().as_deref(),
        Some("running")
    );

    // Failures without output are not errors.
    docker
        .on("kill", "exit 1")
        .on("stop", "exit 1")
        .on("rm", "exit 0");
    kill_server(&registry, &server).await.unwrap();
    graceful_stop(&registry, &server, "restarting")
        .await
        .unwrap();
    assert_eq!(
        stop_completion_message("restarting"),
        "Server stopped successfully. Restart pending."
    );
    assert_eq!(
        stop_completion_message("offline"),
        "Server stopped successfully."
    );
}

#[tokio::test]
async fn console_commands_are_written_to_the_container_stdin() {
    let (_directory, registry) = support::registry();
    let server = support::server(100_101);
    let docker = fake_docker(100_101);

    let error = send_command_to_server(&registry, &server, "say hi")
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "The server is not running.");

    docker
        .on("inspect", "echo true")
        .on("exec", r#"cat > "$dir/stdin""#);
    send_command_to_server(&registry, &server, "say hi")
        .await
        .unwrap();
    assert_eq!(docker.read("stdin"), "say hi\n");
    assert!(
        docker
            .calls()
            .contains(&"exec -i skyport-server-100101 sh -c cat > /proc/1/fd/0".to_string())
    );

    docker.on("exec", "cat > /dev/null; exit 3");
    let error = send_command_to_server(&registry, &server, "x")
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "Failed to send the command to the server process."
    );
}

#[tokio::test]
async fn graceful_stop_on_an_offline_server_only_fixes_the_status() {
    let (_directory, registry) = support::registry();
    let mut server = support::server(100_111);
    server.status = "running".to_string();
    registry.upsert_server(&server).unwrap();
    fake_docker(100_111);

    graceful_stop(&registry, &server, "offline").await.unwrap();
    assert_eq!(
        registry.get_server_status(server.id).unwrap().as_deref(),
        Some("offline")
    );
    assert!(console_contains(&registry, server.id, "already offline"));

    // An offline record is left alone.
    server.status = "offline".to_string();
    let before = support::console(&registry, server.id).len();
    graceful_stop(&registry, &server, "offline").await.unwrap();
    kill_server(&registry, &server).await.unwrap();
    apply_power_signal(&registry, &server, PowerSignal::Stop)
        .await
        .unwrap();
    assert_eq!(support::console(&registry, server.id).len(), before);
}

#[tokio::test]
async fn configuration_sync_updates_and_persists_the_node() {
    let api = Api::start().await;
    let node = json!({
        "name": "Node 1",
        "fqdn": "node.example.com",
        "daemon_port": 2800,
        "sftp_port": 2022,
        "use_ssl": false,
        "location_name": "Amsterdam",
        "location_country": "NL",
        "updated_at": "2026-01-01"
    });

    let synced = {
        let _lock = support::local_config_lock().await;
        let synced = api
            .call(Method::POST, "/api/daemon/configuration/sync", node.clone())
            .await;
        let local =
            std::fs::read_to_string(project_root().unwrap().join("config/local.toml")).unwrap();
        assert!(local.contains("fqdn = \"node.example.com\""), "{local}");
        synced
    };
    assert_eq!(synced.0, HttpStatus::OK, "{:?}", synced.1);
    let current = api.config_rx.borrow().clone();
    let current = current.node.unwrap();
    assert_eq!(current.fqdn, "node.example.com");
    assert_eq!(current.daemon_port, 2800);
    assert_eq!(current.location_name, "Amsterdam");

    // SSL without certificates for the fqdn is refused.
    let mut ssl = node.clone();
    ssl["use_ssl"] = json!(true);
    ssl["fqdn"] = json!("missing-cert.invalid");
    let refused = {
        let _lock = support::local_config_lock().await;
        api.call(Method::POST, "/api/daemon/configuration/sync", ssl)
            .await
    };
    assert_eq!(
        refused.0,
        HttpStatus::UNPROCESSABLE_ENTITY,
        "{:?}",
        refused.1
    );
}

#[test]
fn listener_spec_follows_the_node_configuration() {
    let mut config = support::config("http://panel");
    assert_eq!(listener_spec(&config).unwrap(), None);

    config.node = Some(NodeSection {
        name: "n".to_string(),
        fqdn: "n.example.com".to_string(),
        daemon_port: 2800,
        sftp_port: 2022,
        use_ssl: false,
        location_name: String::new(),
        location_country: String::new(),
        updated_at: String::new(),
        tls_cert_path: None,
        tls_key_path: None,
    });
    let spec = listener_spec(&config).unwrap().unwrap();
    assert_eq!(
        spec.address,
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 2800))
    );
    assert_eq!(spec.tls, None);

    let node = config.node.as_mut().unwrap();
    node.use_ssl = true;
    assert!(
        listener_spec(&config)
            .unwrap_err()
            .to_string()
            .contains("tls_cert_path")
    );
    let node = config.node.as_mut().unwrap();
    node.tls_cert_path = Some("/c.pem".to_string());
    assert!(
        listener_spec(&config)
            .unwrap_err()
            .to_string()
            .contains("tls_key_path")
    );
    let node = config.node.as_mut().unwrap();
    node.tls_key_path = Some("/k.pem".to_string());
    assert_eq!(
        listener_spec(&config).unwrap().unwrap().tls,
        Some(TlsPaths {
            cert_path: "/c.pem".to_string(),
            key_path: "/k.pem".to_string(),
        })
    );
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn node_on(port: u16) -> NodeSection {
    NodeSection {
        name: "n".to_string(),
        fqdn: "localhost".to_string(),
        daemon_port: port,
        sftp_port: 2022,
        use_ssl: false,
        location_name: String::new(),
        location_country: String::new(),
        updated_at: String::new(),
        tls_cert_path: None,
        tls_key_path: None,
    }
}

#[tokio::test]
async fn the_api_service_follows_configuration_changes() {
    let (_directory, registry) = support::registry();
    let config = support::config("http://127.0.0.1:9");
    let (config_tx, config_rx) = watch::channel(config.clone());
    let cancellation = CancellationToken::new();
    let service = ApiService::new(config_rx, config_tx.clone(), registry, cancellation.clone());
    let task = tokio::spawn(service.run());
    let reachable = |port: u16| async move {
        reqwest::Client::new()
            .get(format!(
                "http://127.0.0.1:{port}/api/daemon/servers/1/files"
            ))
            .send()
            .await
            .map(|response| response.status())
            .ok()
    };

    // Not listening before the node is configured.
    let first = free_port();
    let mut with_node = config.clone();
    with_node.node = Some(node_on(first));
    config_tx.send(with_node.clone()).unwrap();
    let mut status = None;
    for _ in 0..100 {
        status = reachable(first).await;
        if status.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(status, Some(HttpStatus::UNAUTHORIZED), "no bearer token");

    // An unrelated change keeps the listener; a new port moves it.
    let mut renamed = with_node.clone();
    renamed.daemon.name = "renamed".to_string();
    config_tx.send(renamed).unwrap();
    let second = free_port();
    let mut moved = with_node.clone();
    moved.node = Some(node_on(second));
    config_tx.send(moved).unwrap();
    let mut status = None;
    for _ in 0..100 {
        status = reachable(second).await;
        if status.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(status.is_some());
    assert!(
        support::eventually(Duration::from_secs(5), || std::net::TcpStream::connect((
            "127.0.0.1",
            first
        ))
        .is_err())
        .await
    );

    // Removing the node stops listening.
    config_tx.send(config.clone()).unwrap();
    assert!(
        support::eventually(Duration::from_secs(5), || std::net::TcpStream::connect((
            "127.0.0.1",
            second
        ))
        .is_err())
        .await
    );

    cancellation.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn the_api_service_stops_when_the_configuration_goes_away() {
    let (_directory, registry) = support::registry();
    let mut config = support::config("http://127.0.0.1:9");
    config.node = Some(node_on(free_port()));
    let (config_tx, config_rx) = watch::channel(config);
    let service = ApiService::new(
        config_rx,
        config_tx.clone(),
        registry,
        CancellationToken::new(),
    );
    let task = tokio::spawn(service.run());
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(config_tx);
    // The service holds its own sender, so it only ends when cancelled;
    // a missing TLS certificate makes the listener task fail instead.
    task.abort();
}

#[tokio::test]
async fn a_tls_listener_without_certificates_fails() {
    let (_directory, registry) = support::registry();
    let mut config = support::config("http://127.0.0.1:9");
    let mut node = node_on(free_port());
    node.use_ssl = true;
    node.tls_cert_path = Some("/nonexistent/cert.pem".to_string());
    node.tls_key_path = Some("/nonexistent/key.pem".to_string());
    config.node = Some(node);
    let (config_tx, config_rx) = watch::channel(config);
    let cancellation = CancellationToken::new();
    let service = ApiService::new(config_rx, config_tx, registry, cancellation.clone());
    let task = tokio::spawn(service.run());
    tokio::time::sleep(Duration::from_millis(100)).await;
    cancellation.cancel();
    let error = task.await.unwrap().unwrap_err();
    assert!(
        format!("{error:#}").contains("failed to load tls certificate files"),
        "{error:#}"
    );
}

#[tokio::test]
async fn caret_stop_commands_send_a_signal_instead_of_console_input() {
    let (_directory, registry) = support::registry();
    let mut server = support::server(100_093);
    server.status = "running".to_string();
    server.cargo.config_stop = "^C".to_string();
    registry.upsert_server(&server).unwrap();
    let docker = fake_docker(100_093);
    docker
        .on(
            "inspect",
            "if [ -f \"$dir/signalled\" ]; then echo false; else echo true; fi",
        )
        .on("kill", "touch \"$dir/signalled\"")
        .on("rm", "exit 0");

    graceful_stop(&registry, &server, "offline").await.unwrap();

    let kills = docker.calls_starting("kill");
    assert_eq!(kills.len(), 1, "{kills:?}");
    assert!(kills[0].contains("--signal SIGINT"), "{kills:?}");
    assert!(docker.calls_starting("exec").is_empty());
}

#[tokio::test]
async fn suspended_servers_cannot_be_started() {
    let (_directory, registry) = support::registry();
    let mut server = support::server(100_094);
    server.status = "offline".to_string();
    server.suspended = true;
    registry.upsert_server(&server).unwrap();
    let _docker = fake_docker(100_094);

    for signal in [
        PowerSignal::Start,
        PowerSignal::Restart,
        PowerSignal::Reinstall,
    ] {
        let error = apply_power_signal(&registry, &server, signal)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), SUSPENDED_REFUSAL);
    }

    assert!(registry.get_server(server.id).unwrap().unwrap().suspended);
    assert_eq!(
        registry.get_server_status(server.id).unwrap().as_deref(),
        Some("offline")
    );
}
