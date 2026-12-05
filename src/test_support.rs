//! Shared test fixtures.
//!
//! - [`root`]: a private project root (config, volumes, backups, ...) so tests
//!   never touch the checkout they run from.
//! - [`fake_docker`]: a stand-in `docker` CLI. Unit tests never talk to a real
//!   Docker daemon; the `#[ignore]`d Docker tests opt back in with
//!   [`use_real_docker`].
//! - [`Panel`]: a local HTTP server that records what the daemon sends to the
//!   panel and answers with canned responses.
//! - Sample configuration and server records.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::Duration;

use serde_json::{Value, json};

use crate::config::{
    DaemonConfig, DaemonSection, DockerSection, LogFormat, LoggingSection, PanelSection,
    RuntimeSection,
};
use crate::server_registry::{
    ManagedServerAllocation, ManagedServerCargo, ManagedServerLimits, ManagedServerRecord,
    ManagedServerUser, ServerRegistry,
};

/// Daemon UUID used by [`config`].
pub const DAEMON_UUID: &str = "550e8400-e29b-41d4-a716-446655440000";
/// Token the panel uses to call the daemon in [`config`].
pub const CALLBACK_TOKEN: &str = "callback-token";
/// Token the daemon uses to call the panel in [`config`].
pub const DAEMON_SECRET: &str = "daemon-secret";
/// Node id of [`config`] and [`server`].
pub const NODE_ID: u64 = 1;

static BASE_PATH: OnceLock<PathBuf> = OnceLock::new();

/// Scratch directory of this test process, removed when the process exits.
static BASE: LazyLock<PathBuf> = LazyLock::new(|| {
    let base = std::env::temp_dir().join(format!(
        "skyportd-test-{}-{:08x}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&base).unwrap();
    let _ = BASE_PATH.set(base.clone());

    extern "C" fn cleanup() {
        if let Some(base) = BASE_PATH.get() {
            let _ = std::fs::remove_dir_all(base);
        }
    }
    // SAFETY: `cleanup` is a plain function without preconditions.
    unsafe { libc::atexit(cleanup) };

    base
});

static ROOT: LazyLock<PathBuf> = LazyLock::new(|| {
    let root = BASE.join("root");
    std::fs::create_dir_all(root.join("config")).unwrap();
    std::fs::write(
        root.join("config/default.toml"),
        include_str!("../config/default.toml"),
    )
    .unwrap();
    root
});

/// The project root seen by the daemon code under test.
pub fn root() -> &'static Path {
    &ROOT
}

static REAL_DOCKER: AtomicBool = AtomicBool::new(false);

/// Makes `docker_command()` run the real `docker` binary (for the ignored
/// tests that need a Docker daemon).
pub fn use_real_docker() {
    REAL_DOCKER.store(true, Ordering::SeqCst);
}

const FAKE_DOCKER_SCRIPT: &str = r#"#!/bin/sh
# Fake docker CLI for skyportd unit tests. Every call is logged and answered
# by a handler script picked from the state directory of the server named in
# the arguments (see test_support::FakeDocker).
state='@STATE@'
id=global
for arg in "$@"; do
  case "$arg" in
    skyport-server-[0-9]*|skyport-install-[0-9]*|skyport-image-[0-9]*) id="${arg##*-}" ;;
    publish=[0-9]*) id="port-${arg#publish=}" ;;
  esac
done
dir="$state/$id"
mkdir -p "$dir"
printf '%s\n' "$*" >> "$dir/calls"
for handler in "$dir/$1-$2.sh" "$dir/$1.sh"; do
  if [ -f "$handler" ]; then
    . "$handler"
    exit $?
  fi
done
echo "Error: No such object: no fake handler for '$1'" >&2
exit 1
"#;

static FAKE_DOCKER: LazyLock<(PathBuf, PathBuf)> = LazyLock::new(|| {
    use std::os::unix::fs::PermissionsExt;

    let state = BASE.join("docker-state");
    std::fs::create_dir_all(&state).unwrap();
    let program = BASE.join("bin/docker");
    std::fs::create_dir_all(program.parent().unwrap()).unwrap();
    let script = FAKE_DOCKER_SCRIPT.replace("@STATE@", &state.to_string_lossy());
    // Written to a temporary name and renamed so no process can ever execute
    // a half-written script ("text file busy").
    let temporary = program.with_extension("tmp");
    std::fs::write(&temporary, script).unwrap();
    std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::rename(&temporary, &program).unwrap();
    (program, state)
});

/// The program `docker_command()` runs in tests.
pub fn docker_program() -> OsString {
    if REAL_DOCKER.load(Ordering::SeqCst) {
        OsString::from("docker")
    } else {
        FAKE_DOCKER.0.clone().into_os_string()
    }
}

/// Behaviour of the fake `docker` for one key: a server id (any argument
/// `skyport-server-<id>` / `skyport-install-<id>` / image `skyport-image-<id>`), `port-<n>` for
/// `ps --filter publish=<n>`, or `global` for everything else.
///
/// A handler is a shell snippet stored as `<command>.sh` (or
/// `<command>-<subcommand>.sh`, e.g. `image-inspect`) and sourced with the
/// original arguments; `$dir` is the key's state directory. Without a handler
/// a call fails with "No such object".
pub struct FakeDocker {
    pub dir: PathBuf,
}

/// Resets and returns the fake docker state for `key`.
pub fn fake_docker(key: impl std::fmt::Display) -> FakeDocker {
    let dir = FAKE_DOCKER.1.join(key.to_string());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    FakeDocker { dir }
}

impl FakeDocker {
    /// Installs `script` as the handler for `command`.
    pub fn on(&self, command: &str, script: &str) -> &Self {
        std::fs::write(self.dir.join(format!("{command}.sh")), script).unwrap();
        self
    }

    /// Removes the handler for `command`.
    pub fn off(&self, command: &str) -> &Self {
        let _ = std::fs::remove_file(self.dir.join(format!("{command}.sh")));
        self
    }

    /// Every call made for this key, as space-joined arguments.
    pub fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("calls"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// Calls whose arguments start with `prefix`.
    pub fn calls_starting(&self, prefix: &str) -> Vec<String> {
        self.calls()
            .into_iter()
            .filter(|call| call.starts_with(prefix))
            .collect()
    }

    /// Reads a file the handlers wrote into the state directory.
    pub fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.join(name)).unwrap_or_default()
    }
}

/// Serialises tests that use the `global` fake docker key.
pub async fn global_docker_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    LOCK.lock().await
}

/// A daemon configuration enrolled to [`NODE_ID`] that talks to `panel_url`.
pub fn config(panel_url: &str) -> DaemonConfig {
    DaemonConfig {
        daemon: DaemonSection {
            name: "skyportd".to_string(),
            uuid: DAEMON_UUID.to_string(),
            tick_interval: Duration::from_secs(5),
            shutdown_timeout: Duration::from_secs(5),
            allow_private_webhooks: false,
            allow_private_downloads: false,
            allowed_origins: Vec::new(),
            trusted_proxies: Vec::new(),
        },
        panel: PanelSection {
            url: panel_url.to_string(),
            configuration_token: None,
            daemon_secret: Some(DAEMON_SECRET.to_string()),
            daemon_callback_token: Some(CALLBACK_TOKEN.to_string()),
            node_id: Some(NODE_ID),
        },
        logging: LoggingSection {
            level: "info".to_string(),
            format: LogFormat::Pretty,
            file: String::new(),
            file_max_mib: 20,
            file_keep: 5,
        },
        runtime: RuntimeSection { worker_threads: 1 },
        node: None,
        docker: DockerSection::default(),
    }
}

/// An initialised registry in a temporary directory.
pub fn registry() -> (tempfile::TempDir, ServerRegistry) {
    let directory = tempfile::tempdir().unwrap();
    let registry = ServerRegistry::new(directory.path().join("skyportd.db"));
    registry.initialize().unwrap();
    (directory, registry)
}

/// A minimal offline server on [`NODE_ID`].
pub fn server(id: u64) -> ManagedServerRecord {
    ManagedServerRecord {
        id,
        node_id: NODE_ID,
        name: format!("Server {id}"),
        status: "offline".to_string(),
        volume_path: format!("volumes/{id}"),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
        docker_image: None,
        allocation: ManagedServerAllocation {
            id,
            bind_ip: "0.0.0.0".to_string(),
            port: 30_000 + id % 10_000,
            ip_alias: None,
        },
        allocations: vec![],
        interconnects: vec![],
        firewall_rules: vec![],
        workflows: vec![],
        container_id: None,
        last_error: None,
        suspended: false,
        mounts: Vec::new(),
        user: ManagedServerUser {
            id: 1,
            name: "Owner".to_string(),
            email: "owner@example.com".to_string(),
        },
        limits: ManagedServerLimits {
            memory_mib: 1024,
            cpu_limit: 100,
            disk_mib: 1024,
            cpu_pinning: String::new(),
            io_weight: 0,
        },
        cargo: ManagedServerCargo {
            id: 1,
            name: "Test".to_string(),
            slug: "test".to_string(),
            source_type: "native".to_string(),
            startup_command: "./start --port {{SERVER_PORT}}".to_string(),
            config_files: "{}".to_string(),
            config_startup: "{}".to_string(),
            config_logs: "{}".to_string(),
            config_stop: "stop".to_string(),
            install_script: None,
            install_container: None,
            install_entrypoint: None,
            features: vec![],
            docker_images: BTreeMap::from([(
                "Default".to_string(),
                // Named after the server so the fake docker CLI files
                // `pull`/`image inspect` calls under the server's key.
                format!("skyport-image-{id}"),
            )]),
            file_denylist: vec![],
            file_hidden_list: vec![],
            requires_privileged: false,
            variables: vec![],
            definition: Value::Null,
        },
    }
}

/// The volume of `server_id` under [`root`], created empty.
pub fn fresh_volume(server_id: u64) -> PathBuf {
    let volume = crate::config::managed_server_volume_path(server_id).unwrap();
    let _ = std::fs::remove_dir_all(&volume);
    std::fs::create_dir_all(&volume).unwrap();
    volume
}

/// One request received by a [`Panel`].
#[derive(Clone, Debug)]
pub struct PanelRequest {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub body: Value,
}

type Responses = Arc<Mutex<HashMap<String, (u16, Value)>>>;

/// A fake panel. Every request is recorded; responses default to
/// `200 {"ok": true}` and can be set per path with [`Panel::respond`].
pub struct Panel {
    pub url: String,
    requests: Arc<Mutex<Vec<PanelRequest>>>,
    responses: Responses,
}

impl Panel {
    pub async fn spawn() -> Panel {
        use axum::extract::State;
        use axum::http::{HeaderMap, Method, StatusCode, Uri};

        type PanelState = (Arc<Mutex<Vec<PanelRequest>>>, Responses);

        async fn handle(
            State((requests, responses)): State<PanelState>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: axum::body::Bytes,
        ) -> (StatusCode, axum::Json<Value>) {
            let path = uri.path().to_string();
            requests.lock().unwrap().push(PanelRequest {
                method: method.to_string(),
                path: path.clone(),
                authorization: headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string),
                body: serde_json::from_slice(&body).unwrap_or(Value::Null),
            });
            let (status, body) = responses
                .lock()
                .unwrap()
                .get(&path)
                .cloned()
                .unwrap_or((200, serde_json::json!({"ok": true})));
            (StatusCode::from_u16(status).unwrap(), axum::Json(body))
        }

        let requests = Arc::new(Mutex::new(Vec::new()));
        let responses: Responses = Arc::new(Mutex::new(HashMap::new()));
        let router = axum::Router::new()
            .fallback(handle)
            .with_state((Arc::clone(&requests), Arc::clone(&responses)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        Panel {
            url: format!("http://{address}"),
            requests,
            responses,
        }
    }

    /// Answers requests to `path` with `status` and `body`.
    pub fn respond(&self, path: &str, status: u16, body: Value) {
        self.responses
            .lock()
            .unwrap()
            .insert(path.to_string(), (status, body));
    }

    pub fn requests(&self) -> Vec<PanelRequest> {
        self.requests.lock().unwrap().clone()
    }

    /// Requests received for `path`.
    pub fn requests_to(&self, path: &str) -> Vec<PanelRequest> {
        self.requests()
            .into_iter()
            .filter(|request| request.path == path)
            .collect()
    }

    /// Waits until at least `count` requests reached `path`.
    pub async fn wait_for(&self, path: &str, count: usize) -> Vec<PanelRequest> {
        for _ in 0..200 {
            let requests = self.requests_to(path);
            if requests.len() >= count {
                return requests;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!(
            "expected {count} requests to {path}, got {:?}",
            self.requests()
        );
    }
}

/// Polls `condition` until it holds or `timeout` elapses.
pub async fn eventually(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if condition() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Console lines of a server, oldest first.
pub fn console(registry: &ServerRegistry, server_id: u64) -> Vec<String> {
    registry
        .recent_console_messages(server_id, 10_000)
        .unwrap()
        .into_iter()
        .map(|message| message.message)
        .collect()
}

/// Whether the console of `server_id` contains a line with `needle`.
pub fn console_contains(registry: &ServerRegistry, server_id: u64, needle: &str) -> bool {
    console(registry, server_id)
        .iter()
        .any(|line| line.contains(needle))
}

static LOCAL_CONFIG_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Serialises tests that read or write `config/local.toml` under [`root`]. An async lock, so a
/// test can hold it across `.await` without blocking a runtime thread.
pub async fn local_config_lock() -> tokio::sync::MutexGuard<'static, ()> {
    let guard = LOCAL_CONFIG_LOCK.lock().await;
    let _ = std::fs::remove_file(root().join("config/local.toml"));
    guard
}

/// [`local_config_lock`] for synchronous tests, which run outside any runtime.
pub fn local_config_lock_blocking() -> tokio::sync::MutexGuard<'static, ()> {
    let guard = LOCAL_CONFIG_LOCK.blocking_lock();
    let _ = std::fs::remove_file(root().join("config/local.toml"));
    guard
}

/// A server as the panel sends it in a sync.
pub fn server_payload(id: u64, node_id: u64) -> Value {
    json!({
        "id": id,
        "node_id": node_id,
        "name": "Synced",
        "status": "offline",
        "volume_path": "/etc",
        "created_at": "2026-01-01",
        "updated_at": "2026-01-02",
        "docker_image": "example/runtime:latest",
        "allocation": {"id": 1, "bind_ip": "0.0.0.0", "port": 25565, "ip_alias": "mc.example.com"},
        "allocations": [{"id": 2, "bind_ip": "0.0.0.0", "port": 25575, "ip_alias": null}],
        "user": {"id": 3, "name": "Owner", "email": "owner@example.com"},
        "limits": {"memory_mib": 2048, "cpu_limit": 200, "disk_mib": 4096},
        "cargo": {
            "id": 4,
            "name": "Paper",
            "slug": "paper",
            "source_type": "native",
            "startup_command": "java -jar server.jar",
            "config_files": "{}",
            "config_startup": "{}",
            "config_logs": "{}",
            "config_stop": "stop",
            "install_script": "echo hi",
            "install_container": "alpine",
            "install_entrypoint": "sh",
            "requires_privileged": true,
            "features": ["eula"],
            "docker_images": {"Java 21": "example/runtime:latest"},
            "file_denylist": ["*.jar"],
            "file_hidden_list": [],
            "variables": [],
            "definition": {"meta": 1}
        },
        "firewall_rules": [{
            "id": 5, "direction": "inbound", "action": "allow", "protocol": "tcp",
            "source": "0.0.0.0/0", "port_start": 25565, "port_end": null
        }],
        "interconnects": [{"id": 6, "name": "net"}],
        "workflows": [{
            "id": 7,
            "name": "Restart",
            "nodes": [{"id": "a", "type": "trigger", "kind": "schedule", "config": {"interval": "5"}}]
        }]
    })
}
