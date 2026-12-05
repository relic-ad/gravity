use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use config::{Config, Environment, File};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct DaemonConfig {
    pub daemon: DaemonSection,
    pub panel: PanelSection,
    pub logging: LoggingSection,
    pub runtime: RuntimeSection,
    pub node: Option<NodeSection>,
    #[serde(default)]
    pub docker: DockerSection,
}

/// Node-operator settings for the containers the daemon creates.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DockerSection {
    /// Log driver of runtime containers. Empty keeps Docker's default driver
    /// and options.
    pub container_log_driver: String,
    /// `max-size` of a container log file (`json-file` and `local` drivers).
    pub container_log_max_size: String,
    /// `max-file`: number of rotated log files kept per container.
    pub container_log_max_file: u32,
    /// Whether cargos may run their install container with `--privileged`.
    /// The install container mounts the tenant-controlled volume, so a
    /// privileged one can take over the host. Off by default.
    pub allow_privileged_installs: bool,
    /// Minutes an install script may run before it is stopped and the
    /// install marked failed. `0` lets installs run for as long as they take.
    pub install_timeout_minutes: u64,
    /// Swap a runtime container may use on top of its memory limit, in MiB.
    /// `0` turns swap off, so a server can't page the node's disk to death.
    pub container_swap_mib: u64,
    /// Size of the `/tmp` tmpfs given to runtime containers, in MiB. `0`
    /// leaves `/tmp` on the container's writable layer.
    pub container_tmpfs_mib: u64,
    /// Most processes and threads one container may run (fork bombs).
    pub container_pids_limit: u32,
    /// `TZ` of runtime containers. Empty uses the node's own timezone.
    pub container_timezone: String,
    /// Logins for private registries, keyed by registry host (`ghcr.io`,
    /// `docker.io`, `registry.example.com:5000`). Used for image pulls only.
    pub registries: std::collections::BTreeMap<String, crate::docker::RegistryCredentials>,
    /// Host directories the panel may bind-mount into servers. A mount whose
    /// source is not inside one of them is refused. Empty allows none.
    pub allowed_mounts: Vec<String>,
}

impl Default for DockerSection {
    fn default() -> Self {
        Self {
            container_log_driver: "json-file".to_string(),
            container_log_max_size: "10m".to_string(),
            container_log_max_file: 3,
            allow_privileged_installs: false,
            install_timeout_minutes: 120,
            container_swap_mib: 0,
            container_tmpfs_mib: 100,
            container_pids_limit: 4096,
            container_timezone: String::new(),
            registries: std::collections::BTreeMap::new(),
            allowed_mounts: Vec::new(),
        }
    }
}

impl DockerSection {
    /// `docker run` flags for memory: the limit, and swap on top of it
    /// (`--memory-swap` is the total of both).
    pub fn memory_args(&self, memory_mib: u64) -> Vec<String> {
        vec![
            format!("--memory={memory_mib}m"),
            format!(
                "--memory-swap={}m",
                memory_mib.saturating_add(self.container_swap_mib)
            ),
        ]
    }

    /// `docker run` flags for the `/tmp` tmpfs, if one is configured.
    pub fn tmpfs_args(&self) -> Vec<String> {
        if self.container_tmpfs_mib == 0 {
            return Vec::new();
        }

        vec![
            "--tmpfs".to_string(),
            format!("/tmp:rw,exec,nosuid,size={}m", self.container_tmpfs_mib),
        ]
    }

    /// The `--pids-limit` flag; at least 64 so a server can still start.
    pub fn pids_limit_arg(&self) -> String {
        format!("--pids-limit={}", self.container_pids_limit.max(64))
    }

    /// The timezone runtime containers get: the configured one, else the
    /// node's (`TZ`, then `/etc/timezone`), else UTC. Anything that doesn't
    /// look like a zone name is ignored.
    pub fn timezone(&self) -> String {
        let candidates = [
            Some(self.container_timezone.clone()),
            std::env::var("TZ").ok(),
            fs::read_to_string("/etc/timezone").ok(),
        ];

        candidates
            .into_iter()
            .flatten()
            .map(|zone| zone.trim().trim_start_matches(':').to_string())
            .find(|zone| is_timezone_name(zone))
            .unwrap_or_else(|| "UTC".to_string())
    }
    /// How long an install may run, `None` for no limit.
    pub fn install_timeout(&self) -> Option<std::time::Duration> {
        (self.install_timeout_minutes > 0).then(|| {
            std::time::Duration::from_secs(self.install_timeout_minutes.saturating_mul(60))
        })
    }

    /// `docker run` flags that bound the size of a container's logs.
    pub fn container_log_args(&self) -> Vec<String> {
        let driver = self.container_log_driver.trim();

        if driver.is_empty() {
            return Vec::new();
        }

        let mut args = vec![format!("--log-driver={driver}")];

        // Only these drivers store logs on the node and accept rotation options.
        if matches!(driver, "json-file" | "local") {
            let max_size = self.container_log_max_size.trim();

            if !max_size.is_empty() {
                args.push(format!("--log-opt=max-size={max_size}"));
            }

            if self.container_log_max_file > 0 {
                args.push(format!(
                    "--log-opt=max-file={}",
                    self.container_log_max_file
                ));
            }
        }

        args
    }
}

/// Whether `zone` looks like an IANA zone name such as `Europe/London`.
fn is_timezone_name(zone: &str) -> bool {
    !zone.is_empty()
        && zone.len() <= 64
        && !zone.starts_with('/')
        && !zone.contains("..")
        && zone
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "/_+-".contains(character))
}

#[derive(Debug, Clone, Deserialize)]
pub struct DaemonSection {
    pub name: String,
    pub uuid: String,
    #[serde(with = "humantime_serde")]
    pub tick_interval: Duration,
    #[serde(with = "humantime_serde")]
    pub shutdown_timeout: Duration,
    #[serde(default)]
    pub allow_private_webhooks: bool,
    /// Lets "pull file from URL" fetch from private or internal addresses.
    #[serde(default)]
    pub allow_private_downloads: bool,
    /// Browser origins allowed to open console websockets, besides the
    /// panel's own. `*` allows any origin.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Reverse proxies (IPs or CIDRs) whose `X-Forwarded-For` is believed
    /// when the daemon records a client's address.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PanelSection {
    pub url: String,
    pub configuration_token: Option<String>,
    pub daemon_secret: Option<String>,
    pub daemon_callback_token: Option<String>,
    pub node_id: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoggingSection {
    pub level: String,
    pub format: LogFormat,
    /// Also write logs to this file (plain text or JSON, no colours). Empty
    /// keeps logging to stdout only.
    #[serde(default)]
    pub file: String,
    /// Size at which the log file is rotated, in MiB.
    #[serde(default = "default_log_file_max_mib")]
    pub file_max_mib: u64,
    /// Rotated files kept next to the log file (`skyportd.log.1`, ...).
    #[serde(default = "default_log_file_keep")]
    pub file_keep: u32,
}

fn default_log_file_max_mib() -> u64 {
    20
}

fn default_log_file_keep() -> u32 {
    5
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    Pretty,
    Json,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RuntimeSection {
    pub worker_threads: usize,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct NodeSection {
    pub name: String,
    pub fqdn: String,
    pub daemon_port: u16,
    pub sftp_port: u16,
    pub use_ssl: bool,
    pub location_name: String,
    pub location_country: String,
    pub updated_at: String,
    #[serde(default)]
    pub tls_cert_path: Option<String>,
    #[serde(default)]
    pub tls_key_path: Option<String>,
}

impl DaemonConfig {
    pub fn load() -> Result<Self> {
        let root = project_root()?;
        let default_path = root.join("config/default.toml");
        let local_path = root.join("config/local.toml");

        let builder = Config::builder()
            .add_source(File::from(default_path.clone()))
            .add_source(File::from(local_path).required(false))
            .add_source(Environment::with_prefix("SKYPORT_DAEMON").separator("__"));

        let config = builder
            .build()
            .with_context(|| format!("failed to build config from {}", default_path.display()))?;

        config
            .try_deserialize::<Self>()
            .context("failed to deserialize daemon config")
    }

    pub fn persist_bootstrap(&self, panel_url: &str, configuration_token: &str) -> Result<()> {
        let local_path = local_config_path()?;
        let mut local = load_local_table(&local_path)?;

        upsert_bootstrap_configuration(&mut local, panel_url, configuration_token)?;
        write_local_table(&local_path, &local)
    }

    pub fn persist_configuration(
        &self,
        node_id: u64,
        daemon_secret: &str,
        daemon_callback_token: &str,
        daemon_uuid: &str,
    ) -> Result<()> {
        let local_path = local_config_path()?;
        let mut local = load_local_table(&local_path)?;

        upsert_runtime_configuration(
            &mut local,
            node_id,
            daemon_secret,
            daemon_callback_token,
            daemon_uuid,
        )?;
        write_local_table(&local_path, &local)
    }

    pub fn persist_node_configuration(&self, node: &NodeSection) -> Result<()> {
        let local_path = local_config_path()?;
        let mut local = load_local_table(&local_path)?;

        upsert_node_configuration(&mut local, node)?;
        write_local_table(&local_path, &local)
    }

    pub fn clear_enrollment(&mut self) -> Result<()> {
        self.panel.daemon_secret = None;
        self.panel.daemon_callback_token = None;
        self.panel.node_id = None;
        self.panel.configuration_token = None;

        let local_path = local_config_path()?;
        let mut local = load_local_table(&local_path)?;

        if let Some(panel) = local.get_mut("panel").and_then(toml::Value::as_table_mut) {
            panel.remove("daemon_secret");
            panel.remove("daemon_callback_token");
            panel.remove("node_id");
            panel.remove("configuration_token");
        }

        write_local_table(&local_path, &local)
    }

    pub fn persist_node_tls_paths(&self, cert_path: &str, key_path: &str) -> Result<()> {
        let local_path = local_config_path()?;
        let mut local = load_local_table(&local_path)?;

        upsert_node_tls_paths(&mut local, cert_path, key_path)?;
        write_local_table(&local_path, &local)
    }
}

fn local_config_path() -> Result<PathBuf> {
    Ok(project_root()?.join("config/local.toml"))
}

fn load_local_table(local_path: &Path) -> Result<toml::Table> {
    if !local_path.exists() {
        return Ok(toml::Table::new());
    }

    fs::read_to_string(local_path)
        .with_context(|| format!("failed to read {}", local_path.display()))?
        .parse::<toml::Table>()
        .with_context(|| format!("failed to parse {}", local_path.display()))
}

fn write_local_table(local_path: &Path, local: &toml::Table) -> Result<()> {
    let serialized = toml::to_string_pretty(local).context("failed to serialize local config")?;

    write_private_file_atomically(local_path, serialized.as_bytes())
}

/// Writes `contents` to `path` so that it is never readable by other users
/// (mode `0600` on unix, whatever the umask) and never observed half written:
/// the data goes to a temporary file in the same directory which is then
/// renamed over `path`.
fn write_private_file_atomically(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write;

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent).with_context(|| format!("failed to create {}", parent.display()))?;

    let file_name = path
        .file_name()
        .with_context(|| format!("{} has no file name", path.display()))?
        .to_string_lossy();
    let temp_path = parent.join(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let result = (|| -> Result<()> {
        let mut file = options
            .open(&temp_path)
            .with_context(|| format!("failed to create {}", temp_path.display()))?;
        file.write_all(contents)
            .and_then(|()| file.sync_all())
            .with_context(|| format!("failed to write {}", temp_path.display()))?;
        fs::rename(&temp_path, path).with_context(|| format!("failed to write {}", path.display()))
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }

    result
}

/// Removes group/other permissions from the local config, which holds the
/// daemon secrets, if an older version (or an operator) left it readable.
pub fn secure_local_config_permissions() -> Result<()> {
    let local_path = local_config_path()?;

    if let Some(previous_mode) = restrict_to_owner(&local_path)? {
        tracing::warn!(
            path = %local_path.display(),
            previous_mode = format!("{previous_mode:o}"),
            "daemon config was readable by other users; permissions tightened to 0600"
        );
    }

    Ok(())
}

/// Sets `path` to `0600` when it grants any group/other permission and returns
/// the previous mode. Missing files are left alone.
#[cfg(unix)]
fn restrict_to_owner(path: &Path) -> Result<Option<u32>> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
    };
    let mode = metadata.permissions().mode() & 0o7777;

    if mode & 0o077 == 0 {
        return Ok(None);
    }

    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to restrict permissions of {}", path.display()))?;

    Ok(Some(mode))
}

#[cfg(not(unix))]
fn restrict_to_owner(_path: &Path) -> Result<Option<u32>> {
    Ok(None)
}

fn upsert_bootstrap_configuration(
    local: &mut toml::Table,
    panel_url: &str,
    configuration_token: &str,
) -> Result<()> {
    let panel = local
        .entry("panel")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));

    let panel_table = panel
        .as_table_mut()
        .context("panel config must be a TOML table")?;

    panel_table.insert(
        "url".to_string(),
        toml::Value::String(panel_url.to_string()),
    );
    panel_table.insert(
        "configuration_token".to_string(),
        toml::Value::String(configuration_token.to_string()),
    );
    panel_table.remove("daemon_secret");
    panel_table.remove("daemon_callback_token");
    panel_table.remove("node_id");

    Ok(())
}

fn upsert_runtime_configuration(
    local: &mut toml::Table,
    node_id: u64,
    daemon_secret: &str,
    daemon_callback_token: &str,
    daemon_uuid: &str,
) -> Result<()> {
    let panel = local
        .entry("panel")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));

    let panel_table = panel
        .as_table_mut()
        .context("panel config must be a TOML table")?;

    panel_table.remove("configuration_token");
    panel_table.insert(
        "daemon_secret".to_string(),
        toml::Value::String(daemon_secret.to_string()),
    );
    panel_table.insert(
        "daemon_callback_token".to_string(),
        toml::Value::String(daemon_callback_token.to_string()),
    );
    panel_table.insert("node_id".to_string(), toml::Value::Integer(node_id as i64));

    let daemon = local
        .entry("daemon")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));

    let daemon_table = daemon
        .as_table_mut()
        .context("daemon config must be a TOML table")?;

    daemon_table.insert(
        "uuid".to_string(),
        toml::Value::String(daemon_uuid.to_string()),
    );

    Ok(())
}

fn upsert_node_configuration(local: &mut toml::Table, node: &NodeSection) -> Result<()> {
    let node_entry = local
        .entry("node")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));

    let node_table = node_entry
        .as_table_mut()
        .context("node config must be a TOML table")?;

    node_table.insert("name".to_string(), toml::Value::String(node.name.clone()));
    node_table.insert("fqdn".to_string(), toml::Value::String(node.fqdn.clone()));
    node_table.insert(
        "daemon_port".to_string(),
        toml::Value::Integer(i64::from(node.daemon_port)),
    );
    node_table.insert(
        "sftp_port".to_string(),
        toml::Value::Integer(i64::from(node.sftp_port)),
    );
    node_table.insert("use_ssl".to_string(), toml::Value::Boolean(node.use_ssl));
    node_table.insert(
        "location_name".to_string(),
        toml::Value::String(node.location_name.clone()),
    );
    node_table.insert(
        "location_country".to_string(),
        toml::Value::String(node.location_country.clone()),
    );
    node_table.insert(
        "updated_at".to_string(),
        toml::Value::String(node.updated_at.clone()),
    );

    if let Some(cert_path) = &node.tls_cert_path {
        node_table.insert(
            "tls_cert_path".to_string(),
            toml::Value::String(cert_path.clone()),
        );
    }

    if let Some(key_path) = &node.tls_key_path {
        node_table.insert(
            "tls_key_path".to_string(),
            toml::Value::String(key_path.clone()),
        );
    }

    Ok(())
}

fn upsert_node_tls_paths(local: &mut toml::Table, cert_path: &str, key_path: &str) -> Result<()> {
    let node_entry = local
        .entry("node")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));

    let node_table = node_entry
        .as_table_mut()
        .context("node config must be a TOML table")?;

    node_table.insert(
        "tls_cert_path".to_string(),
        toml::Value::String(cert_path.to_string()),
    );
    node_table.insert(
        "tls_key_path".to_string(),
        toml::Value::String(key_path.to_string()),
    );

    Ok(())
}

pub fn project_root() -> Result<PathBuf> {
    // Tests get a private root so they never write into the checkout.
    #[cfg(test)]
    return Ok(crate::test_support::root().to_path_buf());

    #[cfg(not(test))]
    {
        let current_dir = std::env::current_dir().context("failed to resolve current directory")?;
        let current_exe =
            std::env::current_exe().context("failed to resolve current executable")?;

        Ok(locate_project_root(&current_dir, &current_exe))
    }
}

/// The daemon's root directory: the working directory when it holds
/// `config/default.toml`, else the closest ancestor of the executable that
/// does, else the working directory (without a trailing `src`).
fn locate_project_root(current_dir: &Path, current_exe: &Path) -> PathBuf {
    if current_dir.join("config/default.toml").exists() {
        return current_dir.to_path_buf();
    }

    for ancestor in current_exe.ancestors() {
        if ancestor.join("config/default.toml").exists() {
            return ancestor.to_path_buf();
        }
    }

    normalize_root(current_dir)
}

pub fn managed_server_volume_path(server_id: u64) -> Result<PathBuf> {
    Ok(project_root()?.join("volumes").join(server_id.to_string()))
}

/// Lexically joins `relative` onto `base`, rejecting empty paths, `..`, and
/// rooted or prefixed paths.
///
/// This is a lexical check only and does **not** resolve or refuse symlinks on
/// disk; never read or write the returned path directly as root inside a
/// server volume. Use [`crate::volume_fs::open`] (`openat` + `O_NOFOLLOW`) for
/// all server volume file I/O.
#[allow(dead_code)] // kept for callers that need a lexical-only join
pub fn safe_join_relative(base: &Path, relative: &str) -> Result<PathBuf> {
    let relative_path = Path::new(relative);

    if relative.trim().is_empty() {
        bail!("path cannot be empty");
    }

    let mut resolved = base.to_path_buf();

    for component in relative_path.components() {
        match component {
            Component::Normal(segment) => {
                resolved.push(segment);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("path must stay within the server volume");
            }
        }
    }

    Ok(resolved)
}

fn normalize_root(path: &Path) -> PathBuf {
    if path.ends_with("src") {
        path.parent().unwrap_or(path).to_path_buf()
    } else {
        path.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn local_config_is_written_atomically_and_private() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config/local.toml");
        let mut table = toml::Table::new();
        table.insert(
            "secret".to_string(),
            toml::Value::String("value".to_string()),
        );

        // An existing world-readable file is replaced, not rewritten in place.
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        super::write_local_table(&path, &table).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("secret = \"value\"")
        );
        // No temporary file is left behind.
        assert_eq!(
            std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn readable_config_permissions_are_tightened() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("local.toml");

        assert_eq!(super::restrict_to_owner(&path).unwrap(), None);

        std::fs::write(&path, "x").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(super::restrict_to_owner(&path).unwrap(), Some(0o644));
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Already private: untouched.
        assert_eq!(super::restrict_to_owner(&path).unwrap(), None);
    }

    #[test]
    fn project_root_prefers_the_working_directory_then_the_executable() {
        let temp = tempfile::tempdir().unwrap();
        let with_config = temp.path().join("install");
        std::fs::create_dir_all(with_config.join("config")).unwrap();
        std::fs::write(with_config.join("config/default.toml"), "").unwrap();
        let exe = with_config.join("target/release/skyportd");
        let elsewhere = temp.path().join("elsewhere");

        // The working directory wins when it has the default config.
        assert_eq!(
            locate_project_root(&with_config, &elsewhere.join("bin")),
            with_config
        );
        // Otherwise the closest ancestor of the executable that has it.
        assert_eq!(locate_project_root(&elsewhere, &exe), with_config);
        // Otherwise the working directory, without a trailing `src`.
        assert_eq!(
            locate_project_root(&elsewhere.join("src"), &elsewhere.join("bin/skyportd")),
            elsewhere
        );
        assert_eq!(
            locate_project_root(&elsewhere, &elsewhere.join("bin/skyportd")),
            elsewhere
        );
        assert_eq!(
            normalize_root(Path::new("/srv/skyportd/src")),
            Path::new("/srv/skyportd")
        );
        assert_eq!(normalize_root(Path::new("/")), Path::new("/"));
    }

    #[test]
    fn volumes_live_under_the_project_root() {
        assert_eq!(
            managed_server_volume_path(42).unwrap(),
            project_root().unwrap().join("volumes/42")
        );
    }

    fn sample_node() -> NodeSection {
        NodeSection {
            name: "Node".to_string(),
            fqdn: "node.example.com".to_string(),
            daemon_port: 2800,
            sftp_port: 2022,
            use_ssl: false,
            location_name: "Here".to_string(),
            location_country: "NL".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
            tls_cert_path: Some("/certs/fullchain.pem".to_string()),
            tls_key_path: Some("/certs/privkey.pem".to_string()),
        }
    }

    #[cfg(unix)]
    #[test]
    fn persisted_settings_round_trip_through_load() {
        use std::os::unix::fs::PermissionsExt;

        let _lock = crate::test_support::local_config_lock_blocking();
        let local_path = local_config_path().unwrap();
        let mut config = DaemonConfig::load().unwrap();
        assert_eq!(config.panel.url, "http://127.0.0.1:8000");
        assert!(config.node.is_none());

        config
            .persist_bootstrap("https://panel.example.com", "bootstrap-token")
            .unwrap();
        let loaded = DaemonConfig::load().unwrap();
        assert_eq!(loaded.panel.url, "https://panel.example.com");
        assert_eq!(
            loaded.panel.configuration_token.as_deref(),
            Some("bootstrap-token")
        );
        assert_eq!(
            std::fs::metadata(&local_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        config
            .persist_configuration(
                7,
                "secret",
                "callback",
                "11111111-2222-3333-4444-555555555555",
            )
            .unwrap();
        config.persist_node_configuration(&sample_node()).unwrap();
        config
            .persist_node_tls_paths("/tls/cert.pem", "/tls/key.pem")
            .unwrap();
        let loaded = DaemonConfig::load().unwrap();
        assert_eq!(loaded.panel.node_id, Some(7));
        assert_eq!(loaded.panel.daemon_secret.as_deref(), Some("secret"));
        assert_eq!(
            loaded.panel.daemon_callback_token.as_deref(),
            Some("callback")
        );
        assert_eq!(
            loaded.panel.configuration_token.as_deref(),
            Some(""),
            "the default applies again"
        );
        assert_eq!(loaded.daemon.uuid, "11111111-2222-3333-4444-555555555555");
        let node = loaded.node.unwrap();
        assert_eq!(node.fqdn, "node.example.com");
        assert_eq!(node.daemon_port, 2800);
        assert_eq!(node.tls_cert_path.as_deref(), Some("/tls/cert.pem"));
        assert_eq!(node.tls_key_path.as_deref(), Some("/tls/key.pem"));

        config.clear_enrollment().unwrap();
        assert_eq!(config.panel.node_id, None);
        assert_eq!(config.panel.daemon_secret, None);
        assert_eq!(config.panel.daemon_callback_token, None);
        assert_eq!(config.panel.configuration_token, None);
        let loaded = DaemonConfig::load().unwrap();
        assert_eq!(loaded.panel.node_id, None);
        assert_eq!(loaded.panel.daemon_secret, None);
        assert_eq!(loaded.panel.daemon_callback_token, None);
        assert_eq!(
            loaded.panel.url, "https://panel.example.com",
            "other settings are kept"
        );
        assert!(loaded.node.is_some());

        // A world-readable config left by an older version is tightened.
        std::fs::set_permissions(&local_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        secure_local_config_permissions().unwrap();
        assert_eq!(
            std::fs::metadata(&local_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        secure_local_config_permissions().unwrap();
        std::fs::remove_file(&local_path).unwrap();
        secure_local_config_permissions().unwrap();
    }

    #[test]
    fn broken_local_config_is_reported() {
        let _lock = crate::test_support::local_config_lock_blocking();
        let local_path = local_config_path().unwrap();
        std::fs::write(&local_path, "this is [not toml").unwrap();
        let config = DaemonConfig::load().unwrap_err();
        assert!(
            format!("{config:#}").contains("failed to build config"),
            "{config:#}"
        );

        let error = load_local_table(&local_path).unwrap_err().to_string();
        assert!(error.contains("failed to parse"), "{error}");

        // A table where a section is expected is refused, not overwritten.
        std::fs::write(&local_path, "panel = 1\nnode = 2\n").unwrap();
        let config = crate::test_support::config("http://panel");
        assert!(config.persist_bootstrap("u", "t").is_err());
        assert!(config.persist_configuration(1, "s", "c", "u").is_err());
        assert!(config.persist_node_configuration(&sample_node()).is_err());
        assert!(config.persist_node_tls_paths("c", "k").is_err());
        std::fs::write(&local_path, "daemon = 1\n").unwrap();
        assert!(config.persist_configuration(1, "s", "c", "u").is_err());

        // Missing values make the config unusable.
        std::fs::write(&local_path, "[logging]\nformat = \"xml\"\n").unwrap();
        let error = DaemonConfig::load().unwrap_err();
        assert!(
            format!("{error:#}").contains("failed to deserialize"),
            "{error:#}"
        );
        std::fs::remove_file(&local_path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn atomic_writes_clean_up_and_report_failures() {
        let directory = tempfile::tempdir().unwrap();

        // The parent directory is created on demand.
        let nested = directory.path().join("a/b/local.toml");
        write_private_file_atomically(&nested, b"x = 1").unwrap();
        assert_eq!(std::fs::read_to_string(&nested).unwrap(), "x = 1");

        // Renaming over a directory fails and leaves no temporary file.
        let blocked = directory.path().join("blocked");
        std::fs::create_dir_all(blocked.join("inside")).unwrap();
        let error = write_private_file_atomically(&blocked, b"x").unwrap_err();
        assert!(error.to_string().contains("failed to write"), "{error}");
        let leftovers = std::fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect::<Vec<_>>();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        // A path without a file name cannot be written.
        assert!(write_private_file_atomically(Path::new("/"), b"x").is_err());
        // Neither can one below a file.
        let file = directory.path().join("file");
        std::fs::write(&file, "x").unwrap();
        assert!(write_private_file_atomically(&file.join("child"), b"x").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn restrict_to_owner_reports_unreadable_paths() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("file");
        std::fs::write(&file, "x").unwrap();
        // `file/child` is ENOTDIR, which is not "missing".
        let error = restrict_to_owner(&file.join("child")).unwrap_err();
        assert!(error.to_string().contains("failed to inspect"), "{error}");
    }

    #[test]
    fn safe_join_relative_rejects_empty_paths_and_skips_dots() {
        let base = Path::new("/tmp/skyportd-test");
        assert!(safe_join_relative(base, "  ").is_err());
        assert_eq!(
            safe_join_relative(base, "./a/./b").unwrap(),
            base.join("a/b")
        );
    }

    #[test]
    fn container_limits_come_from_the_docker_section() {
        let docker = DockerSection::default();
        assert_eq!(
            docker.memory_args(1024),
            vec!["--memory=1024m", "--memory-swap=1024m"]
        );
        assert_eq!(
            docker.tmpfs_args(),
            vec!["--tmpfs", "/tmp:rw,exec,nosuid,size=100m"]
        );
        assert_eq!(docker.pids_limit_arg(), "--pids-limit=4096");

        let tuned = DockerSection {
            container_swap_mib: 512,
            container_tmpfs_mib: 0,
            container_pids_limit: 1,
            container_timezone: "Europe/London".to_string(),
            ..DockerSection::default()
        };
        assert_eq!(tuned.memory_args(1024)[1], "--memory-swap=1536m");
        assert!(tuned.tmpfs_args().is_empty());
        assert_eq!(tuned.pids_limit_arg(), "--pids-limit=64");
        assert_eq!(tuned.timezone(), "Europe/London");
    }

    #[test]
    fn timezone_names_are_validated() {
        assert!(is_timezone_name("UTC"));
        assert!(is_timezone_name("America/Argentina/Buenos_Aires"));
        assert!(is_timezone_name("Etc/GMT+5"));
        assert!(!is_timezone_name(""));
        assert!(!is_timezone_name("/etc/passwd"));
        assert!(!is_timezone_name("../../x"));
        assert!(!is_timezone_name("UTC; rm -rf /"));
    }

    #[test]
    fn rotation_options_are_only_passed_to_local_drivers() {
        let local = DockerSection {
            container_log_driver: " local ".to_string(),
            container_log_max_size: " ".to_string(),
            container_log_max_file: 0,
            allow_privileged_installs: false,
            install_timeout_minutes: 0,
            ..DockerSection::default()
        };
        assert_eq!(
            local.container_log_args(),
            vec!["--log-driver=local".to_string()]
        );

        let sized = DockerSection {
            container_log_max_file: 1,
            ..DockerSection::default()
        };
        assert_eq!(
            sized.container_log_args().last().map(String::as_str),
            Some("--log-opt=max-file=1")
        );
    }

    #[test]
    fn safe_join_relative_rejects_path_traversal_and_absolute_paths() {
        let base = Path::new("/tmp/skyportd-test");

        let traversal = safe_join_relative(base, "../../etc/passwd")
            .expect_err("path traversal should be rejected")
            .to_string();
        let absolute = safe_join_relative(base, "/etc/passwd")
            .expect_err("absolute paths should be rejected")
            .to_string();

        assert!(traversal.contains("within the server volume"));
        assert!(absolute.contains("within the server volume"));
    }

    #[test]
    fn safe_join_relative_allows_nested_relative_paths() {
        let base = Path::new("/tmp/skyportd-test");
        let path = safe_join_relative(base, "configs/server.properties")
            .expect("nested relative path should resolve");

        assert_eq!(path, base.join("configs/server.properties"));
    }

    #[test]
    fn parses_default_config() {
        let raw = include_str!("../config/default.toml");

        let config = Config::builder()
            .add_source(File::from_str(raw, config::FileFormat::Toml))
            .build()
            .expect("default config should build")
            .try_deserialize::<DaemonConfig>()
            .expect("default config should deserialize");

        assert_eq!(config.daemon.name, "skyportd");
        assert_eq!(config.daemon.uuid, "00000000-0000-0000-0000-000000000000");
        assert_eq!(config.daemon.tick_interval, Duration::from_secs(5));
        assert_eq!(config.daemon.shutdown_timeout, Duration::from_secs(30));
        assert_eq!(config.panel.url, "http://127.0.0.1:8000");
        assert_eq!(config.panel.configuration_token, Some(String::new()));
        assert_eq!(config.panel.daemon_secret, None);
        assert_eq!(config.panel.daemon_callback_token, None);
        assert_eq!(config.panel.node_id, None);
        assert_eq!(config.logging.level, "info");
        assert_eq!(config.runtime.worker_threads, 0);
        assert!(config.node.is_none());
        assert_eq!(config.docker, DockerSection::default());
    }

    #[test]
    fn container_logs_are_rotated_by_default() {
        assert_eq!(
            DockerSection::default().container_log_args(),
            vec![
                "--log-driver=json-file".to_string(),
                "--log-opt=max-size=10m".to_string(),
                "--log-opt=max-file=3".to_string(),
            ]
        );

        let journald = DockerSection {
            container_log_driver: "journald".to_string(),
            ..DockerSection::default()
        };
        assert_eq!(
            journald.container_log_args(),
            vec!["--log-driver=journald".to_string()]
        );

        let docker_default = DockerSection {
            container_log_driver: String::new(),
            ..DockerSection::default()
        };
        assert!(docker_default.container_log_args().is_empty());
    }

    #[test]
    fn bootstrap_persistence_sets_panel_details_and_clears_runtime_values() {
        let mut local = toml::Table::new();
        let mut panel = toml::Table::new();
        panel.insert(
            "daemon_secret".to_string(),
            toml::Value::String("secret".to_string()),
        );
        panel.insert(
            "daemon_callback_token".to_string(),
            toml::Value::String("callback".to_string()),
        );
        panel.insert("node_id".to_string(), toml::Value::Integer(42));
        local.insert("panel".to_string(), toml::Value::Table(panel));

        upsert_bootstrap_configuration(&mut local, "https://panel.example.com", "token-123")
            .expect("bootstrap config should update");

        let panel = local
            .get("panel")
            .and_then(toml::Value::as_table)
            .expect("panel table should exist");

        assert_eq!(
            panel.get("url").and_then(toml::Value::as_str),
            Some("https://panel.example.com")
        );
        assert_eq!(
            panel
                .get("configuration_token")
                .and_then(toml::Value::as_str),
            Some("token-123")
        );
        assert!(!panel.contains_key("daemon_secret"));
        assert!(!panel.contains_key("daemon_callback_token"));
        assert!(!panel.contains_key("node_id"));
    }

    #[test]
    fn configuration_persistence_sets_runtime_values_and_clears_bootstrap_token() {
        let mut local = toml::Table::new();
        let mut panel = toml::Table::new();
        panel.insert(
            "url".to_string(),
            toml::Value::String("https://panel.example.com".to_string()),
        );
        panel.insert(
            "configuration_token".to_string(),
            toml::Value::String("token-123".to_string()),
        );
        local.insert("panel".to_string(), toml::Value::Table(panel));

        upsert_runtime_configuration(
            &mut local,
            99,
            "secret-456",
            "callback-789",
            "11111111-2222-3333-4444-555555555555",
        )
        .expect("runtime config should update");

        let panel = local
            .get("panel")
            .and_then(toml::Value::as_table)
            .expect("panel table should exist");
        let daemon = local
            .get("daemon")
            .and_then(toml::Value::as_table)
            .expect("daemon table should exist");

        assert_eq!(
            panel.get("url").and_then(toml::Value::as_str),
            Some("https://panel.example.com")
        );
        assert!(!panel.contains_key("configuration_token"));
        assert_eq!(
            panel.get("daemon_secret").and_then(toml::Value::as_str),
            Some("secret-456")
        );
        assert_eq!(
            panel
                .get("daemon_callback_token")
                .and_then(toml::Value::as_str),
            Some("callback-789")
        );
        assert_eq!(
            panel.get("node_id").and_then(toml::Value::as_integer),
            Some(99)
        );
        assert_eq!(
            daemon.get("uuid").and_then(toml::Value::as_str),
            Some("11111111-2222-3333-4444-555555555555")
        );
    }

    #[test]
    fn node_configuration_persistence_updates_local_node_settings() {
        let mut local = toml::Table::new();

        upsert_node_configuration(
            &mut local,
            &NodeSection {
                name: "Amsterdam 01".to_string(),
                fqdn: "ams-01.example.com".to_string(),
                daemon_port: 2800,
                sftp_port: 2022,
                use_ssl: true,
                location_name: "Amsterdam".to_string(),
                location_country: "Netherlands".to_string(),
                updated_at: "2026-04-05T20:00:00+00:00".to_string(),
                tls_cert_path: None,
                tls_key_path: None,
            },
        )
        .expect("node config should update");

        let node = local
            .get("node")
            .and_then(toml::Value::as_table)
            .expect("node table should exist");

        assert_eq!(
            node.get("name").and_then(toml::Value::as_str),
            Some("Amsterdam 01")
        );
        assert_eq!(
            node.get("fqdn").and_then(toml::Value::as_str),
            Some("ams-01.example.com")
        );
        assert_eq!(
            node.get("daemon_port").and_then(toml::Value::as_integer),
            Some(2800)
        );
        assert_eq!(
            node.get("sftp_port").and_then(toml::Value::as_integer),
            Some(2022)
        );
        assert_eq!(
            node.get("use_ssl").and_then(toml::Value::as_bool),
            Some(true)
        );
        assert_eq!(
            node.get("location_name").and_then(toml::Value::as_str),
            Some("Amsterdam")
        );
        assert_eq!(
            node.get("location_country").and_then(toml::Value::as_str),
            Some("Netherlands")
        );
        assert_eq!(
            node.get("updated_at").and_then(toml::Value::as_str),
            Some("2026-04-05T20:00:00+00:00")
        );
    }

    #[test]
    fn node_tls_path_persistence_stores_local_tls_settings() {
        let mut local = toml::Table::new();

        upsert_node_tls_paths(
            &mut local,
            "/etc/letsencrypt/live/node/fullchain.pem",
            "/etc/letsencrypt/live/node/privkey.pem",
        )
        .expect("tls paths should update");

        let node = local
            .get("node")
            .and_then(toml::Value::as_table)
            .expect("node table should exist");

        assert_eq!(
            node.get("tls_cert_path").and_then(toml::Value::as_str),
            Some("/etc/letsencrypt/live/node/fullchain.pem")
        );
        assert_eq!(
            node.get("tls_key_path").and_then(toml::Value::as_str),
            Some("/etc/letsencrypt/live/node/privkey.pem")
        );
    }
}
