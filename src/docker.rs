//! Helpers around the `docker` command line client.

use std::collections::HashSet;
use std::io;
use std::process::Output;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::process::Command;

/// Upper bound for a short-lived docker command. Without it a hung docker
/// daemon would block the calling task (and whatever lock it holds) forever.
pub const DOCKER_COMMAND_TIMEOUT: Duration = Duration::from_secs(90);

/// Name prefix shared by every runtime container managed by the daemon.
pub const RUNTIME_CONTAINER_PREFIX: &str = "skyport-server-";

/// Login for one private registry (`[docker.registries."ghcr.io"]`).
#[derive(Clone, Default, serde::Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RegistryCredentials {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for RegistryCredentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RegistryCredentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Key Docker files Docker Hub credentials under.
const DOCKER_HUB_AUTH_KEY: &str = "https://index.docker.io/v1/";

/// The registry host of `image`: its first path component when that looks
/// like a host (has a `.` or `:`, or is `localhost`), else Docker Hub.
pub fn image_registry(image: &str) -> &str {
    match image.split_once('/') {
        Some((first, _)) if first.contains(['.', ':']) || first == "localhost" => first,
        _ => "docker.io",
    }
}

fn is_docker_hub(registry: &str) -> bool {
    matches!(
        registry
            .trim_end_matches('/')
            .trim_start_matches("https://"),
        "docker.io" | "index.docker.io" | "registry-1.docker.io" | "index.docker.io/v1"
    )
}

/// A private Docker client config holding one registry login. The command it
/// was applied to reads it through `DOCKER_CONFIG`; it is deleted on drop.
#[derive(Debug)]
pub struct RegistryAuth(#[allow(dead_code)] tempfile::TempDir);

/// Points `command` at a throwaway client config with the login for
/// `image`'s registry, when `registries` has one. Credentials therefore never
/// land in the node's own `~/.docker/config.json`, and nothing changes for
/// images from other registries. Keep the guard until the command finishes.
pub fn apply_registry_auth(
    command: &mut Command,
    registries: &std::collections::BTreeMap<String, RegistryCredentials>,
    image: &str,
) -> Result<Option<RegistryAuth>> {
    use base64::Engine;

    let registry = image_registry(image);
    let hub = is_docker_hub(registry);
    let Some(credentials) = registries.iter().find_map(|(name, credentials)| {
        let name = name.trim().trim_end_matches('/');
        (name == registry || (hub && is_docker_hub(name))).then_some(credentials)
    }) else {
        return Ok(None);
    };

    let key = if hub { DOCKER_HUB_AUTH_KEY } else { registry };
    let auth = base64::engine::general_purpose::STANDARD
        .encode(format!("{}:{}", credentials.username, credentials.password));
    let directory = tempfile::Builder::new()
        .prefix("skyportd-registry-")
        .tempdir()
        .context("failed to create a registry login directory")?;
    let config = serde_json::json!({ "auths": { key: { "auth": auth } } });
    write_private(
        &directory.path().join("config.json"),
        config.to_string().as_bytes(),
    )
    .context("failed to write the registry login")?;
    command.env("DOCKER_CONFIG", directory.path());

    Ok(Some(RegistryAuth(directory)))
}

fn write_private(path: &std::path::Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(contents)
}

pub fn docker_command() -> Command {
    #[cfg(not(test))]
    let program = std::ffi::OsString::from("docker");
    // Unit tests run a fake docker CLI (see `test_support::fake_docker`).
    #[cfg(test)]
    let program = crate::test_support::docker_program();

    let mut command = Command::new(program);
    command.kill_on_drop(true);
    command
}

/// Runs a docker command to completion with a timeout. The child process is
/// killed when the timeout elapses because commands are `kill_on_drop`.
pub trait DockerOutput {
    fn docker_output(&mut self) -> impl Future<Output = io::Result<Output>> + Send;
}

impl DockerOutput for Command {
    async fn docker_output(&mut self) -> io::Result<Output> {
        match tokio::time::timeout(DOCKER_COMMAND_TIMEOUT, self.output()).await {
            Ok(result) => result,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "docker command timed out after {}s",
                    DOCKER_COMMAND_TIMEOUT.as_secs()
                ),
            )),
        }
    }
}

/// Names of every running runtime container, fetched with a single process
/// instead of one `docker inspect` per server.
pub async fn running_runtime_containers() -> Result<HashSet<String>> {
    let output = docker_command()
        .args([
            "ps",
            "--filter",
            &format!("name=^{RUNTIME_CONTAINER_PREFIX}"),
            "--format",
            "{{.Names}}",
        ])
        .docker_output()
        .await
        .context("failed to list running containers")?;

    if !output.status.success() {
        anyhow::bail!(
            "docker ps failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::fake_docker;

    #[tokio::test(start_paused = true)]
    async fn hung_docker_commands_time_out() {
        let docker = fake_docker(700_001);
        docker.on("inspect", "exec sleep 600");

        let started = tokio::time::Instant::now();
        let error = docker_command()
            .args(["inspect", "skyport-server-700001"])
            .docker_output()
            .await
            .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "docker command timed out after 90s");
        assert!(started.elapsed() >= DOCKER_COMMAND_TIMEOUT);
    }

    #[tokio::test]
    async fn docker_commands_report_their_output() {
        let docker = fake_docker(700_002);
        docker.on("inspect", "echo out; echo err >&2; exit 4");

        let output = docker_command()
            .args(["inspect", "skyport-server-700002"])
            .docker_output()
            .await
            .unwrap();

        assert_eq!(output.status.code(), Some(4));
        assert_eq!(output.stdout, b"out\n");
        assert_eq!(output.stderr, b"err\n");
        assert_eq!(docker.calls(), vec!["inspect skyport-server-700002"]);
    }

    #[test]
    fn images_are_matched_to_their_registry() {
        assert_eq!(image_registry("ghcr.io/skyport/java:21"), "ghcr.io");
        assert_eq!(
            image_registry("registry.local:5000/app"),
            "registry.local:5000"
        );
        assert_eq!(image_registry("localhost/app"), "localhost");
        assert_eq!(image_registry("eclipse-temurin:21"), "docker.io");
        assert_eq!(image_registry("library/ubuntu"), "docker.io");
    }

    #[test]
    fn registry_logins_go_to_a_private_config_for_matching_images_only() {
        use base64::Engine;
        let registries = std::collections::BTreeMap::from([
            (
                "ghcr.io".to_string(),
                RegistryCredentials {
                    username: "bot".into(),
                    password: "s3cret".into(),
                },
            ),
            (
                "docker.io".to_string(),
                RegistryCredentials {
                    username: "hub".into(),
                    password: "pw".into(),
                },
            ),
        ]);

        let mut command = Command::new("docker");
        assert!(
            apply_registry_auth(&mut command, &registries, "quay.io/x/y")
                .unwrap()
                .is_none()
        );
        assert!(command.as_std().get_envs().next().is_none());

        let guard = apply_registry_auth(&mut command, &registries, "ghcr.io/skyport/java:21")
            .unwrap()
            .unwrap();
        let directory = command
            .as_std()
            .get_envs()
            .find(|(key, _)| *key == "DOCKER_CONFIG")
            .and_then(|(_, value)| value)
            .map(std::path::PathBuf::from)
            .unwrap();
        let file = directory.join("config.json");
        let config: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let expected = base64::engine::general_purpose::STANDARD.encode("bot:s3cret");
        assert_eq!(config["auths"]["ghcr.io"]["auth"], expected.as_str());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(!format!("{:?}", registries["ghcr.io"]).contains("s3cret"));
        drop(guard);
        assert!(!directory.exists());

        let mut hub = Command::new("docker");
        let _guard = apply_registry_auth(&mut hub, &registries, "eclipse-temurin:21")
            .unwrap()
            .unwrap();
        let directory = hub
            .as_std()
            .get_envs()
            .find_map(|(_, value)| value)
            .unwrap();
        let config =
            std::fs::read_to_string(std::path::Path::new(directory).join("config.json")).unwrap();
        assert!(config.contains(DOCKER_HUB_AUTH_KEY));
    }
}
