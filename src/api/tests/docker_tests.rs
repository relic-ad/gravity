//! Tests that need a real Docker daemon (and, for `depot_*`, the depot
//! images). They are `#[ignore]`d and run with `cargo test -- --ignored`;
//! this file is excluded from the coverage report because it cannot run
//! without Docker.

use super::*;

/// Needs a running docker daemon: `cargo test -- --ignored`.
#[tokio::test]
#[ignore = "requires docker"]
async fn stats_use_one_persistent_docker_process_per_server() {
    crate::test_support::use_real_docker();
    let mut server = sample_managed_server();
    server.id = 987_010;
    server.status = "running".to_string();
    let name = runtime_container_name(server.id);

    let _ = docker_command().args(["rm", "-f", &name]).output().await;
    let started = docker_command()
        .args(["run", "-d", "--name", &name, "alpine:3.20", "sleep", "300"])
        .output()
        .await
        .unwrap();
    assert!(started.status.success());

    // Twenty clients ask at once and several times in a row.
    for _ in 0..3 {
        let results =
            futures_util::future::join_all((0..20).map(|_| current_resource_snapshot(&server)))
                .await;

        for result in &results {
            let payload = result.as_ref().unwrap();
            assert_eq!(payload["running"], true);
            assert_eq!(payload["server"], 987_010);
            assert!(payload["stats"]["MemUsage"].is_string());
        }

        tokio::time::sleep(Duration::from_millis(1200)).await;
    }

    // Exactly one `docker stats` process serves all of them.
    let processes = tokio::process::Command::new("ps")
        .args(["-axo", "command"])
        .output()
        .await
        .unwrap();
    let count = String::from_utf8_lossy(&processes.stdout)
        .lines()
        .filter(|line| line.contains("docker stats") && line.contains(&name))
        .count();
    assert_eq!(
        count, 1,
        "expected a single persistent docker stats process"
    );

    // Reading is instant once the collector is warm.
    let begin = Instant::now();
    current_resource_snapshot(&server).await.unwrap();
    assert!(begin.elapsed() < Duration::from_millis(100));

    // A stopped container reports not running.
    let _ = docker_command().args(["rm", "-f", &name]).output().await;
    let mut stopped = false;
    for _ in 0..40 {
        let payload = current_resource_snapshot(&server).await.unwrap();

        if payload["running"] == false {
            stopped = true;
            break;
        }

        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(stopped, "a removed container still reports running");

    forget_resource_snapshot(server.id);
}

// ---------------------------------------------------------------------
// Integration with the depot images (needs docker and the images built
// with `depot/tests/run.sh --keep <id>`; run with `--ignored`).
// ---------------------------------------------------------------------

const SH_PROGRAM: &str = r#"echo "ready-marker port=$1 mem=$SERVER_MEMORY ip=$INTERNAL_IP user=$(id -un) cwd=$(pwd)"
while read l; do
  echo "got:$l"
  if [ "$l" = "stop" ]; then exit 0; fi
done
"#;

const NODE_PROGRAM: &str = r#"console.log(`ready-marker port=${process.argv[2]} mem=${process.env.SERVER_MEMORY} ip=${process.env.INTERNAL_IP} user=${require('os').userInfo().username} cwd=${process.cwd()}`);
require('readline').createInterface({ input: process.stdin }).on('line', (l) => {
  console.log('got:' + l);
  if (l === 'stop') process.exit(0);
});
"#;

const PYTHON_PROGRAM: &str = r#"import getpass, os, sys
print(f"ready-marker port={sys.argv[1]} mem={os.environ.get('SERVER_MEMORY')} ip={os.environ.get('INTERNAL_IP')} user={getpass.getuser()} cwd={os.getcwd()}", flush=True)
for line in sys.stdin:
line = line.rstrip("\n")
print("got:" + line, flush=True)
if line == "stop":
    sys.exit(0)
"#;

const GO_PROGRAM: &str = r#"package main

import (
	"bufio"
	"fmt"
	"os"
)

func main() {
	cwd, _ := os.Getwd()
	fmt.Printf("ready-marker port=%s mem=%s ip=%s user=%s cwd=%s\n", os.Args[1], os.Getenv("SERVER_MEMORY"), os.Getenv("INTERNAL_IP"), os.Getenv("USER"), cwd)
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := scanner.Text()
		fmt.Println("got:" + line)
		if line == "stop" {
			os.Exit(0)
		}
	}
}
"#;

const JAVA_PROGRAM: &str = r#"import java.util.Scanner;

public class Run {
public static void main(String[] args) {
    System.out.println("ready-marker port=" + args[0] + " mem=" + System.getenv("SERVER_MEMORY") + " ip=" + System.getenv("INTERNAL_IP") + " user=" + System.getProperty("user.name") + " cwd=" + System.getProperty("user.dir"));
    Scanner scanner = new Scanner(System.in);
    while (scanner.hasNextLine()) {
        String line = scanner.nextLine();
        System.out.println("got:" + line);
        if (line.equals("stop")) System.exit(0);
    }
}
}
"#;

fn depot_image_tag(id: &str) -> String {
    let info = std::process::Command::new("docker")
        .args(["info", "--format", "{{.Architecture}}"])
        .output()
        .expect("docker must be installed");
    let architecture = String::from_utf8_lossy(&info.stdout);
    let suffix = if architecture.contains("aarch64") || architecture.contains("arm64") {
        "linux-arm64"
    } else {
        "linux-amd64"
    };

    format!("depot-test/{id}:{suffix}")
}

async fn wait_until<F: Fn() -> bool>(timeout: Duration, condition: F) -> bool {
    let deadline = Instant::now() + timeout;

    while Instant::now() < deadline {
        if condition() {
            return true;
        }

        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    condition()
}

async fn docker_text(args: &[&str]) -> String {
    let output = docker_command().args(args).output().await.unwrap();

    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn console_text(registry: &ServerRegistry, server_id: u64) -> String {
    registry
        .recent_console_messages(server_id, 1000)
        .unwrap()
        .iter()
        .map(|message| message.message.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Runs one depot image through the real daemon: install-less boot from
/// `pending`, startup detection, variable substitution, console input,
/// daemon restart adoption, power restart and graceful stop.
async fn depot_image_scenario(
    image_id: &str,
    index: u64,
    program_file: &str,
    program: &str,
    startup: &str,
    compile_with: Option<&str>,
) {
    use crate::server_lifecycle::ServerLifecycleService;

    let server_id = 987_100 + index;
    let port = 46_100 + index;
    let name = runtime_container_name(server_id);
    let image = depot_image_tag(image_id);

    assert!(
        docker_command()
            .args(["image", "inspect", &image])
            .output()
            .await
            .unwrap()
            .status
            .success(),
        "build the image first: depot/tests/run.sh --keep {image_id} ({image} is missing)"
    );

    let _ = docker_command().args(["rm", "-f", &name]).output().await;
    let volume = managed_server_volume_path(server_id).unwrap();
    let _ = std::fs::remove_dir_all(&volume);
    std::fs::create_dir_all(&volume).unwrap();
    std::fs::write(volume.join(program_file), program).unwrap();
    // The container user is not the host user: make the volume writable.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(&volume, std::fs::Permissions::from_mode(0o777)).unwrap();
        std::fs::set_permissions(
            volume.join(program_file),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
    }

    // A runtime-only image (JRE) cannot compile: build with a JDK image.
    if let Some(compiler_image) = compile_with {
        let compiled = docker_command()
            .args(["run", "--rm", "-v"])
            .arg(format!("{}:/home/container", volume.display()))
            .args(["-w", "/home/container", "--entrypoint", "javac"])
            .arg(depot_image_tag(compiler_image))
            .arg(program_file)
            .output()
            .await
            .unwrap();
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
    }

    let directory = tempdir().unwrap();
    let registry = ServerRegistry::new(directory.path().join("registry.db"));
    registry.initialize().unwrap();

    let mut server = sample_managed_server();
    server.id = server_id;
    server.node_id = 5;
    server.status = "pending".to_string();
    server.allocation.bind_ip = "127.0.0.1".to_string();
    server.allocation.port = port;
    server.limits.memory_mib = 512;
    server.limits.disk_mib = 2048;
    server.cargo.install_script = None;
    server.cargo.install_container = None;
    server.cargo.startup_command = startup.to_string();
    server.cargo.config_startup = "ready-marker".to_string();
    server.cargo.config_stop = "stop".to_string();
    server.cargo.docker_images =
        std::collections::BTreeMap::from([("test".to_string(), image.clone())]);
    registry.upsert_server(&server).unwrap();

    let config = {
        let mut config = ws_test_config(5);
        config.panel.node_id = Some(5);
        config
    };
    let (_config_tx, config_rx) = watch::channel(config);

    // 1. Boot from pending.
    let cancellation = CancellationToken::new();
    let service =
        ServerLifecycleService::new(config_rx.clone(), registry.clone(), cancellation.clone());
    let handle = tokio::spawn(service.run());

    let running = wait_until(Duration::from_secs(240), || {
        registry.get_server_status(server_id).unwrap().as_deref() == Some("running")
    })
    .await;
    assert!(
        running,
        "{image_id}: never became running\n{}",
        console_text(&registry, server_id)
    );

    let console = console_text(&registry, server_id);
    assert!(
        console.contains(&format!("ready-marker port={port} mem=512 ip=")),
        "{image_id}: {{{{VAR}}}} substitution or env is wrong\n{console}"
    );
    assert!(
        console.contains("user=container"),
        "{image_id}: not running as the container user\n{console}"
    );
    assert!(
        console.contains("cwd=/home/container"),
        "{image_id}: wrong working directory\n{console}"
    );
    let ip = console
        .split("ip=")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_default();
    assert!(
        !ip.is_empty() && ip != "user=container",
        "{image_id}: INTERNAL_IP is empty\n{console}"
    );

    // 2. Console input reaches the program.
    let server = registry.get_server(server_id).unwrap().unwrap();
    send_command_to_server(&registry, &server, "ping")
        .await
        .unwrap();
    assert!(
        wait_until(Duration::from_secs(10), || console_text(
            &registry, server_id
        )
        .contains("got:ping"))
        .await,
        "{image_id}: console command was not delivered\n{}",
        console_text(&registry, server_id)
    );

    // 3. Daemon restart: the container is adopted, not recreated.
    let container_id = docker_text(&["inspect", "-f", "{{.Id}}", &name]).await;
    cancellation.cancel();
    let _ = handle.await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    let cancellation = CancellationToken::new();
    let service =
        ServerLifecycleService::new(config_rx.clone(), registry.clone(), cancellation.clone());
    let handle = tokio::spawn(service.run());
    tokio::time::sleep(Duration::from_secs(8)).await;

    assert_eq!(
        docker_text(&["inspect", "-f", "{{.Id}} {{.State.Running}}", &name]).await,
        format!("{container_id} true"),
        "{image_id}: container was recreated by a daemon restart"
    );
    send_command_to_server(&registry, &server, "after-restart")
        .await
        .unwrap();
    assert!(
        wait_until(Duration::from_secs(10), || console_text(
            &registry, server_id
        )
        .contains("got:after-restart"))
        .await,
        "{image_id}: console is dead after a daemon restart"
    );

    // 4. Power restart through the websocket code path.
    let server = registry.get_server(server_id).unwrap().unwrap();
    apply_power_signal(&registry, &server, PowerSignal::Restart)
        .await
        .unwrap();
    let restarted = wait_until(Duration::from_secs(240), || {
        registry.get_server_status(server_id).unwrap().as_deref() == Some("running")
            && console_text(&registry, server_id)
                .matches("ready-marker")
                .count()
                >= 2
    })
    .await;
    assert!(
        restarted,
        "{image_id}: restart did not come back\n{}",
        console_text(&registry, server_id)
    );

    // 5. Graceful stop: the "stop" command ends the program.
    let server = registry.get_server(server_id).unwrap().unwrap();
    apply_power_signal(&registry, &server, PowerSignal::Stop)
        .await
        .unwrap();
    let stopped = wait_until(Duration::from_secs(60), || {
        registry.get_server_status(server_id).unwrap().as_deref() == Some("offline")
    })
    .await;
    assert!(
        stopped,
        "{image_id}: stop did not complete\n{}",
        console_text(&registry, server_id)
    );
    assert!(
        console_text(&registry, server_id).contains("got:stop"),
        "{image_id}: graceful stop command was not delivered"
    );
    assert!(
        docker_text(&["ps", "-aq", "--filter", &format!("name=^{name}$")])
            .await
            .is_empty(),
        "{image_id}: container still exists after stop"
    );

    cancellation.cancel();
    let _ = handle.await;
    let _ = docker_command().args(["rm", "-f", &name]).output().await;
    let _ = std::fs::remove_dir_all(&volume);
}

/// The real thing: the Paper catalog entry (install script run in the depot
/// installer image, then the server booted on the depot Java image) driven
/// by the daemon, with console input and a graceful stop.
/// Needs internet access, `installer-debian` and `java-25-jre` built with
/// `depot/tests/run.sh --keep`.
#[tokio::test]
#[ignore = "requires docker, internet and depot images"]
async fn depot_minecraft_paper_installs_boots_and_stops_under_skyportd() {
    crate::test_support::use_real_docker();
    use crate::server_lifecycle::ServerLifecycleService;
    use crate::server_registry::ManagedServerVariable;

    let server_id = 987_200;
    let name = runtime_container_name(server_id);
    let install_image = "depot-test/installer-debian:linux-amd64".to_string();
    let runtime_image = depot_image_tag("java-25-jre");

    for image in [&install_image, &runtime_image] {
        assert!(
            docker_command()
                .args(["image", "inspect", image])
                .output()
                .await
                .unwrap()
                .status
                .success(),
            "{image} is missing: build it with depot/tests/run.sh --keep"
        );
    }

    let install_script = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../depot/tests/e2e/minecraft-paper.install.sh"),
    )
    .expect("the depot e2e install script");

    let _ = docker_command().args(["rm", "-f", &name]).output().await;
    let volume = managed_server_volume_path(server_id).unwrap();
    let _ = std::fs::remove_dir_all(&volume);

    let directory = tempdir().unwrap();
    let registry = ServerRegistry::new(directory.path().join("registry.db"));
    registry.initialize().unwrap();

    let variable = |env: &str, default: &str| ManagedServerVariable {
        name: env.to_string(),
        description: String::new(),
        env_variable: env.to_string(),
        default_value: default.to_string(),
        user_viewable: true,
        user_editable: true,
        rules: "required".to_string(),
        field_type: "text".to_string(),
    };

    let mut server = sample_managed_server();
    server.id = server_id;
    server.node_id = 5;
    server.status = "pending".to_string();
    server.allocation.bind_ip = "127.0.0.1".to_string();
    server.allocation.port = 46_200;
    server.limits.memory_mib = 1536;
    server.limits.disk_mib = 4096;
    server.cargo.startup_command = "java -Xms128M -Xmx{{SERVER_MEMORY}}M -Dterminal.jline=false -Dterminal.ansi=true -jar {{SERVER_JARFILE}}".to_string();
    server.cargo.config_startup = r#"{"done":")! For help, type"}"#.to_string();
    server.cargo.config_stop = "stop".to_string();
    server.cargo.install_container = Some(install_image);
    server.cargo.install_entrypoint = Some("bash".to_string());
    server.cargo.install_script = Some(install_script);
    server.cargo.docker_images =
        std::collections::BTreeMap::from([("Java 25".to_string(), runtime_image)]);
    server.cargo.variables = vec![
        variable("SERVER_JARFILE", "server.jar"),
        variable("MINECRAFT_VERSION", "latest"),
        variable("BUILD_NUMBER", "latest"),
    ];
    registry.upsert_server(&server).unwrap();

    let config = {
        let mut config = ws_test_config(5);
        config.panel.node_id = Some(5);
        config
    };
    let (_config_tx, config_rx) = watch::channel(config);
    let cancellation = CancellationToken::new();
    let service = ServerLifecycleService::new(config_rx, registry.clone(), cancellation.clone());
    let handle = tokio::spawn(service.run());

    let running = wait_until(Duration::from_secs(900), || {
        matches!(
            registry.get_server_status(server_id).unwrap().as_deref(),
            Some("running") | Some("install_failed")
        )
    })
    .await;
    let status = registry.get_server_status(server_id).unwrap();
    let console = console_text(&registry, server_id);
    assert!(
        running && status.as_deref() == Some("running"),
        "paper did not reach running (status {status:?})\n{}",
        &console[console.len().saturating_sub(4000)..]
    );
    assert!(console.contains("Installation completed successfully."));
    assert!(console.contains("Startup matcher detected"));
    assert!(volume.join("server.jar").exists());

    // Console command round trip against the real server.
    let server = registry.get_server(server_id).unwrap().unwrap();
    send_command_to_server(&registry, &server, "list")
        .await
        .unwrap();
    assert!(
        wait_until(Duration::from_secs(30), || {
            console_text(&registry, server_id).contains("players online")
                || console_text(&registry, server_id).contains("of a max")
        })
        .await,
        "the Paper server did not answer `list`\n{}",
        console_text(&registry, server_id)
    );

    // Graceful stop through the configured stop command.
    apply_power_signal(&registry, &server, PowerSignal::Stop)
        .await
        .unwrap();
    assert!(
        wait_until(Duration::from_secs(120), || {
            registry.get_server_status(server_id).unwrap().as_deref() == Some("offline")
        })
        .await,
        "the Paper server did not stop\n{}",
        console_text(&registry, server_id)
    );

    cancellation.cancel();
    let _ = handle.await;
    let _ = docker_command().args(["rm", "-f", &name]).output().await;
    let _ = std::fs::remove_dir_all(&volume);
}

#[tokio::test]
#[ignore = "requires docker and depot images"]
async fn depot_os_alpine_runs_under_skyportd() {
    crate::test_support::use_real_docker();
    depot_image_scenario(
        "os-alpine",
        0,
        "run.sh",
        SH_PROGRAM,
        "sh run.sh {{SERVER_PORT}}",
        None,
    )
    .await;
}

#[tokio::test]
#[ignore = "requires docker and depot images"]
async fn depot_os_debian_runs_under_skyportd() {
    crate::test_support::use_real_docker();
    depot_image_scenario(
        "os-debian",
        1,
        "run.sh",
        SH_PROGRAM,
        "bash run.sh {{SERVER_PORT}}",
        None,
    )
    .await;
}

#[tokio::test]
#[ignore = "requires docker and depot images"]
async fn depot_nodejs_runs_under_skyportd() {
    crate::test_support::use_real_docker();
    depot_image_scenario(
        "nodejs-22",
        2,
        "run.js",
        NODE_PROGRAM,
        "node run.js {{SERVER_PORT}}",
        None,
    )
    .await;
}

#[tokio::test]
#[ignore = "requires docker and depot images"]
async fn depot_python_runs_under_skyportd() {
    crate::test_support::use_real_docker();
    depot_image_scenario(
        "python-3.12",
        3,
        "run.py",
        PYTHON_PROGRAM,
        "python run.py {{SERVER_PORT}}",
        None,
    )
    .await;
}

#[tokio::test]
#[ignore = "requires docker and depot images"]
async fn depot_go_runs_under_skyportd() {
    crate::test_support::use_real_docker();
    depot_image_scenario(
        "go-1.24",
        4,
        "run.go",
        GO_PROGRAM,
        "go run run.go {{SERVER_PORT}}",
        None,
    )
    .await;
}

#[tokio::test]
#[ignore = "requires docker and depot images"]
async fn depot_java_runs_under_skyportd() {
    crate::test_support::use_real_docker();
    depot_image_scenario(
        "java-21-jre",
        5,
        "Run.java",
        JAVA_PROGRAM,
        "java -Xmx{{SERVER_MEMORY}}M -cp . Run {{SERVER_PORT}}",
        Some("java-21"),
    )
    .await;
}
