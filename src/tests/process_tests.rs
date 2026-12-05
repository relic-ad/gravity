//! The daemon as a process: the test binary re-runs itself as a child that
//! starts the daemon (`run`), which is then stopped with a signal. Signal
//! handlers are installed only in the child, so the test runner itself keeps
//! its default SIGINT/SIGTERM behaviour.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::*;
use crate::test_support::DAEMON_UUID;

const CHILD: &str = "SKYPORT_TEST_DAEMON_CHILD";
const CHILD_ARGS: &str = "SKYPORT_TEST_DAEMON_ARGS";

/// Runs the daemon when started by [`Daemon::spawn`]; does nothing in a
/// normal test run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "started as a child process by the process tests"]
async fn daemon_child() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let args = std::env::var(CHILD_ARGS)
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_string)
        .collect::<Vec<_>>();

    if let Err(error) = run(args).await {
        println!("daemon failed: {error:#}");
        std::process::exit(3);
    }
}

struct Daemon {
    child: Child,
    lines: mpsc::Receiver<String>,
    output: Vec<String>,
}

impl Daemon {
    fn spawn(args: &str) -> Daemon {
        let unreachable_panel = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", listener.local_addr().unwrap())
        };
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "tests::process_tests::daemon_child",
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .env(CHILD_ARGS, args)
            .env_remove("RUST_LOG")
            .env("SKYPORT_DAEMON__PANEL__URL", unreachable_panel)
            .env("SKYPORT_DAEMON__PANEL__DAEMON_SECRET", "secret")
            .env("SKYPORT_DAEMON__PANEL__NODE_ID", "1")
            .env("SKYPORT_DAEMON__DAEMON__UUID", DAEMON_UUID)
            .env("SKYPORT_DAEMON__DAEMON__SHUTDOWN_TIMEOUT", "5s")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();

        let stdout = child.stdout.take().unwrap();
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });

        Daemon {
            child,
            lines,
            output: Vec::new(),
        }
    }

    /// Waits until the daemon printed a line containing `needle`.
    fn wait_for_line(&mut self, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            match self.lines.recv_timeout(Duration::from_millis(100)) {
                Ok(line) => {
                    let found = line.contains(needle);
                    self.output.push(line);
                    if found {
                        return;
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        panic!(
            "the daemon never printed {needle:?}; output: {:#?}",
            self.output
        );
    }

    fn signal(&self, signal: libc::c_int) {
        let pid = libc::pid_t::try_from(self.child.id()).unwrap();
        assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
    }

    /// Waits for the process to exit and returns its status and output.
    fn finish(mut self) -> (std::process::ExitStatus, String) {
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                panic!("the daemon did not exit; output: {:#?}", self.output);
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        while let Ok(line) = self.lines.recv_timeout(Duration::from_secs(2)) {
            self.output.push(line);
        }
        (status, self.output.join("\n"))
    }
}

fn stops_on(signal: libc::c_int) {
    let mut daemon = Daemon::spawn("");
    daemon.wait_for_line("server registry initialized");
    // Give the daemon a moment to install its signal handlers.
    std::thread::sleep(Duration::from_millis(500));
    daemon.signal(signal);

    let (status, output) = daemon.finish();

    assert!(status.success(), "{status:?}\n{output}");
    assert!(output.contains("Copyright © 2026 Skyport"), "{output}");
    assert!(output.contains("daemon starting"), "{output}");
    assert!(output.contains("shutdown signal received"), "{output}");
    assert!(output.contains("daemon shutdown completed"), "{output}");
}

#[test]
fn the_daemon_stops_on_sigterm() {
    stops_on(libc::SIGTERM);
}

#[test]
fn the_daemon_stops_on_sigint() {
    stops_on(libc::SIGINT);
}

#[test]
fn reconfiguring_needs_a_terminal() {
    let daemon = Daemon::spawn("--configure --debug");

    let (status, output) = daemon.finish();

    assert_eq!(status.code(), Some(3), "{output}");
    assert!(
        output.contains("daemon failed: daemon requires interactive setup"),
        "{output}"
    );
}

#[tokio::test]
async fn help_and_unknown_arguments_return_before_starting() {
    run(["--help".to_string()]).await.unwrap();
    run(["-h".to_string(), "--bogus".to_string()])
        .await
        .unwrap_err();
    let error = run(["--bogus".to_string()]).await.unwrap_err();
    assert_eq!(error.to_string(), "unknown argument: --bogus");
}

#[test]
fn short_flags_are_accepted() {
    let options = CliOptions::parse(["-d".to_string(), "-h".to_string()]).unwrap();
    assert!(options.debug && options.help && !options.configure);
    assert_eq!(CliOptions::default().log_level_override(), None);
}
