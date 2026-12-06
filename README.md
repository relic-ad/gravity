# Gravity

Gravity is the node daemon of [Relic Cloud](https://cloud.relic.ad), maintained by
[Relic](https://relic.ad). It runs on every machine that hosts game or application servers, and it
is the only component that talks to Docker. The panel decides *what* should run; the daemon makes
it happen and reports back.

Gravity is a fork of [skyportsh/skyportd](https://github.com/skyportsh/skyportd) (MIT). Credit for
the original daemon goes to the Skyport authors.

It is a single static-friendly Rust binary built on [tokio](https://tokio.rs) and
[axum](https://github.com/tokio-rs/axum).

## What it does

- **Enrolls** a node with the panel and keeps a heartbeat going.
- **Installs servers**: runs the catalog install script inside an installer container, with the
  server volume mounted at `/mnt/server`.
- **Runs servers**: one Docker container per server, with memory and CPU limits, a port
  allocation, a volume mounted at `/home/container`, and the Pterodactyl-style environment
  (`STARTUP`, `SERVER_MEMORY`, `SERVER_PORT`, ...). It is designed to run the images from the
  upstream [depot](https://github.com/skyportsh/depot).
- **Controls power**: start, stop (graceful, using the cargo's stop command), restart, kill and
  reinstall.
- **Streams the console** and live resource stats to the browser over a WebSocket, and accepts
  console commands.
- **Manages files** through an HTTP API (list, read, write, upload, copy, move, archive,
  extract) and through an embedded **SFTP** server. Paths are confined to the server volume.
- **Backups**: creates, restores and serves `tar.gz` backups, with disk quota checks.
- **Workflows**: runs per-server automation defined in the panel.
- **Interconnects**: attaches servers to private Docker networks.

## Architecture

```
                    ┌─────────────────────────────── gravity ──────────────────────────────┐
  Panel  ──HTTPS──► │  api (axum)            ┐                                              │
  Browser ──WSS───► │   REST + WebSocket     │      ┌───────────────────────┐               │
  SFTP client ────► │  sftp (russh)          ├────► │   ServerRegistry      │               │
                    │  heartbeat             │      │  SQLite: server state │               │
                    │  workflow engine       │      │  memory: console,     │               │
                    │  server lifecycle  ◄───┘      │          status feed  │               │
                    │       │                       └───────────────────────┘               │
                    └───────┼───────────────────────────────────────────────────────────────┘
                            ▼
                      docker CLI  ──►  one container per server (+ install containers)
```

The daemon is a set of cooperating tokio services started from `app.rs`, all stopped together
through a cancellation token:

| Service | Responsibility |
| --- | --- |
| `api` | HTTP/HTTPS API for the panel and the browser WebSocket. TLS uses rustls. |
| `sftp` | SFTP access to server volumes. |
| `heartbeat` | Talks to the panel and reconciles the local server list with it. |
| `server_lifecycle` | The reconciliation loop that drives containers toward the desired state. |
| `workflow` | Executes server workflows. |

### The registry

`ServerRegistry` (`server_registry.rs`) is shared by every service:

- **SQLite (WAL)** stores the server records and their runtime state (status, container id,
  last error). Every connection waits for competing writers (`busy_timeout`) and uses
  `synchronous=NORMAL`.
- **In memory** it keeps each server's console (see below) and a status feed. Nothing that is
  written per log line touches the database.

### The lifecycle loop

Every 3 seconds `server_lifecycle` compares the panel's desired state with Docker:

1. It lists the server statuses of the node and runs **one** `docker ps` for the whole node,
   instead of one `docker inspect` per server. If Docker does not answer, the tick is skipped:
   an unreachable daemon is never interpreted as "the servers are down".
2. A healthy running server that is already being followed needs nothing.
3. Anything else is reconciled in its own task: install (`pending`), boot, resume startup
   monitoring, or recover a crashed container.
4. Preparing a server (permissions, quota scan, image pull, container creation) is limited to a
   few servers at a time, so a node reboot cannot saturate the disk and the network.

**Restarting the daemon does not restart your servers.** On start, the daemon *adopts*
containers that are already running: it re-attaches a log follower and leaves the container
alone. Console input keeps working because commands are written with `docker exec` into the
container's own stdin, which does not depend on the daemon process.

### The console and the WebSocket

- Console output lives in a **bounded in-memory ring buffer per server**: at most 1000 lines and
  2 MiB, with lines capped at 8 KiB. Docker already keeps the full history; the daemon only
  needs the recent part, and it reloads the last 200 lines when it adopts a container.
- Ingestion is **rate limited** (5000 lines/s sustained, 10000 burst). A server that floods its
  console cannot burn the daemon's CPU, and readers get a single notice saying how many lines
  were dropped.
- Live lines are **pushed** to WebSocket clients through a broadcast channel. A client that
  falls too far behind catches up from the buffer and is told how many lines it skipped, so a
  hole in the console is never silent.
- Status changes are pushed the same way (a `watch` channel per server), so there is no polling.
- On connect a client starts at the live edge and asks for history explicitly (`send logs`).

### Stats

Each server being watched gets **one persistent `docker stats` process**, shared by every
connected client. It stops by itself when nobody has asked for numbers for 20 seconds. Disk
usage is computed once, then served from a cache and refreshed in the background every
3 minutes, so a large volume is never scanned on a request path.

### Docker access

The daemon drives Docker through the `docker` command line client. All short commands have a
timeout and are killed when it elapses, and a Docker problem that looks transient (timeout,
unreachable daemon) never changes a server's state.

### Files and uploads

Uploads are streamed to a hidden temporary file and renamed when complete, so memory stays flat
whatever the size and a failed transfer never leaves a truncated file under its real name.
Downloads (backups, install logs) are streamed too.

## What changed in the scalability pass

This version reworked the parts of the daemon that did not scale:

- Console storage moved from one SQLite row per line (unbounded growth, a synchronous write and
  a new connection per line) to a bounded in-memory buffer.
- WebSocket polling (100 ms console, 500 ms status, a stats process per client) became
  push-based, which also fixed a bug where each new connection replayed the whole history.
- A daemon restart no longer recreates every running container.
- One `docker ps` per tick replaced one `docker inspect` per server.
- Shared stats and disk caches replaced per-client sampling and per-tick directory walks.
- Docker commands have timeouts, and startups are rate limited.
- Uploads and log downloads stream instead of being loaded into memory (an upload used to be
  held twice in RAM).
- A shared HTTP client replaced one client per request.

## Known limits

Be honest about what is and is not proven:

- It has been tested on macOS with Docker Desktop and the depot images (Alpine, Debian, Node,
  Python, Go, Java, and a real Paper server installed and booted end to end). It has **not**
  been load tested on a large Linux node, and Linux file-ownership behaviour has not been
  exercised.
- The daemon still starts one `docker logs -f` and, while watched, one `docker stats` process
  per server. Talking to the Docker API directly (for example with `bollard`) would remove
  those processes and is the next big step for very dense nodes.
- A node is one machine. Running many nodes also depends on the panel.

## Installation & updates

Release binaries (`gravity-linux-x86_64`, `gravity-linux-aarch64`, `gravity-linux-riscv64`) are
published at [relic-ad/gravity/releases](https://github.com/relic-ad/gravity/releases). To update,
replace the binary with a newer release and restart the daemon. You can also build from source
(see below).

This repository intentionally ships no install, update or systemd scripts.

## Building and running

Requirements: Rust (see `rust-toolchain.toml`) and Docker.

```bash
cargo build --release
./target/release/gravity --help
```

```text
Usage: gravity [OPTIONS]

Options:
      --configure  Re-run the configuration prompt
  -d, --debug      Enable verbose debug logging
  -h, --help       Show this help message
```

On first start the daemon asks for the panel URL and a configuration token, enrolls the node,
and stores the result in `config/local.toml`. Defaults live in `config/default.toml`:

```toml
[daemon]
name = "gravity"
tick_interval = "5s"
shutdown_timeout = "30s"
allow_private_webhooks = false

[panel]
url = "http://127.0.0.1:8000"

[logging]
level = "info"      # or "debug"; format is "pretty" or "json"

[runtime]
worker_threads = 0  # 0 = number of CPUs

[docker]
container_log_driver = "json-file"  # "" keeps Docker's default driver and options
container_log_max_size = "10m"      # per log file (json-file and local drivers)
container_log_max_file = 3          # rotated files kept per container
allow_privileged_installs = false   # see below
```

`allow_privileged_installs` controls cargos that ask for a privileged install container
(`requires_privileged`). A privileged container with the server volume mounted can take over the
host, so such installs are refused (the server is marked `install_failed` with an explanation)
unless the node operator sets this to `true` and trusts every cargo used on the node.

Runtime containers get bounded, rotated logs so a noisy server cannot fill the Docker data
directory. Running servers are also checked against their disk limit every two minutes and are
stopped (their files are kept) when they exceed it.

The node section (API port, SFTP port, TLS certificate and key) is provided by the panel during
enrollment. The SFTP server defaults to port 2022.

Server volumes are stored under `volumes/<server id>` and the registry in `gravity.db`, both
relative to the daemon's root directory.

## Tests

```bash
cargo test                       # unit and integration tests, no Docker needed
cargo test -- --ignored          # tests that use a real Docker daemon
```

The ignored tests cover adoption after a daemon restart, boot and crash recovery, the shared
stats collector, and the depot images (`depot_*`). The depot tests need the images built
locally first:

```bash
cd ../depot
tests/run.sh --keep os-alpine os-debian nodejs-22 python-3.12 go-1.24 java-21 java-21-jre \
    java-25-jre installer-debian
cd ../gravity
cargo test depot_ -- --ignored
```

The Paper test also needs internet access.

`cargo test` never talks to a real Docker daemon, panel or network host. Unit tests use:

- a fake `docker` CLI: a shell script whose behaviour each test sets per server id
  (`test_support::fake_docker`)
- a fake panel on a local port (`test_support::Panel`)
- a private temporary project root instead of the checkout's `config/`, `volumes/` and `backups/`
- a fake `iptables`, so the Linux firewall code also runs on macOS

The Docker tests (`docker_tests.rs`) switch back to the real `docker` binary.

### Coverage and mutation testing

CI fails when line coverage drops below 90%. Pull requests also fail when the mutation score of
the changed lines drops below 75%. The score counts timeouts as caught and leaves unviable mutants
out. A weekly workflow (`mutants.yml`) runs every mutant in 16 shards.

To run them locally:

```bash
rustup component add llvm-tools-preview
cargo install cargo-llvm-cov cargo-mutants

# Line coverage. The Docker-only tests are excluded because they never run without Docker.
cargo llvm-cov --ignore-filename-regex 'docker_tests\.rs$' --fail-under-lines 90
cargo llvm-cov --ignore-filename-regex 'docker_tests\.rs$' --html --open

# Mutation testing. A full run takes many hours, so scope it.
cargo mutants --jobs 1 --file src/workflow.rs     # one file
git diff origin/main... > pr.diff && cargo mutants --jobs 1 --in-diff pr.diff
cargo mutants --jobs 1 --shard 0/16               # one sixteenth of all mutants
```

`.cargo/mutants.toml` holds the cargo-mutants settings: a per-test timeout, so a mutant that hangs
a test is killed and counted as a timeout, and `exclude_re` for the mutants that cannot be caught
without root, each with its reason. Results go to `mutants.out/`, which git ignores. If you stop a
run early, stop the whole process group (Ctrl-C does), or test binaries from its scratch copy can
keep running.

## Protocol compatibility

The transfer and protocol HTTP headers (`X-Skyport-Protocol-Version`, `X-Skyport-Transfer-Id`,
`X-Skyport-Transfer-Offset`, `X-Skyport-Transfer-Total-Size`, `X-Skyport-Transfer-Async-Extract`)
deliberately keep the Skyport name: they are wire-protocol identifiers, and renaming them would
break server transfers between Gravity and other Skyport-protocol daemons. Panel JSON fields and
API paths are likewise unchanged.

## License

See the repository license. Gravity is a fork of
[skyportsh/skyportd](https://github.com/skyportsh/skyportd) (MIT).
