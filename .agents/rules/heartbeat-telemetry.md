# Heartbeat & System Telemetry

Governs non-blocking host/Docker metadata collection in `HeartbeatService` without breaking Panel <-> `skyportd` protocol compatibility.

## When this applies

- Modifying `src/service.rs`, `HeartbeatRequest`, or host/Docker inspection helpers used by daemon heartbeats.

## Rules

- **CRITICAL**: NEVER include hostnames (`fqdn`), node names, IP addresses, or secrets in `SystemTelemetry`; only collect non-identifying OS, kernel, architecture, CPU thread count, total memory MB, Docker runtime drivers/versions, and container counts.
- **CRITICAL**: Keep `HeartbeatRequest.system` optional (`#[serde(skip_serializing_if = "Option::is_none")]`) so older panels remain wire-compatible without bumping `PROTOCOL_VERSION`.
- **ALWAYS** cache `SystemTelemetry` in `HeartbeatService` and refresh at most every `SYSTEM_INFO_REFRESH_INTERVAL` (`300s`) so 5s heartbeat ticks do not spawn `docker info` on every tick.
- **ALWAYS** bound `docker info` probes with a short timeout (`DOCKER_INFO_TIMEOUT`, `5s`) and fall back gracefully with `None` Docker fields when Docker is unavailable or slow.
- **ALWAYS** cover `/etc/os-release`, `/proc/meminfo`, `docker info` JSON parsing, and `send_heartbeat` payload serialization with unit tests in `src/service.rs`.
