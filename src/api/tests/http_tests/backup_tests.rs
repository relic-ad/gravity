//! Backups: create, download, restore and delete through the HTTP API.

use super::*;

const BACKUPS: &str = "backups";

fn backup_file(server_id: u64, uuid: &str) -> PathBuf {
    support::root()
        .join(BACKUPS)
        .join(server_id.to_string())
        .join(format!("{uuid}.tar.gz"))
}

async fn backup(api: &Api, server_id: u64, action: &str, uuid: &str) -> (HttpStatus, Value) {
    api.call(
        Method::POST,
        &format!("/api/daemon/servers/{server_id}/backups"),
        json!({
            "action": action,
            "backup_id": 7,
            "backup_uuid": uuid,
            "backup_name": "nightly",
        }),
    )
    .await
}

fn runtime_reports(api: &Api, server_id: u64) -> Vec<Value> {
    api.panel
        .requests_to(&format!("/api/daemon/servers/{server_id}/runtime"))
        .into_iter()
        .map(|request| {
            assert_eq!(
                request.authorization.as_deref(),
                Some(format!("Bearer {}", support::DAEMON_SECRET).as_str())
            );
            request.body
        })
        .collect()
}

fn download_path(server_id: u64, uuid: &str) -> String {
    format!("/api/daemon/servers/{server_id}/backups/{uuid}/download")
}

#[tokio::test]
async fn backups_round_trip_through_create_download_restore_and_delete() {
    let api = Api::start().await;
    let (server, volume) = api.add_server(100_201);
    let uuid = "6f1c1f0e-0000-4000-8000-000000000201";
    std::fs::create_dir_all(volume.join("world")).unwrap();
    std::fs::write(volume.join("world/level.dat"), "level").unwrap();
    std::fs::write(volume.join("server.properties"), "motd=hi").unwrap();

    let created = backup(&api, server.id, "create", uuid).await;
    assert_eq!(created, (HttpStatus::OK, json!({"ok": true})));
    let archive = backup_file(server.id, uuid);
    let size = std::fs::metadata(&archive).unwrap().len();
    assert!(size > 0);
    assert!(console_contains(
        &api.registry,
        server.id,
        "Creating backup 'nightly'..."
    ));
    assert!(console_contains(
        &api.registry,
        server.id,
        &format!("Backup 'nightly' completed ({})", format_backup_size(size))
    ));
    let reports = runtime_reports(&api, server.id);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0]["backup_id"], 7);
    assert_eq!(reports[0]["backup_status"], "completed");
    assert_eq!(reports[0]["backup_size_bytes"], size);
    assert_eq!(reports[0]["backup_error"], Value::Null);
    assert_eq!(reports[0]["status"], Value::Null);
    assert_eq!(reports[0]["uuid"], DAEMON_UUID);
    assert_eq!(reports[0]["protocol_version"], PROTOCOL_VERSION);

    // Download, addressed with an upper-case UUID.
    let response = api
        .request(
            Method::GET,
            &Api::with_query(&download_path(server.id, &uuid.to_ascii_uppercase()), ""),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), HttpStatus::OK);
    assert_eq!(response.headers()["content-type"], "application/gzip");
    assert_eq!(
        response.headers()["content-disposition"],
        format!("attachment; filename=\"{uuid}.tar.gz\"").as_str()
    );
    assert_eq!(
        response.bytes().await.unwrap().as_ref(),
        std::fs::read(&archive).unwrap().as_slice()
    );

    // Restore replaces whatever the volume holds now.
    std::fs::write(volume.join("server.properties"), "motd=changed").unwrap();
    std::fs::write(volume.join("intruder.txt"), "x").unwrap();
    std::fs::remove_dir_all(volume.join("world")).unwrap();

    let restored = backup(&api, server.id, "restore", uuid).await;
    assert_eq!(restored, (HttpStatus::OK, json!({"ok": true})));
    assert_eq!(
        std::fs::read_to_string(volume.join("server.properties")).unwrap(),
        "motd=hi"
    );
    assert_eq!(
        std::fs::read_to_string(volume.join("world/level.dat")).unwrap(),
        "level"
    );
    assert!(!volume.join("intruder.txt").exists());
    assert!(console_contains(
        &api.registry,
        server.id,
        "Restoring backup 'nightly'..."
    ));
    assert!(console_contains(
        &api.registry,
        server.id,
        "Backup 'nightly' restored successfully."
    ));
    let reports = runtime_reports(&api, server.id);
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[1]["backup_status"], "completed");
    assert_eq!(reports[1]["backup_size_bytes"], 0);

    let deleted = backup(&api, server.id, "delete", uuid).await;
    assert_eq!(deleted, (HttpStatus::OK, json!({"ok": true})));
    assert!(!archive.exists());
    // Deleting again is not an error.
    assert_eq!(
        backup(&api, server.id, "delete", uuid).await.0,
        HttpStatus::OK
    );

    let missing = api.get(&download_path(server.id, uuid), "").await;
    assert_message(&missing, HttpStatus::NOT_FOUND, "Backup file not found.");
}

#[tokio::test]
async fn backup_requests_are_validated() {
    let api = Api::start().await;
    let (server, _volume) = api.add_server(100_202);

    for uuid in [
        "../../etc/passwd",
        "6f1c1f0e-0000-4000-8000-00000000020",
        "not-a-uuid",
    ] {
        let result = backup(&api, server.id, "restore", uuid).await;
        assert_message(
            &result,
            HttpStatus::UNPROCESSABLE_ENTITY,
            "not a valid UUID",
        );
    }
    let result = api
        .get(
            &download_path(server.id, "zzzzzzzz-0000-4000-8000-000000000202"),
            "",
        )
        .await;
    assert_message(
        &result,
        HttpStatus::UNPROCESSABLE_ENTITY,
        "not a valid UUID",
    );

    let uuid = "6f1c1f0e-0000-4000-8000-000000000202";
    let unknown = backup(&api, server.id, "explode", uuid).await;
    assert_message(
        &unknown,
        HttpStatus::UNPROCESSABLE_ENTITY,
        "Unknown backup action: explode",
    );

    let missing_server = backup(&api, 100_299, "create", uuid).await;
    assert_message(&missing_server, HttpStatus::NOT_FOUND, "Server not found.");
    let missing_download = api.get(&download_path(100_299, uuid), "").await;
    assert_message(
        &missing_download,
        HttpStatus::NOT_FOUND,
        "The requested server could not be found.",
    );

    let missing_backup = backup(&api, server.id, "restore", uuid).await;
    assert_message(
        &missing_backup,
        HttpStatus::NOT_FOUND,
        "Backup file not found on this node.",
    );

    let unauthorized = respond(
        api.client
            .get(format!(
                "{}{}",
                api.url,
                Api::with_query(&download_path(server.id, uuid), "")
            ))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(unauthorized.0, HttpStatus::UNAUTHORIZED);
    assert!(runtime_reports(&api, server.id).is_empty());
}

#[tokio::test]
async fn backups_of_a_missing_volume_fail_and_are_reported() {
    let api = Api::start().await;
    let (server, volume) = api.add_server(100_203);
    std::fs::remove_dir_all(&volume).unwrap();
    let uuid = "6f1c1f0e-0000-4000-8000-000000000203";

    let result = backup(&api, server.id, "create", uuid).await;

    assert_message(
        &result,
        HttpStatus::INTERNAL_SERVER_ERROR,
        "Backup creation failed: ",
    );
    let reports = runtime_reports(&api, server.id);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0]["backup_status"], "failed");
    assert_eq!(reports[0]["backup_size_bytes"], 0);
    assert!(!reports[0]["backup_error"].as_str().unwrap().is_empty());
}

#[tokio::test]
async fn corrupt_backups_fail_to_restore_without_touching_the_volume() {
    let api = Api::start().await;
    let (server, volume) = api.add_server(100_204);
    std::fs::write(volume.join("keep.txt"), "keep").unwrap();
    let uuid = "6f1c1f0e-0000-4000-8000-000000000204";
    let archive = backup_file(server.id, uuid);
    std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
    std::fs::write(&archive, "this is not gzip").unwrap();

    let result = backup(&api, server.id, "restore", uuid).await;

    assert_message(
        &result,
        HttpStatus::INTERNAL_SERVER_ERROR,
        "Restore failed: ",
    );
    assert_eq!(
        std::fs::read_to_string(volume.join("keep.txt")).unwrap(),
        "keep"
    );
    let reports = runtime_reports(&api, server.id);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0]["backup_status"], "failed");
    assert!(
        reports[0]["backup_error"]
            .as_str()
            .unwrap()
            .starts_with("Restore failed: ")
    );
}

#[tokio::test]
async fn backups_larger_than_the_disk_limit_are_not_restored() {
    let api = Api::start().await;
    let mut server = support::server(100_205);
    server.limits.disk_mib = 1;
    let (server, volume) = api.add(server);
    std::fs::write(volume.join("big.bin"), vec![0_u8; 2 * 1024 * 1024]).unwrap();
    let uuid = "6f1c1f0e-0000-4000-8000-000000000205";
    assert_eq!(
        backup(&api, server.id, "create", uuid).await.0,
        HttpStatus::OK
    );
    std::fs::remove_file(volume.join("big.bin")).unwrap();
    std::fs::write(volume.join("small.txt"), "small").unwrap();

    let result = backup(&api, server.id, "restore", uuid).await;

    assert_message(
        &result,
        HttpStatus::UNPROCESSABLE_ENTITY,
        "Backup cannot be restored: Backup exceeds the server disk limit (1.0 MB).",
    );
    assert!(!volume.join("big.bin").exists());
    assert!(volume.join("small.txt").exists());
    let reports = runtime_reports(&api, server.id);
    assert_eq!(reports.last().unwrap()["backup_status"], "failed");
    assert_eq!(
        reports.last().unwrap()["backup_error"],
        "Backup exceeds the server disk limit (1.0 MB)."
    );
}

#[tokio::test]
async fn legacy_unscoped_backups_are_still_found() {
    let api = Api::start().await;
    let (server, volume) = api.add_server(100_206);
    std::fs::write(volume.join("legacy.txt"), "legacy").unwrap();
    let uuid = "6f1c1f0e-0000-4000-8000-000000000206";
    assert_eq!(
        backup(&api, server.id, "create", uuid).await.0,
        HttpStatus::OK
    );
    let legacy = support::root().join(BACKUPS).join(format!("{uuid}.tar.gz"));
    std::fs::rename(backup_file(server.id, uuid), &legacy).unwrap();
    std::fs::remove_file(volume.join("legacy.txt")).unwrap();

    let download = api
        .request(
            Method::GET,
            &Api::with_query(&download_path(server.id, uuid), ""),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(download.status(), HttpStatus::OK);

    assert_eq!(
        backup(&api, server.id, "restore", uuid).await.0,
        HttpStatus::OK
    );
    assert_eq!(
        std::fs::read_to_string(volume.join("legacy.txt")).unwrap(),
        "legacy"
    );

    assert_eq!(
        backup(&api, server.id, "delete", uuid).await.0,
        HttpStatus::OK
    );
    assert!(!legacy.exists());
}

#[tokio::test]
async fn backup_status_needs_a_daemon_secret() {
    let mut config = support::config("http://127.0.0.1:9");
    config.panel.daemon_secret = None;

    let error = notify_backup_status(&config, 1, 1, "completed", 0, None)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "missing daemon secret");
}

#[test]
fn backup_sizes_are_human_readable() {
    assert_eq!(format_backup_size(0), "0 B");
    assert_eq!(format_backup_size(1023), "1023 B");
    assert_eq!(format_backup_size(1024), "1.0 KB");
    assert_eq!(format_backup_size(1536), "1.5 KB");
    assert_eq!(format_backup_size(1024 * 1024 - 1), "1024.0 KB");
    assert_eq!(format_backup_size(1024 * 1024), "1.0 MB");
    assert_eq!(format_backup_size(1024 * 1024 * 1024 - 1), "1024.0 MB");
    assert_eq!(format_backup_size(1024 * 1024 * 1024), "1.0 GB");
    assert_eq!(format_backup_size(5 * 1024 * 1024 * 1024), "5.0 GB");
}
