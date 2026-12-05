//! The SFTP server end to end: a real SSH client (russh) and SFTP client
//! (russh-sftp) talk to the daemon's handler over a local TCP connection,
//! with a fake panel answering the password check.

use std::net::SocketAddr;

use russh_sftp::client::SftpSession as SftpClient;
use serde_json::json;
use tokio::net::TcpStream;

use super::*;
use crate::test_support::{self as support, DAEMON_SECRET, Panel, fresh_volume};

const AUTH: &str = "/api/daemon/sftp/auth";

struct Client;

#[async_trait]
impl russh::client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &ssh_key::PublicKey,
    ) -> std::result::Result<bool, Self::Error> {
        Ok(true)
    }
}

fn host_config() -> Arc<russh::server::Config> {
    Arc::new(russh::server::Config {
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: vec![
            PrivateKey::random(&mut rand::thread_rng(), ssh_key::Algorithm::Ed25519).unwrap(),
        ],
        ..Default::default()
    })
}

/// A daemon-side SFTP server for one connection, and the client end of it.
struct Daemon {
    panel: Panel,
    registry: ServerRegistry,
    _directory: tempfile::TempDir,
}

impl Daemon {
    async fn start() -> Daemon {
        let panel = Panel::spawn().await;
        let (directory, registry) = support::registry();
        Daemon {
            panel,
            registry,
            _directory: directory,
        }
    }

    /// Registers `server` with an empty volume and lets the panel accept
    /// its users with `permissions`.
    fn serve(&self, server: &ManagedServerRecord, permissions: &[&str]) -> PathBuf {
        self.registry.upsert_server(server).unwrap();
        self.panel.respond(
            AUTH,
            200,
            json!({"server_id": server.id, "user_id": 5, "permissions": permissions}),
        );
        fresh_volume(server.id)
    }

    async fn connect(&self) -> russh::client::Handle<Client> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (accepted, client) = tokio::join!(listener.accept(), TcpStream::connect(address));
        let (stream, peer) = accepted.unwrap();

        let mut instance = SftpServerInstance {
            config: support::config(&self.panel.url),
            registry: self.registry.clone(),
        };
        let handler = instance.new_client(Some(peer));
        tokio::spawn(async move {
            if let Ok(session) = russh::server::run_stream(host_config(), stream, handler).await {
                let _ = session.await;
            }
        });

        russh::client::connect_stream(
            Arc::new(russh::client::Config::default()),
            client.unwrap(),
            Client,
        )
        .await
        .unwrap()
    }

    /// Connects, logs in and starts the SFTP subsystem.
    async fn sftp(&self, user: &str) -> (russh::client::Handle<Client>, SftpClient) {
        let mut handle = self.connect().await;
        assert!(handle.authenticate_password(user, "pw").await.unwrap());
        let sftp = open_sftp(&handle).await;
        (handle, sftp)
    }
}

async fn open_sftp(handle: &russh::client::Handle<Client>) -> SftpClient {
    let channel = handle.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    SftpClient::new(channel.into_stream()).await.unwrap()
}

#[tokio::test]
async fn an_authenticated_user_manages_files_over_sftp() {
    let daemon = Daemon::start().await;
    let server = support::server(400_001);
    let volume = daemon.serve(&server, &["*"]);
    std::fs::write(volume.join("existing.txt"), "existing").unwrap();

    let (_handle, sftp) = daemon.sftp("player.400001").await;

    let auth = daemon.panel.requests_to(AUTH);
    assert_eq!(auth.len(), 1);
    assert_eq!(
        auth[0].authorization.as_deref(),
        Some(format!("Bearer {DAEMON_SECRET}").as_str())
    );
    assert_eq!(
        auth[0].body,
        json!({"username": "player.400001", "password": "pw", "remote_ip": "127.0.0.1"})
    );

    assert_eq!(sftp.canonicalize("/a/../b/./c").await.unwrap(), "/b/c");
    assert_eq!(sftp.read("/existing.txt").await.unwrap(), b"existing");

    sftp.create_dir("/plugins").await.unwrap();
    {
        use tokio::io::AsyncWriteExt;
        let mut file = sftp.create("/plugins/config.yml").await.unwrap();
        file.write_all(b"enabled: true\n").await.unwrap();
        file.shutdown().await.unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(volume.join("plugins/config.yml")).unwrap(),
        "enabled: true\n"
    );

    let mut names: Vec<String> = sftp
        .read_dir("/")
        .await
        .unwrap()
        .map(|entry| entry.file_name())
        .collect();
    names.sort();
    assert!(names.contains(&"existing.txt".to_string()), "{names:?}");
    assert!(names.contains(&"plugins".to_string()), "{names:?}");

    assert_eq!(sftp.metadata("/existing.txt").await.unwrap().size, Some(8));
    assert!(sftp.metadata("/plugins").await.unwrap().is_dir());

    sftp.rename("/existing.txt", "/plugins/moved.txt")
        .await
        .unwrap();
    assert!(!volume.join("existing.txt").exists());
    assert_eq!(
        std::fs::read_to_string(volume.join("plugins/moved.txt")).unwrap(),
        "existing"
    );

    sftp.remove_file("/plugins/moved.txt").await.unwrap();
    sftp.remove_file("/plugins/config.yml").await.unwrap();
    sftp.remove_dir("/plugins").await.unwrap();
    assert!(!volume.join("plugins").exists());

    // Paths cannot leave the volume.
    assert!(sftp.read("/../../etc/passwd").await.is_err());
}

#[tokio::test]
async fn permissions_from_the_panel_limit_what_a_user_can_do() {
    let daemon = Daemon::start().await;
    let server = support::server(400_002);
    let volume = daemon.serve(&server, &["file.read"]);
    std::fs::write(volume.join("readme.txt"), "read me").unwrap();

    let (_handle, sftp) = daemon.sftp("viewer.400002").await;

    assert_eq!(sftp.read("/readme.txt").await.unwrap(), b"read me");
    assert!(sftp.create("/new.txt").await.is_err());
    assert!(sftp.create_dir("/dir").await.is_err());
    assert!(sftp.remove_file("/readme.txt").await.is_err());
    assert!(sftp.rename("/readme.txt", "/renamed.txt").await.is_err());
    assert!(!volume.join("new.txt").exists());
    assert!(!volume.join("dir").exists());
    assert!(volume.join("readme.txt").exists());
}

#[tokio::test]
async fn the_cargo_denylist_applies_over_sftp() {
    let daemon = Daemon::start().await;
    let mut server = support::server(400_003);
    server.cargo.file_denylist = vec!["secret.txt".to_string()];
    let volume = daemon.serve(&server, &["*"]);
    std::fs::write(volume.join("secret.txt"), "secret").unwrap();

    let (_handle, sftp) = daemon.sftp("player.400003").await;

    assert!(sftp.read("/secret.txt").await.is_err());
    assert!(sftp.remove_file("/secret.txt").await.is_err());
    assert!(sftp.rename("/secret.txt", "/public.txt").await.is_err());
    assert_eq!(
        std::fs::read_to_string(volume.join("secret.txt")).unwrap(),
        "secret"
    );
}

#[tokio::test]
async fn rejected_credentials_do_not_log_in() {
    let daemon = Daemon::start().await;
    daemon
        .registry
        .upsert_server(&support::server(400_004))
        .unwrap();
    daemon
        .panel
        .respond(AUTH, 401, json!({"message": "Invalid credentials."}));

    let mut handle = daemon.connect().await;
    assert!(
        !handle
            .authenticate_password("player.400004", "wrong")
            .await
            .unwrap()
    );
    assert_eq!(daemon.panel.requests_to(AUTH).len(), 1);
}

#[tokio::test]
async fn servers_this_daemon_does_not_manage_are_refused() {
    let daemon = Daemon::start().await;
    daemon.panel.respond(
        AUTH,
        200,
        json!({"server_id": 400_099, "user_id": 5, "permissions": ["*"]}),
    );

    let mut handle = daemon.connect().await;
    assert!(
        !handle
            .authenticate_password("player.400099", "pw")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn malformed_panel_answers_do_not_log_in() {
    let daemon = Daemon::start().await;
    daemon.panel.respond(AUTH, 200, json!({"ok": true}));

    let mut handle = daemon.connect().await;
    assert!(
        !handle
            .authenticate_password("player.1", "pw")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn each_server_has_a_limited_number_of_sessions() {
    let daemon = Daemon::start().await;
    let server = support::server(400_005);
    daemon.serve(&server, &["*"]);
    let held: Vec<_> = (0..MAX_SESSIONS_PER_SERVER)
        .map(|_| SessionSlot::acquire(server.id).unwrap())
        .collect();

    let mut handle = daemon.connect().await;
    assert!(
        !handle
            .authenticate_password("player.400005", "pw")
            .await
            .unwrap()
    );

    drop(held);
    let mut handle = daemon.connect().await;
    assert!(
        handle
            .authenticate_password("player.400005", "pw")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn connections_have_a_limited_number_of_channels() {
    let daemon = Daemon::start().await;
    let server = support::server(400_006);
    let volume = daemon.serve(&server, &["*"]);
    std::fs::write(volume.join("a.txt"), "a").unwrap();

    let mut handle = daemon.connect().await;
    assert!(
        handle
            .authenticate_password("player.400006", "pw")
            .await
            .unwrap()
    );

    let mut channels = Vec::new();
    for _ in 0..MAX_CHANNELS_PER_CONNECTION {
        channels.push(handle.channel_open_session().await.unwrap());
    }
    assert!(handle.channel_open_session().await.is_err());

    // Closing one frees its slot.
    channels.pop().unwrap().close().await.unwrap();
    let mut opened = None;
    for _ in 0..50 {
        if let Ok(channel) = handle.channel_open_session().await {
            opened = Some(channel);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let channel = opened.expect("a channel slot should free up");
    channel.request_subsystem(true, "sftp").await.unwrap();
    let sftp = SftpClient::new(channel.into_stream()).await.unwrap();
    assert_eq!(sftp.read("/a.txt").await.unwrap(), b"a");
}

#[tokio::test]
async fn only_the_sftp_subsystem_is_offered() {
    let daemon = Daemon::start().await;
    let server = support::server(400_007);
    let volume = daemon.serve(&server, &["*"]);
    std::fs::write(volume.join("a.txt"), "a").unwrap();

    let (handle, _sftp) = daemon.sftp("player.400007").await;
    let channel = handle.channel_open_session().await.unwrap();
    let _ = channel.request_subsystem(true, "shell").await;
    let mut stream = channel.into_stream();
    // Data on a channel without the SFTP subsystem is ignored.
    {
        use tokio::io::AsyncWriteExt;
        let _ = stream
            .write_all(&[0, 0, 0, 5, SSH_FXP_INIT, 0, 0, 0, 3])
            .await;
    }

    // The SFTP channel keeps working.
    let sftp = open_sftp(&handle).await;
    assert_eq!(sftp.read("/a.txt").await.unwrap(), b"a");
}

#[tokio::test]
async fn invalid_framing_closes_only_that_channel() {
    let daemon = Daemon::start().await;
    let server = support::server(400_008);
    let volume = daemon.serve(&server, &["*"]);
    std::fs::write(volume.join("a.txt"), "a").unwrap();

    let (handle, sftp) = daemon.sftp("player.400008").await;
    let channel = handle.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    {
        use tokio::io::AsyncWriteExt;
        let mut stream = channel.into_stream();
        // A frame longer than the largest packet the daemon accepts.
        let _ = stream.write_all(&u32::MAX.to_be_bytes()).await;
        let _ = stream.write_all(&[SSH_FXP_INIT]).await;
        let _ = stream.flush().await;
    }

    assert_eq!(sftp.read("/a.txt").await.unwrap(), b"a");
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[tokio::test]
async fn the_service_waits_for_a_node_configuration() {
    let (_directory, registry) = support::registry();
    let mut config = support::config("http://127.0.0.1:9");
    config.node = None;
    let (_config_tx, config_rx) = watch::channel(config);
    let cancellation = CancellationToken::new();
    let service = tokio::spawn(SftpService::new(config_rx, registry, cancellation.clone()).run());

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!service.is_finished());
    cancellation.cancel();
    tokio::time::timeout(Duration::from_secs(5), service)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn the_service_serves_sftp_on_the_node_port() {
    let daemon = Daemon::start().await;
    let server = support::server(400_009);
    let volume = daemon.serve(&server, &["*"]);
    std::fs::write(volume.join("a.txt"), "served").unwrap();
    let port = free_port();
    let mut config = support::config(&daemon.panel.url);
    config.node = Some(crate::config::NodeSection {
        name: "Node".to_string(),
        fqdn: "localhost".to_string(),
        daemon_port: free_port(),
        sftp_port: port,
        use_ssl: false,
        location_name: "Home".to_string(),
        location_country: "GB".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
        tls_cert_path: None,
        tls_key_path: None,
    });
    let (_config_tx, config_rx) = watch::channel(config);
    let cancellation = CancellationToken::new();
    let service = tokio::spawn(
        SftpService::new(config_rx, daemon.registry.clone(), cancellation.clone()).run(),
    );

    let address: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let mut stream = None;
    for _ in 0..250 {
        if let Ok(connected) = TcpStream::connect(address).await {
            stream = Some(connected);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut handle = russh::client::connect_stream(
        Arc::new(russh::client::Config::default()),
        stream.expect("the SFTP service should listen"),
        Client,
    )
    .await
    .unwrap();
    assert!(
        handle
            .authenticate_password("player.400009", "pw")
            .await
            .unwrap()
    );
    let sftp = open_sftp(&handle).await;
    assert_eq!(sftp.read("/a.txt").await.unwrap(), b"served");

    cancellation.cancel();
    tokio::time::timeout(Duration::from_secs(5), service)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn every_kind_of_write_open_needs_the_update_permission() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join("a.txt"), "a").unwrap();
    let mut session = super::test_session(directory.path());
    session.permissions = SftpPermissions(vec![PERMISSION_READ.to_string()]);

    // WRITE, APPEND and TRUNC each modify an existing file.
    for pflags in [0x02, 0x04, 0x10, 0x01 | 0x02] {
        assert!(
            super::open_request(&mut session, "/a.txt", pflags)
                .await
                .is_none(),
            "pflags {pflags:#x} opened"
        );
    }
    assert!(
        super::open_request(&mut session, "/a.txt", 0x01)
            .await
            .is_some()
    );
    assert_eq!(
        std::fs::read_to_string(directory.path().join("a.txt")).unwrap(),
        "a"
    );
}

#[tokio::test]
async fn the_daemon_closes_the_channel_once_the_client_is_done() {
    let daemon = Daemon::start().await;
    let server = support::server(400_090);
    daemon.serve(&server, &["*"]);

    let mut handle = daemon.connect().await;
    assert!(
        handle
            .authenticate_password("player.400090", "pw")
            .await
            .unwrap()
    );
    let mut channel = handle.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    // `sftp -b` and `scp` end a session like this, then wait for the server to close the channel.
    channel.eof().await.unwrap();

    let mut exit_status = None;
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(message) = channel.wait().await {
            match message {
                russh::ChannelMsg::ExitStatus {
                    exit_status: status,
                } => exit_status = Some(status),
                russh::ChannelMsg::Close => break,
                _ => {}
            }
        }
    })
    .await;

    assert!(ended.is_ok(), "the daemon never closed the channel");
    assert_eq!(exit_status, Some(0));
}
