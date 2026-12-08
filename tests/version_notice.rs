//! The direct-path version check: an older daemon's version reaches the
//! client inside the authenticated session, and the user is told once per
//! server and version.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use auth::{AuthorizedKeys, KnownHosts, PublicKey};
use noise_core::generate_keypair;
use noissh::client::ClientCore;
use noissh::notice::notice_once;
use noissh::release::TempDir;
use noissh::server::ServerCore;
use predict::DisplayMode;
use pty::LocalLogin;

#[test]
fn an_old_daemon_is_reported_once_on_the_direct_path() {
    let kp = generate_keypair().unwrap();
    let mut authorized = AuthorizedKeys::new();
    authorized.add(PublicKey::from_bytes(&kp.public).unwrap(), "test");
    // A daemon announcing an old version (as a 0.7.0 one would).
    let mut server = ServerCore::new(
        generate_keypair().unwrap(),
        authorized,
        Box::new(LocalLogin),
        None,
    )
    .with_announced_version("0.7.0");
    let addr: SocketAddr = "10.0.0.1:5000".parse().unwrap();
    let dummy: SocketAddr = "127.0.0.1:1".parse().unwrap();
    // A non-shell session (like VS Code's): the check must not depend on a
    // terminal or a shell.
    let (mut client, first) = ClientCore::new(
        &kp,
        KnownHosts::new(),
        "h:1",
        dummy,
        10,
        40,
        DisplayMode::Adaptive,
    )
    .unwrap();
    client.set_want_shell(false);
    let mut to_server = vec![first];
    let deadline = Instant::now() + Duration::from_secs(5);
    while client.server_version().is_none() && Instant::now() < deadline {
        let mut to_client = Vec::new();
        for pkt in to_server.drain(..) {
            for (a, out) in server.handle_packet(addr, &pkt) {
                if a == addr {
                    to_client.push(out);
                }
            }
        }
        for (a, out) in server.tick() {
            if a == addr {
                to_client.push(out);
            }
        }
        for pkt in to_client {
            if let Ok(r) = client.handle_packet(&pkt) {
                to_server.extend(r);
            }
        }
        to_server.extend(client.tick());
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(client.server_version(), Some("0.7.0"));

    // The notice: shown the first time, not again for the same version.
    let dir = TempDir::new("notice-it").unwrap();
    let store = dir.path().join("upgrade-notices");
    let first = notice_once(&store, "h:1", "me@h", "0.7.0").expect("first notice");
    assert!(first.contains("noissh --upgrade-server me@h"), "{first}");
    assert!(notice_once(&store, "h:1", "me@h", "0.7.0").is_none());
}
