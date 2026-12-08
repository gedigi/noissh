//! `noissh --upgrade-server` end to end, hermetic: a 0.7-style setup (a
//! standing daemon run from its own bin directory, a group-writable
//! authorized_keys), a signed release on a file:// mirror, and a fake `ssh`
//! that runs the remote commands locally. Linux only (the daemon is found
//! through /proc).
#![cfg(target_os = "linux")]

#[path = "support/sign.rs"]
mod sign;

use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use auth::{KnownHosts, PublicKey};
use noissh::client::Client;
use noissh::release::{asset_name, local_target, trusted_comment};
use noissh::upgrade_remote::{RemoteUpgrade, upgrade_server};
use predict::DisplayMode;

const NOISSHD: &str = env!("CARGO_BIN_EXE_noisshd");
const NOISSH: &str = env!("CARGO_BIN_EXE_noissh");
const VERSION: &str = env!("CARGO_PKG_VERSION");

struct Env {
    root: PathBuf,
}

impl Drop for Env {
    fn drop(&mut self) {
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for e in rd.flatten() {
                let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() else {
                    continue;
                };
                if let Ok(exe) = std::fs::read_link(e.path().join("exe"))
                    && exe.starts_with(&self.root)
                {
                    let _ = Command::new("kill").arg(pid.to_string()).status();
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn wait_key(addr: SocketAddr) -> [u8; 32] {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match Client::probe_host_key(addr, Duration::from_millis(500)) {
            Ok(k) => return k,
            Err(e) if Instant::now() > deadline => panic!("daemon never answered: {e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

#[test]
#[allow(clippy::zombie_processes)] // daemons are stopped by Env's Drop
fn upgrade_server_fixes_permissions_restarts_and_clients_reconnect() {
    let mut r = [0u8; 6];
    getrandom::fill(&mut r).unwrap();
    let name: String = r.iter().map(|b| format!("{b:02x}")).collect();
    let env = Env {
        root: std::env::temp_dir().join(format!("noissh-upgrade-server-{name}")),
    };
    let root = &env.root;
    let cfg = root.join("cfg");
    let bin = root.join("bin");
    let ncfg = cfg.join("noissh");
    std::fs::create_dir_all(&ncfg).unwrap();
    std::fs::set_permissions(&ncfg, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::copy(NOISSHD, bin.join("noisshd")).unwrap();

    // A client allowed to connect directly.
    let client_kp = noise_core::generate_keypair().unwrap();
    let ak = ncfg.join("authorized_keys");
    std::fs::write(
        &ak,
        format!(
            "{}\n",
            PublicKey::from_bytes(&client_kp.public).unwrap().to_text()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&ak, std::fs::Permissions::from_mode(0o600)).unwrap();

    // The standing daemon (as 0.7 would run it).
    let port = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let daemon = Command::new(bin.join("noisshd"))
        .args(["--listen", &addr.to_string()])
        .env("XDG_CONFIG_HOME", &cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let key = wait_key(addr);

    // A client session open during the upgrade.
    let label = format!("127.0.0.1:{port}");
    let mut known = KnownHosts::new();
    known.check_or_add(&label, &PublicKey(key));
    let mut client = Client::connect_with(
        &client_kp,
        known,
        label.clone(),
        addr,
        24,
        80,
        DisplayMode::Never,
        false,
        None,
        Duration::from_secs(5),
    )
    .unwrap();

    // 0.7 accepted a group-writable authorized_keys; 0.8+ refuses to start.
    std::fs::set_permissions(&ak, std::fs::Permissions::from_mode(0o664)).unwrap();

    // A signed release on a local mirror.
    let k = sign::TestKey::new(9);
    let target = local_target().unwrap();
    let asset = asset_name(&target);
    let stage = root.join("stage");
    std::fs::create_dir_all(&stage).unwrap();
    std::fs::copy(NOISSHD, stage.join("noisshd")).unwrap();
    std::fs::copy(NOISSH, stage.join("noissh")).unwrap();
    let rel = root.join(format!("mirror/download/v{VERSION}"));
    std::fs::create_dir_all(&rel).unwrap();
    let archive = rel.join(&asset);
    assert!(
        Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(&stage)
            .args(["noissh", "noisshd"])
            .status()
            .unwrap()
            .success()
    );
    let data = std::fs::read(&archive).unwrap();
    std::fs::write(
        rel.join(format!("{asset}.minisig2")),
        k.sign(&data, &trusted_comment(VERSION, &asset)),
    )
    .unwrap();

    // A fake ssh: runs the remote command here, in the server's environment.
    let fake_ssh = root.join("ssh");
    std::fs::write(
        &fake_ssh,
        format!(
            "#!/bin/sh\nwhile [ $# -gt 0 ] && [ \"$1\" != -- ]; do shift; done\nshift 2\n\
             export XDG_CONFIG_HOME='{cfg}' NOISSH_SYSTEMCTL=/bin/false PATH='{bin}':\"$PATH\"\n\
             exec sh -c \"$*\"\n",
            cfg = cfg.display(),
            bin = bin.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake_ssh, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut up = RemoteUpgrade::new("me@server", k.public_b64());
    up.ssh_program = Some(fake_ssh.to_str().unwrap().to_string());
    up.release_base = Some(format!("file://{}/mirror", root.display()));
    up.probe = Some((addr, Some(key)));
    up.remote_args = vec!["--pid".into(), daemon.id().to_string()];

    // Without a terminal and without --fix-permissions: refused, unchanged.
    let err = upgrade_server(&up).unwrap_err().to_string();
    assert!(err.contains("nothing was changed"), "{err}");
    assert!(!bin.join("noisshd.prev").exists());
    assert_eq!(
        std::fs::metadata(&ak).unwrap().permissions().mode() & 0o777,
        0o664
    );

    // With --fix-permissions: fixed, swapped, restarted, same host key.
    up.fix_permissions = true;
    upgrade_server(&up).unwrap();
    assert_eq!(
        std::fs::metadata(&ak).unwrap().permissions().mode() & 0o022,
        0
    );
    assert!(bin.join("noisshd.prev").exists());
    assert_eq!(wait_key(addr), key);

    // The open session learns of the restart at once (a stateless reset
    // from the new process), and reconnects on its own.
    let deadline = Instant::now() + Duration::from_secs(5);
    while client.core().lost_reason().is_none() && Instant::now() < deadline {
        let _ = client.send_keepalive();
        let _ = client.recv_and_handle();
        let _ = client.flush();
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        client.core().lost_reason().is_some(),
        "the client never noticed the restart"
    );
    client.reconnect().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !client.core().is_connected() && Instant::now() < deadline {
        let _ = client.recv_and_handle();
        let _ = client.flush();
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(client.core().is_connected(), "the client did not reconnect");
}
