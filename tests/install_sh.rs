//! `install.sh` on a host where a noisshd daemon already runs: it installs
//! where that daemon's binary is (not the default directory) and hands the
//! daemon's upgrade to the new `noisshd upgrade --apply`. Hermetic: the
//! release comes from a `file://` mirror, systemd is a fake `systemctl`, and
//! the "new" noisshd is a stub that records how it was called. Linux only.
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const NOISSHD: &str = env!("CARGO_BIN_EXE_noisshd");

fn tmp(tag: &str) -> PathBuf {
    let mut r = [0u8; 6];
    getrandom::fill(&mut r).unwrap();
    let name: String = r.iter().map(|b| format!("{b:02x}")).collect();
    let d = std::env::temp_dir().join(format!("noissh-install-{tag}-{name}"));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn script(path: &Path, body: &str) {
    std::fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A release mirror for this machine holding stub binaries: the new noisshd
/// reports 99.0.0 and records its arguments in `calls`.
fn mirror(root: &Path, calls: &Path) -> String {
    let target = match std::env::consts::ARCH {
        "aarch64" => "aarch64-unknown-linux-gnu",
        _ => "x86_64-unknown-linux-gnu",
    };
    let pkg = root.join("pkg");
    std::fs::create_dir_all(&pkg).unwrap();
    script(
        &pkg.join("noisshd"),
        &format!(
            "case \"$1\" in -V) echo 'noisshd 99.0.0' ;; *) echo \"$*\" >> '{}' ;; esac\n",
            calls.display()
        ),
    );
    script(&pkg.join("noissh"), "echo 'noissh 99.0.0'\n");
    let dir = root.join("release/download/v99.0.0");
    std::fs::create_dir_all(&dir).unwrap();
    let asset = format!("noissh-{target}.tar.gz");
    let st = Command::new("tar")
        .arg("-czf")
        .arg(dir.join(&asset))
        .arg("-C")
        .arg(&pkg)
        .args(["noissh", "noisshd"])
        .status()
        .unwrap();
    assert!(st.success());
    let sum = Command::new("sha256sum")
        .arg(dir.join(&asset))
        .output()
        .unwrap();
    std::fs::write(dir.join(format!("{asset}.sha256")), sum.stdout).unwrap();
    format!("file://{}", root.join("release").display())
}

#[test]
#[allow(clippy::zombie_processes)]
fn the_installer_upgrades_the_running_daemon_where_it_is() {
    let root = tmp("running");
    let calls = root.join("calls");
    let url = mirror(&root, &calls);

    // The running daemon: a real noisshd from its own directory.
    let daemon_dir = root.join("daemon-bin");
    std::fs::create_dir_all(&daemon_dir).unwrap();
    std::fs::copy(NOISSHD, daemon_dir.join("noisshd")).unwrap();
    let cfg = root.join("cfg");
    std::fs::create_dir_all(&cfg).unwrap();
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut daemon = Command::new(daemon_dir.join("noisshd"))
        .args(["--listen", &format!("127.0.0.1:{port}")])
        .env("XDG_CONFIG_HOME", &cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // systemd (user) runs it.
    let systemctl = root.join("systemctl");
    script(
        &systemctl,
        &format!(
            "[ \"$1\" = --user ] || exit 1\nprintf 'MainPID=%s\\nActiveState=active\\n' {}\n",
            daemon.id()
        ),
    );
    // Wait until /proc shows the daemon's own binary.
    let exe = format!("/proc/{}/exe", daemon.id());
    for _ in 0..100 {
        if std::fs::read_link(&exe).is_ok_and(|p| p.starts_with(&daemon_dir)) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let out = Command::new("sh")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/install.sh"))
        .arg("--yes")
        .env_remove("NOISSH_BIN_DIR")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &cfg)
        .env("NOISSH_VERSION", "v99.0.0")
        .env("NOISSH_RELEASE_URL", &url)
        .env("NOISSH_SYSTEMCTL", &systemctl)
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let _ = daemon.kill();
    let _ = daemon.wait();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");

    // The client went next to the daemon, not to a default directory.
    let client = std::fs::read_to_string(daemon_dir.join("noissh")).unwrap_or_default();
    assert!(client.contains("noissh 99.0.0"), "{text}");
    assert!(
        text.contains(&format!("from {}", daemon_dir.display())),
        "{text}"
    );
    // The daemon was handed to the new noisshd's upgrade, by pid, without
    // fixing permissions unasked; the old binary was left for it to swap.
    let recorded = std::fs::read_to_string(&calls).unwrap_or_default();
    assert_eq!(
        recorded.trim(),
        format!("upgrade --apply --pid {}", daemon.id()),
        "{text}"
    );
    let old = std::fs::read(daemon_dir.join("noisshd")).unwrap();
    assert_eq!(old, std::fs::read(NOISSHD).unwrap(), "{text}");
    let _ = std::fs::remove_dir_all(&root);
}
