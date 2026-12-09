//! The in-place upgrade of a running noisshd (`noisshd upgrade --apply`),
//! end to end with real daemons: preflight, atomic swap, restart (as a plain
//! process and through a fake `systemctl`), host-key check, rollback. Linux
//! only (the daemon is found through /proc).
#![cfg(target_os = "linux")]

use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use noissh::client::Client;

const NOISSHD: &str = env!("CARGO_BIN_EXE_noisshd");

/// Writing an executable while another test thread forks can leave the
/// forked child holding a write descriptor until it execs, and running the
/// file in that window fails with "Text file busy". Files that get executed
/// are written, and children spawned, under this lock.
static EXEC: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn exec_lock() -> std::sync::MutexGuard<'static, ()> {
    EXEC.lock().unwrap_or_else(|e| e.into_inner())
}

/// Copy an executable (under the lock).
fn copy_exe(from: &str, to: &Path) {
    let _g = exec_lock();
    std::fs::copy(from, to).unwrap();
}

/// Write an executable script (under the lock).
fn write_exe(path: &Path, body: &str) {
    let _g = exec_lock();
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Spawn under the lock (the fork must not overlap a write).
fn spawn(c: &mut Command) -> std::process::Child {
    let _g = exec_lock();
    c.spawn().unwrap()
}

/// Run to completion, capturing the output.
fn run(c: &mut Command) -> Output {
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    spawn(c).wait_with_output().unwrap()
}

struct Fixture {
    root: PathBuf,
    cfg: PathBuf,
    bin: PathBuf,
    port: u16,
}

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let mut r = [0u8; 6];
        getrandom::fill(&mut r).unwrap();
        let name: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let root = std::env::temp_dir().join(format!("noissh-upgrade-{tag}-{name}"));
        let cfg = root.join("cfg");
        let bin = root.join("bin");
        std::fs::create_dir_all(cfg.join("noissh")).unwrap();
        std::fs::set_permissions(cfg.join("noissh"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        std::fs::write(cfg.join("noissh/authorized_keys"), "").unwrap();
        std::fs::set_permissions(
            cfg.join("noissh/authorized_keys"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        copy_exe(NOISSHD, &bin.join("noisshd"));
        Fixture {
            root,
            cfg,
            bin,
            port: free_udp_port(),
        }
    }

    fn daemon_path(&self) -> PathBuf {
        self.bin.join("noisshd")
    }

    fn addr(&self) -> SocketAddr {
        format!("127.0.0.1:{}", self.port).parse().unwrap()
    }

    fn listen_args(&self) -> Vec<String> {
        vec!["--listen".into(), format!("127.0.0.1:{}", self.port)]
    }

    fn env(&self, c: &mut Command) {
        c.env("XDG_CONFIG_HOME", &self.cfg)
            .env("NOISSH_SYSTEMCTL", "/bin/false");
    }

    /// Start the "old" daemon as a plain process; returns its pid once it
    /// answers. (Stopped by the fixture's Drop, like the daemons the upgrade
    /// starts in its place.)
    #[allow(clippy::zombie_processes)]
    fn start_daemon(&self) -> u32 {
        let mut c = Command::new(self.daemon_path());
        c.args(self.listen_args())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        self.env(&mut c);
        let child = spawn(&mut c);
        self.wait_key();
        child.id()
    }

    /// The host key the daemon answers with (waiting for it to come up).
    fn wait_key(&self) -> [u8; 32] {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match Client::probe_host_key(self.addr(), Duration::from_millis(500)) {
                Ok(k) => return k,
                Err(e) if Instant::now() > deadline => panic!("daemon never answered: {e}"),
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    }

    /// A staged copy of the current noisshd (the "new version").
    fn stage(&self) -> PathBuf {
        let d = self.root.join("stage");
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("noisshd");
        copy_exe(NOISSHD, &p);
        p
    }

    fn upgrade(&self, extra: &[&str], env: &[(&str, &str)]) -> Output {
        let mut c = Command::new(NOISSHD);
        c.arg("upgrade")
            .arg("--apply")
            .args(extra)
            .stdin(Stdio::null());
        self.env(&mut c);
        for (k, v) in env {
            c.env(k, v);
        }
        run(&mut c)
    }

    fn ak(&self) -> PathBuf {
        self.cfg.join("noissh/authorized_keys")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Stop every daemon started from this fixture's directories.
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

fn alive(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| !s.contains(") Z "))
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn inode(p: &Path) -> u64 {
    std::fs::metadata(p).unwrap().ino()
}

#[test]
fn preflight_failure_changes_nothing() {
    let f = Fixture::new("preflight");
    let pid = f.start_daemon();
    // 0.7 accepted a group-writable authorized_keys; 0.8+ refuses to start.
    std::fs::set_permissions(f.ak(), std::fs::Permissions::from_mode(0o664)).unwrap();
    let before = inode(&f.daemon_path());
    let staged = f.stage();
    let out = f.upgrade(
        &[
            "--binary",
            staged.to_str().unwrap(),
            "--pid",
            &pid.to_string(),
        ],
        &[],
    );
    let t = text(&out);
    assert_eq!(out.status.code(), Some(3), "{t}");
    assert!(t.contains("writable by group or others"), "{t}");
    assert!(
        t.contains(&format!("chmod go-w {}", f.ak().display())),
        "{t}"
    );
    assert!(t.contains("nothing was changed"), "{t}");
    // No swap, no backup, the old daemon untouched, the permissions too.
    assert_eq!(inode(&f.daemon_path()), before);
    assert!(!f.bin.join("noisshd.prev").exists());
    assert!(alive(pid));
    let mode = std::fs::metadata(f.ak()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o664);
}

#[test]
fn upgrade_fixes_permissions_restarts_and_keeps_the_host_key() {
    let f = Fixture::new("apply");
    let pid = f.start_daemon();
    let key = f.wait_key();
    std::fs::set_permissions(f.ak(), std::fs::Permissions::from_mode(0o664)).unwrap();
    let before = inode(&f.daemon_path());
    let staged = f.stage();
    let out = f.upgrade(
        &[
            "--binary",
            staged.to_str().unwrap(),
            "--pid",
            &pid.to_string(),
            "--fix-permissions",
        ],
        &[],
    );
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    // Permissions fixed and reported.
    let mode = std::fs::metadata(f.ak()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode & 0o022, 0, "{t}");
    assert!(t.contains("fixed:     chmod go-w"), "{t}");
    // The binary the daemon ran was replaced (atomically: a new inode), and
    // the previous one kept.
    assert_ne!(inode(&f.daemon_path()), before);
    assert!(f.bin.join("noisshd.prev").exists());
    // Restarted: the old process is gone, a new one answers, same host key.
    assert!(!alive(pid), "{t}");
    assert_eq!(f.wait_key(), key);
    assert!(t.contains("host key:  unchanged"), "{t}");
    assert!(t.contains("noisshd upgraded:"), "{t}");
}

#[test]
fn a_new_binary_that_fails_to_start_is_rolled_back() {
    let f = Fixture::new("rollback");
    let pid = f.start_daemon();
    let key = f.wait_key();
    let original = std::fs::read(f.daemon_path()).unwrap();
    // A "new version" that passes the preflight (it delegates --check to the
    // real binary) and reports a version, but exits at once when started.
    let d = f.root.join("stage");
    std::fs::create_dir_all(&d).unwrap();
    let broken = d.join("noisshd");
    write_exe(
        &broken,
        &format!(
            "#!/bin/sh\ncase \"$1\" in\n  --check) exec {NOISSHD} \"$@\" ;;\n  -V) echo \
             'noisshd 99.0.0' ;;\n  *) echo broken >&2; exit 1 ;;\nesac\n"
        ),
    );
    let out = f.upgrade(
        &[
            "--binary",
            broken.to_str().unwrap(),
            "--pid",
            &pid.to_string(),
            "--start-timeout",
            "3",
        ],
        &[],
    );
    let t = text(&out);
    assert_eq!(out.status.code(), Some(4), "{t}");
    assert!(t.contains("rolled back"), "{t}");
    // The previous binary is back in place and serving, with the same key.
    assert_eq!(std::fs::read(f.daemon_path()).unwrap(), original);
    assert_eq!(f.wait_key(), key);
}

#[test]
fn a_systemd_user_unit_is_found_and_restarted_through_systemctl() {
    let f = Fixture::new("systemd");
    // A fake systemctl: the unit's state lives in files.
    let sd = f.root.join("systemd");
    std::fs::create_dir_all(&sd).unwrap();
    let fake = f.root.join("systemctl");
    write_exe(
        &fake,
        r#"#!/bin/sh
S="$FAKE_SYSTEMD"
[ "$1" = --user ] && shift
echo "$@" >> "$S/calls"
case "$1" in
  show)
    [ "$2" = noisshd.service ] || { echo LoadState=not-found; exit 0; }
    if [ "$4" = KillMode ]; then
      [ -e "$S/reloaded" ] && echo KillMode=process || echo KillMode=control-group
      exit 0
    fi
    printf 'LoadState=loaded\nActiveState=active\nMainPID=%s\n' "$(cat "$S/pid")"
    printf 'ExecStart={ path=%s ; argv[]=%s %s ; ignore_errors=no }\n' \
      "$(cat "$S/exe")" "$(cat "$S/exe")" "$(cat "$S/args")" ;;
  restart)
    kill "$(cat "$S/pid")" 2>/dev/null
    sleep 0.3
    "$(cat "$S/exe")" $(cat "$S/args") >>"$S/log" 2>&1 &
    echo $! > "$S/pid" ;;
  daemon-reload) touch "$S/reloaded" ;;
  *) exit 1 ;;
esac
"#,
    );
    let pid = f.start_daemon();
    let key = f.wait_key();
    std::fs::write(sd.join("pid"), pid.to_string()).unwrap();
    std::fs::write(sd.join("exe"), f.daemon_path().to_str().unwrap()).unwrap();
    std::fs::write(sd.join("args"), f.listen_args().join(" ")).unwrap();

    let staged = f.stage();
    // No --pid: the daemon is found through the (fake) systemd user unit.
    let out = f.upgrade(
        &["--binary", staged.to_str().unwrap()],
        &[
            ("NOISSH_SYSTEMCTL", fake.to_str().unwrap()),
            ("FAKE_SYSTEMD", sd.to_str().unwrap()),
        ],
    );
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("systemd user unit noisshd.service"), "{t}");
    let calls = std::fs::read_to_string(sd.join("calls")).unwrap();
    assert!(calls.contains("restart noisshd.service"), "{calls}");
    // The unit stopped its whole control group (systemd's default), which
    // would end a session's tmux: a KillMode=process drop-in was added and
    // loaded before the restart.
    let dropin = f
        .cfg
        .join("systemd/user/noisshd.service.d/noissh-killmode.conf");
    let text = std::fs::read_to_string(&dropin).unwrap();
    assert!(text.contains("KillMode=process"), "{text}");
    let reload = calls.find("daemon-reload").expect("no daemon-reload");
    assert!(reload < calls.find("restart").unwrap(), "{calls}");
    assert!(t.contains("set KillMode=process"), "{t}");
    assert!(f.bin.join("noisshd.prev").exists());
    assert_eq!(f.wait_key(), key);
}

#[test]
fn check_reports_problems_and_fixes() {
    let f = Fixture::new("check");
    // Create the host key by starting (and stopping) the daemon once.
    let pid = f.start_daemon();
    let _ = Command::new("kill").arg(pid.to_string()).status();
    let check = || {
        let mut c = Command::new(NOISSHD);
        c.arg("--check").args(f.listen_args());
        f.env(&mut c);
        run(&mut c)
    };
    let ok = check();
    assert_eq!(ok.status.code(), Some(0), "{}", text(&ok));
    assert!(text(&ok).contains("pubkey "));

    std::fs::set_permissions(f.ak(), std::fs::Permissions::from_mode(0o664)).unwrap();
    let bad = check();
    assert_eq!(bad.status.code(), Some(3), "{}", text(&bad));
    assert!(text(&bad).contains(&format!("fix: chmod go-w {}", f.ak().display())));
}

#[test]
fn install_service_keeps_an_existing_unit() {
    let root = std::env::temp_dir().join(format!("noissh-install-service-{}", std::process::id()));
    let units = root.join("systemd/user");
    std::fs::create_dir_all(&units).unwrap();
    let mine = "[Service]\nExecStart=/opt/noisshd --listen 0.0.0.0:2222\n";
    std::fs::write(units.join("noisshd.service"), mine).unwrap();
    let install = |extra: &[&str]| {
        run(Command::new(NOISSHD)
            .arg("install-service")
            .arg("--no-auto-update")
            .args(extra)
            .env("XDG_CONFIG_HOME", &root)
            .env("NOISSH_SYSTEMCTL", "/bin/true")
            .stdin(Stdio::null()))
    };
    let out = install(&[]);
    assert!(out.status.success(), "{out:?}");
    let kept = std::fs::read_to_string(units.join("noisshd.service")).unwrap();
    assert_eq!(kept, mine, "the existing unit was rewritten");
    // ...but it gets the drop-in that keeps a session's tmux across restarts.
    let dropin = units.join("noisshd.service.d/noissh-killmode.conf");
    assert!(
        std::fs::read_to_string(&dropin)
            .unwrap()
            .contains("KillMode=process")
    );
    assert!(!units.join("noisshd-update.timer").exists());
    // --replace rewrites it with this binary.
    let out = install(&["--replace"]);
    assert!(out.status.success(), "{out:?}");
    let new = std::fs::read_to_string(units.join("noisshd.service")).unwrap();
    assert!(new.contains("--listen 0.0.0.0:51820"), "{new}");
    assert!(new.contains("KillMode=process"), "{new}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_upgrade_that_sees_another_configuration_changes_nothing() {
    let f = Fixture::new("otheruser");
    let pid = f.start_daemon();
    let key = f.wait_key();
    let original = std::fs::read(f.daemon_path()).unwrap();
    // Another user's configuration: its own host key, and a group-writable
    // authorized_keys that must not be "fixed" on the daemon's behalf.
    let other = f.root.join("other");
    std::fs::create_dir_all(other.join("noissh")).unwrap();
    std::fs::set_permissions(other.join("noissh"), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(other.join("noissh/authorized_keys"), "").unwrap();
    std::fs::set_permissions(
        other.join("noissh/authorized_keys"),
        std::fs::Permissions::from_mode(0o664),
    )
    .unwrap();
    let kg = run(Command::new(env!("CARGO_BIN_EXE_noissh-keygen"))
        .arg("--key")
        .arg(other.join("noissh/noisshd_key"))
        .stdin(Stdio::null()));
    assert!(kg.status.success(), "{}", text(&kg));
    let staged = f.stage();
    let out = f.upgrade(
        &[
            "--binary",
            staged.to_str().unwrap(),
            "--pid",
            &pid.to_string(),
            "--fix-permissions",
        ],
        &[("XDG_CONFIG_HOME", other.to_str().unwrap())],
    );
    let t = text(&out);
    assert_eq!(out.status.code(), Some(1), "{t}");
    assert!(t.contains("run the upgrade as the daemon's user"), "{t}");
    // Nothing changed: same binary, same process, other permissions untouched.
    assert_eq!(std::fs::read(f.daemon_path()).unwrap(), original);
    assert!(alive(pid), "{t}");
    assert_eq!(f.wait_key(), key);
    let mode = std::fs::metadata(other.join("noissh/authorized_keys"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o664, "{t}");
}
