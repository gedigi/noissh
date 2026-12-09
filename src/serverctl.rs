//! `noisshd` management commands: `--check` (preflight), `upgrade`,
//! `self-update` and `install-service`, plus the status file the daemon keeps
//! for them (how many sessions it serves, for restarting only when idle).

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::RuntimeError;
use crate::config::{config_dir, load_or_generate_keypair, ownership_problems};
use crate::release;
use crate::upgrade::{self, Failure, Options};

// --- preflight -----------------------------------------------------------------

/// What a standing daemon would be started with (the subset `--check` needs).
pub struct CheckArgs {
    pub listen: Option<String>,
    pub key: Option<String>,
    pub authorized_keys: Option<String>,
    pub user: Option<String>,
}

/// `noisshd --check`: would the daemon start with this configuration? Prints
/// `pubkey <b64>`, then a `problem: ...` line per problem and a `fix: chmod
/// go-w <path>` line per permission problem that chmod fixes. Returns the exit
/// status: 0 when it would start, 3 when only chmod-fixable permission
/// problems stop it, 1 otherwise. Never creates anything (no new host key).
pub fn run_check(a: &CheckArgs) -> i32 {
    let dir = config_dir();
    let key_path: PathBuf = a
        .key
        .clone()
        .map(Into::into)
        .unwrap_or_else(|| dir.join("noisshd_key"));
    let ak_path: PathBuf = a
        .authorized_keys
        .clone()
        .map(Into::into)
        .unwrap_or_else(|| dir.join("authorized_keys"));
    let mut problems: Vec<String> = Vec::new();
    let mut fixes: Vec<PathBuf> = Vec::new();

    if key_path.exists() {
        match load_or_generate_keypair(&key_path) {
            Ok(kp) => println!("pubkey {}", STANDARD.encode(&kp.public)),
            Err(e) => problems.push(format!("host key {}: {e}", key_path.display())),
        }
    } else {
        problems.push(format!(
            "no host key at {} (a new one would be generated, and clients would see a changed \
             host key)",
            key_path.display()
        ));
    }

    let ownership = ownership_problems(&ak_path);
    for p in &ownership {
        problems.push(format!(
            "refusing to use {}: {}",
            ak_path.display(),
            p.message
        ));
        if p.chmod_fixes {
            fixes.push(p.path.clone());
        }
    }
    if ownership.is_empty()
        && let Err(e) = crate::config::load_authorized_keys(&ak_path)
    {
        problems.push(format!("can't read {}: {e}", ak_path.display()));
    }

    let listen = a.listen.as_deref().unwrap_or("0.0.0.0:51820");
    if listen.parse::<std::net::SocketAddr>().is_err() {
        problems.push(format!("invalid --listen address {listen:?}"));
    }
    if a.user.is_some() && !nix::unistd::Uid::effective().is_root() {
        problems.push("--user needs noisshd to run as root".to_string());
    }

    for p in &problems {
        println!("problem: {p}");
    }
    for f in &fixes {
        println!("fix: chmod go-w {}", f.display());
    }
    if problems.is_empty() {
        println!("noisshd {}: configuration OK", env!("CARGO_PKG_VERSION"));
        0
    } else if fixes.len() == problems.len() {
        3
    } else {
        1
    }
}

// --- status file ---------------------------------------------------------------

/// Where a standing daemon records its pid and session count.
pub fn status_path() -> PathBuf {
    config_dir().join("noisshd.status")
}

/// Record the daemon's pid and session count (best-effort).
pub fn write_status(sessions: usize) {
    let text = format!("pid {}\nsessions {sessions}\n", std::process::id());
    let path = status_path();
    let tmp = path.with_extension("status.tmp");
    if std::fs::write(&tmp, text).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
}

/// The session count the daemon `pid` last recorded, if it did.
pub fn read_sessions(pid: u32) -> Option<usize> {
    let text = std::fs::read_to_string(status_path()).ok()?;
    let mut rec_pid = None;
    let mut sessions = None;
    for line in text.lines() {
        match line.split_once(' ') {
            Some(("pid", v)) => rec_pid = v.trim().parse::<u32>().ok(),
            Some(("sessions", v)) => sessions = v.trim().parse::<usize>().ok(),
            _ => {}
        }
    }
    (rec_pid == Some(pid)).then_some(sessions).flatten()
}

// --- upgrade -------------------------------------------------------------------

fn usage(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::Usage(msg.into())
}

pub const UPGRADE_HELP: &str = "\
Usage:
  noisshd upgrade [--version vX.Y.Z] [options]   download, verify and install a release
  noisshd upgrade --apply [--binary PATH] [options]
                                       install an already verified binary (default:
                                       this one) over the running daemon

Finds the running daemon (systemd unit, or --pid), checks that the new
version accepts its configuration, swaps the binary atomically (keeping the
old one as <name>.prev), restarts it, confirms it answers with the same host
key, and rolls back if it doesn't. A systemd unit without KillMode=process
first gets a drop-in setting it, so the restart doesn't end a tmux or screen
started from a session.

Options:
  --fix-permissions   fix group/other-writable authorized_keys (chmod go-w)
  --pid N             the daemon's process id (a daemon not run by systemd)
  --unit NAME         systemd unit to look for (default noisshd.service)
  --dry-run           report what would happen; change nothing
  --allow-downgrade   allow installing an older version
  --or-install PATH   with no daemon running, install the binary at PATH
  --start-timeout S   seconds the restarted daemon has to answer (default 15)
  -h, --help          print this help";

/// `noisshd upgrade ...`. Returns the exit status.
pub fn upgrade_cmd(args: &[String]) -> Result<i32, RuntimeError> {
    let mut apply = false;
    let mut binary: Option<PathBuf> = None;
    let mut version: Option<String> = None;
    let mut opts = Options::new(PathBuf::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .cloned()
                .ok_or_else(|| usage(format!("{a} requires a value")))
        };
        match a.as_str() {
            "--apply" => apply = true,
            "--binary" => binary = Some(val()?.into()),
            "--version" => version = Some(val()?),
            "--fix-permissions" => opts.fix_permissions = true,
            "--pid" => opts.pid = Some(val()?.parse().map_err(|_| usage("--pid takes a number"))?),
            "--unit" => opts.unit = val()?,
            "--dry-run" => opts.dry_run = true,
            "--allow-downgrade" => opts.allow_downgrade = true,
            "--or-install" => opts.or_install = Some(val()?.into()),
            // How long the restarted daemon has to answer (default 15 s).
            "--start-timeout" => {
                let secs: u64 = val()?
                    .parse()
                    .map_err(|_| usage("--start-timeout takes seconds"))?;
                opts.start_timeout = Duration::from_secs(secs);
            }
            "-h" | "--help" => {
                println!("{UPGRADE_HELP}");
                return Ok(0);
            }
            other => return Err(usage(format!("upgrade: unknown option {other:?}"))),
        }
    }
    let _keep; // the verified download, alive until the upgrade is done
    opts.binary = if apply {
        match binary {
            Some(b) => b,
            None => std::env::current_exe()?,
        }
    } else {
        let v = download(version.as_deref())?;
        eprintln!("noisshd: verified noisshd v{} (signed release)", v.version);
        let b = v.noisshd.clone();
        _keep = v;
        b
    };
    Ok(run_apply(opts, std::io::stdin().is_terminal()))
}

/// Download and verify a release for this machine.
fn download(version: Option<&str>) -> Result<release::Verified, RuntimeError> {
    let key = release::pinned_key().map_err(RuntimeError::Usage)?;
    let target =
        release::local_target().ok_or_else(|| usage("no prebuilt releases for this platform"))?;
    let tag = version.map(|v| format!("v{}", v.trim_start_matches('v')));
    release::download_verified(&release::release_base(), tag.as_deref(), &target, key)
        .map_err(RuntimeError::Upgrade)
}

/// Run the upgrade engine with progress on stderr; asks before fixing
/// permissions when `interactive`. Returns the exit status: 0 done, 3 only
/// fixable permission problems stopped it, 4 rolled back, 1 otherwise.
pub fn run_apply(mut opts: Options, interactive: bool) -> i32 {
    let mut progress = |l: &str| eprintln!("noisshd: {l}");
    loop {
        match upgrade::apply(&opts, &mut progress) {
            Ok(report) => {
                if let Some(dir) = report.path.parent() {
                    update_client_binary(&opts.binary, dir);
                }
                println!("{report}");
                return 0;
            }
            Err(Failure::NeedsPermissionFix { problems, paths }) => {
                eprintln!("noisshd: the new version would refuse to start:");
                for p in &problems {
                    eprintln!("  - {p}");
                }
                let list = paths
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(" ");
                if interactive && !opts.dry_run && ask(&format!("Fix it now (chmod go-w {list})?"))
                {
                    opts.fix_permissions = true;
                    continue;
                }
                eprintln!(
                    "noisshd: nothing was changed. Fix it with: chmod go-w {list} (or rerun with \
                     --fix-permissions)"
                );
                return 3;
            }
            Err(Failure::DryRun(m)) => {
                println!("{m}");
                return 0;
            }
            Err(f @ Failure::RolledBack(_)) => {
                eprintln!("noisshd: upgrade failed: {f}");
                return 4;
            }
            Err(f) => {
                eprintln!("noisshd: upgrade failed: {f}");
                return 1;
            }
        }
    }
}

/// Replace a `noissh` client next to the upgraded daemon with the one shipped
/// beside the new `noisshd`, if both exist (best-effort; no restart needed).
fn update_client_binary(new_noisshd: &Path, install_dir: &Path) {
    let Some(src_dir) = new_noisshd.parent() else {
        return;
    };
    let src = src_dir.join("noissh");
    let dst = install_dir.join("noissh");
    if src.exists() && dst.exists() && src != dst {
        match upgrade::install_atomically(&src, &dst) {
            Ok(()) => eprintln!("noisshd: updated {}", dst.display()),
            Err(e) => eprintln!("noisshd: couldn't update {}: {e}", dst.display()),
        }
    }
}

/// Ask a yes/no question on the terminal (default yes).
fn ask(question: &str) -> bool {
    use std::io::{BufRead, Write};
    eprint!("{question} [Y/n] ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    !matches!(line.trim(), "n" | "N" | "no" | "No" | "NO")
}

// --- self-update -----------------------------------------------------------------

pub const SELF_UPDATE_HELP: &str = "\
Usage: noisshd self-update [--when-idle] [--force-after HOURS] [--unit NAME]

Check for a newer signed release; if there is one, verify it, check that it
accepts the running daemon's configuration, install it and restart the
daemon (rolling back if it doesn't come up). Run by the noisshd-update timer
that `noisshd install-service --auto-update` sets up.

  --when-idle          restart only with no sessions open; otherwise try again
                       next time
  --force-after HOURS  with --when-idle, install anyway once a release has
                       waited this long (default 12): clients reconnect on
                       their own
  --unit NAME          systemd unit to upgrade (default noisshd.service)";

/// Where self-update remembers since when a release has been waiting.
fn pending_path() -> PathBuf {
    config_dir().join("self-update.pending")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Whether a busy daemon should be restarted anyway: `pending` is
/// `(version, first_seen_secs)` of the release waiting to be installed.
pub fn should_restart(
    sessions: Option<usize>,
    when_idle: bool,
    pending_since: u64,
    now: u64,
    force_after: Duration,
) -> bool {
    !when_idle
        || sessions.unwrap_or(0) == 0
        || now.saturating_sub(pending_since) >= force_after.as_secs()
}

/// `noisshd self-update ...`. Returns the exit status.
pub fn self_update_cmd(args: &[String]) -> Result<i32, RuntimeError> {
    let mut when_idle = false;
    let mut force_after = Duration::from_secs(12 * 3600);
    let mut unit = "noisshd.service".to_string();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--when-idle" => when_idle = true,
            "--force-after" => {
                let h: u64 = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| usage("--force-after takes a number of hours"))?;
                force_after = Duration::from_secs(h * 3600);
            }
            "--unit" => {
                unit = it
                    .next()
                    .cloned()
                    .ok_or_else(|| usage("--unit needs a name"))?
            }
            "-h" | "--help" => {
                println!("{SELF_UPDATE_HELP}");
                return Ok(0);
            }
            other => return Err(usage(format!("self-update: unknown option {other:?}"))),
        }
    }
    let running = upgrade::locate(&unit, None).map_err(RuntimeError::Upgrade)?;
    let current = upgrade::binary_version(&running.exe).unwrap_or_else(|| "0".to_string());
    let v = download(None)?;
    if !release::is_older(&current, &v.version) {
        let _ = std::fs::remove_file(pending_path());
        println!("noisshd: up to date (v{current})");
        return Ok(0);
    }
    // Since when has this release been waiting?
    let since = std::fs::read_to_string(pending_path())
        .ok()
        .and_then(|t| {
            let (ver, at) = t.trim().split_once(' ')?;
            (ver == v.version).then(|| at.parse().ok()).flatten()
        })
        .unwrap_or_else(|| {
            let now = now_secs();
            let _ = std::fs::write(pending_path(), format!("{} {now}\n", v.version));
            now
        });
    let sessions = read_sessions(running.pid);
    if !should_restart(sessions, when_idle, since, now_secs(), force_after) {
        println!(
            "noisshd: v{} is available; {} session(s) open, installing when idle (or after {} h)",
            v.version,
            sessions.unwrap_or(0),
            force_after.as_secs() / 3600
        );
        return Ok(0);
    }
    let mut opts = Options::new(v.noisshd.clone());
    opts.unit = unit;
    let code = run_apply(opts, false);
    if code == 0 {
        let _ = std::fs::remove_file(pending_path());
    }
    Ok(code)
}

// --- install-service ---------------------------------------------------------------

pub const INSTALL_SERVICE_HELP: &str = "\
Usage: noisshd install-service [--listen ADDR] [--auto-update | --no-auto-update] [--replace]

Install and start noisshd as a systemd user service running this binary
(~/.config/systemd/user/noisshd.service; an existing one is kept unless
--replace is given). The unit sets KillMode=process (a kept one gets a
drop-in that does), so a restart doesn't end a tmux or screen started from
a session. With --auto-update, also install a timer that runs
`noisshd self-update --when-idle` every hour: new signed releases are
verified, checked against the configuration and installed, with automatic
rollback; a daemon with open sessions is restarted once they close, or after
12 hours. Without either flag you are asked (on a terminal).";

/// The systemd user unit directory (`$XDG_CONFIG_HOME/systemd/user`).
pub fn systemd_user_dir() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config")
        });
    base.join("systemd/user")
}

pub fn service_unit(exe: &Path, listen: &str) -> String {
    format!(
        "[Unit]\n\
         Description=noissh server daemon\n\
         Documentation=https://github.com/gedigi/noissh\n\
         After=network-online.target\n\
         \n\
         [Service]\n\
         ExecStart={} --listen {listen}\n\
         # Stop only noisshd on restart: programs started from sessions\n\
         # (tmux, screen, nohup jobs) keep running.\n\
         KillMode=process\n\
         Restart=on-failure\n\
         RestartSec=2\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        exe.display()
    )
}

pub fn update_service_unit(exe: &Path) -> String {
    format!(
        "[Unit]\n\
         Description=noisshd self-update (signed releases only)\n\
         Documentation=https://github.com/gedigi/noissh\n\
         After=network-online.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart={} self-update --when-idle\n",
        exe.display()
    )
}

pub const UPDATE_TIMER_UNIT: &str = "\
[Unit]
Description=Check for noisshd updates every hour

[Timer]
OnBootSec=10min
OnUnitActiveSec=1h
RandomizedDelaySec=15min
Persistent=true

[Install]
WantedBy=timers.target
";

/// `noisshd install-service ...`. Returns the exit status.
pub fn install_service_cmd(args: &[String]) -> Result<i32, RuntimeError> {
    let mut listen = "0.0.0.0:51820".to_string();
    let mut auto_update: Option<bool> = None;
    let mut replace = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--listen" => {
                listen = it
                    .next()
                    .cloned()
                    .ok_or_else(|| usage("--listen needs an address"))?
            }
            "--auto-update" => auto_update = Some(true),
            "--no-auto-update" => auto_update = Some(false),
            "--replace" => replace = true,
            "-h" | "--help" => {
                println!("{INSTALL_SERVICE_HELP}");
                return Ok(0);
            }
            other => return Err(usage(format!("install-service: unknown option {other:?}"))),
        }
    }
    if listen.parse::<std::net::SocketAddr>().is_err() {
        return Err(usage(format!("invalid --listen address {listen:?}")));
    }
    let auto_update = match auto_update {
        Some(v) => v,
        None if std::io::stdin().is_terminal() => ask_no(
            "Install new noisshd releases automatically (signed releases only, restarts when \
             idle)?",
        ),
        None => false,
    };
    if auto_update {
        release::pinned_key().map_err(RuntimeError::Usage)?;
    }
    let exe = std::env::current_exe()?;
    let dir = systemd_user_dir();
    std::fs::create_dir_all(&dir)?;
    let unit = dir.join("noisshd.service");
    if unit.exists() && !replace {
        // An existing unit (its own flags, its own binary path) is kept: the
        // upgrade and self-update find the binary through it.
        println!(
            "kept the existing {} (--replace to rewrite it)",
            unit.display()
        );
        upgrade::keep_session_programs("noisshd.service", true, &mut |m| println!("{m}"));
    } else {
        std::fs::write(&unit, service_unit(&exe, &listen))?;
        println!("wrote {}", unit.display());
    }
    if auto_update {
        std::fs::write(
            dir.join("noisshd-update.service"),
            update_service_unit(&exe),
        )?;
        std::fs::write(dir.join("noisshd-update.timer"), UPDATE_TIMER_UNIT)?;
        println!(
            "wrote {} and noisshd-update.timer",
            dir.join("noisshd-update.service").display()
        );
    }
    let run = |args: &[&str]| -> Result<(), RuntimeError> {
        let st = std::process::Command::new(upgrade::systemctl_program())
            .arg("--user")
            .args(args)
            .status()?;
        if st.success() {
            Ok(())
        } else {
            Err(RuntimeError::Upgrade(format!(
                "systemctl --user {} failed",
                args.join(" ")
            )))
        }
    };
    run(&["daemon-reload"])?;
    run(&["enable", "--now", "noisshd.service"])?;
    if auto_update {
        run(&["enable", "--now", "noisshd-update.timer"])?;
        println!("automatic updates: on (noisshd-update.timer, hourly)");
    } else {
        println!(
            "automatic updates: off (enable later with: noisshd install-service --auto-update)"
        );
    }
    println!(
        "noisshd runs as a systemd user service. To keep it running while you're logged out: \
         sudo loginctl enable-linger \"$USER\""
    );
    Ok(0)
}

/// Ask a yes/no question on the terminal (default no).
fn ask_no(question: &str) -> bool {
    use std::io::{BufRead, Write};
    eprint!("{question} [y/N] ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim(), "y" | "Y" | "yes" | "Yes" | "YES")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busy_daemons_wait_until_idle_or_the_deadline() {
        let h = |n: u64| Duration::from_secs(n * 3600);
        // Not asked to wait: restart.
        assert!(should_restart(Some(3), false, 0, 0, h(12)));
        // Idle: restart.
        assert!(should_restart(Some(0), true, 0, 0, h(12)));
        assert!(should_restart(None, true, 0, 0, h(12)));
        // Busy, release new: wait.
        assert!(!should_restart(Some(2), true, 1000, 1000 + 3600, h(12)));
        // Busy, but waiting longer than the deadline: restart.
        assert!(should_restart(Some(2), true, 1000, 1000 + 12 * 3600, h(12)));
    }

    #[test]
    fn units_run_this_binary() {
        let exe = Path::new("/home/u/.local/bin/noisshd");
        let s = service_unit(exe, "0.0.0.0:51820");
        assert!(s.contains("ExecStart=/home/u/.local/bin/noisshd --listen 0.0.0.0:51820\n"));
        // A restart stops only the daemon: a session's tmux keeps running.
        assert!(s.contains("\nKillMode=process\n"), "{s}");
        let u = update_service_unit(exe);
        assert!(u.contains("ExecStart=/home/u/.local/bin/noisshd self-update --when-idle\n"));
        assert!(UPDATE_TIMER_UNIT.contains("OnUnitActiveSec=1h"));
    }
}
