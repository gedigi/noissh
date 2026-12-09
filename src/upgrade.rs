//! Upgrading a running `noisshd` in place.
//!
//! [`apply`] installs a new, already verified `noisshd` binary over the one
//! the running daemon was started from:
//!
//! 1. **Locate** the running daemon: its systemd unit (user, then system:
//!    `ExecStart` and `MainPID`), or a process given by pid. The binary to
//!    replace is the one it actually runs (`/proc/<pid>/exe`), not wherever
//!    an installer would guess.
//! 2. **Preflight**: run the new binary with `--check` and the daemon's own
//!    arguments. If it would refuse to start (most often: `authorized_keys`
//!    writable by group or others, which 0.8 refuses), report exactly why,
//!    fix permissions only when asked to, and otherwise stop with nothing
//!    changed.
//! 3. **Swap** atomically: the old binary is kept as `<name>.prev`, the new
//!    one is written next to it and renamed over it.
//! 4. **Restart** through systemd (`systemctl restart`), or, for a daemon not
//!    under systemd, by stopping it and starting the same command line.
//! 5. **Confirm** the new daemon answers on its address with the **same host
//!    key** (a handshake probe that reveals nothing of ours), and **roll
//!    back** to the previous binary automatically if it doesn't.
//!
//! Sessions: the restart ends them. Clients reconnect on their own: the new
//! process derives the same stateless-reset key from the host key, so a
//! client learns at once that its connection is gone (see
//! `quic::server_endpoint_config`) and an interactive client opens a new one
//! (a new shell: running shells end with the old process). Programs started
//! from a session that detach from it (tmux, screen) keep running: before a
//! systemd restart, a unit that would stop its whole control group gets a
//! `KillMode=process` drop-in (see [`keep_session_programs`]).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

/// How the running daemon is supervised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Supervisor {
    /// A systemd unit; `user` for `systemctl --user`.
    Systemd { unit: String, user: bool },
    /// A plain process: restarted by stopping it and starting its command
    /// line again.
    Process,
}

/// The daemon to upgrade.
#[derive(Debug, Clone)]
pub struct Running {
    /// The binary it runs (to be replaced).
    pub exe: PathBuf,
    /// Its arguments (without argv[0]).
    pub args: Vec<String>,
    pub pid: u32,
    pub supervisor: Supervisor,
}

/// The `systemctl` program (`$NOISSH_SYSTEMCTL` in tests).
pub fn systemctl_program() -> String {
    systemctl()
}

fn systemctl() -> String {
    std::env::var("NOISSH_SYSTEMCTL").unwrap_or_else(|_| "systemctl".to_string())
}

fn systemctl_cmd(user: bool) -> Command {
    let mut c = Command::new(systemctl());
    if user {
        c.arg("--user");
    }
    c
}

/// The properties `systemctl show` prints for `unit`, if it is loaded.
fn unit_properties(unit: &str, user: bool) -> Option<Vec<(String, String)>> {
    let out = systemctl_cmd(user)
        .args([
            "show",
            unit,
            "-p",
            "LoadState",
            "-p",
            "ActiveState",
            "-p",
            "MainPID",
        ])
        .args(["-p", "ExecStart"])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Some(
        text.lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    )
}

fn prop<'a>(props: &'a [(String, String)], key: &str) -> Option<&'a str> {
    props
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// The argv of a systemd `ExecStart` property value, as `systemctl show`
/// prints it: `{ path=/x/noisshd ; argv[]=/x/noisshd --listen 0.0.0.0:51820 ;
/// ignore_errors=no ; ... }`.
pub fn parse_exec_start(value: &str) -> Option<Vec<String>> {
    let start = value.find("argv[]=")? + "argv[]=".len();
    let rest = &value[start..];
    let end = rest.find(" ;").unwrap_or(rest.len());
    let argv: Vec<String> = rest[..end].split_whitespace().map(str::to_string).collect();
    (!argv.is_empty()).then_some(argv)
}

/// The binary a process runs.
fn process_exe(pid: u32) -> Option<PathBuf> {
    let p = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    // A binary replaced on disk since it started reads "<path> (deleted)".
    let s = p.to_string_lossy();
    Some(PathBuf::from(s.strip_suffix(" (deleted)").unwrap_or(&s)))
}

/// A process's arguments (without argv[0]).
fn process_args(pid: u32) -> Option<Vec<String>> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let mut parts: Vec<String> = raw
        .split(|b| *b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect();
    if parts.is_empty() {
        return None;
    }
    parts.remove(0);
    Some(parts)
}

fn pid_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
        && std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .map(|s| !s.contains(") Z "))
            .unwrap_or(false)
}

/// Find the running daemon: an active systemd unit `unit` (user scope, then
/// system), or the process `pid` when given.
pub fn locate(unit: &str, pid: Option<u32>) -> Result<Running, String> {
    for user in [true, false] {
        let Some(props) = unit_properties(unit, user) else {
            continue;
        };
        if prop(&props, "LoadState") != Some("loaded")
            || prop(&props, "ActiveState") != Some("active")
        {
            continue;
        }
        let main: u32 = prop(&props, "MainPID")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if main == 0 || pid.is_some_and(|p| p != main) {
            continue;
        }
        let argv = prop(&props, "ExecStart")
            .and_then(parse_exec_start)
            .ok_or_else(|| format!("can't read ExecStart of {unit}"))?;
        // The binary it really runs (ExecStart may name a symlink).
        let exe = process_exe(main).unwrap_or_else(|| PathBuf::from(&argv[0]));
        return Ok(Running {
            exe,
            args: argv[1..].to_vec(),
            pid: main,
            supervisor: Supervisor::Systemd {
                unit: unit.to_string(),
                user,
            },
        });
    }
    let pid = match pid {
        Some(p) => p,
        None => match standing_daemons().as_slice() {
            [p] => *p,
            [] => {
                return Err(format!(
                    "no running noisshd was found (no active {unit} systemd unit, user or \
                     system, and no standing noisshd process of this user)"
                ));
            }
            many => {
                return Err(format!(
                    "several noisshd processes run ({}); say which with --pid",
                    many.iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        },
    };
    if !pid_alive(pid) {
        return Err(format!("no process {pid}"));
    }
    let exe = process_exe(pid).ok_or_else(|| format!("can't read /proc/{pid}/exe"))?;
    let args = process_args(pid).ok_or_else(|| format!("can't read /proc/{pid}/cmdline"))?;
    if exe.file_name().is_none_or(|n| n != "noisshd") {
        return Err(format!("process {pid} runs {}, not noisshd", exe.display()));
    }
    if args.iter().any(|a| a == "--one-shot") {
        return Err(format!(
            "process {pid} is a one-shot server (it ends with its session); nothing to restart"
        ));
    }
    Ok(Running {
        exe,
        args,
        pid,
        supervisor: Supervisor::Process,
    })
}

/// This user's standing noisshd processes (not one-shot servers, not
/// management commands such as this one).
pub fn standing_daemons() -> Vec<u32> {
    use std::os::unix::fs::MetadataExt;
    let me = nix::unistd::Uid::current().as_raw();
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return out;
    };
    for e in rd.flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == std::process::id() || e.metadata().map(|m| m.uid()).ok() != Some(me) {
            continue;
        }
        let is_noisshd = process_exe(pid)
            .and_then(|p| p.file_name().map(|n| n == "noisshd"))
            .unwrap_or(false);
        if !is_noisshd {
            continue;
        }
        let args = process_args(pid).unwrap_or_default();
        let management = args
            .first()
            .is_some_and(|a| matches!(a.as_str(), "upgrade" | "self-update" | "install-service"));
        if !management
            && !args.iter().any(|a| a == "--one-shot" || a == "--check")
            && pid_alive(pid)
        {
            out.push(pid);
        }
    }
    out.sort_unstable();
    out
}

/// The UDP address the daemon listens on (from `--listen`, default
/// `0.0.0.0:51820`), and where to probe it from this host.
pub fn listen_and_probe_addr(args: &[String]) -> Result<(SocketAddr, SocketAddr), String> {
    let mut listen = "0.0.0.0:51820".to_string();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--listen"
            && let Some(v) = it.next()
        {
            listen = v.clone();
        } else if a == "--command" {
            break; // the rest is the command
        }
    }
    let addr: SocketAddr = listen
        .parse()
        .map_err(|_| format!("can't parse the daemon's --listen {listen:?}"))?;
    let probe_ip = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    Ok((addr, SocketAddr::new(probe_ip, addr.port())))
}

/// What `noisshd --check` found.
#[derive(Debug, Default)]
pub struct Preflight {
    pub ok: bool,
    /// The daemon's host key (base64), if the key file loads.
    pub pubkey: Option<String>,
    pub problems: Vec<String>,
    /// Paths `chmod go-w` would fix.
    pub chmod_fixes: Vec<PathBuf>,
    /// The whole output, for the report.
    pub output: String,
}

/// Run `binary --check <args>`: would it start with this configuration?
pub fn preflight(binary: &Path, args: &[String]) -> Result<Preflight, String> {
    let out = Command::new(binary)
        .arg("--check")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("can't run {} --check: {e}", binary.display()))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let mut p = Preflight {
        ok: out.status.success(),
        output: text.clone(),
        ..Preflight::default()
    };
    for line in text.lines() {
        if let Some(k) = line.strip_prefix("pubkey ") {
            p.pubkey = Some(k.trim().to_string());
        } else if let Some(m) = line.strip_prefix("problem: ") {
            p.problems.push(m.to_string());
        } else if let Some(path) = line.strip_prefix("fix: chmod go-w ") {
            p.chmod_fixes.push(PathBuf::from(path.trim()));
        }
    }
    if !p.ok && p.problems.is_empty() {
        p.problems.push(format!(
            "{} --check failed: {}",
            binary.display(),
            text.trim()
        ));
    }
    Ok(p)
}

/// A binary's version, from `<binary> -V` (`noisshd 0.9.0`).
pub fn binary_version(binary: &Path) -> Option<String> {
    let out = Command::new(binary)
        .arg("-V")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .nth(1)
        .map(str::to_string)
}

/// Options for [`apply`].
#[derive(Debug, Clone)]
pub struct Options {
    /// The new binary to install.
    pub binary: PathBuf,
    /// systemd unit name to look for.
    pub unit: String,
    /// A daemon not under systemd: its pid.
    pub pid: Option<u32>,
    /// Fix group/other-writable permissions the preflight reports.
    pub fix_permissions: bool,
    /// Only report what would happen.
    pub dry_run: bool,
    /// How long the new daemon has to come up.
    pub start_timeout: Duration,
    /// Allow installing an older version.
    pub allow_downgrade: bool,
    /// With no daemon running, install the binary at this path instead
    /// (nothing to restart).
    pub or_install: Option<PathBuf>,
}

impl Options {
    pub fn new(binary: PathBuf) -> Self {
        Options {
            binary,
            unit: "noisshd.service".to_string(),
            pid: None,
            fix_permissions: false,
            dry_run: false,
            start_timeout: Duration::from_secs(15),
            allow_downgrade: false,
            or_install: None,
        }
    }
}

/// The outcome of a successful upgrade.
#[derive(Debug)]
pub struct Report {
    pub old_version: String,
    pub new_version: String,
    pub path: PathBuf,
    pub restarted: String,
    pub pubkey: String,
    pub fixed: Vec<PathBuf>,
    pub new_pid: u32,
}

impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "noisshd upgraded: {} -> {}",
            self.old_version, self.new_version
        )?;
        writeln!(
            f,
            "  binary:    {} (previous kept as {}.prev)",
            self.path.display(),
            self.path.display()
        )?;
        for p in &self.fixed {
            writeln!(f, "  fixed:     chmod go-w {}", p.display())?;
        }
        if self.new_pid == 0 {
            return write!(f, "  restarted: {}", self.restarted);
        }
        writeln!(f, "  preflight: configuration OK")?;
        writeln!(f, "  restarted: {} (pid {})", self.restarted, self.new_pid)?;
        write!(f, "  host key:  unchanged ({})", self.pubkey)
    }
}

/// Why an upgrade stopped, and what state it left.
#[derive(Debug)]
pub enum Failure {
    /// Nothing was changed.
    NotStarted(String),
    /// Nothing was changed: the new version would refuse to start until
    /// these group/other-writable paths are fixed (`chmod go-w`).
    NeedsPermissionFix {
        problems: Vec<String>,
        paths: Vec<PathBuf>,
    },
    /// A dry run: what would happen (nothing was changed).
    DryRun(String),
    /// The new daemon didn't come up; the previous binary is back and running.
    RolledBack(String),
    /// The new daemon didn't come up and the rollback failed too.
    RollbackFailed(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::NotStarted(m) => write!(f, "{m}\nnothing was changed"),
            Failure::NeedsPermissionFix { problems, paths } => write!(
                f,
                "the new version would refuse to start: {}\nfix with: chmod go-w {}\nnothing \
                 was changed",
                problems.join("; "),
                paths
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            Failure::DryRun(m) => write!(f, "{m}"),
            Failure::RolledBack(m) => write!(
                f,
                "{m}\nrolled back: the previous noisshd is reinstalled and running"
            ),
            Failure::RollbackFailed(m) => write!(f, "{m}"),
        }
    }
}

fn describe(r: &Running) -> String {
    match &r.supervisor {
        Supervisor::Systemd { unit, user: true } => format!("systemd user unit {unit}"),
        Supervisor::Systemd { unit, user: false } => format!("systemd unit {unit}"),
        Supervisor::Process => "process".to_string(),
    }
}

/// Install `opts.binary` over the running daemon (see the module docs).
/// `progress` receives a line per step.
pub fn apply(opts: &Options, progress: &mut dyn FnMut(&str)) -> Result<Report, Failure> {
    use Failure::NotStarted;
    let running = match locate(&opts.unit, opts.pid) {
        Ok(r) => r,
        Err(why) => match (&opts.or_install, opts.pid) {
            (Some(path), None) => return install_only(opts, path, &why, progress),
            _ => return Err(NotStarted(why)),
        },
    };
    progress(&format!(
        "running daemon: {} {} (pid {}, {})",
        running.exe.display(),
        running.args.join(" "),
        running.pid,
        describe(&running)
    ));
    let old_version = binary_version(&running.exe).unwrap_or_else(|| "?".to_string());
    let new_version = binary_version(&opts.binary).ok_or_else(|| {
        NotStarted(format!(
            "{} is not a working noisshd",
            opts.binary.display()
        ))
    })?;
    crate::release::check_not_older(&new_version, &old_version, opts.allow_downgrade)
        .map_err(NotStarted)?;
    let (_, probe_addr) = listen_and_probe_addr(&running.args).map_err(NotStarted)?;

    // Preflight with the new binary and the daemon's own arguments.
    let mut pre = preflight(&opts.binary, &running.args).map_err(NotStarted)?;
    same_daemon_key(probe_addr, pre.pubkey.as_deref(), progress)?;
    let mut fixed = Vec::new();
    if !pre.ok {
        let fixable = !pre.chmod_fixes.is_empty() && pre.problems.len() == pre.chmod_fixes.len();
        if fixable && !opts.fix_permissions {
            return Err(Failure::NeedsPermissionFix {
                problems: pre.problems,
                paths: pre.chmod_fixes,
            });
        }
        if !fixable {
            return Err(NotStarted(format!(
                "noisshd {new_version} would not start with this configuration:\n{}",
                pre.problems
                    .iter()
                    .map(|p| format!("  - {p}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            )));
        }
        for p in &pre.chmod_fixes {
            if !opts.dry_run {
                crate::config::remove_group_other_write(p)
                    .map_err(|e| NotStarted(format!("can't fix {}: {e}", p.display())))?;
            }
            progress(&format!("fixed permissions: chmod go-w {}", p.display()));
            fixed.push(p.clone());
        }
        if opts.dry_run {
            return Err(Failure::DryRun(format!(
                "dry run: would fix permissions, then replace {} ({old_version} -> {new_version}) \
                 and restart the {}",
                running.exe.display(),
                describe(&running)
            )));
        }
        pre = preflight(&opts.binary, &running.args).map_err(NotStarted)?;
        if !pre.ok {
            return Err(NotStarted(format!(
                "still failing after fixing permissions:\n{}",
                pre.problems.join("\n")
            )));
        }
    }
    let pubkey = pre
        .pubkey
        .clone()
        .ok_or_else(|| NotStarted("the preflight did not report the host key".into()))?;
    progress(&format!(
        "preflight: noisshd {new_version} accepts the configuration"
    ));
    if opts.dry_run {
        return Err(Failure::DryRun(format!(
            "dry run: would replace {} ({old_version} -> {new_version}) and restart the {}",
            running.exe.display(),
            describe(&running)
        )));
    }

    // Swap: keep the previous binary, rename the new one over it.
    let prev = sibling(&running.exe, "prev");
    std::fs::copy(&running.exe, &prev)
        .map_err(|e| NotStarted(format!("can't back up {}: {e}", running.exe.display())))?;
    install_atomically(&opts.binary, &running.exe)
        .map_err(|e| NotStarted(format!("can't replace {}: {e}", running.exe.display())))?;
    progress(&format!(
        "installed {} (previous kept as {})",
        running.exe.display(),
        prev.display()
    ));

    if let Supervisor::Systemd { unit, user } = &running.supervisor {
        keep_session_programs(unit, *user, progress);
    }
    match restart_and_confirm(&running, probe_addr, &pubkey, opts.start_timeout, progress) {
        Ok(new_pid) => Ok(Report {
            old_version,
            new_version,
            path: running.exe.clone(),
            restarted: describe(&running),
            pubkey,
            fixed,
            new_pid,
        }),
        Err(why) => {
            progress(&format!("{why}; rolling back"));
            if let Err(e) = install_atomically(&prev, &running.exe) {
                return Err(Failure::RollbackFailed(format!(
                    "{why}; restoring {} from {} failed: {e}",
                    running.exe.display(),
                    prev.display()
                )));
            }
            match restart_and_confirm(&running, probe_addr, &pubkey, opts.start_timeout, progress) {
                Ok(_) => Err(Failure::RolledBack(format!(
                    "noisshd {new_version} did not come up: {why}"
                ))),
                Err(e2) => Err(Failure::RollbackFailed(format!(
                    "noisshd {new_version} did not come up ({why}), and the previous version \
                     didn't either after the rollback ({e2}); the previous binary is back at {}",
                    running.exe.display()
                ))),
            }
        }
    }
}

/// No daemon runs: install the binary at `path` (keeping the previous one),
/// with nothing to restart.
fn install_only(
    opts: &Options,
    path: &Path,
    why: &str,
    progress: &mut dyn FnMut(&str),
) -> Result<Report, Failure> {
    use Failure::NotStarted;
    progress(&format!("{why}; installing without a restart"));
    let new_version = binary_version(&opts.binary).ok_or_else(|| {
        NotStarted(format!(
            "{} is not a working noisshd",
            opts.binary.display()
        ))
    })?;
    let old_version = binary_version(path).unwrap_or_else(|| "none".to_string());
    if path.exists() {
        crate::release::check_not_older(&new_version, &old_version, opts.allow_downgrade)
            .map_err(NotStarted)?;
    }
    if opts.dry_run {
        return Err(Failure::DryRun(format!(
            "dry run: no daemon running; would install {} ({old_version} -> {new_version})",
            path.display()
        )));
    }
    if let Some(dir) = path.parent() {
        crate::config::create_private_dir(dir)
            .or_else(|_| std::fs::create_dir_all(dir))
            .map_err(|e| NotStarted(format!("can't create {}: {e}", dir.display())))?;
    }
    if path.exists() {
        std::fs::copy(path, sibling(path, "prev"))
            .map_err(|e| NotStarted(format!("can't back up {}: {e}", path.display())))?;
    }
    install_atomically(&opts.binary, path)
        .map_err(|e| NotStarted(format!("can't install {}: {e}", path.display())))?;
    Ok(Report {
        old_version,
        new_version,
        path: path.to_path_buf(),
        restarted: "nothing (no daemon was running)".to_string(),
        pubkey: String::new(),
        fixed: Vec::new(),
        new_pid: 0,
    })
}

/// `<path>.<suffix>`.
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".");
    s.push(suffix);
    PathBuf::from(s)
}

/// Copy `from` next to `to` and rename it over `to` (atomic on one
/// filesystem: `to` is always either the old or the new binary).
pub fn install_atomically(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = sibling(to, &format!("new.{}", std::process::id()));
    std::fs::copy(from, &tmp)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    std::fs::rename(&tmp, to).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Check, before changing anything, that the running daemon answers with the
/// host key the preflight found: otherwise the preflight looked at another
/// configuration than the daemon's (an upgrade run as another user than the
/// daemon's, e.g. root for a system unit with `User=`), and neither its
/// verdict nor its permission fixes would apply to the daemon. A daemon that
/// can't be reached from here is not a reason to stop (the restart is still
/// confirmed against the key).
fn same_daemon_key(
    probe_addr: SocketAddr,
    pubkey: Option<&str>,
    progress: &mut dyn FnMut(&str),
) -> Result<(), Failure> {
    let Some(pubkey) = pubkey else {
        return Ok(());
    };
    match crate::client::Client::probe_host_key(probe_addr, Duration::from_secs(3)) {
        Ok(k) if STANDARD.encode(k) == pubkey => Ok(()),
        Ok(k) => Err(Failure::NotStarted(format!(
            "the running daemon answers with host key {}, but the configuration seen here has \
             {pubkey}: run the upgrade as the daemon's user, with its configuration directory",
            STANDARD.encode(k)
        ))),
        Err(e) => {
            progress(&format!(
                "note: couldn't reach the daemon on {probe_addr} before the upgrade ({e})"
            ));
            Ok(())
        }
    }
}

/// The name of the drop-in [`keep_session_programs`] writes.
pub const KILLMODE_DROPIN: &str = "noissh-killmode.conf";

/// Its contents.
pub const KILLMODE_DROPIN_TEXT: &str = "\
# Written by noisshd upgrade: stop only noisshd on restart, so programs
# started from noissh sessions (tmux, screen, nohup jobs) keep running.
[Service]
KillMode=process
";

/// Make sure restarting `unit` stops only the daemon. systemd's default
/// (`KillMode=control-group`) stops every process in the unit, and a session's
/// tmux or screen server stays in the daemon's control group even after it
/// detaches from the shell: the restart would end them, and an upgrade run
/// from a noissh session with them. A unit without `KillMode=process` gets a
/// drop-in that sets it, and systemd reloads its configuration, before the
/// restart. If that can't be done (e.g. a system unit, upgraded without root),
/// say what the restart will end and how to avoid it, and carry on.
pub fn keep_session_programs(unit: &str, user: bool, progress: &mut dyn FnMut(&str)) {
    let mode = systemctl_cmd(user)
        .args(["show", unit, "-p", "KillMode"])
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    let mode = mode.as_deref().and_then(|m| m.strip_prefix("KillMode="));
    if matches!(mode, Some("process") | Some("none")) {
        return;
    }
    let dir = if user {
        crate::serverctl::systemd_user_dir()
    } else {
        PathBuf::from("/etc/systemd/system")
    }
    .join(format!("{unit}.d"));
    let file = dir.join(KILLMODE_DROPIN);
    let written = std::fs::create_dir_all(&dir)
        .and_then(|_| std::fs::write(&file, KILLMODE_DROPIN_TEXT))
        .map_err(|e| e.to_string())
        .and_then(|_| {
            let st = systemctl_cmd(user)
                .arg("daemon-reload")
                .status()
                .map_err(|e| e.to_string())?;
            if st.success() {
                Ok(())
            } else {
                Err("systemctl daemon-reload failed".to_string())
            }
        });
    let scope = if user { "--user " } else { "" };
    match written {
        Ok(()) => progress(&format!(
            "set KillMode=process for {unit} ({}): the restart keeps programs started \
             from sessions (tmux, screen)",
            file.display()
        )),
        Err(e) => progress(&format!(
            "note: the restart will also end programs started from noissh sessions (tmux, \
             screen), because {unit} stops its whole control group, and {} can't be written \
             ({e}). To keep them in the future: systemctl {scope}edit {unit}, add \
             [Service] KillMode=process",
            file.display()
        )),
    }
}

/// Restart the daemon and wait until it answers with `pubkey`. Returns the
/// new pid.
fn restart_and_confirm(
    running: &Running,
    probe_addr: SocketAddr,
    pubkey: &str,
    timeout: Duration,
    progress: &mut dyn FnMut(&str),
) -> Result<u32, String> {
    let new_pid = restart(running)?;
    progress(&format!(
        "restarted ({}); waiting for it to answer",
        describe(running)
    ));
    let deadline = Instant::now() + timeout;
    let mut last = String::from("no answer");
    while Instant::now() < deadline {
        let pid = current_pid(running, new_pid);
        if pid.is_none_or(|p| !pid_alive(p)) {
            last = "the new daemon exited".to_string();
            std::thread::sleep(Duration::from_millis(200));
            continue;
        }
        match crate::client::Client::probe_host_key(probe_addr, Duration::from_secs(1)) {
            Ok(k) if STANDARD.encode(k) == pubkey => return Ok(pid.unwrap_or(0)),
            Ok(k) => {
                return Err(format!(
                    "the daemon on {probe_addr} answers with host key {}, expected {pubkey}",
                    STANDARD.encode(k)
                ));
            }
            Err(e) => last = format!("no answer on {probe_addr} ({e})"),
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(last)
}

/// The daemon's pid after a restart.
fn current_pid(running: &Running, spawned: u32) -> Option<u32> {
    match &running.supervisor {
        Supervisor::Systemd { unit, user } => {
            let props = unit_properties(unit, *user)?;
            if prop(&props, "ActiveState") != Some("active") {
                return None;
            }
            prop(&props, "MainPID")?.parse().ok().filter(|p| *p != 0)
        }
        Supervisor::Process => Some(spawned),
    }
}

/// Restart: through systemd, or stop the process and start its command line
/// again (detached, output appended to `<config>/noisshd.log`).
fn restart(running: &Running) -> Result<u32, String> {
    match &running.supervisor {
        Supervisor::Systemd { unit, user } => {
            let st = systemctl_cmd(*user)
                .args(["restart", unit])
                .status()
                .map_err(|e| format!("can't run systemctl: {e}"))?;
            if !st.success() {
                return Err(format!("systemctl restart {unit} failed"));
            }
            Ok(0)
        }
        Supervisor::Process => {
            if pid_alive(running.pid) {
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(running.pid as i32),
                    nix::sys::signal::Signal::SIGTERM,
                );
                let deadline = Instant::now() + Duration::from_secs(5);
                while pid_alive(running.pid) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(50));
                }
                if pid_alive(running.pid) {
                    let _ = nix::sys::signal::kill(
                        nix::unistd::Pid::from_raw(running.pid as i32),
                        nix::sys::signal::Signal::SIGKILL,
                    );
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            let log_path = crate::config::config_dir().join("noisshd.log");
            let log = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
                .map_err(|e| format!("can't open {}: {e}", log_path.display()))?;
            use std::os::unix::process::CommandExt;
            let child = Command::new(&running.exe)
                .args(&running.args)
                .stdin(Stdio::null())
                .stdout(log.try_clone().map_err(|e| e.to_string())?)
                .stderr(log)
                .process_group(0)
                .spawn()
                .map_err(|e| format!("can't start {}: {e}", running.exe.display()))?;
            Ok(child.id())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_start_argv_is_parsed() {
        let v = "{ path=/home/g/.local/bin/noisshd ; argv[]=/home/g/.local/bin/noisshd --listen \
                 0.0.0.0:51820 ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; \
                 pid=0 ; code=(null) ; status=0/0 }";
        assert_eq!(
            parse_exec_start(v).unwrap(),
            vec![
                "/home/g/.local/bin/noisshd".to_string(),
                "--listen".to_string(),
                "0.0.0.0:51820".to_string()
            ]
        );
        assert_eq!(parse_exec_start(""), None);
    }

    #[test]
    fn the_probe_address_follows_listen() {
        let (l, p) = listen_and_probe_addr(&[]).unwrap();
        assert_eq!(l.to_string(), "0.0.0.0:51820");
        assert_eq!(p.to_string(), "127.0.0.1:51820");
        let args: Vec<String> = ["--listen", "[::]:6000"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            listen_and_probe_addr(&args).unwrap().1.to_string(),
            "[::1]:6000"
        );
        let args: Vec<String> = ["--listen", "192.0.2.5:7000", "--command", "--listen", "x"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            listen_and_probe_addr(&args).unwrap().1.to_string(),
            "192.0.2.5:7000"
        );
    }
}
