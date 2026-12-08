#![forbid(unsafe_code)]
//! noisshd — the noissh server daemon.
//!
//! Modes:
//!   noisshd [--listen ADDR] [--key PATH] [--authorized-keys PATH] [--command CMD ...]
//!       Standalone daemon: persistent key, persistent authorized_keys.
//!   noisshd --one-shot --authorize <b64pub> [--bind ADDR] [--command CMD ...]
//!       one-shot: ephemeral key, trust the one given client key, bind an
//!       ephemeral UDP port, print the connect line, detach, serve one session.

use std::net::SocketAddr;
use std::process::exit;
use std::time::{Duration, Instant};

use auth::{AuthorizedKeys, PublicKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use noissh::config::{
    check_private_ownership, config_dir, load_authorized_keys, load_or_generate_keypair,
};
use noissh::server::{Server, ServerCore};
use noissh::{RuntimeError, serverctl, ssh};

fn main() {
    if let Err(e) = run() {
        eprintln!("noisshd: {e}");
        // Usage errors get the conventional exit status 2; everything else 1.
        exit(match e {
            RuntimeError::Usage(_) => 2,
            _ => 1,
        });
    }
}

struct Args {
    one_shot: bool,
    listen: Option<String>,
    bind: Option<String>,
    key: Option<String>,
    authorized_keys: Option<String>,
    authorize: Option<String>,
    command: Option<Vec<String>>,
    user: Option<String>,
    verbose: bool,
    check: bool,
}

fn print_help() {
    println!(
        "noisshd {ver} — the noissh server daemon

Usage:
  noisshd [--listen ADDR] [--key PATH] [--authorized-keys PATH] [--command CMD ...]
  noisshd --one-shot --authorize <b64pub> [--bind ADDR] [--command CMD ...]
  noisshd --check [--listen ADDR] [--key PATH] [--authorized-keys PATH]
  noisshd upgrade [--version vX.Y.Z] [--fix-permissions] [...]
  noisshd self-update [--when-idle]
  noisshd install-service [--listen ADDR] [--auto-update] [--replace]

Modes:
  standalone (default)  persistent key + authorized_keys; serves many sessions.
  --one-shot            ephemeral key, trust one client key, serve one session,
                        then exit. Used by the client's SSH bootstrap.

Options:
  --listen ADDR         UDP listen address (default 0.0.0.0:51820)
  --bind ADDR           one-shot: UDP bind address (default 0.0.0.0:0)
  --key PATH            server keypair path (standalone)
  --authorized-keys P   authorized client keys path (standalone); re-read when it
                        changes. Must not be writable by group or others
  --authorize B64       one-shot: the single client public key to trust
  --user NAME           drop sessions to this user (standalone; requires root).
                        File transfer, port and agent forwarding, and exec are
                        refused in this mode — prefer the SSH bootstrap for
                        multi-user.
  --command CMD ...     run CMD instead of a login shell (rest of argv). A
                        standalone daemon then serves only CMD: no exec, file
                        transfer or forwarding
  --check               check that the daemon would start with these options
                        (host key, authorized_keys permissions, address); print
                        the problems and the fixes; exit 0 if it would
  -v, --verbose         log session lifecycle events
  -h, --help            print this help and exit
  -V, --version         print the version and exit

Commands:
  upgrade               install a new signed release (or, with --apply, this
                        binary) over the running daemon: preflight, atomic
                        swap, restart, same-host-key check, automatic rollback
                        (noisshd upgrade --help)
  self-update           the same, unattended, when a newer release exists
                        (noisshd self-update --help)
  install-service       run noisshd as a systemd user service, optionally with
                        automatic updates (noisshd install-service --help)

Docs: https://github.com/gedigi/noissh#documentation",
        ver = env!("CARGO_PKG_VERSION"),
    );
}

fn parse_args() -> Args {
    let mut a = Args {
        one_shot: false,
        listen: None,
        bind: None,
        key: None,
        authorized_keys: None,
        authorize: None,
        command: None,
        user: None,
        verbose: false,
        check: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                exit(0);
            }
            "-V" | "--version" => {
                println!("noisshd {}", env!("CARGO_PKG_VERSION"));
                exit(0);
            }
            "--one-shot" => a.one_shot = true,
            "--check" => a.check = true,
            "-v" | "--verbose" => a.verbose = true,
            "--listen" => a.listen = Some(value(&mut it, "--listen")),
            "--bind" => a.bind = Some(value(&mut it, "--bind")),
            "--key" => a.key = Some(value(&mut it, "--key")),
            "--authorized-keys" => a.authorized_keys = Some(value(&mut it, "--authorized-keys")),
            "--authorize" => a.authorize = Some(value(&mut it, "--authorize")),
            "--user" => a.user = Some(value(&mut it, "--user")),
            "--command" => {
                // Remaining args form the command to run instead of a shell.
                a.command = Some(it.by_ref().collect());
            }
            // An unknown or mistyped option is an error, never ignored: a
            // daemon that skipped a misspelt `--user` or `--authorized-keys`
            // would start with weaker settings than its operator asked for.
            other => usage_exit(&format!("unknown option {other:?} (see noisshd --help)")),
        }
    }
    a
}

fn usage_exit(msg: &str) -> ! {
    eprintln!("noisshd: {msg}");
    exit(2);
}

/// The value of an option that takes one.
fn value(it: &mut impl Iterator<Item = String>, flag: &str) -> String {
    match it.next() {
        Some(v) if !v.is_empty() => v,
        _ => usage_exit(&format!("{flag} requires a value")),
    }
}

/// How often the standing daemon checks `authorized_keys` for changes.
const KEYS_RECHECK: Duration = Duration::from_secs(2);

/// What identifies a version of the authorized_keys file (to notice changes).
fn file_stamp(path: &std::path::Path) -> Option<(std::time::SystemTime, u64)> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len()))
}

fn run() -> Result<(), RuntimeError> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let sub = match argv.first().map(String::as_str) {
        Some("upgrade") => Some(serverctl::upgrade_cmd(&argv[1..])),
        Some("self-update") => Some(serverctl::self_update_cmd(&argv[1..])),
        Some("install-service") => Some(serverctl::install_service_cmd(&argv[1..])),
        _ => None,
    };
    if let Some(code) = sub {
        exit(code?);
    }
    let args = parse_args();
    if args.check {
        exit(serverctl::run_check(&serverctl::CheckArgs {
            listen: args.listen,
            key: args.key,
            authorized_keys: args.authorized_keys,
            user: args.user,
        }));
    }
    if args.one_shot {
        run_one_shot(args)
    } else {
        run_standalone(args)
    }
}

fn run_standalone(args: Args) -> Result<(), RuntimeError> {
    let dir = config_dir();
    let key_path = args
        .key
        .map(Into::into)
        .unwrap_or_else(|| dir.join("noisshd_key"));
    let ak_path = args
        .authorized_keys
        .map(Into::into)
        .unwrap_or_else(|| dir.join("authorized_keys"));

    // `--user` drops each session to another account, which only root can do.
    if let Some(user) = &args.user {
        if !nix::unistd::Uid::effective().is_root() {
            return Err(RuntimeError::Usage(format!(
                "--user {user} needs noisshd to run as root (it drops each session to that \
                 user). Run noisshd as {user} instead, without --user."
            )));
        }
        if !matches!(nix::unistd::User::from_name(user), Ok(Some(_))) {
            return Err(RuntimeError::Usage(format!(
                "--user: no such user {user:?}"
            )));
        }
    }

    let keypair = load_or_generate_keypair(&key_path)?;
    // Anyone who can write authorized_keys can log in: refuse a file (or a
    // directory) that someone else could change.
    check_private_ownership(&ak_path).map_err(|why| {
        RuntimeError::Usage(format!("refusing to use {}: {why}", ak_path.display()))
    })?;
    let authorized = load_authorized_keys(&ak_path)?;

    let listen_str = args.listen.as_deref().unwrap_or("0.0.0.0:51820");
    let listen: SocketAddr = listen_str.parse().map_err(|_| {
        RuntimeError::BadAddress(format!(
            "invalid --listen address {listen_str:?} (expected ADDR:PORT, e.g. 0.0.0.0:51820)"
        ))
    })?;

    let mut core = ServerCore::local(keypair.clone(), authorized);
    if let Some(cmd) = args.command {
        // A standing daemon given a command serves that command and nothing
        // else: remote commands, file transfer and forwarding are refused, or
        // the command would restrict nothing.
        core = core.with_command(cmd).with_restricted(true);
    }
    if args.user.is_some() {
        // Drop sessions to this user (requires running as root). File transfer,
        // agent forwarding, and remote-command exec are refused in this mode (see
        // ServerCore::privsep_active) since the driver itself does not drop.
        core = core.with_user(args.user);
    }
    let mut server = Server::bind(listen, core)?;
    eprintln!(
        "noisshd listening on {} (pubkey {})",
        server.local_addr()?,
        STANDARD.encode(&keypair.public)
    );
    if args.verbose {
        eprintln!("noisshd: verbose logging enabled");
    }
    let mut active = server.core().session_count();
    // For `noisshd self-update --when-idle`: how many sessions are open.
    serverctl::write_status(active);
    let mut stamp = file_stamp(&ak_path);
    let mut checked = Instant::now();
    loop {
        if !server.poll_once() {
            eprintln!("noisshd: fatal socket error; stopping");
            break;
        }
        // Pick up authorized_keys changes while running, so removing a key
        // revokes it (and ends its sessions) without a restart.
        if checked.elapsed() >= KEYS_RECHECK {
            checked = Instant::now();
            let now_stamp = file_stamp(&ak_path);
            if now_stamp != stamp {
                stamp = now_stamp;
                match check_private_ownership(&ak_path) {
                    Ok(()) => match load_authorized_keys(&ak_path) {
                        Ok(keys) => {
                            eprintln!(
                                "noisshd: reloaded {} ({} key(s))",
                                ak_path.display(),
                                keys.len()
                            );
                            server.core_mut().set_authorized_keys(keys);
                        }
                        Err(e) => eprintln!(
                            "noisshd: can't reload {}: {e}; keeping the previous keys",
                            ak_path.display()
                        ),
                    },
                    // Someone else can write the file now: trust none of it.
                    Err(why) => {
                        eprintln!(
                            "noisshd: {} changed but is not safe to use ({why}); \
                             authorizing no keys until that is fixed",
                            ak_path.display()
                        );
                        server.core_mut().set_authorized_keys(AuthorizedKeys::new());
                    }
                }
            }
        }
        let now = server.core().session_count();
        if now != active {
            if args.verbose {
                if now > active {
                    eprintln!("noisshd: session established ({now} active)");
                } else {
                    eprintln!("noisshd: session ended ({now} active)");
                }
            }
            active = now;
            serverctl::write_status(active);
        }
    }
    Ok(())
}

fn run_one_shot(args: Args) -> Result<(), RuntimeError> {
    // Ephemeral key; trust only the client key passed over the SSH channel.
    let keypair = noise_core::generate_keypair()?;
    let authorize_b64 = args.authorize.clone().ok_or_else(|| {
        RuntimeError::Usage(
            "--one-shot requires --authorize <base64-public-key> (it is normally launched by the \
             noissh client's SSH bootstrap, not by hand)"
                .to_string(),
        )
    })?;
    // Validate the client key up front (fail fast on a bad value).
    PublicKey::from_bytes(
        &STANDARD.decode(&authorize_b64).map_err(|_| {
            RuntimeError::Usage("--authorize value is not valid base64".to_string())
        })?,
    )?;

    let bind_str = args.bind.as_deref().unwrap_or("0.0.0.0:0");
    let bind: SocketAddr = bind_str.parse().map_err(|_| {
        RuntimeError::BadAddress(format!(
            "invalid --bind address {bind_str:?} (expected ADDR:PORT)"
        ))
    })?;

    // Build a fresh core (Server::bind consumes it, so we need one per attempt).
    let make_core = || -> Result<ServerCore, RuntimeError> {
        let mut authorized = AuthorizedKeys::new();
        let raw = STANDARD
            .decode(&authorize_b64)
            .map_err(|_| RuntimeError::BadKeyFile)?;
        authorized.add(PublicKey::from_bytes(&raw)?, "ssh-bootstrap");
        let mut core = ServerCore::local(keypair.clone(), authorized);
        if let Some(cmd) = &args.command {
            core = core.with_command(cmd.clone());
        }
        Ok(core)
    };

    // Bind the requested port; if it's already taken (e.g. a concurrent session),
    // fall back to an ephemeral port so the bootstrap still succeeds. The actual
    // port is reported in the connect line, so the client always reaches us.
    let mut server = match Server::bind(bind, make_core()?) {
        Ok(s) => s,
        Err(_) if bind.port() != 0 => {
            let eph: SocketAddr = "0.0.0.0:0".parse().unwrap();
            Server::bind(eph, make_core()?)?
        }
        Err(e) => return Err(e),
    };
    let port = server.local_addr()?.port();

    // Announce our version (so a newer client can offer to upgrade an older
    // remote), then hand the port + pubkey back over SSH and detach. The connect
    // line is printed last so it remains the final parseable line.
    println!("{}", ssh::version_line(env!("CARGO_PKG_VERSION")));
    println!("{}", ssh::connect_line(port, &keypair.public));
    use std::io::Write;
    std::io::stdout().flush().ok();
    ssh::daemonize()?;

    // Serve: exit if no client connects within the grace period, or once the
    // session's shell has exited.
    let grace = Duration::from_secs(60);
    let start = Instant::now();
    loop {
        if !server.poll_once() {
            break;
        }
        if server.core().all_done() {
            for _ in 0..20 {
                server.poll_once(); // flush the exit notice
            }
            break;
        }
        if server.core().session_count() == 0 && start.elapsed() > grace {
            break; // nobody connected
        }
    }
    Ok(())
}
