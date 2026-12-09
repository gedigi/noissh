#![forbid(unsafe_code)]
//! noissh — the noissh client.
//!
//! Connecting:
//!   noissh [user@]host
//!       Try a direct UDP session to a standing noisshd (known_hosts TOFU); if
//!       nothing answers, automatically fall back to the SSH bootstrap below.
//!   noissh --ssh [user@]host [--server-cmd noisshd] [-- <ssh args>...]
//!       Force the SSH bootstrap: launch (and, if missing, install) noisshd over
//!       SSH, then run the session over QUIC.
//!   noissh --direct [--port N] [user@]host
//!       Direct only — never fall back to SSH.

use std::io::{IsTerminal, Read, Write};
use std::net::ToSocketAddrs;
use std::process::exit;
use std::time::Duration;

use auth::{KnownHosts, PublicKey};
use noissh::client::Client;
use noissh::config::{
    config_dir, config_file_path, load_config, load_known_hosts, load_or_generate_keypair,
    save_known_hosts,
};
use noissh::tty::{RawMode, Renderer, TtyWriter, terminal_size};
use noissh::{RuntimeError, notice, ssh, upgrade_remote};
use predict::DisplayMode;
use proto::XferRequest;

fn main() {
    if let Err(e) = run() {
        report_error(&e);
        // Usage errors get the conventional exit status 2; everything else 1.
        exit(match e {
            RuntimeError::Usage(_) => 2,
            _ => 1,
        });
    }
}

/// Print a user-facing error. Most variants are self-describing; a host-key
/// mismatch gets concrete recovery steps (it needs the known_hosts path, which
/// lives here in the binary, not in the library error).
fn report_error(e: &RuntimeError) {
    match e {
        RuntimeError::HostKeyMismatch(label) => {
            let kh = config_dir().join("known_hosts");
            eprintln!(
                "noissh: the host key for {label} has changed — this could be a man-in-the-middle, \
                 so the connection was aborted.\n  \
                 If you intentionally reinstalled or re-keyed the server, remove the line for \
                 {label} from {} and reconnect.\n  \
                 Otherwise, do not proceed until you trust the network path to the host.",
                kh.display()
            );
        }
        RuntimeError::Usage(m) => {
            eprintln!("noissh: {m}\nRun 'noissh --help' for all options.");
        }
        _ => eprintln!("noissh: {e}"),
    }
}

struct Args {
    ssh: bool,
    port: u16,
    target: Option<String>,
    server_cmd: String,
    ssh_args: Vec<String>,
    /// Local port forwards: (local_port, "host:port").
    local_forwards: Vec<(u16, String)>,
    /// Remote port forwards: (remote_port, "host:port").
    remote_forwards: Vec<(u16, String)>,
    /// Dynamic (SOCKS) forwards: (bind_addr, port).
    dynamic_forwards: Vec<(String, u16)>,
    /// A one-shot file transfer: (request, local path). Mutually exclusive with
    /// an interactive shell and port forwarding.
    transfer: Option<(proto::XferRequest, String)>,
    /// Forward the local SSH agent (`-A`).
    forward_agent: bool,
    /// Disable auto-installing noisshd on the remote during `--ssh` bootstrap.
    no_install: bool,
    /// Trailing positional command (ssh-style: `noissh host cmd args...`). Empty
    /// means an interactive shell.
    command: Vec<String>,
    /// Force a direct UDP connection only (never fall back to the SSH bootstrap).
    direct: bool,
    /// Pin the bootstrapped server's UDP port (so it can be opened in a firewall)
    /// instead of an ephemeral one.
    server_port: Option<u16>,
    /// Narrate the connection sequence (direct probe, handshake, bootstrap) to
    /// stderr — for diagnosing "hangs at connect" (usually a blocked UDP port).
    verbose: bool,
    /// `--forget-host HOST`: remove the pinned server key(s) for HOST and exit.
    forget_host: Option<String>,
    /// `--copy-id`: install our public key into the remote authorized_keys over
    /// SSH, then exit.
    copy_id: bool,
    /// `-N`: run no remote command (forwards only), like `ssh -N`.
    no_command: bool,
    /// `-T`: no TTY. Without a command this runs the login shell over plain
    /// pipes, reading stdin, as `ssh -T host` does.
    no_tty: bool,
    /// `-n`: give a remote command an empty stdin, like `ssh -n`.
    null_stdin: bool,
    /// `-F FILE`: the ssh config file to resolve host aliases from (also passed
    /// to `ssh` for the bootstrap).
    ssh_config: Option<String>,
    /// `--accept-new-host-key`: pin a direct server's key on first use
    /// without asking.
    accept_new_host_key: bool,
    /// `--upgrade-server`: upgrade the host's noisshd over SSH, then exit.
    upgrade_server: bool,
    /// `--fix-permissions`: let `--upgrade-server` fix a group/other-writable
    /// authorized_keys without asking.
    fix_permissions: bool,
    /// `--release vX.Y.Z`: the release `--upgrade-server` installs.
    release: Option<String>,
}

/// Parse a `-L` spec `LPORT:HOST:PORT` into (local_port, "HOST:PORT").
fn parse_forward(s: &str) -> Option<(u16, String)> {
    let (lport, target) = s.split_once(':')?;
    let port: u16 = lport.parse().ok()?;
    if target.is_empty() {
        return None;
    }
    Some((port, target.to_string()))
}

/// Parse a `-D` spec `[BIND:]PORT` into (bind_addr, port). Defaults to loopback.
fn parse_dynamic(s: &str) -> Option<(String, u16)> {
    match s.rsplit_once(':') {
        Some((bind, port)) if !bind.is_empty() => Some((bind.to_string(), port.parse().ok()?)),
        // ":1080" (empty bind) or a bare port → bind loopback.
        Some((_, port)) => Some(("127.0.0.1".to_string(), port.parse().ok()?)),
        None => Some(("127.0.0.1".to_string(), s.parse().ok()?)),
    }
}

/// What `-V`/`--version` print. Tools that run noissh in place of `ssh` check
/// the binary first: VS Code Remote-SSH runs `<remote.SSH.path> -V`, rejects
/// any output that doesn't match /OpenSSH/, and silently falls back to the
/// system `ssh`. So the line says noissh speaks ssh's command line, in words
/// that pass that check, without claiming to be a particular OpenSSH version.
fn version_line() -> String {
    format!(
        "noissh {} (OpenSSH-compatible command line)",
        env!("CARGO_PKG_VERSION")
    )
}

fn print_help() {
    println!(
        "noissh {ver} — resilient remote shell over the Noise Protocol

Usage:
  noissh [OPTIONS] [user@]host [command ...]
  noissh [OPTIONS] [user@]host -- <ssh args ...>

By default noissh tries a direct UDP session to a standing noisshd on the host
(trusting it on first use); if nothing answers it automatically bootstraps over
SSH, launching (and, if missing, installing) noisshd on the remote.

Anything after the host is run as a one-shot remote command (ssh-style), then
noissh exits with its status. Omit it for an interactive shell.

Options:
  --ssh                 force the SSH bootstrap (skip the direct probe)
  --direct              direct connection only; never fall back to SSH
  --port N              UDP port for the direct connection (default 51820)
  --server-port N       UDP port for the bootstrapped server (default: --port)
  --server-cmd CMD      remote server command for --ssh (default \"noisshd\")
  --no-install          do not auto-install noisshd on the remote if missing
  --accept-new-host-key trust a direct server's key on first use without asking
                        (otherwise you are shown the key and asked)
  -L LPORT:HOST:PORT    local port forward (repeatable)
  -R RPORT:HOST:PORT    remote port forward (repeatable)
  -D [BIND:]PORT        dynamic SOCKS forward (repeatable)
                        forwards run alongside a command if one is given;
                        otherwise the session is forward-only (no shell)
  -N                    no remote command or shell (forwards only), like ssh -N
  -T                    no TTY; without a command, run the login shell reading
                        stdin (like ssh -T host), with any forwards alongside
  -n                    give the remote command an empty stdin, like ssh -n
  --put LOCAL:REMOTE    upload LOCAL to REMOTE, then exit
  --get REMOTE:LOCAL    download REMOTE to LOCAL, then exit
  -A, --forward-agent   forward your local SSH agent to the shell session
  --copy-id             install your public key into the remote authorized_keys
                        over SSH (like ssh-copy-id), then exit
  --forget-host HOST    remove the pinned server key(s) for HOST, then exit
                        (recovers from an intentional server re-key)
  --upgrade-server      upgrade the host's noisshd over SSH, then exit: verify
                        the signed release here, check it accepts the daemon's
                        configuration, swap it in, restart the running daemon
                        (systemd or not), confirm its host key, roll back if
                        it doesn't come up
  --release vX.Y.Z      the release --upgrade-server installs (default: this
                        client's version)
  --fix-permissions     let --upgrade-server fix a group/other-writable
                        authorized_keys (chmod go-w) without asking
  -v, --verbose         narrate the connection sequence (diagnose connect hangs)
  -- <ssh args ...>     pass remaining args to ssh (only with the bootstrap)
  -h, --help            print this help and exit
  -V, --version         print the version and exit

ssh compatibility (so noissh can stand in for ssh, e.g. VS Code remote.SSH.path):
  -b -B -c -E -F -i -J -l -m -o -p   passed to ssh for the bootstrap (-F is also
                        used to resolve host aliases)
  -4 -6 -a -C -g -k -K -q -s -t -x -X -Y -y, -e CHAR   accepted, no effect

Examples:
  noissh user@host                 # interactive shell
  noissh user@host uname -a        # run one command, then exit
  noissh --ssh user@host           # force the SSH bootstrap
  noissh -L 8080:localhost:80 user@host   # options go before the host
  noissh -T -D 1080 user@host bash # a command with a SOCKS forward alongside

Note: options must come before the host; anything after the host is the remote
command.

Docs: https://github.com/gedigi/noissh#documentation",
        ver = env!("CARGO_PKG_VERSION"),
    );
}

/// Print a usage error and exit with the conventional status 2. Used for
/// command-line mistakes so they fail loudly instead of silently doing something
/// surprising (e.g. dropping a malformed forward and opening a shell instead).
fn usage_exit(msg: &str) -> ! {
    eprintln!("noissh: {msg}\nRun 'noissh --help' for all options.");
    exit(2);
}

/// Require a port-number value for `flag`, exiting with a usage error otherwise.
fn port_value(v: Option<String>, flag: &str) -> u16 {
    match v {
        Some(s) => s.parse::<u16>().ok().filter(|&p| p > 0).unwrap_or_else(|| {
            usage_exit(&format!("{flag} wants a port number (1-65535), got {s:?}"))
        }),
        None => usage_exit(&format!("{flag} requires a port number")),
    }
}

/// Require a string value for `flag`, exiting with a usage error otherwise.
fn string_value(v: Option<String>, flag: &str) -> String {
    v.unwrap_or_else(|| usage_exit(&format!("{flag} requires a value")))
}

fn parse_args() -> Args {
    // The optional config file supplies defaults; explicit flags override them.
    let cfg = load_config(&config_file_path());
    let mut a = Args {
        ssh: false,
        port: cfg.port.unwrap_or(51820),
        target: None,
        server_cmd: "noisshd".to_string(),
        ssh_args: Vec::new(),
        local_forwards: Vec::new(),
        remote_forwards: Vec::new(),
        dynamic_forwards: Vec::new(),
        transfer: None,
        forward_agent: false,
        no_install: false,
        command: Vec::new(),
        direct: false,
        server_port: None,
        verbose: false,
        forget_host: None,
        copy_id: false,
        no_command: false,
        no_tty: false,
        null_stdin: false,
        ssh_config: None,
        accept_new_host_key: false,
        upgrade_server: false,
        fix_permissions: false,
        release: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        // ssh-style: once the host is known, the rest is the remote command,
        // verbatim (so its own flags aren't parsed by noissh). `--` is still the
        // escape that introduces ssh passthrough args.
        if a.target.is_some() && arg != "--" {
            a.command.push(arg);
            a.command.extend(it.by_ref());
            break;
        }
        match arg.as_str() {
            "--help" => {
                print_help();
                exit(0);
            }
            "--version" => {
                println!("{}", version_line());
                exit(0);
            }
            "--ssh" => a.ssh = true,
            "--direct" => a.direct = true,
            "--verbose" => a.verbose = true,
            "--copy-id" => a.copy_id = true,
            "--forget-host" => a.forget_host = Some(string_value(it.next(), "--forget-host")),
            "--no-install" => a.no_install = true,
            "--accept-new-host-key" => a.accept_new_host_key = true,
            "--upgrade-server" => a.upgrade_server = true,
            "--fix-permissions" => a.fix_permissions = true,
            "--release" => a.release = Some(string_value(it.next(), "--release")),
            "--forward-agent" => a.forward_agent = true,
            "--port" => a.port = port_value(it.next(), "--port"),
            "--server-cmd" => a.server_cmd = string_value(it.next(), "--server-cmd"),
            "--server-port" => a.server_port = Some(port_value(it.next(), "--server-port")),
            "--put" => match it.next().as_deref().and_then(|s| s.split_once(':')) {
                Some((local, remote)) if !local.is_empty() && !remote.is_empty() => {
                    let size = std::fs::metadata(local).map(|m| m.len()).unwrap_or(0);
                    a.transfer = Some((
                        XferRequest::Put {
                            path: remote.to_string(),
                            size,
                        },
                        local.to_string(),
                    ));
                }
                _ => usage_exit("--put wants LOCAL:REMOTE (e.g. --put ./file.txt:/tmp/file.txt)"),
            },
            "--get" => match it.next().as_deref().and_then(|s| s.split_once(':')) {
                Some((remote, local)) if !remote.is_empty() && !local.is_empty() => {
                    a.transfer = Some((
                        XferRequest::Get {
                            path: remote.to_string(),
                        },
                        local.to_string(),
                    ));
                }
                _ => usage_exit("--get wants REMOTE:LOCAL (e.g. --get /var/log/app.log:./app.log)"),
            },
            "--" => a.ssh_args.extend(it.by_ref()),
            other if other.len() > 1 && other.starts_with('-') && !other.starts_with("--") => {
                parse_short_options(other, &mut it, &mut a);
            }
            other => {
                if a.target.is_none() && !other.starts_with('-') {
                    a.target = Some(other.to_string());
                } else {
                    usage_exit(&format!("unknown option {other:?}"));
                }
            }
        }
    }
    a
}

/// The remote command `-T` runs when no command is given (see its definition).
use proto::LOGIN_SHELL_COMMAND;

/// ssh session options that noissh itself provides (or that would conflict with
/// the bootstrap's own `ssh` invocation), so a `-o` setting them is dropped
/// rather than handed to the bootstrap `ssh`. Compared case-insensitively.
const SSH_OPTIONS_NOT_PASSED: &[&str] = &[
    "remotecommand",
    "requesttty",
    "sessiontype",
    "localforward",
    "remoteforward",
    "dynamicforward",
    "forwardagent",
    "stdinnull",
    "forkafterauthentication",
    "controlmaster",
    "controlpath",
    "controlpersist",
];

/// The option name of an `ssh -o` argument (`Key=Value` or `Key Value`).
fn ssh_option_name(opt: &str) -> String {
    opt.split(|c: char| c == '=' || c.is_whitespace())
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Parse a cluster of single-letter options (`-v`, `-NT`, `-D1080`,
/// `-p 2222`, ...), accepting ssh's own flags so noissh can stand in for `ssh`
/// in tools that invoke it (e.g. VS Code's `remote.SSH.path`).
///
/// - noissh's flags: `-A -h -V -v -L -R -D`
/// - ssh flags with a noissh meaning: `-N` (no command), `-n` (null stdin),
///   `-T` (no TTY: without a command, run the login shell over pipes)
/// - ssh flags that only matter to the SSH bootstrap, passed through to `ssh`:
///   `-b -B -c -E -F -i -J -l -m -o -p`
/// - ssh flags that are meaningless here and accepted as no-ops:
///   `-4 -6 -a -C -g -k -K -q -s -t -x -X -Y -y` and `-e CHAR`
fn parse_short_options(arg: &str, it: &mut impl Iterator<Item = String>, a: &mut Args) {
    let flags = &arg[1..];
    for (i, c) in flags.char_indices() {
        let takes_value = matches!(
            c,
            'L' | 'R' | 'D' | 'b' | 'B' | 'c' | 'E' | 'F' | 'i' | 'J' | 'l' | 'm' | 'o' | 'p' | 'e'
        );
        if takes_value {
            // ssh-style: the value is either the rest of this argument
            // (`-D1080`) or the next argument (`-D 1080`).
            let rest = &flags[i + c.len_utf8()..];
            let value = if rest.is_empty() {
                match it.next() {
                    Some(v) => v,
                    None => usage_exit(&format!("-{c} requires a value")),
                }
            } else {
                rest.to_string()
            };
            apply_valued_option(c, value, a);
            return;
        }
        match c {
            'h' => {
                print_help();
                exit(0);
            }
            'V' => {
                println!("{}", version_line());
                exit(0);
            }
            'v' => a.verbose = true,
            'A' => a.forward_agent = true,
            'N' => a.no_command = true,
            'n' => a.null_stdin = true,
            'T' => a.no_tty = true,
            // Accepted for ssh compatibility; nothing to do for noissh (no TTY
            // is requested for a command, X11/compression/IP-family/GSSAPI are
            // not applicable).
            '4' | '6' | 'a' | 'C' | 'g' | 'k' | 'K' | 'q' | 's' | 't' | 'x' | 'X' | 'Y' | 'y' => {}
            _ => usage_exit(&format!("unknown option \"-{c}\"")),
        }
    }
}

/// Apply a single-letter option that takes a value (see [`parse_short_options`]).
fn apply_valued_option(c: char, value: String, a: &mut Args) {
    match c {
        'L' => match parse_forward(&value) {
            Some(spec) => a.local_forwards.push(spec),
            None => usage_exit("-L wants LPORT:HOST:PORT (e.g. -L 8080:localhost:80)"),
        },
        'R' => match parse_forward(&value) {
            Some(spec) => a.remote_forwards.push(spec),
            None => usage_exit("-R wants RPORT:HOST:PORT (e.g. -R 9000:localhost:22)"),
        },
        'D' => match parse_dynamic(&value) {
            Some(spec) => a.dynamic_forwards.push(spec),
            None => usage_exit("-D wants [BIND:]PORT (e.g. -D 1080)"),
        },
        // The escape character: noissh has its own detach key, so ignore it.
        'e' => {}
        'o' => {
            if !SSH_OPTIONS_NOT_PASSED.contains(&ssh_option_name(&value).as_str()) {
                a.ssh_args.push("-o".to_string());
                a.ssh_args.push(value);
            }
        }
        _ => {
            if c == 'F' {
                a.ssh_config = Some(value.clone());
            }
            a.ssh_args.push(format!("-{c}"));
            a.ssh_args.push(value);
        }
    }
}

fn run() -> Result<(), RuntimeError> {
    let args = parse_args();

    // `--forget-host HOST`: a maintenance action that needs no connection. Remove
    // every pinned label for HOST (any port) and persist, so recovering from an
    // intentional server re-key doesn't mean hand-editing known_hosts.
    if let Some(host) = &args.forget_host {
        let kh_path = config_dir().join("known_hosts");
        let mut known = load_known_hosts(&kh_path)?;
        let removed = known.remove_matching(host);
        if removed.is_empty() {
            eprintln!(
                "noissh: no pinned host key for {host:?} in {}",
                kh_path.display()
            );
        } else {
            save_known_hosts(&kh_path, &known)?;
            eprintln!("noissh: removed pinned host key(s): {}", removed.join(", "));
        }
        return Ok(());
    }

    let Some(target) = args.target.clone() else {
        // No host to connect to. This is a usage error, not a bootstrap failure —
        // say what to do, with an example, rather than emitting a confusing
        // "SSH bootstrap failed" (we never got far enough to bootstrap anything).
        return Err(RuntimeError::Usage(
            "no host given. Specify the host to connect to, for example:\n  \
             noissh user@example.com            # interactive shell\n  \
             noissh user@example.com uname -a   # run one command"
                .to_string(),
        ));
    };

    let dir = config_dir();
    let id_path = dir.join("id");
    // First-run: tell the user a key was created and show its public half, so a
    // direct (non-bootstrap) setup isn't a silent dead end ("what's my key?").
    let first_run = !id_path.exists();
    let keypair = load_or_generate_keypair(&id_path)?;
    if first_run {
        eprintln!(
            "noissh: generated a new identity key at {} (public key in {})",
            id_path.display(),
            noissh::config::public_key_path(&id_path).display()
        );
        eprintln!(
            "        your public key (add to a server's authorized_keys for direct connections):"
        );
        eprintln!(
            "        {}",
            PublicKey::from_bytes(&keypair.public)?.to_text()
        );
    }
    let kh_path = dir.join("known_hosts");

    // `--copy-id`: push our public key into the remote authorized_keys over SSH
    // (the direct-mode equivalent of ssh-copy-id), then exit. Needs no UDP/Noise
    // session — it's pure setup so a later direct connection is authorized.
    if args.copy_id {
        let line = PublicKey::from_bytes(&keypair.public)?.to_text();
        ssh::copy_id(&target, &line, &args.ssh_args)?;
        eprintln!(
            "noissh: {target} can now authorize direct connections from this key.\n  \
             Connect with: noissh {target}"
        );
        return Ok(());
    }

    let (cols, rows) = terminal_size();

    // No interactive shell for a one-shot transfer or when `-L`/`-R`/`-D` is
    // given (the latter behaves like `ssh -N`).
    let has_forwards = !args.local_forwards.is_empty()
        || !args.remote_forwards.is_empty()
        || !args.dynamic_forwards.is_empty();
    // `-N` means no remote command at all, even if one was given (as with ssh).
    // `-T` without a command means a shell without a TTY: like `ssh -T host`,
    // run the login shell reading commands from stdin. VS Code Remote-SSH
    // relies on this: it runs `ssh -T -D <port> host` and writes its setup
    // script to stdin.
    let command = if args.no_command {
        Vec::new()
    } else if args.command.is_empty() && args.no_tty {
        vec![LOGIN_SHELL_COMMAND.to_string()]
    } else {
        args.command.clone()
    };
    // Forwards without a command run forward-only (`ssh -N`); forwards with a
    // command run alongside it (`ssh -D 1080 host cmd`).
    let forward_only = args.no_command || (has_forwards && command.is_empty());
    let want_shell =
        !forward_only && !has_forwards && args.transfer.is_none() && command.is_empty();
    // Agent forwarding only applies to an interactive shell; it needs a local
    // agent ($SSH_AUTH_SOCK) to bridge to.
    let agent_sock = if args.forward_agent && want_shell {
        match std::env::var("SSH_AUTH_SOCK") {
            Ok(s) if !s.is_empty() => Some(s),
            _ => {
                eprintln!("noissh: -A requested but SSH_AUTH_SOCK is not set; ignoring");
                None
            }
        }
    } else {
        None
    };

    // Connect: unless told otherwise, try a direct UDP session to a standing
    // noisshd first; if that doesn't answer (no daemon), fall back to the SSH
    // bootstrap automatically. `--ssh` forces bootstrap; `--direct` forbids it.
    //
    // Resolve the target's host through ~/.ssh/config so an alias works for the
    // QUIC leg too: `ssh` honours the user's config for the bootstrap, but
    // noissh resolves the UDP address itself, so without this an alias whose real
    // address is in `HostName` would never connect over UDP. The original target
    // is still handed to `ssh` (which applies ProxyJump/Port/User from the config).
    let alias = ssh::host_of(&target).to_string();
    let host_cfg = match &args.ssh_config {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(text) => noissh::sshconfig::resolve(&text, &alias),
            Err(e) => {
                return Err(RuntimeError::Usage(format!(
                    "can't read the ssh config file {path:?} given with -F: {e}"
                )));
            }
        },
        None => noissh::sshconfig::resolve_default(&alias),
    };
    let host = host_cfg.hostname.clone().unwrap_or_else(|| alias.clone());
    if args.verbose && host != alias {
        eprintln!("noissh: ~/.ssh/config: {alias} → HostName {host}");
    }
    let mut client = None;
    // Whether we reached the server by a direct UDP connection (vs the SSH
    // bootstrap). Only direct connections do the in-session version check below;
    // the bootstrap already learns the version from the connect line.
    let mut connected_direct = false;

    let label = format!("{host}:{}", args.port);
    let known = load_known_hosts(&kh_path)?;

    // `--upgrade-server`: upgrade the host's noisshd over SSH, then exit.
    if args.upgrade_server {
        let probe = (host.as_str(), args.port)
            .to_socket_addrs()
            .ok()
            .and_then(|mut a| a.next())
            .map(|addr| (addr, known.get(&label).map(|k| k.0)));
        upgrade_remote::upgrade_server(&upgrade_remote::RemoteUpgrade {
            target: target.clone(),
            ssh_args: args.ssh_args.clone(),
            release: args.release.clone(),
            fix_permissions: args.fix_permissions,
            interactive: std::io::stdin().is_terminal(),
            signing_key: upgrade_remote::pinned_key()?,
            probe,
            remote_args: Vec::new(),
            ssh_program: None,
            release_base: None,
        })?;
        eprintln!(
            "noissh: {target} upgraded. Open sessions are reset and reconnect on their own (an \
             interactive session gets a new shell; a tmux or screen started from a session keeps \
             running)."
        );
        return Ok(());
    }
    // Only attempt a direct connection when explicitly asked (`--direct`) or when
    // we already trust a standing server on this host:port (a known_hosts pin).
    // Otherwise go straight to the SSH bootstrap: the conventional port may be
    // hosting a transient, ephemeral-keyed one-shot from another session, and a
    // direct probe would either mis-pin its key or spuriously mismatch.
    let try_direct = args.direct || (!args.ssh && known.get(&label).is_some());

    if args.verbose {
        if args.ssh {
            eprintln!("noissh: --ssh given; skipping the direct probe");
        } else if try_direct {
            eprintln!(
                "noissh: trying a direct UDP session to {label} first (pinned: {})",
                if known.get(&label).is_some() {
                    "yes"
                } else {
                    "no"
                }
            );
        } else {
            eprintln!("noissh: no pin for {label}; going straight to the SSH bootstrap");
        }
    }

    if try_direct {
        if let Some(addr) = (host.as_str(), args.port)
            .to_socket_addrs()
            .ok()
            .and_then(|mut a| a.next())
        {
            if args.verbose {
                eprintln!("noissh: resolved {host} to {addr}; sending Noise handshake (UDP)…");
            }
            // A key not yet pinned is not trusted silently: the user is shown
            // it and asked (or passes --accept-new-host-key). The handshake
            // stops before our own key or any data is sent, and is redone
            // once the key is accepted.
            let mut known = known;
            loop {
                match Client::connect_with_trust(
                    &keypair,
                    known.clone(),
                    label.clone(),
                    addr,
                    rows,
                    cols,
                    DisplayMode::Adaptive,
                    want_shell,
                    agent_sock.clone(),
                    DIRECT_CONNECT_TIMEOUT,
                    args.accept_new_host_key,
                ) {
                    Ok(c) => {
                        if args.verbose {
                            eprintln!("noissh: direct session established to {label}");
                        }
                        client = Some(c);
                        connected_direct = true;
                    }
                    Err(RuntimeError::UnknownHostKey { label: l, key }) => {
                        let key = PublicKey(key);
                        if !confirm_new_host_key(&l, &key) {
                            return Err(RuntimeError::Usage(format!(
                                "the host key of {l} is not known, and was not accepted:\n  {}\n\
                                 Check it against the server's (noisshd prints it at start; \
                                 `noissh-keygen --key <its key file>` shows it), then connect from \
                                 a terminal to confirm it, or pass --accept-new-host-key.",
                                key.to_text()
                            )));
                        }
                        known.check_or_add(&l, &key);
                        save_known_hosts(&kh_path, &known)?;
                        eprintln!("noissh: host key for {l} pinned in {}", kh_path.display());
                        continue;
                    }
                    // The known standing server didn't answer: fall back to SSH
                    // (unless the user demanded a direct connection).
                    Err(RuntimeError::Timeout) if !args.direct => {
                        eprintln!(
                            "noissh: no direct response from {host}:{}; bootstrapping over SSH…",
                            args.port
                        );
                    }
                    // Under `--direct` a timeout is terminal (no SSH fallback) — give
                    // a direct-mode-specific explanation instead of a bare timeout.
                    Err(RuntimeError::Timeout) => {
                        return Err(RuntimeError::BadAddress(format!(
                            "no response from {host}:{} on UDP. Is noisshd running there with \
                             that port reachable? (drop --direct to bootstrap it over SSH.)",
                            args.port
                        )));
                    }
                    // A real failure (e.g. host-key mismatch) must not silently
                    // trigger an SSH bootstrap that would re-pin a key.
                    Err(e) => return Err(e),
                }
                break;
            }
        } else if args.direct {
            return Err(RuntimeError::BadAddress(format!(
                "could not resolve host {host:?}"
            )));
        }
    }

    if client.is_none() {
        // SSH bootstrap: launch (and, if missing, install) noisshd over SSH.
        // Default the server's UDP port to the conventional one (`--port`, 51820)
        // rather than an ephemeral one, so a single firewall rule for that port
        // covers both direct and bootstrapped sessions. The server falls back to
        // an ephemeral port only if it's already taken.
        let server_port = args.server_port.unwrap_or(args.port);
        if args.verbose {
            eprintln!(
                "noissh: SSH bootstrap → launching noisshd on {target} (server UDP port {server_port})…"
            );
        }
        let boot = ssh::bootstrap(
            &target,
            &host,
            std::slice::from_ref(&args.server_cmd),
            &keypair.public,
            &args.ssh_args,
            !args.no_install,
            Some(server_port),
        )?;
        // The server key arrived over the authenticated SSH channel. It's an
        // ephemeral one-shot key (different every connect), so trust it for THIS
        // session only — pin it in a fresh, in-memory known_hosts that is never
        // persisted. (Persisting it under a fixed --server-port label would look
        // like a host-key change on the next connect.) It still protects the UDP
        // handshake: an attacker who can't produce the SSH-delivered key can't
        // impersonate the server.
        let udp_port = boot.server_addr.port();
        if args.verbose {
            eprintln!(
                "noissh: SSH bootstrap done; server at {} — opening the QUIC session…",
                boot.server_addr
            );
        }
        let label = format!("{host}:{udp_port}");
        let mut boot_known = KnownHosts::new();
        boot_known.check_or_add(&label, &PublicKey::from_bytes(&boot.server_pubkey)?);
        client = Some(
            Client::connect_with(
                &keypair,
                boot_known,
                label,
                boot.server_addr,
                rows,
                cols,
                DisplayMode::Adaptive,
                want_shell,
                agent_sock,
                BOOTSTRAP_CONNECT_TIMEOUT,
            )
            .map_err(|e| {
                // The SSH side worked but the UDP session didn't establish — the
                // most common cause is the server's UDP port being unreachable
                // (firewall/NAT). Replace the bare timeout with the actionable
                // explanation (a single message, not a hint + generic line).
                match e {
                    RuntimeError::Timeout => RuntimeError::BadAddress(format!(
                        "connected over SSH but the UDP session to {host}:{udp_port} timed out — \
                         that UDP port is likely blocked by a firewall/NAT. Open it (or pick an \
                         open one with --server-port N) and retry."
                    )),
                    other => other,
                }
            })?,
        );
    }

    let mut client = client.expect("a client was established");

    // Persist any newly-pinned host key (direct-mode TOFU). Announce the pin so
    // trust-on-first-use is a visible event the user can notice, like ssh does.
    if client.core().known_hosts_dirty() {
        eprintln!(
            "noissh: trusting host key for {label} on first use (pinned in {})",
            kh_path.display()
        );
        save_known_hosts(&kh_path, &client.core().known_hosts())?;
    }

    // On a direct connection, check the standing daemon's version (its first
    // message in the session). An older one is reported once per server and
    // version, with the command that upgrades it. An interactive session on a
    // terminal learns it before the screen is taken over (the brief wait is
    // hidden by the terminal setup) and is offered the upgrade; any other
    // session (a command, forwards, VS Code) prints the one-line notice when
    // the version arrives, and never prompts. `--no-install` turns the offer
    // off.
    if connected_direct {
        let interactive = want_shell && std::io::stdin().is_terminal();
        if interactive {
            if let Some(remote_v) = client.wait_for_server_version(DIRECT_VERSION_WAIT)
                && let Some(msg) =
                    notice::notice_once(&notice::store_path(), &label, &target, &remote_v)
            {
                eprintln!("{msg}");
                if !args.no_install
                    && notice::offer(
                        &format!("noissh: upgrade noisshd on {host} now?"),
                        true,
                        notice::stdin_line,
                    )
                {
                    let addr = client.server_addr();
                    let pinned = client.core().known_hosts().get(&label).map(|k| k.0);
                    match upgrade_remote::pinned_key().and_then(|key| {
                        upgrade_remote::upgrade_server(&upgrade_remote::RemoteUpgrade {
                            target: target.clone(),
                            ssh_args: args.ssh_args.clone(),
                            release: None,
                            fix_permissions: false,
                            interactive: true,
                            signing_key: key,
                            probe: Some((addr, pinned)),
                            remote_args: Vec::new(),
                            ssh_program: None,
                            release_base: None,
                        })
                    }) {
                        Ok(()) => eprintln!(
                            "noissh: upgraded; this session reconnects to the new daemon."
                        ),
                        Err(e) => eprintln!("noissh: upgrade not done: {e}"),
                    }
                }
            }
        } else {
            client.set_version_notice(&label, &target);
        }
    }

    if !command.is_empty() {
        // ssh-style: run the trailing command and exit with its status. The args
        // are joined and run via the remote shell (so quoting/redirs behave).
        // Any forwards run alongside it for as long as it runs.
        let opts = noissh::client::ExecOptions {
            local: args.local_forwards.clone(),
            remote: args.remote_forwards.clone(),
            dynamic: args.dynamic_forwards.clone(),
            null_stdin: args.null_stdin,
        };
        let code = client.run_exec_with(&command.join(" "), &opts)?;
        exit(code);
    } else if let Some((req, local)) = args.transfer {
        client.run_transfer(&req, &local)?;
        eprintln!("noissh: transfer complete");
        Ok(())
    } else if forward_only {
        client.run_forwards(
            &args.local_forwards,
            &args.remote_forwards,
            &args.dynamic_forwards,
        )
    } else {
        interactive_loop(&mut client)
    }
}

/// Longest the loop sleeps when nothing is due (QUIC's own timers — loss
/// recovery, keep-alive every 3 s, idle timeout — usually wake it sooner).
const IDLE_POLL: Duration = Duration::from_secs(3);
/// Time since last contact after which we treat the link as stale: probe the
/// path every second (so a recovered network — Wi-Fi↔cellular handoff, NAT
/// rebind — is noticed within about a second, without waiting for QUIC's
/// backed-off retransmission timer) and wake every second so the status
/// counter ticks.
const STALE_AFTER: Duration = Duration::from_secs(4);
/// Probe interval and maximum poll wait while stale.
const STALE_POLL: Duration = Duration::from_secs(1);
/// How long to probe for a direct (standing-daemon) UDP session before falling
/// back to the SSH bootstrap — short so the fallback is snappy.
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Handshake timeout for the SSH-bootstrapped session (the server is freshly
/// launched and known to be there).
const BOOTSTRAP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a direct interactive connection waits for the server's in-session
/// version announcement before giving up the upgrade check. A v0.5.2+ daemon
/// sends it within ~1 RTT (the wait ends early); only a pre-v0.5.2 daemon, which
/// never sends one, waits the whole window — and only on interactive connects.
const DIRECT_VERSION_WAIT: Duration = Duration::from_millis(400);

/// Show a server key seen for the first time and ask whether to trust it
/// (default: no). False without asking when there is no terminal to ask on.
fn confirm_new_host_key(label: &str, key: &PublicKey) -> bool {
    use std::io::BufRead;
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return false;
    }
    eprintln!("noissh: the authenticity of host {label} can't be established.");
    eprintln!("        Its key is: {}", key.to_text());
    eprint!("        Trust this key and continue connecting? [y/N]: ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim(), "y" | "Y" | "yes" | "Yes" | "YES")
}

fn interactive_loop(client: &mut Client) -> Result<(), RuntimeError> {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use std::os::fd::AsFd;
    use std::time::Instant;

    let _raw = RawMode::enable()?;
    let mut renderer = Renderer::new();

    // The loop waits via poll(); the UDP socket is non-blocking.

    let stdin = std::io::stdin();
    set_nonblocking(stdin.as_fd());

    // Use a TTY writer that rides out EWOULDBLOCK: stdin and stdout share the
    // terminal file description, so making stdin non-blocking also makes stdout
    // non-blocking, and a large repaint would otherwise fail mid-write.
    let mut stdout = TtyWriter;
    stdout.write_all(b"\x1b[2J\x1b[H")?; // clear screen
    stdout.flush()?;

    let mut last_size = terminal_size();
    let mut inbuf = [0u8; 4096];
    let mut next_probe = Instant::now() + STALE_POLL;
    // Last time we heard an authenticated datagram from the server. Drives the
    // status overlay ("last contact N s ago") and the adaptive keepalive below.
    let mut last_contact = Instant::now();
    // Detach-key state machine: carries the "saw Ctrl-^, awaiting command"
    // state across reads (the prefix and its command can arrive separately).
    let mut esc_pending = false;

    // Restore the terminal if we're killed by a signal: register a flag for
    // SIGTERM/SIGINT/SIGHUP; the signal interrupts poll(), we observe the flag,
    // break out, and the RawMode guard's Drop runs (resetting termios). Without
    // this, an external `kill` would leave the terminal in raw mode.
    let signalled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    for sig in [
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGHUP,
    ] {
        let _ = signal_hook::flag::register(sig, std::sync::Arc::clone(&signalled));
    }

    loop {
        if signalled.load(std::sync::atomic::Ordering::Relaxed) {
            // Restore the cursor and terminal, then exit (128 + SIGTERM).
            let _ = stdout.write_all(b"\x1b[?25h\r\n");
            let _ = stdout.flush();
            drop(_raw);
            exit(143);
        }
        // Wait for the socket or stdin to be ready, or a timer to fire. This is
        // event-driven: idle sessions wake only to keepalive, not in a busy loop.
        let since_contact = last_contact.elapsed();
        let stale = since_contact >= STALE_AFTER;
        let base = client
            .core_mut()
            .timeout()
            .unwrap_or(IDLE_POLL)
            .min(IDLE_POLL);
        // When the link looks stale, wake at least once a second so the
        // "last contact N s ago" counter ticks and we probe more often.
        let timeout = if stale { base.min(STALE_POLL) } else { base };
        {
            let sock = client.socket().as_fd();
            let inp = stdin.as_fd();
            let mut fds = vec![
                PollFd::new(sock, client.socket_flags()),
                PollFd::new(inp, PollFlags::POLLIN),
            ];
            // Also wait on any forwarded agent connections (no busy-spin).
            let agent_fds = client.agent_fds();
            for fd in &agent_fds {
                fds.push(PollFd::new(*fd, PollFlags::POLLIN));
            }
            let ms = timeout.as_micros().div_ceil(1000).min(u16::MAX as u128) as u16;
            let _ = poll(&mut fds, PollTimeout::from(ms));
        }

        // Network: drain everything ready. Any datagram from the server counts as
        // contact and resets the staleness clock that drives the status overlay.
        let mut heard = false;
        while client.recv_and_handle()? {
            heard = true;
        }
        if heard {
            last_contact = Instant::now();
        }

        // Service SSH agent forwarding (open/bridge/pump) if enabled, and
        // refuse any other stream the server opens.
        client.pump_agent();

        // Local keystrokes. Filter the detach prefix (Ctrl-^) out of the stream:
        // forward ordinary input to the remote shell, and quit cleanly on the
        // detach command (Ctrl-^ then '.' or 'q').
        let mut quit = false;
        loop {
            match stdin.lock().read(&mut inbuf) {
                Ok(0) => break,
                Ok(n) => {
                    let outcome = noissh::status::process_input(&mut esc_pending, &inbuf[..n]);
                    if !outcome.forward.is_empty() {
                        client.core_mut().type_input(&outcome.forward);
                    }
                    if outcome.quit {
                        quit = true;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        if quit {
            // Tell the server we're done (best-effort) so the session tears down
            // promptly, restore the terminal, and exit cleanly.
            client.say_bye();
            stdout.write_all(b"\x1b[?25h\r\n")?;
            stdout.flush()?;
            drop(_raw);
            exit(0);
        }

        // Local resize.
        let size = terminal_size();
        if size != last_size {
            last_size = size;
            client.core_mut().resize(size.0, size.1);
            renderer.invalidate();
        }

        client.flush()?;

        // Probe while the link is stale so recovery (and the overlay clearing)
        // happens within ~1 s of the network returning.
        if stale && Instant::now() >= next_probe {
            client.send_keepalive()?;
            next_probe = Instant::now() + STALE_POLL;
        }

        // The connection is gone (an outage longer than the idle timeout,
        // sleep, or the server restarted): open a new one. The server hands
        // the running shell to it; until then the banner keeps counting.
        if client.core().lost_reason().is_some() && client.core().exit_status().is_none() {
            client.reconnect()?;
        }

        // Render the predicted overlay, with a connection-status banner stamped
        // on the top row when the link has gone quiet (roaming / network loss).
        let mut overlay = client.core().overlay();
        if let Some(banner) = noissh::status::status_banner(last_contact.elapsed()) {
            noissh::status::stamp_status(&mut overlay, &banner);
        }
        renderer.paint(&overlay, &mut stdout)?;

        if let Some(status) = client.core().exit_status() {
            // Close the connection so the server retires the session at once.
            client.say_bye();
            stdout.write_all(b"\x1b[?25h\r\n")?;
            stdout.flush()?;
            drop(_raw);
            exit(status);
        }
    }
}

fn set_nonblocking<Fd: std::os::fd::AsFd>(fd: Fd) {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    if let Ok(cur) = fcntl(fd.as_fd(), FcntlArg::F_GETFL) {
        let mut flags = OFlag::from_bits_truncate(cur);
        flags.insert(OFlag::O_NONBLOCK);
        let _ = fcntl(fd.as_fd(), FcntlArg::F_SETFL(flags));
    }
}
