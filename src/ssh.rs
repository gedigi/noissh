//! SSH bootstrap.
//!
//! `ssh` is used only to launch the remote server and hand back its UDP port +
//! ephemeral public key over the already-authenticated SSH channel; the actual
//! session then runs over the QUIC transport. The SSH connection is not
//! kept open — the one-shot server detaches (daemonizes) and keeps serving
//! after `ssh` exits.

use std::net::{SocketAddr, ToSocketAddrs};
use std::process::Command;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::RuntimeError;

/// The line the one-shot server prints on stdout for the client to parse.
pub const CONNECT_PREFIX: &str = "NOISSH CONNECT";

/// The transport token a server appends to its connect line. A server without
/// it (before 0.7) speaks the old transport, which this client can't use.
pub const TRANSPORT_TOKEN: &str = "quic";

/// Format the connect line: `NOISSH CONNECT <port> <base64 server pubkey> quic`.
pub fn connect_line(port: u16, server_pubkey: &[u8]) -> String {
    format!(
        "{CONNECT_PREFIX} {port} {} {TRANSPORT_TOKEN}",
        STANDARD.encode(server_pubkey)
    )
}

/// A parsed connect line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectLine {
    pub port: u16,
    pub pubkey: Vec<u8>,
    /// The server speaks QUIC (0.7+); false for an older server.
    pub quic: bool,
}

/// Parse a connect line.
pub fn parse_connect_line(line: &str) -> Option<ConnectLine> {
    let mut it = line.split_whitespace();
    if it.next()? != "NOISSH" || it.next()? != "CONNECT" {
        return None;
    }
    let port: u16 = it.next()?.parse().ok()?;
    let pubkey = STANDARD.decode(it.next()?).ok()?;
    if pubkey.len() != 32 {
        return None;
    }
    let quic = it.next() == Some(TRANSPORT_TOKEN);
    Some(ConnectLine { port, pubkey, quic })
}

/// Prefix the one-shot server prints to announce its version (so a newer client
/// can offer to upgrade an older remote `noisshd`).
pub const VERSION_PREFIX: &str = "NOISSH VERSION";

/// Format the version line: `NOISSH VERSION <semver>`.
pub fn version_line(version: &str) -> String {
    format!("{VERSION_PREFIX} {version}")
}

/// Parse a version line, returning the announced version string.
pub fn parse_version_line(line: &str) -> Option<String> {
    let mut it = line.split_whitespace();
    if it.next()? != "NOISSH" || it.next()? != "VERSION" {
        return None;
    }
    let v = it.next()?;
    // Reject anything that isn't a short, dotted numeric-ish version: it must
    // start with a digit and contain only version-ish characters. This is a
    // defence against a server banner injecting control characters/escape
    // sequences that we'd otherwise interpolate into the upgrade prompt.
    if !v.chars().next()?.is_ascii_digit() {
        return None;
    }
    if v.len() > 32
        || !v
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
    {
        return None;
    }
    Some(v.to_string())
}

/// Leading-digit numeric value of a single version component (`"11-rc1"` → 11).
fn version_component(part: &str) -> u32 {
    let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().unwrap_or(0)
}

/// Parse a dotted version into a (major, minor, patch) tuple for comparison.
fn version_triple(v: &str) -> (u32, u32, u32) {
    let mut it = v.split('.');
    (
        version_component(it.next().unwrap_or("0")),
        version_component(it.next().unwrap_or("0")),
        version_component(it.next().unwrap_or("0")),
    )
}

/// Whether `remote` is a strictly older version than `ours`.
fn version_is_older(remote: &str, ours: &str) -> bool {
    version_triple(remote) < version_triple(ours)
}

/// Split a `[user@]host` target into its host part for address resolution.
pub fn host_of(target: &str) -> &str {
    match target.rsplit_once('@') {
        Some((_user, host)) => host,
        None => target,
    }
}

/// Result of the SSH bootstrap: where to send UDP and the server's pinned key.
pub struct Bootstrap {
    pub server_addr: SocketAddr,
    pub server_pubkey: Vec<u8>,
    /// The remote `noisshd`'s announced version, if it reported one (servers
    /// before v0.4.11 do not, in which case this is `None`).
    pub server_version: Option<String>,
    /// The server speaks QUIC (0.7+). An older one can't serve this client.
    pub quic: bool,
}

/// Outcome of a single bootstrap attempt.
enum Attempt {
    /// Parsed a connect line; the server is up.
    Connected(Bootstrap),
    /// The remote `noisshd` command was not found (likely not installed).
    NotFound,
    /// Some other failure (no connect line, but not a missing-command signal).
    /// Carries the remote `ssh`/server's own diagnostic (its last stderr line),
    /// so the user sees the real cause (auth denied, host unreachable, …) rather
    /// than a generic message.
    Failed(String),
}

/// Extract the most useful diagnostic line from a failed `ssh` invocation: the
/// last non-empty stderr line (where ssh prints "Permission denied", "Could not
/// resolve hostname", etc.), falling back to a generic note.
fn failure_reason(output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    stderr
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .map(|l| format!("the SSH bootstrap failed: {l}"))
        .unwrap_or_else(|| {
            "the SSH bootstrap failed (ssh produced no output — check your SSH access to the host)"
                .to_string()
        })
}

/// The `ssh` program, overridable via `$NOISSH_SSH` (tests / custom transports).
pub fn ssh_prog() -> String {
    std::env::var("NOISSH_SSH").unwrap_or_else(|_| "ssh".to_string())
}

/// Heuristic: did the remote command fail because it isn't installed? `ssh`
/// exits 127 when the remote command is not found; also match the shell's
/// "command not found" / "No such file" text as a fallback.
fn looks_like_missing_command(output: &std::process::Output) -> bool {
    if output.status.code() == Some(127) {
        return true;
    }
    let mut s = String::from_utf8_lossy(&output.stderr).to_lowercase();
    s.push_str(&String::from_utf8_lossy(&output.stdout).to_lowercase());
    // Match only the specific shell phrasings for a missing command, so a
    // working-but-erroring noisshd (whose output merely contains "not found")
    // doesn't trigger a spurious reinstall over it.
    s.contains("command not found")
        || s.contains(": not found") // POSIX sh: "noisshd: not found"
        || s.contains("no such file or directory")
}

/// Whether `remote_server_cmd` is the default (unconfigured) `noisshd` — we only
/// auto-install when the user hasn't pointed us at a custom server command.
fn is_default_server_cmd(remote_server_cmd: &[String]) -> bool {
    remote_server_cmd.len() == 1 && remote_server_cmd[0] == "noisshd"
}

/// Run one bootstrap attempt against `remote_server_cmd`.
///
/// `udp_host` is the host the QUIC session should be addressed to — it may
/// differ from `host_of(target)` when the target is an ssh_config alias whose
/// real address is in `HostName`. `ssh` itself still receives the original
/// `target`, so it applies the user's `~/.ssh/config` (ProxyJump, Port, …).
fn attempt(
    target: &str,
    udp_host: &str,
    remote_server_cmd: &[String],
    client_pubkey: &[u8],
    extra_ssh_args: &[String],
    bind_port: Option<u16>,
) -> Result<Attempt, RuntimeError> {
    let mut cmd = Command::new(ssh_prog());
    cmd.args(extra_ssh_args);
    // `--` terminates ssh option parsing so a `target` starting with `-` can't
    // be smuggled in as an ssh flag (argument injection).
    cmd.arg("--");
    cmd.arg(target);
    for part in remote_server_cmd {
        cmd.arg(part);
    }
    cmd.arg("--one-shot");
    cmd.arg("--authorize");
    cmd.arg(STANDARD.encode(client_pubkey));
    // Pin the server's UDP port (so it can be opened in a firewall) instead of
    // the default ephemeral bind.
    if let Some(p) = bind_port {
        cmd.arg("--bind");
        cmd.arg(format!("0.0.0.0:{p}"));
    }

    let output = cmd.output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Use the LAST matching line: the server prints the connect line as the very
    // last thing it does (after any SSH banner / MOTD), so this prevents a
    // server-controlled banner from injecting a forged connect line earlier in
    // the stream.
    if let Some(line) = stdout.lines().rev().find_map(parse_connect_line) {
        let (port, server_pubkey) = (line.port, line.pubkey);
        let host = udp_host;
        let server_addr = (host, port).to_socket_addrs()?.next().ok_or_else(|| {
            RuntimeError::BadAddress(format!(
                "connected over SSH but could not resolve {host}:{port} for the UDP session"
            ))
        })?;
        // The server prints its version just before the connect line; absent on
        // pre-v0.4.11 servers, in which case we simply can't offer an upgrade.
        let server_version = stdout.lines().rev().find_map(parse_version_line);
        return Ok(Attempt::Connected(Bootstrap {
            server_addr,
            server_pubkey,
            server_version,
            quic: line.quic,
        }));
    }
    if looks_like_missing_command(&output) {
        Ok(Attempt::NotFound)
    } else {
        Ok(Attempt::Failed(failure_reason(&output)))
    }
}

/// The installer, as shipped with this client. It is sent to the remote over
/// the SSH connection rather than downloaded there, so what runs is exactly
/// the script this client was built with: not whatever a mutable tag or
/// branch on GitHub serves at that moment.
const INSTALLER: &str = include_str!("../install.sh");

/// Install `noisshd` on the remote over SSH by running the installer (which
/// detects the remote platform, fetches the matching release binary, and
/// verifies its checksum). The script itself travels over SSH on stdin.
/// Installs where noisshd already is (upgrading a running daemon in place,
/// with its preflight and rollback), else into `~/.local/bin`, which the
/// retry also looks in regardless of the non-interactive `PATH`. Installer
/// output streams to the user's terminal.
fn install_remote(target: &str, extra_ssh_args: &[String]) -> Result<(), RuntimeError> {
    use std::io::Write;
    // Pin the release the installer downloads (NOISSH_VERSION) to THIS
    // client's version rather than "latest", so the matching server is
    // installed (the installer verifies the release binary's SHA-256
    // checksum). `$HOME` is expanded by the remote shell; the version is a
    // compile-time constant, single-quoted to keep it inert regardless.
    let remote = format!(
        "NOISSH_VERSION='v{ver}' NOISSH_DEFAULT_BIN_DIR=\"$HOME/.local/bin\" sh -s -- --yes",
        ver = env!("CARGO_PKG_VERSION")
    );
    let mut cmd = Command::new(ssh_prog());
    cmd.args(extra_ssh_args);
    cmd.arg("--"); // terminate ssh option parsing (target may start with `-`)
    cmd.arg(target);
    cmd.arg(remote);
    // The script goes in on stdin; stdout/stderr are inherited so the user
    // sees the installer's progress.
    cmd.stdin(std::process::Stdio::piped());
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // A write error (ssh exited early) shows up in the exit status below.
        let _ = stdin.write_all(INSTALLER.as_bytes());
    }
    let status = child.wait()?;
    if status.success() {
        Ok(())
    } else {
        Err(RuntimeError::SshFailed(
            "failed to install noisshd on the remote (see the installer output above)".to_string(),
        ))
    }
}

/// The remote `noisshd` path to invoke after an auto-install. Overridable via
/// `$NOISSH_REMOTE_NOISSHD` (tests / custom install locations).
fn installed_noisshd_cmd() -> Vec<String> {
    vec![
        std::env::var("NOISSH_REMOTE_NOISSHD")
            .unwrap_or_else(|_| "$HOME/.local/bin/noisshd".to_string()),
    ]
}

/// Run `ssh <target> <remote_server_cmd> --one-shot --authorize <client_pub>`
/// and parse the connect line. `remote_server_cmd` is e.g. `["noisshd"]`.
///
/// When `auto_install` is set and the remote `noisshd` is missing (and the
/// server command is the default), install it over SSH and retry once.
pub fn bootstrap(
    target: &str,
    udp_host: &str,
    remote_server_cmd: &[String],
    client_pubkey: &[u8],
    extra_ssh_args: &[String],
    auto_install: bool,
    bind_port: Option<u16>,
) -> Result<Bootstrap, RuntimeError> {
    let offer = auto_install && is_default_server_cmd(remote_server_cmd);
    match attempt(
        target,
        udp_host,
        remote_server_cmd,
        client_pubkey,
        extra_ssh_args,
        bind_port,
    )? {
        Attempt::Connected(b) => maybe_offer_upgrade(target, extra_ssh_args, offer, b),
        Attempt::NotFound if auto_install && is_default_server_cmd(remote_server_cmd) => {
            // It may already be installed at our known location but simply not on
            // the non-interactive PATH — try that before re-downloading.
            if let Attempt::Connected(b) = attempt(
                target,
                udp_host,
                &installed_noisshd_cmd(),
                client_pubkey,
                extra_ssh_args,
                bind_port,
            )? {
                return maybe_offer_upgrade(target, extra_ssh_args, offer, b);
            }
            eprintln!(
                "noissh: noisshd is not installed on {}; installing it over SSH…",
                host_of(target)
            );
            install_remote(target, extra_ssh_args)?;
            match attempt(
                target,
                udp_host,
                &installed_noisshd_cmd(),
                client_pubkey,
                extra_ssh_args,
                bind_port,
            )? {
                // Just installed the latest — no upgrade offer here.
                Attempt::Connected(b) => {
                    eprintln!("noissh: noisshd installed; connecting…");
                    Ok(b)
                }
                Attempt::Failed(reason) => Err(RuntimeError::SshFailed(reason)),
                Attempt::NotFound => Err(RuntimeError::SshFailed(
                    "installed noisshd but it still could not be launched on the remote"
                        .to_string(),
                )),
            }
        }
        Attempt::Failed(reason) => Err(RuntimeError::SshFailed(reason)),
        // `noisshd` is missing but we were told not to install it (or a custom
        // --server-cmd was given, so we won't auto-install over it).
        Attempt::NotFound => Err(RuntimeError::SshFailed(format!(
            "noisshd was not found on {}. Install it there, or omit --no-install / --server-cmd to \
             let noissh install it over SSH.",
            host_of(target)
        ))),
    }
}

/// If the connected server reports a version older than this client's, ask the
/// user (default No) whether to upgrade the remote `noisshd`. On "yes", install
/// the new binary so it takes effect on the *next* connection, and keep using
/// the already-live session now. We deliberately do NOT reconnect here: the
/// current one-shot is still holding the pinned UDP port, so a fresh one-shot
/// would be pushed onto an ephemeral (possibly firewalled) port. Never prompts
/// when stdin isn't a terminal (scripts/pipelines).
fn maybe_offer_upgrade(
    target: &str,
    extra_ssh_args: &[String],
    offer: bool,
    b: Bootstrap,
) -> Result<Bootstrap, RuntimeError> {
    let ours = env!("CARGO_PKG_VERSION");
    let host = host_of(target);
    // A pre-0.7 server speaks the old transport: connecting would only time
    // out, so stop here with the remedy (or apply it, if allowed).
    if !b.quic {
        let v = b.server_version.as_deref().unwrap_or("older than 0.7");
        let question = format!(
            "noissh: noisshd on {host} is v{v}, which speaks the pre-0.7 protocol and can't serve \
             this client (v{ours}). Upgrade it now?"
        );
        if offer && prompt_yes_no(&question) {
            install_remote(target, extra_ssh_args)?;
            return Err(RuntimeError::SshFailed(format!(
                "noisshd on {host} upgraded to v{ours}. Run the command again in a minute (the \
                 old one-shot server releases its port within 60 s). A standing noisshd there \
                 was upgraded and restarted by the installer if it found one (see above)."
            )));
        }
        return Err(RuntimeError::SshFailed(format!(
            "noisshd on {host} is v{v}, which speaks the pre-0.7 protocol; this client (v{ours}) \
             needs noisshd 0.7 or later. Upgrade it by running `noissh --ssh \
             {target}` in a terminal and accepting the upgrade, or install a matching release."
        )));
    }
    let older = b
        .server_version
        .as_deref()
        .is_some_and(|v| version_is_older(v, ours));
    if !(offer && older) {
        return Ok(b);
    }
    let remote_v = b.server_version.as_deref().unwrap_or("?");
    let question = format!(
        "noissh: noisshd on {} is v{remote_v}, but this client is v{ours}. Upgrade it now?",
        host_of(target)
    );
    if !prompt_yes_no(&question) {
        return Ok(b); // keep the existing (older) server
    }
    // With a release-signing key, the same verified in-place upgrade as
    // `noissh --upgrade-server`: it also restarts a standing noisshd on the
    // host (this bootstrap's own one-shot server keeps serving this session).
    if let Ok(key) = crate::upgrade_remote::pinned_key() {
        match crate::upgrade_remote::upgrade_server(&crate::upgrade_remote::RemoteUpgrade {
            target: target.to_string(),
            ssh_args: extra_ssh_args.to_vec(),
            release: None,
            fix_permissions: false,
            interactive: true,
            signing_key: key,
            probe: None,
            remote_args: Vec::new(),
            ssh_program: None,
            release_base: None,
        }) {
            Ok(()) => eprintln!(
                "noissh: noisshd upgraded (a standing daemon there, if any, was restarted); this \
                 session keeps its current server."
            ),
            Err(e) => eprintln!("noissh: upgrade not done ({e}); continuing with v{remote_v}."),
        }
        return Ok(b);
    }
    match install_remote(target, extra_ssh_args) {
        Ok(()) => eprintln!(
            "noissh: noisshd upgraded; the new version takes effect on your next connection. \
             Using the current session now. A standing noisshd on {} was upgraded and \
             restarted by the installer if it found one (see its output above).",
            host_of(target)
        ),
        Err(_) => {
            eprintln!("noissh: upgrade install failed; continuing with the existing v{remote_v}.")
        }
    }
    Ok(b)
}

/// Ask a yes/no question on the terminal, defaulting to No. Returns false
/// (without prompting) when stdin is not a terminal, so scripts never block.
fn prompt_yes_no(question: &str) -> bool {
    use std::io::{BufRead, IsTerminal, Write};
    if !std::io::stdin().is_terminal() {
        return false;
    }
    eprint!("{question} [y/N]: ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim(), "y" | "Y" | "yes" | "Yes" | "YES")
}

/// Install the client's public key into the remote `authorized_keys` over SSH,
/// like `ssh-copy-id`. Creates `~/.config/noissh` (`0700`) and
/// `authorized_keys` (`0600`) if needed and appends the key only if it isn't
/// already present (idempotent). `pubkey_line` is the full `noissh-x25519
/// <base64>` text; it contains only key-type and base64 characters, so
/// single-quoting it in the remote command keeps it inert.
///
/// Returns `Ok(())` on success (whether newly added or already present). Errors
/// if the SSH invocation itself fails (auth denied, host unreachable, …).
pub fn copy_id(
    target: &str,
    pubkey_line: &str,
    extra_ssh_args: &[String],
) -> Result<(), RuntimeError> {
    // Defence in depth: the key line is only `noissh-x25519 <base64>`, but reject
    // anything with a single quote or control character so it can never break out
    // of the single-quoted remote string.
    if pubkey_line.contains('\'') || pubkey_line.chars().any(|c| c.is_control()) {
        return Err(RuntimeError::SshFailed(
            "refusing to copy a key line containing quotes or control characters".to_string(),
        ));
    }
    // `dir=${XDG_CONFIG_HOME:-$HOME/.config}/noissh` mirrors the client/server
    // config_dir() logic so the key lands where noisshd actually reads it. Use
    // grep -qxF for an exact, fixed-string, whole-line match to avoid duplicates.
    let remote = format!(
        "set -e; dir=\"${{XDG_CONFIG_HOME:-$HOME/.config}}/noissh\"; \
         mkdir -p \"$dir\"; chmod 700 \"$dir\" 2>/dev/null || true; \
         ak=\"$dir/authorized_keys\"; touch \"$ak\"; chmod 600 \"$ak\" 2>/dev/null || true; \
         if grep -qxF '{pubkey_line}' \"$ak\"; then echo 'noissh: key already authorized'; \
         else echo '{pubkey_line}' >> \"$ak\"; echo 'noissh: key added'; fi"
    );
    let mut cmd = Command::new(ssh_prog());
    cmd.args(extra_ssh_args);
    cmd.arg("--"); // terminate ssh option parsing (target may start with `-`)
    cmd.arg(target);
    cmd.arg(remote);
    let output = cmd.output()?;
    if output.status.success() {
        // Surface the remote's "key added" / "already authorized" line.
        let msg = String::from_utf8_lossy(&output.stdout);
        for line in msg.lines().map(str::trim).filter(|l| !l.is_empty()) {
            eprintln!("{line}");
        }
        Ok(())
    } else {
        Err(RuntimeError::SshFailed(failure_reason(&output)))
    }
}

/// Detach from the controlling SSH session so the server survives `ssh`
/// returning. Uses the `daemonize` crate (double fork + `setsid` + stdio
/// redirected to `/dev/null`). Call AFTER the
/// connect line has been printed and flushed.
pub fn daemonize() -> Result<(), RuntimeError> {
    daemonize::Daemonize::new()
        .working_directory("/")
        .start()
        .map_err(|e| RuntimeError::Io(std::io::Error::other(e.to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_line_roundtrips() {
        let key = [9u8; 32];
        let line = connect_line(60001, &key);
        let c = parse_connect_line(&line).unwrap();
        assert_eq!(c.port, 60001);
        assert_eq!(c.pubkey, key);
        assert!(c.quic);
    }

    #[test]
    fn a_connect_line_without_the_transport_token_is_a_pre_quic_server() {
        let line = format!("{CONNECT_PREFIX} 51820 {}", STANDARD.encode([4u8; 32]));
        let c = parse_connect_line(&line).unwrap();
        assert!(!c.quic);
    }

    #[test]
    fn parse_ignores_noise_lines() {
        assert!(parse_connect_line("some banner text").is_none());
        assert!(parse_connect_line("NOISSH CONNECT notaport AAAA").is_none());
    }

    #[test]
    fn parse_rejects_wrong_key_length() {
        let line = format!("{CONNECT_PREFIX} 5 {}", STANDARD.encode([1u8; 16]));
        assert!(parse_connect_line(&line).is_none());
    }

    #[test]
    fn default_server_cmd_detection() {
        assert!(is_default_server_cmd(&["noisshd".to_string()]));
        assert!(!is_default_server_cmd(&["/opt/noisshd".to_string()]));
        assert!(!is_default_server_cmd(&[
            "noisshd".to_string(),
            "--x".to_string()
        ]));
        assert!(!is_default_server_cmd(&[]));
    }

    #[test]
    fn host_extraction() {
        assert_eq!(host_of("user@example.com"), "example.com");
        assert_eq!(host_of("example.com"), "example.com");
    }

    #[test]
    fn version_line_roundtrips() {
        let line = version_line("0.4.11");
        assert_eq!(parse_version_line(&line).as_deref(), Some("0.4.11"));
        assert!(parse_version_line("NOISSH CONNECT 5 AAAA").is_none());
        assert!(parse_version_line("random banner").is_none());
        // Hardening: must start with a digit, be short, and version-ish only.
        assert!(parse_version_line("NOISSH VERSION evil").is_none());
        assert!(parse_version_line(&format!("NOISSH VERSION 0.{}", "9".repeat(40))).is_none());
        assert!(parse_version_line("NOISSH VERSION 0.4\x1b[31m.1").is_none());
        assert_eq!(
            parse_version_line("NOISSH VERSION 1.2.3-rc4").as_deref(),
            Some("1.2.3-rc4")
        );
    }

    #[test]
    fn version_ordering() {
        assert!(version_is_older("0.4.9", "0.4.10"));
        assert!(version_is_older("0.3.0", "0.4.0"));
        assert!(version_is_older("0.4.10", "1.0.0"));
        assert!(!version_is_older("0.4.10", "0.4.10")); // equal is not older
        assert!(!version_is_older("0.4.11", "0.4.10")); // newer is not older
        assert!(!version_is_older("1.0.0", "0.9.9"));
        // Tolerates non-numeric suffixes by reading leading digits per component.
        assert!(version_is_older("0.4.9-rc1", "0.4.10"));
    }

    #[test]
    fn finds_connect_line_among_others() {
        let blob = "Warning: something\nNOISSH CONNECT 7000 ".to_string()
            + &STANDARD.encode([2u8; 32])
            + "\nbye";
        let c = blob.lines().find_map(parse_connect_line).unwrap();
        assert_eq!(c.port, 7000);
        assert_eq!(c.pubkey, vec![2u8; 32]);
    }
}
