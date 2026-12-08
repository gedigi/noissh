//! `noissh --upgrade-server [user@]host`: upgrade a server's `noisshd` in one
//! command, over SSH.
//!
//! The verification happens here, on the client, where the release-signing
//! key is pinned: the server may run any older noisshd (even one without an
//! upgrade command), so it is not trusted to verify anything.
//!
//! 1. Ask the server for its platform (`uname -s; uname -m`) over SSH.
//! 2. Download that platform's release archive and its signature, and verify
//!    it with the pinned key (version and platform are signed too).
//! 3. Send the verified archive over the SSH connection into a private
//!    temporary directory on the server.
//! 4. Run the new `noisshd upgrade --apply --dry-run` there: if the new
//!    version would refuse the daemon's configuration (a group-writable
//!    `authorized_keys`), show why and, on a terminal, ask before fixing it.
//! 5. Run `noisshd upgrade --apply`: atomic swap, restart through systemd (or
//!    of the plain process), same-host-key check, automatic rollback; with no
//!    daemon running, the binary is just installed where `noisshd` already is.
//! 6. From here, check that the daemon answers with the host key pinned in
//!    `known_hosts`.

use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::RuntimeError;
use crate::release;

/// What to upgrade, and how.
pub struct RemoteUpgrade {
    /// `[user@]host`, as given to ssh.
    pub target: String,
    /// Extra arguments for ssh.
    pub ssh_args: Vec<String>,
    /// The release tag to install (`v0.9.0`); `None`: this client's version.
    pub release: Option<String>,
    /// Fix group/other-writable permissions without asking.
    pub fix_permissions: bool,
    /// Whether questions can be asked (a terminal).
    pub interactive: bool,
    /// The release-signing key to verify with (the pinned one in real use).
    pub signing_key: String,
    /// Where the daemon answers, and the host key pinned for it, to confirm
    /// the upgrade from this side.
    pub probe: Option<(SocketAddr, Option<[u8; 32]>)>,
    /// Extra arguments for the remote `noisshd upgrade --apply` (tests).
    pub remote_args: Vec<String>,
    /// The ssh program (default: `ssh`, or `$NOISSH_SSH`); tests.
    pub ssh_program: Option<String>,
    /// Where releases come from (default: [`release::release_base`]); tests.
    pub release_base: Option<String>,
}

impl RemoteUpgrade {
    /// An upgrade of `target` with the defaults.
    pub fn new(target: &str, signing_key: String) -> Self {
        RemoteUpgrade {
            target: target.to_string(),
            ssh_args: Vec::new(),
            release: None,
            fix_permissions: false,
            interactive: false,
            signing_key,
            probe: None,
            remote_args: Vec::new(),
            ssh_program: None,
            release_base: None,
        }
    }
}

fn ssh(o: &RemoteUpgrade) -> Command {
    let prog = o.ssh_program.clone().unwrap_or_else(crate::ssh::ssh_prog);
    let mut c = Command::new(prog);
    c.args(&o.ssh_args).arg("--").arg(&o.target);
    c
}

fn ssh_output(o: &RemoteUpgrade, remote: &str) -> Result<std::process::Output, RuntimeError> {
    Ok(ssh(o).arg(remote).stdin(Stdio::null()).output()?)
}

/// Single-quote `s` for the remote shell.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Upgrade the server's noisshd (see the module docs).
pub fn upgrade_server(o: &RemoteUpgrade) -> Result<(), RuntimeError> {
    let fail = RuntimeError::Upgrade;
    // 1. The server's platform.
    let out = ssh_output(o, "uname -s; uname -m")?;
    if !out.status.success() {
        return Err(fail(format!(
            "can't reach {} over ssh: {}",
            o.target,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let (os, arch) = (lines.next().unwrap_or(""), lines.next().unwrap_or(""));
    let target = release::target_triple(os, arch).ok_or_else(|| {
        fail(format!(
            "no prebuilt noisshd for {} {} (install it from source there)",
            os.trim(),
            arch.trim()
        ))
    })?;

    // 2. Download and verify here.
    let tag = o
        .release
        .clone()
        .unwrap_or_else(|| format!("v{}", env!("CARGO_PKG_VERSION")));
    eprintln!("noissh: downloading noisshd {tag} for {target}…");
    let base = o.release_base.clone().unwrap_or_else(release::release_base);
    let verified =
        release::download_verified(&base, Some(&tag), &target, &o.signing_key).map_err(fail)?;
    eprintln!(
        "noissh: verified the signature of noisshd v{} ({})",
        verified.version,
        release::asset_name(&target)
    );

    // 3. Send it over SSH into a private temporary directory there.
    let dir = upload(o, &verified.archive)?;
    let result = remote_apply(o, &dir);
    let _ = ssh_output(o, &format!("rm -rf {}", sh_quote(&dir)));
    result?;

    // 6. Confirm from this side: the daemon answers with the pinned key.
    if let Some((addr, pinned)) = o.probe {
        match crate::client::Client::probe_host_key(addr, Duration::from_secs(5)) {
            Ok(k) if pinned.is_none_or(|p| p == k) => eprintln!(
                "noissh: {addr} answers with host key {}{}",
                STANDARD.encode(k),
                if pinned.is_some() {
                    " (matches known_hosts)"
                } else {
                    ""
                }
            ),
            Ok(k) => {
                return Err(fail(format!(
                    "after the upgrade, {addr} answers with host key {}, which does not match \
                     the one pinned in known_hosts",
                    STANDARD.encode(k)
                )));
            }
            Err(e) => eprintln!(
                "noissh: note: couldn't reach the daemon directly on {addr} ({e}); the server \
                 side confirmed the upgrade"
            ),
        }
    }
    Ok(())
}

/// Send the archive over SSH; returns the remote directory holding the
/// unpacked binaries.
fn upload(o: &RemoteUpgrade, archive: &std::path::Path) -> Result<String, RuntimeError> {
    let remote = "umask 077 && d=$(mktemp -d \"${TMPDIR:-/tmp}/noissh-upgrade.XXXXXX\") && \
                  tar -xzf - -C \"$d\" noissh noisshd && printf '%s\\n' \"$d\"";
    let mut child = ssh(o)
        .arg(remote)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let data = std::fs::read(archive)?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&data);
    }
    let out = child.wait_with_output()?;
    let dir = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || !dir.starts_with('/') {
        return Err(RuntimeError::Upgrade(format!(
            "couldn't copy the release to {}",
            o.target
        )));
    }
    Ok(dir)
}

/// Run the new noisshd's upgrade on the server: a dry run first (to ask
/// about permission fixes), then the real one, its output streamed.
fn remote_apply(o: &RemoteUpgrade, dir: &str) -> Result<(), RuntimeError> {
    let bin = format!("{}/noisshd", sh_quote(dir));
    // Where to install if no daemon runs: where noisshd already is.
    let or_install = "\"$(command -v noisshd || printf '%s' \"$HOME/.local/bin/noisshd\")\"";
    let extra: String = o
        .remote_args
        .iter()
        .map(|a| format!(" {}", sh_quote(a)))
        .collect();
    let base = format!("{bin} upgrade --apply --or-install {or_install}{extra}");

    let mut fix = o.fix_permissions;
    if !fix {
        let dry = ssh_output(o, &format!("{base} --dry-run"))?;
        let report = format!(
            "{}{}",
            String::from_utf8_lossy(&dry.stdout),
            String::from_utf8_lossy(&dry.stderr)
        );
        match dry.status.code() {
            Some(0) => {}
            Some(3) => {
                eprint!("{report}");
                if crate::notice::offer(
                    "noissh: fix these permissions on the server (chmod go-w) and upgrade?",
                    o.interactive,
                    crate::notice::stdin_line,
                ) {
                    fix = true;
                } else {
                    return Err(RuntimeError::Upgrade(
                        "nothing was changed: the new noisshd would refuse this configuration \
                         (rerun with --fix-permissions to fix it)"
                            .to_string(),
                    ));
                }
            }
            _ => {
                return Err(RuntimeError::Upgrade(format!(
                    "the upgrade can't proceed:\n{}",
                    report.trim_end()
                )));
            }
        }
    }
    let cmd = if fix {
        format!("{base} --fix-permissions")
    } else {
        base
    };
    let st = ssh(o).arg(cmd).stdin(Stdio::null()).status()?;
    match st.code() {
        Some(0) => Ok(()),
        Some(4) => Err(RuntimeError::Upgrade(
            "the new noisshd did not come up; the server rolled back to the previous version \
             (see above)"
                .to_string(),
        )),
        _ => Err(RuntimeError::Upgrade(
            "the upgrade failed on the server (see above)".to_string(),
        )),
    }
}

/// The pinned key, as an owned string, or why this build can't upgrade.
pub fn pinned_key() -> Result<String, RuntimeError> {
    release::pinned_key()
        .map(str::to_string)
        .map_err(RuntimeError::Upgrade)
}
