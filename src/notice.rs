//! Telling the user that a server runs an older `noisshd`.
//!
//! On a direct connection the server announces its version in the session
//! (its first control message, over the authenticated connection). When it is
//! older than this client, the user is told once per server and version, with
//! the command that upgrades it; on a terminal the upgrade is also offered.
//! Scripts and tools (no terminal) only get the one-line notice on stderr,
//! never a prompt. A server that announces no version is not checked.

use std::io::Write;
use std::path::{Path, PathBuf};

use crate::config::config_dir;
use crate::release::is_older;

/// Where notices already shown are remembered (`host version` per line).
pub fn store_path() -> PathBuf {
    config_dir().join("upgrade-notices")
}

/// The notice for `host` running `server`, if it is older than `ours`.
pub fn outdated_message(host: &str, target: &str, server: &str, ours: &str) -> Option<String> {
    is_older(server, ours).then(|| {
        format!(
            "noissh: {host} runs noisshd {server}; {ours} is available (it may include security \
             fixes) — upgrade it with: noissh --upgrade-server {target}"
        )
    })
}

/// Whether `host` running `version` hasn't been noticed yet; records it.
/// A store that can't be written means the notice may show again: better
/// than never showing it.
pub fn first_time(store: &Path, host: &str, version: &str) -> bool {
    let entry = format!("{host} {version}");
    if let Ok(text) = std::fs::read_to_string(store)
        && text.lines().any(|l| l == entry)
    {
        return false;
    }
    if let Some(dir) = store.parent() {
        let _ = crate::config::create_private_dir(dir);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(store)
    {
        let _ = writeln!(f, "{entry}");
    }
    true
}

/// The notice to show now for `host` running `server`: `Some` when it is
/// older than this client and hasn't been shown for this version yet.
pub fn notice_once(store: &Path, host: &str, target: &str, server: &str) -> Option<String> {
    let msg = outdated_message(host, target, server, env!("CARGO_PKG_VERSION"))?;
    first_time(store, host, server).then_some(msg)
}

/// Ask `question` (default no) — only when `interactive`; otherwise answer
/// no without reading anything, so scripts never block. `read_line` supplies
/// the answer (stdin in real use).
pub fn offer(
    question: &str,
    interactive: bool,
    read_line: impl FnOnce() -> Option<String>,
) -> bool {
    if !interactive {
        return false;
    }
    eprint!("{question} [y/N] ");
    let _ = std::io::stderr().flush();
    matches!(
        read_line().as_deref().map(str::trim),
        Some("y" | "Y" | "yes" | "Yes" | "YES")
    )
}

/// Read one line from stdin.
pub fn stdin_line() -> Option<String> {
    use std::io::BufRead;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).ok()?;
    Some(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> crate::release::TempDir {
        crate::release::TempDir::new("notice-test").unwrap()
    }

    #[test]
    fn an_older_server_is_reported_with_the_upgrade_command() {
        let m = outdated_message("srv", "me@srv", "0.7.0", "0.9.0").unwrap();
        assert!(m.contains("srv runs noisshd 0.7.0"), "{m}");
        assert!(m.contains("0.9.0 is available"), "{m}");
        assert!(m.contains("noissh --upgrade-server me@srv"), "{m}");
        assert!(outdated_message("srv", "srv", "0.9.0", "0.9.0").is_none());
        assert!(outdated_message("srv", "srv", "1.0.0", "0.9.0").is_none());
    }

    #[test]
    fn the_notice_is_shown_once_per_server_version() {
        let d = store();
        let s = d.path().join("notices");
        assert!(notice_once(&s, "srv:51820", "srv", "0.0.1").is_some());
        assert!(notice_once(&s, "srv:51820", "srv", "0.0.1").is_none());
        // Another server, or the same one on another old version: shown.
        assert!(notice_once(&s, "other:51820", "other", "0.0.1").is_some());
        assert!(notice_once(&s, "srv:51820", "srv", "0.0.2").is_some());
        // An up-to-date server is never noticed (nor recorded).
        assert!(notice_once(&s, "new:51820", "new", env!("CARGO_PKG_VERSION")).is_none());
    }

    #[test]
    fn no_prompt_without_a_terminal() {
        let mut read = false;
        assert!(!offer("Upgrade?", false, || {
            read = true;
            Some("y\n".into())
        }));
        assert!(!read, "stdin must not be read without a terminal");
        assert!(offer("Upgrade?", true, || Some("y\n".into())));
        assert!(!offer("Upgrade?", true, || Some("\n".into())));
    }
}
