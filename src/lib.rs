#![forbid(unsafe_code)]
//! noissh runtime: wires the protocol crates into a UDP-driven client and
//! server, plus configuration/key management.
//!
//! The interesting logic lives in socket-free cores ([`server::ServerCore`],
//! [`client::ClientCore`]) so tests can drive them through an in-memory shim
//! that injects loss/reorder and rewrites source addresses. The transport is
//! QUIC (`quinn-proto`) secured by the Noise handshake (`noise-quic`); see
//! [`quic`].

pub mod client;
pub mod config;
pub mod exec;
pub mod forward;
pub mod notice;
pub mod quic;
pub mod release;
pub mod server;
pub mod serverctl;
pub mod socks;
pub mod ssh;
pub mod sshconfig;
pub mod status;
/// Test-only minisign signer (shared with the integration tests).
#[cfg(test)]
#[path = "../tests/support/sign.rs"]
pub(crate) mod testsign;
pub mod tty;
pub mod udp;
pub mod upgrade;
pub mod upgrade_remote;
pub mod xfer;

use thiserror::Error;

pub use client::{Client, ClientCore};
pub use server::{Server, ServerCore};

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("encryption error: {0}")]
    Noise(#[from] noise_core::NoiseError),
    #[error("could not parse a key: {0}")]
    Auth(#[from] auth::AuthError),
    #[error(
        "handshake failed — the server rejected the connection. Check that your key is in the \
         server's authorized_keys (run noissh-keygen to see your public key)."
    )]
    Handshake,
    /// Carries the host:port label; the binary's error printer appends the
    /// known_hosts path and the recovery steps (it knows the config location).
    #[error("host key changed for {0} — possible man-in-the-middle; aborting")]
    HostKeyMismatch(String),
    /// The server's key isn't pinned and the caller asked not to trust new
    /// keys silently. Nothing was sent to that server beyond the first
    /// handshake message (not even our own key). Carries the host:port label
    /// and the key, for the caller to show and, if the user agrees, pin.
    #[error("the host key of {label} is not known")]
    UnknownHostKey { label: String, key: [u8; 32] },
    #[error("malformed key file (expected lines 'private <base64>' and 'public <base64>')")]
    BadKeyFile,
    #[error("the connection timed out")]
    Timeout,
    /// A bad or unresolvable network address, with a complete user-facing reason.
    #[error("{0}")]
    BadAddress(String),
    /// An SSH-bootstrap failure carrying a complete, user-facing reason (often the
    /// remote `ssh`/installer's own error text, or "no connect line" when the
    /// remote server started but printed nothing parseable).
    #[error("{0}")]
    SshFailed(String),
    /// A command-line usage error with a complete, user-facing message. The
    /// binary's printer exits with status 2 for these.
    #[error("{0}")]
    Usage(String),
    #[error("file transfer failed: {0}")]
    Transfer(String),
    #[error("remote command failed: {0}")]
    Exec(String),
    #[error("QUIC error: {0}")]
    Quic(String),
    #[error("the connection was lost: {0}")]
    ConnectionLost(String),
    /// An upgrade step failed, with a complete, user-facing reason.
    #[error("{0}")]
    Upgrade(String),
}
