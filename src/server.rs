//! Server runtime: a socket-free [`ServerCore`] (drivable by in-memory tests)
//! plus a [`Server`] UDP driver used by the `noisshd` binary.
//!
//! Each client session is one QUIC connection (`quinn-proto`, Noise handshake
//! from `noise-quic`). A session's shell outlives its connection for a grace
//! period, so a client that reconnects (after sleep or a network change QUIC
//! migration couldn't cover, or a restart) gets the same running shell back.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use auth::AuthorizedKeys;
use bytes::BytesMut;
use noise_core::Keypair;
use proto::{ControlMsg, ServerShell, authorize_client};
use pty::{LocalLogin, LoginSession, PtyError, PtyHandle, SpawnRequest};
use quinn_proto::{
    Connection, ConnectionError, ConnectionHandle, DatagramEvent, Endpoint, Event, VarInt,
};
use wire::{Frame, StreamKind};

use crate::RuntimeError;
use crate::quic::{self, Streams};
pub use crate::quic::{SessionId, StreamEvent};

struct ServerSession {
    /// The session's QUIC connection; `None` once it has fully gone away.
    conn: Option<(ConnectionHandle, Connection)>,
    streams: Streams,
    /// The connection completed its handshake (the client is authenticated).
    established: bool,
    /// The connection has been lost or closed.
    lost: bool,
    /// The peer closed the connection deliberately (application close).
    closed_by_peer: bool,
    /// The authenticated client static key, used to reattach a returning client.
    client_key: Option<[u8; 32]>,
    shell: Option<ServerShell>,
    pty: Option<PtyHandle>,
    rows: u16,
    cols: u16,
    /// Set once the shell has exited (or the client said goodbye).
    exit_status: Option<i32>,
    exit_sent_at: Option<Instant>,
    /// Last time an authenticated packet arrived on this session's connection.
    last_heard: Instant,
    /// Frames received so far, as last seen: frames are only counted from
    /// packets that passed authentication, so a rise means the peer (not
    /// someone replaying its connection id) was heard.
    rx_frames: u64,
    /// When the connection was lost while a shell kept running.
    detached_at: Option<Instant>,
    /// When the connection arrived (bounds how long a handshake may take).
    created_at: Instant,
    /// Screen-state pacing: the last diff sent and when.
    diff_sent_seq: u64,
    diff_sent_at: Instant,
}

impl ServerSession {
    fn conn(&mut self) -> Option<&mut Connection> {
        self.conn.as_mut().map(|(_, c)| c)
    }

    fn shell_running(&self) -> bool {
        self.exit_status.is_none() && self.pty.is_some()
    }
}

/// How long a shell outlives a lost connection, waiting for its client to
/// reconnect.
pub const DETACH_GRACE: Duration = Duration::from_secs(15 * 60);

/// A new connection asking for a shell takes over a running shell of the same
/// client key once that shell's own connection has been silent this long
/// (its client is gone: restarted, or moved without telling us). Twice the
/// client's keep-alive interval plus margin.
pub const REATTACH_SILENCE: Duration = Duration::from_secs(8);

/// How long to wait, after sending a shell's exit status, for the client to
/// close the connection before closing it ourselves.
const EXIT_LINGER: Duration = Duration::from_secs(2);

/// Minimum interval between screen updates (coalesces bursts of output).
const DIFF_INTERVAL: Duration = Duration::from_millis(8);

/// Cap on established sessions (connected or detached), bounding memory and
/// processes.
const MAX_SESSIONS: usize = 512;

/// Cap on handshakes in progress, separate from established sessions so a
/// flood of half-open handshakes can't lock out real clients (or a client
/// coming back to its detached shell).
const MAX_HANDSHAKES: usize = 256;

/// Above this many handshakes in progress, a client must first prove it owns
/// its source address (a QUIC Retry round trip), so spoofed-source packets
/// create no state at all.
const RETRY_ABOVE: usize = 16;

/// A handshake that hasn't completed within this time is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Control-stream backlog above which a large screen diff is held back (a
/// later, up-to-date diff replaces it).
const DIFF_BACKLOG: usize = 256 * 1024;

/// Make `dir` a private directory of the current user: create it with mode
/// 0700 if missing; if it exists it must be a real directory (not a symlink)
/// that we own, and is tightened to 0700.
fn secure_dir(dir: &std::path::Path) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    let uid = nix::unistd::Uid::current().as_raw();
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(Error::new(
                    ErrorKind::AlreadyExists,
                    "agent socket dir is not a directory",
                ));
            }
            if meta.uid() != uid {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    "agent socket dir not owned by current user",
                ));
            }
            // Tighten in case a previous run (or umask) left it loose.
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            std::fs::DirBuilder::new().mode(0o700).create(dir)
        }
        Err(e) => Err(e),
    }
}

/// The per-user directory under which forwarded agent sockets live, private to
/// the owning user (mode 0700) so no other local user can reach the sockets.
/// Chosen once per process:
///
/// 1. `$XDG_RUNTIME_DIR/noissh` (a per-user directory no one else can write);
/// 2. `<tmp>/noissh-<uid>`;
/// 3. if another user has taken that name (the temp directory is shared, so
///    anyone can create it first to deny us agent forwarding), a directory
///    with a random name next to it.
fn agent_socket_dir() -> Option<std::path::PathBuf> {
    static DIR: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let uid = nix::unistd::Uid::current().as_raw();
        let mut candidates = Vec::new();
        if let Some(rt) = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from)
            && rt.is_absolute()
        {
            candidates.push(rt.join("noissh"));
        }
        let tmp = std::env::temp_dir();
        candidates.push(tmp.join(format!("noissh-{uid}")));
        let mut rnd = [0u8; 8];
        if getrandom::fill(&mut rnd).is_ok() {
            let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
            candidates.push(tmp.join(format!("noissh-{uid}-{hex}")));
        }
        candidates.into_iter().find(|d| secure_dir(d).is_ok())
    })
    .clone()
}

/// Filesystem path for a session's forwarded SSH agent socket. Unique per
/// process and session so concurrent sessions never collide. The containing
/// directory is what keeps the socket private; see [`agent_socket_dir`].
/// `None` if no private directory could be set up (agent forwarding is then
/// not offered).
fn agent_socket_path(sid: SessionId) -> Option<String> {
    Some(
        agent_socket_dir()?
            .join(format!("agent-{}-{sid:016x}.sock", std::process::id()))
            .to_string_lossy()
            .into_owned(),
    )
}

/// Largest terminal a client may ask for. The screen is kept in memory (several
/// copies of it), so the size a client names must be bounded: 512 × 2048 is
/// the most cells the client's own diff decoder accepts (2^20).
pub const MAX_ROWS: u16 = 512;
pub const MAX_COLS: u16 = 2048;

fn clamp_size(rows: u16, cols: u16) -> (u16, u16) {
    (rows.clamp(1, MAX_ROWS), cols.clamp(1, MAX_COLS))
}

/// Frames received on a connection so far. Only packets that passed
/// authentication contribute, and every such packet carries at least one of
/// these frames or is a reply to ours.
fn rx_frame_count(conn: &Connection) -> u64 {
    let f = conn.stats().frame_rx;
    f.acks
        + f.ping
        + f.stream
        + f.datagram
        + f.crypto
        + f.max_data
        + f.max_stream_data
        + f.reset_stream
        + f.stop_sending
        + f.path_challenge
        + f.path_response
        + f.connection_close
        + f.immediate_ack
        + f.ack_frequency
        + f.new_connection_id
        + f.retire_connection_id
}

/// Socket-free server logic: consumes datagrams, returns datagrams to send.
pub struct ServerCore {
    endpoint: Endpoint,
    crypto: Arc<noise_quic::ServerConfig>,
    public: Vec<u8>,
    login: Box<dyn LoginSession + Send>,
    command: Option<Vec<String>>,
    user: Option<String>,
    /// The session is confined to `command`: nothing else the client could
    /// use to run code or move data is served.
    restricted: bool,
    /// The keys clients may connect with; shared with the handshake check so
    /// it can be replaced while running.
    authorized: Arc<std::sync::RwLock<AuthorizedKeys>>,
    conns: HashMap<ConnectionHandle, SessionId>,
    sessions: HashMap<SessionId, ServerSession>,
    next_sid: SessionId,
    ever_active: bool,
    detach_grace: Duration,
    reattach_silence: Duration,
    /// The version announced to clients (this build's; tests override it).
    announced_version: String,
    /// Handshakes in progress above which new clients get a Retry.
    retry_above: usize,
    /// Stream lifecycle events surfaced to the driver, tagged by session.
    stream_events: Vec<(SessionId, StreamEvent)>,
    /// Remote-forward (`-R`) listen requests surfaced to the driver:
    /// (session, bind_port, target).
    remote_forward_requests: Vec<(SessionId, u16, String)>,
    /// Agent-forwarding socket requests surfaced to the driver: (session, path).
    /// The driver binds a Unix listener at `path`; the spawned shell already has
    /// `SSH_AUTH_SOCK=path` in its environment.
    agent_socket_requests: Vec<(SessionId, String)>,
    /// Datagrams produced outside `handle_packet`/`tick` results.
    out: Vec<quic::Batch>,
    /// Datagrams per batch the driver's socket can send at once (GSO).
    max_segments: usize,
}

impl ServerCore {
    /// Build a server core. `command` overrides the login shell (used by tests);
    /// `login` selects the login backend (`LocalLogin` for the portable path).
    pub fn new(
        keypair: Keypair,
        authorized: AuthorizedKeys,
        login: Box<dyn LoginSession + Send>,
        command: Option<Vec<String>>,
    ) -> Self {
        Self::build(keypair, authorized, login, command, quic::IDLE_TIMEOUT)
    }

    fn build(
        keypair: Keypair,
        authorized: AuthorizedKeys,
        login: Box<dyn LoginSession + Send>,
        command: Option<Vec<String>>,
        idle: Duration,
    ) -> Self {
        let private = quic::key32(&keypair.private).unwrap_or([0; 32]);
        let authorized = Arc::new(std::sync::RwLock::new(authorized));
        let check: noise_quic::PeerCheck = {
            let authorized = authorized.clone();
            Arc::new(move |key: &[u8; 32]| {
                let keys = authorized.read().unwrap_or_else(|e| e.into_inner());
                authorize_client(&keys, key)
            })
        };
        let crypto = Arc::new(noise_quic::ServerConfig::new(private, check));
        let cfg = Self::server_config(crypto.clone(), idle);
        ServerCore {
            endpoint: Endpoint::new(
                quic::server_endpoint_config(&private),
                Some(cfg),
                true,
                None,
            ),
            crypto,
            public: keypair.public.clone(),
            login,
            command,
            user: None,
            restricted: false,
            authorized,
            conns: HashMap::new(),
            sessions: HashMap::new(),
            next_sid: 1,
            ever_active: false,
            detach_grace: DETACH_GRACE,
            reattach_silence: REATTACH_SILENCE,
            announced_version: env!("CARGO_PKG_VERSION").to_string(),
            retry_above: RETRY_ABOVE,
            stream_events: Vec::new(),
            remote_forward_requests: Vec::new(),
            agent_socket_requests: Vec::new(),
            out: Vec::new(),
            max_segments: 1,
        }
    }

    fn server_config(
        crypto: Arc<noise_quic::ServerConfig>,
        idle: Duration,
    ) -> Arc<quinn_proto::ServerConfig> {
        let mut cfg =
            quinn_proto::ServerConfig::new(crypto, Arc::new(noise_quic::TokenKey::random()));
        cfg.transport_config(quic::transport_config(idle, None));
        cfg.max_incoming(MAX_SESSIONS);
        Arc::new(cfg)
    }

    /// Override the connection idle timeout, the detached-shell grace and the
    /// reattach silence (tests).
    pub fn with_timeouts(mut self, idle: Duration, grace: Duration, silence: Duration) -> Self {
        let cfg = Self::server_config(self.crypto.clone(), idle);
        self.endpoint.set_server_config(Some(cfg));
        self.detach_grace = grace;
        self.reattach_silence = silence;
        self
    }

    /// Send every new client a Retry (address validation) first, or only
    /// above [`RETRY_ABOVE`] handshakes in progress (the default; tests).
    pub fn with_retry_always(mut self, always: bool) -> Self {
        self.retry_above = if always { 0 } else { RETRY_ABOVE };
        self
    }

    /// Set the target user for spawned sessions (privsep backend).
    pub fn with_user(mut self, user: Option<String>) -> Self {
        self.user = user;
        self
    }

    /// Whether a privsep target user is configured. When set, the shell drops to
    /// that user at exec (in the child), but the driver process does NOT — so it
    /// cannot safely perform file-transfer / agent I/O confined to that user.
    /// Those features are refused in this mode to avoid acting with the driver's
    /// (possibly root) privileges on the client's behalf. The supported
    /// multi-user model (SSH bootstrap, or a daemon already running as the target
    /// user) has process identity == session identity and is unaffected.
    pub fn privsep_active(&self) -> bool {
        self.user.is_some()
    }

    /// Confine sessions to the configured command (`--command` on a standing
    /// daemon): remote commands, file transfer, port forwarding and agent
    /// forwarding are refused, so a client gets that command and nothing else.
    pub fn with_restricted(mut self, restricted: bool) -> Self {
        self.restricted = restricted;
        self
    }

    /// Whether anything beyond the session's shell (remote commands, file
    /// transfer, port forwarding, agent forwarding) is refused: under a
    /// `--user` drop, where the driver would act with its own (root)
    /// identity, and for a daemon confined to a command.
    pub fn extras_refused(&self) -> bool {
        self.user.is_some() || self.restricted
    }

    /// Replace the set of authorized client keys (the file changed). New
    /// handshakes use the new set at once; sessions of a key that is no
    /// longer listed are closed and their shells stopped.
    pub fn set_authorized_keys(&mut self, keys: AuthorizedKeys) {
        let now = Instant::now();
        for s in self.sessions.values_mut() {
            let listed = s.client_key.is_none_or(|k| authorize_client(&keys, &k));
            if listed {
                continue;
            }
            if let Some((_, conn)) = s.conn.as_mut() {
                conn.close(now, VarInt::from_u32(1), "key no longer authorized".into());
            }
            if let Some(pty) = &mut s.pty {
                let _ = pty.kill();
            }
            s.pty = None;
            s.streams.fail_all();
            s.lost = true;
            // Like a deliberate close: no detached shell is kept.
            s.closed_by_peer = true;
        }
        *self.authorized.write().unwrap_or_else(|e| e.into_inner()) = keys;
    }

    /// One-shot lifecycle: true once a session existed and every session has
    /// since ended.
    pub fn all_done(&self) -> bool {
        self.ever_active && self.sessions.values().all(|s| !s.established)
    }

    /// Use the portable local-login backend running the current user's shell.
    pub fn local(keypair: Keypair, authorized: AuthorizedKeys) -> Self {
        ServerCore::new(keypair, authorized, Box::new(LocalLogin), None)
    }

    /// Announce `version` instead of this build's (tests of version checks).
    pub fn with_announced_version(mut self, version: &str) -> Self {
        self.announced_version = version.to_string();
        self
    }

    /// Force a fixed command instead of the login shell (deterministic tests).
    pub fn with_command(mut self, command: Vec<String>) -> Self {
        self.command = Some(command);
        self
    }

    /// Established sessions (connected, or detached with a running shell).
    pub fn session_count(&self) -> usize {
        self.sessions.values().filter(|s| s.established).count()
    }

    /// The server's static public key (for clients to pin).
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Handle one inbound datagram from `src`; returns datagrams to send (for
    /// a connection still in its handshake; an established session's events
    /// and replies are processed by [`ServerCore::tick`]).
    pub fn handle_packet(&mut self, src: SocketAddr, buf: &[u8]) -> Vec<(SocketAddr, Vec<u8>)> {
        quic::split_batches(self.handle_datagram(src, None, None, buf))
    }

    /// Datagrams per batch the driver's socket can send in one call (GSO);
    /// 1 (the default) yields single datagrams.
    pub fn set_max_segments(&mut self, n: usize) {
        self.max_segments = n.max(1);
    }

    /// [`ServerCore::handle_packet`] with the local address the datagram
    /// arrived on and its ECN marking (from the socket), returning batches for
    /// a GSO-capable socket.
    pub fn handle_datagram(
        &mut self,
        src: SocketAddr,
        local_ip: Option<std::net::IpAddr>,
        ecn: Option<quinn_proto::EcnCodepoint>,
        buf: &[u8],
    ) -> Vec<quic::Batch> {
        let now = Instant::now();
        let mut resp = Vec::new();
        let sid =
            match self
                .endpoint
                .handle(now, src, local_ip, ecn, BytesMut::from(buf), &mut resp)
            {
                Some(DatagramEvent::NewConnection(incoming)) => {
                    let handshakes = self.sessions.values().filter(|s| !s.established).count();
                    let established = self.sessions.len() - handshakes;
                    if handshakes >= self.retry_above
                        && !incoming.remote_address_validated()
                        && incoming.may_retry()
                    {
                        match self.endpoint.retry(incoming, &mut resp) {
                            Ok(t) => self.out.push(quic::Batch {
                                dest: t.destination,
                                data: resp[..t.size].to_vec(),
                                segment_size: t.segment_size,
                                ecn: t.ecn,
                            }),
                            Err(e) => self.endpoint.ignore(e.into_incoming()),
                        }
                        None
                    } else if handshakes >= MAX_HANDSHAKES || established >= MAX_SESSIONS {
                        let t = self.endpoint.refuse(incoming, &mut resp);
                        self.out.push(quic::Batch {
                            dest: t.destination,
                            data: resp[..t.size].to_vec(),
                            segment_size: t.segment_size,
                            ecn: t.ecn,
                        });
                        None
                    } else {
                        let mut buf = Vec::new();
                        match self.endpoint.accept(incoming, now, &mut buf, None) {
                            Ok((ch, conn)) => Some(self.add_session(ch, conn, now)),
                            Err(e) => {
                                if let Some(t) = e.response {
                                    self.out.push(quic::Batch {
                                        dest: t.destination,
                                        data: buf[..t.size].to_vec(),
                                        segment_size: t.segment_size,
                                        ecn: t.ecn,
                                    });
                                }
                                None
                            }
                        }
                    }
                }
                Some(DatagramEvent::ConnectionEvent(ch, ev)) => {
                    let sid = self.conns.get(&ch).copied();
                    match sid.and_then(|sid| self.sessions.get_mut(&sid)) {
                        Some(s) => {
                            if let Some(conn) = s.conn() {
                                conn.handle_event(ev);
                            }
                            // `last_heard` is updated in `service`, and only
                            // for packets that authenticate: this datagram
                            // may be forged.
                            // Established sessions are serviced once per batch of
                            // datagrams, in `tick`; handshakes answer at once.
                            if s.established { None } else { sid }
                        }
                        None => None,
                    }
                }
                Some(DatagramEvent::Response(t)) => {
                    self.out.push(quic::Batch {
                        dest: t.destination,
                        data: resp[..t.size].to_vec(),
                        segment_size: t.segment_size,
                        ecn: t.ecn,
                    });
                    None
                }
                None => None,
            };
        if let Some(sid) = sid {
            self.service(sid, now);
        }
        std::mem::take(&mut self.out)
    }

    fn add_session(&mut self, ch: ConnectionHandle, conn: Connection, now: Instant) -> SessionId {
        let sid = self.next_sid;
        self.next_sid += 1;
        self.conns.insert(ch, sid);
        self.sessions.insert(
            sid,
            ServerSession {
                conn: Some((ch, conn)),
                streams: Streams::new(true),
                established: false,
                lost: false,
                closed_by_peer: false,
                client_key: None,
                shell: None,
                pty: None,
                rows: 24,
                cols: 80,
                exit_status: None,
                exit_sent_at: None,
                last_heard: now,
                rx_frames: 0,
                created_at: now,
                detached_at: None,
                diff_sent_seq: 0,
                diff_sent_at: now,
            },
        );
        sid
    }

    /// Process a session's connection events and received frames, then queue
    /// its outgoing datagrams.
    fn service(&mut self, sid: SessionId, now: Instant) {
        let mut frames = Vec::new();
        {
            let Some(s) = self.sessions.get_mut(&sid) else {
                return;
            };
            let Some((ch, conn)) = s.conn.as_mut() else {
                return;
            };
            while let Some(ev) = conn.poll_endpoint_events() {
                if let Some(cev) = self.endpoint.handle_event(*ch, ev) {
                    conn.handle_event(cev);
                }
            }
            let rx = rx_frame_count(conn);
            if rx != s.rx_frames {
                s.rx_frames = rx;
                s.last_heard = now;
            }
            while let Some(ev) = conn.poll() {
                match ev {
                    Event::Connected => {
                        s.established = true;
                        s.client_key = quic::peer_key(conn);
                        self.ever_active = true;
                        let v = ControlMsg::ServerVersion(self.announced_version.clone());
                        s.streams
                            .send_frame(conn, &Frame::Control { data: v.encode() });
                    }
                    Event::ConnectionLost { reason } => {
                        s.lost = true;
                        s.closed_by_peer = matches!(reason, ConnectionError::ApplicationClosed(_));
                        s.streams.fail_all();
                    }
                    Event::Stream(se) => s.streams.on_event(conn, se),
                    Event::DatagramReceived => s.streams.read_datagrams(conn),
                    _ => {}
                }
            }
            frames.extend(s.streams.take_frames());
            for ev in s.streams.take_events() {
                self.stream_events.push((sid, ev));
            }
        }
        for f in frames {
            self.handle_frame(sid, f, now);
        }
        if let Some(s) = self.sessions.get_mut(&sid)
            && let Some((_, conn)) = s.conn.as_mut()
        {
            s.streams.flush(conn);
            self.out
                .extend(quic::drain_transmits(conn, now, self.max_segments));
        }
    }

    fn handle_frame(&mut self, sid: SessionId, frame: Frame, now: Instant) {
        match frame {
            Frame::Input { data, .. } => {
                if let Some(s) = self.sessions.get(&sid)
                    && let Some(pty) = &s.pty
                {
                    let _ = pty.write(&data);
                }
            }
            Frame::Ack { seq } => {
                if let Some(shell) = self.sessions.get_mut(&sid).and_then(|s| s.shell.as_mut()) {
                    shell.on_state_ack(seq);
                }
            }
            Frame::Control { data } => {
                if let Ok(msg) = ControlMsg::decode(&data) {
                    self.handle_control(sid, msg, now);
                }
            }
            _ => {}
        }
    }

    fn handle_control(&mut self, sid: SessionId, msg: ControlMsg, now: Instant) {
        match msg {
            ControlMsg::OpenShell {
                cols,
                rows,
                term,
                agent,
            } => {
                let (rows, cols) = clamp_size(rows, cols);
                let Some(s) = self.sessions.get(&sid) else {
                    return;
                };
                if s.pty.is_some() {
                    return; // already open
                }
                let key = s.client_key;
                // Reattach: a running shell of the same client whose connection
                // is gone (or silent long enough that its client must be).
                let silence = self.reattach_silence;
                let old = self.sessions.iter().find_map(|(k, o)| {
                    (*k != sid
                        && key.is_some()
                        && o.client_key == key
                        && o.shell_running()
                        && (o.lost || now.duration_since(o.last_heard) >= silence))
                        .then_some(*k)
                });
                if let Some(old_sid) = old
                    && let Some(mut o) = self.sessions.remove(&old_sid)
                {
                    if let Some((ch, conn)) = o.conn.as_mut() {
                        conn.close(now, VarInt::from_u32(1), "reattached elsewhere".into());
                        self.out
                            .extend(quic::drain_transmits(conn, now, self.max_segments));
                        self.conns.remove(ch);
                    }
                    let Some(s) = self.sessions.get_mut(&sid) else {
                        return;
                    };
                    if let Some(shell) = &mut o.shell {
                        shell.rebind_to_new_client();
                        shell.resize(rows as usize, cols as usize);
                    }
                    if let Some(pty) = &o.pty {
                        let _ = pty.set_winsize(rows, cols);
                    }
                    s.shell = o.shell.take();
                    s.pty = o.pty.take();
                    s.rows = rows;
                    s.cols = cols;
                    s.diff_sent_seq = 0;
                    return;
                }
                // Agent forwarding: expose a Unix socket and point SSH_AUTH_SOCK
                // at it. The driver binds the actual listener (I/O); connections
                // to it are tunnelled back to the client's local agent. Refused
                // under privsep: the driver (not the dropped shell user) would
                // own the socket and accept its connections.
                let mut env = Vec::new();
                let agent_path = if agent && !self.extras_refused() {
                    agent_socket_path(sid)
                } else {
                    None
                };
                if let Some(path) = &agent_path {
                    env.push(("SSH_AUTH_SOCK".to_string(), path.clone()));
                }
                let req = SpawnRequest {
                    user: self.user.clone(),
                    command: self.command.clone(),
                    env,
                    term,
                    rows,
                    cols,
                };
                if let Ok(handle) = self.login.spawn(&req)
                    && let Some(s) = self.sessions.get_mut(&sid)
                {
                    let _ = handle.set_nonblocking(true);
                    s.rows = rows;
                    s.cols = cols;
                    s.shell = Some(ServerShell::new(rows as usize, cols as usize));
                    s.pty = Some(handle);
                    if let Some(path) = agent_path {
                        self.agent_socket_requests.push((sid, path));
                    }
                }
            }
            ControlMsg::Resize { cols, rows } => {
                let (rows, cols) = clamp_size(rows, cols);
                let Some(s) = self.sessions.get_mut(&sid) else {
                    return;
                };
                s.rows = rows;
                s.cols = cols;
                if let Some(pty) = &s.pty {
                    let _ = pty.set_winsize(rows, cols);
                }
                if let Some(shell) = &mut s.shell {
                    shell.resize(rows as usize, cols as usize);
                }
            }
            ControlMsg::RemoteForward { bind_port, target } => {
                // Refused where the driver must not open sockets for the
                // client (a `--user` drop: it would listen as root, and could
                // take a privileged port; or a daemon confined to a command).
                if !self.extras_refused() {
                    self.remote_forward_requests.push((sid, bind_port, target));
                }
            }
            ControlMsg::Bye => {
                if let Some(s) = self.sessions.get_mut(&sid) {
                    s.exit_status.get_or_insert(0);
                }
            }
            _ => {}
        }
    }

    /// Pump PTYs into the emulators, send screen updates and exit notices, run
    /// connection timers, and retire finished sessions.
    pub fn tick(&mut self) -> Vec<(SocketAddr, Vec<u8>)> {
        quic::split_batches(self.tick_batches())
    }

    /// [`ServerCore::tick`], returning batches for a GSO-capable socket.
    pub fn tick_batches(&mut self) -> Vec<quic::Batch> {
        let now = Instant::now();
        let sids: Vec<SessionId> = self.sessions.keys().copied().collect();
        let mut finished = Vec::new();
        for sid in sids {
            let Some(s) = self.sessions.get_mut(&sid) else {
                continue;
            };
            if let Some(conn) = s.conn()
                && conn.poll_timeout().is_some_and(|t| t <= now)
            {
                conn.handle_timeout(now);
            }
            Self::pump_pty(s);
            // Detect child exit: record the status and release the PTY.
            if s.exit_status.is_none()
                && let Some(pty) = &mut s.pty
                && let Ok(Some(status)) = pty.try_wait()
            {
                // Drain whatever the shell printed last.
                Self::pump_pty(s);
                s.exit_status = Some(status);
                s.pty = None;
            }
            if !s.lost && s.streams.has_control() {
                Self::send_screen(s, now);
                if let Some(status) = s.exit_status
                    && let Some((_, conn)) = s.conn.as_mut()
                {
                    match s.exit_sent_at {
                        None => {
                            let msg = ControlMsg::Exit { status };
                            s.streams
                                .send_frame(conn, &Frame::Control { data: msg.encode() });
                            s.exit_sent_at = Some(now);
                        }
                        Some(t) if now.duration_since(t) >= EXIT_LINGER => {
                            conn.close(now, VarInt::from_u32(0), "exit".into());
                        }
                        Some(_) => {}
                    }
                }
            }
            // A handshake that drags on (a spoofed or vanished client) is
            // dropped rather than holding a slot until the idle timeout.
            if !s.established
                && !s.lost
                && now.duration_since(s.created_at) >= HANDSHAKE_TIMEOUT
                && let Some((_, conn)) = s.conn.as_mut()
            {
                conn.close(now, VarInt::from_u32(0), "handshake timeout".into());
                s.lost = true;
            }
            if let Some((ch, conn)) = s.conn.as_mut()
                && conn.is_drained()
            {
                self.conns.remove(ch);
                s.conn = None;
                s.lost = true;
            }
            // Once the connection is gone, keep a running shell for the grace
            // period (unless the client said goodbye); otherwise stop it, and
            // retire the session when the connection has drained.
            if s.lost {
                let keep = s.shell_running() && !s.closed_by_peer && s.established;
                if keep {
                    let since = *s.detached_at.get_or_insert(now);
                    if now.duration_since(since) < self.detach_grace {
                        continue;
                    }
                }
                if let Some(pty) = &mut s.pty {
                    let _ = pty.kill();
                }
                s.pty = None;
                if s.conn.is_none() {
                    finished.push(sid);
                }
            }
        }
        for sid in self.sessions.keys().copied().collect::<Vec<_>>() {
            self.service(sid, now);
        }
        for sid in finished {
            self.sessions.remove(&sid);
        }
        std::mem::take(&mut self.out)
    }

    fn pump_pty(s: &mut ServerSession) {
        let Some(pty) = &mut s.pty else {
            return;
        };
        let mut buf = [0u8; 16384];
        loop {
            match pty.read(&mut buf) {
                Ok(0) => break, // EOF (child closed the pty)
                Ok(n) => {
                    if let Some(shell) = &mut s.shell {
                        shell.feed_output(&buf[..n]);
                        // Answer terminal queries (DSR/DA) the shell sent by
                        // writing the replies straight back to its input, so a
                        // line editor doesn't stall its first prompt.
                        let reply = shell.take_responses();
                        if !reply.is_empty() {
                            let _ = pty.write(&reply);
                        }
                    }
                }
                Err(PtyError::WouldBlock) => break,
                Err(_) => break,
            }
        }
    }

    /// Send the client the screen state it lacks: a new diff once the screen
    /// changed (at most every [`DIFF_INTERVAL`]), else a resend of the
    /// unacknowledged one after a retransmission timeout.
    fn send_screen(s: &mut ServerSession, now: Instant) {
        let Some((_, conn)) = s.conn.as_mut() else {
            return;
        };
        let Some(shell) = s.shell.as_mut() else {
            return;
        };
        if now.duration_since(s.diff_sent_at) < DIFF_INTERVAL {
            return;
        }
        let rto = (conn.rtt() * 3 / 2 + Duration::from_millis(10)).max(Duration::from_millis(30));
        let changed = shell.has_new_output();
        if !changed && (!shell.unacked() || now.duration_since(s.diff_sent_at) < rto) {
            return;
        }
        if s.streams.control_backlog() > DIFF_BACKLOG {
            return;
        }
        if let Some(diff) = shell.poll_diff() {
            if let Frame::StateDiff { seq, .. } = &diff {
                s.diff_sent_seq = *seq;
            }
            s.streams.send_datagram(conn, &diff);
            s.diff_sent_at = now;
        }
    }

    /// When the driver should call [`ServerCore::tick`] next, at the latest.
    pub fn next_wakeup(&mut self) -> Option<Instant> {
        let mut next: Option<Instant> = None;
        let mut take = |t: Instant| next = Some(next.map_or(t, |n| n.min(t)));
        for s in self.sessions.values_mut() {
            if let Some(conn) = s.conn()
                && let Some(t) = conn.poll_timeout()
            {
                take(t);
            }
            if let (Some(shell), Some((_, conn))) = (s.shell.as_ref(), s.conn.as_ref()) {
                if shell.has_new_output() {
                    take(s.diff_sent_at + DIFF_INTERVAL);
                } else if shell.unacked() {
                    take(s.diff_sent_at + conn.rtt() * 3 / 2 + Duration::from_millis(30));
                }
            }
            if s.pty.is_some() && s.exit_status.is_none() {
                // Child exit has no fd to wait on.
                take(Instant::now() + Duration::from_millis(250));
            }
            if let Some(t) = s.exit_sent_at {
                take(t + EXIT_LINGER);
            }
            if let Some(t) = s.detached_at {
                take(t + self.detach_grace);
            }
            if !s.established && !s.lost {
                take(s.created_at + HANDSHAKE_TIMEOUT);
            }
        }
        next
    }

    /// PTY descriptors to wait on for shell output.
    pub fn poll_fds(&self) -> Vec<std::os::fd::BorrowedFd<'_>> {
        self.sessions
            .values()
            .filter_map(|s| s.pty.as_ref().map(|p| p.as_fd()))
            .collect()
    }

    // --- streams ---

    fn with_stream<R>(
        &mut self,
        sid: SessionId,
        f: impl FnOnce(&mut Streams, Option<&mut Connection>) -> R,
    ) -> Option<R> {
        let s = self.sessions.get_mut(&sid)?;
        let conn = if s.lost {
            None
        } else {
            s.conn.as_mut().map(|(_, c)| c)
        };
        let r = f(&mut s.streams, conn);
        // Surface events the call produced (e.g. a read reaching FIN).
        for ev in s.streams.take_events() {
            self.stream_events.push((sid, ev));
        }
        Some(r)
    }

    /// Drain stream lifecycle events (tagged by session).
    pub fn take_stream_events(&mut self) -> Vec<(SessionId, StreamEvent)> {
        std::mem::take(&mut self.stream_events)
    }

    /// Drain pending remote-forward (`-R`) listen requests for the driver to
    /// open TCP listeners for.
    pub fn take_remote_forward_requests(&mut self) -> Vec<(SessionId, u16, String)> {
        std::mem::take(&mut self.remote_forward_requests)
    }

    /// Drain pending agent-forwarding socket requests for the driver to bind
    /// Unix listeners for: (session, socket path).
    pub fn take_agent_socket_requests(&mut self) -> Vec<(SessionId, String)> {
        std::mem::take(&mut self.agent_socket_requests)
    }

    /// Open an agent-forwarding stream from the server side; returns its id.
    pub fn open_agent(&mut self, sid: SessionId) -> Option<u64> {
        self.with_stream(sid, |st, c| st.open(c, StreamKind::Agent, &[]))
    }

    /// Open an exec stream from the server side (used for a command's stderr);
    /// returns its id.
    pub fn open_exec(&mut self, sid: SessionId) -> Option<u64> {
        self.with_stream(sid, |st, c| st.open(c, StreamKind::Exec, &[]))
    }

    /// Report an exec's exit code (on the control stream), then finish its
    /// stdout stream.
    pub fn stream_close_status(&mut self, sid: SessionId, id: u64, status: i32) {
        self.with_stream(sid, |st, c| {
            if let Some(c) = c {
                let msg = ControlMsg::ExecExit { id, status };
                st.send_frame(c, &Frame::Control { data: msg.encode() });
                st.close(Some(c), id);
            }
        });
    }

    /// Read available bytes from a stream within a session.
    pub fn stream_read(&mut self, sid: SessionId, id: u64) -> Vec<u8> {
        self.with_stream(sid, |st, c| st.read(c, id))
            .unwrap_or_default()
    }

    /// Queue bytes to send on a stream within a session.
    pub fn stream_write(&mut self, sid: SessionId, id: u64, data: &[u8]) {
        self.with_stream(sid, |st, c| st.write(c, id, data));
    }

    /// Close our send half of a stream within a session.
    pub fn stream_close(&mut self, sid: SessionId, id: u64) {
        self.with_stream(sid, |st, c| st.close(c, id));
    }

    /// Abort a stream within a session (signals failure to the peer).
    pub fn stream_reset(&mut self, sid: SessionId, id: u64) {
        self.with_stream(sid, |st, c| st.reset(c, id));
    }

    /// Open a forward stream from the server side (used by remote `-R`
    /// forwarding); returns the new stream id.
    pub fn open_forward(&mut self, sid: SessionId, target: &str) -> Option<u64> {
        self.with_stream(sid, |st, c| {
            st.open(c, StreamKind::Forward, target.as_bytes())
        })
    }

    /// Whether a session's connection is still up (for the driver to prune
    /// listeners and connections tied to it).
    pub fn has_session(&self, sid: SessionId) -> bool {
        self.sessions.get(&sid).is_some_and(|s| !s.lost)
    }

    /// Bytes written to a stream but not yet taken by QUIC (backpressure).
    pub fn stream_in_flight(&self, sid: SessionId, id: u64) -> u64 {
        self.sessions
            .get(&sid)
            .map_or(0, |s| s.streams.in_flight(id))
    }

    /// True once the peer closed its send half and we've read every byte.
    pub fn stream_recv_finished(&self, sid: SessionId, id: u64) -> bool {
        self.sessions
            .get(&sid)
            .is_none_or(|s| s.streams.recv_finished(id))
    }
}

/// UDP driver around [`ServerCore`] for the `noisshd` binary.
pub struct Server {
    core: ServerCore,
    io: crate::udp::UdpIo,
    /// Forwarded TCP connections (both `-L` dial-outs and `-R` accepts), keyed
    /// by (session, stream id).
    forwards: HashMap<(SessionId, u64), crate::forward::ForwardConn>,
    /// `-L`/`-D` dial-outs still being established (on helper threads).
    pending: HashMap<(SessionId, u64), crate::forward::PendingConnect>,
    /// Remote-forward (`-R`) listeners: (listener, session, target).
    remote_listeners: Vec<(std::net::TcpListener, SessionId, String)>,
    /// In-progress file transfers keyed by (session, stream id).
    xfers: HashMap<(SessionId, u64), XferState>,
    /// Agent-forwarding Unix listeners: (listener, session, socket path).
    agent_listeners: Vec<(
        std::os::unix::net::UnixListener,
        SessionId,
        std::path::PathBuf,
    )>,
    /// Live agent-forwarding connections (server side of the tunnel), keyed by
    /// (session, stream id).
    agent_conns:
        HashMap<(SessionId, u64), crate::forward::ForwardConn<std::os::unix::net::UnixStream>>,
    /// Running remote commands, keyed by (session, stdin/stdout stream id).
    execs: HashMap<(SessionId, u64), ExecState>,
}

/// Per-stream cap on bytes queued for QUIC but not yet taken by it.
const SEND_CAP: u64 = 1024 * 1024;

/// Server side of a file transfer: writing an upload, or reading a download.
enum XferState {
    Put(crate::xfer::FileSink),
    Get(crate::xfer::FileSource),
}

/// Server side of a running remote command. `err_id` is the separate stream
/// carrying the command's stderr to the client.
struct ExecState {
    proc: crate::exec::ExecProc,
    err_id: u64,
}

impl Server {
    pub fn bind(addr: SocketAddr, core: ServerCore) -> Result<Self, RuntimeError> {
        let io = crate::udp::UdpIo::new(UdpSocket::bind(addr)?)?;
        let mut core = core;
        core.set_max_segments(io.max_segments());
        Ok(Server {
            core,
            io,
            forwards: HashMap::new(),
            pending: HashMap::new(),
            remote_listeners: Vec::new(),
            xfers: HashMap::new(),
            agent_listeners: Vec::new(),
            agent_conns: HashMap::new(),
            execs: HashMap::new(),
        })
    }

    /// Bind the per-session agent listener at `path`, locked down so only the
    /// owning user can connect: a 0700 parent directory plus a 0600 socket.
    fn bind_agent_socket(path: &str) -> std::io::Result<std::os::unix::net::UnixListener> {
        use nix::sys::stat::{Mode, umask};
        use std::os::unix::fs::PermissionsExt;

        let p = std::path::Path::new(path);
        // Re-check the directory at bind time: it must still be ours and private.
        if let Some(dir) = p.parent() {
            secure_dir(dir)?;
        }
        let _ = std::fs::remove_file(p); // clear a stale socket from a prior run
        // Bind under a restrictive umask so the socket is created 0600 from the
        // start — closing the window between bind and a path-based chmod where it
        // could briefly be reachable by another same-uid process.
        let prev = umask(Mode::from_bits_truncate(0o177));
        let bound = std::os::unix::net::UnixListener::bind(p);
        umask(prev); // restore promptly, even on bind failure
        let listener = bound?;
        // Belt and suspenders: tighten perms explicitly too.
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(listener)
    }

    /// Service forwarded TCP connections: dial out for new forward streams,
    /// move bytes between TCP and the session streams in both directions.
    fn pump_forwards(&mut self) {
        use crate::forward::ForwardConn;

        // Honour remote-forward (`-R`) requests: open a TCP listener per request.
        // Bind to loopback by default (do NOT expose the forwarded port to the
        // network — that would be an SSH "GatewayPorts yes" behaviour, which is
        // off by default). Skip duplicates for the same (session, port).
        for (sid, bind_port, target) in self.core.take_remote_forward_requests() {
            let already = self.remote_listeners.iter().any(|(l, s, _)| {
                *s == sid && l.local_addr().map(|a| a.port()).ok() == Some(bind_port)
            });
            if already {
                continue;
            }
            if let Ok(l) = std::net::TcpListener::bind(("127.0.0.1", bind_port)) {
                let _ = l.set_nonblocking(true);
                self.remote_listeners.push((l, sid, target));
            }
        }
        // Drop listeners whose session is gone (avoids port squatting + leak).
        self.remote_listeners
            .retain(|(_, sid, _)| self.core.has_session(*sid));

        // Accept on remote listeners: open a forward stream toward the client.
        let mut accepted: Vec<(SessionId, String, std::net::TcpStream)> = Vec::new();
        for (l, sid, target) in &self.remote_listeners {
            loop {
                match l.accept() {
                    Ok((s, _)) => accepted.push((*sid, target.clone(), s)),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        for (sid, target, s) in accepted {
            if let (Some(id), Ok(conn)) =
                (self.core.open_forward(sid, &target), ForwardConn::new(s))
            {
                self.forwards.insert((sid, id), conn);
            }
        }

        // Honour agent-forwarding requests: bind a Unix listener per request at
        // the path the shell's SSH_AUTH_SOCK points to. The socket carries the
        // user's live agent, so it must not be reachable by other local users:
        // it lives in a per-user 0700 directory and is itself chmod 0600.
        use std::os::unix::net::UnixStream;
        for (sid, path) in self.core.take_agent_socket_requests() {
            match Self::bind_agent_socket(&path) {
                Ok(l) => self
                    .agent_listeners
                    .push((l, sid, std::path::PathBuf::from(path))),
                Err(e) => eprintln!("noisshd: agent forwarding disabled for session: {e}"),
            }
        }
        // Drop agent listeners whose session is gone, unlinking the socket file.
        self.agent_listeners.retain(|(_, sid, path)| {
            if self.core.has_session(*sid) {
                true
            } else {
                let _ = std::fs::remove_file(path);
                false
            }
        });
        // Accept on agent listeners: each connection opens an Agent stream toward
        // the client, which bridges it to the client's own SSH agent.
        let mut agent_accepted: Vec<(SessionId, UnixStream)> = Vec::new();
        for (l, sid, _) in &self.agent_listeners {
            loop {
                match l.accept() {
                    Ok((s, _)) => agent_accepted.push((*sid, s)),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        for (sid, s) in agent_accepted {
            let Some(id) = self.core.open_agent(sid) else {
                continue;
            };
            match ForwardConn::new_unix(s) {
                Ok(conn) => {
                    self.agent_conns.insert((sid, id), conn);
                }
                // Couldn't wrap the accepted socket: reset the just-opened stream
                // so it isn't orphaned (retransmitting an open the client can
                // never satisfy) and stalling the session.
                Err(_) => self.core.stream_reset(sid, id),
            }
        }

        for (sid, ev) in self.core.take_stream_events() {
            match ev {
                // Everything but the shell is refused under a `--user` drop
                // (the driver would act as its own, possibly root, identity:
                // connect out as root, read and write files as root) and for
                // a daemon confined to a command. See
                // ServerCore::extras_refused.
                StreamEvent::Opened { id, .. } if self.core.extras_refused() => {
                    self.core.stream_reset(sid, id);
                }
                StreamEvent::Opened {
                    id,
                    kind: StreamKind::Forward,
                    meta,
                } => {
                    // Connect on a helper thread: resolving a name or waiting
                    // for an unreachable address must not stall this loop
                    // (and with it every other session).
                    match std::str::from_utf8(&meta) {
                        Ok(t) if self.pending.len() < crate::forward::MAX_PENDING_CONNECTS => {
                            self.pending
                                .insert((sid, id), crate::forward::PendingConnect::start(t));
                        }
                        _ => self.core.stream_reset(sid, id),
                    }
                }
                StreamEvent::Opened {
                    id,
                    kind: StreamKind::FileTransfer,
                    meta,
                } => match proto::XferRequest::parse(&meta) {
                    Some(proto::XferRequest::Put { path, .. }) => {
                        match crate::xfer::FileSink::create(&path) {
                            Ok(sink) => {
                                self.xfers.insert((sid, id), XferState::Put(sink));
                            }
                            // Can't create the destination: signal failure.
                            Err(_) => self.core.stream_reset(sid, id),
                        }
                    }
                    Some(proto::XferRequest::Get { path }) => {
                        match crate::xfer::FileSource::open(&path) {
                            Ok(src) => {
                                self.xfers.insert((sid, id), XferState::Get(src));
                            }
                            // No such file (or unreadable): signal failure.
                            Err(_) => self.core.stream_reset(sid, id),
                        }
                    }
                    None => self.core.stream_reset(sid, id),
                },
                StreamEvent::Opened {
                    id,
                    kind: StreamKind::Exec,
                    meta,
                } => {
                    let cmd = String::from_utf8_lossy(&meta).into_owned();
                    match crate::exec::ExecProc::spawn(&cmd) {
                        Ok(mut proc) => match self.core.open_exec(sid) {
                            Some(err_id) => {
                                self.execs.insert((sid, id), ExecState { proc, err_id });
                            }
                            // Session vanished between events: kill the child we
                            // just spawned so it isn't leaked, then reset.
                            None => {
                                proc.kill();
                                self.core.stream_reset(sid, id);
                            }
                        },
                        // Couldn't spawn the command: signal failure to the client.
                        Err(_) => self.core.stream_reset(sid, id),
                    }
                }
                // A client may not open the server-to-client kinds (agent);
                // refuse rather than leave the stream open and unread.
                StreamEvent::Opened { id, .. } => self.core.stream_reset(sid, id),
                // Draining happens in the bounded pump loop below.
                StreamEvent::Readable { .. } => {}
                StreamEvent::Closed { id } => {
                    if let Some(c) = self.forwards.get_mut(&(sid, id)) {
                        c.mark_peer_closed();
                    }
                    if let Some(c) = self.agent_conns.get_mut(&(sid, id)) {
                        c.mark_peer_closed();
                    }
                    // Client closed its stdin half: send EOF to the command.
                    if let Some(e) = self.execs.get_mut(&(sid, id)) {
                        e.proc.close_stdin();
                    }
                    // Upload completion is detected in the pump loop once every
                    // buffered byte has been drained into the sink (the Closed
                    // event can precede the final data segments).
                }
                StreamEvent::Reset { id } => {
                    // Forget the stream (the peer already aborted it).
                    self.core.stream_reset(sid, id);
                    self.forwards.remove(&(sid, id));
                    self.pending.remove(&(sid, id));
                    self.xfers.remove(&(sid, id));
                    self.agent_conns.remove(&(sid, id));
                    if let Some(mut e) = self.execs.remove(&(sid, id)) {
                        e.proc.kill();
                        self.core.stream_reset(sid, e.err_id);
                    }
                }
                _ => {}
            }
        }
        // Pump both directions, with caps, propagate half-close, reap.
        // Drop forwards/xfers whose session has gone away (e.g. idle-reaped or
        // replaced by a reattach): otherwise their TCP fds / file handles leak,
        // and an interrupted upload would be wrongly finalized as complete.
        let dead: Vec<(SessionId, u64)> = self
            .forwards
            .keys()
            .chain(self.xfers.keys())
            .copied()
            .filter(|(sid, _)| !self.core.has_session(*sid))
            .collect();
        for k in dead {
            self.forwards.remove(&k);
            self.xfers.remove(&k);
        }
        // Dial-outs that finished (or failed), and those whose session is gone.
        let pkeys: Vec<(SessionId, u64)> = self.pending.keys().copied().collect();
        for k in pkeys {
            if !self.core.has_session(k.0) {
                self.pending.remove(&k);
                continue;
            }
            let Some(outcome) = self.pending.get_mut(&k).and_then(|p| p.poll()) else {
                continue;
            };
            self.pending.remove(&k);
            match outcome {
                Ok(conn) => {
                    self.forwards.insert(k, conn);
                }
                Err(_) => self.core.stream_reset(k.0, k.1), // unreachable target
            }
        }
        let keys: Vec<(SessionId, u64)> = self.forwards.keys().copied().collect();
        for k in keys {
            if let Some(c) = self.forwards.get_mut(&k) {
                // session → TCP, bounded so a stuck peer backpressures the session.
                c.flush();
                while c.out_len() < SEND_CAP as usize {
                    let d = self.core.stream_read(k.0, k.1);
                    if d.is_empty() {
                        break;
                    }
                    c.queue_to_tcp(&d);
                }
                // TCP → session, bounded by bytes QUIC hasn't taken yet.
                while self.core.stream_in_flight(k.0, k.1) < SEND_CAP {
                    let d = c.read_tcp();
                    if d.is_empty() {
                        break;
                    }
                    self.core.stream_write(k.0, k.1, &d);
                }
                if c.needs_fin() {
                    self.core.stream_close(k.0, k.1);
                }
                if c.is_finished() {
                    self.forwards.remove(&k);
                }
            }
        }

        // Pump file transfers: drain uploads into their sinks, feed downloads
        // from their sources, and finalize each when complete.
        let xkeys: Vec<(SessionId, u64)> = self.xfers.keys().copied().collect();
        for k in xkeys {
            // Whether the download stream has room for another chunk (bounded by
            // unacked in-flight bytes); computed before the borrow below.
            let get_has_window = self.core.stream_in_flight(k.0, k.1) < SEND_CAP;
            // `abort` distinguishes an I/O failure (reset → client sees an error)
            // from a clean end-of-transfer (graceful close → client sees success).
            let mut abort = false;
            let done = match self.xfers.get_mut(&k) {
                Some(XferState::Put(sink)) => {
                    loop {
                        let d = self.core.stream_read(k.0, k.1);
                        if d.is_empty() {
                            break;
                        }
                        if sink.write(&d).is_err() {
                            abort = true;
                            break;
                        }
                    }
                    // Finished once the client closed its half and all bytes are
                    // written; or aborted on a write error.
                    abort || self.core.stream_recv_finished(k.0, k.1)
                }
                Some(XferState::Get(src)) if get_has_window => match src.read_chunk(256 * 1024) {
                    Ok(d) if !d.is_empty() => {
                        self.core.stream_write(k.0, k.1, &d);
                        false
                    }
                    Ok(_) => true, // EOF: the whole file has been sent.
                    Err(_) => {
                        abort = true; // mid-file read error: fail the transfer.
                        true
                    }
                },
                // Window full (or no such transfer): wait for the next pump.
                Some(XferState::Get(_)) | None => false,
            };
            if done {
                if abort {
                    // Signal failure so the client doesn't treat a partial
                    // transfer as success.
                    self.core.stream_reset(k.0, k.1);
                    self.xfers.remove(&k); // drop sink → temp file discarded
                } else {
                    self.core.stream_close(k.0, k.1);
                    // On a successful upload, atomically move the temp file into
                    // place; on download there is no local sink to finalize.
                    if let Some(XferState::Put(sink)) = self.xfers.remove(&k)
                        && sink.finalize().is_err()
                    {
                        // Rename failed after the bytes arrived: tell the client
                        // the transfer didn't land.
                        self.core.stream_reset(k.0, k.1);
                    }
                }
            }
        }

        // Pump agent-forwarding connections (same model as port forwards).
        // Drop any whose session has gone away so their Unix fds don't leak.
        let dead_agents: Vec<(SessionId, u64)> = self
            .agent_conns
            .keys()
            .copied()
            .filter(|(sid, _)| !self.core.has_session(*sid))
            .collect();
        for k in dead_agents {
            self.agent_conns.remove(&k);
        }
        let akeys: Vec<(SessionId, u64)> = self.agent_conns.keys().copied().collect();
        for k in akeys {
            if let Some(c) = self.agent_conns.get_mut(&k) {
                c.flush();
                while c.out_len() < SEND_CAP as usize {
                    let d = self.core.stream_read(k.0, k.1);
                    if d.is_empty() {
                        break;
                    }
                    c.queue_to_tcp(&d);
                }
                while self.core.stream_in_flight(k.0, k.1) < SEND_CAP {
                    let d = c.read_tcp();
                    if d.is_empty() {
                        break;
                    }
                    self.core.stream_write(k.0, k.1, &d);
                }
                if c.needs_fin() {
                    self.core.stream_close(k.0, k.1);
                }
                if c.is_finished() {
                    self.agent_conns.remove(&k);
                }
            }
        }

        // Pump remote commands: command stdout → its stream, stderr → the
        // sibling stream, client stream → command stdin, exit code on close.
        // Drop any whose session has gone away (kill the child first).
        let ekeys: Vec<(SessionId, u64)> = self.execs.keys().copied().collect();
        for k in ekeys {
            if !self.core.has_session(k.0) {
                if let Some(mut e) = self.execs.remove(&k) {
                    e.proc.kill();
                }
                continue;
            }
            let Some(e) = self.execs.get_mut(&k) else {
                continue;
            };
            // Feed any client stdin into the command, but stop once the staging
            // buffer is large (the child isn't draining stdin) so a fast client
            // can't grow it without bound — the stream's flow control then
            // backpressures the client.
            while e.proc.stdin_buffered() < SEND_CAP as usize {
                let d = self.core.stream_read(k.0, k.1);
                if d.is_empty() {
                    break;
                }
                e.proc.write_stdin(&d);
            }
            e.proc.flush_stdin();
            // command stdout → the exec stream (bounded by unacked bytes).
            if self.core.stream_in_flight(k.0, k.1) < SEND_CAP {
                let out = e.proc.read_stdout();
                if !out.is_empty() {
                    self.core.stream_write(k.0, k.1, &out);
                }
            }
            // command stderr → the sibling stream.
            let err_id = e.err_id;
            if self.core.stream_in_flight(k.0, err_id) < SEND_CAP {
                let err = e.proc.read_stderr();
                if !err.is_empty() {
                    self.core.stream_write(k.0, err_id, &err);
                }
            }
            e.proc.poll_exit();
            // Finished once the process exited and both pipes drained; close the
            // streams, carrying the exit code on the stdout stream.
            if e.proc.finished() {
                let code = e.proc.exit_code();
                self.core.stream_close_status(k.0, k.1, code);
                self.core.stream_close(k.0, err_id);
                self.execs.remove(&k);
            }
        }
    }

    pub fn local_addr(&self) -> Result<SocketAddr, RuntimeError> {
        Ok(self.io.local_addr()?)
    }

    /// Wait until the socket, a shell, a forwarded connection or a timer
    /// needs attention (at most `max`).
    fn wait(&mut self, max: Duration) {
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        use std::os::fd::AsFd;

        let deadline = self.core.next_wakeup();
        let mut timeout = deadline.map_or(max, |t| {
            t.saturating_duration_since(Instant::now()).min(max)
        });
        // A running command's exit, and a connection being established on a
        // helper thread, have no descriptor to wait on.
        if !self.execs.is_empty() || !self.pending.is_empty() {
            timeout = timeout.min(Duration::from_millis(20));
        }
        let sock_flags = if self.io.wants_write() {
            PollFlags::POLLIN | PollFlags::POLLOUT
        } else {
            PollFlags::POLLIN
        };
        let mut fds = vec![PollFd::new(self.io.as_fd(), sock_flags)];
        for fd in self.core.poll_fds() {
            fds.push(PollFd::new(fd, PollFlags::POLLIN));
        }
        let io = |c_in: bool, wants_write: bool| {
            let mut f = PollFlags::empty();
            if c_in {
                f |= PollFlags::POLLIN;
            }
            if wants_write {
                f |= PollFlags::POLLOUT;
            }
            f
        };
        for (k, c) in &self.forwards {
            let f = io(
                self.core.stream_in_flight(k.0, k.1) < SEND_CAP,
                c.wants_write(),
            );
            if !f.is_empty() {
                fds.push(PollFd::new(c.as_fd(), f));
            }
        }
        for (k, c) in &self.agent_conns {
            let f = io(
                self.core.stream_in_flight(k.0, k.1) < SEND_CAP,
                c.wants_write(),
            );
            if !f.is_empty() {
                fds.push(PollFd::new(c.as_fd(), f));
            }
        }
        for (l, _, _) in &self.remote_listeners {
            fds.push(PollFd::new(l.as_fd(), PollFlags::POLLIN));
        }
        for (l, _, _) in &self.agent_listeners {
            fds.push(PollFd::new(l.as_fd(), PollFlags::POLLIN));
        }
        for (k, e) in &self.execs {
            if self.core.stream_in_flight(k.0, k.1) < SEND_CAP {
                for fd in e.proc.output_fds() {
                    fds.push(PollFd::new(fd, PollFlags::POLLIN));
                }
            }
        }
        // Downloads with room in their window are ready to read the file now.
        let xfer_ready = self.xfers.iter().any(|(k, x)| {
            matches!(x, XferState::Get(_)) && self.core.stream_in_flight(k.0, k.1) < SEND_CAP
        });
        if xfer_ready {
            timeout = Duration::ZERO;
        }
        let ms = timeout.as_micros().div_ceil(1000).min(u16::MAX as u128) as u16;
        let _ = poll(&mut fds, PollTimeout::from(ms));
    }

    pub fn core(&self) -> &ServerCore {
        &self.core
    }

    pub fn core_mut(&mut self) -> &mut ServerCore {
        &mut self.core
    }

    /// One service iteration: wait for something to do (at most 100 ms),
    /// drain ready datagrams, move forwarded data, then tick. Returns false on
    /// a fatal socket error (the loop should stop).
    pub fn poll_once(&mut self) -> bool {
        self.wait(Duration::from_millis(100));
        self.io.flush();
        // Bounded, so a flood can't starve the shells and forwards.
        for _ in 0..64 {
            let mut replies = Vec::new();
            let core = &mut self.core;
            let n = self.io.recv(|r| {
                replies.extend(core.handle_datagram(r.from, r.local_ip, r.ecn, r.data));
            });
            self.io.send(replies);
            if n == 0 {
                break;
            }
        }
        // Move bytes between forwarded connections and their session streams
        // before ticking, so freshly-read data ships out in this iteration.
        self.pump_forwards();
        let out = self.core.tick_batches();
        self.io.send(out);
        true
    }

    /// Serve forever.
    pub fn run(&mut self) {
        while self.poll_once() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_cannot_ask_for_an_unbounded_screen() {
        // 65535 x 65535 cells would be tens of gigabytes per copy of the screen.
        assert_eq!(clamp_size(u16::MAX, u16::MAX), (MAX_ROWS, MAX_COLS));
        assert_eq!(clamp_size(0, 0), (1, 1));
        assert_eq!(clamp_size(24, 80), (24, 80));
        // The largest screen is one the client's diff decoder accepts (2^20 cells).
        assert!(MAX_ROWS as usize * MAX_COLS as usize <= 1 << 20);
    }
}
