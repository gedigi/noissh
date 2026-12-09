# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- **Restarting the daemon no longer kills tmux and screen.** Under systemd,
  restarting `noisshd` (an upgrade, a self-update) stopped every process of
  its unit, including a `tmux` or `screen` started from a noissh session, and
  an upgrade run from a session along with them. The unit
  `noisshd install-service` writes sets `KillMode=process`, so a restart
  stops only the daemon; an existing unit gets a `noissh-killmode.conf`
  drop-in that sets it, from `install-service` and from the upgrade before
  it restarts the daemon. `contrib/noisshd.service` sets it too and drops
  `PrivateTmp`, which hid tmux's socket from the sessions after a restart.

## [0.9.0]

### Security

- **snow 0.10.3** (RUSTSEC-2026-0626: a failed handshake step didn't roll
  back its cipher state, allowing an unauthenticated denial of service and
  possibly leaking an encrypted public key) and **curve25519-dalek 5.1**
  (RUSTSEC-2026-0620: wrong scalar multiplication in the AVX-512 backend).
  snow is built with only the primitives noissh uses (25519, ChaChaPoly,
  BLAKE2s).

### Added

- **`noissh --upgrade-server [user@]host` upgrades a server's daemon in one
  command.** Over SSH, it verifies the signed release on your machine, checks
  that the new `noisshd` accepts the running daemon's configuration (and
  offers to fix a group/world-writable `authorized_keys` rather than letting
  the new version refuse to start), replaces the binary the daemon really runs
  (found through its systemd unit or `/proc`), restarts it (`systemctl
  restart`, or the plain process), confirms it answers with the same host key,
  and rolls back if it doesn't. `--release` picks another release,
  `--fix-permissions` fixes without asking.
- **`noisshd upgrade`** does the same on the server (latest release, or
  `--version`; `--apply --binary PATH` for a binary you have; `--dry-run`).
  **`noisshd --check`** reports whether the daemon would start with its
  options, every problem and its fix.
- **Automatic updates, opt-in:** `noisshd install-service --auto-update`
  installs a systemd user service and an hourly `noisshd-update.timer` running
  `noisshd self-update --when-idle`: a new signed release is installed and the
  daemon restarted once its sessions have closed (or after 12 hours), with the
  same checks and rollback. `noisshd install-service` asks once on a terminal;
  automatic updates are never on otherwise. An existing `noisshd.service` is
  kept unless `--replace`.
- **Direct connections now check the server's version.** A daemon older than
  the client is named once per server and version, with the command that
  upgrades it; an interactive session on a terminal is also asked whether to
  upgrade now (never without a terminal).
- **Releases are signed with post-quantum signatures**: minisign 2's
  SLH-DSA-SHA2-128s (FIPS 205), a `.minisig2` next to each archive. The
  signing key is built into the binaries, and the signature covers the version
  and platform. Upgrades install only releases that verify; older releases
  are refused.

### Changed

- **A restarted daemon resets its old connections at once.** Its
  stateless-reset and connection-id keys now derive from the host key, so a
  client of the previous process gets a reset on its next packet and an
  interactive session reconnects within a round trip (to a new shell)
  instead of waiting out the 60-second idle timeout.
- **The installer upgrades where `noisshd` already is.** With a daemon
  running, it installs next to that daemon's binary (else where `noisshd` is
  on the `PATH`) and hands the daemon to the new `noisshd upgrade --apply`
  (preflight, swap, restart, rollback), asking first on a terminal;
  `--fix-permissions` lets it fix permissions. `NOISSH_RELEASE_URL` points it
  at a mirror. The SSH bootstrap's auto-install no longer forces
  `~/.local/bin`.
- Accepting the SSH bootstrap's upgrade offer now upgrades and restarts a
  standing daemon on the host too, instead of only replacing the binary on
  disk.

## [0.8.0]

### Security

Fixes from a review of 0.7.0 (details in `docs/SECURITY.md`, "Review of
0.7.0"). Upgrade clients and servers; they stay compatible with 0.7.0.

- **The client no longer dials targets chosen by the server.** A server could
  open a forward stream naming any `host:port`, and a client running a command
  or forwards connected to it, giving a hostile server a way into the client's
  network. The client now dials only the `-R` targets it asked for, and resets
  any other stream a server opens.
- **File transfers use a private, unpredictable temporary file** (random name,
  created exclusively, mode `0600`) instead of `<dest>.noissh-tmp-<pid>`
  opened through symlinks.
- **`noisshd --user` refuses port forwarding too** (it connected out and
  listened as root), starts the user's shell with a minimal environment and
  that user's own login shell, and needs root.
- **Terminal size is capped** (512 × 2048): a client could ask for a screen of
  tens of gigabytes and abort the daemon.
- **Screen history is bounded** (32 states): it grew without limit while a
  client didn't acknowledge updates.
- **Outgoing forward connections no longer block the daemon** (or the client):
  they are made on helper threads, so one unreachable target can't stall every
  session.
- **Control characters in screen cells are dropped by the client**, so a server
  can't write escape sequences to your terminal through the screen state.
- Only authenticated packets count as a sign of life from a client (forged
  ones could delay a reattach). The agent socket directory can no longer be
  taken by another user to disable agent forwarding. The loaded private key is
  wiped from memory when dropped.
- Release builds pin their GitHub Actions to commits, use `--locked` and no
  build cache; the SSH bootstrap sends its installer over SSH instead of
  downloading it on the remote.

### Changed

- **A direct connection asks before trusting a new host key.** `noissh
  --direct host` shows a key it hasn't pinned and asks; nothing is sent to the
  server before you agree. Without a terminal it is refused: pass the new
  `--accept-new-host-key` for the old behaviour (scripts).
- **Uploaded and downloaded files are created `0600`** (the source mode isn't
  transferred); replacing an existing file keeps its mode. Before, new files
  got the umask's default (usually `0644`).
- **Remote commands run with your login shell** (`<shell> -c`, as with ssh)
  instead of always `/bin/sh`. An account with a restricted or disabled shell
  no longer gets `/bin/sh` through `noissh host cmd`.
- **A standing `noisshd --command CMD` serves only `CMD`:** remote commands,
  file transfer and forwarding are refused. (The one-shot server started by
  the SSH bootstrap is unaffected.)
- **`noisshd` re-reads `authorized_keys` when it changes**: no restart after
  adding a key, and removing a key ends its sessions. It refuses to start if
  the file or its directory is writable by group or others or owned by someone
  else (`chmod go-w` them).
- **`noisshd` rejects unknown options** and options missing a value (it used to
  print a warning and carry on).
- A config directory noissh creates is `0700`.

- **The CI benchmark runs only on demand** (Actions → Benchmark → Run
  workflow), no longer on every pull request: it takes about ten minutes of
  runner time.

## [0.7.0]

### Changed

- **New transport: QUIC, secured by Noise (breaking: 0.7 and 0.6 don't
  interoperate).** Each session is one QUIC connection (`quinn-proto`) whose
  handshake is the same Noise XX exchange with the same keys, `known_hosts`
  and `authorized_keys`. Port forwards, SOCKS connections, remote commands,
  file transfers and agent connections are QUIC streams; keystrokes and
  control messages share a high-priority control stream; screen updates are
  QUIC datagrams. Congestion control is BBR. Upgrade client and server
  together; see "Upgrading from 0.6 to 0.7" in the user guide. Measured
  against 0.6 over a simulated 40 ms path (`noissh-bench`):
  - bulk transfers 19× faster (1.67 → 31.8 MB/s; 43 MB/s on long transfers),
    and 26.6 MB/s with 1 % packet loss (0.6: 0.13 MB/s);
  - round-trip latency equals the path RTT (0.6 added ~15 ms), and a bulk
    transfer no longer delays typing (echo p95 under load 47.5 ms; ssh 81.6);
  - an idle session sends 0.4 packets/s each way (0.6: 3.4).

  Against OpenSSH under kernel-emulated loss (CI, 40 ms RTT): 26.3 vs
  0.57 MB/s at 1 % loss, 16.3 vs 0.21 MB/s at 5 %; 10.7 vs 5.1 MB/s at
  150 ms without loss; level on a clean 40 ms path.
- **Sessions survive long outages.** An address change is followed within the
  connection (QUIC migration). If the connection times out (60 s without
  contact, e.g. while the laptop sleeps), the client reconnects on its own and
  the server hands it the running shell, which it keeps for 15 minutes after
  losing its connection.
- **A second window gets its own shell.** A new connection takes over a shell
  of the same key only if that shell's connection is gone or silent for 8 s
  (its client restarted); 0.6 handed it over even while the first window was
  still connected.
- **The SSH bootstrap checks the server's transport.** The one-shot server's
  connect line now ends with `quic`; a 0.7 client that finds a pre-0.7
  `noisshd` offers to upgrade it, or stops with instructions, instead of
  timing out.

### Security

The Noise-in-QUIC binding was reviewed before release. These fixes concern
code new in 0.7 (never released before):

- **One forged packet could crash the server.** Header protection computed its
  ChaCha20 mask through an API that panics at the last block counter; the
  counter is taken from the packet, so a single spoofed Initial packet stopped
  `noisshd` (and any connection had a 2^-32 chance per packet of crashing
  itself). The mask now covers the whole counter range; regression tests send
  the forged packet to a real endpoint.
- **Half-open handshakes can't lock out clients.** Handshakes in progress have
  their own cap (256), separate from established and detached sessions (512);
  above 16 in progress, a new client must answer a QUIC Retry (proving it owns
  its address) before the server keeps any state, and a handshake that hasn't
  completed in 10 s is dropped.
- Data after a handshake message (outside the Noise transcript) is refused;
  the key exporter binds label, context and length unambiguously; private keys
  and session secrets are wiped from memory when dropped.

### Performance

- **Batched UDP I/O** (`quinn-udp`): GSO sends up to 32 datagrams per system
  call, `recvmmsg`/GRO receives several per call, and ECN marks are passed to
  congestion control. Bulk throughput over direct loopback rose from about
  94 to about 150 MB/s.

### Added

- **CI benchmark under `netem`** (`.github/workflows/bench.yml`,
  `bench/netem.sh`): noissh against OpenSSH over loopback with kernel-emulated
  delay and packet loss, results in the job summary. `noissh-bench` gains
  `--no-link`, `--noissh-port`, `--ssh-port` and `--timeout`.
- **`NOISSH_CC=cubic`** selects Cubic congestion control instead of BBR.
- **`noissh-bench`** (`bench/`): compares noissh with OpenSSH over a simulated
  network path (delay, jitter, UDP loss): bulk throughput, echo latency idle and
  under load, idle packets per second.
- **Design document** for the transport (`docs/design/quic-transport.md`),
  with the benchmark results; `PROTOCOL.md`, `ARCHITECTURE.md` and
  `SECURITY.md` describe the QUIC transport.
- **`noise-quic` crate**: the Noise XX handshake as the crypto layer of
  `quinn-proto` QUIC connections.

### Removed

- The 0.6 transport: the `transport` crate (session ids, anti-replay, the
  stream mux), the handshake driver in `proto`, the input retransmission
  channel, and the stream and ping frames in `wire`.

### Fixed

- **Docs: the SSH bootstrap's UDP port.** The user guide, protocol notes and man
  pages said the bootstrapped server binds an ephemeral port; it asks for 51820
  (or `--server-port`) and falls back to an ephemeral port only if that is
  taken. The guide now also covers running several sessions at once, restarting
  the daemon after changing `authorized_keys`, and a systemd user service.
- **Docs: `noisshd(1)` described PAM support** that doesn't exist; its SECURITY
  section now describes the `--user` drop as implemented.

## [0.6.4]

### Fixed

- **An idle connection no longer sends a packet every tick.** Every open stream
  (each port-forwarded or SOCKS connection; VS Code keeps several open)
  re-sent its acknowledgement on every internal tick, roughly every 10 ms,
  even when nothing had changed, and closing streams re-sent their close the
  same way. Both directions were affected. When a client vanished, the server
  kept sending ~90 packets a second to its old address until the session was
  reaped minutes later, which can make a home router block the server for a
  while. Acks now go out only when something changed or data arrived, plus a
  slow periodic refresh, and the close is resent on the retransmit timer.

## [0.6.3]

### Fixed

- **VS Code Remote-SSH now actually uses noissh.** Before using
  `remote.SSH.path`, Remote-SSH runs `<path> -V` and silently falls back to the
  system `ssh` unless the output matches `/OpenSSH/` (its log says
  `ssh output did not match /OpenSSH/`). `noissh -V` printed only
  `noissh <version>`, so VS Code never ran noissh. It now prints
  `noissh <version> (OpenSSH-compatible command line)`.

## [0.6.2]

### Fixed

- **VS Code Remote-SSH works with current versions.** Remote-SSH now runs
  `ssh -T -D <port> host` with no command and writes its setup script to the
  login shell's stdin. noissh treated forwards without a command as
  forward-only, so it ran no shell and the setup hung. Now `-T` without a
  command runs the login shell (`$SHELL -l`) reading stdin, as `ssh -T host`
  does, with any forwards alongside. Without `-T`, forwards with no command
  still mean forward-only.

## [0.6.1]

### Changed

- **Keys are stored in two files, like ssh.** The private key stays in `id`
  (`noisshd_key` on a server), mode `0600`, and the public key now has its own
  `id.pub` (`noisshd_key.pub`) in `authorized_keys` format
  (`noissh-x25519 <base64> user@host`), ready to copy to a server. The public
  key is derived from the private key, so a missing `.pub` is rewritten. An
  existing combined key file keeps working and is split automatically on first
  use; the identity does not change. noissh 0.6.0 and earlier can't read the
  split file: to go back to one, append the `.pub` key as a `public <base64>`
  line to the private key file.

## [0.6.0]

### Fixed

- **Auto-installing `noisshd` now installs the release matching your client.**
  The installer script was pinned to the client's tag, but it then downloaded
  the *latest* release's binaries, so a client newer than the latest release (a
  prerelease, or a stale "latest") installed a mismatched server.
- Release tags with a suffix (`v0.6.0-rc.1`) are now published as GitHub
  prereleases, so they don't become the version `install.sh` installs by default.

### Added

- **noissh can stand in for `ssh` in tools that run it**, such as VS Code
  Remote-SSH (`"remote.SSH.path": "/path/to/noissh"`). See "Using noissh as
  `ssh`" in the user guide.
  - **Port forwards now run alongside a remote command.** `noissh -D 1080 host
    cmd` runs `cmd` and serves the SOCKS proxy on the same session until `cmd`
    exits, as ssh does (previously the forwards were silently ignored when a
    command was given). VS Code relies on this to reach its server.
  - **ssh's command-line flags are accepted.** `-N` and `-n` behave as in ssh;
    `-b -B -c -E -F -i -J -l -m -o -p` are passed to `ssh` for the bootstrap
    (`-F` also resolves host aliases, and `-o` options that shape the session
    itself are dropped); `-4 -6 -a -C -g -k -K -q -s -T -t -x -X -Y -y` and
    `-e CHAR` are accepted as no-ops. Flags can be clustered (`-NT`) or take
    attached values (`-p2222`, `-oBatchMode=yes`).

## [0.5.3]

### Changed

- **The server's version now rides in the Noise handshake** (the encrypted `m2`
  payload) instead of only a post-handshake message, so a direct connection knows
  it the instant the handshake completes — no extra round trip and no wait. The
  direct-upgrade prompt added in 0.5.2 therefore appears immediately. The
  post-handshake `ServerVersion` control message is kept as a fallback so a
  v0.5.3 client still learns the version from a v0.5.2 daemon, and a v0.5.2 client
  still learns it from a v0.5.3 daemon — no flag day.

## [0.5.2]

### Added

- **Direct connections can now offer to upgrade an outdated standing daemon.**
  The server announces its version in the session (a new `ServerVersion` control
  message sent right after the handshake), so a direct connection — not just the
  SSH bootstrap — notices when the remote `noisshd` is older than your client and
  offers the same `[y/N]` upgrade. Accepting installs the new binary over SSH;
  since a standing daemon keeps running the old binary until restarted, noissh
  tells you to restart it (e.g. `systemctl --user restart noisshd`) rather than
  pretending it took effect. The check runs only on interactive connections to a
  real terminal (scripts, transfers, and forwards are never paused) and is
  skipped by `--no-install`. Servers older than v0.5.2 don't announce a version,
  so they're simply not prompted until upgraded once.

## [0.5.1]

### Added

- **Debian/Ubuntu `.deb` packages.** Each release now publishes a `.deb` for
  `amd64` and `arm64` (alongside the tarballs), with a SHA-256 checksum and a
  Sigstore build-provenance attestation. Install with
  `sudo dpkg -i noissh-<target>.deb` (or `sudo apt install ./noissh-<target>.deb`);
  it installs `noissh`, `noisshd`, `noissh-keygen`, and their man pages.

## [0.5.0]

A combined UX-audit pass and feature pass closing the biggest gaps against
everyday `ssh`/Mosh use.

### Added

- **Connection-status overlay.** When the link goes quiet (roaming, Wi-Fi↔cellular
  handoff, a dead spot), the interactive client now shows a Mosh-style banner on
  the top row — `[noissh] last contact N s ago — reconnecting…  (Ctrl-^ . to
  quit)`. It appears only after the link is silent past the keepalive interval
  (so a healthy idle session never flashes it), counts up once a second, and
  clears the instant contact resumes. While stale, keepalives speed up so
  recovery is detected within about a second.
- **Detach / escape key.** `Ctrl-^` is a local escape prefix: `Ctrl-^ .` or
  `Ctrl-^ q` disconnects cleanly (restores the terminal and exits 0) so a wedged
  client no longer means killing the terminal window; `Ctrl-^ Ctrl-^` sends a
  literal `Ctrl-^`.
- **`~/.ssh/config` interop.** Host aliases now work for the resilient UDP leg,
  not just the SSH bootstrap: noissh reads `HostName`/`User`/`Port` for the
  target alias so `noissh myalias` resolves the same way `ssh myalias` does.
  (ProxyJump, IdentityFile, and the rest continue to be handled by `ssh` itself
  during the bootstrap.)
- **`--copy-id`.** Installs your public key into the remote `authorized_keys`
  over SSH (the direct-mode equivalent of `ssh-copy-id`), so setting up a
  standing-daemon direct connection no longer means hand-copying keys.
- **`--forget-host HOST`.** Removes the pinned server key(s) for a host so
  recovering from an intentional server re-key no longer means hand-editing
  `known_hosts` (the equivalent of `ssh-keygen -R`).
- **`-v` / `--verbose`.** Narrates the connection sequence (direct probe, DNS
  resolution, handshake, SSH bootstrap) to diagnose the most common failure —
  a connect that hangs because the UDP port is blocked.
- **File-transfer progress.** `--put`/`--get` now show a live progress line
  (percentage and sizes on upload; running byte count on download). It is
  TTY-only, so scripts and pipelines stay clean.
- **`-h`/`--help` works everywhere** and now notes that options precede the host.
- **`noisshd --user NAME`** drops sessions to a target user (the privilege-drop
  mode the docs described but the daemon didn't expose).
- **An optional `config` file** (`~/.config/noissh/config`) sets the default
  `port` for direct connections; `noissh-keygen` gained `-V`/`--version`.

### Fixed

- **No more "random screen refresh."** The renderer repainted the cursor on every
  event-loop wakeup (each keepalive/ack), emitting a hide→move→show cycle even
  when nothing changed — visible as flicker on an idle screen. It now does
  nothing when the frame is unchanged and only toggles cursor visibility when it
  actually changes. (Measured: cursor hide/show on a 9 s idle session dropped
  from 26 to 2.)
- **Clear, actionable error messages.** Many errors were vague or reused a single
  catch-all. Now:
  - `noissh` with no host explains what to do and shows an example (exit 2).
  - SSH-bootstrap failures surface `ssh`'s own diagnostic (auth denied, host
    unreachable, …) instead of a generic "no connect line".
  - `noisshd --one-shot` without `--authorize`, and other CLI mistakes, are
    reported as usage errors (exit 2), not "SSH bootstrap failed".
  - An invalid `--listen`/`--bind` address says so, instead of "malformed key
    file".
  - A host-key mismatch now tells you exactly how to recover (which file/line to
    remove) when you intentionally re-keyed the server.
  - A stray blank line before each error (a stray `\r\n`) is gone.
- **The terminal is always restored on exit.** Cursor visibility and text
  attributes are reset whenever raw mode ends (normal exit, signal, or error), so
  a full-screen program can't leave your shell with a hidden cursor.
- **The client advertises your real `$TERM`** instead of always claiming
  `xterm-256color`.

### Changed

- **Invalid command-line arguments now fail loudly.** A malformed `-L`/`-R`/`-D`
  or `--put`/`--get` spec, a non-numeric `--port`, or an unknown option is a
  usage error (exit 2) with a concrete example, instead of being silently ignored
  (which previously could drop you into an unexpected interactive shell).
- **First-run and trust-on-first-use are no longer silent.** Generating your key
  on first run prints its location and public key (so you can authorize it), and
  pinning a server's key on first direct connection is announced.

### Known limitations

- **Scrollback.** Like Mosh, noissh paints a live picture of the remote screen,
  so your terminal's native scrollback does not capture content that scrolls off
  the top. Run `tmux` or `screen` on the server for scrollback (and an even
  stronger detach story). See the User Guide.
- **Windows client.** The client is Unix-only (it needs a PTY and POSIX terminal
  handling). Windows support is tracked as future work; see the User Guide.

## [0.4.13]

### Fixed

- **Running `noissh` with no host now prints a clear usage error.** Previously it
  reported a misleading "SSH bootstrap failed: no connect line from remote
  noisshd" — it had never actually tried to bootstrap; there was simply no host
  to connect to. It now prints `noissh: no host given`, a one-line usage summary,
  and a pointer to `--help`, and exits with status 2.

## [0.4.12]

### Fixed

- **Accepting a remote-`noisshd` upgrade keeps you connected.** The upgrade
  offer (added in 0.4.11) no longer reconnects through the still-busy pinned UDP
  port, which could land the new server on an ephemeral, firewalled port and time
  out. Accepting now installs the new binary so it takes effect on your *next*
  connection and keeps using the current session right away.
- **Remote install/upgrade failures are no longer silently masked.** The
  auto-installer downloads to a temp file (with `set -e`) instead of piping
  `curl … | sh`, whose exit status reflected the shell, not the download — so a
  404 or network error during install is now reported as a failure instead of
  appearing to succeed.

## [0.4.11]

### Added

- **Optional upgrade of an outdated remote `noisshd`.** The one-shot server now
  reports its version during the SSH bootstrap. If the remote `noisshd` is older
  than the connecting client, noissh asks — `[y/N]`, defaulting to no — whether
  to upgrade it before continuing. Declining keeps the existing remote version
  and connects to it as before; accepting reinstalls via the published installer
  and reconnects. The prompt is skipped when stdin is not a terminal (so scripts
  never block) and when `--no-install` is set. Servers older than v0.4.11 don't
  report a version, so no prompt is shown for them until they're upgraded once.

## [0.4.10]

### Added

- **`-h`/`--help` and `-V`/`--version` on all three binaries.** `noissh`,
  `noisshd`, and `noissh-keygen` now print a usage summary or their version and
  exit, instead of treating `--help` as an unknown option. (`noissh --help`
  previously fell through to a confusing bootstrap attempt.)

## [0.4.9]

### Fixed

- **The prompt now appears immediately — no need to press Enter first.** A
  shell's line editor queries the terminal at startup (cursor-position report,
  `ESC[6n`, and device-attributes, `ESC[c`) and blocks until it gets a reply
  before drawing the prompt. The server-side emulator now answers these queries
  by writing the reply back to the shell, so the first prompt renders right away
  instead of waiting for a keystroke (whose bytes were previously being consumed
  as the missing reply).

### Changed

- **Remote commands are now ssh-style positional arguments.** Run a one-off
  command with `noissh user@host <cmd> [args...]` instead of the old `--exec`
  flag (which has been removed). Everything after the host is taken as the
  command verbatim — its own flags are not parsed by noissh — and is joined and
  run by the remote shell, so quoting, globs, pipes, and redirections behave as
  expected. As before, output is byte-exact, stderr is kept separate, and noissh
  exits with the command's status. Omit the command for an interactive shell.

## [0.4.8]

### Fixed

- **Roaming survives network changes again.** A failed UDP send (no route /
  network down while switching Wi-Fi/cellular or sleeping) and a corrupt, stale,
  or replayed datagram are now dropped instead of being fatal, so the session
  rides out the outage and resumes — roaming to the new address — once
  connectivity returns, rather than disconnecting.
- **No more spurious "HOST KEY MISMATCH" in auto mode.** `noissh host` now only
  attempts a direct connection when a standing server is already pinned for that
  host:port; otherwise it goes straight to the SSH bootstrap. This avoids
  pinning (or mismatching) the ephemeral key of a transient one-shot server that
  happens to be on the conventional port. `--direct` still forces a direct,
  trust-on-first-use connection.
- **`--exec` runs in your home directory** (matching the interactive shell),
  instead of the daemon's working directory.

## [0.4.7]

### Fixed

- **Login sessions now start in `$HOME`.** The spawned shell/command runs in the
  user's home directory (and gets `LOGNAME` set) instead of inheriting the
  daemon's working directory (which the bootstrap's daemonize left at `/`).

## [0.4.6]

### Fixed

- **Interactive sessions no longer crash with "Resource temporarily available"
  (EWOULDBLOCK).** Making stdin non-blocking also makes the shared-terminal
  stdout non-blocking, so a large screen repaint could fail mid-write; terminal
  output now rides out EWOULDBLOCK by waiting for writability. Command output
  from `--exec` is written the same way (no dropped bytes), and a full UDP send
  buffer is tolerated (the datagram is dropped and recovered) instead of being
  fatal.

## [0.4.5]

### Changed

- **The SSH bootstrap now uses the conventional UDP port by default** (`--port`,
  51820) instead of a random ephemeral one, so a single firewall rule covers
  both direct and bootstrapped sessions. The server falls back to an ephemeral
  port only if the conventional one is already taken. `--server-port N` still
  overrides.
- **The bootstrap key is no longer persisted to `known_hosts`.** It's an
  ephemeral, SSH-authenticated key; persisting it under a fixed `--server-port`
  label caused a spurious "HOST KEY MISMATCH" on the next connect. It's now
  trusted per-session (still validating the UDP handshake).

### Fixed

- **The bootstrap no longer re-downloads `noisshd` on every connect**: it tries
  the known install path (`~/.local/bin/noisshd`) before falling back to a
  reinstall (the binary isn't on the non-interactive SSH `PATH`).
- **One-shot servers now exit promptly after a non-interactive task.** A client
  finishing `--exec` or a file transfer sends a `Bye`, so the one-shot tears
  down (freeing its UDP port) instead of lingering until the idle-reap grace.

## [0.4.4]

### Added

- **`--server-port N`** pins the SSH-bootstrapped server to a fixed UDP port
  instead of an ephemeral one, so it can be opened in a firewall/NAT — useful on
  hosts that allow SSH but block arbitrary inbound UDP.

### Changed

- A bootstrapped session that connects over SSH but then times out on UDP now
  prints an actionable hint (the UDP port is likely firewalled; open it or use
  `--server-port`).

## [0.4.3]

### Changed

- **`noissh host` now connects automatically**: it first tries a direct UDP
  session to a standing server, and if none answers it falls back to the SSH
  bootstrap on its own (launching — and, if missing, installing — `noisshd` over
  SSH). `--ssh` now *forces* the bootstrap (skips the direct probe); the new
  `--direct` requires a direct connection and never falls back. A host-key
  mismatch on the direct attempt is a hard error and does not fall back.

## [0.4.2]

### Fixed

- **Restore the terminal on signals**: if the interactive client is killed by
  `SIGTERM`/`SIGINT`/`SIGHUP` (e.g. an external `kill`), it now resets the
  terminal out of raw mode before exiting, instead of leaving the shell unusable
  until `reset`.

## [0.4.1]

### Security

- **Hardened the reliable-stream layer against a malicious/misbehaving peer**:
  out-of-window or overflowing `StreamData` is dropped (no huge allocation or
  unbounded buffering), the peer FIN offset is recorded only once, acks for
  unsent data are ignored, peer stream-id parity is enforced, and concurrent
  peer-opened streams are capped.
- **Atomic `known_hosts` writes** (temp + fsync + rename) so a crash mid-write
  can't destroy the TOFU pin and silently re-enable trust-on-first-use; newly
  generated private keys are fsynced before use.

### Fixed

- **File transfer is now atomic**: uploads and downloads write to a temporary
  file and rename into place on success, so a failed or aborted transfer never
  truncates or partially overwrites an existing destination (notably
  `--get REMOTE:EXISTING_LOCAL` of a missing remote no longer clobbers the local
  file).
- **Forwarded-connection and transfer cleanup on session reap/reattach**: TCP
  file descriptors and transfer handles are no longer leaked, and an interrupted
  upload is no longer wrongly finalized as complete.
- **Lenient `known_hosts` parsing**: a single malformed line is skipped rather
  than failing the whole file (which previously could lock a user out of every
  pinned host).
- Bounded the `--exec` stdin staging buffer; single-quoted the auto-install
  installer URL.

## [0.4.0]

### Added

- **Dynamic (SOCKS) port forwarding** (`-D [BIND:]PORT`): a local SOCKS proxy
  whose connections tunnel dynamically, over the resilient session, to the
  host:port each client requests (resolved via the server). Speaks SOCKS5 (no
  authentication) and SOCKS4/4a, CONNECT only; binds loopback by default. Like
  `-L`/`-R`, it makes the session forward-only.
- **Remote command execution** (`--exec CMD`): run a single command
  non-interactively on the server, streaming its stdout and stderr separately to
  yours, forwarding stdin until EOF, and exiting with the command's exit code.
  Output is byte-for-byte (no PTY/terminal processing), so it is safe to redirect
  or pipe. Refused by a standalone daemon configured with a `--user` privilege
  drop (same posture as file transfer and agent forwarding).
- **RTT-based congestion control**: streams now use an adaptive,
  RTT-estimated retransmission timeout plus a congestion window (slow start /
  congestion avoidance), improving throughput on lossy or high-latency links.
- **Daemon observability** (`noisshd -v`/`--verbose`): logs session lifecycle
  (each session established and ended, with the current active session count) and
  fatal socket errors.
- **Auto-install of `noisshd` on first `--ssh` connect**: if the remote does not
  have `noisshd`, the first connect runs the published installer over the same
  SSH session (detecting OS/arch, downloading the matching prebuilt release,
  verifying its SHA-256 checksum, installing into `~/.local/bin`) and retries the
  handshake. Skipped with `--no-install` or a custom `--server-cmd`.
- **`noissh-keygen` man page** (`noissh-keygen.1`).

### Security

- **Handshake anti-amplification floor**: the client pads its initial handshake
  packet and the server refuses an undersized new-session init, so the handshake
  cannot be used as a UDP reflection/amplification vector.

### Removed

- **Never-wired second-factor control messages** (`AuthPrompt`/`AuthResponse`),
  which were defined but never used.

## [0.3.1]

### Security

- **Refuse file transfer (`--put`/`--get`) and agent forwarding (`-A`) when a
  `--user` privilege drop is configured.** In that mode the daemon process stays
  root while the shell drops to the target user, so the driver could otherwise
  perform file/agent I/O as root on a client's behalf. The supported models (SSH
  bootstrap, the portable backend, or a daemon already running as the target
  user) have process identity == session identity and are unaffected.

## [0.3.0]

### Added

- **File transfer** over the resilient session: one-shot upload
  (`--put LOCAL:REMOTE`) and download (`--get REMOTE:LOCAL`). The spec is split
  on the first colon; no shell is opened. Integrity comes from the reliable,
  authenticated (AEAD) stream — no separate checksum step — and paths are
  accessed as the server user.
- **Agent forwarding** (`-A`, `--forward-agent`) for interactive sessions: the
  server exposes an `SSH_AUTH_SOCK` whose connections tunnel back over a
  dedicated session stream to your local agent, letting remote `git`/`ssh` use
  your local keys without copying them to the server. Requires `SSH_AUTH_SOCK`
  to be set locally; if it is unset, noissh warns and continues without it.
- **MTU-safe datagram capping** so outbound datagrams stay within a safe size
  and avoid IP fragmentation.
- **RTO-based stream retransmission**: unacknowledged stream data is resent only
  after a retransmission timeout, instead of on every poll.
- **`noissh-keygen`**: a small tool to create/print the client keypair (ensures
  it exists with `0600` perms and prints the `noissh-x25519 <base64>` public-key
  line).
- **Config file** (`~/.config/noissh/config`) supporting `port` and `term`
  settings.
- **systemd unit + packaging helpers**: a `noisshd.service` unit under
  `contrib/`, plus Makefile/install support.

### Fixed

- A stream FIN set after all data was acknowledged is now reliably delivered, so
  end-of-stream is no longer missed.
- The forwarded agent socket is locked down to the owning user: its per-user
  directory is created mode 0700 (rejecting a pre-existing path not owned by the
  user) and the socket file is chmod 0600, so other local users on the server
  cannot reach the forwarded agent.

## [0.2.0]

### Added

- **Port forwarding** over the reliable stream multiplexer: local (`-L
  LPORT:HOST:PORT`) and remote (`-R RPORT:HOST:PORT`), `ssh -N`-style
  forward-only sessions, with real-socket end-to-end tests.
- **Session reattach**: a returning client (same static key) rebinds to its
  still-running shell and receives a full snapshot, instead of spawning a new one.
- **Keepalives + idle reaping**: clients send periodic Ping keepalives (server
  replies Pong) to refresh NAT and prove liveness; the server reaps sessions
  whose client has gone silent past a grace window.
- **Event-driven client loop** (`poll`-based) replacing the previous busy-poll —
  far lower idle CPU/bandwidth.
- **Unicode width handling** in the terminal: double-width CJK/emoji occupy two
  cells; zero-width combining marks no longer desync the grid.
- **Supply-chain CI**: `cargo-deny` + `cargo-audit`, a macOS test/clippy matrix
  leg, and release artifacts carry SHA-256 checksums + Sigstore build-provenance
  attestations (the installer verifies the checksum).

### Changed

- The `-R` listener binds to loopback (`127.0.0.1`) by default — forwarded ports
  are not exposed to the network (no implicit `GatewayPorts`).

## [0.1.0]

### Added

- **v1 — resilient interactive shell.**
  - Noise `XX` handshake (`Noise_XX_25519_ChaChaPoly_BLAKE2s`) with stateless
    per-datagram AEAD (`noise-core`).
  - Mini-QUIC-with-Noise transport (`transport`): cryptographic session id,
    address roaming, sliding-window anti-replay, reliable input channel.
  - Clean-room authoritative terminal emulator + latest-wins screen diff
    (`term`).
  - Client-side predictive-echo engine with adaptive safety (`predict`).
  - `known_hosts` TOFU + `authorized_keys` trust model (`auth`).
  - PTY/login backend built on the safe `pty-process` crate (`pty`); the whole
    workspace is `#![forbid(unsafe_code)]`.
  - `noissh` client and `noisshd` server binaries; config & key management.
  - Raw-mode interactive client with an incremental ANSI renderer.
- **v2 — reliable stream multiplexer** (`transport::StreamMux`): ordered,
  flow-controlled byte streams with ARQ over the same roaming session — the
  substrate for forthcoming port forwarding, file transfer, and agent forwarding.
- **SSH bootstrap** (`noissh --ssh`, `noisshd --one-shot`): use SSH
  only to launch the server and exchange the UDP port + ephemeral key, then run
  over Noise/UDP.
- Test suite: unit tests per crate, an in-process resilience harness
  (loss/reorder + mid-session source-address roaming), real-socket end-to-end
  tests (including client rebind roaming), security and fuzz tests, and an
  SSH-bootstrap end-to-end test.
- Documentation: README, architecture, protocol, user guide, and security model.

### Notes

- This is pre-release software (0.1). The protocol may change and has not been
  independently audited.
