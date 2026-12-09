# noissh User Guide

noissh is a remote shell that feels instant on bad links and survives network
changes (Wi-Fi↔cellular, NAT rebind, laptop sleep) without reconnecting, using
the Noise Protocol Framework for all cryptography.

This guide covers installing, connecting, configuring, and troubleshooting.

## Contents

- [Install](#install)
- [Quick start](#quick-start)
- [Connecting](#connecting)
  - [Direct connection (the first attempt)](#direct-connection-the-first-attempt)
  - [SSH bootstrap (the automatic fallback)](#ssh-bootstrap-the-automatic-fallback)
- [During a session: roaming, the status line, and detaching](#during-a-session-roaming-the-status-line-and-detaching)
- [Host aliases (`~/.ssh/config`)](#host-aliases-sshconfig)
- [Running the server](#running-the-server)
  - [Running noisshd under systemd](#running-noisshd-under-systemd)
- [Keys & trust](#keys--trust)
  - [Generating your key with noissh-keygen](#generating-your-key-with-noissh-keygen)
- [Configuration & file layout](#configuration--file-layout)
  - [Config file](#config-file)
- [Port forwarding](#port-forwarding)
- [Remote command execution](#remote-command-execution)
- [File transfer](#file-transfer)
- [Agent forwarding](#agent-forwarding)
- [Using noissh as `ssh` (VS Code Remote-SSH and other tools)](#using-noissh-as-ssh-vs-code-remote-ssh-and-other-tools)
- [Scrollback and long output](#scrollback-and-long-output)
- [Windows](#windows)
- [Command reference](#command-reference)
- [Upgrading](#upgrading)
  - [Upgrading a server in one command](#upgrading-a-server-in-one-command)
  - [Automatic updates](#automatic-updates)
  - [Upgrading from 0.6 to 0.7](#upgrading-from-06-to-07)
- [Troubleshooting](#troubleshooting)

## Install

Build from source (Rust stable, edition 2024 — tested on 1.96):

```sh
git clone https://github.com/gedigi/noissh
cd noissh
cargo build --release
# binaries: target/release/noissh (client), target/release/noisshd (server)
```

Install them somewhere on your `PATH` on both machines (the server host needs
`noisshd`; your laptop needs `noissh`).

## Quick start

Just point noissh at a host you can already reach:

```sh
noissh user@server
```

That's it. noissh first tries to reach a standing `noisshd` directly over
QUIC (UDP), and if nothing answers it automatically falls back to launching the
server over your existing SSH access — no extra server configuration required.
(Make sure UDP is reachable; see [Troubleshooting](#troubleshooting).)

## Connecting

The default — `noissh [user@]host` — does the right thing on its own. You do not
choose a mode up front:

1. **Direct first.** noissh tries a QUIC session to a standing `noisshd` on
   the host (UDP port 51820 by default, or `--port N`) whose key is already
   pinned in `known_hosts` (or to any host with `--direct`, which asks before
   pinning a new key).
2. **SSH fallback.** If nothing answers within a few seconds (no daemon is
   running there), noissh automatically falls back to the SSH bootstrap: it
   launches `noisshd` over your existing SSH access — auto-installing it if
   missing — and runs the session.

You can pin either step explicitly:

- `--direct` requires a direct connection and never falls back to SSH.
- `--ssh` forces the SSH bootstrap and skips the direct attempt entirely, which
  is handy when you already know there is no standing daemon and want to avoid the
  few-second probe.

A host-key mismatch on the direct attempt is a hard error (`HOST KEY MISMATCH`):
noissh aborts rather than silently falling back to SSH.

### Direct connection (the first attempt)

This is what noissh tries first, and what `--direct` forces. It applies when a
standalone `noisshd` is already running and your key is authorized:

```sh
noissh [user@]host            # default UDP port 51820
noissh --port 51820 host
noissh --direct user@host     # require direct; never fall back to SSH
```

The first time you connect directly to a server, noissh shows its key and asks
whether to trust it; on yes the key is pinned in `known_hosts` (trust on first
use). Compare it with the key the daemon prints when it starts. Nothing is sent
to the server before you answer, not even your own key. Without a terminal to
ask on, the connection is refused; pass `--accept-new-host-key` to pin a new
key without being asked (for scripts, when you accept that risk). A later key
change aborts the connection with a `HOST KEY MISMATCH` error.

Once connected, the daemon tells the client its version inside the encrypted
session (every daemon since 0.7 does). When it is older than your client, noissh says so once per
server and version (remembered in `~/.config/noissh/upgrade-notices`):

```
noissh: host:51820 runs noisshd 0.8.0; 0.9.0 is available (it may include security fixes) — upgrade it with: noissh --upgrade-server user@host
```

In an interactive session on a terminal it also asks whether to upgrade it
now (`[y/N]`, default no; `--no-install` turns the question off). Scripts and
tools without a terminal only get the line on stderr, never a question. A
daemon that doesn't report its version is not checked, and nothing is shown.
See [Upgrading](#upgrading).

### SSH bootstrap (the automatic fallback)

This is what noissh falls back to when the direct attempt finds no daemon, and
what `--ssh` forces (skipping the direct probe):

```sh
noissh --ssh [user@]host [--server-cmd noisshd] [--port N] [-- <extra ssh args>]
```

What happens:

1. noissh runs `ssh [user@]host noisshd --one-shot --authorize <your client key>`.
2. The remote `noisshd` binds UDP port 51820 (the `--port` value, or
   `--server-port N` if given), or a random port if that one is already taken,
   prints a connect line with the port it got, and detaches so it survives the
   SSH connection closing. If no client connects within 60 seconds it exits.
3. noissh reads the port + the server's ephemeral public key (delivered over the
   authenticated SSH channel), pins it, and connects over QUIC.

Each bootstrapped session gets its own `noisshd`, and only one of them can hold a
given port. A second session started while the first is running (a second
terminal, or a tool like VS Code that opens several connections) gets a random
port, which a firewall usually blocks. If you use more than one session at a time,
run a [standalone daemon](#standalone-daemon) instead: one server on one port
serves them all.

If the remote does not have `noisshd` yet, the bootstrap installs it for you
automatically: noissh runs its installer over the same SSH session (the script
is the one built into your client, sent over SSH, not downloaded on the remote),
which detects the remote OS/arch, downloads the matching prebuilt release binary,
verifies its SHA-256 checksum, and installs it where `noisshd` already is
(next to a running daemon's binary), otherwise into `~/.local/bin`. Installer
progress streams to your terminal, then the handshake is retried using that path
and the connection proceeds. This applies only to the default server command; it
is skipped when `--server-cmd` is set to something custom. Pass `--no-install` to
opt out, in which case a missing `noisshd` simply fails as before. (The install
step needs either `curl` or `wget` on the remote to fetch the release; with
neither, it can only build from source, which needs `cargo` there.)

If the remote `noisshd` is already installed but older than your client, noissh
asks whether to upgrade it — `[y/N]`, defaulting to no. Decline and it connects to
the existing version as usual. Accept and it upgrades the server the way
[`noissh --upgrade-server`](#upgrading-a-server-in-one-command) does: the signed
release is verified, checked against the configuration of a standing daemon if
one runs there, swapped in, and that daemon is restarted (rolled back if it
doesn't come up). For releases published before signing existed, it falls back
to the installer, which also upgrades and restarts a running daemon it finds
(and says so). The new version serves your **next** bootstrapped connection,
while the current session continues on the existing one-shot server
(reconnecting immediately would collide with it holding the pinned UDP port).
The prompt never appears when
stdin is not a terminal (so scripts don't block) or when `--no-install` is set. A
`noisshd` older than v0.4.11 doesn't report its version, so you won't be prompted
for it until it has been upgraded once.

`--server-cmd` sets the remote command if `noisshd` is not on the default `PATH`
(e.g. `--server-cmd /opt/noissh/bin/noisshd`). Everything after `--` is passed
straight to `ssh` (e.g. `-- -p 2222 -i ~/.ssh/id_ed25519`).

By default the bootstrapped server asks for UDP port **51820**, the same port a
standalone daemon uses, so one firewall rule covers both. To use a different
port, pass `--server-port N` (e.g. `noissh --server-port 60001 user@host`) and
open that UDP port in the firewall.

## During a session: roaming, the status line, and detaching

A noissh session rides out network changes on its own — close the laptop, switch
from Wi-Fi to cellular, walk through a dead spot — and resumes when connectivity
returns. An address change is followed within the same connection (QUIC
connection migration). After a longer outage (the connection times out after
60 seconds without contact, e.g. while the laptop sleeps), noissh opens a new
connection by itself and the server hands it your running shell: shells whose
connection is lost keep running on the server for 15 minutes. Remote commands,
transfers and forward-only sessions end with their connection, as with ssh.

While the link is healthy you see a normal shell. If it goes quiet (you've
moved networks, or the path is down), a status banner appears on the top row so
you know what's happening rather than staring at a frozen screen:

```
[noissh] last contact 6s ago — reconnecting…  (Ctrl-^ . to quit)
```

It only appears after the link has been silent a little longer than the
keepalive interval (so a healthy idle session never shows it), counts up once a
second, and disappears the instant contact resumes. There is nothing to do — the
session reconnects itself.

**The detach key.** `Ctrl-^` (Control-Shift-6) is a local escape prefix:

- `Ctrl-^` then `.` (or `q`) — disconnect now and exit cleanly. Use this to get
  your local prompt back if the server is unreachable and you don't want to wait.
- `Ctrl-^` then `Ctrl-^` — send one literal `Ctrl-^` to the remote shell.

Because the prefix is intercepted locally, you can always quit a wedged session
without killing your terminal window.

## Host aliases (`~/.ssh/config`)

noissh honours your existing `~/.ssh/config`. A `Host` alias's `HostName`,
`User`, and `Port` are applied to **both** legs of a connection — the SSH
bootstrap (handled by `ssh` itself, so `ProxyJump`, `IdentityFile`, and the rest
work too) and the resilient QUIC session (noissh resolves the alias's
`HostName` for the UDP address). So if this is in your `~/.ssh/config`:

```
Host prod
    HostName 203.0.113.10
    User deploy
    Port 2222
```

then `noissh prod` connects to `deploy@203.0.113.10` just like `ssh prod` would.
Run with `-v` to see the resolved host.

## Running the server

### Standalone daemon

```sh
noisshd --listen 0.0.0.0:51820
```

It loads (or generates on first run) its static key and reads `authorized_keys`
from the config directory. It prints its public key on startup so you can
distribute it.

`authorized_keys` is read **only at startup**. After adding a key (by hand or
with `noissh --copy-id`), restart the daemon; until then it silently ignores the
new client, which looks like "no response" from the client side.

Authorize a client by adding its public key line to `authorized_keys`:

```
noissh-x25519 <base64-public-key>  optional-comment
```

The client prints its own key on first run (it is stored in
`~/.config/noissh/id.pub`).

### One-shot (used by SSH bootstrap)

You normally do not run this by hand; the client invokes it over SSH:

```sh
noisshd --one-shot --authorize <base64 client pubkey> [--bind 0.0.0.0:0] [--command ...]
```

### Running noisshd under systemd

The quickest way, as your own user (no root):

```sh
noisshd install-service            # asks whether to turn on automatic updates
noisshd install-service --auto-update
sudo loginctl enable-linger "$USER"   # keep it running while you're logged out
```

This writes `~/.config/systemd/user/noisshd.service` running the `noisshd`
binary you invoked with `--listen 0.0.0.0:51820` (`--listen ADDR` to change
it), then runs `systemctl --user daemon-reload` and `enable --now`. A unit that
already exists is kept as it is (its flags and binary path), unless you pass
`--replace`; an existing unit gets a drop-in,
`noisshd.service.d/noissh-killmode.conf`, setting `KillMode=process` unless it
has that already. With it, restarting the daemon (an upgrade, for one) stops
only `noisshd`: a `tmux` or `screen` you started from a noissh session keeps
running. systemd's default stops every process of the unit, which includes
those. `--auto-update` also installs and starts `noisshd-update.timer`
(see [Automatic updates](#automatic-updates)); without `--auto-update` or
`--no-auto-update`, it asks on a terminal and defaults to no.

A ready-to-use system unit ships in [`contrib/noisshd.service`](../contrib/noisshd.service).
It runs `noisshd --listen 0.0.0.0:51820` as a dedicated unprivileged user with
sandboxing (`NoNewPrivileges`, `ProtectSystem=strict`, `Restart=on-failure`,
and friends) and `KillMode=process`.

```sh
cargo build --release
sudo install -m 0755 target/release/noisshd /usr/local/bin/noisshd
sudo useradd --system --create-home --shell /bin/bash noissh
sudo install -m 0644 contrib/noisshd.service /etc/systemd/system/noisshd.service
sudo systemctl daemon-reload
sudo systemctl enable --now noisshd
```

The daemon serves the login shell of the user it runs as, so set `User=` to the
account you intend to expose (never root).

To run it as your own user without root, use a systemd **user** service instead:

```sh
mkdir -p ~/.config/systemd/user
cat > ~/.config/systemd/user/noisshd.service <<'EOF'
[Unit]
Description=noisshd
[Service]
ExecStart=%h/.local/bin/noisshd --listen 0.0.0.0:51820
Restart=on-failure
[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload
systemctl --user enable --now noisshd
sudo loginctl enable-linger "$USER"   # keep it running while you're logged out
```

To upgrade a daemon run by systemd, use
[`noissh --upgrade-server`](#upgrading-a-server-in-one-command) from your
machine or `noisshd upgrade` on the server: they find the binary the unit
really runs (its `ExecStart`, and `/proc/<pid>/exe`), replace that one, and
restart the unit with `systemctl`. Installing a new binary by hand does not
upgrade the running daemon until it restarts.

The daemon notices changes to `authorized_keys` within a couple of seconds: a
key you add can connect, and removing a key ends its sessions, with no restart.
The file and its directory must not be writable by group or others (as with
`~/.ssh`), or the daemon refuses to use them.

See
[`contrib/README.md`](../contrib/README.md) for full notes plus
Homebrew/deb packaging placeholders.

## Keys & trust

- **Your identity (client):** a static X25519 keypair, generated on first run.
  As with ssh it is split in two: `~/.config/noissh/id` holds the private key
  (`0600`) and `~/.config/noissh/id.pub` the public key, as an
  `authorized_keys` line (`noissh-x25519 <base64> user@host`).
- **Server identity:** `~/.config/noissh/noisshd_key` (and `noisshd_key.pub`)
  on the server.
- **Server trust (client side):** `~/.config/noissh/known_hosts`: keys pinned
  on first use, after you confirm them.
- **Client authorization (server side):** `~user/.config/noissh/authorized_keys`.

This mirrors SSH's `known_hosts` / `authorized_keys` model, but with Noise static
keys.

The public key is derived from the private key, so a missing `.pub` file is
simply written again. A key file from noissh 0.6.0 or earlier, which held both
halves in `id`, keeps working: the first run of a newer version rewrites `id` to
hold only the private key and writes `id.pub` next to it. Copy
`id.pub` into a server's `authorized_keys` to authorize it:

```sh
cat ~/.config/noissh/id.pub     # noissh-x25519 <base64> you@laptop
```

### Authorizing your key with `--copy-id`

For a standing-daemon **direct** connection the server must have your public key
in its `authorized_keys`. Instead of copying it by hand, push it over your
existing SSH access (the equivalent of `ssh-copy-id`):

```sh
noissh --copy-id user@server
```

This appends your public key to `~/.config/noissh/authorized_keys` on the server
(creating the file `0600` and its directory `0700` if needed), skipping it if
it's already there, then exits. Afterwards `noissh user@server` can connect
directly. (The SSH bootstrap path authorizes your key automatically per session,
so `--copy-id` is only needed for direct mode.)

### Re-keyed a server? `--forget-host`

If you intentionally reinstall or re-key a server, its pinned key no longer
matches and the next connect aborts with `HOST KEY MISMATCH`. Drop the stale pin
(the equivalent of `ssh-keygen -R`) and reconnect:

```sh
noissh --forget-host server      # removes every pinned label for "server"
```

### Generating your key with noissh-keygen

`noissh-keygen` ensures your static keypair exists and prints its public key line
so you can paste it into a server's `authorized_keys`:

```sh
noissh-keygen
# -> noissh-x25519 <base64-public-key>
```

On first run it creates the keypair (private key in `~/.config/noissh/id`,
stored `0600`, and public key in `id.pub`); on later runs it just prints the existing public key without
regenerating. Use `--key PATH` for a non-default location, or `--help` for usage:

```sh
noissh-keygen --key /etc/noissh/id
```

(The client also generates `id` automatically on first connect; `noissh-keygen`
just lets you obtain the public key ahead of time.)

## Configuration & file layout

Files live under `$XDG_CONFIG_HOME/noissh` (or `~/.config/noissh`):

| File | Side | Purpose |
|---|---|---|
| `id` | client | your private key (`0600`) |
| `id.pub` | client | your public key (an `authorized_keys` line) |
| `known_hosts` | client | pinned server public keys |
| `noisshd_key` | server | server private key (`0600`) |
| `noisshd_key.pub` | server | server public key |
| `authorized_keys` | server | allowed client public keys |
| `config` | both | optional settings file (see below) |
| `upgrade-notices` | client | servers already told about being outdated (`host version`) |
| `noisshd.status` | server | the standing daemon's pid and open session count (for `self-update --when-idle`) |
| `self-update.pending` | server | the release `self-update` is waiting to install, and since when |
| `noisshd.log` | server | output of a daemon restarted by `noisshd upgrade` without systemd |

### Config file

An optional `config` file in the config directory holds simple defaults. Each
line is a setting written as `key = value` or `key value`. Blank lines and lines
starting with `#` are ignored, as are unknown keys and malformed lines (so a
typo never prevents startup). A missing file just means "all defaults".

```
# ~/.config/noissh/config
port = 51820
```

Recognized keys:

| Key | Type | Meaning |
|---|---|---|
| `port` | number | default UDP port for direct connections (a `--port` flag overrides it) |

The terminal type advertised to the remote shell is taken from your `$TERM`
environment variable (falling back to `xterm-256color` if it is unset), so it
does not need a config entry.

**Congestion control.** noissh uses BBR, which keeps throughput up on paths
with random packet loss (Wi-Fi, mobile) where loss-based algorithms slow to a
crawl. Setting the environment variable `NOISSH_CC=cubic` (on the side that
sends the bulk of the data: the server for downloads, the client for uploads)
selects Cubic instead, for comparison or for a network where BBR misbehaves.

## Port forwarding

Local (`-L`) and remote (`-R`) port forwarding ride the same resilient session
and work like SSH's equivalents. Forwards given without a remote command make
the session forward-only (no shell), like `ssh -N`; given with a command, they
run alongside it for as long as it runs (see
[Remote command execution](#remote-command-execution)).

```sh
# Local: localhost:8080 (your machine) -> 10.0.0.5:80 (reachable from the server)
noissh --ssh -L 8080:10.0.0.5:80 user@server

# Remote: server:9000 -> localhost:3000 (on your machine)
noissh --ssh -R 9000:localhost:3000 user@server
```

`-R` listeners bind to loopback on the server, so forwarded ports are not
exposed to the network.

### Dynamic (SOCKS) forwarding

`-D [BIND:]PORT` runs a local SOCKS proxy whose connections tunnel dynamically
to whatever host:port each client requests, resolved via the server:

```sh
# SOCKS proxy on localhost:1080
noissh --ssh -D 1080 user@server

# bind a specific address
noissh --ssh -D 127.0.0.1:1080 user@server
```

Point a SOCKS-aware application at the proxy and its connections exit from the
server. The proxy speaks SOCKS5 (no authentication) and SOCKS4/4a, CONNECT only.
It binds loopback by default. Like `-L`/`-R`, `-D` without a command makes the
session forward-only (no shell), and all forwards may be combined.

## Remote command execution

Anything you put after the host is run as a single command non-interactively on
the server (ssh-style) instead of opening a shell:

```sh
noissh --ssh user@server uname -a
```

The command's stdout and stderr are streamed separately to yours, your stdin is
forwarded until EOF, and noissh exits with the command's exit code. Output is
byte-for-byte (no PTY/terminal mangling), so it is safe to redirect into a file
or use in a pipeline:

```sh
noissh --ssh user@server tar czf - /etc > etc.tar.gz
```

The trailing words are joined and run by your login shell on the server
(`<shell> -c '<command>'`, as with ssh), so quoting, globs,
pipes, and redirections are interpreted there — quote them to protect them from
your local shell when needed:

```sh
noissh --ssh user@server 'echo $HOME && uname -a'
```

Port forwards (`-L`/`-R`/`-D`) given with a command run alongside it on the same
session, and noissh exits when the command does — as with
`ssh -D 1080 user@server cmd`:

```sh
noissh -D 1080 user@server 'sleep 600'   # a SOCKS proxy for ten minutes
```

`-n` gives the command an empty stdin instead of forwarding yours (like
`ssh -n`), and `-N` runs no command at all.

Like file transfer, port forwarding and agent forwarding, a remote command is
refused by a standalone daemon configured with a `--user` privilege drop (see
[Security](SECURITY.md)), where you should use the SSH-bootstrap model or run
the daemon as the target user, and by one confined to a command with
`--command`.

## File transfer

You can copy a single file over the resilient session without opening a shell.
A transfer is forward-only (like a `-N`-style session) and cannot be combined
with an interactive shell or with `-L`/`-R`.

```sh
# upload: local file -> remote path
noissh --ssh --put ./report.pdf:/home/user/report.pdf user@server

# download: remote file -> local path
noissh --ssh --get /var/log/app.log:./app.log user@server
```

The spec is split on the **first** colon. For `--put` the order is
`LOCAL:REMOTE`; for `--get` it is `REMOTE:LOCAL`. Files on the server are read
and written as the user you log in as, exactly like a normal login.

A file is written to a private temporary file next to its destination and
moved into place when the transfer completes. A new file is created readable
and writable by you only (mode `0600`: the source file's mode isn't
transferred); replacing an existing file keeps that file's mode.

On a terminal, a live progress line shows how the transfer is going (a
percentage and byte counts when uploading, where the size is known up front; a
running byte count when downloading). It is suppressed when output is redirected,
so scripts and pipelines stay clean.

A transfer moves a **single file**. For a whole directory, stream a tar over a
remote command, which rides the same resilient session:

```sh
# download a directory tree
noissh --ssh user@server tar czf - /etc > etc.tar.gz

# upload a directory tree
tar czf - ./src | noissh --ssh user@server 'tar xzf - -C /target'
```

Integrity is guaranteed by the reliable, authenticated (AEAD) stream the bytes
ride on, so there is no separate checksum step. If the source cannot be read
(for `--get`) or the destination cannot be created (for `--put`), the transfer
aborts and noissh reports `remote rejected the transfer (no such file or
permission denied)`.

## Agent forwarding

For an interactive session you can forward your local authentication agent so
that remote `git`/`ssh` can use the keys on your machine without copying them to
the server:

```sh
noissh --ssh -A user@server          # long form: --forward-agent
```

The server exposes an `SSH_AUTH_SOCK` in the shell's environment; connections to
it tunnel back over a dedicated session stream to your local agent. Forwarding
applies only to an interactive shell and requires `SSH_AUTH_SOCK` to be set
locally — if `-A` is given but it is unset, noissh prints a warning and
continues without agent forwarding.

The server-side agent socket lives in a per-user directory created `0700`
(under `$XDG_RUNTIME_DIR` when set, else in the temporary directory; noissh
never uses a pre-existing path not owned by you, and picks another name if
someone else has taken it) and the socket file itself is `0600`, so other
local users on the server cannot reach your forwarded agent.

## Using noissh as `ssh` (VS Code Remote-SSH and other tools)

noissh accepts `ssh`'s command-line flags, so tools that run `ssh` can run
noissh instead and get a connection that survives network changes and sleep.
For **VS Code Remote-SSH**, point `remote.SSH.path` at noissh in your
`settings.json`:

```json
"remote.SSH.path": "/home/you/.local/bin/noissh"
```

Connect to hosts as usual (aliases come from `~/.ssh/config`, or from the file in
`remote.SSH.configFile`, which VS Code passes with `-F`). VS Code runs something
like `noissh -v -T -D 53412 -o ConnectTimeout=15 myhost` (older versions add
`bash` at the end): noissh runs your login shell (or the given command) on the
server, feeds it VS Code's setup script over stdin, and serves the `-D` SOCKS
proxy that VS Code uses to reach its server, all on one resilient session.

After changing `remote.SSH.path`, run **Remote-SSH: Kill Local Connection
Server And Reload** before reconnecting: on macOS, Remote-SSH keeps a local
connection server that reuses its existing `ssh` connection until killed. To
check that VS Code really is using noissh, look for its process on your machine
(`pgrep -fl noissh` shows `noissh -v -T -D …`; a plain-ssh connection shows
`ssh … myhost` instead), or, on the server, for VS Code's connections being
carried by `noisshd` (`ss -tnp | grep noisshd` lists connections between
`127.0.0.1` addresses).

How ssh's flags are treated:

| Flags | Effect |
|---|---|
| `-L` `-R` `-D` `-A` `-v` | noissh's own forwarding, agent forwarding and verbose output |
| `-N` / `-n` | no remote command / empty stdin for the command, as in ssh |
| `-T` | no TTY; with no command, runs your login shell (`$SHELL -l`) reading stdin, as `ssh -T host` does, with any forwards alongside |
| `-b -B -c -E -F -i -J -l -m -o -p` | passed to `ssh` for the [SSH bootstrap](#ssh-bootstrap-the-automatic-fallback); `-F` is also used to resolve host aliases |
| `-4 -6 -a -C -g -k -K -q -s -t -x -X -Y -y`, `-e CHAR` | accepted and ignored |

Flags can be clustered or have their value attached (`-NT`, `-p2222`,
`-oBatchMode=yes`), as with ssh. `-o` settings that shape the session itself
(`RemoteCommand`, `RequestTTY`, `SessionType`, the `*Forward` options,
`ForwardAgent`, `StdinNull`, `ForkAfterAuthentication` and the `Control*`
multiplexing options) are not passed to the bootstrap `ssh`, because noissh
provides the session; everything else (`ConnectTimeout`, `BatchMode`, ...) is.
Flags noissh doesn't support (for example `-W`, `-f` or `-G`) are rejected with an
error rather than ignored.

Tips:

- **Use a standing `noisshd`.** VS Code opens several connections and retries
  them in parallel; with the SSH bootstrap each one needs its own server on port
  51820, so all but one end up on a random, usually blocked, port. Run a
  [standalone daemon](#standalone-daemon) on the server, authorize your key with
  `noissh --copy-id host`, and connect once from a terminal with
  `noissh --direct host true` to check and pin its key; VS Code's connections then go
  straight to it.
- **Use the same noissh version on both ends (0.7 or later).** 0.7 replaced the
  transport with QUIC and doesn't interoperate with 0.6 (see
  [Upgrading to 0.7](#upgrading-from-06-to-07)). Earlier versions also sent a
  packet on every internal tick while streams were open, which some home
  routers treat as a flood and block for minutes.
- **`-V` prints `noissh <version> (OpenSSH-compatible command line)`.** VS Code
  Remote-SSH runs `<remote.SSH.path> -V` first and silently falls back to the
  system `ssh` unless the output mentions OpenSSH; its log then says
  `ssh output did not match /OpenSSH/`. noissh 0.6.2 and earlier fail that
  check, so use 0.6.3 or later. A tool that parses an OpenSSH version number
  out of `-V` gets none.
- If a tool connects but then hangs, the usual cause is blocked UDP; see
  [Troubleshooting](#troubleshooting). `-v` (which VS Code passes) narrates the
  connection sequence into the tool's log.

## Command reference

### `noissh`

```
noissh [OPTIONS] [user@]host [command ...] [-- <ssh args>]
  --ssh           force the SSH bootstrap (skip the direct probe)
  --direct        direct connection only; never fall back to SSH
  --port N        UDP port for direct connection (default 51820)
  --server-port N UDP port for the bootstrapped server (default: --port)
  --server-cmd C  remote server command for --ssh (default "noisshd")
  --no-install    do not auto-install noisshd on the remote if it is missing
  --accept-new-host-key  trust a direct server's key on first use without
                  asking (otherwise you are shown the key and asked)
  -L LPORT:HOST:PORT   local forward (repeatable)
  -R RPORT:HOST:PORT   remote forward (repeatable)
  -D [BIND:]PORT       dynamic SOCKS forward (repeatable); forwards run
                       alongside a command, or forward-only without one
  -N              no remote command or shell (forwards only), like ssh -N
  -n              give the remote command an empty stdin, like ssh -n
  --put LOCAL:REMOTE   upload LOCAL to REMOTE, then exit (no shell)
  --get REMOTE:LOCAL   download REMOTE to LOCAL, then exit (no shell)
  -A, --forward-agent  forward your local auth agent to the shell session
  --copy-id       install your public key into the remote authorized_keys over
                  SSH (like ssh-copy-id), then exit
  --forget-host H remove the pinned server key(s) for host H, then exit
  --upgrade-server  upgrade the host's noisshd over SSH, then exit (see
                  "Upgrading a server in one command")
  --release vX.Y.Z  the release --upgrade-server installs (default: this
                  client's version)
  --fix-permissions let --upgrade-server fix a group/other-writable
                  authorized_keys (chmod go-w) without asking
  -v, --verbose   narrate the connection sequence (diagnose connect hangs)
  -h, --help      print usage and exit
  -V, --version   print the version and exit
  command ...     run this command on the server non-interactively (ssh-style),
                  then exit with its status; omit it for an interactive shell
  -- <args>       pass remaining args to ssh (only with --ssh)
ssh-compatible flags (see "Using noissh as ssh"):
  -b -B -c -E -F -i -J -l -m -o -p   passed to ssh for the bootstrap
  -T              no TTY; with no command, run the login shell reading stdin
  -4 -6 -a -C -g -k -K -q -s -t -x -X -Y -y, -e CHAR   ignored
```

All options must come before the host.

Everything after `[user@]host` is treated as the remote command, verbatim — its
own flags are not parsed by noissh. Use `--` before the host's trailing position
only to pass arguments to `ssh` during the bootstrap.

Port forwarding rides the same resilient session. `-R` listeners bind to
loopback on the server (forwarded ports are not exposed to the network); `-D`
binds loopback locally by default and speaks SOCKS5 (no auth) and SOCKS4/4a,
CONNECT only.

### `noisshd`

```
noisshd [--listen ADDR] [--key PATH] [--authorized-keys PATH] [--user NAME] [--command CMD ...] [-v]
noisshd --one-shot --authorize <b64pub> [--bind ADDR] [--command CMD ...]
noisshd --check [--listen ADDR] [--key PATH] [--authorized-keys PATH]
noisshd upgrade [--version vX.Y.Z] [--fix-permissions] [--dry-run] [...]
noisshd upgrade --apply [--binary PATH] [...]
noisshd self-update [--when-idle] [--force-after HOURS] [--unit NAME]
noisshd install-service [--listen ADDR] [--auto-update | --no-auto-update] [--replace]
  --listen ADDR        bind address (default 0.0.0.0:51820)
  -v, --verbose        log session lifecycle (established/ended, active count)
                       and fatal socket errors
  --key PATH           static key file (default <config>/noisshd_key)
  --authorized-keys P  authorized_keys file (default <config>/authorized_keys),
                       re-read when it changes: removing a key ends its
                       sessions. Refused if it, or its directory, is writable
                       by group or others
  --user NAME          drop sessions to this user (requires root); file transfer,
                       port and agent forwarding, and exec are refused in this mode
  --command CMD ...    run this command instead of the login shell; a standing
                       daemon then serves only that command (no exec, file
                       transfer or forwarding)
  --one-shot           ephemeral key, serve one session, then exit (SSH bootstrap)
  --authorize <b64>    the single client key to trust in one-shot mode
  --bind ADDR          bind address in one-shot mode (default 0.0.0.0:0; the
                       client asks for 51820 or --server-port)
  --check              check that the daemon would start with these options
                       (host key, authorized_keys permissions, address);
                       print each problem and its fix; exit 0 if it would, 3
                       if only permissions (fixable with chmod go-w) stop it,
                       1 otherwise
  -h, --help           print usage and exit
  -V, --version        print the version and exit
```

`noisshd upgrade` options (see [Upgrading](#upgrading)):

```
  --version vX.Y.Z    the release to download (default: the latest)
  --apply             install a binary already verified (default: this one)
                      instead of downloading
  --binary PATH       with --apply, the binary to install
  --fix-permissions   fix group/other-writable authorized_keys (chmod go-w)
  --pid N             the daemon's process id (a daemon not run by systemd)
  --unit NAME         systemd unit to look for (default noisshd.service)
  --dry-run           report what would happen; change nothing
  --allow-downgrade   allow installing an older version
  --or-install PATH   with no daemon running, install the binary at PATH
  --start-timeout S   seconds the restarted daemon has to answer (default 15)
```

Exit status: 0 upgraded, 3 stopped before changing anything because the new
version would refuse the configuration and only `chmod go-w` fixes are
needed, 4 the new daemon did not come up and the old one was restored, 1
anything else.

### `noissh-keygen`

```
noissh-keygen [--key PATH]
  --key PATH      private key file to ensure/print (default <config>/id);
                  the public key goes in PATH.pub
  -h, --help      print usage
  -V, --version   print the version
```

Ensures the keypair exists (creating it `0600` if missing) and prints its public
key line `noissh-x25519 <base64>` to stdout.

## Scrollback and long output

noissh shows a *live picture* of the remote screen (this is what lets it shrug
off packet loss — only the latest screen matters). The trade-off, shared with
Mosh, is that your terminal's native scrollback does not capture lines that
scroll off the top: scrolling up in your terminal shows your local history, not
the remote session's.

For real scrollback, run a terminal multiplexer on the server and use its copy
mode:

```sh
noissh user@server
tmux new -A -s main     # or: screen
# tmux: Ctrl-b [ then PgUp to scroll; q to exit copy mode
```

This also gives you server-side session persistence that survives even a client
reinstall, complementing noissh's network resilience.

## Windows

The noissh **client** is Unix-only today (Linux and macOS): it relies on a PTY
and POSIX terminal handling that the Windows console does not provide directly.
Windows support (e.g. via ConPTY, or through WSL) is tracked as future work. In
the meantime, the client runs well under **WSL**, and the **server** (`noisshd`)
targets Unix hosts. If Windows support matters to you, please open or 👍 an
issue so it can be prioritised.

## Upgrading

Installing a new `noisshd` binary does not change a daemon that is already
running: it keeps running the old code until it restarts. The commands below
replace the right binary *and* restart the daemon, safely.

### Upgrading a server in one command

From your machine:

```sh
noissh --upgrade-server user@host
```

It works over SSH (the same login the bootstrap uses; options after `--` go to
`ssh`) and does this:

1. **Finds the platform** of the server (`uname`) and downloads that
   platform's release archive for this client's version (`--release vX.Y.Z`
   for another) **on your machine**.
2. **Verifies the signature** of the archive (a post-quantum minisign 2
   SLH-DSA signature, `.minisig2`) with the release-signing key built into
   your client (the signature also covers the version and the
   platform, so an older release can't be passed off as a newer one). An
   unsigned or altered archive is refused. Releases before 0.9 are not
   signed, so they can't be installed this way.
3. **Copies** the verified archive over SSH into a private temporary
   directory on the server.
4. **Checks** that the new `noisshd` accepts the running daemon's
   configuration (`noisshd --check` with the daemon's own options: host key,
   `authorized_keys`, listen address). If it would refuse it — typically an
   `authorized_keys` that is group- or world-writable, which 0.8 and later
   refuse — it shows each problem and its fix and, on a terminal, asks
   whether to fix it (`chmod go-w`). Say no, or run it without a terminal,
   and **nothing is changed**; `--fix-permissions` fixes without asking. The
   permission check itself is never relaxed.
5. **Finds the daemon** and the binary it really runs: the `noisshd.service`
   systemd unit (user, then system; its `ExecStart` and `/proc/<pid>/exe`),
   or else a standing `noisshd` process of the user. With no daemon running,
   the new binary is installed where `noisshd` already is (or
   `~/.local/bin`).
6. **Swaps** the binary atomically, keeping the old one as `noisshd.prev`,
   and replaces `noissh` next to it too.
7. **Restarts** the daemon: `systemctl [--user] restart` for a unit (first
   adding `KillMode=process` to a unit without it, as a drop-in, so that the
   restart doesn't end a `tmux` or `screen` started from a session; when it
   can't write the drop-in, it says so and restarts anyway);
   otherwise it stops the process and starts the new binary with the same
   arguments (its output goes to `~/.config/noissh/noisshd.log`).
8. **Confirms** that the daemon answers on the same port with the **same
   host key**, from the server and from your machine (against the key pinned
   in your `known_hosts`). If the new daemon doesn't come up within 15
   seconds, or answers with another key, the old binary is put back and the
   old daemon restarted: you get `rolled back` and the reason.

It ends with a report: old → new version, the binary replaced, what was
fixed, what was checked, and how the daemon was restarted.

On the server itself, `noisshd upgrade` does the same for the latest release
(`--version vX.Y.Z` for another; `--dry-run` to see what it would do).
`noisshd upgrade --apply --binary PATH` installs a binary you already have.

**Open sessions.** The restart ends the daemon's sessions, but clients notice
at once: the new daemon derives the same reset keys from the host key, so the
first packet an old connection sends draws a reset instead of silence. An
interactive `noissh` session then reconnects on its own and gets a **new
shell** (the old shell ended with the old daemon). Run `tmux` or `screen` on
the server to keep work across restarts: they keep running, and
`tmux new -A -s main` in the new shell takes you back. (Under systemd this
needs `KillMode=process` in the unit; units written by `install-service`
have it, and the upgrade adds it, see step 7.) Port forwards, file transfers and
remote commands in progress end with an error and have to be started again.

The in-place upgrade needs Linux on the server (it reads `/proc`). On macOS,
install the new binaries and restart the daemon yourself.

### Automatic updates

Opt in on the server:

```sh
noisshd install-service --auto-update
```

This adds `noisshd-update.timer`, which runs `noisshd self-update
--when-idle` about every hour. When a newer release is published it is
downloaded, its signature verified (mandatory: a build without the
release-signing key refuses to turn automatic updates on), checked against
the daemon's configuration, swapped in and the daemon restarted, with the
same rollback as above. With sessions open it waits until they have all
closed, or at most 12 hours (`--force-after HOURS`), so a new release is
installed within a day. If the new version would refuse the configuration,
nothing is changed and the timer tries again next time: it never fixes
permissions by itself (see the `self-update` log with
`journalctl --user -u noisshd-update`). Automatic updates are off unless you
turn them on; `systemctl --user disable --now noisshd-update.timer` turns
them off again.

The installer (`install.sh`) also upgrades in place: when a `noisshd` daemon
runs, it installs where that daemon's binary is and hands the daemon to the
new `noisshd upgrade --apply` (asking first on a terminal, `--fix-permissions`
to fix permissions without asking). If you decline, the new binary is left as
`noisshd.new` next to the old one, with the command to install it.

### Upgrading from 0.6 to 0.7

noissh 0.7 replaced its transport with QUIC (secured by the same Noise
handshake and keys), so a 0.7 client and a 0.6 server can't talk to each
other, nor the reverse. Keys, `known_hosts`, `authorized_keys` and the config
file are unchanged. Upgrade both ends:

- **SSH bootstrap.** A 0.7 client that finds an older `noisshd` on the server
  says so and offers to upgrade it (in a terminal; `--no-install` turns that
  off). After the upgrade, run the command again. Without the upgrade it stops
  with a message rather than timing out.
- **Standing daemon.** Install the new `noisshd` on the server and restart the
  daemon (for example `systemctl --user restart noisshd`). Until then a 0.7
  client's direct attempt gets no answer and falls back to the SSH bootstrap.
- **Old client, new server.** A 0.6 client can't connect to a 0.7 server: its
  session times out. Upgrade the client.

## Troubleshooting

- **It hangs at connect.** The QUIC session needs the server's UDP port to
  be reachable. Open the port in the firewall (UDP 51820 by default, for both a
  standalone daemon and the SSH bootstrap; or your `--listen` / `--server-port`
  port). TCP-only reachability (SSH works but noissh hangs) is the classic
  symptom of a blocked UDP path.
- **A second session times out while another is open** (`server at
  <ip>:<random port> … timed out`). With the SSH bootstrap each session runs its
  own `noisshd`, and the first one holds port 51820, so later ones fall back to a
  random port that the firewall blocks. Run a
  [standalone daemon](#standalone-daemon), which serves every session on one
  port.
- **A direct connection gets no response although the daemon is running.**
  Check that the client's key is in the daemon's `authorized_keys` (the daemon
  picks up changes to it within a couple of seconds). Unknown keys are ignored
  silently by design.
- **`noisshd` refuses to start: "refusing to use …/authorized_keys".** The file
  or its directory is writable by group or others, so someone else could add a
  key. Fix it as the message says (`chmod go-w`). `noisshd --check` lists every
  such problem with its fix.
- **The daemon won't start after an upgrade (`authorized_keys` permissions).**
  0.8 and later refuse a group- or world-writable `authorized_keys` (or
  directory) that older versions accepted, so a daemon upgraded by hand and
  restarted stops at once (`systemctl --user status noisshd` shows the
  message). Fix the permissions (`chmod go-w ~/.config/noissh
  ~/.config/noissh/authorized_keys`, or whatever `noisshd --check` prints) and
  start it again. `noissh --upgrade-server` and `noisshd upgrade` check this
  before changing anything, and offer the fix.
- **`--upgrade-server` / `noisshd upgrade` says "rolled back".** The new
  daemon didn't answer on its port with the same host key within the start
  timeout, so the previous binary was restored and restarted. The report says
  why; the new daemon's output is in `journalctl --user -u noisshd` (systemd)
  or `~/.config/noissh/noisshd.log`. `--start-timeout S` gives a slow machine
  more time.
- **"this build has no release-signing key".** Upgrades and automatic updates
  only install signed releases, and this binary was built without the key
  that verifies them (a build from source older than 0.9, or with the key
  removed). Install a release build, or install the new binary yourself and run `noisshd upgrade
  --apply --binary PATH` to restart the daemon on it safely.
- **`the host key of … is not known`.** A direct connection met a server whose
  key isn't pinned and there was no terminal to ask you on. Connect once from a
  terminal to check and accept the key, or pass `--accept-new-host-key`.
- **`HOST KEY MISMATCH`.** The server's key changed since you first connected.
  If this is expected (server reinstall), drop the stale pin with
  `noissh --forget-host <host>` (or remove the host's line from
  `~/.config/noissh/known_hosts`) and reconnect; otherwise treat it as a
  potential man-in-the-middle and investigate.
- **It hangs at connect and you're not sure why.** Re-run with `-v`: it narrates
  each step (direct probe, DNS resolution, handshake, SSH bootstrap) so you can
  see where it stalls. A stall right after the handshake starts is the classic
  blocked-UDP symptom above.
- **`--ssh` fails with "no connect line".** The remote `noisshd` could not be
  launched. Normally noissh auto-installs it on first connect; if you passed
  `--no-install`, or the install step could not run (e.g. the remote has neither
  `curl` nor `wget`), install `noisshd` on the server or pass
  `--server-cmd /full/path/to/noisshd` to point at an existing binary.
- **The session freezes after changing networks.** It should recover
  automatically within a second; if not, check that the new network allows
  outbound UDP to the server.
- **Garbled display.** Ensure your local terminal is UTF-8 and that `$TERM` is
  sane; noissh advertises `xterm-256color` to the remote shell by default.
