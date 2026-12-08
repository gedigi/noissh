# noissh

[![CI](https://github.com/gedigi/noissh/actions/workflows/ci.yml/badge.svg)](https://github.com/gedigi/noissh/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/gedigi/noissh?sort=semver)](https://github.com/gedigi/noissh/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A remote shell that doesn't drop when your network does.**

Close your laptop, hop from Wi-Fi to cellular, change networks, walk through a
dead spot — your session is still right there when you come back. No reconnect,
no lost work. noissh gives you a resilient session with the everyday feel of a
normal shell, secured end-to-end by the modern
[Noise Protocol](https://noiseprotocol.org/).

```sh
# Just connect. If a noissh server is already running it's used directly;
# otherwise noissh starts one over your existing SSH access — installing the
# server component automatically on first use if it isn't there yet:
noissh you@server
```

You get a normal shell — except it shrugs off flaky links and survives your
laptop going to sleep.

## Why you'll like it

- **It survives everything.** IP changes, NAT timeouts, Wi-Fi↔cellular handoff,
  suspend/resume — the session just keeps going. And if your client itself
  restarts, **reconnect and you're back in the same running session.**
- **It feels instant.** Your keystrokes show up immediately, even on a laggy or
  lossy connection, instead of waiting for a round trip to the server.
- **It tells you what's happening.** When the link goes quiet, a status line
  shows `last contact Ns ago — reconnecting…` so you're never staring at a frozen
  screen, and a local detach key (`Ctrl-^ .`) cleanly drops a wedged session.
- **It knows your `~/.ssh/config`.** Host aliases (`HostName`, `User`, `Port`,
  `ProxyJump`, …) work just like they do with `ssh`. Authorize a key for direct
  connections with `--copy-id`, like `ssh-copy-id`.
- **It tunnels too.** Local, remote, and dynamic SOCKS **port forwarding**
  (`-L`/`-R`/`-D`) ride the same resilient, encrypted session.
- **It runs commands.** Run a single remote command non-interactively, ssh-style
  (`noissh user@server <cmd>`), streaming its output and exiting with its status
  — handy for scripts.
- **It works where `ssh` does.** noissh accepts ssh's flags, so tools that run
  `ssh` can run it instead — point VS Code's `remote.SSH.path` at noissh and your
  remote editor session survives network changes and sleep too
  ([how](docs/USER_GUIDE.md#using-noissh-as-ssh-vs-code-remote-ssh-and-other-tools)).
- **It moves files.** Copy files to and from the server (`--put`/`--get`) over
  the same authenticated channel — no second tool, no extra login.
- **It forwards your keys.** **Agent forwarding** (`-A`) lets commands on the
  server use the SSH keys on your laptop, without copying them anywhere.
- **It's secure by design.** Every connection is mutually authenticated and
  encrypted. Servers are pinned on first use, after you confirm their key
  (like SSH's `known_hosts`); only authorized keys can connect.
- **It's easy to start.** A single command connects over your existing SSH
  access — and installs the server component for you on first use if it's
  missing. No daemon to keep running, no keys to copy around.
- **It's safe code.** Written in 100% safe Rust (`#![forbid(unsafe_code)]`),
  thoroughly tested, with zero compiler/linter warnings.

## Install

One line — downloads a prebuilt binary for your platform (Linux and macOS,
`x86_64` and `arm64`), or builds from source if one isn't available:

```sh
curl -fsSL https://raw.githubusercontent.com/gedigi/noissh/main/install.sh | sh
```

Prebuilt binaries are on the [releases page](https://github.com/gedigi/noissh/releases/latest).
The installer verifies each download's SHA-256 checksum before installing.

**Debian/Ubuntu (`.deb`):** each release also ships `amd64`/`arm64` packages:

```sh
sudo apt install ./noissh-x86_64-unknown-linux-gnu.deb   # or the aarch64 package
```

This installs `noissh`, `noisshd`, `noissh-keygen`, and their man pages.

### Verifying a download

Every release archive ships a `.sha256` checksum, a Sigstore **build
provenance attestation** (proving it was built by this repo's release workflow)
and, from 0.9, a post-quantum **minisign 2 signature** (`.minisig2`,
SLH-DSA) that the upgrade commands check with the key built into the binaries.
To verify a manual download:

```sh
# checksum
shasum -a 256 -c noissh-<target>.tar.gz.sha256

# signature (0.9 and later; needs minisign 2)
minisign -Vm noissh-<target>.tar.gz -P U0yjyWp6pwrKVs4Go0DdWs/vNeBS2LcBSHWD/eEx0kIYCuGrA+v9jxg4

# provenance (requires the GitHub CLI)
gh attestation verify noissh-<target>.tar.gz --repo gedigi/noissh
```

Prefer something else?

```sh
cargo install --git https://github.com/gedigi/noissh   # with Rust's cargo
make install PREFIX=~/.local                            # from a clone
```

Put `noissh` on your laptop and `noisshd` on the server. (To remove it later:
`./install.sh --uninstall`.)

To upgrade a server's daemon later, from your laptop:

```sh
noissh --upgrade-server user@server
```

It verifies the signed release, checks the new version accepts the daemon's
configuration, swaps it in, restarts the daemon (systemd or not) and rolls
back if it doesn't come up. Or opt in to automatic updates on the server with
`noisshd install-service --auto-update`. See
[Upgrading](docs/USER_GUIDE.md#upgrading).

## Getting started

**Just connect — if you can already SSH to the host:**

```sh
noissh you@server
```

noissh first tries a direct session to a server that's already running; if none
answers, it uses your existing SSH access to start one for you and then runs the
session over its own resilient, encrypted channel. **If `noisshd` isn't on the
server yet, the first connect installs it for you** over the same SSH session
(its installer travels over SSH and fetches the matching, checksum-verified
release into `~/.local/bin`).

Use `--ssh` to force the SSH path, `--direct` to require a direct connection (no
SSH fallback), and `--no-install` to skip the automatic install.

**Running your own always-on server:**

```sh
# on the server
noisshd --listen 0.0.0.0:51820

# on your machine — connects directly (first connect remembers the server's key)
noissh you@server
```

Authorize a client by adding its public key (printed on first run, stored at
`~/.config/noissh/id.pub`) to `~/.config/noissh/authorized_keys` on the server.

> **Tip:** noissh talks over **UDP**, on port **51820** by default. If SSH works
> but noissh times out, the usual culprit is a firewall blocking that port: open
> UDP 51820 (or pick another with `--server-port N` and open that one).

**Port forwarding** works like SSH's `-L`/`-R` and rides the same session:

```sh
# Local: localhost:8080 (your machine) -> 10.0.0.5:80 (reachable from the server)
noissh --ssh -L 8080:10.0.0.5:80 user@server

# Remote: server:9000 -> localhost:3000 (on your machine)
noissh --ssh -R 9000:localhost:3000 user@server

# Dynamic: a local SOCKS proxy on :1080 whose connections tunnel via the server
noissh --ssh -D 1080 user@server
```

Options go before the host; adding `-L`/`-R`/`-D` makes the session forward-only
(no shell), like `ssh -N`.

**Copying files** rides the same session — no separate transfer tool:

```sh
# Upload local -> remote
noissh --ssh --put ./report.pdf:/home/user/report.pdf user@server

# Download remote -> local
noissh --ssh --get /var/log/app.log:./app.log user@server
```

**Running a single command** non-interactively, with byte-exact output:

```sh
noissh --ssh user@server uname -a
```

Anything after the host is the remote command (ssh-style); options like `-L` go
*before* the host. It streams the command's stdout and stderr separately and
exits with its exit code, so it's safe to use in scripts and pipelines.

**Agent forwarding** (`-A`) lets remote `git`/`ssh` use your local keys:

```sh
noissh --ssh -A user@server
```

Full walkthrough, configuration, and troubleshooting:
**[User Guide »](docs/USER_GUIDE.md)**

## How it works (the short version)

The server keeps the real terminal; your client shows a live picture of it and
predicts your typing locally so it feels instant. The connection is QUIC,
secured by the Noise protocol instead of TLS: it follows you when your network
address changes, and port forwards, file transfers and the shell each get their
own stream, so a big transfer never delays your typing. Packet loss never
stalls the screen, because only the *latest* screen matters; after a long
outage the client reconnects and gets the same shell back.

Want the details? See the **[Architecture](docs/ARCHITECTURE.md)** and
**[Protocol](docs/PROTOCOL.md)** docs.

## Project status

Working and tested end-to-end: the resilient interactive shell, predictive
typing, roaming, local/remote/dynamic port forwarding (`-L`/`-R`/`-D`), remote
command execution (`noissh user@server <cmd>`), file transfer (`--put`/`--get`), and SSH agent
forwarding (`-A`) — each a QUIC stream of the same connection. This
is young software and hasn't had an independent security audit yet — see the
**[Security model](docs/SECURITY.md)** before relying on it for anything
sensitive.

## Documentation

| Guide | What's inside |
|---|---|
| [User Guide](docs/USER_GUIDE.md) | Install, connect, configure, troubleshoot |
| [Architecture](docs/ARCHITECTURE.md) | How the pieces fit together (with diagrams) |
| [Protocol](docs/PROTOCOL.md) | The wire format and handshake, in detail |
| [Security](docs/SECURITY.md) | Trust model and threat model |
| [QUIC transport design](docs/design/quic-transport.md) | Design of the transport (QUIC + Noise), with benchmarks |
| [Benchmark](bench/README.md) | `noissh-bench`: noissh vs OpenSSH over a simulated network path |
| [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) | Hacking on noissh · history |

## License

MIT — see [LICENSE](LICENSE).
