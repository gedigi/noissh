# Packaging & deployment contrib

Supplementary files for deploying noissh. Nothing here is built by `cargo`; copy
what you need.

## systemd unit (`noisshd.service`)

Runs the standalone server daemon on UDP port 51820 with sensible sandboxing.

1. Build and install the binary:

   ```sh
   cargo build --release
   sudo install -m 0755 target/release/noisshd /usr/local/bin/noisshd
   ```

2. Create a dedicated unprivileged user (the daemon serves *this* user's login
   shell, so pick the account you actually want reachable — never root):

   ```sh
   sudo useradd --system --create-home --shell /bin/bash noissh
   ```

3. Install and enable the unit:

   ```sh
   sudo install -m 0644 contrib/noisshd.service /etc/systemd/system/noisshd.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now noisshd
   ```

4. Authorize client keys by adding their public key lines to
   `~noissh/.config/noissh/authorized_keys` (one `noissh-x25519 <base64>` per
   line). A client prints its line with `noissh-keygen`. The daemon picks up
   changes to this file within a couple of seconds (no restart needed), and
   removing a key ends that key's sessions. Keep the file and its directory
   writable by their owner only (`chmod go-w`): the daemon refuses them
   otherwise.

5. Open UDP 51820 in your firewall. Check status / logs:

   ```sh
   systemctl status noisshd
   journalctl -u noisshd -f
   ```

Adjust `User=`, `ExecStart=` path, and the `--listen` address/port in the unit
to taste. If you install the binary elsewhere, update `ExecStart=` accordingly.

**Upgrading.** Installing a new binary doesn't change the running daemon until
it restarts, and from 0.8 a daemon refuses a group/world-writable
`authorized_keys`, so check before restarting:

```sh
sudo -u noissh /usr/local/bin/noisshd.new --check   # problems and fixes, if any
sudo install -m 0755 noisshd.new /usr/local/bin/noisshd
sudo systemctl restart noisshd
```

The unit sets `KillMode=process`, so the restart stops only `noisshd`: a
`tmux` or `screen` started from a noissh session keeps running and can be
reattached after it. A unit installed from an older copy of this file stops
every process the sessions started; add the setting to it with
`sudo systemctl edit noisshd` (`[Service]` then `KillMode=process`), or copy the
new file, and run `sudo systemctl daemon-reload`. The restart that applies it
still ends what runs now.

`noisshd upgrade` (and `noissh --upgrade-server`) automate this, with
rollback, for a daemon run by the user who runs the upgrade, which is the
setup of a systemd **user** service (`noisshd install-service` writes one).
With this system unit, the daemon's configuration belongs to the `noissh`
user while the binary belongs to root: run as root, the upgrade sees root's
configuration, notices the daemon answers with another host key, and stops
without changing anything.

For a per-user daemon without root, `noisshd install-service [--auto-update]`
writes and starts `~/.config/systemd/user/noisshd.service` (see the user
guide, "Running noisshd under systemd" and "Upgrading").

## Homebrew (placeholder)

A formula is not published yet. Planned outline:

```ruby
# Formula/noissh.rb (TODO)
class Noissh < Formula
  desc "Resilient remote shell over QUIC and Noise"
  homepage "https://github.com/gedigi/noissh"
  # url "https://github.com/gedigi/noissh/archive/refs/tags/vX.Y.Z.tar.gz"
  # sha256 "..."
  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args
  end
end
```

TODO: tagged release tarball + sha256, a tap (`gedigi/homebrew-tap`), and a
`brew services` plist mirroring the systemd unit for macOS.

## Debian package

The release workflow builds `.deb` packages for x86_64 and aarch64 Linux with
`cargo-deb` (metadata in the root `Cargo.toml`, `[package.metadata.deb]`) and
attaches them to each GitHub release. They install the three binaries and the
man pages; they do not install this systemd unit or create a user.
