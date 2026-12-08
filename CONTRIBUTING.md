# Contributing to noissh

Thanks for your interest! noissh is a Rust workspace; contributions of bug fixes,
tests, and features are welcome.

## Minimum supported Rust version (MSRV)

noissh uses **edition 2024**, which requires **Rust 1.85 or newer** — that is the
project's MSRV. CI builds and tests on the current stable toolchain (1.96 at the
time of writing) on both Linux and macOS. There is intentionally no separate
"pinned MSRV" CI job: 1.85 is the floor implied by the edition, and we do not
guarantee it stays green against future dependency bumps. If you need a hard MSRV
guarantee, build with `rustup toolchain install 1.85` locally.

## Development setup

```sh
rustup toolchain install stable      # edition 2024 needs Rust >= 1.85; tested on 1.96+
git clone https://github.com/gedigi/noissh
cd noissh
cargo build
cargo test --workspace
```

## Before you open a PR

All of these must pass — CI and reviewers expect a clean tree:

```sh
cargo fmt --all                                   # formatting
cargo clippy --workspace --all-targets -- -D warnings   # zero warnings
cargo test --workspace                            # all tests green
```

### Benchmarks

Changes to the transport should come with numbers from `noissh-bench` (see
`bench/README.md`), before and after, on the same machine:

```sh
cargo build --release --workspace --bins
./target/release/noissh-bench --rtt 40 --size 20
```

The CI *Benchmark* workflow also compares with OpenSSH under kernel-emulated
loss (`bench/netem.sh`). It runs only on demand (Actions → Benchmark → Run
workflow, on your branch); the table is in the job summary.

### Documentation

Every PR keeps the documentation accurate. Check each of these against the code
as it will be after your change, and fix anything wrong or missing in the same
PR, including inaccuracies that were already there:

- [ ] `README.md`
- [ ] `docs/USER_GUIDE.md`, including the command reference and troubleshooting
- [ ] `docs/ARCHITECTURE.md`, `docs/PROTOCOL.md`, `docs/SECURITY.md`
- [ ] `docs/design/*.md`
- [ ] `docs/man/*.1` (shipped in the release packages; check with `man -l`)
- [ ] `--help` text in `src/bin/*.rs`
- [ ] `contrib/`
- [ ] `CHANGELOG.md`: user-visible changes under `## [Unreleased]`

Check claims against the code (constants, defaults, flags, paths), not against
other documents, and list the documentation changes in the PR description.

### Supply-chain checks

CI also runs supply-chain hardening jobs (see `.github/workflows/ci.yml`). To
reproduce them locally:

```sh
cargo install cargo-deny cargo-audit --locked   # one-time
cargo deny check                                 # advisories, licenses, bans, sources
cargo audit                                      # RustSec vulnerability scan
```

License policy and accepted advisories live in [`deny.toml`](deny.toml). If you
add a dependency under a new license, add that SPDX id to the `licenses.allow`
list there (and explain why in the same commit).

## Project conventions

- **TDD.** Write a failing test first, then the minimal code to pass it. Every
  new function/behavior should have a test. See `docs/ARCHITECTURE.md` for the
  testing strategy.
- **Lean dependencies.** Enable only the crate features you actually use
  (`default-features = false` plus an explicit feature list where practical).
- **Focused crates.** Keep each crate's responsibility narrow; respect the
  dependency direction (no cycles). Lower crates must not depend on higher ones.
- **I/O-free cores.** Protocol logic belongs in the socket-free cores
  (`proto`, `ServerCore`/`ClientCore`) so it stays deterministically testable;
  add sockets/PTYs only in the runtime/driver layer.
- **Match the surrounding style.** Comment density, naming, and idioms should
  look like the code already there.

## Release signing

Releases are signed with minisign 2's post-quantum SLH-DSA-SHA2-128s
signatures (`.minisig2`). Setting it up (once, by the maintainer), with
minisign 2.0 or later:

```sh
minisign -G -W -p noissh-release.pub -s noissh-release.key   # -W: no password
```

The public key starts with `U0` (SLH-DSA). Not `-E`: noissh verifies only
SLH-DSA signatures, and a test rejects any other pinned key.

1. Put the contents of `noissh-release.key` in the repository secret
   `MINISIGN_SECRET_KEY` (Settings → Secrets and variables → Actions), then
   keep the file offline or delete it.
2. Pin the public key: set `RELEASE_SIGNING_KEY` in `src/release.rs` to the
   second line of `noissh-release.pub` (the base64 key, `U0…`), in a PR.

The release workflow builds minisign 2.0.0 from its pinned release commit to
sign. It refuses to publish if the secret is missing, if the source pins no
key, or if the signature doesn't verify with the pinned key, in minisign and
in noissh's own verifier (`cargo run --example verify-release -- ARCHIVE
SIGNATURE`).
Rotating the key means pinning the new one in a release first: binaries only
trust the key they were built with.

Tests never use the real key or the network: `tests/support/sign.rs` signs
with a throwaway key, and releases are served from a `file://` mirror.

## Repository layout

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the crate map and design
rationale, and [`docs/PROTOCOL.md`](docs/PROTOCOL.md) for the wire format.

## Safety

The project is `#![forbid(unsafe_code)]` in every crate and binary. Do not add
`unsafe`; reach for a vetted safe-API crate (as we do with `pty-process`,
`daemonize`, `nix`, `terminal_size`) instead.

## Platform notes

- The PTY/login path (`LocalLogin`, via `pty-process`) works on Linux and macOS
  with no root and is exercised by the test suite.
- Multi-user deployments use the SSH-bootstrap model (server runs as the
  authenticated user); an optional root daemon can drop `uid`/`gid` before exec.

## Commit messages

Use clear, imperative summaries (e.g. `fix: drop replayed datagrams in window`).
Group related changes; keep unrelated changes in separate commits.

## Security issues

Please report suspected vulnerabilities privately (see
[`docs/SECURITY.md`](docs/SECURITY.md)) rather than in a public issue.
