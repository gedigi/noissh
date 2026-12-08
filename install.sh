#!/bin/sh
# noissh installer — https://github.com/gedigi/noissh
#
#   curl -fsSL https://raw.githubusercontent.com/gedigi/noissh/main/install.sh | sh
#
# Installs the `noissh` (client) and `noisshd` (server) binaries. Tries a
# prebuilt release for your platform first, then falls back to building from
# source with cargo (offering to install Rust via rustup if needed).
#
# Environment / flags:
#   NOISSH_BIN_DIR=DIR   install location (default: where the running or
#                         installed noisshd is; else ~/.local/bin, or
#                         /usr/local/bin if writable)
#   NOISSH_DEFAULT_BIN_DIR=DIR  where to install when no noisshd is found
#   NOISSH_VERSION=vX     release tag to install (default: latest)
#   NOISSH_RELEASE_URL=U  where releases are (default: GitHub)
#   --yes / -y            non-interactive (assume yes to prompts)
#   --fix-permissions     let the daemon upgrade fix a group/other-writable
#                         authorized_keys (chmod go-w)
#   --build               force building from source
#   --uninstall           remove installed binaries
#
# When a noisshd daemon is running, the new noisshd replaces the binary it
# runs through `noisshd upgrade --apply`: checked against its configuration
# first, swapped atomically, restarted, rolled back if it doesn't come up.

set -eu

REPO="gedigi/noissh"
RAW_REPO="https://github.com/${REPO}"
BINS="noissh noisshd"
ASSUME_YES="${NOISSH_ASSUME_YES:-0}"
FORCE_BUILD=0
DO_UNINSTALL=0
FIX_PERMS=0

for arg in "$@"; do
  case "$arg" in
    -y|--yes) ASSUME_YES=1 ;;
    --build) FORCE_BUILD=1 ;;
    --fix-permissions) FIX_PERMS=1 ;;
    --uninstall) DO_UNINSTALL=1 ;;
    -h|--help)
      sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) printf 'unknown argument: %s\n' "$arg" >&2; exit 2 ;;
  esac
done

# ---------- pretty output ----------
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  BOLD=$(printf '\033[1m'); DIM=$(printf '\033[2m'); RED=$(printf '\033[31m')
  GRN=$(printf '\033[32m'); YEL=$(printf '\033[33m'); BLU=$(printf '\033[36m')
  RST=$(printf '\033[0m')
else
  BOLD=; DIM=; RED=; GRN=; YEL=; BLU=; RST=
fi
step() { printf '%s==>%s %s\n' "$BLU$BOLD" "$RST$BOLD" "$1$RST"; }
info() { printf '    %s\n' "$1"; }
warn() { printf '%swarning:%s %s\n' "$YEL" "$RST" "$1" >&2; }
err()  { printf '%serror:%s %s\n' "$RED" "$RST" "$1" >&2; exit 1; }
ok()   { printf '%s✓%s %s\n' "$GRN" "$RST" "$1"; }

confirm() {
  [ "$ASSUME_YES" = 1 ] && return 0
  printf '%s [Y/n] ' "$1"
  read -r reply </dev/tty 2>/dev/null || return 0
  case "$reply" in n*|N*) return 1 ;; *) return 0 ;; esac
}

# Ask, defaulting to no; without a terminal the answer is no (unlike
# confirm, --yes doesn't answer it): for changes the user must choose.
ask_no() {
  printf '%s [y/N] ' "$1"
  read -r reply </dev/tty 2>/dev/null || { echo; return 1; }
  case "$reply" in y|Y|yes|Yes|YES) return 0 ;; *) return 1 ;; esac
}

have() { command -v "$1" >/dev/null 2>&1; }

# ---------- find a running noisshd ----------
# The pid of this user's standing noisshd, if one runs: the systemd unit's
# MainPID (user, then system), else a process found in /proc (Linux).
SYSTEMCTL="${NOISSH_SYSTEMCTL:-systemctl}"
daemon_pid() {
  for scope in --user ""; do
    # shellcheck disable=SC2086
    p=$("$SYSTEMCTL" $scope show -p MainPID -p ActiveState noisshd.service 2>/dev/null \
        | awk -F= '$1=="ActiveState" && $2!="active" {bad=1} $1=="MainPID" {pid=$2}
                   END {if (!bad && pid > 0) print pid}')
    if [ -n "$p" ]; then printf '%s' "$p"; return; fi
  done
  [ -d /proc ] || return 0
  me=$(id -u)
  for d in /proc/[0-9]*; do
    exe=$(readlink "$d/exe" 2>/dev/null) || continue
    case "$exe" in */noisshd|*/noisshd" (deleted)") ;; *) continue ;; esac
    [ "$(stat -c %u "$d" 2>/dev/null)" = "$me" ] || continue
    args=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null)
    case " $args " in
      *" --one-shot "*|*" --check "*|*" upgrade "*|*" self-update "*|*" install-service "*) continue ;;
    esac
    printf '%s' "${d#/proc/}"; return
  done
}
# The directory of the binary a process runs.
pid_bindir() {
  exe=$(readlink "/proc/$1/exe" 2>/dev/null) || return 1
  exe=${exe% (deleted)}
  dirname "$exe"
}
DAEMON_PID=$(daemon_pid || true)

# ---------- choose an install directory ----------
# Upgrade where noisshd already is (the running daemon's binary first), so a
# new version doesn't land where nothing runs it.
choose_bindir() {
  if [ -n "${NOISSH_BIN_DIR:-}" ]; then printf '%s' "$NOISSH_BIN_DIR"; return; fi
  if [ -n "$DAEMON_PID" ] && d=$(pid_bindir "$DAEMON_PID") && [ -w "$d" ]; then
    printf '%s' "$d"; return
  fi
  if p=$(command -v noisshd 2>/dev/null) && [ -w "$(dirname "$p")" ]; then
    dirname "$p"; return
  fi
  if [ -n "${NOISSH_DEFAULT_BIN_DIR:-}" ]; then printf '%s' "$NOISSH_DEFAULT_BIN_DIR"; return; fi
  if [ -w /usr/local/bin ] 2>/dev/null; then printf '/usr/local/bin'; return; fi
  printf '%s/.local/bin' "$HOME"
}
BIN_DIR=$(choose_bindir)

# ---------- uninstall ----------
if [ "$DO_UNINSTALL" = 1 ]; then
  step "Uninstalling noissh from ${BIN_DIR}"
  for b in $BINS; do
    if [ -e "${BIN_DIR}/${b}" ]; then rm -f "${BIN_DIR}/${b}" && ok "removed ${BIN_DIR}/${b}"; fi
  done
  info "Config in ~/.config/noissh was left untouched."
  exit 0
fi

# ---------- detect platform ----------
detect_target() {
  os=$(uname -s); arch=$(uname -m)
  case "$os" in
    Linux)  os_t=unknown-linux-gnu ;;
    Darwin) os_t=apple-darwin ;;
    *) printf ''; return ;;
  esac
  case "$arch" in
    x86_64|amd64) arch_t=x86_64 ;;
    aarch64|arm64) arch_t=aarch64 ;;
    *) printf ''; return ;;
  esac
  printf '%s-%s' "$arch_t" "$os_t"
}
TARGET=$(detect_target)

printf '%s\n' "${BOLD}noissh installer${RST}"
info "${DIM}resilient remote shell over the Noise protocol${RST}"
echo

# ---------- try a prebuilt release ----------
install_prebuilt() {
  [ -n "$TARGET" ] || return 1
  have curl || have wget || return 1
  ver="${NOISSH_VERSION:-latest}"
  rel="${NOISSH_RELEASE_URL:-${RAW_REPO}/releases}"
  if [ "$ver" = latest ]; then
    base="${rel}/latest/download"
  else
    base="${rel}/download/${ver}"
  fi
  asset="noissh-${TARGET}.tar.gz"
  url="${base}/${asset}"
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp" "$tmproot"' EXIT
  step "Looking for a prebuilt release (${TARGET})"
  fetch() { # fetch URL -> FILE ; returns nonzero on failure
    if have curl; then curl -fsSL --proto '=https,file' "$1" -o "$2" 2>/dev/null
    else wget -qO "$2" "$1" 2>/dev/null; fi
  }
  fetch "$url" "$tmp/$asset" || return 1

  # Verify the published SHA-256 checksum before trusting the archive.
  if fetch "$url.sha256" "$tmp/$asset.sha256"; then
    expected=$(awk '{print $1}' "$tmp/$asset.sha256" 2>/dev/null)
    actual=""
    if have sha256sum; then actual=$(sha256sum "$tmp/$asset" | awk '{print $1}')
    elif have shasum; then actual=$(shasum -a 256 "$tmp/$asset" | awk '{print $1}'); fi
    if [ -z "$actual" ]; then
      warn "no sha256 tool available to verify the download; falling back to a source build."
      return 1
    fi
    if [ "$actual" != "$expected" ]; then
      err "checksum mismatch for ${asset}! expected ${expected}, got ${actual}. Aborting."
    fi
    ok "Checksum verified (sha256)"
  else
    warn "No checksum published for ${asset}; falling back to a source build."
    return 1
  fi

  tar -xzf "$tmp/$asset" -C "$tmp" 2>/dev/null || return 1
  mkdir -p "$STAGE"
  for b in $BINS; do
    f=$(find "$tmp" -type f -name "$b" | head -1)
    [ -n "$f" ] || return 1
    install -m 0755 "$f" "$STAGE/$b"
  done
  return 0
}

# ---------- put the staged binaries in place ----------
# A running daemon is upgraded through the new noisshd's own `upgrade
# --apply`: preflight against its configuration, atomic swap (the old binary
# kept as noisshd.prev), restart, same-host-key check, rollback.
put_in_place() {
  mkdir -p "$BIN_DIR"
  install -m 0755 "$STAGE/noissh" "${BIN_DIR}/noissh"
  if [ -z "$DAEMON_PID" ] || [ "$(pid_bindir "$DAEMON_PID" 2>/dev/null)" != "$BIN_DIR" ]; then
    install -m 0755 "$STAGE/noisshd" "${BIN_DIR}/noisshd"
    ok "Installed noissh and noisshd to ${BIN_DIR}"
    return 0
  fi
  old=$("${BIN_DIR}/noisshd" -V 2>/dev/null | awk '{print $2}')
  new=$("$STAGE/noisshd" -V 2>/dev/null | awk '{print $2}')
  ok "Installed noissh to ${BIN_DIR}"
  step "A noisshd daemon is running from ${BIN_DIR} (pid ${DAEMON_PID}, ${old:-unknown version})"
  if [ "$old" = "$new" ]; then
    install -m 0755 "$STAGE/noisshd" "${BIN_DIR}/noisshd"
    ok "It already runs ${new}; nothing to restart"
    return 0
  fi
  if ! confirm "Upgrade it to ${new} now (check its configuration, swap, restart, roll back on failure)?"; then
    warn "The daemon still runs ${old}."
    install -m 0755 "$STAGE/noisshd" "${BIN_DIR}/noisshd.new"
    info "The new binary is at ${BIN_DIR}/noisshd.new; install it with:"
    info "  ${BOLD}${BIN_DIR}/noisshd.new upgrade --apply${RST}"
    return 0
  fi
  fixopt=""
  [ "$FIX_PERMS" = 1 ] && fixopt="--fix-permissions"
  while :; do
    rc=0
    # shellcheck disable=SC2086
    "$STAGE/noisshd" upgrade --apply --pid "$DAEMON_PID" $fixopt </dev/null || rc=$?
    case "$rc" in
      0) return 0 ;;
      3)
        if [ -z "$fixopt" ] && ask_no "Fix the permissions above (chmod go-w) and retry?"; then
          fixopt="--fix-permissions"; continue
        fi
        install -m 0755 "$STAGE/noisshd" "${BIN_DIR}/noisshd.new"
        err "the daemon was not upgraded and still runs ${old} (see above). Fix the permissions, then run: ${BIN_DIR}/noisshd.new upgrade --apply (or rerun this installer with --fix-permissions)" ;;
      4) err "the new noisshd did not come up; the previous version was restored and is running" ;;
      *) err "the daemon upgrade failed (see above)" ;;
    esac
  done
}

# ---------- build from source ----------
ensure_rust() {
  have cargo && return 0
  warn "Rust (cargo) was not found."
  if confirm "Install the Rust toolchain via rustup now?"; then
    if have curl; then
      curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal
    elif have wget; then
      wget -qO- https://sh.rustup.rs | sh -s -- -y --profile minimal
    else
      err "Need curl or wget to install Rust."
    fi
    # shellcheck disable=SC1090
    . "$HOME/.cargo/env" 2>/dev/null || true
  fi
  have cargo || err "cargo is still unavailable; install Rust and re-run."
}

install_from_source() {
  step "Building from source with cargo"
  ensure_rust
  ver="${NOISSH_VERSION:-}"
  if [ -n "$ver" ]; then tagopt="--tag $ver"; else tagopt=""; fi
  info "This compiles noissh and noisshd (a minute or two)…"
  # shellcheck disable=SC2086
  CARGO_INSTALL_ROOT="$tmproot" cargo install --git "${RAW_REPO}" $tagopt --bins --quiet
  mkdir -p "$STAGE"
  for b in $BINS; do
    install -m 0755 "$tmproot/bin/$b" "$STAGE/$b"
  done
  ok "Built noissh and noisshd"
}

tmproot=$(mktemp -d)
STAGE="$tmproot/stage"
trap 'rm -rf "$tmproot"' EXIT

if [ "$FORCE_BUILD" = 1 ]; then
  install_from_source
elif ! install_prebuilt; then
  info "No prebuilt release available; falling back to a source build."
  install_from_source
fi
put_in_place

# ---------- PATH hint + next steps ----------
echo
case ":$PATH:" in
  *":$BIN_DIR:"*) : ;;
  *)
    warn "${BIN_DIR} is not on your PATH."
    shellrc="$HOME/.profile"
    case "${SHELL:-}" in *zsh) shellrc="$HOME/.zshrc" ;; *bash) shellrc="$HOME/.bashrc" ;; esac
    info "Add it with:"
    info "  ${BOLD}echo 'export PATH=\"${BIN_DIR}:\$PATH\"' >> ${shellrc}${RST}"
    ;;
esac

echo
ok "noissh installed."
printf '\n%sGet started%s\n' "$BOLD" "$RST"
info "Connect to a host you can already SSH into (recommended):"
info "  ${BOLD}noissh --ssh user@host${RST}"
info "  ${DIM}(requires noisshd installed on the remote host)${RST}"
echo
info "Or run a standalone server, then connect directly:"
info "  ${BOLD}noisshd --listen 0.0.0.0:51820${RST}    ${DIM}# on the server${RST}"
info "  ${BOLD}noissh user@host${RST}                   ${DIM}# from your machine${RST}"
echo
info "Your client key is generated on first run at ~/.config/noissh/id"
info "Docs: ${RAW_REPO}#documentation"
