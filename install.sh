#!/bin/sh
# airlock installer for macOS and Linux.
#
#   curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/Jitheswar/airlock/main/install.sh | sh
#
# Downloads the prebuilt binary for your platform from the latest GitHub
# release into a managed install (~/.local/share/airlock/install/releases/<v>/),
# verifies its checksum and `--version`, then points ~/.local/bin/airlock at
# it through a tiny launcher — so `airlock update` can flip versions safely.
# If no prebuilt binary matches, it builds from source with cargo.
#
# Overrides: AIRLOCK_VERSION=v1.2.3   AIRLOCK_INSTALL_DIR=/usr/local/bin
# Uninstall: re-run with AIRLOCK_UNINSTALL=1 (removes the managed install).
set -eu

REPO="Jitheswar/airlock"
CMD="airlock"
VERSION="${AIRLOCK_VERSION:-latest}"
BIN_DIR="${AIRLOCK_INSTALL_DIR:-$HOME/.local/bin}"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
AGENT_DIR="$DATA_HOME/airlock"
INSTALL_ROOT="$AGENT_DIR/install"
LAUNCHER="$AGENT_DIR/bin/$CMD"
ESC=$(printf '\033')
CR=$(printf '\r')
ETX=$(printf '\003')

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Managed-install layout detection (mirrors the launcher this script writes)
# ---------------------------------------------------------------------------
resolve_path() {
  p="$1"
  while [ -L "$p" ]; do
    link=$(readlink "$p") || return 1
    case "$link" in
      /*) p="$link" ;;
      *) p="${p%/*}/$link" ;;
    esac
  done
  printf '%s' "$p"
}

is_managed_path() {
  resolved=$(resolve_path "$1" 2>/dev/null) || return 1
  [ "$resolved" = "$LAUNCHER" ] && return 0
  case "$resolved" in
    "$INSTALL_ROOT"/releases/*/airlock) return 0 ;;
  esac
  return 1
}

path_on_path() {
  case ":$PATH:" in *":$1:"*) return 0 ;; esac
  return 1
}

# ---------------------------------------------------------------------------
# Header + preflight
# ---------------------------------------------------------------------------
print_header() {
  bold=""; dim=""; reset=""
  if [ -t 1 ] && [ "${TERM:-}" != "dumb" ] && [ -z "${NO_COLOR:-}" ]; then
    bold="$ESC[1m"; dim="$ESC[2m"; reset="$ESC[0m"
  fi
  printf '\n'
  printf '  %s██████%s\n' "$bold" "$reset"
  printf '  %s██    ██%s\n' "$bold" "$reset"
  printf '  %s████████%s\n' "$bold" "$reset"
  printf '  %s██ ██ ██%s\n' "$bold" "$reset"
  printf '  %s██    ██%s\n' "$bold" "$reset"
  printf '\n  %sairlock installer%s\n' "$bold" "$reset"
  printf '  %sone exec tool, zero ambient authority%s\n\n' "$dim" "$reset"
}

run_preflight_checks() {
  status=0
  OS_RAW=$(uname -s)
  ARCH_RAW=$(uname -m)
  case "$OS_RAW" in
    Linux)  OS="linux" ;;
    Darwin) OS="macos" ;;
    *) printf '✗ unsupported OS: %s (on Windows use install.ps1)\n' "$OS_RAW"; status=1; OS="" ;;
  esac
  case "$ARCH_RAW" in
    x86_64|amd64)  ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
    *) printf '✗ unsupported architecture: %s\n' "$ARCH_RAW"; status=1; ARCH="" ;;
  esac
  [ -n "$OS" ] && [ -n "$ARCH" ] && printf '✓ platform: %s/%s\n' "$OS" "$ARCH"
  if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    printf '✗ curl or wget is required to download airlock\n'; status=1
  else
    printf '✓ download tool found\n'
  fi
  if ! command -v tar >/dev/null 2>&1; then
    printf '✗ tar is required to unpack airlock\n'; status=1
  else
    printf '✓ tar found\n'
  fi
  printf '\n'
  return "$status"
}

download_raw() { # download_raw <url> <dest>
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -o "$2" "$1"
  else
    wget -q -O "$2" "$1"
  fi
}

# ---------------------------------------------------------------------------
# Spinner (download / build progress, like Pi's installer)
# ---------------------------------------------------------------------------
SPIN_PID=""
finish_spinner() {
  if [ -n "$SPIN_PID" ]; then
    kill "$SPIN_PID" 2>/dev/null || true
    wait "$SPIN_PID" 2>/dev/null || true
    SPIN_PID=""
  fi
  printf '%s\033[K\033[?25h' "$CR"
}
spinner_loop() {
  label="$1"
  frames="⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
  i=0
  printf '\033[?25l'
  while :; do
    frame=$(printf '%s' "$frames" | cut -c $((i % 10 + 1)) 2>/dev/null || printf '*')
    printf '\r\033[K  %s %s…' "$frame" "$label"
    i=$((i + 1))
    sleep 0.09 2>/dev/null || sleep 1
  done
}
# run_with_spinner <label> <logfile> <command...>  (command run in background)
run_with_spinner() {
  label="$1"; log="$2"; shift 2
  if [ -t 1 ] && [ "${TERM:-}" != "dumb" ]; then
    "$@" >"$log" 2>&1 &
    pid=$!
    spinner_loop "$label" &
    SPIN_PID=$!
    trap 'kill "$pid" 2>/dev/null || true; finish_spinner; exit 130' INT TERM
    if wait "$pid"; then status=0; else status=$?; fi
    finish_spinner
    trap - INT TERM
    return "$status"
  else
    printf '%s…\n' "$label"
    "$@" >"$log" 2>&1
  fi
}

# animate_step <label> <logfile> <command...>
# Like run_with_spinner, plus a minimum on-screen time so quick steps
# (uninstall removals) still visibly animate, and a ✓ line on success.
# Install steps animate for as long as the download/build really takes.
animate_step() {
  label="$1"; log="$2"; shift 2
  if [ -t 1 ] && [ "${TERM:-}" != "dumb" ]; then
    "$@" >"$log" 2>&1 &
    pid=$!
    spinner_loop "$label" &
    SPIN_PID=$!
    trap 'kill "$pid" 2>/dev/null || true; finish_spinner; exit 130' INT TERM
    if wait "$pid"; then status=0; else status=$?; fi
    # removals can finish in milliseconds; give the spinner a beat so the
    # step reads as progress rather than a flash
    sleep 0.3 2>/dev/null || sleep 1
    finish_spinner
    trap - INT TERM
    if [ "$status" -ne 0 ]; then cat "$log" >&2; return "$status"; fi
    printf '  ✓ %s\n' "$label"
    return 0
  fi
  printf '%s…\n' "$label"
  if "$@" >"$log" 2>&1; then
    printf '  ✓ %s\n' "$label"
  else
    cat "$log" >&2
    return 1
  fi
}

do_download() { download_raw "$1" "$2"; }

# ---------------------------------------------------------------------------
# Interactive install / reinstall / uninstall / nothing menu (tty only)
# ---------------------------------------------------------------------------
read_tty_key() {
  old_state=$(stty -g < /dev/tty 2>/dev/null || true)
  trap 'stty "$old_state" < /dev/tty 2>/dev/null || true; trap - INT TERM; exit 130' INT TERM
  stty -icanon -echo min 1 time 0 < /dev/tty 2>/dev/null || true
  key=$(dd bs=1 count=1 2>/dev/null < /dev/tty || true)
  stty "$old_state" < /dev/tty 2>/dev/null || true
  trap - INT TERM
  printf '%s' "$key"
}

default_action() {
  if [ "$1" = "managed" ]; then printf 'reinstall'
  elif [ "$1" = "other" ]; then printf 'none'
  else printf 'install'; fi
}

choose_action() {
  kind="$1" # fresh | managed | other
  ACTION=$(default_action "$kind")
  if [ "${AIRLOCK_UNINSTALL:-0}" = "1" ]; then ACTION="uninstall"; return 0; fi
  if ! ( : <>/dev/tty ) 2>/dev/null; then
    if [ "$kind" = "other" ]; then
      printf 'another airlock is on PATH at %s and this installer did not install it.\n' "$EXISTING" >&2
      printf 'No terminal detected, so nothing was installed alongside it.\n' >&2
      printf 'Remove it (or its directory from PATH), then run this installer again.\n' >&2
      exit 1
    fi
    printf 'No terminal detected; continuing without confirmation.\n'
    return 0
  fi
  exec 3<>/dev/tty
  trap 'exec 3>&-; trap - INT TERM; exit 130' INT TERM
  if [ "$kind" = "managed" ] || [ "$kind" = "other" ]; then
    printf 'airlock is already installed at:\n\n  %s\n\n' "$EXISTING" >&3
  fi
  if [ "$kind" = "other" ]; then
    printf 'airlock can be installed alongside it and leaves it in place. Whichever\n'
    printf 'comes first on PATH then runs as airlock.\n\n' >&3
  fi
  printf 'Choose an action (single keypress — no Enter needed):\n\n' >&3
  if [ "$kind" = "managed" ]; then
    printf '  y  Reinstall / update airlock (default)\n' >&3
    printf '  u  Uninstall airlock\n' >&3
  elif [ "$kind" = "other" ]; then
    printf '  y  Install airlock alongside it\n' >&3
  else
    printf '  y  Install airlock (default)\n' >&3
  fi
  printf '  n  Do nothing%s\n\n' "$([ "$kind" = "other" ] && printf ' (default)')" >&3
  CHOSEN=""
  while :; do
    key=$(read_tty_key)
    case "$key" in
      ""|"$CR"|y|Y)
        if [ "$kind" = "other" ] && ([ -z "$key" ] || [ "$key" = "$CR" ]); then ACTION="none"; fi
        CHOSEN="$key"; break ;;
      u|U)
        if [ "$kind" = "managed" ]; then ACTION="uninstall"; CHOSEN="$key"; break; fi
        printf 'Please choose one of the listed keys.\n' >&3 ;;
      n|N|"$ETX"|"$ESC") ACTION="none"; CHOSEN="$key"; break ;;
      *) printf 'Please choose one of the listed keys.\n' >&3 ;;
    esac
  done
  # echo is off while reading keys — show the choice that was made
  case "$CHOSEN" in [yYuUnN]) printf '%s\n' "$CHOSEN" >&3 ;; esac
  exec 3>&-
  trap - INT TERM
  case "$ACTION" in
    install) say "Will install airlock." ;;
    reinstall) say "Will reinstall airlock." ;;
    uninstall) say "Will uninstall airlock." ;;
    none) say "Chose to do nothing. Exiting." ;;
  esac
}

# ---------------------------------------------------------------------------
# Managed install: launcher + versioned releases + PATH symlink
# ---------------------------------------------------------------------------
write_launcher() {
  mkdir -p "$AGENT_DIR/bin"
  tmp="$LAUNCHER.tmp.$$"
  cat >"$tmp" <<'EOF'
#!/bin/sh
case "$0" in
  */*) launcher_path="$0" ;;
  *) launcher_path=$(command -v "$0") || exit 127 ;;
esac
while [ -L "$launcher_path" ]; do
  link=$(readlink "$launcher_path") || exit 1
  case "$link" in
    /*) launcher_path="$link" ;;
    *) launcher_path=${launcher_path%/*}/$link ;;
  esac
done
agent_dir=${launcher_path%/*}/..
version_file=$agent_dir/install/current-version
if ! IFS= read -r version < "$version_file"; then
  printf 'Could not read airlock version from %s\n' "$version_file" >&2
  exit 1
fi
case "$version" in
  ""|.|..|*[!A-Za-z0-9._+-]*) printf 'Invalid airlock version file: %s\n' "$version_file" >&2; exit 1 ;;
esac
exec "$agent_dir/install/releases/$version/airlock" "$@"
EOF
  chmod 755 "$tmp"
  mv -f "$tmp" "$LAUNCHER"
}

activate_release() { # activate_release <version-tag> <staged-binary>
  version_tag="$1"; staged="$2"
  version_no_v=${version_tag#v}
  release_dir="$INSTALL_ROOT/releases/$version_tag"
  mkdir -p "$release_dir"
  cp "$staged" "$release_dir/airlock"
  chmod 755 "$release_dir/airlock"
  # smoke test before activating — a bad binary must never go live
  if ! out=$("$release_dir/airlock" --version 2>/dev/null) || ! printf '%s' "$out" | grep -q "$version_no_v"; then
    printf 'error: staged binary failed its --version smoke test (expected %s, got: %s)\n' "$version_no_v" "$out" >&2
    rm -rf "$release_dir"
    return 1
  fi
  write_launcher
  printf '%s\n' "$version_tag" >"$INSTALL_ROOT/current-version.tmp.$$"
  mv -f "$INSTALL_ROOT/current-version.tmp.$$" "$INSTALL_ROOT/current-version"
  # PATH entry: symlink BIN_DIR/airlock -> launcher (refuse to clobber foreign files)
  mkdir -p "$BIN_DIR"
  entry="$BIN_DIR/$CMD"
  if [ -e "$entry" ] && [ ! -L "$entry" ]; then
    resolved_entry=$(resolve_path "$entry" || true)
    if [ "$resolved_entry" != "$entry" ] && ! is_managed_path "$entry"; then
      printf 'error: refusing to replace the executable at %s (not installed by airlock)\n' "$entry" >&2
      printf 'move it aside or set AIRLOCK_INSTALL_DIR, then re-run.\n' >&2
      return 1
    fi
    if [ "$resolved_entry" = "$entry" ]; then
      printf 'error: refusing to replace the executable at %s (not installed by airlock)\n' "$entry" >&2
      printf 'move it aside or set AIRLOCK_INSTALL_DIR, then re-run.\n' >&2
      return 1
    fi
  fi
  link_tmp="$BIN_DIR/.airlock.tmp.$$"
  rm -f "$link_tmp"
  ln -s "$LAUNCHER" "$link_tmp"
  mv -f "$link_tmp" "$entry"
}

uninstall_managed() {
  entry="$BIN_DIR/$CMD"
  ulog="${TMPDIR:-/tmp}/airlock-uninstall.$$.log"
  say ""
  say "uninstalling airlock…"
  _uninstall_entry() { if [ -L "$entry" ]; then rm -f "$entry"; fi; }
  _uninstall_launcher() { rm -f "$LAUNCHER"; }
  _uninstall_releases() { rm -rf "$INSTALL_ROOT"; }
  animate_step "removing PATH entry ($entry)" "$ulog" _uninstall_entry \
    || { rm -f "$ulog"; die "uninstall failed while removing the PATH entry"; }
  animate_step "removing launcher" "$ulog" _uninstall_launcher \
    || { rm -f "$ulog"; die "uninstall failed while removing the launcher"; }
  animate_step "removing installed releases" "$ulog" _uninstall_releases \
    || { rm -f "$ulog"; die "uninstall failed while removing installed releases"; }
  rm -f "$ulog"
  printf '\nairlock was uninstalled successfully.\n'
  printf 'kept: your config/history in ~/.config/airlock and any workspace .airlock/ sessions.\n'
}

# ---------------------------------------------------------------------------
# PATH helpers (offer to add BIN_DIR to your shell profile, Pi-style)
# ---------------------------------------------------------------------------
shell_config_file() {
  case "$(basename "${SHELL:-sh}")" in
    fish) printf '%s/.config/fish/config.fish' "$HOME" ;;
    zsh)  printf '%s/.zshrc' "${ZDOTDIR:-$HOME}" ;;
    bash)
      if [ -f "$HOME/.bashrc" ]; then printf '%s/.bashrc' "$HOME"; else printf '%s/.profile' "$HOME"; fi ;;
    *)    printf '%s/.profile' "$HOME" ;;
  esac
}
path_update_cmd() {
  if [ "$(basename "${SHELL:-sh}")" = "fish" ]; then
    printf 'fish_add_path "%s"' "$1"
  else
    printf 'export PATH="%s:$PATH"' "$1"
  fi
}
ensure_on_path() {
  path_on_path "$BIN_DIR" && return 0
  cmd=$(path_update_cmd "$BIN_DIR")
  cfg=$(shell_config_file)
  if ( : <>/dev/tty ) 2>/dev/null; then
    if [ -f "$cfg" ] && grep -Fxq "$cmd" "$cfg"; then
      printf '%s already updates PATH in %s.\n' "$BIN_DIR" "$cfg"
      return 0
    fi
    exec 3<>/dev/tty
    printf 'Add %s to your PATH in %s now? [Y/n] ' "$BIN_DIR" "$cfg" >&3
    IFS= read -r answer <&3 || answer=""
    exec 3>&-
    case "$answer" in
      n|N|no|NO) ;;
      *)
        mkdir -p "${cfg%/*}"; touch "$cfg"
        printf '\n# airlock\n%s\n' "$cmd" >>"$cfg"
        printf 'Added %s to %s.\n' "$BIN_DIR" "$cfg"
        return 0 ;;
    esac
  fi
  printf 'Restart your shell or run:\n\n  %s\n' "$cmd"
}

prompt_start_now() {
  [ -t 1 ] || return 0
  ( : <>/dev/tty ) 2>/dev/null || return 0
  exec 3<>/dev/tty
  printf '\nStart airlock now? [Y/n] ' >&3
  IFS= read -r answer <&3 || answer="n"
  exec 3>&-
  case "$answer" in
    n|N|no|NO) return 0 ;;
  esac
  printf '\n'
  exec "$BIN_DIR/$CMD" </dev/tty
}

# ---------------------------------------------------------------------------
# Source-build fallback (cargo)
# ---------------------------------------------------------------------------
ensure_cargo() {
  command -v cargo >/dev/null 2>&1 && return 0
  if ! ( : <>/dev/tty ) 2>/dev/null; then
    die "cargo not found — install Rust from https://rustup.rs, then re-run this installer"
  fi
  exec 3<>/dev/tty
  printf 'No prebuilt binary matched (or download failed) and cargo is missing.\nInstall Rust via rustup now? [Y/n] ' >&3
  IFS= read -r answer <&3 || answer=""
  exec 3>&-
  case "$answer" in
    n|N|no|NO) die "install Rust from https://rustup.rs, then re-run this installer" ;;
  esac
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --quiet
  PATH="$HOME/.cargo/bin:$PATH"; export PATH
}

build_from_source() { # build_from_source <dest-binary>
  ensure_cargo
  src="$TMP/src"; mkdir -p "$src"
  case "$VERSION" in
    v*) archive="https://github.com/$REPO/archive/refs/tags/$VERSION.tar.gz" ;;
    *)  archive="https://github.com/$REPO/archive/refs/heads/$VERSION.tar.gz" ;;
  esac
  run_with_spinner "downloading source" "$TMP/dl.log" download_raw "$archive" "$TMP/src.tar.gz" \
    || { cat "$TMP/dl.log" >&2; return 1; }
  tar -xzf "$TMP/src.tar.gz" -C "$src" --strip-components=1
  build_one() { (cd "$src" && cargo build --release --locked 2>/dev/null || cargo build --release); }
  run_with_spinner "building airlock from source" "$TMP/build.log" build_one \
    || { tail -n 30 "$TMP/build.log" >&2; return 1; }
  cp "$src/target/release/airlock" "$1"
}

verify_checksum() { # verify_checksum <asset-file> <asset-name>
  sums="$TMP/SHA256SUMS"
  download_raw "https://github.com/$REPO/releases/download/$VERSION/SHA256SUMS" "$sums" 2>/dev/null || return 0
  grep -F "  $2" "$sums" | grep -F "$2" >"$TMP/selected.sums" || return 0
  [ -s "$TMP/selected.sums" ] || return 0
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$TMP" && sha256sum -c selected.sums >/dev/null) && printf '✓ checksum verified\n' || die "checksum mismatch for $2 — refusing to install"
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$TMP" && shasum -a 256 -c selected.sums >/dev/null) && printf '✓ checksum verified\n' || die "checksum mismatch for $2 — refusing to install"
  fi
}

# ---------------------------------------------------------------------------
main() {
  print_header
  run_preflight_checks || exit 1

  EXISTING=$(command -v "$CMD" 2>/dev/null || true)
  KIND="fresh"
  if [ -n "$EXISTING" ]; then
    if is_managed_path "$EXISTING"; then KIND="managed"; else KIND="other"; fi
  fi
  choose_action "$KIND"
  case "$ACTION" in
    none) exit 0 ;;
    uninstall) uninstall_managed; exit 0 ;;
  esac

  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT INT TERM

  # resolve version
  if [ "$VERSION" = "latest" ]; then
    VERSION="main"
    if download_raw "https://api.github.com/repos/$REPO/releases/latest" "$TMP/release.json" 2>/dev/null; then
      resolved=$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMP/release.json" | head -n 1)
      [ -n "$resolved" ] && VERSION="$resolved"
    fi
  fi
  ASSET="airlock-$OS-$ARCH.tar.gz"
  say "installing airlock $VERSION ($OS/$ARCH)…"

  STAGED="$TMP/airlock"
  got=""
  if [ "$VERSION" != "main" ] && run_with_spinner "downloading $ASSET" "$TMP/dl.log" download_raw "https://github.com/$REPO/releases/download/$VERSION/$ASSET" "$TMP/$ASSET"; then
    verify_checksum "$TMP/$ASSET" "$ASSET" || true
    tar -xzf "$TMP/$ASSET" -C "$TMP" 2>/dev/null || true
    [ -x "$STAGED" ] && got="yes"
  fi
  if [ -z "$got" ]; then
    build_from_source "$STAGED"
    case "$VERSION" in v*) ;; *) VERSION=$(sed -n 's/^version = "\([^"]*\)".*/v\1/p' "$TMP/src/Cargo.toml" | head -n 1) ;; esac
  fi

  activate_release "$VERSION" "$STAGED" || exit 1
  hash -r 2>/dev/null || true

  printf '\n✓ airlock %s installed successfully.\n' "${VERSION#v}"
  printf '\nUpdate later with: airlock update\n'
  if path_on_path "$BIN_DIR" && [ "$(command -v airlock 2>/dev/null || true)" = "$BIN_DIR/airlock" ]; then
    printf '\nRun it with: airlock\n'
  else
    printf '\nairlock is installed at %s/airlock but your shell is not using it yet.\n' "$BIN_DIR"
    ensure_on_path || true
  fi
  prompt_start_now || true
}

EXISTING=""
ACTION="install"
OS=""; ARCH=""
TMP=""
main "$@"
