#!/bin/sh
# airlock installer for macOS and Linux.
#
#   curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/Jitheswar/airlock/main/install.sh | sh
#
# Downloads the prebuilt binary for your platform from the latest GitHub
# release. If no prebuilt binary matches, it builds from source with cargo.
# Overrides: AIRLOCK_VERSION=v1.2.3  AIRLOCK_INSTALL_DIR=/usr/local/bin
set -eu

REPO="Jitheswar/airlock"
VERSION="${AIRLOCK_VERSION:-latest}"
INSTALL_DIR="${AIRLOCK_INSTALL_DIR:-$HOME/.local/bin}"

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 \
  || die "need curl or wget to download airlock"

download() { # download <url> <dest>
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -o "$2" "$1"
  else
    wget -q -O "$2" "$1"
  fi
}

# --- platform -------------------------------------------------------------
OS_RAW=$(uname -s)
ARCH_RAW=$(uname -m)
case "$OS_RAW" in
  Linux)  OS="linux" ;;
  Darwin) OS="macos" ;;
  *) die "unsupported OS '$OS_RAW' — on Windows use the PowerShell installer (install.ps1)" ;;
esac
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="x86_64" ;;
  aarch64|arm64) ARCH="aarch64" ;;
  *) die "unsupported architecture '$ARCH_RAW'" ;;
esac
ASSET="airlock-$OS-$ARCH.tar.gz"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

# --- resolve version ------------------------------------------------------
if [ "$VERSION" = "latest" ]; then
  API="https://api.github.com/repos/$REPO/releases/latest"
  if download "$API" "$TMP/release.json" 2>/dev/null; then
    VERSION=$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMP/release.json" | head -n 1)
  fi
  [ -n "$VERSION" ] || VERSION="main"
  say "latest release: $VERSION"
else
  say "installing airlock $VERSION"
fi

# --- prebuilt binary --------------------------------------------------------
STAGED="$TMP/airlock"
OK=""
if [ "$VERSION" != "main" ]; then
  URL="https://github.com/$REPO/releases/download/$VERSION/$ASSET"
  if download "$URL" "$TMP/$ASSET" 2>/dev/null; then
    tar -xzf "$TMP/$ASSET" -C "$TMP" 2>/dev/null || true
    if [ -x "$TMP/airlock" ]; then STAGED="$TMP/airlock"; OK="yes"; fi
  fi
fi

# --- fall back to building from source --------------------------------------
if [ -z "$OK" ]; then
  say "no prebuilt binary for $OS/$ARCH — building from source (needs cargo)…"
  if ! command -v cargo >/dev/null 2>&1; then
    say "cargo not found — installing Rust via rustup…"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --quiet
    PATH="$HOME/.cargo/bin:$PATH"
    export PATH
  fi
  command -v cargo >/dev/null 2>&1 || die "cargo still not available — install Rust from https://rustup.rs and re-run"
  SRC="$TMP/src"
  mkdir -p "$SRC"
  case "$VERSION" in
    v*) ARCHIVE="https://github.com/$REPO/archive/refs/tags/$VERSION.tar.gz" ;;
    *)  ARCHIVE="https://github.com/$REPO/archive/refs/heads/$VERSION.tar.gz" ;;
  esac
  download "$ARCHIVE" "$TMP/src.tar.gz"
  tar -xzf "$TMP/src.tar.gz" -C "$SRC" --strip-components=1
  (cd "$SRC" && cargo build --release --locked 2>/dev/null || cargo build --release)
  STAGED="$SRC/target/release/airlock"
fi

# --- install ------------------------------------------------------------------
mkdir -p "$INSTALL_DIR"
if command -v install >/dev/null 2>&1; then
  install -m 0755 "$STAGED" "$INSTALL_DIR/airlock"
else
  cp "$STAGED" "$INSTALL_DIR/airlock"
  chmod 0755 "$INSTALL_DIR/airlock"
fi

case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) say ""
     say "note: $INSTALL_DIR is not on your PATH yet. Add:"
     say "  export PATH=\"$INSTALL_DIR:\$PATH\"   # add to ~/.bashrc or ~/.zshrc" ;;
esac

say ""
say "✓ installed $("$INSTALL_DIR/airlock" --version)"
say ""
say "next steps:"
say "  airlock login anthropic    # save your API key (or set ANTHROPIC_API_KEY)"
say "  cd your-project && airlock # start an interactive session"
say ""
say "update anytime with:  airlock update"
