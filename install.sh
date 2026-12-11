#!/bin/sh
# Install, update, or remove the managed Airlock release on macOS and Linux.
set -eu

repo=https://github.com/Jitheswar/airlock
version=${AIRLOCK_VERSION:-latest}
bin_dir=${AIRLOCK_INSTALL_DIR:-"$HOME/.local/bin"}
data_dir=${XDG_DATA_HOME:-"$HOME/.local/share"}
case "$bin_dir" in /*) ;; *) bin_dir=$PWD/$bin_dir ;; esac
case "$data_dir" in /*) ;; *) data_dir=$PWD/$data_dir ;; esac
base=$data_dir/airlock
install=$base/install
launcher=$base/bin/airlock
entry=$bin_dir/airlock

die() {
  printf 'airlock: %s\n' "$*" >&2
  exit 1
}

if [ "${1:-}" = "--help" ]; then
  printf '%s\n' "Install the latest Airlock release." \
    "AIRLOCK_VERSION=vX.Y.Z pins a release. AIRLOCK_VERSION=main builds from source." \
    "AIRLOCK_INSTALL_DIR sets the executable directory. AIRLOCK_UNINSTALL=1 removes the managed install."
  exit 0
fi

managed_entry() {
  [ -L "$entry" ] || return 1
  destination=$(readlink "$entry") || return 1
  case "$destination" in "$launcher"|"$install"/releases/*/airlock) return 0 ;; *) return 1 ;; esac
}

if [ "${AIRLOCK_UNINSTALL:-0}" = "1" ]; then
  if managed_entry; then rm -f "$entry"; fi
  rm -f "$launcher"
  rm -rf "$install"
  printf 'Managed Airlock install removed.\n'
  exit 0
fi

if [ -e "$entry" ] || [ -L "$entry" ]; then
  managed_entry || die "another executable uses $entry. Choose AIRLOCK_INSTALL_DIR or move that executable."
fi

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=macos ;;
  *) die "unsupported operating system. On Windows use install.ps1." ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=x86_64 ;;
  aarch64|arm64) arch=aarch64 ;;
  *) die "unsupported architecture ($(uname -m))" ;;
esac

download() {
  if command -v curl >/dev/null 2>&1; then
    curl --proto '=https' --tlsv1.2 -fsSL -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget --https-only -q -O "$2" "$1"
  else
    die "curl or wget is required"
  fi
}

valid_version() {
  case "$1" in
    v[0-9]*) ;;
    *) return 1 ;;
  esac
  case "$1" in *[!A-Za-z0-9.+-]*) return 1 ;; esac
}

temporary=$(mktemp -d)
trap 'rm -rf "$temporary"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
staged=$temporary/airlock

if [ "$version" = "latest" ]; then
  download https://api.github.com/repos/Jitheswar/airlock/releases/latest "$temporary/release.json"
  version=$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$temporary/release.json" | head -n 1)
fi

if [ "$version" = "main" ]; then
  command -v cargo >/dev/null 2>&1 || die "Rust and Cargo are required to build from source"
  printf 'Building Airlock from source.\n'
  download "$repo/archive/refs/heads/main.tar.gz" "$temporary/source.tar.gz"
  mkdir "$temporary/source"
  tar -xzf "$temporary/source.tar.gz" -C "$temporary/source" --strip-components=1
  (cd "$temporary/source" && cargo build --release --locked)
  cp "$temporary/source/target/release/airlock" "$staged"
  version=v$("$staged" --version | awk '$1 == "airlock" && NF == 2 { print $2 }')
else
  valid_version "$version" || die "invalid release version '$version'"
  asset=airlock-$os-$arch.tar.gz
  release=$repo/releases/download/$version
  printf 'Downloading Airlock %s for %s/%s.\n' "$version" "$os" "$arch"
  download "$release/$asset" "$temporary/$asset" || die "download failed for $asset. Use AIRLOCK_VERSION=main to build from source."
  download "$release/SHA256SUMS" "$temporary/SHA256SUMS" || die "could not download SHA256SUMS"
  expected=$(awk -v asset="$asset" '$2 == asset || $2 == "*" asset { print tolower($1) }' "$temporary/SHA256SUMS")
  case "$expected" in *[!a-f0-9]*) die "invalid checksum for $asset" ;; esac
  [ "${#expected}" -eq 64 ] || die "missing or invalid checksum for $asset"
  if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$temporary/$asset" | awk '{print $1}')
  elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 "$temporary/$asset" | awk '{print $1}')
  else
    die "sha256sum or shasum is required"
  fi
  [ "$actual" = "$expected" ] || die "SHA-256 mismatch for $asset"
  tar -xOzf "$temporary/$asset" -- airlock > "$staged"
fi

valid_version "$version" || die "could not determine the built version"
chmod 755 "$staged"
smoke=$("$staged" --version) || die "downloaded executable failed its version check"
[ "$smoke" = "airlock ${version#v}" ] || die "expected airlock ${version#v}; got '$smoke'"

release_dir=$install/releases/$version
mkdir -p "$release_dir" "$base/bin" "$bin_dir"
release_stage=$(mktemp "$release_dir/.binary.XXXXXX")
cp "$staged" "$release_stage"
chmod 755 "$release_stage"
mv -f "$release_stage" "$release_dir/airlock"
launch_stage=$(mktemp "$base/bin/.launcher.XXXXXX")
cat > "$launch_stage" <<'LAUNCHER'
#!/bin/sh
set -eu
launcher=$0
remaining=40
while [ -L "$launcher" ]; do
  [ "$remaining" -gt 0 ] || { printf 'Airlock launcher has a symlink loop.\n' >&2; exit 1; }
  link=$(readlink "$launcher")
  case "$link" in /*) launcher=$link ;; *) launcher=${launcher%/*}/$link ;; esac
  remaining=$((remaining - 1))
done
install=${launcher%/*}/../install
IFS= read -r version < "$install/current-version"
case "$version" in ""|.|..|*[!A-Za-z0-9._+-]*) printf 'Invalid Airlock version file.\n' >&2; exit 1 ;; esac
exec "$install/releases/$version/airlock" "$@"
LAUNCHER
chmod 755 "$launch_stage"
mv -f "$launch_stage" "$launcher"
version_stage=$(mktemp "$install/.version.XXXXXX")
printf '%s\n' "$version" > "$version_stage"
mv -f "$version_stage" "$install/current-version"
if [ -L "$entry" ]; then
  [ "$(readlink "$entry")" = "$launcher" ] || {
    link_stage=$(mktemp -d "$bin_dir/.airlock-link.XXXXXX")
    ln -s "$launcher" "$link_stage/airlock"
    mv -f "$link_stage/airlock" "$entry"
    rmdir "$link_stage"
  }
else
  ln -s "$launcher" "$entry"
fi
printf 'Airlock %s installed at %s\n' "${version#v}" "$entry"
case ":$PATH:" in *":$bin_dir:"*) ;; *) printf 'Add %s to your PATH to run airlock by name.\n' "$bin_dir" ;; esac
