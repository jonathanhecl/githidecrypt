#!/usr/bin/env sh
set -eu

REPO_URL="${REPO_URL:-https://github.com/jonathanhecl/githidecrypt.git}"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"
UNINSTALL=0

usage() {
  cat <<'EOF'
githidecrypt installer (builds pure-Go CGO_ENABLED=0 binaries)

Usage:
  ./install.sh [options]

Options:
  --dir <path>   Install binaries into <path> (default: $HOME/.local/bin)
  --system       Install binaries into /usr/local/bin (uses sudo if needed)
  --uninstall    Remove githidecrypt and git-remote-githidecrypt from target dir
  -h, --help     Show this help message

Environment:
  INSTALL_DIR    Override default install directory
  REPO_URL       Override Git clone URL when running outside a local checkout
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --dir)
      if [ $# -lt 2 ]; then
        echo "error: --dir requires a path argument" >&2
        exit 2
      fi
      INSTALL_DIR="$2"
      shift 2
      ;;
    --dir=*)
      INSTALL_DIR="${1#--dir=}"
      shift
      ;;
    --system)
      INSTALL_DIR="/usr/local/bin"
      shift
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command '$1' not found in PATH" >&2
    exit 1
  fi
}

run_priv() {
  if [ -d "$INSTALL_DIR" ] && [ -w "$INSTALL_DIR" ]; then
    "$@"
  elif [ ! -d "$INSTALL_DIR" ] && [ -w "$(dirname "$INSTALL_DIR")" ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    echo "error: '$INSTALL_DIR' is not writable and sudo is unavailable" >&2
    exit 1
  fi
}

if [ "$UNINSTALL" -eq 1 ]; then
  for bin in githidecrypt git-remote-githidecrypt; do
    target="$INSTALL_DIR/$bin"
    if [ -e "$target" ]; then
      run_priv rm -f "$target"
      echo "Removed $target"
    else
      echo "Not installed: $target"
    fi
  done
  exit 0
fi

need_cmd go
need_cmd git

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

# Resolve local source directory if invoked from a checkout; otherwise shallow-clone.
SRC_DIR=""
if [ -f "$PWD/go.mod" ] && [ -d "$PWD/cmd/githidecrypt" ]; then
  SRC_DIR="$PWD"
elif [ -n "${0:-}" ] && [ -f "$0" ]; then
  SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
  if [ -f "$SCRIPT_DIR/go.mod" ] && [ -d "$SCRIPT_DIR/cmd/githidecrypt" ]; then
    SRC_DIR="$SCRIPT_DIR"
  fi
fi

if [ -z "$SRC_DIR" ]; then
  echo "Cloning $REPO_URL..."
  SRC_DIR="$TMP_DIR/src"
  git clone --depth 1 "$REPO_URL" "$SRC_DIR"
fi

GIT_REV="$(git -C "$SRC_DIR" describe --tags --always --dirty 2>/dev/null || echo "dev")"
BUILD_DATE="$(date '+%Y-%m-%dT%H:%M:%S%z')"
VERSION="${VERSION:-$(date '+%Y.%m.%d-%H%M%S')+$GIT_REV}"
LDFLAGS="-s -w -X github.com/jonathanhecl/githidecrypt/internal/cli.Version=$VERSION -X github.com/jonathanhecl/githidecrypt/internal/cli.BuildDate=$BUILD_DATE"

echo "Building githidecrypt ($VERSION, built $BUILD_DATE) with CGO_ENABLED=0..."
(
  cd "$SRC_DIR"
  CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o "$TMP_DIR/githidecrypt" ./cmd/githidecrypt
  CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o "$TMP_DIR/git-remote-githidecrypt" ./cmd/git-remote-githidecrypt
)

if [ ! -d "$INSTALL_DIR" ]; then
  run_priv mkdir -p "$INSTALL_DIR"
fi

run_priv install -m 0755 "$TMP_DIR/githidecrypt" "$INSTALL_DIR/githidecrypt"
run_priv install -m 0755 "$TMP_DIR/git-remote-githidecrypt" "$INSTALL_DIR/git-remote-githidecrypt"

echo "Installed:"
echo "  $INSTALL_DIR/githidecrypt"
echo "  $INSTALL_DIR/git-remote-githidecrypt"
"$INSTALL_DIR/githidecrypt" version

case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    echo ""
    echo "NOTE: $INSTALL_DIR is not in your PATH. Add it to your shell profile:"
    echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
    ;;
esac
