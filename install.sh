#!/bin/sh
# anomis installer: fetch a release binary from GitLab, verify its checksum,
# and put it on PATH.
#
# usage: install.sh [--packed] [--version vX.Y.Z] [--bin DIR]
#   --packed     install the UPX-packed build instead of the full binary
#   --version    pin a release tag (default: the latest release)
#   --bin DIR    install directory (default: ~/.local/bin)
#
# a private host repo needs GITLAB_TOKEN (api scope) in the environment.
set -eu

NAME="anomis"
PROJECT_API="https://gitlab.com/api/v4/projects/emperormk01%2Fanomis"
RAW_BASE="https://gitlab.com/emperormk01/anomis/-/raw"
PACKED=0
VERSION="${AN_VERSION:-}"
BINDIR="${AN_BIN_DIR:-$HOME/.local/bin}"

usage() {
  cat <<USAGE
usage: install.sh [--packed] [--version vX.Y.Z] [--bin DIR]
  --packed     install the UPX-packed build instead of the full binary
  --version    pin a release tag (default: the latest release)
  --bin DIR    install directory (default: ~/.local/bin)
GITLAB_TOKEN (api scope) is needed when the host repo is private.
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --packed) PACKED=1 ;;
    --version) [ $# -ge 2 ] || { usage >&2; exit 2; }; VERSION="$2"; shift ;;
    --bin) [ $# -ge 2 ] || { usage >&2; exit 2; }; BINDIR="$2"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

OS=$(uname -s 2>/dev/null || echo unknown)
ARCH=$(uname -m 2>/dev/null || echo unknown)
case "$OS/$ARCH" in
  Linux/x86_64|Linux/amd64) ;;
  *)
    echo "release builds are linux/amd64 only (this box: $OS/$ARCH)" >&2
    exit 1
    ;;
esac

DOWNLOADER=""
if command -v curl >/dev/null 2>&1; then
  DOWNLOADER=curl
elif command -v wget >/dev/null 2>&1; then
  DOWNLOADER=wget
else
  echo "need curl or wget to download" >&2
  exit 1
fi

http_get() { # url -> stdout
  if [ -n "${GITLAB_TOKEN:-}" ]; then
    if [ "$DOWNLOADER" = curl ]; then
      curl -fsSL -H "PRIVATE-TOKEN: $GITLAB_TOKEN" "$1"
    else
      wget -qO- --header="PRIVATE-TOKEN: $GITLAB_TOKEN" "$1"
    fi
  else
    if [ "$DOWNLOADER" = curl ]; then
      curl -fsSL "$1"
    else
      wget -qO- "$1"
    fi
  fi
}

http_download() { # url outfile
  if [ -n "${GITLAB_TOKEN:-}" ]; then
    if [ "$DOWNLOADER" = curl ]; then
      curl -fsSL -H "PRIVATE-TOKEN: $GITLAB_TOKEN" -o "$2" "$1"
    else
      wget -qO "$2" --header="PRIVATE-TOKEN: $GITLAB_TOKEN" "$1"
    fi
  else
    if [ "$DOWNLOADER" = curl ]; then
      curl -fsSL -o "$2" "$1"
    else
      wget -qO "$2" "$1"
    fi
  fi
}

if [ -z "$VERSION" ]; then
  releases=$(http_get "$PROJECT_API/releases") || {
    echo "could not read the release list from gitlab." >&2
    echo "if the host repo is private, export GITLAB_TOKEN (api scope) and retry." >&2
    exit 1
  }
  VERSION=$(printf '%s' "$releases" | grep -o '"tag_name":"[^"]*"' | sed 's/"tag_name":"\(.*\)"/\1/' | awk '
    {
      v = $0; sub(/^v/, "", v)
      split(v, a, ".")
      k = (a[1] + 0) * 1000000 + (a[2] + 0) * 1000 + (a[3] + 0)
      if (k > bestk) { bestk = k; best = "v" v }
    }
    END { print best }')
  if [ -z "$VERSION" ]; then
    echo "no releases published yet." >&2
    exit 1
  fi
fi
case "$VERSION" in
  v*) ;;
  *) VERSION="v$VERSION" ;;
esac
VER="${VERSION#v}"

ASSET="$NAME-$VER-linux-amd64"
if [ "$PACKED" = 1 ]; then
  ASSET="$ASSET.upx"
fi
BASE="$RAW_BASE/dist-$VERSION"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

http_download "$BASE/SHA256SUMS" "$TMP/SHA256SUMS" || {
  echo "could not download SHA256SUMS for $VERSION (release missing its dist branch?)" >&2
  exit 1
}
http_download "$BASE/$ASSET" "$TMP/$ASSET" || {
  echo "could not download $ASSET from $BASE" >&2
  exit 1
}

command -v sha256sum >/dev/null 2>&1 || {
  echo "need sha256sum to verify the download" >&2
  exit 1
}
EXPECTED=$(awk -v f="$ASSET" '$2==f{print $1}' "$TMP/SHA256SUMS")
if [ -z "$EXPECTED" ]; then
  echo "no checksum for $ASSET in SHA256SUMS" >&2
  exit 1
fi
printf '%s  %s
' "$EXPECTED" "$TMP/$ASSET" | sha256sum -c - >/dev/null 2>&1 || {
  echo "checksum mismatch for $ASSET" >&2
  exit 1
}

mkdir -p "$BINDIR"
mv "$TMP/$ASSET" "$BINDIR/$NAME"
chmod 755 "$BINDIR/$NAME"

case ":$PATH:" in
  *":$BINDIR:"*) ;;
  *) echo "note: $BINDIR is not on PATH" >&2 ;;
esac

echo "$NAME $VERSION installed at $BINDIR/$NAME"
echo 'state self-provisions under ~/.config/anomis on first use'

