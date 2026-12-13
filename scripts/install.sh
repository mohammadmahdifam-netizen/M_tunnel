#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
[[ "$(uname -s)" == Linux ]] || { echo 'Linux required' >&2; exit 1; }
command -v go >/dev/null || { echo 'Go 1.24+ required' >&2; exit 1; }
export GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0
dest="${HOME:?}/.local/bin"
mkdir -p -- "$dest"
target="$dest/mtunnel-monitor"
if [[ -e "$target" || -L "$target" ]]; then
  echo "Already exists: $target" >&2
  exit 1
fi
tmp=$(mktemp -d "$dest/.mtunnel.XXXXXXXX")
trap 'rm -f -- "$tmp/app"; rmdir -- "$tmp"' EXIT
go test ./...
go build -trimpath -buildvcs=false -o "$tmp/app" ./cmd/mtunnel
printf 'q\n' | "$tmp/app" panel >/dev/null
chmod 755 "$tmp/app"
ln -T -- "$tmp/app" "$target"
printf 'Installed. Run "%s" panel\n' "$target"
