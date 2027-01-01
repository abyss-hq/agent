#!/usr/bin/env bash
# Downloads the driver of the network interfaces on Windows, which WireGuard
# signs and publishes. `cargo xtask wintun` adds it to dist/agent.
set -euo pipefail
zip=$(mktemp)
trap 'rm -f "$zip"' EXIT
curl -fsSL --retry 3 -o "$zip" https://www.wintun.net/builds/wintun-0.14.1.zip
echo "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51  $zip" | sha256sum --check --strict --quiet
library=wintun/bin/amd64/wintun.dll
if command -v unzip >/dev/null; then
	unzip -p "$zip" "$library" >"$1"
else
	# The tar of Windows reads archives of this kind, that of Git does not.
	"$SYSTEMROOT/System32/tar.exe" -xOf "$(cygpath -w "$zip")" "$library" >"$1"
fi
