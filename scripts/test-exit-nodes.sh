#!/bin/bash
# Exercise simultaneous exits, and the return from a suspension, with the same
# dependency patches as the app.
# The integration tests' extra Go module dependencies stay in the temp copy.
set -euo pipefail
scripts="$(cd "$(dirname "$0")" && pwd)"
source "$scripts/tssh-build-common.sh"
work="$(mktemp -d "${TMPDIR:-/tmp}/trzsz-exits.XXXXXX")"
trap 'rm -rf "$work"' EXIT
export TSSH_BUILD_MODULE_DIR="$work" TSSH_GOWORK=off GOWORK=off GOTOOLCHAIN="$TSSH_GO_TOOLCHAIN_VERSION"
cp "$scripts"/../vpntunnel/*.go "$scripts"/../vpntunnel/go.{mod,sum} "$work/"
cp -R "$scripts/../vpntunnel/tsengine" "$work/"
tssh_use_app_tailscale "$scripts/_app-tailscale/mem_ios.go"
cd "$work"
cp "$scripts/_app-tailscale/exit_lookup_test.go" .app-wireguard/device/
go test -mod=mod github.com/tailscale/wireguard-go/device -run '^TestExitLookup$' "$@"
go test -mod=mod -tags rootshell_tailscale,rootshell_exit_test ./tsengine -run 'Test(ExitFlowIsolation|ConcurrentExitNodes|Queries|DNSBody)' "$@"
go test -mod=mod -tags rootshell_tailscale,rootshell_exit_test . -run '^TestPacketTunnelExitNode$' "$@"
go test -mod=mod -tags rootshell_tailscale,rootshell_wake_test ./tsengine -run 'TestWake' "$@"
