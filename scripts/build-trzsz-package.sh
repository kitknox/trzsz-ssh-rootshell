#!/bin/bash
set -euo pipefail

# Build TrzszSSH, VPNTunnel and TsshKit together and expose them as an ignored
# local Swift package. Publishing uses the same artifacts after a clean remote-mode
# rebuild.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

TRZSZ_SSH_DIR="${TRZSZ_SSH_DIR:-}"
TSSHD_DIR="${TSSHD_DIR:-}"
DEPENDENCY_MODE="${DEPENDENCY_MODE:-local}"
CLEAN=false
VERBOSE=false

usage() {
    echo "Usage: $0 [--trzsz-source <path>] [--tsshd-source <path>]"
    echo "          [--dependency-mode local|remote] [--clean] [--verbose]"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --trzsz-source) TRZSZ_SSH_DIR="${2:-}"; shift 2 ;;
        --tsshd-source) TSSHD_DIR="${2:-}"; shift 2 ;;
        --dependency-mode) DEPENDENCY_MODE="${2:-}"; shift 2 ;;
        --clean) CLEAN=true; shift ;;
        --verbose|-v) VERBOSE=true; shift ;;
        -h|--help)
            usage
            exit 0
            ;;
        *) echo "ERROR: unknown option: $1" >&2; exit 1 ;;
    esac
done

case "$DEPENDENCY_MODE" in local|remote) ;; *) echo "ERROR: dependency mode must be local or remote" >&2; exit 1 ;; esac

source "$SCRIPT_DIR/tssh-build-common.sh"
tssh_resolve_sources "$PROJECT_DIR"

OUTPUT_DIR="$PROJECT_DIR/.build/trzsz-package-frameworks"
COMMON_ARGS=(--trzsz-source "$TRZSZ_SSH_DIR" --dependency-mode "$DEPENDENCY_MODE" --output-dir "$OUTPUT_DIR")
if [[ "$DEPENDENCY_MODE" == "local" ]]; then
    COMMON_ARGS+=(--tsshd-source "$TSSHD_DIR")
fi
[[ "$CLEAN" == true ]] && COMMON_ARGS+=(--clean)
[[ "$VERBOSE" == true ]] && COMMON_ARGS+=(--verbose)

"$SCRIPT_DIR/build-tssh-framework.sh" "${COMMON_ARGS[@]}"
"$SCRIPT_DIR/build-vpntunnel-framework.sh" "${COMMON_ARGS[@]}"
"$SCRIPT_DIR/build-tsshkit-framework.sh" "${COMMON_ARGS[@]}"

trzsz_revision="$(git -C "$TRZSZ_SSH_DIR" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
if [[ "$DEPENDENCY_MODE" == "local" ]]; then
    tsshd_revision="$(git -C "$TSSHD_DIR" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
else
    tsshd_revision="$(awk '$1 == "replace" && $2 == "github.com/trzsz/tsshd" { print $NF }' "$TRZSZ_SSH_DIR/go.mod")"
fi
# Include working-tree source content: uncommitted binding changes must not
# reuse an artifact path that Xcode has already cached for the same Git HEAD.
source_digest="$(python3 - "$TRZSZ_SSH_DIR" <<'PYHASH'
import hashlib, pathlib, sys
root = pathlib.Path(sys.argv[1])
h = hashlib.sha256()
paths = [root / 'go.mod', root / 'go.sum', root / 'vpntunnel/go.mod', root / 'vpntunnel/go.sum']
paths += [p for p in (root / 'scripts/_app-tailscale').iterdir() if p.is_file()]
paths += list((root / 'vpntunnel/tsengine').glob('*.go'))
paths += list((root / 'iosbridge').glob('*.go')) + list((root / 'vpntunnel').glob('*.go'))
for path in sorted(paths):
    h.update(str(path.relative_to(root)).encode())
    h.update(path.read_bytes())
print(h.hexdigest()[:12])
PYHASH
)"
build_id="${trzsz_revision}-${tsshd_revision##*-}-${source_digest}"

PACKAGE_DIR="$PROJECT_DIR/.build/local-package"
ARTIFACT_DIR="$PACKAGE_DIR/Artifacts/$build_id"
rm -rf "$ARTIFACT_DIR"
mkdir -p "$ARTIFACT_DIR"
ditto "$OUTPUT_DIR/TrzszSSH.xcframework" "$ARTIFACT_DIR/TrzszSSH.xcframework"
ditto "$OUTPUT_DIR/VPNTunnel.xcframework" "$ARTIFACT_DIR/VPNTunnel.xcframework"
ditto "$OUTPUT_DIR/TsshKit.xcframework" "$ARTIFACT_DIR/TsshKit.xcframework"

cat > "$PACKAGE_DIR/Package.swift" <<EOF
// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "trzsz-ssh-rootshell",
    platforms: [
        .iOS("18.0"),
        .macCatalyst("18.0"),
        .macOS("15.0"),
        .visionOS("26.0"),
    ],
    products: [
        .library(name: "TrzszSSH", targets: ["TrzszSSH"]),
        .library(name: "VPNTunnel", targets: ["VPNTunnel"]),
        .library(name: "TsshKit", targets: ["TsshKit"]),
    ],
    targets: [
        .binaryTarget(name: "TrzszSSH", path: "Artifacts/$build_id/TrzszSSH.xcframework"),
        .binaryTarget(name: "VPNTunnel", path: "Artifacts/$build_id/VPNTunnel.xcframework"),
        .binaryTarget(name: "TsshKit", path: "Artifacts/$build_id/TsshKit.xcframework"),
    ]
)
EOF

cat > "$PACKAGE_DIR/provenance.json" <<EOF
{
  "dependencyMode": "$DEPENDENCY_MODE",
  "clientSourceDigest": "$source_digest",
  "trzszSSHRevision": "$trzsz_revision",
  "tsshdRevision": "$tsshd_revision",
  "goVersion": "$(GOTOOLCHAIN="$TSSH_GO_TOOLCHAIN_VERSION" go env GOVERSION)",
  "gomobileVersion": "$TSSH_GOMOBILE_VERSION",
  "gobindVersion": "$TSSH_GOBIND_VERSION",
  "xcodeVersion": "$(xcodebuild -version | tr '\n' ' ')"
}
EOF

swift package --package-path "$PACKAGE_DIR" dump-package >/dev/null
echo "Local TrzszSSH/VPNTunnel/TsshKit package ready: $PACKAGE_DIR"
