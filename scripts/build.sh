#!/usr/bin/env bash
#
# Build agent-enclave into ./dist/agent-enclave.
#
# Prefers SwiftPM (`swift build -c release`). On Command Line Tools installs
# where the PackageDescription dylib is missing or stale, SwiftPM fails with
# `Undefined symbols ... PackageDescription.Package.__allocating_init`, so this
# script falls back to a direct `swiftc` compile of the same sources. Both paths
# build the same code and both enforce zero compiler warnings.
#
# Usage:
#   ./scripts/build.sh            # build dist/agent-enclave
#   ./scripts/build.sh --clean    # remove .build/ + dist/ first
#   ./scripts/build.sh --module-only   # internal: emit AgentEnclaveCore for tests

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
WORK="$DIST/.swiftc"
BIN="$DIST/agent-enclave"
MODULE_DIR="$WORK"

CORE_SOURCES=()
while IFS= read -r source; do
  CORE_SOURCES+=("$source")
done < <(find "$ROOT/Sources/AgentEnclaveCore" -name '*.swift' | sort)
APP_SOURCES=("$ROOT/Sources/agent-enclave/main.swift")

FRAMEWORKS=(
  -framework LocalAuthentication
  -framework CryptoKit
  -framework Security
  -framework CoreGraphics
  -framework Network
)

SWIFT_FLAGS=(-O -swift-version 5)

MODE="full"
case "${1:-}" in
  "") ;;
  --clean) MODE="full"; rm -rf "$ROOT/.build" "$DIST" ;;
  --module-only) MODE="module" ;;
  -h|--help) sed -n '2,18p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "unknown argument: $1" >&2; exit 2 ;;
esac

if [[ ${#CORE_SOURCES[@]} -eq 0 ]]; then
  echo "no sources found under Sources/AgentEnclaveCore" >&2
  exit 1
fi

mkdir -p "$DIST" "$MODULE_DIR"

# Emits AgentEnclaveCore.swiftmodule + libAgentEnclaveCore.a so the CLI and the
# test runner link the same library the executable uses.
build_module() {
  swiftc "${SWIFT_FLAGS[@]}" \
    -emit-library -static -emit-module -module-name AgentEnclaveCore \
    -emit-module-path "$MODULE_DIR/AgentEnclaveCore.swiftmodule" \
    "${CORE_SOURCES[@]}" "${FRAMEWORKS[@]}" \
    -o "$MODULE_DIR/libAgentEnclaveCore.a" \
    >"$WORK/core.log" 2>&1
}

build_with_swiftpm() {
  command -v swift >/dev/null 2>&1 || return 1
  swift build -c release >"$WORK/swiftpm.log" 2>&1 || return 1
  [[ -x "$ROOT/.build/release/agent-enclave" ]] || return 1
  cp "$ROOT/.build/release/agent-enclave" "$BIN.tmp"
  chmod 0755 "$BIN.tmp"
  mv "$BIN.tmp" "$BIN"
}

build_with_swiftc() {
  build_module
  swiftc "${SWIFT_FLAGS[@]}" \
    -I "$MODULE_DIR" -L "$MODULE_DIR" -lAgentEnclaveCore \
    "${APP_SOURCES[@]}" "${FRAMEWORKS[@]}" \
    -o "$BIN.tmp" >"$WORK/app.log" 2>&1
  chmod 0755 "$BIN.tmp"
  mv "$BIN.tmp" "$BIN"
}

if [[ "$MODE" == "module" ]]; then
  build_module
  exit 0
fi

printf 'agent-enclave build\n'

if build_with_swiftpm; then
  printf '  toolchain   SwiftPM (swift build -c release)\n'
else
  printf '  toolchain   swiftc fallback (SwiftPM manifest unavailable)\n'
  build_with_swiftc
fi

# Both names ship: `enclave` is the short spelling of `agent-enclave`. The link
# is relative so the whole dist/ directory stays relocatable.
ln -sfn "agent-enclave" "$DIST/enclave"

# Zero-warning discipline: any `warning:` anywhere in a build log fails the build.
WARNINGS=0
for log in "$WORK"/*.log; do
  [[ -f "$log" ]] || continue
  count=$(grep -c 'warning:' "$log" 2>/dev/null || true)
  count=${count:-0}
  if [[ "$count" -gt 0 ]]; then
    WARNINGS=$((WARNINGS + count))
    printf '\n%s\n' "--- $log ---"
    grep 'warning:' "$log" || true
  fi
done

SIZE=$(ls -lh "$BIN" | awk '{print $5}')
printf '  output      dist/agent-enclave (%s)\n' "$SIZE"
printf '  alias       dist/enclave -> agent-enclave\n'
printf '  warnings    %d\n' "$WARNINGS"
printf '  done\n'

if [[ "$WARNINGS" -gt 0 ]]; then
  exit 1
fi
