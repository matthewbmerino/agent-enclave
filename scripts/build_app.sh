#!/usr/bin/env bash
#
# Build the agent-enclave companion app: dist/AgentEnclave.app
#
# Compiles Sources/AgentEnclaveApp/*.swift against the same
# AgentEnclaveCore static library the CLI uses, wraps the binary in a proper
# .app bundle with `LSUIElement = true` (menu-bar only, no Dock icon), and
# ad-hoc signs it so macOS will accept the launch.
#
# The app never runs here: building the bundle raises no window and no Touch ID
# prompt.
#
# Usage:
#   ./scripts/build_app.sh           # build + sign dist/AgentEnclave.app
#   ./scripts/build_app.sh --clean   # remove .build/ + dist/ first

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
WORK="$DIST/.swiftc"
APP_BUNDLE="$DIST/AgentEnclave.app"
APP_BINARY="$APP_BUNDLE/Contents/MacOS/AgentEnclave"
APP_PLIST="$APP_BUNDLE/Contents/Info.plist"
APP_LOG="$WORK/app-gui.log"

VERSION="1.0.0"
BUNDLE_ID="com.matthewbmerino.agent-enclave.app"
MIN_MACOS="13.0"

case "${1:-}" in
  "") ;;
  --clean) rm -rf "$ROOT/.build" "$DIST" ;;
  -h|--help) sed -n '2,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "unknown argument: $1" >&2; exit 2 ;;
esac

APP_SOURCES=()
while IFS= read -r source; do
  APP_SOURCES+=("$source")
done < <(find "$ROOT/Sources/AgentEnclaveApp" -name '*.swift' | sort)

if [[ ${#APP_SOURCES[@]} -eq 0 ]]; then
  echo "no sources found under Sources/AgentEnclaveApp" >&2
  exit 1
fi

FRAMEWORKS=(
  -framework SwiftUI
  -framework AppKit
  -framework LocalAuthentication
  -framework CryptoKit
  -framework Security
  -framework CoreGraphics
  -framework Network
)

SWIFT_FLAGS=(-O -swift-version 5)

printf 'agent-enclave companion app\n'

# 1. Core module + static library, shared with the CLI and the tests.
"$ROOT/scripts/build.sh" --module-only

mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources" "$WORK"

# 2. Compile the GUI. `-parse-as-library` is required because AgentEnclaveApp.swift
#    uses `@main` and none of the files carry top-level code.
swiftc "${SWIFT_FLAGS[@]}" -parse-as-library \
  -I "$WORK" -L "$WORK" -lAgentEnclaveCore \
  "${APP_SOURCES[@]}" "${FRAMEWORKS[@]}" \
  -o "$APP_BINARY.tmp" >"$APP_LOG" 2>&1 || {
    echo "companion app failed to compile:" >&2
    cat "$APP_LOG" >&2
    exit 1
  }
chmod 0755 "$APP_BINARY.tmp"
mv "$APP_BINARY.tmp" "$APP_BINARY"

# 3. Bundle metadata.
cat > "$APP_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>AgentEnclave</string>
    <key>CFBundleIdentifier</key>
    <string>${BUNDLE_ID}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>AgentEnclave</string>
    <key>CFBundleDisplayName</key>
    <string>Agent Enclave</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>LSMinimumSystemVersion</key>
    <string>${MIN_MACOS}</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
    <key>NSHumanReadableCopyright</key>
    <string>agent-enclave ${VERSION}</string>
</dict>
</plist>
PLIST

if command -v plutil >/dev/null 2>&1; then
  plutil -lint "$APP_PLIST" >/dev/null
fi

# 4. Ad-hoc signature: the app is not notarised, but a stable code identity is
#    what lets macOS keep its Keychain/Secure Enclave prompts coherent.
if command -v codesign >/dev/null 2>&1; then
  codesign --force --sign - --identifier "$BUNDLE_ID" "$APP_BUNDLE" >"$WORK/codesign.log" 2>&1 || {
    echo "codesign failed:" >&2
    cat "$WORK/codesign.log" >&2
    exit 1
  }
  codesign --verify --strict "$APP_BUNDLE" >>"$WORK/codesign.log" 2>&1 || {
    echo "codesign --verify failed:" >&2
    cat "$WORK/codesign.log" >&2
    exit 1
  }
else
  echo "  warning: codesign not available, app left unsigned" >&2
fi

# 5. Zero-warning discipline: core.log (module) and app-gui.log must both be clean.
WARNINGS=0
for log in "$WORK/core.log" "$APP_LOG"; do
  [[ -f "$log" ]] || continue
  count=$(grep -c 'warning:' "$log" 2>/dev/null || true)
  count=${count:-0}
  if [[ "$count" -gt 0 ]]; then
    WARNINGS=$((WARNINGS + count))
    printf '\n%s\n' "--- $log ---"
    grep 'warning:' "$log" || true
  fi
done

SIZE=$(du -sh "$APP_BUNDLE" | awk '{print $1}')
printf '  bundle      dist/AgentEnclave.app (%s)\n' "$SIZE"
printf '  executable  Contents/MacOS/AgentEnclave (%s bytes)\n' "$(stat -f%z "$APP_BINARY")"
printf '  identifier  %s\n' "$BUNDLE_ID"
printf '  version     %s (LSUIElement)\n' "$VERSION"
printf '  warnings    %d\n' "$WARNINGS"
printf '  done\n'

if [[ "$WARNINGS" -gt 0 ]]; then
  exit 1
fi
