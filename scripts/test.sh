#!/usr/bin/env bash
#
# Run the agent-enclave test suite.
#
# Tries `swift test` (the XCTest adapter over TestSpec), then always runs the
# hermetic `swiftc` verification runner, which executes the exact same TestSpec
# cases without going through SwiftPM. That fallback keeps the suite runnable on
# Command Line Tools installs where the SwiftPM manifest cannot link (see
# scripts/build.sh for the symptom).
#
# Every test is hermetic: state lives under /tmp and
# AGENT_ENCLAVE_STATE_DIR is redirected, so no real user file is touched and no
# Touch ID sheet is ever raised.
#
# Usage: ./scripts/test.sh

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$ROOT/dist/.swiftc"
VERIFY="$WORK/agent-enclave-verify"

FRAMEWORKS=(
  -framework LocalAuthentication
  -framework CryptoKit
  -framework Security
  -framework CoreGraphics
  -framework Network
)

mkdir -p "$WORK"

# Keep the suite away from any real state, and never raise a prompt.
export AGENT_ENCLAVE_STATE_DIR="${AGENT_ENCLAVE_STATE_DIR:-/tmp/agent-enclave-tests/state}"
export AGENT_ENCLAVE_FIXTURES="${AGENT_ENCLAVE_FIXTURES:-$ROOT/Tests/Fixtures}"
export AGENT_ENCLAVE_NO_LUME=1
export AGENT_ENCLAVE_NO_SE=1

printf 'agent-enclave tests\n'

# 1. Link the core module + static library once.
"$ROOT/scripts/build.sh" --module-only

# 2. Best effort: the XCTest path, when SwiftPM works on this toolchain.
if command -v swift >/dev/null 2>&1; then
  if swift test >"$WORK/xctest.log" 2>&1; then
    printf '  swift test  passed\n'
  else
    printf '  swift test  unavailable in this toolchain, using verification runner\n'
  fi
fi

# 3. Authoritative run: same TestSpec, no SwiftPM.
swiftc -O -swift-version 5 \
  -I "$WORK" -L "$WORK" -lAgentEnclaveCore \
  "$ROOT/Tests/AgentEnclaveCoreTests/TestKit.swift" \
  "$ROOT/Tests/AgentEnclaveCoreTests/TestSpec.swift" \
  "$ROOT/Verification/main.swift" \
  "${FRAMEWORKS[@]}" \
  -o "$VERIFY" >"$WORK/verify-build.log" 2>&1 || {
    echo "verification runner failed to compile:" >&2
    cat "$WORK/verify-build.log" >&2
    exit 1
  }

if ! "$VERIFY" | tee "$WORK/verify.log"; then
  echo "tests failed" >&2
  exit 1
fi

SUMMARY=$(grep -E '^Executed [0-9]+ test cases, [0-9]+ assertions, [0-9]+ failures$' "$WORK/verify.log" | tail -1 || true)

if [[ ! "$SUMMARY" =~ ^Executed\ ([0-9]+)\ test\ cases,\ ([0-9]+)\ assertions,\ ([0-9]+)\ failures$ ]]; then
  echo "could not parse test summary" >&2
  exit 1
fi

CASES="${BASH_REMATCH[1]}"
ASSERTIONS="${BASH_REMATCH[2]}"
FAILURES="${BASH_REMATCH[3]}"

printf '\n%d test cases, %d assertions, %d failures\n' "$CASES" "$ASSERTIONS" "$FAILURES"

if [[ "$FAILURES" -ne 0 ]]; then
  exit 1
fi

# Warnings in the verification build are a defect too.
WARNINGS=$(grep -c 'warning:' "$WORK/verify-build.log" 2>/dev/null || true)
WARNINGS=${WARNINGS:-0}
if [[ "$WARNINGS" -gt 0 ]]; then
  printf 'warning: %d compiler warnings in the test build\n' "$WARNINGS" >&2
  grep 'warning:' "$WORK/verify-build.log" >&2 || true
  exit 1
fi
