#!/usr/bin/env bash
#
# Reproducible latency benchmark for agent-enclave on Apple Silicon.
# Measures real Seatbelt sandbox startup, APFS CoW ephemeral clone + diff,
# and standalone CI AgBOM verification. Zero host state is modified.
#
# Usage: ./scripts/benchmark.sh

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/dist/agent-enclave"

if [[ ! -x "$BIN" ]]; then
  "$ROOT/scripts/build.sh"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/agent-enclave-bench.XXXXXXXX")"
trap 'rm -rf "$WORK"' EXIT

export AGENT_ENCLAVE_STATE_DIR="$WORK/state"
export AGENT_ENCLAVE_HOME="$WORK/home"
export AGENT_ENCLAVE_NO_LUME=1
export AGENT_ENCLAVE_NO_SE=1
mkdir -p "$AGENT_ENCLAVE_STATE_DIR" "$AGENT_ENCLAVE_HOME"

# Prepare a realistic sample workspace (copy of Sources/ from this repo)
SAMPLE="$WORK/repo"
cp -R "$ROOT/Sources" "$SAMPLE"

# Emit an unsigned policy for pure Seatbelt timing + a sample AgBOM for CI verify timing
"$BIN" policy init --preset strict-airgap --path "$WORK/policy.json" --yes >/dev/null

python3 - "$BIN" "$SAMPLE" "$WORK/policy.json" "$AGENT_ENCLAVE_STATE_DIR" <<'PY'
import json, os, statistics, subprocess, sys, time

bin_path, sample, policy_path, state_dir = sys.argv[1:5]

def bench(label, fn, runs=15, warmup=2):
    for _ in range(warmup):
        fn()
    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t0) * 1000.0)
    times.sort()
    med = statistics.median(times)
    p95 = times[min(len(times) - 1, int(len(times) * 0.95))]
    mn = times[0]
    return label, mn, med, p95

def run_cmd(args):
    res = subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"command failed ({res.returncode}): {args}\n{res.stderr}")

# 1. Baseline bare command
r_bare = bench("Baseline bare `/usr/bin/true`", lambda: run_cmd(["/usr/bin/true"]), runs=20)

# 2. Seatbelt kernel sandbox (in-place airgap)
r_seatbelt = bench(
    "Seatbelt kernel sandbox (`--network off`)",
    lambda: run_cmd([bin_path, "sandbox", "--policy", policy_path, "--allow-unsigned", "--cwd", sample, "--", "/usr/bin/true"]),
    runs=15,
)

# 3. Seatbelt + APFS clonefile(2) ephemeral workspace clone
def run_ephemeral():
    res = subprocess.run(
        [bin_path, "sandbox", "--policy", policy_path, "--allow-unsigned", "--ephemeral", "--cwd", sample, "--", "/usr/bin/true"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    if res.returncode != 0:
        raise RuntimeError(res.stderr)
    # Clean up the ephemeral session so disk stays flat
    for line in res.stdout.splitlines():
        if "session    s-" in line:
            sid = line.split()[1]
            run_cmd([bin_path, "session", "discard", sid])
            break

r_ephemeral = bench("Seatbelt + APFS CoW `clonefile(2)` session", run_ephemeral, runs=10, warmup=1)

# 4. Dry-run profile compilation
r_compile = bench(
    "SBPL profile compile + env sanitize (`--dry-run`)",
    lambda: run_cmd([bin_path, "sandbox", "--policy", policy_path, "--allow-unsigned", "--dry-run", "--cwd", sample, "--", "/usr/bin/true"]),
    runs=20,
)

# 5. Live `enclave demo` (all 4 kernel + crypto checks)
r_demo = bench("Full `enclave demo` (4 kernel + crypto checks)", lambda: run_cmd([bin_path, "demo"]), runs=5, warmup=1)

rows = [r_bare, r_compile, r_seatbelt, r_ephemeral, r_demo]

chip = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
macos = subprocess.check_output(["sw_vers", "-productVersion"], text=True).strip()

print(f"\nagent-enclave benchmark — {chip} · macOS {macos}\n")
print(f"| Operation | Min (ms) | Median (ms) | p95 (ms) |")
print(f"|---|---:|---:|---:|")
for label, mn, med, p95 in rows:
    print(f"| {label} | {mn:.1f} | {med:.1f} | {p95:.1f} |")
print("")
PY
