# `enclave` — agent-enclave

**Run AI coding agents at full speed on your Mac—without giving them your `~/.ssh` keys, AWS credentials, or Keychain.**

> *Zero permission prompts while the AI codes inside an instant macOS sandbox on an APFS clone of your repo. Tap Touch ID once at the finish line to promote the diff and sign a CI-verifiable receipt.*

Native Swift · Apple Silicon · Zero third-party dependencies · Zero custom MITM root CA · Zero cloud · Zero telemetry.

Optional visual sibling: [`agent-lume`](https://github.com/matthewbmerino/agent-lume) (*`lume` sees · `enclave` decides*), never required. The same binary ships as `enclave` and `agent-enclave`.

---

## Why this exists

When you run Claude Code, Cursor, Codex, or Hermes autonomously on macOS, you're usually stuck choosing between two bad options:

1. **Run naked on your host Mac:** Every `npm install`, poisoned GitHub README, or shady MCP server has ambient access to `~/.ssh`, `~/.aws`, `~/.kube`, browser cookies, and `~/Library/Keychains`. Regex command hooks cannot stop compiled binaries or Python scripts.
2. **Spin up Docker / cloud VMs:** Slow startup, broken native macOS toolchains, awkward file sync—and most setups still pass real API keys into the container's environment anyway.

**`enclave` gives you a third path built on Apple Silicon & macOS primitives:**

- **Instant sandbox + APFS clone (~3 ms clone, ~33 ms sandbox):** The agent works 100% permissionless on an instant copy-on-write clone of your repo (`clonefile(2)`). macOS's kernel (`sandbox-exec`)—or Apple's `container` microVM (`--backend container`) for hostile code—blocks reads to `~/.ssh`, `~/.aws`, Keychains, and browser stores with real kernel `EPERM`.
- **Fake keys inside, real keys outside:** The agent never sees your real `OPENAI_API_KEY` or `GITHUB_TOKEN`. It gets a 256-bit phantom token; the host-side loopback broker swaps in Secure Enclave–unsealed headers over real TLS (no custom MITM root CA) and scrubs secrets from responses.
- **MCP rug-pull firewall (`enclave mcp-guard`):** Cryptographically pins every MCP tool's full schema (`SHA-256`) behind your Secure Enclave key. If a remote tool mutates its description mid-session to inject prompts, it's killed immediately.
- **Touch ID only at the boundary + CI proof (`AgBOM`):** Review a secret-scanned, `.git`-hook-protected diff (`enclave session diff`), tap Touch ID once to promote (`enclave session promote`), and emit a hardware-signed `session.attest.json` verifiable in GitHub Actions on **Linux (`ubuntu-latest`) or macOS**.

## Try it in 15 seconds (zero setup, touches nothing on your Mac)

```bash
brew install matthewbmerino/tap/agent-enclave
enclave demo
```

`enclave demo` runs four live kernel & cryptographic proofs inside a disposable `/tmp` directory (no Touch ID prompt, no host files touched):

```text
[1/4] PASS  Kernel credential wall + env strip (23.0 ms)
            - Stripped 49 host env vars (OPENAI_API_KEY, AWS_SECRET_ACCESS_KEY, GITHUB_TOKEN, ...)
            - macOS Seatbelt kernel returned EPERM when sandboxed child tried to read ~/.ssh/id_ed25519
[2/4] PASS  Kernel network airgap (23.4 ms)
            - Outbound TCP connect to 1.1.1.1:443 blocked at the kernel socket boundary
[3/4] PASS  APFS CoW ephemeral clone + secret-leak gate (3.1 ms clone)
            - Cloned repo into session s-... without touching origin workspace
            - Detected 1 leaked AWS key in diff and refused promote (fail-closed)
[4/4] PASS  Monotonic delegation + CI AgBOM verification (32.9 ms)
            - Attenuated coordinator -> read-only reviewer; privilege escalation rejected
            - Signed & verified standalone AgBOM receipt with zero host state
```

## Measured Apple Silicon latency (`./scripts/benchmark.sh`)

Measured on Apple M3 Pro · macOS 27.2.1:

| Operation | Min (ms) | Median (ms) | p95 (ms) |
|---|---:|---:|---:|
| Baseline bare `/usr/bin/true` | 1.6 | 1.8 | 2.0 |
| SBPL profile compile + env sanitize (`--dry-run`) | 8.2 | 8.9 | 9.6 |
| Seatbelt kernel sandbox (`--network off`) | 30.0 | 32.5 | 34.5 |
| Seatbelt + APFS CoW `clonefile(2)` session | 41.1 | 43.3 | 48.5 |
| Full `enclave demo` (4 kernel + crypto checks) | 55.6 | 57.8 | 82.4 |

## Verify AI-authored PRs in GitHub Actions (Linux or macOS)

Teams can enforce hardware-signed `AgBOM` session receipts on standard `ubuntu-latest` CI runners with zero third-party installs:

```yaml
- uses: matthewbmerino/agent-enclave/.github/actions/verify-agbom@v1.0.0
  with:
    bundle: session.attest.json
    pubkey: ${{ secrets.ENCLAVE_AUTHORITY_PUBKEY }}
    require-hardware: 'true'
```

---

## Three layers, one honest security model

### 1. Capability Enclaves & Agentic Orchestration (Kernel + MicroVM + Hardware Boundaries)

Instead of nagging you on every command while an agent runs naked on your host Mac, `enclave` eliminates ambient authority inside the sandbox and enforces deterministic rules at the boundary:

- **Signed Policy-as-Code (`enclave policy init|sign|verify|show`):** Declarative JSON policies (`dev-sandbox`, `readonly-audit`, `strict-airgap`, or custom) defining filesystem scopes, network modes, credential routes, MCP tool rules, sandbox backend (`seatbelt`, `container`, or `auto`), and session budgets—signed with your Secure Enclave authority key. Unsigned policies and hardware-to-software downgrades fail closed.
- **Kernel-Enforced Seatbelt Sandbox, Apple `container` MicroVM & APFS CoW Ephemeral Sessions (`enclave sandbox` / `enclave session`):** Fast macOS MACF containment (`/usr/bin/sandbox-exec`) returning kernel `EPERM`—even to compiled C/Swift/Rust binaries—when reading `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/Library/Keychains`, browser stores, or `<stateDir>`, or writing outside the workspace. Pass `--backend container` for a disposable Linux microVM via Apple's official `container` CLI (`Virtualization.framework`) on hostile workloads (monotonic strictness: a CLI flag can upgrade `seatbelt → container` on a signed policy, never downgrade `container → seatbelt`). `--ephemeral` clones your repo via APFS `clonefile(2)` so the agent runs completely permissionless; `enclave session diff` scans for secret leaks and blocks `.git`/`.GIT`/nested-`.git` hook planting before `enclave session promote` applies the `diffSha256`-pinned diff behind Touch ID.
- **Zero-Secret Capability Broker (`enclave broker` / `enclave sandbox --network broker`):** Pure-Swift `Network.framework` loopback gateway. Inside the sandbox, outbound network (`AF_INET`/`AF_INET6`/`AF_UNIX`/DNS) is kernel-blocked except `localhost:<brokerPort>`, and the agent holds only 256-bit phantom tokens (`enclave_tok_…`). The host-side broker validates method/path/budgets, swaps in Secure Enclave–unsealed headers over **direct-IP anti-DNS-rebinding TLS** (explicit SNI + system root CAs, **zero custom root CA**, redirects disabled), scrubs reflected secrets (raw, URL-encoded, Base64, JSON-escaped), and enforces strict domain-allowlist `CONNECT` tunneling with post-DNS private/metadata IP SSRF blocking.
- **Deterministic MCP Firewall & Rug-Pull Pinning (`enclave mcp-guard`):** Stdio JSON-RPC 2.0 proxy wrapping any MCP server. Hashes the full canonical tool object (`name`, `description`, `inputSchema`, `title`, `annotations`, `outputSchema`, `_meta`) into Secure Enclave–signed pins to block mid-session OWASP ASI04 rug-pull mutations (`-32002`), rejects JSON-RPC batch bypasses, enforces default-deny per-tool policy, and trips consecutive-error/rate circuit breakers.
- **Cryptographic Multi-Agent Attenuation (`enclave token` / `enclave delegate`):** Mints Secure Enclave–signed capability chains (`EnclaveCapabilityToken`) where every child subagent can **only narrow** its parent's permissions (`child ⊆ parent` across write access, workspace subpaths, network strictness, hosts, credential routes, MCP tools, budgets, depth, and TTL). Passing `--token <chain.json>` to `sandbox`, `broker`, or `mcp-guard` physically enforces the attenuated scope at the kernel and protocol layers.
- **Standalone CI-Verifiable Session Attestation (`enclave attest create|verify`):** Emits a hardware-signed **AgBOM** binding policy SHA-256, sandbox posture, delegation tree, pinned MCP digests, promoted `diffSha256`, git commit SHA, verified audit head, and biometric approval proofs. `enclave attest verify <bundle.json> --pubkey <b64>` requires zero host state and runs directly in CI/CD.

### 2. Tier 2 — Hardware-Enforced Custody

Keys and secrets that a same-UID process cannot use without a live human, because the private half never leaves the Apple Silicon Secure Enclave:

- **Secure Enclave SSH agent & Git signer (`enclave ssh`, `enclave git-sign`):** Non-exportable `.biometryCurrentSet` P-256 identity served over `ssh-agent.sock` and `gpg.ssh.program` (`SSHSIG` verified against macOS `/usr/bin/ssh-keygen -Y verify`). Silent on `git status`; prompts only when signing.
- **ECIES sealed secrets (`enclave secret`, `enclave run`):** `ECIES-P256 / HKDF-SHA256 / AES-256-GCM` profiles bound by AAD `(profile, keyName, hw)` with no `secret get` plaintext egress and dynamic-linker/interpreter hijack protection.
- **Mac↔Mac & iOS Peer Approvals (`enclave peer` + `ios/AgentEnclaveCompanion/`):** Mutually authenticated `_enclave._tcp` Bonjour/Tailscale transport with ephemeral P-256 ECDH + AES-256-GCM framing, authority-signed `PairedDeviceStore`, single-use replay tracking, fail-closed `RemoteEligibility` (requiring a real captured APFS `--snapshot` for `DELETE_RECURSIVE`), and an XcodeGen iOS SwiftUI + Live Activity scaffold sharing `PeerProtocol.swift` verbatim (`Foundation` + `CryptoKit` only).
- **Signed audit checkpoints (`enclave audit checkpoint|verify`):** Atomic `flock`-locked `(seq, headHash)` anchors that detect audit log truncation, wholesale replacement, and hardware downgrades.

### 3. Tier 1 — Opt-In Host Seatbelts (UX Amortisation)

Optional lightweight guards when running outside a sandbox (`SECURITY.md` documents their exact same-UID limits):

- `enclave exec --snapshot`, `enclave sudo setup` (Apple's official `/etc/pam.d/sudo_local`), scoped 15-minute `grant`s, opt-in agent hooks/shims (`enclave agents setup`), and `AgentEnclave.app` (monochrome menu-bar companion + Blast-Radius HUD).

---

### The anti-bloat kill list

`enclave` deliberately does **not** ship, and will not grow:

- no custom PAM `.so`, `SUDO_ASKPASS`, or password capture
- no custom MITM root CA certificate installed on your Mac
- no GUI password manager, browser autofill, or cloud vault
- no private Apple frameworks or entitlements
- no claim that Tier-1 shell hooks stop compiled binaries (use `enclave sandbox` for kernel containment, or a microVM for kernel-0day isolation)

---

## Install

macOS 13 or later, Apple Silicon.

**Homebrew:**

```bash
brew install matthewbmerino/tap/agent-enclave
```

**One-line installer** (verifies the SHA-256 checksum):

```bash
curl -fsSL https://raw.githubusercontent.com/matthewbmerino/agent-enclave/main/scripts/install.sh | bash -s -- --yes
```

**Build from source:**

```bash
git clone https://github.com/matthewbmerino/agent-enclave.git && cd agent-enclave && ./scripts/install.sh --from-source
```

## Setup

```bash
enclave setup                 # auto-detect Claude Code, Antigravity, Hermes, Codex & Cursor
enclave sudo setup            # Touch ID for sudo (Apple's official hook)
enclave ssh keygen            # Secure Enclave SSH identity, no private key on disk
enclave ssh setup-git         # print the git config for Touch ID signed commits
enclave test                  # fire a real Touch ID / Apple Watch sheet
enclave status                # hardware, hooks, secrets, grants, pause & away state
```

`setup` writes absolute binary paths into each agent's pre-tool hook config, backs up every file to `.bak-agent-enclave` before touching it, and preserves existing hooks (including `agent-lume`).

## What gets gated (and what stays silent)

Calibrated for **1–4 prompts a day**, not constant nagging.

- **Always silent (no Touch ID, no Secure Enclave call):** `git status`, `npm test`, `swift build`, `cargo check`, `curl … | jq`, and deletes of regenerable paths inside the current project (`rm -rf ./node_modules`, `rm -rf .build`).
- **Requires Touch ID / Apple Watch:** deletes escaping the workspace, `.git` destruction, `git reset --hard` / `git push --force`, destructive SQL, `terraform destroy`, `diskutil erase*`, `dd of=/dev/…`, `sudo`, `curl | sh`, writes to hardened paths (`~/.ssh/authorized_keys`, `.env`), and any command targeting the gate's own hooks or binary.
- **Never asks an empty room:** a locked screen, sleeping display, SSH/non-GUI session, or idle past the away threshold fails closed with exit `2`.

## CLI reference

```bash
enclave setup [claude|antigravity|hermes|codex|cursor ...] [--yes] [--dry-run] [--remove]
enclave check "<command>" [--cwd <dir>] [--agent <name>] [--dry-run]
enclave test
enclave status
enclave pause [--for 30m]            # Touch ID-gated, max 4h
enclave resume
enclave audit [--tail 20 | verify | checkpoint]
enclave hook --adapter <claude|antigravity|hermes|codex|cursor> [--dry-run]
enclave watchdog [--repair]
enclave snapshots [list | restore <id> | prune]
enclave shims [status | install | remove | gate -- <tool> <args...>]
enclave ssh [keygen | pubkey | agent [--socket <path>] [--reuse <sec>] | status | setup-git]
enclave git-sign -Y <sign|verify|find-principals> -n <namespace> -f <keyfile> [file]
enclave exec [--snapshot] [--observe] [--cwd <dir>] -- <command...>
enclave run --env <profile> [--cwd <dir>] [--dry-run] -- <command...>
enclave secret <set <profile> <KEY> | list [profile] | rm <profile> <KEY> [--dry-run]>
enclave grant [list | revoke | <workspace:delete|git:local|exec:snapshot> [--for <duration>] [--cwd <dir>]]
enclave sudo [status | setup | remove] [--dry-run] [--path <file>]
enclave peer <id | pair <uri> | list | unpair <id> | discover | listen [--port <N>] [--bonjour] | request --host <h:p> --device <id> [--snapshot] -- <cmd...>>
enclave policy <init [--preset <name>] [--path <file>] | sign <file> | verify <file> | show <file>>
enclave sandbox [--policy <file> | --preset <name>] [--token <chain.json>] [--backend seatbelt|container|auto] [--image <oci-ref>] [--ephemeral] [--network off|broker|unrestricted] [--cwd <dir>] [--dry-run] -- <cmd...>
enclave session <list | diff <id> | promote <id> [--dry-run] | discard <id>>
enclave broker [--policy <file> | --preset <name>] [--token <chain.json>] [--port <N>] [--dry-run]
enclave mcp-guard --server <name> [--policy <file> | --preset <name>] [--token <chain.json>] [--pin] [--dry-run] -- <mcp-server-cmd...>
enclave token <mint --policy <file> [--role <name>] [--for <dur>] [--out <file>] | verify <chain.json> [--pubkey <b64>] [--policy <file>] [--require-hardware]>
enclave delegate --token <parent.json> --role <name> [--read-only] [--drop-network] [--allow-path <rel>] [--allow-host <host>] [--allow-tool <s:t>] [--max-calls <N>] [--for <dur>] [--out <file>]
enclave attest <create --policy <file> [--session <id>] [--token <chain.json>] [--commit <sha>] [--out <file>] | verify <bundle.json> --pubkey <b64> [--policy <file>] [--require-hardware]>
enclave demo
enclave agents <setup|status|watchdog|shims> [...]
```

### Capability enclave, end to end

```bash
# 1. Create and Touch-ID-sign a repo policy
enclave policy init --preset dev-sandbox --path enclave.policy.json
enclave policy sign enclave.policy.json

# 2. Mint a root session capability and attenuate a read-only reviewer subagent
enclave token mint --policy enclave.policy.json --role coordinator --for 1h --out root.chain.json
enclave delegate --token root.chain.json --role reviewer --read-only --drop-network --out reviewer.chain.json

# 3. Run an agent completely permissionless inside an APFS CoW Seatbelt enclave
enclave sandbox --policy enclave.policy.json --ephemeral --network broker -- <agent-command>

# 4. Inspect diff (secret-scanned + .git hook-protected), Touch ID promote, and emit CI AgBOM
enclave session diff <session-id>
enclave session promote <session-id>
enclave attest create --policy enclave.policy.json --session <session-id> --token root.chain.json --out session.attest.json
enclave attest verify session.attest.json --pubkey <authority-pubkey-b64> --policy enclave.policy.json
```

### Sealed secrets, end to end

```bash
# Value comes from stdin — never argv, never echo.
printf '%s' "$OPENAI_API_KEY" | enclave secret set ci OPENAI_API_KEY

enclave secret list ci               # names and timestamps only
enclave run --env ci --dry-run -- npm test   # profile + command, nothing decrypted
enclave run --env ci -- npm test     # one Touch ID prompt, then the child runs
```

Names that could hijack the child process (`DYLD_*`, `LD_*`, `PATH`, `IFS`, `ENV`, `BASH_ENV`, `PROMPT_COMMAND`, `HOME`, `SHELL`, `USER`) are refused at seal time and again at unseal time.

## Security & honest boundaries

Read [`SECURITY.md`](SECURITY.md) for the Tier 2 threat model (ECDSA SSH/Git signing, ECIES sealed secrets, `.biometryCurrentSet` vs `.userPresence`, signed checkpoints), the Tier 1 limits, and the fail-closed matrix.

## Development

```bash
./scripts/build.sh --clean   # dist/agent-enclave + dist/enclave (0 warnings enforced)
./scripts/build_app.sh       # dist/AgentEnclave.app, ad-hoc signed (0 warnings)
./scripts/test.sh            # hermetic & live-kernel test suite (0 failures, 0 warnings)
./scripts/benchmark.sh       # reproducible Apple Silicon latency benchmarks
```

## License

MIT
