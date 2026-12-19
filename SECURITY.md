# Security Model — `agent-enclave`

`agent-enclave` is a local safety layer for AI agents that run with broad shell permissions (`--dangerously-skip-permissions`, YOLO mode). It has two distinct tiers, and it is honest about which one enforces what:

- **Tier 2 — hardware-enforced custody.** Private keys and sealed credentials live inside the Secure Enclave and cannot be used without a live human, even by a process running as you.
- **Tier 1 — zero-friction seatbelts.** Hooks, shims and short-lived grants that reduce accidental damage. They run as your UID, so they are **UX amortisation, never a security boundary** against hostile code.

---

## 1. Tier 2 — Hardware-enforced custody

### 1.1 Secure Enclave SSH agent & Git signer

- `enclave ssh keygen` creates a P-256 signing key with `SecureEnclave.P256.Signing.PrivateKey(accessControl:)`.
  - Default ACL: `[.privateKeyUsage, .biometryCurrentSet]` — Touch ID / Apple Watch only.
  - If no biometry is enrolled, it falls back to `[.privateKeyUsage, .userPresence]` (password allowed) and `enclave ssh keygen` prints the downgrade. It **never** creates an ACL-less Secure Enclave key when a presence policy was requested.
  - `.biometryCurrentSet` is invalidated by enrolling a new finger or resetting the passcode, so a passcode-only attacker cannot resurrect signing capability.
- The private key is a non-exportable Secure Enclave blob (`0600`) under `~/.cache/agent-enclave/keys/ssh.se.blob`. There is no `id_ed25519` or `id_ecdsa` file to copy. A full disk copy of your state directory yields the ability to *ask* the Secure Enclave to sign — subject to the same Touch ID check on the same machine — not the key.
- Signing is served over `ssh-agent.sock` (0700 directory, 0600 socket, `getpeereid` peer check). `enclave git-sign` produces OpenSSH `SSHSIG` signatures and is verified byte-for-byte against real `ssh-keygen -Y verify` in the test suite.
- Every signature is a decision, and every decision is written to the audit log. Requests to sign with a key blob that is not ours are rejected without prompting (mutation resistance).

**Not claimed:** the agent's parent shell can still use an already-running agent socket while your Touch ID session is warm. `enclave ssh agent --reuse` keeps that window explicit and capped at five minutes.

### 1.2 ECIES sealed secrets

`enclave secret set` and `enclave run --env` use a separate P-256 **key-agreement** key anchored in the Secure Enclave (`keys/secrets.se.blob`).

- Sealing uses the public key only, so adding a credential never prompts. It mints the agreement key on first use, and logs a `key_rotated` audit entry if an unreadable blob had to be replaced.
- Envelope: `ECIES-P256 / HKDF-SHA256 / AES-256-GCM`, version 1.
  - Salt: `enclave-ecies-v1|<profile>|<keyName>`
  - `sharedInfo`: ephemeral compressed point ‖ recipient compressed point
  - AAD: `enclave-ecies-v1|<profile>|<keyName>|<hw>`
  - 12-byte random GCM nonce, 16-byte tag, 32-byte derived key
- Binding is deliberate: rewriting `profile`, `keyName`, ciphertext, tag, nonce or the ephemeral point in `~/.cache/agent-enclave/secrets/<profile>.json` makes the envelope fail to open. A different agreement key cannot open it either.
- **No software downgrade under a hardware key.** If the agreement key is hardware-backed, an envelope written with `hw: false` is refused outright — that is the exact substitution an attacker with write access would attempt.
- **No plaintext egress.** There is no `secret get`. Unsealing happens in memory inside `enclave run --env <profile>`, uses a single Touch ID prompt for the whole profile (the authenticated `LAContext` is reused for every envelope), displays the exact injected key names on the Touch ID sheet so a planted name can never hide behind an opaque count, and injects values directly into the child `Process.environment`. The audit line records `event: secret_unseal`, `effectClass: SECRET_UNSEAL`, the profile, the key names, and the command preview — never a value.
- **Loader & interpreter hygiene.** `DYLD_*`, `LD_*`, `PERL5*`, `GIT_SSH*`, `GIT_EXEC*`, `GIT_CONFIG*`, `GIT_PROXY*`, `PATH`, `IFS`, `ENV`, `BASH_ENV`, `PROMPT_COMMAND`, `ZDOTDIR`, `FPATH`, `CDPATH`, `HOME`, `SHELL`, `USER`, `TMPDIR`, `NODE_OPTIONS`, `NODE_PATH`, `NODE_EXTRA_CA_CERTS`, `NPM_CONFIG_USERCONFIG`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `PYTHONUSERBASE`, `RUBYOPT`, `RUBYLIB`, `GEM_HOME`, `GEM_PATH`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, `CLASSPATH`, `EDITOR`, `VISUAL`, `PAGER`, `SSH_AUTH_SOCK`, `SSH_ASKPASS`, `SUDO_ASKPASS`, `OPENSSL_CONF`, `CURL_HOME`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, and proxy variables cannot be sealed as secret names, and are re-checked at unseal time before Touch ID is raised, because a "secret" that hijacks the dynamic linker, shell, or runtime interpreter would turn an approved `run` into code execution.
- Store permissions: `secrets/` is `0700`, each `<profile>.json` is `0600` and written atomically. The file contains ciphertext, nonces and public points only.

**Degraded mode:** with `AGENT_ENCLAVE_NO_SE=1`, on Intel, or under Rosetta, both key families fall back to software P-256 and `status` says so. In software mode the agreement key is a raw private key on disk, so anyone who can read the state directory can unwrap the store: treat it as tamper-evidence, not hardware custody.

### 1.3 Signed audit checkpoints

- `enclave audit checkpoint` first re-verifies the whole hash chain, then signs `ae-checkpoint-v1|<v>|<seq>|<headHash>|<createdAt>|<hw>` with the audit key and writes `audit.checkpoint.json` (0600, atomic).
- `enclave audit verify` accepts the checkpoint only if:
  - the signature verifies against the current audit key, and a hardware-backed key refuses a checkpoint whose `hw` flag is `false` (a software-sealed anchor is a downgrade, not a checkpoint);
  - `audit.jsonl` still has at least `seq` lines (silent truncation is caught);
  - the **raw bytes** of line `seq` still hash to `headHash` (whole-file replacement with valid-looking JSON is caught).
- Forward growth stays valid: new decisions may always be appended.
- **Honest scope of `audit.se`:** The `.audit` key's ACL is deliberately `.none` so background hooks blocked while you are away still record evidence without popping a Touch ID prompt. That means `audit.jsonl` signatures and `audit.checkpoint.json` catch **non-signing corruption, accidental truncation, and log bugs** — they do **not** defend against a deliberate same-UID adversary who can both invoke `.audit` signing and delete or rewrite local files. Pinning a checkpoint hash off-device is required to detect deliberate same-UID log forgery or deletion.
- `enclave audit checkpoint` refuses to anchor a chain that does not verify, and `enclave audit verify` returns `CHECKPOINT BROKEN` if a checkpoint is unsigned or if the audit key is missing.

---

## 2. Tier 1 — Seatbelts, and exactly what they are not

Hooks, shims, scoped grants, `sudo_local`, and `exec --snapshot` all run as your UID with no hardware in the loop. They stop *accidents*: a YOLO delete, a force-push, a dropped table, a `terraform destroy` typed by an over-eager agent.

They do **not** stop a determined local adversary, and they are not a sandbox:

- **Scoped grants** (`workspace:delete`, `git:local`, `exec:snapshot`) stand in for a Touch ID prompt only for reversible, local, in-workspace work. They never cover remote force-pushes, hardened paths, workspace escapes, or irreversible effect classes — those always prompt. A grant is convenience, and the code treats it as such.
- **PATH shims** only see commands that go through the shim directory. An absolute path (`/bin/rm`) or an unwired binary bypasses them.
- **Pre-tool hooks** only see the command text the host adapter hands over. A compiled binary, an interpreter invoked with a file the hook did not read, or an agent's upstream hook blind spot bypasses them.
- **`enclave sudo setup`** toggles Apple's official `pam_tid.so` line in `/etc/pam.d/sudo_local`, backup-first, idempotent, and removable. It does not install a PAM module and cannot change how `sudo` authenticates beyond that line.
- **`exec --snapshot`** clones targets with APFS `clonefile`. A snapshot is a recovery aid, not a backup: it lives on the same volume and can be pruned or deleted.

---

## 3. Capability Enclaves (Kernel & Protocol Boundaries)

When agents run inside `enclave sandbox`, `enclave broker`, `enclave mcp-guard`, and attenuated `enclave delegate` chains, enforcement shifts from Tier-1 shell heuristics to OS kernel and protocol boundaries:

- **macOS Seatbelt MACF confinement (`SandboxProfileCompiler` + `SeatbeltBackend`):** Enforced by the macOS kernel via `/usr/bin/sandbox-exec`, returning `EPERM` even to compiled C/Swift/Rust binaries attempting to read `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/Library/Keychains`, browser profiles, or `<stateDir>`, write outside the allowed workspace/subpaths (with `lstat(2)` symlink rejection on subpaths), bind sockets, or connect over IP/`AF_UNIX`/`mDNSResponder` under `network: off` (or any host/port other than `localhost:<brokerPort>` under `network: broker`). Children are spawned in an isolated process group (`POSIX_SPAWN_SETPGROUP`) and reaped (`kill(-pgid, SIGKILL)`) on exit.
- **APFS CoW Ephemeral Workspaces (`EphemeralWorkspaceStore`):** Clones the workspace with `clonefile(2)` (rejecting sensitive roots and ancestors such as `~/Library` or `~/.config`). Promotion pins `expectedDiffSha256` across Touch ID, locks `sessionDir` via `flock`, walks paths with `O_NOFOLLOW` `openat`/`fstatat`/`renameat`/`unlinkat`, blocks `.git`/`.GIT`/nested-`.git` hook/config writes, and runs a streaming NUL/UTF-8-resilient secret-leak scanner.
- **Zero-Secret Capability Broker (`CapabilityBroker`):** Loopback-only (`127.0.0.1`) with 256-bit constant-time phantom bearer tokens. Mode A reverse proxy dials the post-DNS-validated public IP directly via `Network.framework` TLS with explicit SNI (`sec_protocol_options_set_tls_server_name`, system CAs, zero custom root CA, redirects disabled, 10 MiB response cap, non-identity `Content-Encoding` rejected) and scrubs raw/URL-encoded/Base64/JSON-escaped secret forms from responses. Mode B `CONNECT` enforces exact hostname allowlists, port `443`, post-DNS private/metadata/IPv6-transition SSRF blocking, direct-IP dialing, idle/duration timers, and byte-budget circuit breakers.
- **MCP Firewall & Rug-Pull Pinning (`MCPGuardEngine`):** Rejects JSON-RPC batch arrays on both client and server sides, hashes the full canonical tool object (including `title`, `annotations`, `outputSchema`, `_meta`) into authority-signed `MCPPinStore` pins (`-32002` on mutation), gates `--pin` with Touch ID, enforces default-deny rules (`deny > prompt > allow`), and trips consecutive-error/rate circuit breakers.
- **Monotonic Capability Attenuation & AgBOM Attestation (`CapabilityToken` + `SessionAttestation`):** Cryptographic parent-hash chains mathematically enforce `child ⊆ parent` (write scope, subpaths, network strictness, hosts, routes, MCP tools, budgets, TTL, depth) and are enforced across `sandbox`, `broker`, and `mcp-guard`. Standalone `attest verify` validates AgBOM bundles in CI/CD with zero host state.

**Honest limits of `seatbelt` vs. hardware virtualization:** `sandbox-exec` is a deprecated-yet-active macOS MACF kernel boundary; it stops prompt-injected commands, scripts, dependencies, and compiled binaries inside the enclave, but does **not** claim to stop a macOS kernel 0-day sandbox escape or an unsandboxed same-UID process running *outside* the enclave on the host. For hostile untrusted code requiring full kernel isolation, run inside a dedicated VM or Apple `container` microVM.

---

## 4. What Tier-1 hooks alone do NOT stop

When running `agent-enclave` *only* as a Tier-1 pre-tool hook under your user UID (without `enclave sandbox`):

1. **Upstream agent hook blind spots.** Claude Code subagent `Bash` calls can bypass `PreToolUse` upstream (issue `#78970`); Claude Code `< 2.1.295` ignores `"onFailure": "block"`. On those versions a crashed or missing hook fails open.
2. **Compiled-binary and TOCTOU indirection.** An agent that writes C/Swift/Rust, compiles it and executes it bypasses shell-text inspection. Local script scans are subject to TOCTOU if the file changes between the hook check and execution.
3. **A hostile same-UID process.** It can launch an unwired agent (`claude --settings /tmp/empty.json`), rewrite unsigned local state, forge `audit.se`-signed audit lines/checkpoints (since `audit.se` uses ACL `.none`), or delete the whole state directory. Tier 2 still protects the **human-gated keys** (`authority.se`, `ssh.se`, `secrets.se`) — a hostile process cannot make the Secure Enclave sign SSH/Git, authorize an approval/pause/grant, or unwrap ECIES secrets without a live human — but it can deny service, forge Tier 1 state, and tamper with or delete local audit evidence. For full containment against hostile code, run the agent inside a VM or Apple `container`.

---

## 5. Fail-closed matrix

| Condition | Exit Code | Reason Code | Behavior |
|---|---:|---|---|
| Screen locked | `2` | `session_locked` | Immediate deny; `LAContext` never called |
| Display asleep | `2` | `display_asleep` | Immediate deny; `LAContext` never called |
| SSH / non-GUI session | `2` | `non_gui_session` | Immediate deny; never pops a sheet on the console |
| HID idle past away threshold | `2` | `user_absent` | Immediate deny |
| User cancels / Esc | `2` | `user_declined` | Deny + anti-retry message |
| Biometry failure / lockout | `2` | `biometry_failed` | Deny after password fallback fails |
| Prompt timeout (`150s`) | `2` | `la_timeout` | `ctx.invalidate()` + deny |
| `SIGTERM` / `SIGINT` mid-sheet | `128+sig` | — | `DispatchSource` invalidates the context before exit (no orphan sheet) |
| Tampered pause receipt | — | — | Ignored (gate stays armed) |
| Tampered sealed envelope | `2` | `tamper_suspected` | Nothing is decrypted, nothing runs |
| Missing / truncated / replaced audit log with a checkpoint | `2` | — | `audit verify` reports `CHECKPOINT BROKEN` |
| Unpaired / replayed / ineligible remote peer request | `2` | `not_paired` / `replay` / `not_eligible` | Denied & logged; `DISK_DESTRUCT`, `SELF_TARGET`, `PRIV_ESC`, `RCE_PIPE` never remote-eligible; `DELETE_RECURSIVE` requires real captured APFS `--snapshot` |
| Unexpected internal error | `2` | `internal_error` | Fail closed |

---

## 6. Concurrency & serialization

- `PromptLock` uses `flock(2)` on `~/.cache/agent-enclave/prompt.lock`; the kernel drops it atomically if a hook is `SIGKILL`ed (no stale lockfiles).
- `flock` guarantees mutual exclusion (one Touch ID sheet at a time), not strict FIFO fairness across waiting processes.
- An ancestor-PPID check prevents nested hook invocations from self-deadlocking.
- Key blobs are published with `temp + fsync + link(2)`, so two concurrent first runs cannot observe a partial key; the loser adopts the winner's blob.
- One `enclave run --env` unseals an entire profile under a single authenticated `LAContext`, so decrypting N secrets still costs one prompt.
