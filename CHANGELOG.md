# Changelog

All notable changes to `agent-enclave` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-19

Initial public release of `agent-enclave` (`enclave`) — native Swift, zero-dependency, hardware-backed sandbox and Secure Enclave boundary for AI coding agents on Apple Silicon.

### Included
- **Kernel & MicroVM Sandboxes (`policy`, `sandbox`, `session`):**
  - Declarative JSON policies (`dev-sandbox`, `readonly-audit`, `strict-airgap`) signed with your Secure Enclave authority key.
  - ~33 ms macOS Seatbelt (`/usr/bin/sandbox-exec`) containment returning kernel `EPERM` on `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/Library/Keychains`, and browser stores.
  - Optional disposable Linux microVM isolation via Apple's `container` CLI (`--backend container`) with monotonic policy strictness.
  - ~3 ms APFS `clonefile(2)` ephemeral workspaces with secret-leak scanning, `.git` hook-planting blocks, and Touch ID–gated diff promotion.
- **Zero-Secret Capability Broker (`broker`):**
  - Pure-Swift `Network.framework` loopback gateway issuing 256-bit phantom tokens inside the sandbox and swapping Secure Enclave–unsealed headers over direct-IP anti-DNS-rebinding TLS (zero custom MITM root CA), with secret scrubbing and post-DNS private/metadata IP SSRF blocking.
- **Deterministic MCP Firewall (`mcp-guard`):**
  - Stdio JSON-RPC 2.0 proxy pinning canonical tool schemas (`SHA-256`) behind your Secure Enclave key to kill mid-session rug-pull mutations (`-32002`), reject batch bypasses, and enforce default-deny policy + circuit breakers.
- **Multi-Agent Attenuation & CI Attestation (`token`, `delegate`, `attest`):**
  - Monotonic hardware-signed capability chains (`child ⊆ parent`) enforced at the kernel and broker boundaries.
  - Standalone `AgBOM` session receipts verifiable on Linux (`ubuntu-latest`) and macOS CI via `scripts/verify-agbom-ci.py` and `.github/actions/verify-agbom`.
- **Hardware-Enforced Custody (`ssh`, `git-sign`, `secret`, `run`, `peer`, `audit`):**
  - Non-exportable `.biometryCurrentSet` Secure Enclave SSH agent & `SSHSIG` Git commit signer, `ECIES-P256 / HKDF-SHA256 / AES-256-GCM` sealed secret profiles, mutually authenticated Mac↔Mac/iOS peer approval protocol, and signed audit checkpoints.
- **15-Second Live Proof (`enclave demo`) & Benchmarks (`scripts/benchmark.sh`):**
  - Zero-setup walkthrough verifying all 4 kernel and cryptographic boundaries in a disposable `/tmp` directory without touching host files.
