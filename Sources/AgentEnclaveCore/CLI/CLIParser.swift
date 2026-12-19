import Foundation
import Darwin

/// Verbs agent-enclave understands.
public enum CLIVerb: String, CaseIterable, Equatable {
    case setup
    case check
    case test
    case status
    case pause
    case resume
    case audit
    case hook
    case watchdog
    case snapshots
    case shims
    case ssh
    case gitSign = "git-sign"
    case exec
    case run
    case secret
    case grant
    case sudo
    case agents
    case peer
    case policy
    case sandbox
    case session
    case broker
    case mcpGuard = "mcp-guard"
    case token
    case delegate
    case attest
    case demo
    case help
    case version
}

public struct CLIOptions: Equatable {
    public var verb: CLIVerb
    public var positional: [String] = []
    public var agent: AdapterKind?
    public var cwd: String?
    public var binary: String?
    public var duration: String?
    public var tail: Int?
    public var tool: String?
    public var assumeYes = false
    public var dryRun = false
    public var remove = false
    public var verify = false
    public var repair = false
    /// `exec --snapshot`: capture an APFS clone of what the command may destroy.
    public var snapshot = false
    /// `exec --observe`: log and run without blocking.
    public var observe = false
    /// `ssh agent --socket <path>`.
    public var socket: String?
    /// `ssh agent --reuse <seconds>`, clamped to five minutes by Biometrics.
    public var reuse: Double?
    /// `sudo --path <file>`: an alternate sudo_local (tests use this).
    public var path: String?
    /// `run --env <profile>`: the sealed secret profile to unseal.
    public var env: String?
    /// `peer request --host <host:port>`: the approver's address.
    public var host: String?
    /// `peer listen --port <N>` / fallback port for `--host`.
    public var port: UInt16?
    /// `peer request --device <id>`: which paired device must approve.
    public var device: String?
    /// `peer listen --bonjour`: advertise `_enclave._tcp`.
    public var bonjour = false
    /// `--policy <file>`: a signed or unsigned enclave policy.
    public var policy: String?
    /// `--preset <name>`: readonly-audit, dev-sandbox or strict-airgap.
    public var preset: String?
    /// `sandbox --ephemeral`: run inside a throwaway APFS clone.
    public var ephemeral = false
    /// `sandbox --allow-unsigned`: explicitly opt in to an unsigned `--policy` draft.
    public var allowUnsigned = false
    /// `sandbox --network <off|broker|unrestricted>`.
    public var network: String?
    /// `sandbox --backend <seatbelt|container|auto>`.
    public var backend: String?
    /// `sandbox --image <oci-ref>`: OCI image for the Apple `container` microVM backend.
    public var image: String?
    /// `mcp-guard --server <name>`: logical MCP server name for policy & pin lookup.
    public var server: String?
    /// `mcp-guard --pin`: persist signed tool schema pins on first `tools/list`.
    public var pin = false
    /// `--token <file>`: a signed capability delegation chain (`CapabilityChain`).
    public var token: String?
    /// `--role <name>`: capability role (`coordinator`, `builder`, `reviewer`, `auditor`).
    public var role: String?
    /// `--pubkey <b64>`: standalone compressed P-256 public key for CI/CD verification.
    public var pubkey: String?
    /// `delegate --read-only`: drop workspace write permission in child token.
    public var readOnly = false
    /// `delegate --drop-network`: force child network mode to `off`.
    public var dropNetwork = false
    /// `delegate --allow-path <rel>`: repeatable relative workspace subpath prefix.
    public var allowPath: [String] = []
    /// `delegate --allow-host <host>`: repeatable allowed hostname subset.
    public var allowHost: [String] = []
    /// `delegate --allow-tool <server:tool>`: repeatable allowed MCP tool subset.
    public var allowTool: [String] = []
    /// `delegate --max-calls <N>`: cap tool calls for delegated child.
    public var maxCalls: Int?
    /// `--session <id>`: ephemeral session id to bind into a token or attestation.
    public var sessionId: String?
    /// `attest create --commit <sha>`: git commit SHA to bind into the attestation.
    public var commit: String?
    /// `--out <file>`: output path for minted/delegated tokens or attestation bundles.
    public var outFile: String?
    /// `--require-hardware`: reject software-signed capability tokens, attestations, or policies.
    public var requireHardware = false

    public init(verb: CLIVerb) {
        self.verb = verb
    }
}

public enum CLIError: Error, CustomStringConvertible, Equatable {
    case unknownVerb(String)
    case missingValue(String)
    case unknownOption(String)
    case invalidValue(String, String)
    case unknownAgent(String)

    public var description: String {
        switch self {
        case let .unknownVerb(verb): return "unknown command '\(verb)'"
        case let .missingValue(option): return "\(option) needs a value"
        case let .unknownOption(option): return "unknown option '\(option)'"
        case let .invalidValue(option, value): return "invalid value '\(value)' for \(option)"
        case let .unknownAgent(name): return "unknown agent '\(name)'"
        }
    }
}

public enum CLIParser {

    public static func parse(_ arguments: [String]) throws -> CLIOptions {
        guard let first = arguments.first else { return CLIOptions(verb: .help) }

        if first == "--help" || first == "-h" { return CLIOptions(verb: .help) }
        if first == "--version" || first == "-V" { return CLIOptions(verb: .version) }
        // When configured directly as `git config gpg.ssh.program /path/to/enclave`,
        // git invokes `<binary> -Y sign -n git -f <key> <file>` without a subcommand.
        if first == "-Y" {
            var gitOptions = CLIOptions(verb: .gitSign)
            gitOptions.positional = arguments
            return gitOptions
        }
        guard let verb = CLIVerb(rawValue: first) else {
            throw CLIError.unknownVerb(first)
        }

        var options = CLIOptions(verb: verb)
        var index = 0
        let rest = Array(arguments.dropFirst())

        // `git` invokes `gpg.ssh.program` with arbitrary `ssh-keygen` flags
        // (`-Y`, `-n`, `-f`, `-O`, `-s`...). Everything after the verb belongs
        // to ssh-keygen, verbatim.
        if verb == .gitSign {
            options.positional = rest
            return options
        }

        while index < rest.count {
            let argument = rest[index]

            // Everything after `--` is data, never an option. `shims gate -- rm -rf /x`
            // must hand `-rf` to the gate verbatim.
            if argument == "--" {
                options.positional.append(contentsOf: rest[(index + 1)...])
                break
            }

            func value(for option: String) throws -> String {
                if let equals = argument.firstIndex(of: "=") {
                    return String(argument[argument.index(after: equals)...])
                }
                guard index + 1 < rest.count else { throw CLIError.missingValue(option) }
                return rest[index + 1]
            }

            func rejectFlagValue(_ flag: String) throws {
                if let equals = argument.firstIndex(of: "=") {
                    let raw = String(argument[argument.index(after: equals)...])
                    throw CLIError.invalidValue(flag, raw)
                }
            }

            switch argument.split(separator: "=", maxSplits: 1).first.map(String.init) ?? argument {
            case "--agent", "-a":
                let raw = try value(for: "--agent")
                guard let resolved = AdapterKind.resolve(raw) else { throw CLIError.unknownAgent(raw) }
                options.agent = resolved
                index += argument.contains("=") ? 1 : 2

            case "--cwd":
                options.cwd = try value(for: "--cwd")
                index += argument.contains("=") ? 1 : 2

            case "--binary":
                options.binary = try value(for: "--binary")
                index += argument.contains("=") ? 1 : 2

            case "--for":
                options.duration = try value(for: "--for")
                index += argument.contains("=") ? 1 : 2

            case "--tail":
                let raw = try value(for: "--tail")
                guard let parsed = Int(raw), parsed >= 0 else { throw CLIError.invalidValue("--tail", raw) }
                options.tail = parsed
                index += argument.contains("=") ? 1 : 2

            case "--adapter":
                let raw = try value(for: "--adapter")
                guard let resolved = AdapterKind.resolve(raw) else { throw CLIError.unknownAgent(raw) }
                options.agent = resolved
                index += argument.contains("=") ? 1 : 2

            case "--yes", "-y":
                try rejectFlagValue("--yes")
                options.assumeYes = true
                index += 1

            case "--dry-run", "-n":
                try rejectFlagValue("--dry-run")
                options.dryRun = true
                index += 1

            case "--remove":
                try rejectFlagValue("--remove")
                options.remove = true
                index += 1

            case "--repair":
                try rejectFlagValue("--repair")
                options.repair = true
                index += 1

            case "--tool":
                options.tool = try value(for: "--tool")
                index += argument.contains("=") ? 1 : 2

            case "--verify":
                try rejectFlagValue("--verify")
                options.verify = true
                index += 1

            case "--snapshot":
                try rejectFlagValue("--snapshot")
                options.snapshot = true
                index += 1

            case "--observe":
                try rejectFlagValue("--observe")
                options.observe = true
                index += 1

            case "--socket":
                options.socket = try value(for: "--socket")
                index += argument.contains("=") ? 1 : 2

            case "--reuse":
                let raw = try value(for: "--reuse")
                guard let parsed = Double(raw), parsed >= 0 else {
                    throw CLIError.invalidValue("--reuse", raw)
                }
                options.reuse = parsed
                index += argument.contains("=") ? 1 : 2

            case "--path":
                options.path = try value(for: "--path")
                index += argument.contains("=") ? 1 : 2

            case "--env":
                options.env = try value(for: "--env")
                index += argument.contains("=") ? 1 : 2

            case "--host":
                options.host = try value(for: "--host")
                index += argument.contains("=") ? 1 : 2

            case "--port":
                let raw = try value(for: "--port")
                guard let parsed = UInt16(raw) else { throw CLIError.invalidValue("--port", raw) }
                options.port = parsed
                index += argument.contains("=") ? 1 : 2

            case "--device":
                options.device = try value(for: "--device")
                index += argument.contains("=") ? 1 : 2

            case "--bonjour":
                try rejectFlagValue("--bonjour")
                options.bonjour = true
                index += 1

            case "--policy":
                options.policy = try value(for: "--policy")
                index += argument.contains("=") ? 1 : 2

            case "--preset":
                let raw = try value(for: "--preset")
                guard PolicyPreset(rawValue: raw) != nil else {
                    throw CLIError.invalidValue("--preset", raw)
                }
                options.preset = raw
                index += argument.contains("=") ? 1 : 2

            case "--network":
                let raw = try value(for: "--network")
                guard SandboxNetworkMode(rawValue: raw) != nil else {
                    throw CLIError.invalidValue("--network", raw)
                }
                options.network = raw
                index += argument.contains("=") ? 1 : 2

            case "--backend":
                let raw = try value(for: "--backend")
                guard SandboxBackendKind(rawValue: raw) != nil else {
                    throw CLIError.invalidValue("--backend", raw)
                }
                options.backend = raw
                index += argument.contains("=") ? 1 : 2

            case "--image":
                let raw = try value(for: "--image")
                guard EnclavePolicy.isValidContainerImage(raw) else {
                    throw CLIError.invalidValue("--image", raw)
                }
                options.image = raw
                index += argument.contains("=") ? 1 : 2

            case "--ephemeral":
                try rejectFlagValue("--ephemeral")
                options.ephemeral = true
                index += 1

            case "--allow-unsigned":
                try rejectFlagValue("--allow-unsigned")
                options.allowUnsigned = true
                index += 1

            case "--server":
                options.server = try value(for: "--server")
                index += argument.contains("=") ? 1 : 2

            case "--pin":
                try rejectFlagValue("--pin")
                options.pin = true
                index += 1

            case "--token":
                options.token = try value(for: "--token")
                index += argument.contains("=") ? 1 : 2

            case "--role":
                options.role = try value(for: "--role")
                index += argument.contains("=") ? 1 : 2

            case "--pubkey":
                options.pubkey = try value(for: "--pubkey")
                index += argument.contains("=") ? 1 : 2

            case "--read-only":
                try rejectFlagValue("--read-only")
                options.readOnly = true
                index += 1

            case "--drop-network":
                try rejectFlagValue("--drop-network")
                options.dropNetwork = true
                index += 1

            case "--allow-path":
                options.allowPath.append(try value(for: "--allow-path"))
                index += argument.contains("=") ? 1 : 2

            case "--allow-host":
                options.allowHost.append(try value(for: "--allow-host"))
                index += argument.contains("=") ? 1 : 2

            case "--allow-tool":
                options.allowTool.append(try value(for: "--allow-tool"))
                index += argument.contains("=") ? 1 : 2

            case "--max-calls":
                let raw = try value(for: "--max-calls")
                guard let parsed = Int(raw), parsed >= 0 else {
                    throw CLIError.invalidValue("--max-calls", raw)
                }
                options.maxCalls = parsed
                index += argument.contains("=") ? 1 : 2

            case "--session":
                options.sessionId = try value(for: "--session")
                index += argument.contains("=") ? 1 : 2

            case "--commit":
                options.commit = try value(for: "--commit")
                index += argument.contains("=") ? 1 : 2

            case "--out":
                options.outFile = try value(for: "--out")
                index += argument.contains("=") ? 1 : 2

            case "--require-hardware":
                try rejectFlagValue("--require-hardware")
                options.requireHardware = true
                index += 1

            default:
                if argument.hasPrefix("-") && argument != "-" {
                    throw CLIError.unknownOption(argument)
                }
                options.positional.append(argument)
                index += 1
            }
        }

        if verb == .audit, options.positional.first == "verify" {
            options.verify = true
            options.positional.removeFirst()
        }
        return options
    }

    public static let usageText = """
    agent-enclave — Secure Enclave safety layer for AI agents

    Your agent runs at full speed. Destructive commands need your thumb.

    USAGE
      agent-enclave setup [claude|antigravity|hermes|codex|cursor ...] [--yes] [--dry-run]
                          [--remove] [--binary <path>]
      agent-enclave check <command> [--cwd <dir>] [--agent <name>] [--dry-run]
      agent-enclave test
      agent-enclave status
      agent-enclave pause [--for <duration>]     # 15m, 30m, 2h — default 30m, max 4h
      agent-enclave resume                      # re-arm immediately, no prompt
      agent-enclave audit [--tail <N> | verify | checkpoint]
      agent-enclave hook --adapter <claude|antigravity|hermes|codex|cursor> [--dry-run]
      agent-enclave watchdog [--repair]
      agent-enclave snapshots [list | restore <id> | prune]
      agent-enclave shims [status | install | remove | gate -- <tool> <args...>]
      agent-enclave ssh [keygen | pubkey | agent [--socket <path>] [--reuse <sec>] | status | setup-git]
      agent-enclave git-sign -Y <sign|verify|find-principals> -n <namespace> -f <keyfile> [file]
      agent-enclave exec [--snapshot] [--observe] [--cwd <dir>] -- <command...>
      agent-enclave run --env <profile> [--cwd <dir>] [--dry-run] -- <command...>
      agent-enclave secret <set <profile> <KEY> | list [profile] | rm <profile> <KEY> [--dry-run]>
      agent-enclave grant [list | revoke | <workspace:delete|git:local|exec:snapshot>
                          [--for <duration>] [--cwd <dir>]]
      agent-enclave sudo [status | setup | remove] [--dry-run] [--path <file>]
      agent-enclave agents <setup|status|watchdog|shims> [...]
      agent-enclave peer <id | pair <uri> | list | unpair <deviceId> | discover |
                          listen [--port <N>] [--bonjour] |
                          request --host <host:port> --device <id> [--snapshot] -- <command...>>
      agent-enclave policy <init [--preset <readonly-audit|dev-sandbox|strict-airgap>] [--path <file>] |
                            sign <file> [--dry-run] | verify <file> | show <file>>
      agent-enclave sandbox [--policy <file> [--allow-unsigned] | --preset <name>]
                            [--token <chain.json>] [--backend <seatbelt|container|auto>]
                            [--image <oci-ref>] [--network <off|broker|unrestricted>]
                            [--ephemeral] [--dry-run] [--cwd <dir>] -- <command...>
      agent-enclave session <list | diff <id> | promote <id> [--dry-run] | discard <id>>
      agent-enclave broker [--policy <file> [--allow-unsigned] | --preset <name>]
                           [--token <chain.json>] [--port <N>] [--dry-run]
      agent-enclave mcp-guard --server <name> [--policy <file> [--allow-unsigned] | --preset <name>]
                              [--token <chain.json>] [--pin] [--dry-run] -- <mcp-server-cmd...>
      agent-enclave token <mint --policy <file> [--role coordinator] [--for 1h] [--session <id>]
                                [--out <file>] [--allow-unsigned] [--dry-run] |
                           verify <chain.json> [--pubkey <b64>] [--policy <file>] [--require-hardware]>
      agent-enclave delegate --token <parent.json> --role <name> [--read-only] [--drop-network]
                             [--allow-path <rel>] [--allow-host <host>] [--allow-tool <server:tool>]
                             [--max-calls <N>] [--for <duration>] [--out <file>] [--dry-run]
      agent-enclave attest <create --policy <file> [--session <id>] [--token <chain.json>]
                                   [--commit <sha>] [--out <file>] [--allow-unsigned] [--dry-run] |
                            verify <bundle.json> --pubkey <b64> [--policy <file>] [--require-hardware]>
      agent-enclave demo                        # 15-second live sandbox, secret-strip & AgBOM walkthrough
      agent-enclave help
      agent-enclave version

    NOTES
      setup --remove always asks for Touch ID, so an agent cannot quietly disable
      the gate. Everything is stored under ~/.cache/agent-enclave (override with
      AGENT_ENCLAVE_STATE_DIR).

      watchdog reports whether each installed agent still has its agent-enclave
      hook; --repair re-wires any that drifted or went missing.

      snapshots keeps APFS clone copies of what a command is about to destroy, so
      `snapshots restore <id>` puts the files back.

      shims installs agent-scoped PATH wrappers for rm, git, terraform and kubectl.
      Outside an agent session they exec the real binary untouched; inside one the
      gate decides. `shims gate -- <tool> <args...>` is what the shim calls.

      ssh serves a pure-Swift ssh-agent whose only identities are Secure Enclave
      keys; `ssh setup-git` prints the git config that makes commits Touch ID
      signed. git-sign is a drop-in gpg.ssh.program for `git`.

      exec runs one command behind the gate, optionally snapshotting first.
      `--observe` logs what would have been challenged without blocking.

      secret seals credentials with an ECIES-P256-HKDF-SHA256-AES256GCM envelope
      keyed by the Secure Enclave. `secret set` reads the value from stdin (never
      argv), `secret list` shows names only, and there is no `secret get`: values
      are only ever injected by `run`.

      run unseals `--env <profile>` with one Touch ID prompt and hands the values
      straight to the child process environment. Nothing touches disk, argv, or
      the audit log. `--dry-run` prints the profile, key names and command only.

      grant mints a short-lived, workspace-scoped grant (15 minutes maximum) so
      routine work does not prompt on every command.

      sudo toggles Apple's official sudo_local Touch ID hook, backup-first and
      idempotent. `agents` groups the per-agent setup verbs under one name.

      peer pairs Macs over `_enclave._tcp` with mutually authenticated ephemeral
      ECDH and AES-256-GCM framing. `peer id` prints this Mac's pairing URI,
      `peer pair <uri>` stores the other Mac's pinned key behind Touch ID, and
      `peer listen` answers approval requests from paired Macs. `peer request`
      asks a paired Mac to approve one command; irreversible classes
      (DISK_DESTRUCT, SELF_TARGET, PRIV_ESC, RCE_PIPE) are never approvable
      remotely, and recursive deletes only with --snapshot.

      policy is the fail-closed description of a sandboxed session: filesystem,
      network, credential routes, MCP rules, budgets and quorum. `policy init`
      writes a preset, `policy sign` binds it to the authority key with Touch ID,
      and `policy verify` exits 2 on a tampered or unsigned file.

      sandbox runs one command inside Seatbelt with a generated profile: writes
      are denied except the workspace (and only when the policy allows it), the
      home secret stores are always denied, and the environment is rebuilt from
      an allowlist so loaded credentials never reach the child. `--ephemeral`
      runs inside an APFS clone instead; review it with `session diff` and land
      it with `session promote` (which refuses on detected secrets and never
      copies .git).

      broker runs a loopback-only (127.0.0.1) Zero-Secret Capability Broker:
      Mode A reverse-proxies `/u/<route>/<path>` and injects sealed credentials
      strictly in memory (never exposed to the sandbox, with redirects disabled
      and secrets scrubbed from responses); Mode B serves a strict HTTPS CONNECT
      domain allowlist with post-DNS SSRF blocking.

      mcp-guard wraps any stdio MCP server with deterministic JSON-RPC 2.0 tool
      policy (default-deny), canonical tool-schema SHA-256 rug-pull pinning
      signed by the authority key (`--pin`), and consecutive-error/rate circuit
      breakers.

      token & delegate manage cryptographically chained object-capability tokens
      with mathematical monotonic attenuation (`child ⊆ parent`): `token mint`
      creates a root capability behind Touch ID, `delegate` strictly narrows it
      for subagents (never widening writes, paths, network, hosts, tools,
      budgets, depth, or expiry), and `sandbox --token <chain.json>` physically
      enforces the attenuated scope inside Seatbelt.

      attest creates and verifies standalone, CI/CD-verifiable AgBOM execution
      attestation bundles binding policy hash, optional ephemeral diff digest,
      git commit SHA, delegation chain, pinned MCP tool schemas, and audit head
      under a P-256 signature verifiable with only `--pubkey <b64>`.
    """
}
