import Foundation
import Darwin

// Phase 3A verbs: `policy`, `sandbox`, and `session`. All of the new CLI logic
// lives here so `Runner.swift` only gains three dispatch cases.

extension Runner {

    // MARK: - policy

    func runPolicy(_ options: CLIOptions) -> Int32 {
        let action = options.positional.first ?? "show"
        switch action {
        case "init": return runPolicyInit(options)
        case "sign": return runPolicySign(options)
        case "verify": return runPolicyVerify(options)
        case "show": return runPolicyShow(options)
        default:
            err("agent-enclave: unknown policy action '\(action)' — use init, sign, verify, or show")
            return 2
        }
    }

    private func policyURL(_ raw: String) -> URL {
        URL(fileURLWithPath: (raw as NSString).expandingTildeInPath)
    }

    private func policyPreset(_ raw: String?) -> PolicyPreset? {
        PolicyPreset(rawValue: raw ?? PolicyPreset.devSandbox.rawValue)
    }

    private func presetList() -> String {
        PolicyPreset.allCases.map { $0.rawValue }.joined(separator: ", ")
    }

    private func describePolicyError(_ error: Error) -> String {
        if let policyError = error as? EnclavePolicyError { return policyError.description }
        if let sandboxError = error as? SandboxError { return sandboxError.description }
        return error.localizedDescription
    }

    private func writePolicyFile(_ data: Data, to url: URL) throws {
        let parent = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: parent,
            withIntermediateDirectories: true
        )
        let tempPath = parent.path + "/.\(url.lastPathComponent).\(getpid()).\(UInt32.random(in: 0...UInt32.max)).tmp"
        let descriptor = open(tempPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard descriptor >= 0 else {
            throw SandboxError.ioFailure("cannot create \(url.path)")
        }
        var published = false
        defer {
            close(descriptor)
            if !published { _ = unlink(tempPath) }
        }
        try EphemeralWorkspaceStore.writeAll(data, to: descriptor, label: url.lastPathComponent)
        guard fchmod(descriptor, 0o600) == 0 else {
            throw SandboxError.ioFailure("cannot set permissions on \(url.path)")
        }
        guard fsync(descriptor) == 0 else {
            throw SandboxError.ioFailure("cannot flush \(url.path)")
        }
        guard rename(tempPath, url.path) == 0 else {
            throw SandboxError.ioFailure("cannot publish \(url.path)")
        }
        published = true
    }

    private func sandboxAuditLog() -> AuditLog {
        AuditLog(stateDir: stateDirectory) {
            SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
        }
    }

    private static func formattedTime(_ epoch: Double) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "MM-dd HH:mm:ss"
        return formatter.string(from: Date(timeIntervalSince1970: epoch))
    }

    private func policyFileArgument(_ options: CLIOptions) -> String? {
        options.positional.dropFirst().first ?? options.policy
    }

    private func runPolicyInit(_ options: CLIOptions) -> Int32 {
        guard let preset = policyPreset(options.preset) else {
            err("agent-enclave: unknown preset '\(options.preset ?? "")' — use \(presetList())")
            return 2
        }
        let url = policyURL(options.policy ?? options.path ?? "enclave.policy.json")
        if FileManager.default.fileExists(atPath: url.path) && !options.assumeYes {
            err("agent-enclave: \(url.path) already exists — pass --yes to overwrite")
            return 2
        }
        let policy = EnclavePolicy.preset(preset)
        do {
            try policy.validate()
        } catch {
            err("agent-enclave: the \(preset.rawValue) preset is invalid — \(error)")
            return 2
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        guard let data = try? encoder.encode(policy) else {
            err("agent-enclave: could not encode the policy")
            return 2
        }
        do {
            try writePolicyFile(data, to: url)
        } catch {
            err("agent-enclave: could not write \(url.path) — \(error.localizedDescription)")
            return 2
        }
        out("policy: wrote \(preset.rawValue) to \(url.path)")
        if let hash = policy.policySha256() { out("  sha256     \(hash)") }
        out("  next       agent-enclave policy sign \(url.path)")
        return 0
    }

    private func runPolicySign(_ options: CLIOptions) -> Int32 {
        guard let raw = policyFileArgument(options) else {
            err("agent-enclave: policy sign needs a file, e.g. `agent-enclave policy sign enclave.policy.json`")
            return 2
        }
        let url = policyURL(raw)
        let policy: EnclavePolicy
        var wasSigned = false
        do {
            let loaded = try SignedEnclavePolicy.loadPolicy(from: url)
            policy = loaded.policy
            wasSigned = loaded.signed != nil
        } catch {
            err("agent-enclave: \(describePolicyError(error))")
            return 2
        }
        do {
            try policy.validate()
        } catch {
            err("agent-enclave: refusing to sign an invalid policy — \(error)")
            return 2
        }

        if options.dryRun {
            out("policy: dry run — would sign \(url.lastPathComponent)\(wasSigned ? " (replacing existing signature)" : "")")
            if let hash = policy.policySha256() { out("  sha256     \(hash)") }
            out("  network    \(policy.network.mode.rawValue)")
            return 0
        }

        let key: SecureEnclaveKey
        do {
            key = try SecureEnclaveKey(kind: .authority, stateDir: stateDirectory)
        } catch {
            err("agent-enclave: could not open the authority key (\(error))")
            return 2
        }
        if wasSigned {
            out("policy: \(url.lastPathComponent) already carries a signature — replacing it")
        }

        let authority = LiveBiometricAuthority(
            stateDir: stateDirectory,
            awayIdleSeconds: Runner.awayIdleSeconds(environment: environment)
        )
        let outcome = authority.authorize(
            agentDisplayName: "agent-enclave",
            dangerVerb: "sign enclave policy \(policy.name)",
            command: "agent-enclave policy sign \(url.lastPathComponent) (\(policy.network.mode.rawValue))"
        )
        guard outcome.approved else {
            let reason = outcome.reason ?? .userDeclined
            sandboxAuditLog().append(
                event: "policy_sign",
                adapter: "policy",
                effectClass: "POLICY_SIGN",
                command: "policy sign \(policy.name) \(policy.policySha256() ?? "")",
                decision: "deny",
                reason: reason.rawValue
            )
            err("agent-enclave: not signed — \(reason.explanation) (\(reason.rawValue))")
            return 2
        }

        do {
            let signed = try SignedEnclavePolicy.sign(
                policy,
                using: key,
                authenticationContext: outcome.context
            )
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
            guard let data = try? encoder.encode(signed) else {
                throw EnclavePolicyError.signingFailed
            }
            try writePolicyFile(data, to: url)

            sandboxAuditLog().append(
                event: "policy_sign",
                adapter: "policy",
                effectClass: "POLICY_SIGN",
                command: "policy sign \(policy.name) \(policy.policySha256() ?? "")",
                decision: "allow",
                reason: signed.hardwareBacked ? "hardware" : "software"
            )
            out("policy: signed \(url.lastPathComponent)")
            if let hash = policy.policySha256() { out("  sha256     \(hash)") }
            out("  signer     \(signed.hardwareBacked ? "Secure Enclave" : "software key")")
            return 0
        } catch {
            err("agent-enclave: could not sign — \(describePolicyError(error))")
            return 2
        }
    }

    private func runPolicyVerify(_ options: CLIOptions) -> Int32 {
        guard let raw = policyFileArgument(options) else {
            err("agent-enclave: policy verify needs a file, e.g. `agent-enclave policy verify enclave.policy.json`")
            return 2
        }
        let url = policyURL(raw)

        // Always perform full cryptographic verification against the local
        // authority key, even when --dry-run is passed.
        let signed: SignedEnclavePolicy
        do {
            signed = try SignedEnclavePolicy.load(from: url)
        } catch {
            let detail = describePolicyError(error)
            sandboxAuditLog().append(
                event: "policy_verify",
                adapter: "policy",
                effectClass: "POLICY_VERIFY",
                command: "policy verify \(url.lastPathComponent)",
                decision: "deny",
                reason: detail
            )
            err("policy: \(detail)")
            return 2
        }
        guard let hash = signed.policy.policySha256() else {
            err("policy: could not hash the policy")
            return 2
        }

        let verdict = verifySignedPolicy(signed)
        out("policy: \(url.lastPathComponent) \(verdict.valid ? "valid" : "INVALID")")
        out("  sha256     \(hash)")
        out("  signed at  \(Runner.formattedTime(signed.signedAt))")
        out("  signer     \(signed.hardwareBacked ? "Secure Enclave" : "software key")")
        out("  checked    \(verdict.detail)")
        if !verdict.valid {
            sandboxAuditLog().append(
                event: "policy_verify",
                adapter: "policy",
                effectClass: "POLICY_VERIFY",
                command: "policy verify \(url.lastPathComponent) \(hash)",
                decision: "deny",
                reason: verdict.detail
            )
            return 2
        }
        return 0
    }

    private func runPolicyShow(_ options: CLIOptions) -> Int32 {
        guard let raw = policyFileArgument(options) else {
            err("agent-enclave: policy show needs a file, e.g. `agent-enclave policy show enclave.policy.json`")
            return 2
        }
        let url = policyURL(raw)
        let policy: EnclavePolicy
        let signed: SignedEnclavePolicy?
        do {
            let loaded = try SignedEnclavePolicy.loadPolicy(from: url)
            policy = loaded.policy
            signed = loaded.signed
        } catch {
            err("agent-enclave: \(describePolicyError(error))")
            return 2
        }

        out("agent-enclave policy \(url.lastPathComponent)")
        out("")
        out("  name         \(policy.name)")
        out("  version      \(policy.v)")
        out("  sha256       \(policy.policySha256() ?? "unavailable")")
        out("  filesystem   workspace-write \(policy.filesystem.allowWorkspaceWrite ? "on" : "off")"
            + ", ephemeral \(policy.filesystem.ephemeralByDefault ? "on" : "off")"
            + ", \(policy.filesystem.deniedReadPaths.count) denied path(s)")
        out("  network      \(policy.network.mode.rawValue)"
            + (policy.network.allowedHosts.isEmpty ? "" : " (\(policy.network.allowedHosts.count) host(s))"))
        out("  credentials  \(policy.credentials.count) route(s)")
        out("  mcp          default \(policy.mcp.defaultAction), schema pinning \(policy.mcp.pinToolSchemas ? "on" : "off")"
            + ", \(policy.mcp.rules.count) rule(s)")
        out("  budgets      \(policy.budgets.maxDurationSeconds)s, \(policy.budgets.maxToolCalls) tool calls"
            + ", \(policy.budgets.maxEgressBytes) egress bytes, \(policy.budgets.maxConsecutiveErrors) consecutive errors")
        out("  sandbox      \(policy.sandbox.backend), \(policy.sandbox.passthroughEnv.count) env passthrough(s)")
        out("  quorum       \(policy.quorum.requiredApprovals) approval(s)"
            + (policy.quorum.allowedPeerIds.isEmpty ? "" : ", \(policy.quorum.allowedPeerIds.count) peer(s)"))

        if let signed {
            let status = signed.signature == nil
                ? "missing"
                : "present (unverified — run policy verify)"
            out("  signature    \(status)"
                + ", \(signed.hardwareBacked ? "Secure Enclave" : "software")"
                + ", signed \(Runner.formattedTime(signed.signedAt))")
        } else {
            out("  signature    unsigned — run `agent-enclave policy sign \(url.lastPathComponent)`")
        }
        return 0
    }

    // MARK: - sandbox

    func runSandbox(_ options: CLIOptions) -> Int32 {
        let words = options.positional
        guard !words.isEmpty else {
            err("agent-enclave: sandbox needs a command, e.g. `agent-enclave sandbox --preset dev-sandbox -- make test`")
            return 2
        }
        guard !words[0].hasPrefix("-"), !words[0].contains("=") else {
            err("agent-enclave: command '\(words[0])' cannot start with '-' or contain '='")
            return 2
        }
        if options.policy != nil && options.preset != nil {
            err("agent-enclave: --policy and --preset cannot be used together")
            return 2
        }

        var policy: EnclavePolicy
        var signed: SignedEnclavePolicy?
        var source = "preset:\(PolicyPreset.devSandbox.rawValue)"
        if let raw = options.policy {
            let url = policyURL(raw)
            do {
                let loaded = try SignedEnclavePolicy.loadPolicy(from: url)
                policy = loaded.policy
                signed = loaded.signed
            } catch {
                let detail = describePolicyError(error)
                sandboxAuditLog().append(
                    event: "policy_verify",
                    adapter: "sandbox",
                    effectClass: "POLICY_VERIFY",
                    command: "sandbox --policy \(url.lastPathComponent)",
                    decision: "deny",
                    reason: detail
                )
                err("agent-enclave: \(detail)")
                return 2
            }
            source = url.path
            if let signedPolicy = signed, signedPolicy.signature != nil {
                let verdict = verifySignedPolicy(signedPolicy)
                guard verdict.valid else {
                    sandboxAuditLog().append(
                        event: "policy_verify",
                        adapter: "sandbox",
                        effectClass: "POLICY_VERIFY",
                        command: "sandbox --policy \(url.lastPathComponent)",
                        decision: "deny",
                        reason: verdict.detail
                    )
                    err("agent-enclave: refusing to run — the signed policy failed verification (\(verdict.detail))")
                    return 2
                }
            } else {
                guard options.allowUnsigned else {
                    sandboxAuditLog().append(
                        event: "policy_verify",
                        adapter: "sandbox",
                        effectClass: "POLICY_VERIFY",
                        command: "sandbox --policy \(url.lastPathComponent)",
                        decision: "deny",
                        reason: "unsigned_policy"
                    )
                    err("agent-enclave: refusing to run unsigned policy '\(url.lastPathComponent)' — sign it with `agent-enclave policy sign` or pass --allow-unsigned")
                    return 2
                }
                signed = nil
                out("sandbox: \(url.lastPathComponent) is unsigned — running with --allow-unsigned")
            }
        } else if let preset = policyPreset(options.preset) {
            policy = EnclavePolicy.preset(preset)
            source = "preset:\(preset.rawValue)"
        } else {
            err("agent-enclave: unknown preset '\(options.preset ?? "")' — use \(presetList())")
            return 2
        }

        do {
            try policy.validate()
        } catch {
            err("agent-enclave: \(error)")
            return 2
        }

        let governingPolicyHash = policy.policySha256() ?? ""
        var verifiedLeafToken: EnclaveCapabilityToken?
        var allowedWriteSubpaths: [String] = []
        if let rawToken = options.token {
            let tokenURL = policyURL(rawToken)
            let chain: CapabilityChain
            do {
                chain = try CapabilityChain.load(from: tokenURL)
            } catch {
                let detail = (error as? CapabilityTokenError)?.description ?? error.localizedDescription
                sandboxAuditLog().append(
                    event: "sandbox_token",
                    adapter: "sandbox",
                    effectClass: "TOKEN_VERIFY",
                    command: "sandbox --token \(tokenURL.lastPathComponent)",
                    decision: "deny",
                    reason: detail
                )
                err("agent-enclave: \(detail)")
                return 2
            }
            guard let key = SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDirectory),
                  let pubkey = key.publicKeyData?.base64EncodedString() else {
                sandboxAuditLog().append(
                    event: "sandbox_token",
                    adapter: "sandbox",
                    effectClass: "TOKEN_VERIFY",
                    command: "sandbox --token \(tokenURL.lastPathComponent)",
                    decision: "deny",
                    reason: "missing_authority_key"
                )
                err("agent-enclave: refusing to run — no local authority key exists to verify capability token")
                return 2
            }
            do {
                let leaf = try CapabilityAttenuator.verifyChain(
                    chain,
                    publicKeyBase64: pubkey,
                    requireHardware: key.hardwareBacked,
                    expectedPolicySha256: governingPolicyHash
                )
                verifiedLeafToken = leaf
                allowedWriteSubpaths = leaf.scope.allowedPaths
                policy = CapabilityAttenuator.applyToPolicy(policy, token: leaf)
            } catch {
                let detail = (error as? CapabilityTokenError)?.description ?? error.localizedDescription
                sandboxAuditLog().append(
                    event: "sandbox_token",
                    adapter: "sandbox",
                    effectClass: "TOKEN_VERIFY",
                    command: "sandbox --token \(tokenURL.lastPathComponent)",
                    decision: "deny",
                    reason: detail
                )
                err("agent-enclave: refusing to run — capability token verification failed (\(detail))")
                return 2
            }
        }

        if let raw = options.network {
            guard let requested = SandboxNetworkMode(rawValue: raw) else {
                err("agent-enclave: --network must be off, broker or unrestricted")
                return 2
            }
            let current = policy.network.mode
            // A signed policy or capability token is a promise; an override may
            // tighten it, never loosen it.
            if (signed != nil || verifiedLeafToken != nil) && requested.strictness > current.strictness {
                sandboxAuditLog().append(
                    event: "sandbox_network",
                    adapter: "sandbox",
                    effectClass: "POLICY_WIDEN",
                    command: "sandbox --network \(raw) (policy:\(current.rawValue))",
                    decision: "deny",
                    reason: "network_widen_refused"
                )
                err("agent-enclave: --network \(raw) would widen a signed policy or capability token (\(current.rawValue)) — refusing")
                return 2
            }
            if requested != current {
                out("sandbox: network \(current.rawValue) → \(requested.rawValue)")
            }
            policy.network.mode = requested
        }

        let policyBackend = SandboxBackendKind(rawValue: policy.sandbox.backend) ?? .seatbelt
        var effectiveBackend = policyBackend
        if let rawBackend = options.backend {
            guard let requested = SandboxBackendKind(rawValue: rawBackend) else {
                err("agent-enclave: --backend must be seatbelt, container, or auto")
                return 2
            }
            // A signed policy or capability token pins minimum isolation; a CLI
            // override may tighten (seatbelt -> container), never weaken.
            if (signed != nil || verifiedLeafToken != nil) && requested.strictness < policyBackend.strictness {
                sandboxAuditLog().append(
                    event: "sandbox_backend",
                    adapter: "sandbox",
                    effectClass: "POLICY_WIDEN",
                    command: "sandbox --backend \(rawBackend) (policy:\(policyBackend.rawValue))",
                    decision: "deny",
                    reason: "backend_weaken_refused"
                )
                err("agent-enclave: --backend \(rawBackend) would weaken a signed policy or capability token (\(policyBackend.rawValue)) — refusing")
                return 2
            }
            effectiveBackend = requested
            policy.sandbox.backend = requested.rawValue
        }

        var effectiveImage = policy.sandbox.containerImage
        if let cliImage = options.image {
            if (signed != nil || verifiedLeafToken != nil),
               let pinnedImage = policy.sandbox.containerImage,
               pinnedImage != cliImage {
                sandboxAuditLog().append(
                    event: "sandbox_backend",
                    adapter: "sandbox",
                    effectClass: "POLICY_WIDEN",
                    command: "sandbox --image \(cliImage) (policy:\(pinnedImage))",
                    decision: "deny",
                    reason: "image_override_refused"
                )
                err("agent-enclave: --image '\(cliImage)' cannot override a signed policy image ('\(pinnedImage)') — refusing")
                return 2
            }
            effectiveImage = cliImage
            policy.sandbox.containerImage = cliImage
        }

        var isDirectory: ObjCBool = false
        let rawCwd = options.cwd ?? FileManager.default.currentDirectoryPath
        let expandedCwd = SandboxProfileCompiler.expand(rawCwd, homeDir: homeDirectory)
        let origin: String
        if expandedCwd.hasPrefix("/") {
            origin = (expandedCwd as NSString).standardizingPath
        } else {
            let base = FileManager.default.currentDirectoryPath
            origin = ((base as NSString).appendingPathComponent(expandedCwd) as NSString).standardizingPath
        }
        guard FileManager.default.fileExists(atPath: origin, isDirectory: &isDirectory),
              isDirectory.boolValue else {
            err("agent-enclave: workspace '\(origin)' is not a directory")
            return 2
        }

        let ephemeral = options.ephemeral || policy.filesystem.ephemeralByDefault
        let policyHash = verifiedLeafToken != nil ? governingPolicyHash : (policy.policySha256() ?? "")

        if options.dryRun {
            let scratch = NSTemporaryDirectory() + "/agent-enclave-dryrun-\(getpid())"
            try? FileManager.default.createDirectory(
                atPath: scratch,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            defer { try? FileManager.default.removeItem(atPath: scratch) }

            let resolvedBackend: any SandboxBackend
            do {
                resolvedBackend = try SandboxBackendResolver.resolve(
                    kind: effectiveBackend,
                    networkMode: policy.network.mode,
                    image: effectiveImage,
                    environment: environment
                )
            } catch {
                err("agent-enclave: \(describePolicyError(error))")
                return 2
            }

            let shell = words.map(Runner.shellQuote).joined(separator: " ")
            out("sandbox: dry run — nothing executed")
            out("  policy     \(source)")
            out("  sha256     \(policyHash)")
            out("  backend    \(resolvedBackend.name)\(effectiveBackend == .auto ? " (auto)" : "")")
            if let leaf = verifiedLeafToken {
                out("  token      role=\(leaf.role) depth=\(leaf.depth)/\(leaf.maxDepth) write=\(policy.filesystem.allowWorkspaceWrite ? "on" : "off")")
            }
            out("  workspace  \(origin)\(ephemeral ? " (would be cloned into an ephemeral session)" : "")")
            out("  network    \(policy.network.mode.rawValue)")
            out("  command    \(shell)")

            if let containerBackend = resolvedBackend as? AppleContainerBackend {
                let dryRequest = SandboxExecutionRequest(
                    policy: policy,
                    command: words,
                    workspacePath: origin,
                    stateDir: stateDirectory,
                    homeDir: homeDirectory,
                    inheritedEnvironment: environment,
                    allowedWorkspaceWriteSubpaths: allowedWriteSubpaths
                )
                do {
                    let prepared = try containerBackend.prepare(dryRequest)
                    out("  image      \(containerBackend.image)")
                    out("  env        stripped \(prepared.strippedEnvKeys.count) host variable(s)")
                    out("  invocation \(prepared.binaryPath) \(prepared.arguments.map(Runner.shellQuote).joined(separator: " "))")
                } catch {
                    err("agent-enclave: \(describePolicyError(error))")
                    return 2
                }
                return 0
            }

            let profile: String
            do {
                profile = try SandboxProfileCompiler.compile(
                    policy: policy,
                    workspacePath: origin,
                    tempDir: scratch,
                    stateDir: stateDirectory.path,
                    homeDir: homeDirectory,
                    allowedWorkspaceWriteSubpaths: allowedWriteSubpaths
                )
            } catch {
                err("agent-enclave: \(describePolicyError(error))")
                return 2
            }
            let (environmentPreview, stripped) = SeatbeltBackend.sanitizedEnvironment(
                from: environment,
                policy: policy,
                tempDir: scratch,
                homeDir: homeDirectory
            )
            out("  env        \(environmentPreview.count) variable(s), \(stripped.count) stripped")
            out("")
            out("  profile")
            for line in profile.split(separator: "\n").prefix(14) {
                out("    \(line)")
            }
            if profile.split(separator: "\n").count > 14 {
                out("    … \(profile.split(separator: "\n").count - 14) more line(s)")
            }
            return 0
        }

        let selectedBackend: any SandboxBackend
        do {
            selectedBackend = try SandboxBackendResolver.resolve(
                kind: effectiveBackend,
                networkMode: policy.network.mode,
                image: effectiveImage,
                environment: environment
            )
            if selectedBackend is AppleContainerBackend, policy.network.mode == .broker {
                throw SandboxError.executionFailed(
                    "container microVM backend currently supports --network off or --network unrestricted; "
                        + "use --backend seatbelt for host-loopback --network broker"
                )
            }
        } catch {
            err("agent-enclave: \(describePolicyError(error))")
            return 2
        }

        var session: EphemeralSessionManifest?
        var ephemeralStore: EphemeralWorkspaceStore?
        var runWorkspace = origin
        if ephemeral {
            let store = EphemeralWorkspaceStore(stateDir: stateDirectory, homeDir: homeDirectory)
            ephemeralStore = store
            do {
                let created = try store.create(
                    originPath: origin,
                    policyHash: policyHash,
                    presetName: policy.name,
                    homeDir: homeDirectory
                )
                session = created
                runWorkspace = created.workspacePath
            } catch {
                err("agent-enclave: could not create an ephemeral workspace — \(describePolicyError(error))")
                return 2
            }
        }

        let preview = words.map(Runner.shellQuote).joined(separator: " ")

        var ephemeralBroker: CapabilityBroker?
        var brokerEnv: [String: String] = [:]
        if policy.network.mode == .broker {
            guard let started = startLiveBroker(policy: policy, port: 0, commandPreview: preview) else {
                if let created = session {
                    try? ephemeralStore?.discard(sessionId: created.sessionId)
                }
                return 2
            }
            ephemeralBroker = started
            brokerEnv = BrokerEnvironment.variables(
                port: started.port,
                phantomToken: started.phantomToken,
                routes: policy.credentials
            )
        }
        defer { ephemeralBroker?.stop() }

        let request = SandboxExecutionRequest(
            policy: policy,
            command: words,
            workspacePath: runWorkspace,
            stateDir: stateDirectory,
            homeDir: homeDirectory,
            inheritedEnvironment: environment,
            brokerPort: ephemeralBroker?.port,
            originPath: ephemeral ? origin : nil,
            additionalEnvironment: brokerEnv,
            allowedWorkspaceWriteSubpaths: allowedWriteSubpaths
        )
        let result: SandboxExecutionResult
        do {
            result = try selectedBackend.run(request)
        } catch {
            if let created = session {
                try? ephemeralStore?.discard(sessionId: created.sessionId)
            }
            err("agent-enclave: \(describePolicyError(error))")
            return 2
        }

        let stoppedBrokerPort = ephemeralBroker?.port
        ephemeralBroker?.stop()

        var sandboxAuditReason = "exit:\(result.exitCode) backend:\(result.backend) policy:\(String(policyHash.prefix(12))) \(policy.network.mode.rawValue)"
        if let leaf = verifiedLeafToken {
            sandboxAuditReason += " role:\(leaf.role) depth:\(leaf.depth) token:\(leaf.tokenId)"
        }
        sandboxAuditLog().append(
            event: "sandbox_run",
            adapter: "sandbox",
            effectClass: "SANDBOX_RUN",
            command: preview,
            decision: "allow",
            reason: sandboxAuditReason
        )

        out("sandbox: \(result.backend) exited \(result.exitCode) in \(result.workspacePath)")
        if let brokerPort = stoppedBrokerPort {
            out("  broker     127.0.0.1:\(brokerPort) (stopped)")
        }
        if !result.strippedEnvKeys.isEmpty {
            out("  stripped   \(result.strippedEnvKeys.count) environment variable(s)")
        }
        if let session {
            out("")
            out("  session    \(session.sessionId) (\(session.status))")
            out("  review     agent-enclave session diff \(session.sessionId)")
            out("  promote    agent-enclave session promote \(session.sessionId)")
            out("  discard    agent-enclave session discard \(session.sessionId)")
        }
        return result.exitCode
    }

    private func verifySignedPolicy(_ signed: SignedEnclavePolicy) -> (valid: Bool, pinned: Bool, detail: String) {
        // Never trust an embedded signerPublicKeyBase64 without a local
        // trusted authority key — fail closed instead.
        guard let key = SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDirectory) else {
            return (false, false, "no local authority key exists (refusing untrusted embedded signer)")
        }
        let pinned = key.publicKeyData?.base64EncodedString() == signed.signerPublicKeyBase64
        let valid = signed.verify(using: key)
        return (valid, pinned, pinned ? "this Mac's authority key" : "signer is not this Mac's authority key")
    }

    // MARK: - session

    func runSession(_ options: CLIOptions) -> Int32 {
        let action = options.positional.first ?? "list"
        let store = EphemeralWorkspaceStore(stateDir: stateDirectory, homeDir: homeDirectory)

        switch action {
        case "list":
            let sessions = store.list()
            out("agent-enclave session")
            out("")
            guard !sessions.isEmpty else {
                out("  no ephemeral sessions")
                return 0
            }
            for manifest in sessions {
                out("  \(manifest.sessionId)  \(manifest.status)  \(Runner.formattedTime(manifest.createdAt))")
                out("      origin     \(manifest.originPath)")
                out("      preset     \(manifest.presetName)  policy:\(String(manifest.policyHash.prefix(12)))")
            }
            return 0

        case "diff":
            guard let id = options.positional.dropFirst().first else {
                err("agent-enclave: session diff needs a session id, e.g. `agent-enclave session diff s-123-abcd`")
                return 2
            }
            do {
                let manifest = try store.load(sessionId: id)
                let diff = try store.diff(sessionId: id)
                printWorkspaceDiff(diff, manifest: manifest)
                return 0
            } catch {
                err("agent-enclave: \(describePolicyError(error))")
                return 2
            }

        case "promote":
            guard let id = options.positional.dropFirst().first else {
                err("agent-enclave: session promote needs a session id, e.g. `agent-enclave session promote s-123-abcd`")
                return 2
            }
            let manifest: EphemeralSessionManifest
            let diff: WorkspaceDiff
            do {
                manifest = try store.load(sessionId: id)
                diff = try store.diff(sessionId: id)
            } catch {
                err("agent-enclave: \(describePolicyError(error))")
                return 2
            }
            printWorkspaceDiff(diff, manifest: manifest)

            guard manifest.status == EphemeralWorkspaceStore.statusActive else {
                err("agent-enclave: session \(id) is '\(manifest.status)', not active")
                return 2
            }
            if !diff.secretFindings.isEmpty {
                sandboxAuditLog().append(
                    event: "session_promote",
                    adapter: "session",
                    effectClass: "WORKSPACE_PROMOTE",
                    command: "session promote \(id) \(diff.diffSha256)",
                    decision: "deny",
                    reason: "secrets_detected:\(diff.secretFindings.count)"
                )
                err("agent-enclave: refusing to promote — \(diff.secretFindings.count) secret(s) detected in the clone")
                return 2
            }
            if options.dryRun {
                out("session: dry run — would promote \(diff.added.count + diff.modified.count) file(s)"
                    + " and delete \(diff.deleted.count) from \(manifest.originPath)")
                return 0
            }

            let authority = LiveBiometricAuthority(
                stateDir: stateDirectory,
                awayIdleSeconds: Runner.awayIdleSeconds(environment: environment)
            )
            let outcome = authority.authorize(
                agentDisplayName: "agent-enclave",
                dangerVerb: "promote \(diff.added.count + diff.modified.count) change(s), \(diff.deleted.count) deletion(s)",
                command: "agent-enclave session promote \(id) → \(manifest.originPath)"
            )
            guard outcome.approved else {
                let reason = outcome.reason ?? .userDeclined
                sandboxAuditLog().append(
                    event: "session_promote",
                    adapter: "session",
                    effectClass: "WORKSPACE_PROMOTE",
                    command: "session promote \(id) \(diff.diffSha256)",
                    decision: "deny",
                    reason: reason.rawValue
                )
                err("agent-enclave: not promoted — \(reason.explanation) (\(reason.rawValue))")
                return 2
            }
            do {
                let promoted = try store.promote(sessionId: id, expectedDiffSha256: diff.diffSha256)
                sandboxAuditLog().append(
                    event: "session_promote",
                    adapter: "session",
                    effectClass: "WORKSPACE_PROMOTE",
                    command: "session promote \(id) \(promoted.diffSha256)",
                    decision: "allow",
                    reason: "\(promoted.added.count)+/\(promoted.modified.count)~/\(promoted.deleted.count)-"
                )
                out("session: promoted \(promoted.added.count + promoted.modified.count) file(s)"
                    + ", deleted \(promoted.deleted.count), into \(promoted.originPath)")
                out("  diff       \(promoted.diffSha256)")
                return 0
            } catch {
                err("agent-enclave: could not promote — \(describePolicyError(error))")
                return 2
            }

        case "discard":
            guard let id = options.positional.dropFirst().first else {
                err("agent-enclave: session discard needs a session id, e.g. `agent-enclave session discard s-123-abcd`")
                return 2
            }
            do {
                _ = try store.load(sessionId: id)
                try store.discard(sessionId: id)
                let log = AuditLog(stateDir: stateDirectory) {
                    SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
                }
                log.append(
                    event: "session_discard",
                    adapter: "session",
                    command: "session discard \(id)",
                    decision: "allow"
                )
                out("session: discarded \(id)")
                return 0
            } catch {
                err("agent-enclave: \(describePolicyError(error))")
                return 2
            }

        default:
            err("agent-enclave: unknown session action '\(action)' — use list, diff, promote, or discard")
            return 2
        }
    }

    private func printWorkspaceDiff(_ diff: WorkspaceDiff, manifest: EphemeralSessionManifest) {
        out("session: \(diff.sessionId) (\(manifest.status))")
        out("  origin     \(manifest.originPath)")
        out("  workspace  \(manifest.workspacePath)")
        out("  added      \(diff.added.count)")
        for path in diff.added { out("    + \(path)") }
        out("  modified   \(diff.modified.count)")
        for path in diff.modified { out("    ~ \(path)") }
        out("  deleted    \(diff.deleted.count)")
        for path in diff.deleted { out("    - \(path)") }
        if !diff.blockedGitPaths.isEmpty {
            out("  blocked    \(diff.blockedGitPaths.count) .git path(s) — never promoted")
            for path in diff.blockedGitPaths { out("    ! \(path)") }
        }
        if !diff.secretFindings.isEmpty {
            out("  secrets    \(diff.secretFindings.count) finding(s) — promote will refuse")
            for finding in diff.secretFindings {
                out("    ! \(finding.relativePath):\(finding.line)  \(finding.rule)")
            }
        }
        out("  diff       \(diff.diffSha256)")
    }
}
