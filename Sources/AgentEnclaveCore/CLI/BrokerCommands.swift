import Foundation
import Darwin

// Phase 3B verbs: `broker` and `mcp-guard`, plus ephemeral broker startup for
// `sandbox --network broker`. Kept out of `Runner.swift` so dispatch stays small.

extension Runner {

    // MARK: - broker

    func runBroker(_ options: CLIOptions) -> Int32 {
        guard let loaded = loadPolicyForPhase3B(options, adapter: "broker") else {
            return 2
        }
        let policy = loaded.policy
        let policyHash = policy.policySha256() ?? ""
        let requestedPort = options.port ?? 0

        if options.dryRun {
            out("broker: dry run — nothing started")
            out("  policy     \(loaded.source)")
            out("  sha256     \(policyHash)")
            if let leaf = loaded.token {
                out("  token      role=\(leaf.role) depth=\(leaf.depth)/\(leaf.maxDepth) network=\(policy.network.mode.rawValue)")
            }
            out("  listen     127.0.0.1:\(requestedPort == 0 ? "ephemeral" : String(requestedPort))")
            out("  hosts      \(policy.network.allowedHosts.isEmpty ? "none" : policy.network.allowedHosts.joined(separator: ", "))")
            out("  routes     \(policy.credentials.count)")
            for route in policy.credentials {
                out("    /u/\(route.name) -> \(route.upstreamOrigin) [\(route.allowedMethods.joined(separator: ","))] profile=\(route.secretProfile):\(route.secretKey)\(route.requireTouchID ? " (touch-id)" : "")")
            }
            return 0
        }

        guard let broker = startLiveBroker(policy: policy, port: requestedPort, commandPreview: "broker (\(policy.name))") else {
            return 2
        }
        defer { broker.stop() }

        let envVars = BrokerEnvironment.variables(
            port: broker.port,
            phantomToken: broker.phantomToken,
            routes: policy.credentials
        )

        out("agent-enclave broker listening on http://127.0.0.1:\(broker.port)")
        out("  policy     \(loaded.source) (\(String(policyHash.prefix(12))))")
        out("  routes     \(policy.credentials.count)  connect-hosts \(policy.network.allowedHosts.count)")
        out("  token      \(broker.phantomToken)")
        out("")
        out("  exports:")
        for key in envVars.keys.sorted() {
            if let value = envVars[key] {
                out("    export \(key)=\(Runner.shellQuote(value))")
            }
        }
        out("")
        out("  press Ctrl-C to stop")

        let semaphore = DispatchSemaphore(value: 0)
        let queue = DispatchQueue(label: "com.agent-enclave.broker.signals")
        var sources: [DispatchSourceSignal] = []
        var previousHandlers: [Int32: sig_t?] = [:]

        for number in [SIGINT, SIGTERM] {
            previousHandlers[number] = signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: queue)
            source.setEventHandler {
                broker.stop()
                semaphore.signal()
            }
            source.resume()
            sources.append(source)
        }
        semaphore.wait()
        for source in sources { source.cancel() }
        for (number, handler) in previousHandlers {
            signal(number, handler)
        }
        broker.stop()
        return 0
    }

    // MARK: - mcp-guard

    func runMCPGuard(_ options: CLIOptions) -> Int32 {
        guard let serverName = options.server, !serverName.isEmpty else {
            err("agent-enclave: mcp-guard requires --server <name>, e.g. `agent-enclave mcp-guard --server filesystem -- npx ...`")
            return 2
        }
        guard MCPPinStore.isValidServerName(serverName) else {
            err("agent-enclave: \(MCPGuardError.invalidServerName(serverName).description)")
            return 2
        }

        let words = options.positional
        guard !words.isEmpty else {
            err("agent-enclave: mcp-guard needs a server command after `--`, e.g. `agent-enclave mcp-guard --server fs -- npx @modelcontextprotocol/server-filesystem .`")
            return 2
        }
        guard !words[0].hasPrefix("-"), !words[0].contains("=") else {
            err("agent-enclave: \(MCPGuardError.commandRejected(words[0]).description)")
            return 2
        }

        guard let loaded = loadPolicyForPhase3B(options, adapter: "mcp-guard") else {
            return 2
        }
        let policy = loaded.policy
        let policyHash = policy.policySha256() ?? ""

        if options.dryRun {
            let matchingRules = policy.mcp.rules.filter { $0.server == serverName || $0.server == "*" }
            let shell = words.map(Runner.shellQuote).joined(separator: " ")
            out("mcp-guard: dry run — nothing executed")
            out("  server     \(serverName)")
            out("  policy     \(loaded.source)")
            out("  sha256     \(policyHash)")
            if let leaf = loaded.token {
                out("  token      role=\(leaf.role) depth=\(leaf.depth)/\(leaf.maxDepth) tools=\(leaf.scope.allowedMCPTools.count)")
            }
            out("  default    \(policy.mcp.defaultAction)")
            out("  pinning    \(policy.mcp.pinToolSchemas ? "on" : "off")\(options.pin ? " (--pin save enabled)" : "")")
            out("  rules      \(matchingRules.count) matching rule(s)")
            out("  command    \(shell)")
            return 0
        }

        let audit = AuditLog(stateDir: stateDirectory) {
            SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
        }
        let pinStore = MCPPinStore(stateDir: stateDirectory)
        let authority = LiveBiometricAuthority(
            stateDir: stateDirectory,
            awayIdleSeconds: Runner.awayIdleSeconds(environment: environment),
            notifyViaAgentLume: environment["AGENT_ENCLAVE_NO_LUME"] != "1"
        )

        var pinKey: SecureEnclaveKey?
        if options.pin {
            do {
                pinKey = try SecureEnclaveKey(kind: .authority, stateDir: stateDirectory)
            } catch {
                err("agent-enclave: could not open authority key for --pin (\(error))")
                return 2
            }
        }

        let engine = MCPGuardEngine(
            serverName: serverName,
            policy: policy,
            pinStore: pinStore,
            auditLog: audit,
            autoPinOnFirstList: options.pin,
            autoPinKeyProvider: { pinKey },
            pinApprovalHandler: options.pin ? { server, pins in
                let toolNames = pins.map(\.name)
                let preview = toolNames.prefix(12).joined(separator: ", ")
                let suffix = toolNames.count > 12 ? " (+\(toolNames.count - 12) more)" : ""
                let outcome = authority.authorize(
                    agentDisplayName: "agent-enclave",
                    dangerVerb: "pin \(pins.count) MCP tool schema(s) for \(server)",
                    command: "mcp-guard --server \(server) --pin [\(preview)\(suffix)]"
                )
                return outcome.approved
            } : nil,
            approvalHandler: { server, tool, arguments in
                let summary = Runner.summarizeMCPArguments(arguments)
                let command = summary.isEmpty
                    ? "mcp-guard --server \(server) tools/call \(tool)"
                    : "mcp-guard --server \(server) tools/call \(tool) \(summary)"
                let outcome = authority.authorize(
                    agentDisplayName: "agent-enclave",
                    dangerVerb: "invoke MCP tool \(tool) on \(server)",
                    command: command
                )
                return outcome.approved
            }
        )

        let expandedCwd = options.cwd.map {
            SandboxProfileCompiler.expand($0, homeDir: homeDirectory)
        }
        let proxy = MCPStdioProxy(
            command: words,
            engine: engine,
            environment: environment,
            workingDirectory: expandedCwd
        )
        do {
            return try proxy.run()
        } catch {
            err("agent-enclave: \((error as? MCPGuardError)?.description ?? error.localizedDescription)")
            return 2
        }
    }

    // MARK: - Shared Helpers

    internal func startLiveBroker(
        policy: EnclavePolicy,
        port requestedPort: UInt16,
        commandPreview: String
    ) -> CapabilityBroker? {
        let audit = AuditLog(stateDir: stateDirectory) {
            SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
        }
        let authority = LiveBiometricAuthority(
            stateDir: stateDirectory,
            awayIdleSeconds: Runner.awayIdleSeconds(environment: environment),
            notifyViaAgentLume: environment["AGENT_ENCLAVE_NO_LUME"] != "1"
        )

        // Unseal every referenced sealed-secret profile once up front in memory,
        // retaining ONLY the exact `(profile, keyName)` pairs referenced by `policy.credentials`.
        var allowedKeysByProfile: [String: Set<String>] = [:]
        for route in policy.credentials {
            allowedKeysByProfile[route.secretProfile, default: []].insert(route.secretKey)
        }
        var unsealedByProfile: [String: [String: String]] = [:]
        let profiles = allowedKeysByProfile.keys.sorted()
        if !profiles.isEmpty {
            let store = SealedSecretStore(stateDir: stateDirectory, environment: environment)
            for profile in profiles {
                let result = store.unsealProfile(
                    profile: profile,
                    authority: authority,
                    auditLog: audit,
                    commandPreview: commandPreview,
                    notifyLume: environment["AGENT_ENCLAVE_NO_LUME"] != "1",
                    environment: environment
                )
                switch result {
                case let .success(values):
                    let allowedKeys = allowedKeysByProfile[profile] ?? []
                    unsealedByProfile[profile] = values.filter { allowedKeys.contains($0.key) }
                case let .failure(reason):
                    err("agent-enclave: could not unseal secret profile '\(profile)' for broker — \(reason.explanation) (\(reason.rawValue))")
                    return nil
                }
            }
        }

        let broker = CapabilityBroker(
            policy: policy,
            auditLog: audit,
            secretProvider: { profile, keyName in
                unsealedByProfile[profile]?[keyName]
            },
            approvalHandler: { route, method, fullPath in
                let outcome = authority.authorize(
                    agentDisplayName: "agent-enclave",
                    dangerVerb: "use credential route \(route.name)",
                    command: "\(method) \(route.upstreamOrigin)\(fullPath)"
                )
                return outcome.approved
            }
        )
        do {
            _ = try broker.start(port: requestedPort)
            return broker
        } catch {
            err("agent-enclave: \((error as? BrokerError)?.description ?? error.localizedDescription)")
            return nil
        }
    }

    private func loadPolicyForPhase3B(
        _ options: CLIOptions,
        adapter: String
    ) -> (policy: EnclavePolicy, source: String, token: EnclaveCapabilityToken?)? {
        if options.policy != nil && options.preset != nil {
            err("agent-enclave: --policy and --preset cannot be used together")
            return nil
        }

        let audit = AuditLog(stateDir: stateDirectory) {
            SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
        }

        var policy: EnclavePolicy
        let source: String
        if let raw = options.policy {
            let url = URL(fileURLWithPath: (raw as NSString).expandingTildeInPath)
            let loaded: (policy: EnclavePolicy, signed: SignedEnclavePolicy?)
            do {
                loaded = try SignedEnclavePolicy.loadPolicy(from: url)
            } catch {
                let detail = (error as? EnclavePolicyError)?.description ?? error.localizedDescription
                audit.append(
                    event: "policy_verify",
                    adapter: adapter,
                    effectClass: "POLICY_VERIFY",
                    command: "\(adapter) --policy \(url.lastPathComponent)",
                    decision: "deny",
                    reason: detail
                )
                err("agent-enclave: \(detail)")
                return nil
            }
            policy = loaded.policy
            source = url.path

            if let signed = loaded.signed, signed.signature != nil {
                guard let key = SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDirectory),
                      signed.verify(using: key) else {
                    audit.append(
                        event: "policy_verify",
                        adapter: adapter,
                        effectClass: "POLICY_VERIFY",
                        command: "\(adapter) --policy \(url.lastPathComponent)",
                        decision: "deny",
                        reason: "signature_verification_failed"
                    )
                    err("agent-enclave: refusing to start — signed policy '\(url.lastPathComponent)' failed verification")
                    return nil
                }
            } else if !options.allowUnsigned {
                audit.append(
                    event: "policy_verify",
                    adapter: adapter,
                    effectClass: "POLICY_VERIFY",
                    command: "\(adapter) --policy \(url.lastPathComponent)",
                    decision: "deny",
                    reason: "unsigned_policy"
                )
                err("agent-enclave: refusing unsigned policy '\(url.lastPathComponent)' — sign it with `agent-enclave policy sign` or pass --allow-unsigned")
                return nil
            }
        } else {
            let presetName = options.preset ?? PolicyPreset.devSandbox.rawValue
            guard let preset = PolicyPreset(rawValue: presetName) else {
                let available = PolicyPreset.allCases.map(\.rawValue).joined(separator: ", ")
                err("agent-enclave: unknown preset '\(presetName)' — use \(available)")
                return nil
            }
            policy = EnclavePolicy.preset(preset)
            source = "preset:\(preset.rawValue)"
        }

        do {
            try policy.validate()
        } catch {
            err("agent-enclave: \((error as? EnclavePolicyError)?.description ?? error.localizedDescription)")
            return nil
        }

        var verifiedLeaf: EnclaveCapabilityToken?
        if let rawToken = options.token {
            let tokenURL = URL(fileURLWithPath: (rawToken as NSString).expandingTildeInPath)
            guard let governingPolicyHash = policy.policySha256() else {
                audit.append(
                    event: "\(adapter)_token",
                    adapter: adapter,
                    effectClass: "TOKEN_VERIFY",
                    command: "\(adapter) --token \(tokenURL.lastPathComponent)",
                    decision: "deny",
                    reason: "policy_hash_unavailable"
                )
                err("agent-enclave: refusing to start — could not hash governing policy")
                return nil
            }
            let chain: CapabilityChain
            do {
                chain = try CapabilityChain.load(from: tokenURL)
            } catch {
                let detail = (error as? CapabilityTokenError)?.description ?? error.localizedDescription
                audit.append(
                    event: "\(adapter)_token",
                    adapter: adapter,
                    effectClass: "TOKEN_VERIFY",
                    command: "\(adapter) --token \(tokenURL.lastPathComponent)",
                    decision: "deny",
                    reason: detail
                )
                err("agent-enclave: \(detail)")
                return nil
            }
            guard let key = SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDirectory),
                  let pubkey = key.publicKeyData?.base64EncodedString() else {
                audit.append(
                    event: "\(adapter)_token",
                    adapter: adapter,
                    effectClass: "TOKEN_VERIFY",
                    command: "\(adapter) --token \(tokenURL.lastPathComponent)",
                    decision: "deny",
                    reason: "missing_authority_key"
                )
                err("agent-enclave: refusing to start — no local authority key exists to verify capability token")
                return nil
            }
            do {
                let leaf = try CapabilityAttenuator.verifyChain(
                    chain,
                    publicKeyBase64: pubkey,
                    requireHardware: key.hardwareBacked,
                    expectedPolicySha256: governingPolicyHash
                )
                policy = CapabilityAttenuator.applyToPolicy(policy, token: leaf)
                try policy.validate()
                verifiedLeaf = leaf
            } catch {
                let detail = (error as? CapabilityTokenError)?.description
                    ?? (error as? EnclavePolicyError)?.description
                    ?? error.localizedDescription
                audit.append(
                    event: "\(adapter)_token",
                    adapter: adapter,
                    effectClass: "TOKEN_VERIFY",
                    command: "\(adapter) --token \(tokenURL.lastPathComponent)",
                    decision: "deny",
                    reason: detail
                )
                err("agent-enclave: refusing to start — capability token verification failed (\(detail))")
                return nil
            }
        }

        return (policy, source, verifiedLeaf)
    }

    internal static func summarizeMCPArguments(_ arguments: [String: Any]?, maxLength: Int = 160) -> String {
        guard let arguments, !arguments.isEmpty,
              JSONSerialization.isValidJSONObject(arguments),
              let data = try? JSONSerialization.data(
                withJSONObject: arguments,
                options: [.sortedKeys, .withoutEscapingSlashes]
              ),
              let raw = String(data: data, encoding: .utf8) else {
            return ""
        }
        var sanitized = ""
        sanitized.reserveCapacity(min(raw.count, maxLength + 3))
        for scalar in raw.unicodeScalars {
            if scalar.value == 0x09 || scalar.value == 0x0A || scalar.value == 0x0D {
                sanitized.append(" ")
            } else if scalar.value >= 0x20 && scalar.value != 0x7F {
                sanitized.unicodeScalars.append(scalar)
            }
            if sanitized.count >= maxLength {
                sanitized.append("...")
                break
            }
        }
        return sanitized
    }
}
