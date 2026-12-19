import Foundation
import Darwin

// Phase 3C verbs: `token`, `delegate`, and `attest`.
// Kept out of `Runner.swift` so dispatch stays minimal.

extension Runner {

    // MARK: - token

    func runToken(_ options: CLIOptions) -> Int32 {
        let action = options.positional.first ?? ""
        switch action {
        case "mint":
            return runTokenMint(options)
        case "verify":
            return runTokenVerify(options)
        default:
            err("agent-enclave: unknown token action '\(action)' — use mint or verify")
            return 2
        }
    }

    private func runTokenMint(_ options: CLIOptions) -> Int32 {
        guard let policyRaw = options.policy ?? options.positional.dropFirst().first else {
            err("agent-enclave: token mint requires --policy <file>")
            return 2
        }
        guard let loaded = loadGoverningPolicy(path: policyRaw, allowUnsigned: options.allowUnsigned, adapter: "token") else {
            return 2
        }
        let policy = loaded.policy
        let policyHash = loaded.policyHash

        let role = options.role ?? "coordinator"
        guard CapabilityAttenuator.isValidRole(role) else {
            err("agent-enclave: \(CapabilityTokenError.invalidRole(role).description)")
            return 2
        }

        let ttlSeconds: Double
        if let rawDuration = options.duration {
            guard let parsed = PauseStore.parseDuration(rawDuration), parsed > 0 else {
                err("agent-enclave: invalid --for duration '\(rawDuration)' — use e.g. 15m, 1h, 300s")
                return 2
            }
            ttlSeconds = parsed
        } else {
            ttlSeconds = 3600
        }

        let sessionId = options.sessionId
            ?? "s-\(Int(Date().timeIntervalSince1970))-\(String(UUID().uuidString.prefix(8)).lowercased())"
        guard CapabilityAttenuator.isValidSessionId(sessionId) else {
            err("agent-enclave: \(CapabilityTokenError.invalidSessionId(sessionId).description)")
            return 2
        }

        if options.dryRun {
            let scope = CapabilityAttenuator.scopeFromPolicy(policy)
            out("token: dry run — nothing minted")
            out("  policy     \(loaded.url.lastPathComponent)")
            out("  sha256     \(policyHash)")
            out("  session    \(sessionId)")
            out("  role       \(role) (depth 0/3)")
            out("  ttl        \(PauseStore.describe(ttlSeconds))")
            out("  write      \(scope.allowWorkspaceWrite ? "on" : "off")")
            out("  network    \(scope.networkMode.rawValue)")
            if let outFile = options.outFile {
                out("  out        \(expandOrchestrationURL(outFile).path)")
            }
            return 0
        }

        let key: SecureEnclaveKey
        do {
            key = try SecureEnclaveKey(kind: .authority, stateDir: stateDirectory)
        } catch {
            err("agent-enclave: could not open authority key (\(error))")
            return 2
        }

        let authority = makeBiometricAuthority()
        let outcome = authority.authorize(
            agentDisplayName: "agent-enclave",
            dangerVerb: "mint root capability token (\(role)) for \(policy.name)",
            command: "agent-enclave token mint --policy \(loaded.url.lastPathComponent) --role \(role) --for \(PauseStore.describe(ttlSeconds))"
        )
        guard outcome.approved else {
            let reason = outcome.reason ?? .userDeclined
            orchestrationAuditLog().append(
                event: "token_mint",
                adapter: "token",
                effectClass: "TOKEN_MINT",
                command: "token mint role=\(role) policy=\(String(policyHash.prefix(12)))",
                decision: "deny",
                reason: reason.rawValue
            )
            err("agent-enclave: token not minted — \(reason.explanation) (\(reason.rawValue))")
            return 2
        }

        let chain: CapabilityChain
        do {
            chain = try CapabilityAttenuator.mintRoot(
                sessionId: sessionId,
                role: role,
                policy: policy,
                maxDepth: 3,
                ttlSeconds: ttlSeconds,
                using: key,
                authenticationContext: outcome.context
            )
        } catch {
            let detail = describeOrchestrationError(error)
            orchestrationAuditLog().append(
                event: "token_mint",
                adapter: "token",
                effectClass: "TOKEN_MINT",
                command: "token mint role=\(role) policy=\(String(policyHash.prefix(12)))",
                decision: "deny",
                reason: detail
            )
            err("agent-enclave: could not mint capability token — \(detail)")
            return 2
        }

        guard let encoded = encodePrettyJSON(chain) else {
            err("agent-enclave: failed to encode capability chain")
            return 2
        }

        if let outFile = options.outFile {
            let outURL = expandOrchestrationURL(outFile)
            do {
                try writePrivateAtomicFile(encoded, to: outURL)
            } catch {
                err("agent-enclave: could not write \(outURL.path) — \(describeOrchestrationError(error))")
                return 2
            }
            orchestrationAuditLog().append(
                event: "token_mint",
                adapter: "token",
                effectClass: "TOKEN_MINT",
                command: "token mint role=\(role) session=\(sessionId) policy=\(String(policyHash.prefix(12)))",
                decision: "allow",
                reason: key.hardwareBacked ? "hardware" : "software"
            )
            if let root = chain.root {
                out("token: minted root capability to \(outURL.path)")
                out("  tokenId    \(root.tokenId)")
                out("  session    \(root.sessionId)")
                out("  role       \(root.role) (depth \(root.depth)/\(root.maxDepth))")
                out("  policy     \(root.policySha256)")
                out("  signer     \(root.hardwareBacked ? "Secure Enclave" : "software key")")
            }
            return 0
        }

        orchestrationAuditLog().append(
            event: "token_mint",
            adapter: "token",
            effectClass: "TOKEN_MINT",
            command: "token mint role=\(role) session=\(sessionId) policy=\(String(policyHash.prefix(12)))",
            decision: "allow",
            reason: key.hardwareBacked ? "hardware" : "software"
        )
        if let text = String(data: encoded, encoding: .utf8) {
            out(text)
        }
        return 0
    }

    private func runTokenVerify(_ options: CLIOptions) -> Int32 {
        guard let chainRaw = options.positional.dropFirst().first ?? options.token else {
            err("agent-enclave: token verify needs a chain file, e.g. `agent-enclave token verify chain.json`")
            return 2
        }
        let chainURL = expandOrchestrationURL(chainRaw)
        let isStandalone = !(options.pubkey ?? "").isEmpty

        func auditLocalVerifyDeny(command: String, reason: String) {
            guard !isStandalone else { return }
            orchestrationAuditLog().append(
                event: "token_verify",
                adapter: "token",
                effectClass: "TOKEN_VERIFY",
                command: command,
                decision: "deny",
                reason: reason
            )
        }

        let chain: CapabilityChain
        do {
            chain = try CapabilityChain.load(from: chainURL)
        } catch {
            let detail = describeOrchestrationError(error)
            auditLocalVerifyDeny(command: "token verify \(chainURL.lastPathComponent)", reason: detail)
            err("agent-enclave: \(detail)")
            return 2
        }

        let publicKeyBase64: String
        let requireHardware: Bool
        if let explicitPubkey = options.pubkey, !explicitPubkey.isEmpty {
            publicKeyBase64 = explicitPubkey
            requireHardware = options.requireHardware
        } else {
            guard let key = SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDirectory),
                  let keyData = key.publicKeyData else {
                auditLocalVerifyDeny(
                    command: "token verify \(chainURL.lastPathComponent)",
                    reason: "missing_authority_key"
                )
                err("agent-enclave: no local authority key exists — pass --pubkey <b64> for standalone verification")
                return 2
            }
            publicKeyBase64 = keyData.base64EncodedString()
            requireHardware = options.requireHardware || key.hardwareBacked
        }

        var expectedPolicyHash: String?
        if let policyRaw = options.policy {
            let policyURL = expandOrchestrationURL(policyRaw)
            do {
                let loaded = try SignedEnclavePolicy.loadPolicy(from: policyURL)
                try loaded.policy.validate()
                if let signed = loaded.signed, signed.signature != nil {
                    guard signed.verify(publicKeyBase64: publicKeyBase64, requireHardware: requireHardware) else {
                        auditLocalVerifyDeny(
                            command: "token verify \(chainURL.lastPathComponent) --policy \(policyURL.lastPathComponent)",
                            reason: "policy_signature_verification_failed"
                        )
                        err("agent-enclave: signed --policy \(policyURL.lastPathComponent) failed signature verification")
                        return 2
                    }
                }
                guard let hash = loaded.policy.policySha256() else {
                    auditLocalVerifyDeny(
                        command: "token verify \(chainURL.lastPathComponent) --policy \(policyURL.lastPathComponent)",
                        reason: "policy_hash_unavailable"
                    )
                    err("agent-enclave: could not hash --policy \(policyURL.lastPathComponent)")
                    return 2
                }
                expectedPolicyHash = hash
            } catch {
                let detail = describeOrchestrationError(error)
                auditLocalVerifyDeny(
                    command: "token verify \(chainURL.lastPathComponent) --policy \(policyURL.lastPathComponent)",
                    reason: detail
                )
                err("agent-enclave: could not load --policy \(policyURL.lastPathComponent) — \(detail)")
                return 2
            }
        }

        do {
            let leaf = try CapabilityAttenuator.verifyChain(
                chain,
                publicKeyBase64: publicKeyBase64,
                requireHardware: requireHardware,
                expectedPolicySha256: expectedPolicyHash
            )
            out("token: \(chainURL.lastPathComponent) valid")
            out("  session    \(leaf.sessionId)")
            out("  role       \(leaf.role) (depth \(leaf.depth)/\(leaf.maxDepth), \(chain.tokens.count) link(s))")
            out("  policy     \(leaf.policySha256)")
            out("  write      \(leaf.scope.allowWorkspaceWrite ? "on" : "off")"
                + (leaf.scope.allowedPaths.isEmpty ? "" : " (\(leaf.scope.allowedPaths.joined(separator: ", ")))"))
            out("  network    \(leaf.scope.networkMode.rawValue)")
            out("  budgets    maxToolCalls=\(leaf.scope.maxToolCalls) maxEgressBytes=\(leaf.scope.maxEgressBytes)")
            out("  signer     \(leaf.hardwareBacked ? "Secure Enclave" : "software key")")
            return 0
        } catch {
            let detail = describeOrchestrationError(error)
            auditLocalVerifyDeny(command: "token verify \(chainURL.lastPathComponent)", reason: detail)
            err("token: \(chainURL.lastPathComponent) INVALID — \(detail)")
            return 2
        }
    }

    // MARK: - delegate

    func runDelegate(_ options: CLIOptions) -> Int32 {
        func auditDelegateDeny(command: String, reason: String) {
            orchestrationAuditLog().append(
                event: "token_delegate",
                adapter: "delegate",
                effectClass: "TOKEN_DELEGATE",
                command: command,
                decision: "deny",
                reason: reason
            )
        }

        guard let parentRaw = options.token ?? options.positional.first else {
            err("agent-enclave: delegate requires --token <parent.json>")
            return 2
        }
        guard let role = options.role, !role.isEmpty else {
            err("agent-enclave: delegate requires --role <name>")
            return 2
        }
        guard CapabilityAttenuator.isValidRole(role) else {
            let detail = CapabilityTokenError.invalidRole(role).description
            auditDelegateDeny(command: "delegate --role \(role)", reason: detail)
            err("agent-enclave: \(detail)")
            return 2
        }

        if (options.dropNetwork || options.network == SandboxNetworkMode.off.rawValue) && !options.allowHost.isEmpty {
            auditDelegateDeny(
                command: "delegate --role \(role) --drop-network --allow-host",
                reason: "conflicting_network_options"
            )
            err("agent-enclave: --drop-network (or --network off) and --allow-host cannot be used together")
            return 2
        }

        let parentURL = expandOrchestrationURL(parentRaw)
        let parentChain: CapabilityChain
        do {
            parentChain = try CapabilityChain.load(from: parentURL)
        } catch {
            let detail = describeOrchestrationError(error)
            auditDelegateDeny(command: "delegate --role \(role) from \(parentURL.lastPathComponent)", reason: detail)
            err("agent-enclave: \(detail)")
            return 2
        }

        guard let key = SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDirectory),
              let keyData = key.publicKeyData else {
            auditDelegateDeny(
                command: "delegate --role \(role) from \(parentURL.lastPathComponent)",
                reason: "missing_authority_key"
            )
            err("agent-enclave: no local authority key exists to sign delegated capability")
            return 2
        }
        let pubkey = keyData.base64EncodedString()
        let now = Date().timeIntervalSince1970

        let parentLeaf: EnclaveCapabilityToken
        do {
            parentLeaf = try CapabilityAttenuator.verifyChain(
                parentChain,
                publicKeyBase64: pubkey,
                requireHardware: key.hardwareBacked,
                expectedPolicySha256: nil,
                now: now
            )
        } catch {
            let detail = describeOrchestrationError(error)
            auditDelegateDeny(
                command: "delegate --role \(role) from \(parentURL.lastPathComponent)",
                reason: detail
            )
            err("agent-enclave: parent chain verification failed — \(detail)")
            return 2
        }

        var childScope = parentLeaf.scope
        if options.readOnly {
            childScope.allowWorkspaceWrite = false
        }
        if options.dropNetwork {
            childScope.networkMode = .off
            childScope.allowedHosts = []
            childScope.allowedCredentialRoutes = []
        } else if let rawNet = options.network {
            guard let mode = SandboxNetworkMode(rawValue: rawNet) else {
                auditDelegateDeny(command: "delegate --role \(role) --network \(rawNet)", reason: "invalid_network_mode")
                err("agent-enclave: --network must be off, broker or unrestricted")
                return 2
            }
            childScope.networkMode = mode
            if mode == .off {
                childScope.allowedHosts = []
                childScope.allowedCredentialRoutes = []
            }
        }
        if !options.allowPath.isEmpty {
            childScope.allowedPaths = options.allowPath
        }
        if !options.allowHost.isEmpty {
            childScope.allowedHosts = options.allowHost
        }
        if !options.allowTool.isEmpty {
            childScope.allowedMCPTools = options.allowTool
        }
        if let maxCalls = options.maxCalls {
            childScope.maxToolCalls = maxCalls
        }

        let ttlSeconds: Double
        if let rawDuration = options.duration {
            guard let parsed = PauseStore.parseDuration(rawDuration), parsed > 0 else {
                auditDelegateDeny(command: "delegate --role \(role) --for \(rawDuration)", reason: "invalid_duration")
                err("agent-enclave: invalid --for duration '\(rawDuration)'")
                return 2
            }
            ttlSeconds = parsed
        } else {
            ttlSeconds = max(1, parentLeaf.expiresAt - now)
        }

        // Fail closed on depth overflow or any escalation BEFORE --dry-run returns 0.
        guard parentLeaf.depth < parentLeaf.maxDepth else {
            let detail = CapabilityTokenError.maxDepthExceeded(
                depth: parentLeaf.depth + 1,
                maxDepth: parentLeaf.maxDepth
            ).description
            auditDelegateDeny(command: "delegate --role \(role) depth=\(parentLeaf.depth + 1)", reason: detail)
            err("agent-enclave: \(detail)")
            return 2
        }
        do {
            try CapabilityAttenuator.validateScope(childScope)
        } catch {
            let detail = describeOrchestrationError(error)
            auditDelegateDeny(command: "delegate --role \(role)", reason: detail)
            err("agent-enclave: \(detail)")
            return 2
        }
        guard CapabilityAttenuator.isSubset(child: childScope, of: parentLeaf.scope) else {
            auditDelegateDeny(
                command: "delegate --role \(role) from \(parentLeaf.role)",
                reason: "privilege_escalation"
            )
            err("agent-enclave: refusing privilege escalation — requested child scope is not a subset of parent '\(parentLeaf.role)'")
            return 2
        }

        if options.dryRun {
            out("delegate: dry run — nothing signed")
            out("  parent     \(parentLeaf.role) (depth \(parentLeaf.depth)/\(parentLeaf.maxDepth))")
            out("  child      \(role) (depth \(parentLeaf.depth + 1)/\(parentLeaf.maxDepth))")
            out("  write      \(childScope.allowWorkspaceWrite ? "on" : "off")"
                + (childScope.allowedPaths.isEmpty ? "" : " (\(childScope.allowedPaths.joined(separator: ", ")))"))
            out("  network    \(childScope.networkMode.rawValue)")
            out("  maxCalls   \(childScope.maxToolCalls)")
            if let outFile = options.outFile {
                out("  out        \(expandOrchestrationURL(outFile).path)")
            }
            return 0
        }

        let writeSummary = childScope.allowWorkspaceWrite
            ? (childScope.allowedPaths.isEmpty ? "write=all" : "write=\(childScope.allowedPaths.joined(separator: ","))")
            : "write=off"
        let scopeSummary = "\(writeSummary) net=\(childScope.networkMode.rawValue) calls=\(childScope.maxToolCalls)"
        let authority = makeBiometricAuthority()
        let outcome = authority.authorize(
            agentDisplayName: "agent-enclave",
            dangerVerb: "delegate capability to \(role) (depth \(parentLeaf.depth + 1)/\(parentLeaf.maxDepth))",
            command: "agent-enclave delegate \(parentLeaf.role) -> \(role) [\(scopeSummary)]"
        )
        guard outcome.approved else {
            let reason = outcome.reason ?? .userDeclined
            auditDelegateDeny(
                command: "delegate \(parentLeaf.role) -> \(role) depth=\(parentLeaf.depth + 1) session=\(parentLeaf.sessionId)",
                reason: reason.rawValue
            )
            err("agent-enclave: capability not delegated — \(reason.explanation) (\(reason.rawValue))")
            return 2
        }

        let signNow = Date().timeIntervalSince1970
        let delegated: CapabilityChain
        do {
            delegated = try CapabilityAttenuator.attenuate(
                parentChain: parentChain,
                role: role,
                scope: childScope,
                ttlSeconds: ttlSeconds,
                using: key,
                now: signNow,
                authenticationContext: outcome.context
            )
        } catch {
            let detail = describeOrchestrationError(error)
            auditDelegateDeny(
                command: "delegate --role \(role) from \(parentLeaf.role)",
                reason: detail
            )
            err("agent-enclave: \(detail)")
            return 2
        }

        guard let encoded = encodePrettyJSON(delegated) else {
            auditDelegateDeny(command: "delegate --role \(role) from \(parentLeaf.role)", reason: "encode_failed")
            err("agent-enclave: failed to encode delegated capability chain")
            return 2
        }

        if let outFile = options.outFile {
            let outURL = expandOrchestrationURL(outFile)
            do {
                try writePrivateAtomicFile(encoded, to: outURL)
            } catch {
                let detail = describeOrchestrationError(error)
                auditDelegateDeny(command: "delegate --role \(role) --out \(outURL.lastPathComponent)", reason: detail)
                err("agent-enclave: could not write \(outURL.path) — \(detail)")
                return 2
            }
            orchestrationAuditLog().append(
                event: "token_delegate",
                adapter: "delegate",
                effectClass: "TOKEN_DELEGATE",
                command: "delegate \(parentLeaf.role) -> \(role) depth=\(parentLeaf.depth + 1) session=\(parentLeaf.sessionId)",
                decision: "allow",
                reason: key.hardwareBacked ? "hardware" : "software"
            )
            if let leaf = delegated.leaf {
                out("delegate: wrote attenuated chain to \(outURL.path)")
                out("  tokenId    \(leaf.tokenId)")
                out("  session    \(leaf.sessionId)")
                out("  role       \(leaf.role) (depth \(leaf.depth)/\(leaf.maxDepth))")
                out("  write      \(leaf.scope.allowWorkspaceWrite ? "on" : "off")"
                    + (leaf.scope.allowedPaths.isEmpty ? "" : " (\(leaf.scope.allowedPaths.joined(separator: ", ")))"))
                out("  network    \(leaf.scope.networkMode.rawValue)")
            }
            return 0
        }

        orchestrationAuditLog().append(
            event: "token_delegate",
            adapter: "delegate",
            effectClass: "TOKEN_DELEGATE",
            command: "delegate \(parentLeaf.role) -> \(role) depth=\(parentLeaf.depth + 1) session=\(parentLeaf.sessionId)",
            decision: "allow",
            reason: key.hardwareBacked ? "hardware" : "software"
        )
        if let text = String(data: encoded, encoding: .utf8) {
            out(text)
        }
        return 0
    }

    // MARK: - attest

    func runAttest(_ options: CLIOptions) -> Int32 {
        let action = options.positional.first ?? ""
        switch action {
        case "create":
            return runAttestCreate(options)
        case "verify":
            return runAttestVerify(options)
        default:
            err("agent-enclave: unknown attest action '\(action)' — use create or verify")
            return 2
        }
    }

    private func runAttestCreate(_ options: CLIOptions) -> Int32 {
        func auditAttestDeny(command: String, reason: String) {
            orchestrationAuditLog().append(
                event: "attest_create",
                adapter: "attest",
                effectClass: "ATTEST_CREATE",
                command: command,
                decision: "deny",
                reason: reason
            )
        }

        guard let policyRaw = options.policy else {
            err("agent-enclave: attest create requires --policy <file>")
            return 2
        }
        guard let loaded = loadGoverningPolicy(path: policyRaw, allowUnsigned: options.allowUnsigned, adapter: "attest") else {
            return 2
        }
        let policy = loaded.policy
        let policyHash = loaded.policyHash

        var sandboxBackend = policy.sandbox.backend
        var diffSha256: String?
        if let sessionId = options.sessionId {
            let store = EphemeralWorkspaceStore(stateDir: stateDirectory, homeDir: homeDirectory)
            do {
                let manifest = try store.load(sessionId: sessionId)
                guard manifest.status != EphemeralWorkspaceStore.statusDiscarded else {
                    auditAttestDeny(command: "attest create --session \(sessionId)", reason: "session_discarded")
                    err("agent-enclave: refusing to attest discarded ephemeral session '\(sessionId)'")
                    return 2
                }
                guard manifest.policyHash == policyHash else {
                    auditAttestDeny(command: "attest create --session \(sessionId)", reason: "session_policy_mismatch")
                    err("agent-enclave: ephemeral session '\(sessionId)' policy hash does not match --policy \(loaded.url.lastPathComponent)")
                    return 2
                }
                let diff = try store.diff(sessionId: sessionId)
                diffSha256 = diff.diffSha256
                sandboxBackend = "\(policy.sandbox.backend)+apfs-cow"
            } catch {
                let detail = describeOrchestrationError(error)
                auditAttestDeny(command: "attest create --session \(sessionId)", reason: detail)
                err("agent-enclave: could not inspect ephemeral session '\(sessionId)' — \(detail)")
                return 2
            }
        }

        var delegationSummaries: [AttestationDelegationSummary] = []
        var tokenSessionId: String?
        if let tokenRaw = options.token {
            let tokenURL = expandOrchestrationURL(tokenRaw)
            guard let verifyKey = SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDirectory),
                  let pubkey = verifyKey.publicKeyData?.base64EncodedString() else {
                auditAttestDeny(
                    command: "attest create --token \(tokenURL.lastPathComponent)",
                    reason: "missing_authority_key"
                )
                err("agent-enclave: no local authority key exists to verify --token \(tokenURL.lastPathComponent)")
                return 2
            }
            do {
                let chain = try CapabilityChain.load(from: tokenURL)
                _ = try CapabilityAttenuator.verifyChain(
                    chain,
                    publicKeyBase64: pubkey,
                    requireHardware: verifyKey.hardwareBacked,
                    expectedPolicySha256: policyHash
                )
                delegationSummaries = try AttestationDelegationSummary.from(chain: chain)
                tokenSessionId = chain.root?.sessionId
            } catch {
                let detail = describeOrchestrationError(error)
                auditAttestDeny(command: "attest create --token \(tokenURL.lastPathComponent)", reason: detail)
                err("agent-enclave: --token verification failed — \(detail)")
                return 2
            }
        }

        if let requestedSessionId = options.sessionId,
           let tokenSessionId,
           requestedSessionId != tokenSessionId {
            auditAttestDeny(
                command: "attest create --session \(requestedSessionId) tokenSession=\(tokenSessionId)",
                reason: "session_token_mismatch"
            )
            err("agent-enclave: --session '\(requestedSessionId)' does not match --token sessionId '\(tokenSessionId)'")
            return 2
        }

        if let commit = options.commit, !SessionAttestation.isValidGitCommitSha(commit) {
            auditAttestDeny(command: "attest create --commit \(commit)", reason: "invalid_git_commit_sha")
            err("agent-enclave: invalid --commit SHA '\(commit)' (expected 7-64 hex characters)")
            return 2
        }

        // Collect all cryptographically verified MCP tool schema pins (fail closed on tamper!).
        let mcpPins: [String: [MCPToolPin]]
        do {
            mcpPins = try collectVerifiedMCPPins()
        } catch {
            let detail = describeOrchestrationError(error)
            auditAttestDeny(command: "attest create policy=\(String(policyHash.prefix(12)))", reason: detail)
            err("agent-enclave: cannot build AgBOM — \(detail)")
            return 2
        }

        // Verify audit trail integrity BEFORE embedding `auditHeadHash` (fail closed on tamper!).
        let auditLog = orchestrationAuditLog()
        if case let .broken(line, detail) = auditLog.verify() {
            err("agent-enclave: refusing to attest — audit log integrity check failed at line \(line) (\(detail))")
            return 2
        }
        let auditHeadRaw = auditLog.headHash()
        let auditHeadHash: String? = (auditHeadRaw == "genesis") ? nil : auditHeadRaw

        let effectiveSessionId = options.sessionId
            ?? tokenSessionId
            ?? "s-\(Int(Date().timeIntervalSince1970))-\(String(UUID().uuidString.prefix(8)).lowercased())"
        let agentName = options.agent?.rawValue ?? "agent-enclave"

        if options.dryRun {
            out("attest: dry run — nothing signed")
            out("  session    \(effectiveSessionId)")
            out("  policy     \(policy.name) (\(policyHash))")
            out("  backend    \(sandboxBackend)")
            if let diffSha256 { out("  diff       \(diffSha256)") }
            if let commit = options.commit { out("  commit     \(commit)") }
            out("  chain      \(delegationSummaries.count) link(s)")
            out("  mcpPins    \(mcpPins.count) server(s)")
            if let auditHeadHash { out("  auditHead  \(auditHeadHash)") }
            if let outFile = options.outFile {
                out("  out        \(expandOrchestrationURL(outFile).path)")
            }
            return 0
        }

        let key: SecureEnclaveKey
        do {
            key = try SecureEnclaveKey(kind: .authority, stateDir: stateDirectory)
        } catch {
            let detail = describeOrchestrationError(error)
            auditAttestDeny(command: "attest create session=\(effectiveSessionId)", reason: detail)
            err("agent-enclave: could not open authority key (\(detail))")
            return 2
        }

        let authority = makeBiometricAuthority()
        let outcome = authority.authorize(
            agentDisplayName: "agent-enclave",
            dangerVerb: "sign session attestation (\(effectiveSessionId)) for \(policy.name)",
            command: "agent-enclave attest create --policy \(loaded.url.lastPathComponent) --session \(effectiveSessionId)"
        )
        guard outcome.approved else {
            let reason = outcome.reason ?? .userDeclined
            auditAttestDeny(
                command: "attest create session=\(effectiveSessionId) policy=\(String(policyHash.prefix(12)))",
                reason: reason.rawValue
            )
            err("agent-enclave: attestation not created — \(reason.explanation) (\(reason.rawValue))")
            return 2
        }

        let now = Date().timeIntervalSince1970
        let localDeviceId = (try? LocalDeviceIdentity.deviceId(stateDir: stateDirectory)) ?? "local"
        let localApproval = AttestationApprovalProof(
            kind: "local_biometric",
            deviceId: localDeviceId,
            timestamp: now,
            decision: "allow"
        )

        let bundle: SessionAttestation
        do {
            bundle = try SessionAttestation.create(
                sessionId: effectiveSessionId,
                createdAt: now,
                agent: agentName,
                sandboxBackend: sandboxBackend,
                policy: policy,
                diffSha256: diffSha256,
                gitCommitSha: options.commit,
                delegationChain: delegationSummaries,
                mcpToolPins: mcpPins,
                approvals: [localApproval],
                auditHeadHash: auditHeadHash,
                using: key,
                authenticationContext: outcome.context
            )
        } catch {
            let detail = describeOrchestrationError(error)
            auditAttestDeny(
                command: "attest create session=\(effectiveSessionId) policy=\(String(policyHash.prefix(12)))",
                reason: detail
            )
            err("agent-enclave: could not create attestation — \(detail)")
            return 2
        }

        guard let encoded = encodePrettyJSON(bundle) else {
            auditAttestDeny(
                command: "attest create session=\(bundle.sessionId) policy=\(String(policyHash.prefix(12)))",
                reason: "encode_failed"
            )
            err("agent-enclave: failed to encode attestation bundle")
            return 2
        }

        if let outFile = options.outFile {
            let outURL = expandOrchestrationURL(outFile)
            do {
                try writePrivateAtomicFile(encoded, to: outURL) { SessionAttestationError.ioFailure($0) }
            } catch {
                let detail = describeOrchestrationError(error)
                auditAttestDeny(
                    command: "attest create session=\(bundle.sessionId) --out \(outURL.lastPathComponent)",
                    reason: detail
                )
                err("agent-enclave: could not write \(outURL.path) — \(detail)")
                return 2
            }
            orchestrationAuditLog().append(
                event: "attest_create",
                adapter: "attest",
                effectClass: "ATTEST_CREATE",
                command: "attest create session=\(bundle.sessionId) policy=\(String(policyHash.prefix(12)))",
                decision: "allow",
                reason: bundle.hardwareBacked ? "hardware" : "software"
            )
            out("attest: created AgBOM bundle at \(outURL.path)")
            out("  attestId   \(bundle.attestationId)")
            out("  session    \(bundle.sessionId)")
            out("  policy     \(bundle.policyName) (\(bundle.policySha256))")
            if let diff = bundle.diffSha256 { out("  diff       \(diff)") }
            if let commit = bundle.gitCommitSha { out("  commit     \(commit)") }
            out("  chain      \(bundle.delegationChain.count) link(s)")
            out("  mcpPins    \(bundle.mcpToolPins.count) server(s)")
            out("  approvals  \(bundle.approvals.count)")
            out("  signer     \(bundle.hardwareBacked ? "Secure Enclave" : "software key")")
            return 0
        }

        orchestrationAuditLog().append(
            event: "attest_create",
            adapter: "attest",
            effectClass: "ATTEST_CREATE",
            command: "attest create session=\(bundle.sessionId) policy=\(String(policyHash.prefix(12)))",
            decision: "allow",
            reason: bundle.hardwareBacked ? "hardware" : "software"
        )
        if let text = String(data: encoded, encoding: .utf8) {
            out(text)
        }
        return 0
    }

    /// 100% standalone CI/CD verifier — touches ZERO host state or local keystore.
    private func runAttestVerify(_ options: CLIOptions) -> Int32 {
        guard let bundleRaw = options.positional.dropFirst().first else {
            err("agent-enclave: attest verify needs a bundle file, e.g. `agent-enclave attest verify bundle.json --pubkey <b64>`")
            return 2
        }
        guard let pubkey = options.pubkey, !pubkey.isEmpty else {
            err("agent-enclave: attest verify requires --pubkey <b64> for standalone verification")
            return 2
        }
        let bundleURL = expandOrchestrationURL(bundleRaw)
        let bundle: SessionAttestation
        do {
            bundle = try SessionAttestation.load(from: bundleURL)
        } catch {
            err("attest: \(describeOrchestrationError(error))")
            return 2
        }

        let requireHardware = options.requireHardware
        var expectedPolicyHash: String?
        if let policyRaw = options.policy {
            let policyURL = expandOrchestrationURL(policyRaw)
            do {
                let loaded = try SignedEnclavePolicy.loadPolicy(from: policyURL)
                try loaded.policy.validate()
                if let signed = loaded.signed, signed.signature != nil {
                    guard signed.verify(publicKeyBase64: pubkey, requireHardware: requireHardware) else {
                        err("attest: signed --policy \(policyURL.lastPathComponent) failed signature verification")
                        return 2
                    }
                }
                guard let hash = loaded.policy.policySha256() else {
                    err("attest: could not hash --policy \(policyURL.lastPathComponent)")
                    return 2
                }
                expectedPolicyHash = hash
            } catch {
                err("attest: could not load --policy \(policyURL.lastPathComponent) — \(describeOrchestrationError(error))")
                return 2
            }
        }

        let valid = bundle.verify(
            publicKeyBase64: pubkey,
            requireHardware: requireHardware,
            expectedPolicySha256: expectedPolicyHash
        )
        if !valid {
            err("attest: \(bundleURL.lastPathComponent) INVALID — signature, signer key, hardware, or policy binding verification failed")
            return 2
        }

        out("attest: \(bundleURL.lastPathComponent) valid")
        out("  attestId   \(bundle.attestationId)")
        out("  session    \(bundle.sessionId)")
        out("  policy     \(bundle.policyName) (\(bundle.policySha256))")
        out("  backend    \(bundle.sandboxBackend)")
        if let diff = bundle.diffSha256 { out("  diff       \(diff)") }
        if let commit = bundle.gitCommitSha { out("  commit     \(commit)") }
        out("  chain      \(bundle.delegationChain.count) link(s)")
        out("  mcpPins    \(bundle.mcpToolPins.count) server(s)")
        out("  approvals  \(bundle.approvals.count)")
        out("  signer     \(bundle.hardwareBacked ? "Secure Enclave" : "software key")")
        return 0
    }

    // MARK: - Shared Helpers

    private func expandOrchestrationURL(_ raw: String) -> URL {
        URL(fileURLWithPath: (raw as NSString).expandingTildeInPath)
    }

    private func orchestrationAuditLog() -> AuditLog {
        AuditLog(stateDir: stateDirectory) {
            SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
        }
    }

    private func loadGoverningPolicy(
        path raw: String,
        allowUnsigned: Bool,
        adapter: String
    ) -> (policy: EnclavePolicy, policyHash: String, url: URL)? {
        let url = expandOrchestrationURL(raw)
        let loaded: (policy: EnclavePolicy, signed: SignedEnclavePolicy?)
        do {
            loaded = try SignedEnclavePolicy.loadPolicy(from: url)
        } catch {
            let detail = describeOrchestrationError(error)
            orchestrationAuditLog().append(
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

        if let signed = loaded.signed, signed.signature != nil {
            guard let key = SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDirectory),
                  signed.verify(using: key) else {
                orchestrationAuditLog().append(
                    event: "policy_verify",
                    adapter: adapter,
                    effectClass: "POLICY_VERIFY",
                    command: "\(adapter) --policy \(url.lastPathComponent)",
                    decision: "deny",
                    reason: "signature_verification_failed"
                )
                err("agent-enclave: signed policy '\(url.lastPathComponent)' failed verification against local authority key")
                return nil
            }
        } else if !allowUnsigned {
            orchestrationAuditLog().append(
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

        do {
            try loaded.policy.validate()
        } catch {
            err("agent-enclave: \(describeOrchestrationError(error))")
            return nil
        }
        guard let hash = loaded.policy.policySha256() else {
            err("agent-enclave: could not hash policy '\(url.lastPathComponent)'")
            return nil
        }
        return (loaded.policy, hash, url)
    }

    private func collectVerifiedMCPPins() throws -> [String: [MCPToolPin]] {
        let pinStore = MCPPinStore(stateDir: stateDirectory)
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: pinStore.pinsDirectory.path, isDirectory: &isDir),
              isDir.boolValue else {
            return [:]
        }
        let names = try FileManager.default.contentsOfDirectory(atPath: pinStore.pinsDirectory.path).sorted()
        var collected: [String: [MCPToolPin]] = [:]
        for name in names {
            if name.hasPrefix(".") { continue }
            guard name.hasSuffix(".json") else { continue }
            let server = String(name.dropLast(5))
            guard MCPPinStore.isValidServerName(server) else { continue }
            if let pins = try pinStore.load(server: server) {
                collected[server] = pins
            }
        }
        return collected
    }

    private func encodePrettyJSON<T: Encodable>(_ value: T) -> Data? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try? encoder.encode(value)
    }

    /// Atomic `0600` file write (`O_CREAT | O_EXCL | O_NOFOLLOW` + `fchmod` + `fsync` + `rename`).
    private func writePrivateAtomicFile(
        _ data: Data,
        to url: URL,
        makeError: (String) -> Error = { CapabilityTokenError.ioFailure($0) }
    ) throws {
        let parent = url.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        } catch {
            throw makeError("cannot create parent directory for \(url.path)")
        }
        let tempPath = parent.path + "/.\(url.lastPathComponent).\(getpid()).\(UInt32.random(in: 0...UInt32.max)).tmp"
        let descriptor = open(tempPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard descriptor >= 0 else {
            throw makeError("cannot create temp file for \(url.path)")
        }
        var published = false
        defer {
            close(descriptor)
            if !published { _ = unlink(tempPath) }
        }
        do {
            try EphemeralWorkspaceStore.writeAll(data, to: descriptor, label: url.lastPathComponent)
        } catch {
            throw makeError("cannot write \(url.path)")
        }
        guard fchmod(descriptor, 0o600) == 0 else {
            throw makeError("cannot set 0600 permissions on \(url.path)")
        }
        guard fsync(descriptor) == 0 else {
            throw makeError("cannot flush \(url.path)")
        }
        guard rename(tempPath, url.path) == 0 else {
            throw makeError("cannot publish \(url.path)")
        }
        published = true
    }

    private func describeOrchestrationError(_ error: Error) -> String {
        if let capError = error as? CapabilityTokenError { return capError.description }
        if let attestError = error as? SessionAttestationError { return attestError.description }
        if let policyError = error as? EnclavePolicyError { return policyError.description }
        if let sandboxError = error as? SandboxError { return sandboxError.description }
        if let mcpError = error as? MCPGuardError { return mcpError.description }
        return error.localizedDescription
    }
}
