import Foundation
import CryptoKit
import LocalAuthentication
import Darwin

// MARK: - Presets

/// The three shipped starting points for an enclave policy.
public enum PolicyPreset: String, CaseIterable, Codable, Equatable {
    case readonlyAudit = "readonly-audit"
    case devSandbox = "dev-sandbox"
    case strictAirgap = "strict-airgap"

    public var summary: String {
        switch self {
        case .readonlyAudit:
            return "ephemeral clone, no workspace writes, no network"
        case .devSandbox:
            return "writable workspace, broker-only network"
        case .strictAirgap:
            return "ephemeral clone, no writes, no network, minimal budgets"
        }
    }
}

/// Which containment backend executes a sandboxed session.
public enum SandboxBackendKind: String, CaseIterable, Codable, Equatable {
    case seatbelt
    case container
    case auto

    /// 1 = kernel Seatbelt (or auto fallback), 2 = hardware-virtualized Linux microVM.
    /// Used to guarantee CLI overrides can only tighten isolation on a signed policy.
    public var strictness: Int {
        switch self {
        case .seatbelt, .auto: return 1
        case .container: return 2
        }
    }
}

/// How a sandboxed child may reach the network.
public enum SandboxNetworkMode: String, Codable, Equatable {
    case off
    case broker
    case unrestricted

    /// 0 = no network, 1 = broker only, 2 = everything. Used to prove a
    /// command-line override never widens a signed policy.
    public var strictness: Int {
        switch self {
        case .off: return 0
        case .broker: return 1
        case .unrestricted: return 2
        }
    }
}

// MARK: - Errors

/// Every way a policy can be rejected, plus the signing errors callers render.
public enum EnclavePolicyError: Error, CustomStringConvertible, Equatable {
    case unsupportedVersion(Int)
    case emptyName
    case invalidName(String)
    case invalidPath(String)
    case invalidHost(String)
    case invalidUpstreamOrigin(String)
    case invalidCredentialName(String)
    case invalidHeader(String)
    case invalidMethod(String)
    case invalidEnvironmentName(String)
    case forbiddenEnvironmentVariable(String)
    case invalidMCPAction(String)
    case invalidMCPRule(String)
    case unsupportedBackend(String)
    case invalidContainerImage(String)
    case budgetOutOfRange(String)
    case quorumOutOfRange(String)
    case invalidPeerId(String)
    case signingKeyUnavailable
    case signingFailed
    case notSigned(String)
    case malformedPolicy(String)

    public var description: String {
        switch self {
        case let .unsupportedVersion(version):
            return "policy version \(version) is not supported (expected 1)"
        case .emptyName:
            return "policy name must not be empty"
        case let .invalidName(name):
            return "policy name '\(name)' contains control characters"
        case let .invalidPath(path):
            return "path '\(path)' must be absolute-or-~, free of control characters and without '..'"
        case let .invalidHost(host):
            return "allowed host '\(host)' must be a bare hostname (no wildcards, no IP literals, no scheme or port)"
        case let .invalidUpstreamOrigin(origin):
            return "credential upstream '\(origin)' must be an https:// origin with a real host and no userinfo"
        case let .invalidCredentialName(name):
            return "credential route name '\(name)' must be letters, digits, '-' or '_'"
        case let .invalidHeader(header):
            return "header '\(header)' must be a token name without whitespace or control characters"
        case let .invalidMethod(method):
            return "HTTP method '\(method)' must be uppercase letters"
        case let .invalidEnvironmentName(name):
            return "passthrough environment name '\(name)' is not a valid variable name"
        case let .forbiddenEnvironmentVariable(name):
            return "'\(name)' cannot be passed through: it would let the child hijack its own runtime"
        case let .invalidMCPAction(action):
            return "MCP action '\(action)' must be allow, deny or prompt"
        case let .invalidMCPRule(rule):
            return "MCP rule '\(rule)' must name a server and a tool"
        case let .unsupportedBackend(backend):
            return "sandbox backend '\(backend)' is not supported (use seatbelt, container, or auto)"
        case let .invalidContainerImage(image):
            return "container image '\(image)' is not a valid OCI image reference"
        case let .budgetOutOfRange(field):
            return "budget '\(field)' is out of range"
        case let .quorumOutOfRange(field):
            return "quorum '\(field)' is out of range"
        case let .invalidPeerId(peer):
            return "peer id '\(peer)' is not a valid device identifier"
        case .signingKeyUnavailable:
            return "the signing key has no public key"
        case .signingFailed:
            return "could not produce a signature"
        case let .notSigned(file):
            return "'\(file)' is an unsigned policy — sign it with `agent-enclave policy sign`"
        case let .malformedPolicy(detail):
            return "could not decode the policy — \(detail)"
        }
    }
}

// MARK: - Sections

/// Where a sandboxed session may read and write.
public struct FilesystemPolicy: Codable, Equatable {
    public var allowWorkspaceWrite: Bool
    public var ephemeralByDefault: Bool
    public var additionalReadPaths: [String]
    public var additionalWritePaths: [String]
    public var deniedReadPaths: [String]

    public init(
        allowWorkspaceWrite: Bool = false,
        ephemeralByDefault: Bool = false,
        additionalReadPaths: [String] = [],
        additionalWritePaths: [String] = [],
        deniedReadPaths: [String] = []
    ) {
        self.allowWorkspaceWrite = allowWorkspaceWrite
        self.ephemeralByDefault = ephemeralByDefault
        self.additionalReadPaths = additionalReadPaths
        self.additionalWritePaths = additionalWritePaths
        self.deniedReadPaths = deniedReadPaths
    }
}

/// Which hosts a session may reach. Hostnames only: no wildcards, no IPs.
public struct NetworkPolicy: Codable, Equatable {
    public var mode: SandboxNetworkMode
    public var allowedHosts: [String]

    public init(mode: SandboxNetworkMode = .off, allowedHosts: [String] = []) {
        self.mode = mode
        self.allowedHosts = allowedHosts
    }
}

/// One credential the broker may inject for a matching request.
public struct CredentialRoute: Codable, Equatable {
    public var name: String
    public var upstreamOrigin: String
    public var secretProfile: String
    public var secretKey: String
    public var headerName: String
    public var headerPrefix: String
    public var allowedMethods: [String]
    public var allowedPathPrefixes: [String]
    public var requireTouchID: Bool

    public init(
        name: String,
        upstreamOrigin: String,
        secretProfile: String,
        secretKey: String,
        headerName: String = "Authorization",
        headerPrefix: String = "Bearer ",
        allowedMethods: [String] = ["GET"],
        allowedPathPrefixes: [String] = ["/"],
        requireTouchID: Bool = true
    ) {
        self.name = name
        self.upstreamOrigin = upstreamOrigin
        self.secretProfile = secretProfile
        self.secretKey = secretKey
        self.headerName = headerName
        self.headerPrefix = headerPrefix
        self.allowedMethods = allowedMethods
        self.allowedPathPrefixes = allowedPathPrefixes
        self.requireTouchID = requireTouchID
    }
}

/// One MCP server/tool decision.
public struct MCPToolRule: Codable, Equatable {
    public var server: String
    public var tool: String
    public var action: String
    public var maxCallsPerMinute: Int?

    public init(server: String, tool: String, action: String, maxCallsPerMinute: Int? = nil) {
        self.server = server
        self.tool = tool
        self.action = action
        self.maxCallsPerMinute = maxCallsPerMinute
    }
}

/// MCP tool gating. Defaults are fail-closed.
public struct MCPPolicy: Codable, Equatable {
    public var defaultAction: String
    public var pinToolSchemas: Bool
    public var rules: [MCPToolRule]

    public init(defaultAction: String = "deny", pinToolSchemas: Bool = true, rules: [MCPToolRule] = []) {
        self.defaultAction = defaultAction
        self.pinToolSchemas = pinToolSchemas
        self.rules = rules
    }

    private enum CodingKeys: String, CodingKey {
        case defaultAction, pinToolSchemas, rules
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.defaultAction = try container.decodeIfPresent(String.self, forKey: .defaultAction) ?? "deny"
        self.pinToolSchemas = try container.decodeIfPresent(Bool.self, forKey: .pinToolSchemas) ?? true
        self.rules = try container.decodeIfPresent([MCPToolRule].self, forKey: .rules) ?? []
    }
}

/// Hard ceilings for one session.
public struct SessionBudgets: Codable, Equatable {
    public var maxDurationSeconds: Int
    public var maxToolCalls: Int
    public var maxEgressBytes: Int
    public var maxConsecutiveErrors: Int

    public init(
        maxDurationSeconds: Int = 3600,
        maxToolCalls: Int = 500,
        maxEgressBytes: Int = 10 * 1024 * 1024,
        maxConsecutiveErrors: Int = 5
    ) {
        self.maxDurationSeconds = maxDurationSeconds
        self.maxToolCalls = maxToolCalls
        self.maxEgressBytes = maxEgressBytes
        self.maxConsecutiveErrors = maxConsecutiveErrors
    }
}

/// How the child is actually confined.
public struct SandboxConfig: Codable, Equatable {
    public var backend: String
    public var passthroughEnv: [String]
    /// Optional OCI image reference used by the Apple `container` microVM backend.
    /// Omitted when `nil` so existing Seatbelt policy hashes stay byte-identical.
    public var containerImage: String?

    public init(backend: String = "seatbelt", passthroughEnv: [String] = [], containerImage: String? = nil) {
        self.backend = backend
        self.passthroughEnv = passthroughEnv
        self.containerImage = containerImage
    }

    private enum CodingKeys: String, CodingKey {
        case backend, passthroughEnv, containerImage
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.backend = try container.decodeIfPresent(String.self, forKey: .backend) ?? "seatbelt"
        self.passthroughEnv = try container.decodeIfPresent([String].self, forKey: .passthroughEnv) ?? []
        self.containerImage = try container.decodeIfPresent(String.self, forKey: .containerImage)
    }
}

/// Multi-party approval requirements.
public struct QuorumPolicy: Codable, Equatable {
    public var requiredApprovals: Int
    public var allowedPeerIds: [String]

    public init(requiredApprovals: Int = 1, allowedPeerIds: [String] = []) {
        self.requiredApprovals = requiredApprovals
        self.allowedPeerIds = allowedPeerIds
    }

    private enum CodingKeys: String, CodingKey {
        case requiredApprovals, allowedPeerIds
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.requiredApprovals = try container.decodeIfPresent(Int.self, forKey: .requiredApprovals) ?? 1
        self.allowedPeerIds = try container.decodeIfPresent([String].self, forKey: .allowedPeerIds) ?? []
    }
}

// MARK: - Policy

/// The complete, signable description of what an agent session may do.
public struct EnclavePolicy: Codable, Equatable {
    public var v: Int
    public var name: String
    public var filesystem: FilesystemPolicy
    public var network: NetworkPolicy
    public var credentials: [CredentialRoute]
    public var mcp: MCPPolicy
    public var budgets: SessionBudgets
    public var sandbox: SandboxConfig
    public var quorum: QuorumPolicy

    public init(
        v: Int = 1,
        name: String,
        filesystem: FilesystemPolicy = FilesystemPolicy(),
        network: NetworkPolicy = NetworkPolicy(),
        credentials: [CredentialRoute] = [],
        mcp: MCPPolicy = MCPPolicy(),
        budgets: SessionBudgets = SessionBudgets(),
        sandbox: SandboxConfig = SandboxConfig(),
        quorum: QuorumPolicy = QuorumPolicy()
    ) {
        self.v = v
        self.name = name
        self.filesystem = filesystem
        self.network = network
        self.credentials = credentials
        self.mcp = mcp
        self.budgets = budgets
        self.sandbox = sandbox
        self.quorum = quorum
    }

    private enum CodingKeys: String, CodingKey {
        case v, name, filesystem, network, credentials, mcp, budgets, sandbox, quorum
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.v = try container.decodeIfPresent(Int.self, forKey: .v) ?? 1
        self.name = try container.decode(String.self, forKey: .name)
        self.filesystem = try container.decodeIfPresent(FilesystemPolicy.self, forKey: .filesystem) ?? FilesystemPolicy()
        self.network = try container.decodeIfPresent(NetworkPolicy.self, forKey: .network) ?? NetworkPolicy()
        self.credentials = try container.decodeIfPresent([CredentialRoute].self, forKey: .credentials) ?? []
        self.mcp = try container.decodeIfPresent(MCPPolicy.self, forKey: .mcp) ?? MCPPolicy()
        self.budgets = try container.decodeIfPresent(SessionBudgets.self, forKey: .budgets) ?? SessionBudgets()
        self.sandbox = try container.decodeIfPresent(SandboxConfig.self, forKey: .sandbox) ?? SandboxConfig()
        self.quorum = try container.decodeIfPresent(QuorumPolicy.self, forKey: .quorum) ?? QuorumPolicy()
    }

    // MARK: - Presets

    public static func preset(_ preset: PolicyPreset) -> EnclavePolicy {
        switch preset {
        case .readonlyAudit:
            return EnclavePolicy(
                name: PolicyPreset.readonlyAudit.rawValue,
                filesystem: FilesystemPolicy(
                    allowWorkspaceWrite: false,
                    ephemeralByDefault: true
                ),
                network: NetworkPolicy(mode: .off),
                mcp: MCPPolicy(defaultAction: "deny", pinToolSchemas: true),
                budgets: SessionBudgets(
                    maxDurationSeconds: 1800,
                    maxToolCalls: 200,
                    maxEgressBytes: 1024 * 1024,
                    maxConsecutiveErrors: 3
                ),
                quorum: QuorumPolicy(requiredApprovals: 1)
            )

        case .devSandbox:
            return EnclavePolicy(
                name: PolicyPreset.devSandbox.rawValue,
                filesystem: FilesystemPolicy(
                    allowWorkspaceWrite: true,
                    ephemeralByDefault: false
                ),
                network: NetworkPolicy(mode: .broker),
                mcp: MCPPolicy(defaultAction: "deny", pinToolSchemas: true),
                budgets: SessionBudgets(
                    maxDurationSeconds: 7200,
                    maxToolCalls: 5000,
                    maxEgressBytes: 64 * 1024 * 1024,
                    maxConsecutiveErrors: 10
                ),
                quorum: QuorumPolicy(requiredApprovals: 1)
            )

        case .strictAirgap:
            return EnclavePolicy(
                name: PolicyPreset.strictAirgap.rawValue,
                filesystem: FilesystemPolicy(
                    allowWorkspaceWrite: false,
                    ephemeralByDefault: true
                ),
                network: NetworkPolicy(mode: .off),
                mcp: MCPPolicy(defaultAction: "deny", pinToolSchemas: true),
                budgets: SessionBudgets(
                    maxDurationSeconds: 900,
                    maxToolCalls: 100,
                    maxEgressBytes: 0,
                    maxConsecutiveErrors: 2
                ),
                quorum: QuorumPolicy(requiredApprovals: 1)
            )
        }
    }

    // MARK: - Hashing

    /// Byte-stable JSON: sorted keys, unescaped slashes, no pretty printing.
    public func canonicalJSON() -> Data? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try? encoder.encode(self)
    }

    /// Lowercase 64-hex SHA-256 of `canonicalJSON()`.
    public func policySha256() -> String? {
        guard let data = canonicalJSON() else { return nil }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Validation

    public func validate() throws {
        guard v == 1 else { throw EnclavePolicyError.unsupportedVersion(v) }

        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw EnclavePolicyError.emptyName }
        guard EnclavePolicy.hasNoControlCharacters(name) else {
            throw EnclavePolicyError.invalidName(name)
        }

        for path in filesystem.additionalReadPaths {
            try EnclavePolicy.validatePath(path)
        }
        for path in filesystem.additionalWritePaths {
            try EnclavePolicy.validatePath(path)
            try EnclavePolicy.validateAdditionalWritePath(path)
        }
        for path in filesystem.deniedReadPaths {
            try EnclavePolicy.validatePath(path)
        }

        for host in network.allowedHosts where !EnclavePolicy.isValidHostname(host) {
            throw EnclavePolicyError.invalidHost(host)
        }

        for route in credentials {
            try route.validate()
        }

        guard EnclavePolicy.mcpActions.contains(mcp.defaultAction) else {
            throw EnclavePolicyError.invalidMCPAction(mcp.defaultAction)
        }
        for rule in mcp.rules {
            let trimmedServer = rule.server.trimmingCharacters(in: .whitespaces)
            let trimmedTool = rule.tool.trimmingCharacters(in: .whitespaces)
            guard !trimmedServer.isEmpty,
                  !trimmedTool.isEmpty,
                  rule.server == trimmedServer,
                  rule.tool == trimmedTool,
                  !rule.server.contains(":"),
                  EnclavePolicy.hasNoControlCharacters(rule.server),
                  EnclavePolicy.hasNoControlCharacters(rule.tool) else {
                throw EnclavePolicyError.invalidMCPRule("\(rule.server)/\(rule.tool)")
            }
            guard EnclavePolicy.mcpActions.contains(rule.action) else {
                throw EnclavePolicyError.invalidMCPAction(rule.action)
            }
            if let limit = rule.maxCallsPerMinute, limit < 1 || limit > 60_000 {
                throw EnclavePolicyError.budgetOutOfRange("mcp.maxCallsPerMinute")
            }
        }

        guard (1...86_400).contains(budgets.maxDurationSeconds) else {
            throw EnclavePolicyError.budgetOutOfRange("budgets.maxDurationSeconds")
        }
        guard (0...100_000).contains(budgets.maxToolCalls) else {
            throw EnclavePolicyError.budgetOutOfRange("budgets.maxToolCalls")
        }
        guard (0...1_073_741_824).contains(budgets.maxEgressBytes) else {
            throw EnclavePolicyError.budgetOutOfRange("budgets.maxEgressBytes")
        }
        guard (1...100).contains(budgets.maxConsecutiveErrors) else {
            throw EnclavePolicyError.budgetOutOfRange("budgets.maxConsecutiveErrors")
        }

        guard SandboxBackendKind(rawValue: sandbox.backend) != nil else {
            throw EnclavePolicyError.unsupportedBackend(sandbox.backend)
        }
        if let image = sandbox.containerImage {
            guard EnclavePolicy.isValidContainerImage(image) else {
                throw EnclavePolicyError.invalidContainerImage(image)
            }
        }
        for name in sandbox.passthroughEnv {
            guard EnclavePolicy.isValidEnvironmentName(name) else {
                throw EnclavePolicyError.invalidEnvironmentName(name)
            }
            guard !SealedSecretStore.isForbiddenKeyName(name),
                  !SealedSecretStore.isForbiddenKeyName(name.uppercased()) else {
                throw EnclavePolicyError.forbiddenEnvironmentVariable(name)
            }
        }

        guard (1...5).contains(quorum.requiredApprovals) else {
            throw EnclavePolicyError.quorumOutOfRange("quorum.requiredApprovals")
        }
        for peer in quorum.allowedPeerIds where !EnclavePolicy.isValidPeerId(peer) {
            throw EnclavePolicyError.invalidPeerId(peer)
        }
    }

    // MARK: - Validation helpers

    static let mcpActions: Set<String> = ["allow", "deny", "prompt"]

    static func validatePath(_ path: String) throws {
        guard !path.isEmpty, hasNoControlCharacters(path) else {
            throw EnclavePolicyError.invalidPath(path)
        }
        guard path.hasPrefix("/") || path == "~" || path.hasPrefix("~/") else {
            throw EnclavePolicyError.invalidPath(path)
        }
        // A relative traversal would let a signed policy name a path outside the
        // root it appears to reference.
        let components = path.split(separator: "/", omittingEmptySubsequences: false)
        guard !components.contains(where: { $0 == ".." }) else {
            throw EnclavePolicyError.invalidPath(path)
        }
    }

    static func validateAdditionalWritePath(_ path: String) throws {
        // Never permit writing to `/`, `~`, `$HOME`, any ancestor of `$HOME`,
        // or any sensitive directory/file or ancestor thereof.
        let trimmed = path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !trimmed.isEmpty, trimmed != "~" else {
            throw EnclavePolicyError.invalidPath(path)
        }
        if path.hasPrefix("~/") {
            let tailRaw = String(path.dropFirst(2))
            let tailStd = (("/" + tailRaw) as NSString).standardizingPath
            let tail = tailStd.hasPrefix("/") ? String(tailStd.dropFirst()) : tailStd
            guard !tail.isEmpty else {
                throw EnclavePolicyError.invalidPath(path)
            }
            for sensitive in SandboxProfileCompiler.sensitiveHomeDirectories + SandboxProfileCompiler.sensitiveHomeFiles {
                if SandboxProfileCompiler.isWithin(tail, sensitive)
                    || SandboxProfileCompiler.isWithin(sensitive, tail) {
                    throw EnclavePolicyError.invalidPath(path)
                }
            }
            return
        }

        let std = (path as NSString).standardizingPath
        guard std != "/" else {
            throw EnclavePolicyError.invalidPath(path)
        }
        let hostHome = (NSHomeDirectory() as NSString).standardizingPath
        var homeCandidates = [hostHome]
        if let realHome = SandboxProfileCompiler.realPath(hostHome), !homeCandidates.contains(realHome) {
            homeCandidates.append(realHome)
        }
        var pathCandidates = [std]
        if let resolved = SandboxProfileCompiler.realPathOrAncestor(std), !pathCandidates.contains(resolved) {
            pathCandidates.append(resolved)
        }
        for candidate in pathCandidates {
            guard candidate != "/" else { throw EnclavePolicyError.invalidPath(path) }
            for home in homeCandidates {
                if candidate == home || SandboxProfileCompiler.isWithin(home, candidate) {
                    throw EnclavePolicyError.invalidPath(path)
                }
                for dir in SandboxProfileCompiler.sensitiveDirectories(homeDir: home) {
                    if SandboxProfileCompiler.isWithin(candidate, dir) || SandboxProfileCompiler.isWithin(dir, candidate) {
                        throw EnclavePolicyError.invalidPath(path)
                    }
                }
                for file in SandboxProfileCompiler.sensitiveFiles(homeDir: home) {
                    if SandboxProfileCompiler.isWithin(candidate, file) || SandboxProfileCompiler.isWithin(file, candidate) {
                        throw EnclavePolicyError.invalidPath(path)
                    }
                }
            }
        }
    }

    static func hasNoControlCharacters(_ text: String) -> Bool {
        for scalar in text.unicodeScalars where scalar.value < 0x20 || scalar.value == 0x7F {
            return false
        }
        return true
    }

    /// Strict OCI image reference check: rejects whitespace, control chars,
    /// leading `-` (CLI flag injection), `..`, and shell metacharacters.
    public static func isValidContainerImage(_ image: String) -> Bool {
        guard !image.isEmpty, image.count <= 256 else { return false }
        guard !image.hasPrefix("-"), !image.hasPrefix("/"), !image.hasSuffix("/") else { return false }
        guard !image.contains(".."), hasNoControlCharacters(image) else { return false }
        for ch in image {
            let ok = ch.isASCII && (ch.isLetter || ch.isNumber || ch == "." || ch == "_" || ch == "/" || ch == ":" || ch == "@" || ch == "-")
            guard ok else { return false }
        }
        return true
    }

    static func isValidHostname(_ host: String) -> Bool {
        guard !host.isEmpty, host.count <= 253 else { return false }
        // Wildcards, schemes, slashes, ports, brackets and raw IPs are all out.
        for character in host where character == "*" || character == "/" || character == ":"
            || character == "\\" || character == "[" || character == "]" || character == "@"
            || character == " " || character == "\t" {
            return false
        }
        // Reject any IPv4 (including decimal, octal, hex forms) or IPv6 literal.
        var ipv4 = in_addr()
        if host.withCString({ inet_aton($0, &ipv4) }) == 1 { return false }
        var ipv6 = in6_addr()
        if host.withCString({ inet_pton(AF_INET6, $0, &ipv6) }) == 1 { return false }
        if host.allSatisfy({ $0.isASCII && ($0.isNumber || $0 == ".") }) { return false }

        // Reject localhost and mDNS .local hostnames to prevent loopback / LAN SSRF.
        let lower = host.lowercased()
        if lower == "localhost" || lower.hasSuffix(".localhost")
            || lower == "local" || lower.hasSuffix(".local") {
            return false
        }

        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return false }
        for label in labels {
            guard !label.isEmpty, label.count <= 63 else { return false }
            for character in label {
                let ok = character.isASCII && (character.isLetter || character.isNumber || character == "-" || character == "_")
                guard ok else { return false }
            }
            guard label.first != "-", label.last != "-" else { return false }
        }
        return true
    }

    static func isValidEnvironmentName(_ name: String) -> Bool {
        guard !name.isEmpty, name.count <= 128 else { return false }
        guard let first = name.first, first.isASCII && (first == "_" || first.isLetter) else { return false }
        return name.dropFirst().allSatisfy { $0.isASCII && ($0 == "_" || $0.isLetter || $0.isNumber) }
    }

    static func isValidPeerId(_ peer: String) -> Bool {
        guard !peer.isEmpty, peer.count <= 64 else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
        return peer.unicodeScalars.allSatisfy { allowed.contains($0) }
    }
}

// MARK: - Credential route validation

extension CredentialRoute {

    public func validate() throws {
        guard EnclavePolicy.isValidCredentialRouteName(name) else {
            throw EnclavePolicyError.invalidCredentialName(name)
        }
        try EnclavePolicy.validateUpstreamOrigin(upstreamOrigin)
        guard SealedSecretStore.isValidProfileName(secretProfile) else {
            throw EnclavePolicyError.invalidCredentialName(secretProfile)
        }
        guard SealedSecretStore.isValidKeyName(secretKey),
              !SealedSecretStore.isForbiddenKeyName(secretKey) else {
            throw EnclavePolicyError.invalidCredentialName(secretKey)
        }
        guard EnclavePolicy.isValidHeaderToken(headerName) else {
            throw EnclavePolicyError.invalidHeader(headerName)
        }
        guard headerPrefix.count <= 128, EnclavePolicy.hasNoControlCharacters(headerPrefix) else {
            throw EnclavePolicyError.invalidHeader(headerPrefix)
        }
        for method in allowedMethods where !EnclavePolicy.isValidHTTPMethod(method) {
            throw EnclavePolicyError.invalidMethod(method)
        }
        for prefix in allowedPathPrefixes {
            let lower = prefix.lowercased()
            guard prefix.hasPrefix("/"),
                  EnclavePolicy.hasNoControlCharacters(prefix),
                  !prefix.contains("\\"),
                  !lower.contains("%2e"),
                  !lower.contains("%2f"),
                  !lower.contains("%5c"),
                  !prefix.split(separator: "/", omittingEmptySubsequences: false).contains("..") else {
                throw EnclavePolicyError.invalidPath(prefix)
            }
        }
    }
}

extension EnclavePolicy {

    static func isValidCredentialRouteName(_ name: String) -> Bool {
        guard !name.isEmpty, name.count <= 64 else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
        return name.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    static let forbiddenHeaderNames: Set<String> = [
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "upgrade",
        "proxy-connection",
    ]

    static func isValidHeaderToken(_ name: String) -> Bool {
        guard !name.isEmpty, name.count <= 64 else { return false }
        guard !forbiddenHeaderNames.contains(name.lowercased()) else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-")
        return name.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    static func isValidHTTPMethod(_ method: String) -> Bool {
        guard !method.isEmpty, method.count <= 16 else { return false }
        return method.allSatisfy { $0 >= "A" && $0 <= "Z" }
    }

    /// `https://host[:port]` with a real host and no `user:pass@` userinfo.
    static func validateUpstreamOrigin(_ origin: String) throws {
        guard !origin.isEmpty, hasNoControlCharacters(origin),
              let components = URLComponents(string: origin),
              components.scheme?.lowercased() == "https",
              let host = components.host,
              isValidHostname(host),
              components.user == nil,
              components.password == nil,
              components.fragment == nil,
              components.query == nil,
              (components.path.isEmpty || components.path == "/") else {
            throw EnclavePolicyError.invalidUpstreamOrigin(origin)
        }
    }
}

// MARK: - Signed policy

/// A policy plus the signature that makes it tamper-evident.
public struct SignedEnclavePolicy: Codable, Equatable {
    public var v: Int
    public var policy: EnclavePolicy
    public var signedAt: Double
    public var signerPublicKeyBase64: String?
    public var hardwareBacked: Bool
    public var signature: String?

    public init(
        v: Int = 1,
        policy: EnclavePolicy,
        signedAt: Double,
        signerPublicKeyBase64: String? = nil,
        hardwareBacked: Bool,
        signature: String? = nil
    ) {
        self.v = v
        self.policy = policy
        self.signedAt = signedAt
        self.signerPublicKeyBase64 = signerPublicKeyBase64
        self.hardwareBacked = hardwareBacked
        self.signature = signature
    }

    private enum CodingKeys: String, CodingKey {
        case v, policy, signedAt, signerPublicKeyBase64, hardwareBacked, signature
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.v = try container.decodeIfPresent(Int.self, forKey: .v) ?? 1
        self.policy = try container.decode(EnclavePolicy.self, forKey: .policy)
        self.signedAt = try container.decodeIfPresent(Double.self, forKey: .signedAt) ?? 0
        self.signerPublicKeyBase64 = try container.decodeIfPresent(String.self, forKey: .signerPublicKeyBase64)
        self.hardwareBacked = try container.decodeIfPresent(Bool.self, forKey: .hardwareBacked) ?? false
        self.signature = try container.decodeIfPresent(String.self, forKey: .signature)
    }

    /// `ae-policy-v1|v|policyHash|signedAt|hardwareFlag` — byte-stable on both ends.
    public var signingPayload: Data? {
        guard let hash = policy.policySha256() else { return nil }
        let payload = "ae-policy-v1|\(v)|\(hash)|\(PeerCrypto.formatTimestamp(signedAt))|\(hardwareBacked ? "1" : "0")"
        return Data(payload.utf8)
    }

    // MARK: Signing

    public static func sign(
        _ policy: EnclavePolicy,
        using key: SecureEnclaveKey,
        now: Double = Date().timeIntervalSince1970,
        authenticationContext: LAContext? = nil
    ) throws -> SignedEnclavePolicy {
        try policy.validate()
        guard let publicData = key.publicKeyData else {
            throw EnclavePolicyError.signingKeyUnavailable
        }
        var signed = SignedEnclavePolicy(
            policy: policy,
            signedAt: now,
            signerPublicKeyBase64: publicData.base64EncodedString(),
            hardwareBacked: key.hardwareBacked,
            signature: nil
        )
        guard let payload = signed.signingPayload,
              let signature = key.sign(payload, authenticationContext: authenticationContext) else {
            throw EnclavePolicyError.signingFailed
        }
        signed.signature = signature.base64EncodedString()
        return signed
    }

    // MARK: Verification

    /// Verifies against a local key. A hardware key rejects a policy that claims
    /// a software signature — that downgrade is exactly what an attacker with
    /// write access would attempt.
    public func verify(using key: SecureEnclaveKey) -> Bool {
        guard v == 1 else { return false }
        guard (try? policy.validate()) != nil else { return false }
        if key.hardwareBacked && !hardwareBacked { return false }
        if let pinned = signerPublicKeyBase64,
           let mine = key.publicKeyData?.base64EncodedString(),
           pinned != mine {
            return false
        }
        guard let signatureText = signature,
              let signatureData = Data(base64Encoded: signatureText),
              let payload = signingPayload else {
            return false
        }
        return key.verify(signature: signatureData, for: payload)
    }

    /// Verifies against a bare compressed P-256 public key, so a peer can check
    /// a policy without holding the signer's private key.
    public func verify(publicKeyBase64: String, requireHardware: Bool = false) -> Bool {
        guard v == 1 else { return false }
        guard (try? policy.validate()) != nil else { return false }
        if requireHardware && !hardwareBacked { return false }
        if let pinned = signerPublicKeyBase64, pinned != publicKeyBase64 { return false }
        guard let signatureText = signature,
              let signatureData = Data(base64Encoded: signatureText),
              let keyData = Data(base64Encoded: publicKeyBase64),
              let publicKey = try? P256.Signing.PublicKey(compressedRepresentation: keyData),
              let der = try? P256.Signing.ECDSASignature(derRepresentation: signatureData),
              let payload = signingPayload else {
            return false
        }
        return publicKey.isValidSignature(der, for: payload)
    }

    // MARK: Loading

    public static func load(from url: URL) throws -> SignedEnclavePolicy {
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw EnclavePolicyError.malformedPolicy(url.path)
        }
        let decoder = JSONDecoder()
        if let signed = try? decoder.decode(SignedEnclavePolicy.self, from: data) {
            if signed.signature != nil { return signed }
            throw EnclavePolicyError.notSigned(url.lastPathComponent)
        }
        if (try? decoder.decode(EnclavePolicy.self, from: data)) != nil {
            throw EnclavePolicyError.notSigned(url.lastPathComponent)
        }
        throw EnclavePolicyError.malformedPolicy(url.lastPathComponent)
    }

    /// Loads either shape and says plainly which one it found, so an unsigned
    /// file can never be mistaken for a signed one.
    public static func loadPolicy(from url: URL) throws -> (policy: EnclavePolicy, signed: SignedEnclavePolicy?) {
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw EnclavePolicyError.malformedPolicy(url.path)
        }
        let decoder = JSONDecoder()
        if let signed = try? decoder.decode(SignedEnclavePolicy.self, from: data) {
            return (signed.policy, signed)
        }
        if let policy = try? decoder.decode(EnclavePolicy.self, from: data) {
            return (policy, nil)
        }
        throw EnclavePolicyError.malformedPolicy(url.lastPathComponent)
    }
}
