import Foundation
import CryptoKit
import LocalAuthentication
import Darwin

// MARK: - Errors

/// Every way a capability token or delegation chain can be rejected.
public enum CapabilityTokenError: Error, CustomStringConvertible, Equatable {
    case invalidPolicy(String)
    case invalidSessionId(String)
    case invalidRole(String)
    case invalidMaxDepth(Int)
    case invalidTTL(Double)
    case invalidScope(String)
    case emptyChain
    case invalidRoot(String)
    case unsupportedVersion(Int)
    case expired(Double)
    case invalidTimestamps(String)
    case maxDepthExceeded(depth: Int, maxDepth: Int)
    case privilegeEscalation(String)
    case policyMismatch(expected: String, actual: String)
    case sessionMismatch(expected: String, actual: String)
    case parentHashMismatch(depth: Int)
    case depthMismatch(expected: Int, actual: Int)
    case hardwareDowngrade(depth: Int)
    case invalidSignature(depth: Int)
    case signingKeyUnavailable
    case signingFailed
    case malformedChain(String)
    case ioFailure(String)

    public var description: String {
        switch self {
        case let .invalidPolicy(detail):
            return "invalid governing policy — \(detail)"
        case let .invalidSessionId(id):
            return "invalid session id '\(id)'"
        case let .invalidRole(role):
            return "invalid role '\(role)' — use 1-64 characters from [A-Za-z0-9._-]"
        case let .invalidMaxDepth(depth):
            return "maxDepth \(depth) is out of range (expected 0...8)"
        case let .invalidTTL(seconds):
            return "invalid token TTL \(seconds)s — must be finite and positive"
        case let .invalidScope(detail):
            return "invalid capability scope — \(detail)"
        case .emptyChain:
            return "capability chain is empty"
        case let .invalidRoot(detail):
            return "invalid root capability token — \(detail)"
        case let .unsupportedVersion(version):
            return "capability token version \(version) is not supported (expected 1)"
        case .expired:
            return "capability token has expired"
        case let .invalidTimestamps(detail):
            return "invalid capability timestamps — \(detail)"
        case let .maxDepthExceeded(depth, maxDepth):
            return "delegation depth \(depth) exceeds maxDepth \(maxDepth)"
        case let .privilegeEscalation(detail):
            return "refusing privilege escalation — \(detail)"
        case let .policyMismatch(expected, actual):
            return "token policy hash '\(actual)' does not match expected '\(expected)'"
        case let .sessionMismatch(expected, actual):
            return "token sessionId '\(actual)' does not match chain session '\(expected)'"
        case let .parentHashMismatch(depth):
            return "token at depth \(depth) does not match its parent token hash"
        case let .depthMismatch(expected, actual):
            return "token depth \(actual) does not match chain position \(expected)"
        case let .hardwareDowngrade(depth):
            return "token at depth \(depth) claims software signature under a hardware-required verifier"
        case let .invalidSignature(depth):
            return "token signature at depth \(depth) failed verification"
        case .signingKeyUnavailable:
            return "authority key has no public key"
        case .signingFailed:
            return "authority key could not produce a signature"
        case let .malformedChain(detail):
            return "could not decode capability chain — \(detail)"
        case let .ioFailure(detail):
            return "capability token I/O failure — \(detail)"
        }
    }
}

// MARK: - Models

/// The attenuable authority granted to one agent or subagent.
///
/// Every field forms a lattice where child scopes MUST satisfy `child ⊆ parent`.
public struct CapabilityScope: Codable, Equatable {
    public var allowWorkspaceWrite: Bool
    /// Relative subpath prefixes inside the workspace (e.g. `["Sources/", "Tests/"]`).
    /// An empty array `[]` means the full workspace root.
    public var allowedPaths: [String]
    public var networkMode: SandboxNetworkMode
    public var allowedHosts: [String]
    public var allowedCredentialRoutes: [String]
    /// Format `"server:tool"` or `"server:*"` when explicitly granted. Empty `[]` means zero MCP tools.
    public var allowedMCPTools: [String]
    public var maxToolCalls: Int
    public var maxEgressBytes: Int

    public init(
        allowWorkspaceWrite: Bool = false,
        allowedPaths: [String] = [],
        networkMode: SandboxNetworkMode = .off,
        allowedHosts: [String] = [],
        allowedCredentialRoutes: [String] = [],
        allowedMCPTools: [String] = [],
        maxToolCalls: Int = 0,
        maxEgressBytes: Int = 0
    ) {
        self.allowWorkspaceWrite = allowWorkspaceWrite
        self.allowedPaths = allowedPaths
        self.networkMode = networkMode
        self.allowedHosts = allowedHosts
        self.allowedCredentialRoutes = allowedCredentialRoutes
        self.allowedMCPTools = allowedMCPTools
        self.maxToolCalls = maxToolCalls
        self.maxEgressBytes = maxEgressBytes
    }
}

/// One signed link in a multi-agent capability delegation chain.
public struct EnclaveCapabilityToken: Codable, Equatable {
    public var v: Int
    public var tokenId: String
    public var sessionId: String
    public var role: String
    public var depth: Int
    public var maxDepth: Int
    public var policySha256: String
    public var parentTokenSha256: String?
    public var scope: CapabilityScope
    public var issuedAt: Double
    public var expiresAt: Double
    public var hardwareBacked: Bool
    public var signerPublicKeyBase64: String?
    public var signature: String?

    public init(
        v: Int = 1,
        tokenId: String = UUID().uuidString,
        sessionId: String,
        role: String,
        depth: Int,
        maxDepth: Int,
        policySha256: String,
        parentTokenSha256: String? = nil,
        scope: CapabilityScope,
        issuedAt: Double,
        expiresAt: Double,
        hardwareBacked: Bool,
        signerPublicKeyBase64: String? = nil,
        signature: String? = nil
    ) {
        self.v = v
        self.tokenId = tokenId
        self.sessionId = sessionId
        self.role = role
        self.depth = depth
        self.maxDepth = maxDepth
        self.policySha256 = policySha256
        self.parentTokenSha256 = parentTokenSha256
        self.scope = scope
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.hardwareBacked = hardwareBacked
        self.signerPublicKeyBase64 = signerPublicKeyBase64
        self.signature = signature
    }

    private struct UnsignedPayload: Encodable {
        let v: Int
        let tokenId: String
        let sessionId: String
        let role: String
        let depth: Int
        let maxDepth: Int
        let policySha256: String
        let parentTokenSha256: String
        let scope: CapabilityScope
        let issuedAt: String
        let expiresAt: String
        let hardwareBacked: Bool
        let signerPublicKeyBase64: String
    }

    /// Byte-stable signing payload (`ae-cap-v1|...`) covering EVERY field except
    /// `signature` — including `signerPublicKeyBase64` and `hardwareBacked` so
    /// neither can be stripped or hardware-downgraded.
    public func canonicalPayload() -> Data? {
        guard issuedAt.isFinite, expiresAt.isFinite else { return nil }
        let unsigned = UnsignedPayload(
            v: v,
            tokenId: tokenId,
            sessionId: sessionId,
            role: role,
            depth: depth,
            maxDepth: maxDepth,
            policySha256: policySha256,
            parentTokenSha256: parentTokenSha256 ?? "",
            scope: scope,
            issuedAt: PeerCrypto.formatTimestamp(issuedAt),
            expiresAt: PeerCrypto.formatTimestamp(expiresAt),
            hardwareBacked: hardwareBacked,
            signerPublicKeyBase64: signerPublicKeyBase64 ?? ""
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard let encoded = try? encoder.encode(unsigned) else { return nil }
        var data = Data("ae-cap-v1|".utf8)
        data.append(encoded)
        return data
    }

    /// Lowercase 64-hex SHA-256 of the canonical token INCLUDING `signature`,
    /// used as `parentTokenSha256` by delegated children.
    public func tokenSha256() -> String? {
        guard let payload = canonicalPayload(),
              let signature, !signature.isEmpty else {
            return nil
        }
        var combined = payload
        combined.append(Data("|sig:\(signature)".utf8))
        return PeerCrypto.sha256Hex(combined)
    }
}

/// Ordered capability delegation chain `[root, child1, ..., leaf]`.
public struct CapabilityChain: Codable, Equatable {
    public var tokens: [EnclaveCapabilityToken]

    public init(tokens: [EnclaveCapabilityToken]) {
        self.tokens = tokens
    }

    public var root: EnclaveCapabilityToken? { tokens.first }
    public var leaf: EnclaveCapabilityToken? { tokens.last }

    public static let maxFileBytes = 1_048_576

    internal static func readBoundedRegularFile(at url: URL, maxBytes: Int = maxFileBytes) throws -> Data {
        var lst = stat()
        guard lstat(url.path, &lst) == 0 else {
            throw CapabilityTokenError.ioFailure("cannot stat \(url.path)")
        }
        guard (lst.st_mode & S_IFMT) == S_IFREG else {
            throw CapabilityTokenError.ioFailure("\(url.lastPathComponent) must be a regular file (symlinks are not allowed)")
        }

        let fd = open(url.path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else {
            throw CapabilityTokenError.ioFailure("cannot open \(url.path)")
        }
        defer { close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
            throw CapabilityTokenError.ioFailure("\(url.lastPathComponent) is not a regular file")
        }
        guard st.st_size >= 0 && st.st_size <= off_t(maxBytes) else {
            throw CapabilityTokenError.ioFailure("\(url.lastPathComponent) exceeds maximum size of \(maxBytes) bytes")
        }

        var data = Data()
        data.reserveCapacity(min(Int(st.st_size), maxBytes))
        var buffer = [UInt8](repeating: 0, count: 16_384)
        while true {
            let count = buffer.withUnsafeMutableBytes { ptr -> Int in
                guard let base = ptr.baseAddress else { return 0 }
                return read(fd, base, ptr.count)
            }
            if count < 0 {
                if errno == EINTR { continue }
                throw CapabilityTokenError.ioFailure("cannot read \(url.path)")
            }
            if count == 0 { break }
            if data.count + count > maxBytes {
                throw CapabilityTokenError.ioFailure("\(url.lastPathComponent) exceeds maximum size of \(maxBytes) bytes")
            }
            data.append(contentsOf: buffer[0..<count])
        }
        return data
    }

    public static func load(from url: URL) throws -> CapabilityChain {
        let data = try readBoundedRegularFile(at: url, maxBytes: maxFileBytes)
        do {
            return try JSONDecoder().decode(CapabilityChain.self, from: data)
        } catch {
            throw CapabilityTokenError.malformedChain(url.lastPathComponent)
        }
    }
}

// MARK: - Attenuator

/// Cryptographic capability minting, monotonic attenuation (`child ⊆ parent`),
/// chain verification, and Seatbelt/policy intersection.
public enum CapabilityAttenuator {

    public static let maxAllowedDepth = 8

    // MARK: - Validation helpers

    public static func isValidRole(_ role: String) -> Bool {
        guard !role.isEmpty, role.count <= 64 else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
        return role.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    public static func isValidSessionId(_ id: String) -> Bool {
        guard !id.isEmpty, id.count <= 64 else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
        return id.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    public static func isValidSha256Hex(_ hex: String) -> Bool {
        guard hex.count == 64 else { return false }
        return hex.unicodeScalars.allSatisfy { scalar in
            (scalar.value >= 0x30 && scalar.value <= 0x39)
                || (scalar.value >= 0x61 && scalar.value <= 0x66)
        }
    }

    /// Normalizes a relative workspace subpath prefix (e.g. `"Sources/"` -> `"Sources"`).
    /// Fails closed (`nil`) on empty strings, leading `/`, `~`, backslashes, control
    /// characters (including NUL), empty path segments (`//`), `.` or `..` segments.
    public static func normalizeRelativePath(_ raw: String) -> String? {
        guard !raw.isEmpty else { return nil }
        guard EnclavePolicy.hasNoControlCharacters(raw) else { return nil }
        guard !raw.hasPrefix("/"), !raw.hasPrefix("~"), !raw.contains("\\") else { return nil }

        var trimmed = raw
        while trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        guard !trimmed.isEmpty else { return nil }

        let components = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard !components.isEmpty else { return nil }
        for component in components {
            if component.isEmpty || component == "." || component == ".." {
                return nil
            }
        }
        return components.map(String.init).joined(separator: "/")
    }

    /// Parses `"server:tool"` or `"server:*"`. Uses `maxSplits: 1` so tool names
    /// like `"resource:file:///foo"` retain their internal colons.
    public static func parseMCPToolSpec(_ entry: String) -> (server: String, tool: String)? {
        guard !entry.isEmpty, EnclavePolicy.hasNoControlCharacters(entry) else { return nil }
        let parts = entry.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2 else { return nil }
        let server = String(parts[0])
        let tool = String(parts[1])
        guard !server.trimmingCharacters(in: .whitespaces).isEmpty,
              !tool.trimmingCharacters(in: .whitespaces).isEmpty,
              server == server.trimmingCharacters(in: .whitespaces),
              tool == tool.trimmingCharacters(in: .whitespaces) else {
            return nil
        }
        return (server, tool)
    }

    /// True iff `childEntry` is covered by at least one entry in `parentEntries`.
    /// Exact matches and parent wildcards (`server:*` covering `server:tool`) are
    /// accepted; child `"server:*"` is ONLY allowed if parent has `"server:*"` (or `"*:*"`).
    public static func isMCPToolCovered(_ childEntry: String, by parentEntries: [String]) -> Bool {
        guard let child = parseMCPToolSpec(childEntry) else { return false }
        for parentEntry in parentEntries {
            guard let parent = parseMCPToolSpec(parentEntry) else { continue }
            if parent.server == child.server && parent.tool == child.tool {
                return true
            }
            if parent.server == child.server && parent.tool == "*" {
                return true
            }
            if parent.server == "*" && parent.tool == "*" {
                return true
            }
            if parent.server == "*" && parent.tool == child.tool {
                return true
            }
        }
        return false
    }

    public static func validateScope(_ scope: CapabilityScope) throws {
        for path in scope.allowedPaths {
            guard normalizeRelativePath(path) != nil else {
                throw CapabilityTokenError.invalidScope("invalid allowedPath '\(path)'")
            }
        }
        for host in scope.allowedHosts {
            guard EnclavePolicy.isValidHostname(host) else {
                throw CapabilityTokenError.invalidScope("invalid allowedHost '\(host)'")
            }
        }
        for route in scope.allowedCredentialRoutes {
            guard EnclavePolicy.isValidCredentialRouteName(route) else {
                throw CapabilityTokenError.invalidScope("invalid allowedCredentialRoute '\(route)'")
            }
        }
        for tool in scope.allowedMCPTools {
            guard parseMCPToolSpec(tool) != nil else {
                throw CapabilityTokenError.invalidScope("invalid allowedMCPTool '\(tool)' (expected server:tool)")
            }
        }
        guard scope.maxToolCalls >= 0 else {
            throw CapabilityTokenError.invalidScope("maxToolCalls must be >= 0")
        }
        guard scope.maxEgressBytes >= 0 else {
            throw CapabilityTokenError.invalidScope("maxEgressBytes must be >= 0")
        }
    }

    // MARK: - Policy -> Root Scope

    /// Derives the root `CapabilityScope` directly from a governing `EnclavePolicy`.
    public static func scopeFromPolicy(_ policy: EnclavePolicy) -> CapabilityScope {
        let hosts = Array(Set(policy.network.allowedHosts)).sorted()
        let routes = Array(Set(policy.credentials.map(\.name))).sorted()

        var mcpTools = Set<String>()
        if policy.mcp.defaultAction == "allow" || policy.mcp.defaultAction == "prompt" {
            mcpTools.insert("*:*")
        } else {
            var explicitDenies = Set<String>()
            for rule in policy.mcp.rules where rule.action == "deny" {
                explicitDenies.insert("\(rule.server):\(rule.tool)")
            }
            for rule in policy.mcp.rules where rule.action == "allow" || rule.action == "prompt" {
                let spec = "\(rule.server):\(rule.tool)"
                if !explicitDenies.contains(spec) {
                    mcpTools.insert(spec)
                }
            }
        }

        return CapabilityScope(
            allowWorkspaceWrite: policy.filesystem.allowWorkspaceWrite,
            allowedPaths: [],
            networkMode: policy.network.mode,
            allowedHosts: hosts,
            allowedCredentialRoutes: routes,
            allowedMCPTools: mcpTools.sorted(),
            maxToolCalls: policy.budgets.maxToolCalls,
            maxEgressBytes: policy.budgets.maxEgressBytes
        )
    }

    // MARK: - Monotonic Attenuation (`child ⊆ parent`)

    /// Mathematical monotonic attenuation check: returns `true` iff `child ⊆ parent`
    /// across EVERY permission dimension. Fails closed on any invalid input.
    public static func isSubset(child: CapabilityScope, of parent: CapabilityScope) -> Bool {
        escalationReason(child: child, of: parent) == nil
    }

    private static func escalationReason(child: CapabilityScope, of parent: CapabilityScope) -> String? {
        // 1. Workspace write permission cannot widen from false -> true.
        if !parent.allowWorkspaceWrite && child.allowWorkspaceWrite {
            return "cannot widen allowWorkspaceWrite from false to true"
        }

        // 2. Network mode strictness: in EnclavePolicy, `off = 0` (strictest),
        //    `broker = 1`, `unrestricted = 2` (least strict). Child MUST be at
        //    least as strict as parent, i.e. `child.strictness <= parent.strictness`.
        if child.networkMode.strictness > parent.networkMode.strictness {
            return "cannot widen networkMode from '\(parent.networkMode.rawValue)' to '\(child.networkMode.rawValue)'"
        }

        // 3. Relative workspace path containment (macOS case-insensitive, segment-boundary).
        var normalizedParentPaths: [String] = []
        for raw in parent.allowedPaths {
            guard let norm = normalizeRelativePath(raw) else {
                return "parent allowedPath '\(raw)' is invalid"
            }
            normalizedParentPaths.append(norm.lowercased())
        }
        var normalizedChildPaths: [String] = []
        for raw in child.allowedPaths {
            guard let norm = normalizeRelativePath(raw) else {
                return "child allowedPath '\(raw)' is invalid"
            }
            normalizedChildPaths.append(norm.lowercased())
        }
        if !normalizedParentPaths.isEmpty {
            guard !normalizedChildPaths.isEmpty else {
                return "cannot widen restricted allowedPaths to full workspace root"
            }
            for childPath in normalizedChildPaths {
                let covered = normalizedParentPaths.contains { parentPath in
                    childPath == parentPath || childPath.hasPrefix(parentPath + "/")
                }
                if !covered {
                    return "allowedPath '\(childPath)' is not contained in parent allowedPaths"
                }
            }
        }

        // 4. Allowed hosts (case-insensitive subset).
        let parentHosts = Set(parent.allowedHosts.map { $0.lowercased() })
        for host in child.allowedHosts {
            guard EnclavePolicy.isValidHostname(host) else {
                return "child allowedHost '\(host)' is invalid"
            }
            if !parentHosts.contains(host.lowercased()) {
                return "cannot add unlisted allowedHost '\(host)'"
            }
        }

        // 5. Allowed credential routes (exact subset).
        let parentRoutes = Set(parent.allowedCredentialRoutes)
        for route in child.allowedCredentialRoutes {
            guard EnclavePolicy.isValidCredentialRouteName(route) else {
                return "child allowedCredentialRoute '\(route)' is invalid"
            }
            if !parentRoutes.contains(route) {
                return "cannot add unlisted allowedCredentialRoute '\(route)'"
            }
        }

        // 6. Allowed MCP tools (exact match or parent wildcard covering child).
        for tool in child.allowedMCPTools {
            guard parseMCPToolSpec(tool) != nil else {
                return "child allowedMCPTool '\(tool)' is invalid"
            }
            if !isMCPToolCovered(tool, by: parent.allowedMCPTools) {
                return "cannot add uncovered allowedMCPTool '\(tool)'"
            }
        }

        // 7. Budgets (non-negative and monotonically non-increasing).
        if child.maxToolCalls < 0 || parent.maxToolCalls < 0 || child.maxToolCalls > parent.maxToolCalls {
            return "cannot raise maxToolCalls (\(child.maxToolCalls) > \(parent.maxToolCalls))"
        }
        if child.maxEgressBytes < 0 || parent.maxEgressBytes < 0 || child.maxEgressBytes > parent.maxEgressBytes {
            return "cannot raise maxEgressBytes (\(child.maxEgressBytes) > \(parent.maxEgressBytes))"
        }

        return nil
    }

    // MARK: - Mint Root

    /// Mints a depth-0 root capability chain anchored to a governing `EnclavePolicy`
    /// and signed by the local authority key.
    public static func mintRoot(
        sessionId: String,
        role: String = "coordinator",
        policy: EnclavePolicy,
        maxDepth: Int = 3,
        ttlSeconds: Double = 3600,
        using key: SecureEnclaveKey,
        now: Double = Date().timeIntervalSince1970,
        authenticationContext: LAContext? = nil
    ) throws -> CapabilityChain {
        do {
            try policy.validate()
        } catch {
            throw CapabilityTokenError.invalidPolicy("\(error)")
        }
        guard isValidSessionId(sessionId) else {
            throw CapabilityTokenError.invalidSessionId(sessionId)
        }
        guard isValidRole(role) else {
            throw CapabilityTokenError.invalidRole(role)
        }
        guard (0...maxAllowedDepth).contains(maxDepth) else {
            throw CapabilityTokenError.invalidMaxDepth(maxDepth)
        }
        guard ttlSeconds.isFinite && ttlSeconds > 0 else {
            throw CapabilityTokenError.invalidTTL(ttlSeconds)
        }
        guard let policySha256 = policy.policySha256() else {
            throw CapabilityTokenError.invalidPolicy("could not hash governing policy")
        }
        guard let publicKeyData = key.publicKeyData else {
            throw CapabilityTokenError.signingKeyUnavailable
        }

        let scope = scopeFromPolicy(policy)
        try validateScope(scope)

        var token = EnclaveCapabilityToken(
            v: 1,
            tokenId: UUID().uuidString,
            sessionId: sessionId,
            role: role,
            depth: 0,
            maxDepth: maxDepth,
            policySha256: policySha256,
            parentTokenSha256: nil,
            scope: scope,
            issuedAt: now,
            expiresAt: now + ttlSeconds,
            hardwareBacked: key.hardwareBacked,
            signerPublicKeyBase64: publicKeyData.base64EncodedString(),
            signature: nil
        )
        guard let payload = token.canonicalPayload(),
              let sig = key.sign(payload, authenticationContext: authenticationContext) else {
            throw CapabilityTokenError.signingFailed
        }
        token.signature = sig.base64EncodedString()
        return CapabilityChain(tokens: [token])
    }

    // MARK: - Attenuate

    /// Strictly attenuates a verified parent capability chain into a deeper child
    /// link. Fails closed on invalid parent chain, depth overflow, expiry, or ANY
    /// attempted scope widening.
    public static func attenuate(
        parentChain: CapabilityChain,
        role: String,
        scope: CapabilityScope,
        ttlSeconds: Double,
        using key: SecureEnclaveKey,
        now: Double = Date().timeIntervalSince1970,
        authenticationContext: LAContext? = nil
    ) throws -> CapabilityChain {
        guard let publicKeyData = key.publicKeyData else {
            throw CapabilityTokenError.signingKeyUnavailable
        }
        let publicKeyBase64 = publicKeyData.base64EncodedString()

        let parent = try verifyChain(
            parentChain,
            publicKeyBase64: publicKeyBase64,
            requireHardware: key.hardwareBacked,
            expectedPolicySha256: nil,
            now: now
        )

        guard isValidRole(role) else {
            throw CapabilityTokenError.invalidRole(role)
        }
        guard ttlSeconds.isFinite && ttlSeconds > 0 else {
            throw CapabilityTokenError.invalidTTL(ttlSeconds)
        }
        guard parent.depth < parent.maxDepth else {
            throw CapabilityTokenError.maxDepthExceeded(depth: parent.depth + 1, maxDepth: parent.maxDepth)
        }

        try validateScope(scope)
        if let reason = escalationReason(child: scope, of: parent.scope) {
            throw CapabilityTokenError.privilegeEscalation(reason)
        }

        let childExpiresAt = min(parent.expiresAt, now + ttlSeconds)
        guard childExpiresAt > now else {
            throw CapabilityTokenError.expired(childExpiresAt)
        }
        guard let parentHash = parent.tokenSha256() else {
            throw CapabilityTokenError.parentHashMismatch(depth: parent.depth + 1)
        }

        var child = EnclaveCapabilityToken(
            v: 1,
            tokenId: UUID().uuidString,
            sessionId: parent.sessionId,
            role: role,
            depth: parent.depth + 1,
            maxDepth: parent.maxDepth,
            policySha256: parent.policySha256,
            parentTokenSha256: parentHash,
            scope: scope,
            issuedAt: now,
            expiresAt: childExpiresAt,
            hardwareBacked: key.hardwareBacked,
            signerPublicKeyBase64: publicKeyBase64,
            signature: nil
        )
        guard let payload = child.canonicalPayload(),
              let sig = key.sign(payload, authenticationContext: authenticationContext) else {
            throw CapabilityTokenError.signingFailed
        }
        child.signature = sig.base64EncodedString()
        return CapabilityChain(tokens: parentChain.tokens + [child])
    }

    // MARK: - Verify Chain

    /// Cryptographically and mathematically verifies every link of a delegation
    /// chain from root (`depth == 0`) to leaf, returning the verified leaf token.
    public static func verifyChain(
        _ chain: CapabilityChain,
        publicKeyBase64: String,
        requireHardware: Bool = false,
        expectedPolicySha256: String? = nil,
        now: Double = Date().timeIntervalSince1970
    ) throws -> EnclaveCapabilityToken {
        guard !chain.tokens.isEmpty else {
            throw CapabilityTokenError.emptyChain
        }
        guard let publicKey = PeerCrypto.publicKey(fromBase64: publicKeyBase64) else {
            throw CapabilityTokenError.invalidSignature(depth: 0)
        }

        let root = chain.tokens[0]
        guard root.depth == 0 else {
            throw CapabilityTokenError.invalidRoot("root depth must be 0 (found \(root.depth))")
        }
        guard root.parentTokenSha256 == nil else {
            throw CapabilityTokenError.invalidRoot("root token must not carry parentTokenSha256")
        }

        let expectedSessionId = root.sessionId
        let rootPolicySha256 = root.policySha256

        for (index, token) in chain.tokens.enumerated() {
            guard token.v == 1 else {
                throw CapabilityTokenError.unsupportedVersion(token.v)
            }
            guard !token.tokenId.isEmpty,
                  token.tokenId.count <= 64,
                  EnclavePolicy.hasNoControlCharacters(token.tokenId) else {
                throw CapabilityTokenError.malformedChain("invalid tokenId at depth \(index)")
            }
            guard isValidSessionId(token.sessionId) else {
                throw CapabilityTokenError.invalidSessionId(token.sessionId)
            }
            guard isValidRole(token.role) else {
                throw CapabilityTokenError.invalidRole(token.role)
            }
            guard isValidSha256Hex(token.policySha256) else {
                throw CapabilityTokenError.policyMismatch(
                    expected: expectedPolicySha256 ?? rootPolicySha256,
                    actual: token.policySha256
                )
            }
            guard (0...maxAllowedDepth).contains(token.maxDepth) else {
                throw CapabilityTokenError.invalidMaxDepth(token.maxDepth)
            }
            guard token.depth == index else {
                throw CapabilityTokenError.depthMismatch(expected: index, actual: token.depth)
            }
            guard token.depth <= token.maxDepth else {
                throw CapabilityTokenError.maxDepthExceeded(depth: token.depth, maxDepth: token.maxDepth)
            }
            guard token.issuedAt.isFinite, token.expiresAt.isFinite, token.issuedAt <= token.expiresAt else {
                throw CapabilityTokenError.invalidTimestamps("issuedAt must be <= expiresAt at depth \(index)")
            }
            guard token.issuedAt <= now + 60 else {
                throw CapabilityTokenError.invalidTimestamps("token issuedAt is in the future at depth \(index)")
            }
            guard now < token.expiresAt else {
                throw CapabilityTokenError.expired(token.expiresAt)
            }
            guard token.sessionId == expectedSessionId else {
                throw CapabilityTokenError.sessionMismatch(expected: expectedSessionId, actual: token.sessionId)
            }
            guard token.policySha256 == rootPolicySha256 else {
                throw CapabilityTokenError.policyMismatch(expected: rootPolicySha256, actual: token.policySha256)
            }
            if let expectedPolicySha256, token.policySha256 != expectedPolicySha256 {
                throw CapabilityTokenError.policyMismatch(expected: expectedPolicySha256, actual: token.policySha256)
            }

            try validateScope(token.scope)

            if requireHardware && !token.hardwareBacked {
                throw CapabilityTokenError.hardwareDowngrade(depth: index)
            }
            guard token.signerPublicKeyBase64 == publicKeyBase64 else {
                throw CapabilityTokenError.invalidSignature(depth: index)
            }
            guard let payload = token.canonicalPayload(),
                  PeerCrypto.verify(signatureBase64: token.signature, payload: payload, key: publicKey) else {
                throw CapabilityTokenError.invalidSignature(depth: index)
            }

            if index > 0 {
                let parent = chain.tokens[index - 1]
                guard let expectedParentHash = parent.tokenSha256(),
                      token.parentTokenSha256 == expectedParentHash else {
                    throw CapabilityTokenError.parentHashMismatch(depth: index)
                }
                guard token.issuedAt + 60 >= parent.issuedAt else {
                    throw CapabilityTokenError.invalidTimestamps(
                        "child issuedAt precedes parent at depth \(index)"
                    )
                }
                guard token.expiresAt <= parent.expiresAt else {
                    throw CapabilityTokenError.privilegeEscalation(
                        "child expiresAt exceeds parent at depth \(index)"
                    )
                }
                guard token.maxDepth <= parent.maxDepth else {
                    throw CapabilityTokenError.privilegeEscalation(
                        "child maxDepth (\(token.maxDepth)) exceeds parent (\(parent.maxDepth))"
                    )
                }
                if let reason = escalationReason(child: token.scope, of: parent.scope) {
                    throw CapabilityTokenError.privilegeEscalation("depth \(index): \(reason)")
                }
            }
        }

        guard let leaf = chain.tokens.last else {
            throw CapabilityTokenError.emptyChain
        }
        return leaf
    }

    // MARK: - Policy Intersection

    /// Intersects a governing `EnclavePolicy` with a verified capability token so
    /// the Seatbelt sandbox, capability broker, and MCP guard physically enforce
    /// the attenuated scope.
    public static func applyToPolicy(
        _ policy: EnclavePolicy,
        token: EnclaveCapabilityToken,
        now: Double = Date().timeIntervalSince1970
    ) -> EnclavePolicy {
        var effective = policy
        let scope = token.scope

        // Filesystem: workspace writes are allowed ONLY when both policy and token allow them.
        // Capability scopes do not carry out-of-workspace write paths, so always clear them.
        effective.filesystem.allowWorkspaceWrite = policy.filesystem.allowWorkspaceWrite && scope.allowWorkspaceWrite
        effective.filesystem.additionalWritePaths = []

        // Network: choose the stricter (lower strictness value) mode.
        if scope.networkMode.strictness < policy.network.mode.strictness {
            effective.network.mode = scope.networkMode
        }
        if effective.network.mode == .off {
            effective.network.allowedHosts = []
            effective.credentials = []
        } else {
            let allowedHostSet = Set(scope.allowedHosts.map { $0.lowercased() })
            effective.network.allowedHosts = policy.network.allowedHosts.filter {
                allowedHostSet.contains($0.lowercased())
            }
            let allowedRouteSet = Set(scope.allowedCredentialRoutes)
            effective.credentials = policy.credentials.filter {
                allowedRouteSet.contains($0.name)
            }
        }

        // MCP: intersect policy rules with `scope.allowedMCPTools`, preserving all denies.
        let keepDefault = scope.allowedMCPTools.contains("*:*")
        effective.mcp.defaultAction = keepDefault ? policy.mcp.defaultAction : "deny"
        effective.mcp.rules = intersectMCPRules(policy: policy.mcp, allowedTools: scope.allowedMCPTools)

        // Budgets: take the stricter ceiling, including clamping duration to remaining token TTL.
        if token.expiresAt.isFinite && now.isFinite {
            let remaining = token.expiresAt - now
            if remaining < Double(policy.budgets.maxDurationSeconds) {
                let clampedRemaining = max(1, Int(ceil(max(0, remaining))))
                effective.budgets.maxDurationSeconds = min(policy.budgets.maxDurationSeconds, clampedRemaining)
            }
        } else {
            effective.budgets.maxDurationSeconds = 1
        }
        effective.budgets.maxToolCalls = min(policy.budgets.maxToolCalls, max(0, scope.maxToolCalls))
        effective.budgets.maxEgressBytes = min(policy.budgets.maxEgressBytes, max(0, scope.maxEgressBytes))

        return effective
    }

    private static func mcpActionRestrictiveness(_ action: String) -> Int {
        switch action {
        case "allow": return 1
        case "prompt": return 2
        case "deny": return 3
        default: return 4
        }
    }

    private static func stricterRateLimit(_ lhs: Int?, _ rhs: Int?) -> Int? {
        switch (lhs, rhs) {
        case let (a?, b?): return min(a, b)
        case let (a?, nil): return a
        case let (nil, b?): return b
        case (nil, nil): return nil
        }
    }

    private static func isStricterRateLimit(_ candidate: Int?, than baseline: Int?) -> Bool {
        guard let candidate else { return false }
        guard let baseline else { return true }
        return candidate < baseline
    }

    private static func intersectMCPRules(policy: MCPPolicy, allowedTools: [String]) -> [MCPToolRule] {
        var result: [MCPToolRule] = []
        var seenExact = Set<String>()

        // Always keep every deny rule verbatim.
        for rule in policy.rules where rule.action == "deny" {
            result.append(rule)
        }

        // Keep existing allow/prompt rules that are covered by `allowedTools`.
        for rule in policy.rules where rule.action == "allow" || rule.action == "prompt" {
            let spec = "\(rule.server):\(rule.tool)"
            if isMCPToolCovered(spec, by: allowedTools) {
                result.append(rule)
                seenExact.insert("\(rule.server)|\(rule.tool)|\(rule.action)")
            }
        }

        // Materialize narrowed rules when the policy granted a wildcard (e.g. `fs:*` or
        // non-deny defaultAction) and the token narrowed it to a specific `server:tool`.
        for entry in allowedTools {
            guard let (server, tool) = parseMCPToolSpec(entry) else { continue }
            guard let decision = effectivePolicyMCPAction(policy: policy, server: server, tool: tool),
                  decision.action == "allow" || decision.action == "prompt" else {
                continue
            }
            let key = "\(server)|\(tool)|\(decision.action)"
            if seenExact.insert(key).inserted {
                result.append(
                    MCPToolRule(
                        server: server,
                        tool: tool,
                        action: decision.action,
                        maxCallsPerMinute: decision.maxCallsPerMinute
                    )
                )
                if server != "*" && tool == "*" {
                    // When materializing `(server, "*")` (score 2), preserve every more
                    // restrictive or rate-limited wildcard-server `("*", rule.tool)` rule
                    // (score 1) as an explicit `(server, rule.tool)` rule (score 3) so
                    // attenuation can never outscore and bypass a wildcard-server restriction.
                    var wildcardToolOverrides: [String: (action: String, maxCallsPerMinute: Int?)] = [:]
                    var orderedTools: [String] = []
                    for rule in policy.rules where rule.server == "*" && rule.tool != "*" {
                        if policy.rules.contains(where: { $0.server == server && $0.tool == rule.tool }) {
                            continue
                        }
                        if var existing = wildcardToolOverrides[rule.tool] {
                            if mcpActionRestrictiveness(rule.action) > mcpActionRestrictiveness(existing.action) {
                                existing.action = rule.action
                            }
                            existing.maxCallsPerMinute = stricterRateLimit(existing.maxCallsPerMinute, rule.maxCallsPerMinute)
                            wildcardToolOverrides[rule.tool] = existing
                        } else {
                            orderedTools.append(rule.tool)
                            wildcardToolOverrides[rule.tool] = (rule.action, rule.maxCallsPerMinute)
                        }
                    }
                    for toolName in orderedTools {
                        guard let override = wildcardToolOverrides[toolName] else { continue }
                        let moreRestrictiveAction = mcpActionRestrictiveness(override.action) > mcpActionRestrictiveness(decision.action)
                        let stricterRate = isStricterRateLimit(override.maxCallsPerMinute, than: decision.maxCallsPerMinute)
                        guard moreRestrictiveAction || stricterRate else { continue }
                        let effectiveAction = moreRestrictiveAction ? override.action : decision.action
                        let effectiveMaxCallsPerMinute = stricterRateLimit(decision.maxCallsPerMinute, override.maxCallsPerMinute)
                        let overrideKey = "\(server)|\(toolName)|\(effectiveAction)|\(effectiveMaxCallsPerMinute.map(String.init) ?? "nil")"
                        if seenExact.insert(overrideKey).inserted {
                            result.append(
                                MCPToolRule(
                                    server: server,
                                    tool: toolName,
                                    action: effectiveAction,
                                    maxCallsPerMinute: effectiveMaxCallsPerMinute
                                )
                            )
                        }
                    }
                }
            }
        }

        return result
    }

    private static func effectivePolicyMCPAction(
        policy: MCPPolicy,
        server: String,
        tool: String
    ) -> (action: String, maxCallsPerMinute: Int?)? {
        var best: MCPToolRule?
        var bestScore = -1
        for rule in policy.rules {
            let serverMatches = (rule.server == server) || (rule.server == "*")
            let toolMatches = (rule.tool == tool) || (rule.tool == "*")
            guard serverMatches && toolMatches else { continue }
            let score = (rule.server == "*" ? 0 : 2) + (rule.tool == "*" ? 0 : 1)
            if score > bestScore {
                bestScore = score
                best = rule
            } else if score == bestScore, let current = best {
                if mcpActionRestrictiveness(rule.action) > mcpActionRestrictiveness(current.action) {
                    best = rule
                }
            }
        }
        if let best {
            return (best.action, best.maxCallsPerMinute)
        }
        return (policy.defaultAction, nil)
    }
}
