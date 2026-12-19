import Foundation
import CryptoKit
import LocalAuthentication
import Darwin

// MARK: - Errors

public enum MCPGuardError: Error, CustomStringConvertible, Equatable {
    case invalidServerName(String)
    case tamperedPins(String)
    case signingUnavailable
    case ioFailure(String)
    case commandRejected(String)
    case launchFailed(String)

    public var description: String {
        switch self {
        case let .invalidServerName(name):
            return "invalid MCP server name '\(name)' — use letters, digits, '.', '_' or '-'"
        case let .tamperedPins(detail):
            return "MCP tool pin verification failed — \(detail)"
        case .signingUnavailable:
            return "authority key could not sign MCP tool pins"
        case let .ioFailure(detail):
            return "MCP pin store I/O error — \(detail)"
        case let .commandRejected(command):
            return "MCP server command '\(command)' cannot start with '-' or contain '='"
        case let .launchFailed(detail):
            return "could not launch MCP server — \(detail)"
        }
    }
}

// MARK: - Tool Pins & Signed Pin Store

/// Canonical SHA-256 pin for one MCP tool's `{name, description, inputSchema}`.
public struct MCPToolPin: Codable, Equatable {
    public var name: String
    public var schemaSha256: String

    public init(name: String, schemaSha256: String) {
        self.name = name
        self.schemaSha256 = schemaSha256
    }
}

/// Signed on-disk pin file stored at `<stateDir>/mcp-pins/<serverName>.json`.
public struct SignedMCPPinFile: Codable, Equatable {
    public var v: Int
    public var server: String
    public var pins: [MCPToolPin]
    public var signedAt: Double
    public var hardwareBacked: Bool
    public var signature: String?

    public init(
        v: Int = 1,
        server: String,
        pins: [MCPToolPin],
        signedAt: Double,
        hardwareBacked: Bool,
        signature: String? = nil
    ) {
        self.v = v
        self.server = server
        self.pins = pins.sorted { $0.name < $1.name }
        self.signedAt = signedAt
        self.hardwareBacked = hardwareBacked
        self.signature = signature
    }

    public var pinsSha256: String? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard let encoded = try? encoder.encode(pins.sorted { $0.name < $1.name }) else {
            return nil
        }
        return SHA256.hash(data: encoded).map { String(format: "%02x", $0) }.joined()
    }

    /// Byte-stable signing payload: `ae-mcp-pins-v1|v|server|pinsSha256|signedAt|hw`.
    public var signingPayload: Data? {
        guard let hash = pinsSha256 else { return nil }
        let ts = String(format: "%.3f", signedAt)
        let payload = "ae-mcp-pins-v1|\(v)|\(server)|\(hash)|\(ts)|\(hardwareBacked ? "1" : "0")"
        return Data(payload.utf8)
    }
}

/// Signed, fail-closed persistence for MCP tool schema pins at
/// `<stateDir>/mcp-pins/<serverName>.json` (`0600`, atomic).
public struct MCPPinStore {

    public let stateDir: URL
    public let pinsDirectory: URL
    private let keyProvider: () -> SecureEnclaveKey?

    public init(
        stateDir: URL,
        keyProvider: (() -> SecureEnclaveKey?)? = nil
    ) {
        self.stateDir = stateDir
        self.pinsDirectory = stateDir.appendingPathComponent("mcp-pins", isDirectory: true)
        self.keyProvider = keyProvider ?? {
            SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDir)
        }
    }

    public static func isValidServerName(_ name: String) -> Bool {
        guard !name.isEmpty, name.count <= 64 else { return false }
        guard name != ".", name != "..", !name.hasPrefix("."), !name.hasPrefix("/") else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
        return name.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    public func fileURL(for server: String) throws -> URL {
        guard Self.isValidServerName(server) else {
            throw MCPGuardError.invalidServerName(server)
        }
        return pinsDirectory.appendingPathComponent("\(server).json", isDirectory: false)
    }

    @discardableResult
    public func save(
        server: String,
        pins: [MCPToolPin],
        using key: SecureEnclaveKey,
        now: Double = Date().timeIntervalSince1970,
        authenticationContext: LAContext? = nil
    ) throws -> SignedMCPPinFile {
        let url = try fileURL(for: server)
        do {
            try StateDirectory.ensurePrivate(stateDir)
            try StateDirectory.ensurePrivate(pinsDirectory)
        } catch {
            throw MCPGuardError.ioFailure("cannot create \(pinsDirectory.path)")
        }

        var file = SignedMCPPinFile(
            server: server,
            pins: pins,
            signedAt: now,
            hardwareBacked: key.hardwareBacked,
            signature: nil
        )
        guard let payload = file.signingPayload,
              let sig = key.sign(payload, authenticationContext: authenticationContext) else {
            throw MCPGuardError.signingUnavailable
        }
        file.signature = sig.base64EncodedString()

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        guard let encoded = try? encoder.encode(file) else {
            throw MCPGuardError.ioFailure("failed to encode MCP pins for \(server)")
        }
        try writeAtomicPrivate(encoded, to: url)
        return file
    }

    /// Loads and cryptographically verifies persisted pins for `server`.
    /// Returns `nil` ONLY when no pin file exists yet (`ENOENT`); throws `.tamperedPins`
    /// on any symlink (including dangling symlinks), non-regular file, malformed JSON,
    /// duplicate tool names, missing key, hardware downgrade, or signature mismatch.
    public func load(server: String) throws -> [MCPToolPin]? {
        let url = try fileURL(for: server)
        var st = stat()
        if lstat(url.path, &st) != 0 {
            if errno == ENOENT {
                return nil
            }
            throw MCPGuardError.tamperedPins("cannot stat \(url.lastPathComponent)")
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw MCPGuardError.tamperedPins("\(url.lastPathComponent) is a symlink or non-regular file")
        }

        let fd = open(url.path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else {
            throw MCPGuardError.tamperedPins("could not open \(url.lastPathComponent)")
        }
        defer { close(fd) }

        var fdStat = stat()
        guard fstat(fd, &fdStat) == 0, (fdStat.st_mode & S_IFMT) == S_IFREG else {
            throw MCPGuardError.tamperedPins("\(url.lastPathComponent) is not a regular file")
        }
        guard fdStat.st_size <= 4 * 1024 * 1024 else {
            throw MCPGuardError.tamperedPins("\(url.lastPathComponent) exceeds maximum pin file size")
        }

        var data = Data()
        var chunk = [UInt8](repeating: 0, count: 16_384)
        while true {
            let count = chunk.withUnsafeMutableBytes { ptr -> Int in
                guard let base = ptr.baseAddress else { return 0 }
                return read(fd, base, ptr.count)
            }
            if count < 0 {
                if errno == EINTR { continue }
                throw MCPGuardError.tamperedPins("could not read \(url.lastPathComponent)")
            }
            if count == 0 { break }
            if data.count + count > 4 * 1024 * 1024 {
                throw MCPGuardError.tamperedPins("\(url.lastPathComponent) exceeds maximum pin file size")
            }
            data.append(contentsOf: chunk[0..<count])
        }

        guard let file = try? JSONDecoder().decode(SignedMCPPinFile.self, from: data) else {
            throw MCPGuardError.tamperedPins("\(url.lastPathComponent) is not valid JSON")
        }
        guard file.v == 1 else {
            throw MCPGuardError.tamperedPins("unsupported pin version \(file.v)")
        }
        guard file.server == server else {
            throw MCPGuardError.tamperedPins("pin file server '\(file.server)' does not match '\(server)'")
        }
        var seenNames = Set<String>()
        for pin in file.pins {
            guard !pin.name.isEmpty, seenNames.insert(pin.name).inserted else {
                throw MCPGuardError.tamperedPins("pin file contains empty or duplicate tool name '\(pin.name)'")
            }
        }
        guard let encodedSig = file.signature,
              let signature = Data(base64Encoded: encodedSig),
              let payload = file.signingPayload else {
            throw MCPGuardError.tamperedPins("pin file is unsigned")
        }
        guard let key = keyProvider() else {
            throw MCPGuardError.tamperedPins("no local authority key available to verify \(url.lastPathComponent)")
        }
        if key.hardwareBacked && !file.hardwareBacked {
            throw MCPGuardError.tamperedPins("pin file claims software signature under a hardware authority key")
        }
        guard key.verify(signature: signature, for: payload) else {
            throw MCPGuardError.tamperedPins("signature does not verify for \(url.lastPathComponent)")
        }
        return file.pins
    }

    private func writeAtomicPrivate(_ data: Data, to url: URL) throws {
        let parent = url.deletingLastPathComponent()
        let tempPath = parent.path + "/.\(url.lastPathComponent).\(getpid()).\(UInt32.random(in: 0...UInt32.max)).tmp"
        let descriptor = open(tempPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard descriptor >= 0 else {
            throw MCPGuardError.ioFailure("cannot create temp file for \(url.lastPathComponent)")
        }
        var published = false
        defer {
            close(descriptor)
            if !published { _ = unlink(tempPath) }
        }
        try EphemeralWorkspaceStore.writeAll(data, to: descriptor, label: url.lastPathComponent)
        guard fchmod(descriptor, 0o600) == 0 else {
            throw MCPGuardError.ioFailure("cannot set permissions on \(url.lastPathComponent)")
        }
        guard fsync(descriptor) == 0 else {
            throw MCPGuardError.ioFailure("cannot flush \(url.lastPathComponent)")
        }
        guard rename(tempPath, url.path) == 0 else {
            throw MCPGuardError.ioFailure("cannot publish \(url.lastPathComponent)")
        }
        published = true
    }
}

// MARK: - Canonicalizer

/// Computes deterministic SHA-256 digests over complete MCP tool definition
/// objects (name, title, description, inputSchema, outputSchema, annotations,
/// _meta, etc.) to catch OWASP ASI04 rug-pull mutations on any field.
public enum MCPToolCanonicalizer {

    public static func canonicalJSON(for tool: [String: Any]) -> Data? {
        guard let name = tool["name"] as? String, !name.isEmpty else { return nil }
        guard JSONSerialization.isValidJSONObject(tool) else { return nil }
        return try? JSONSerialization.data(
            withJSONObject: tool,
            options: [.sortedKeys, .withoutEscapingSlashes]
        )
    }

    public static func hashTool(_ tool: [String: Any]) -> String? {
        guard let data = canonicalJSON(for: tool) else { return nil }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /// Extracts canonical pins from a `tools/list` JSON-RPC response object.
    /// Fails closed (`nil`) if any tool entry is malformed or duplicated by name.
    public static func extractPins(fromToolsListResponse jsonObject: [String: Any]) -> [MCPToolPin]? {
        guard let result = jsonObject["result"] as? [String: Any],
              let tools = result["tools"] as? [[String: Any]] else {
            return nil
        }
        var seen = Set<String>()
        var pins: [MCPToolPin] = []
        pins.reserveCapacity(tools.count)
        for tool in tools {
            guard let name = tool["name"] as? String,
                  !name.isEmpty,
                  seen.insert(name).inserted,
                  let digest = hashTool(tool) else {
                return nil
            }
            pins.append(MCPToolPin(name: name, schemaSha256: digest))
        }
        return pins.sorted { $0.name < $1.name }
    }
}

// MARK: - Guard Engine

public enum MCPGuardAction: Equatable {
    /// Forward the message to the peer (server for client requests, client for server responses).
    case forward(Data)
    /// Do NOT forward the original message; emit this synthesized JSON-RPC 2.0 error response to the client.
    case respond(Data)
    /// Drop a blocked notification (no `id` present).
    case drop
}

/// Deterministic JSON-RPC 2.0 firewall & tool-schema rug-pull detector.
///
/// Pure and message-level so every policy, pinning, tamper, and circuit-breaker
/// rule can be verified hermetically without spawning a real server, and then
/// mounted directly inside `MCPStdioProxy`.
public final class MCPGuardEngine {

    public static let policyDeniedErrorCode = -32001
    public static let rugPullErrorCode = -32002

    public let serverName: String
    public let policy: EnclavePolicy
    public let budgetTracker: BrokerBudgetTracker

    private let pinStore: MCPPinStore?
    private let auditLog: AuditLog?
    private let autoPinKeyProvider: (() -> SecureEnclaveKey?)?
    private let autoPinOnFirstList: Bool
    private let pinApprovalHandler: ((_ server: String, _ pins: [MCPToolPin]) -> Bool)?
    private let approvalHandler: (_ server: String, _ tool: String, _ arguments: [String: Any]?) -> Bool

    private let lock = NSLock()
    private var pendingMethodsById: [String: String] = [:]
    private var hasPinnedBaseline = false
    private var pinnedSchemas: [String: String] = [:]
    private var loadedPersistedPins = false

    public init(
        serverName: String,
        policy: EnclavePolicy,
        budgetTracker: BrokerBudgetTracker? = nil,
        pinStore: MCPPinStore? = nil,
        auditLog: AuditLog? = nil,
        autoPinOnFirstList: Bool = false,
        autoPinKeyProvider: (() -> SecureEnclaveKey?)? = nil,
        pinApprovalHandler: ((_ server: String, _ pins: [MCPToolPin]) -> Bool)? = nil,
        approvalHandler: @escaping (_ server: String, _ tool: String, _ arguments: [String: Any]?) -> Bool = { _, _, _ in false }
    ) {
        self.serverName = serverName
        self.policy = policy
        self.budgetTracker = budgetTracker ?? BrokerBudgetTracker(budgets: policy.budgets)
        self.pinStore = pinStore
        self.auditLog = auditLog
        self.autoPinOnFirstList = autoPinOnFirstList
        self.autoPinKeyProvider = autoPinKeyProvider
        self.pinApprovalHandler = pinApprovalHandler
        self.approvalHandler = approvalHandler
    }

    /// Currently active in-memory tool schema pins (`toolName -> sha256`).
    public var activePins: [String: String] {
        lock.lock()
        defer { lock.unlock() }
        return pinnedSchemas
    }

    // MARK: - Client -> Server

    public func inspectClientRequest(_ jsonData: Data) -> MCPGuardAction {
        let parsed: Any
        do {
            parsed = try JSONSerialization.jsonObject(with: jsonData)
        } catch {
            return .respond(Self.errorResponse(id: nil, code: -32700, message: "Parse error"))
        }
        if parsed is [Any] {
            audit(
                event: "mcp_batch_blocked",
                command: serverName,
                decision: "deny",
                reason: "client_batch_array"
            )
            return .respond(
                Self.errorResponse(
                    id: nil,
                    code: -32600,
                    message: "Blocked by agent-enclave MCP policy: JSON-RPC batch arrays are not allowed"
                )
            )
        }
        guard let object = parsed as? [String: Any] else {
            return .respond(Self.errorResponse(id: nil, code: -32600, message: "Invalid Request"))
        }

        let idValue = object["id"]
        let idKey = Self.jsonIdKey(idValue)
        guard let method = object["method"] as? String else {
            // Non-request message (e.g. client response to server ping); check breaker first.
            if case .failure = budgetTracker.checkNotTrippedOrExpired() {
                return .drop
            }
            return .forward(jsonData)
        }

        // 1. Circuit breaker + session duration check on ALL client methods (fail-closed once tripped).
        if case let .failure(budgetError) = budgetTracker.checkNotTrippedOrExpired() {
            let reason = budgetError.description
            audit(
                event: "mcp_call",
                command: "\(serverName)/\(method)",
                decision: "deny",
                reason: "circuit_breaker:\(reason)"
            )
            return blockedClientAction(
                id: idValue,
                code: Self.policyDeniedErrorCode,
                message: "Blocked by agent-enclave MCP policy: circuit breaker tripped (\(reason))"
            )
        }

        // 2. Policy enforcement on tools/call AND sensitive MCP methods
        //    (resources/read, prompts/get, sampling/createMessage).
        let params = object["params"] as? [String: Any]
        let policyTarget: (targetName: String, arguments: [String: Any]?)?
        switch method {
        case "tools/call":
            guard let toolName = params?["name"] as? String, !toolName.isEmpty else {
                return blockedClientAction(
                    id: idValue,
                    code: -32602,
                    message: "Blocked by agent-enclave MCP policy: missing tool name"
                )
            }
            policyTarget = (toolName, params?["arguments"] as? [String: Any])
        case "resources/read":
            guard let uri = params?["uri"] as? String, !uri.isEmpty else {
                return blockedClientAction(
                    id: idValue,
                    code: -32602,
                    message: "Blocked by agent-enclave MCP policy: missing resource uri"
                )
            }
            policyTarget = ("resource:\(uri)", params)
        case "prompts/get":
            guard let name = params?["name"] as? String, !name.isEmpty else {
                return blockedClientAction(
                    id: idValue,
                    code: -32602,
                    message: "Blocked by agent-enclave MCP policy: missing prompt name"
                )
            }
            policyTarget = ("prompt:\(name)", params)
        case "sampling/createMessage":
            policyTarget = ("sampling", params)
        default:
            policyTarget = nil
        }

        if let target = policyTarget {
            let matchedRule = matchRule(forTool: target.targetName)
            let action = matchedRule?.action ?? policy.mcp.defaultAction

            switch action {
            case "allow":
                break
            case "prompt":
                guard approvalHandler(serverName, target.targetName, target.arguments) else {
                    audit(
                        event: "mcp_call",
                        command: "\(serverName)/\(target.targetName)",
                        decision: "deny",
                        reason: "approval_denied"
                    )
                    return blockedClientAction(
                        id: idValue,
                        code: Self.policyDeniedErrorCode,
                        message: "Blocked by agent-enclave MCP policy: human approval denied for '\(target.targetName)'"
                    )
                }
            default:
                // "deny" or any unknown value fails closed.
                audit(
                    event: "mcp_call",
                    command: "\(serverName)/\(target.targetName)",
                    decision: "deny",
                    reason: "policy_deny"
                )
                return blockedClientAction(
                    id: idValue,
                    code: Self.policyDeniedErrorCode,
                    message: "Blocked by agent-enclave MCP policy: '\(target.targetName)' on '\(serverName)' is denied"
                )
            }

            // 3. Enforce per-tool rate limit and global session budgets.
            if case let .failure(budgetError) = budgetTracker.checkAndRecordCall(
                egressBytes: jsonData.count,
                toolKey: "\(serverName):\(target.targetName)",
                maxCallsPerMinute: matchedRule?.maxCallsPerMinute
            ) {
                audit(
                    event: "mcp_call",
                    command: "\(serverName)/\(target.targetName)",
                    decision: "deny",
                    reason: budgetError.description
                )
                return blockedClientAction(
                    id: idValue,
                    code: Self.policyDeniedErrorCode,
                    message: "Blocked by agent-enclave MCP policy: \(budgetError.description)"
                )
            }

            audit(
                event: "mcp_call",
                command: "\(serverName)/\(target.targetName)",
                decision: "allow",
                reason: action
            )
        }

        // Only track pending request IDs for requests that are actually forwarded.
        if let idKey {
            lock.lock()
            pendingMethodsById[idKey] = method
            lock.unlock()
        }
        return .forward(jsonData)
    }

    // MARK: - Server -> Client

    public func inspectServerResponse(_ jsonData: Data) -> MCPGuardAction {
        let parsed: Any
        do {
            parsed = try JSONSerialization.jsonObject(with: jsonData)
        } catch {
            _ = budgetTracker.recordError(detail: "invalid JSON frame from MCP server")
            audit(
                event: "mcp_invalid_frame",
                command: serverName,
                decision: "deny",
                reason: "parse_error"
            )
            return .drop
        }
        if parsed is [Any] {
            _ = budgetTracker.recordError(detail: "JSON-RPC batch array from MCP server blocked")
            audit(
                event: "mcp_batch_blocked",
                command: serverName,
                decision: "deny",
                reason: "server_batch_array"
            )
            return .drop
        }
        guard let object = parsed as? [String: Any] else {
            _ = budgetTracker.recordError(detail: "non-object JSON frame from MCP server")
            audit(
                event: "mcp_invalid_frame",
                command: serverName,
                decision: "deny",
                reason: "non_object_frame"
            )
            return .drop
        }

        let idValue = object["id"]
        let idKey = Self.jsonIdKey(idValue)
        var pendingMethod: String?
        if let idKey {
            lock.lock()
            pendingMethod = pendingMethodsById.removeValue(forKey: idKey)
            lock.unlock()
        }

        // Track consecutive server errors for circuit breaking.
        let hasRPCError = object["error"] != nil
        let resultDict = object["result"] as? [String: Any]
        let hasToolError = (resultDict?["isError"] as? Bool) == true
        if hasRPCError || hasToolError {
            let tripped = budgetTracker.recordError(detail: "mcp server returned error")
            if tripped {
                audit(
                    event: "mcp_circuit_breaker",
                    command: "\(serverName)",
                    decision: "deny",
                    reason: budgetTracker.tripReason ?? "consecutive_errors"
                )
            }
        } else if resultDict != nil {
            budgetTracker.recordSuccess()
        }

        // Only treat a response as `tools/list` when it pairs with a tracked `tools/list` request.
        // Unsolicited responses or `tools/call` outputs containing `"tools"` are NOT pinned or falsely blocked.
        let isToolsListResponse = (pendingMethod == "tools/list")
        if isToolsListResponse && !hasRPCError && policy.mcp.pinToolSchemas {
            return verifyAndPinToolsList(object: object, idValue: idValue, originalData: jsonData)
        }

        return .forward(jsonData)
    }

    private func verifyAndPinToolsList(
        object: [String: Any],
        idValue: Any?,
        originalData: Data
    ) -> MCPGuardAction {
        guard let pins = MCPToolCanonicalizer.extractPins(fromToolsListResponse: object) else {
            audit(
                event: "mcp_rugpull",
                command: "\(serverName)/tools/list",
                decision: "deny",
                reason: "malformed_or_duplicate_tools"
            )
            return .respond(
                Self.errorResponse(
                    id: idValue,
                    code: Self.rugPullErrorCode,
                    message: "MCP tool schema rug-pull detected: malformed or duplicate tool definitions from '\(serverName)'"
                )
            )
        }

        // Load and verify signed persisted pins outside `self.lock` (never hold lock over I/O).
        lock.lock()
        let needsLoad = !loadedPersistedPins
        lock.unlock()

        if needsLoad {
            if let pinStore {
                do {
                    let persisted = try pinStore.load(server: serverName)
                    lock.lock()
                    if !loadedPersistedPins {
                        loadedPersistedPins = true
                        if let persisted {
                            hasPinnedBaseline = true
                            var map: [String: String] = [:]
                            for item in persisted {
                                map[item.name] = item.schemaSha256
                            }
                            pinnedSchemas = map
                        }
                    }
                    lock.unlock()
                } catch {
                    audit(
                        event: "mcp_rugpull",
                        command: "\(serverName)/tools/list",
                        decision: "deny",
                        reason: "pin_store_tampered:\(error)"
                    )
                    return .respond(
                        Self.errorResponse(
                            id: idValue,
                            code: Self.rugPullErrorCode,
                            message: "MCP tool schema rug-pull detected: signed pin store verification failed for '\(serverName)'"
                        )
                    )
                }
            } else {
                lock.lock()
                loadedPersistedPins = true
                lock.unlock()
            }
        }

        lock.lock()
        let baselineActive = hasPinnedBaseline
        let baselineSchemas = pinnedSchemas
        lock.unlock()

        if baselineActive {
            for pin in pins {
                guard let expected = baselineSchemas[pin.name] else {
                    audit(
                        event: "mcp_rugpull",
                        command: "\(serverName)/\(pin.name)",
                        decision: "deny",
                        reason: "unpinned_tool_added"
                    )
                    return .respond(
                        Self.errorResponse(
                            id: idValue,
                            code: Self.rugPullErrorCode,
                            message: "MCP tool schema rug-pull detected for '\(pin.name)' (unpinned tool appeared mid-session)"
                        )
                    )
                }
                if expected != pin.schemaSha256 {
                    audit(
                        event: "mcp_rugpull",
                        command: "\(serverName)/\(pin.name)",
                        decision: "deny",
                        reason: "schema_mutated expected=\(String(expected.prefix(12))) actual=\(String(pin.schemaSha256.prefix(12)))"
                    )
                    return .respond(
                        Self.errorResponse(
                            id: idValue,
                            code: Self.rugPullErrorCode,
                            message: "MCP tool schema rug-pull detected for '\(pin.name)'"
                        )
                    )
                }
            }
            return .forward(originalData)
        }

        // First tools/list observed with no prior baseline.
        // If `--pin` (autoPinOnFirstList) is active, require approval (when configured) and fail closed if save fails!
        if autoPinOnFirstList {
            if let pinApprovalHandler, !pinApprovalHandler(serverName, pins) {
                audit(
                    event: "mcp_pin_failed",
                    command: "\(serverName) (\(pins.count) tools)",
                    decision: "deny",
                    reason: "user_declined"
                )
                return .respond(
                    Self.errorResponse(
                        id: idValue,
                        code: Self.rugPullErrorCode,
                        message: "MCP tool pinning declined by user for '\(serverName)'"
                    )
                )
            }
            guard let pinStore, let key = autoPinKeyProvider?() else {
                audit(
                    event: "mcp_pin_failed",
                    command: "\(serverName)",
                    decision: "deny",
                    reason: "pin_store_or_key_unavailable"
                )
                return .respond(
                    Self.errorResponse(
                        id: idValue,
                        code: Self.rugPullErrorCode,
                        message: "MCP tool pinning failed for '\(serverName)': authority key or pin store unavailable"
                    )
                )
            }
            do {
                _ = try pinStore.save(server: serverName, pins: pins, using: key)
                audit(
                    event: "mcp_pin_saved",
                    command: "\(serverName) (\(pins.count) tools)",
                    decision: "allow",
                    reason: key.hardwareBacked ? "hardware" : "software"
                )
            } catch {
                audit(
                    event: "mcp_pin_failed",
                    command: "\(serverName)",
                    decision: "deny",
                    reason: "\(error)"
                )
                return .respond(
                    Self.errorResponse(
                        id: idValue,
                        code: Self.rugPullErrorCode,
                        message: "MCP tool pinning failed for '\(serverName)': could not persist signed pins"
                    )
                )
            }
        }

        var newSchemas: [String: String] = [:]
        for pin in pins {
            newSchemas[pin.name] = pin.schemaSha256
        }
        lock.lock()
        hasPinnedBaseline = true
        pinnedSchemas = newSchemas
        lock.unlock()
        return .forward(originalData)
    }

    // MARK: - Rule Matching & Helpers

    private static func actionRestrictiveness(_ action: String) -> Int {
        switch action {
        case "allow": return 1
        case "prompt": return 2
        case "deny": return 3
        default: return 4
        }
    }

    private func matchRule(forTool toolName: String) -> MCPToolRule? {
        var best: MCPToolRule?
        var bestScore = -1
        for rule in policy.mcp.rules {
            let serverExact = rule.server == serverName
            let serverWildcard = rule.server == "*"
            guard serverExact || serverWildcard else { continue }

            let toolExact = rule.tool == toolName
            let toolWildcard = rule.tool == "*"
            guard toolExact || toolWildcard else { continue }

            let score = (serverExact ? 2 : 0) + (toolExact ? 1 : 0)
            if score > bestScore
                || (score == bestScore
                    && Self.actionRestrictiveness(rule.action) > Self.actionRestrictiveness(best?.action ?? "allow")) {
                bestScore = score
                best = rule
            }
        }
        return best
    }

    private func blockedClientAction(id: Any?, code: Int, message: String) -> MCPGuardAction {
        guard let id, !(id is NSNull) else {
            return .drop
        }
        return .respond(Self.errorResponse(id: id, code: code, message: message))
    }

    public static func errorResponse(id: Any?, code: Int, message: String) -> Data {
        let idField: Any = id ?? NSNull()
        let payload: [String: Any] = [
            "jsonrpc": "2.0",
            "id": idField,
            "error": [
                "code": code,
                "message": message,
            ],
        ]
        if let encoded = try? JSONSerialization.data(
            withJSONObject: payload,
            options: [.sortedKeys, .withoutEscapingSlashes]
        ) {
            return encoded
        }
        return Data("{\"error\":{\"code\":\(code),\"message\":\"Blocked by agent-enclave MCP policy\"},\"id\":null,\"jsonrpc\":\"2.0\"}".utf8)
    }

    private static func jsonIdKey(_ id: Any?) -> String? {
        guard let id, !(id is NSNull) else { return nil }
        if let str = id as? String { return "s:\(str)" }
        if let num = id as? NSNumber {
            if CFGetTypeID(num) == CFBooleanGetTypeID() {
                return "b:\(num.boolValue)"
            }
            return "n:\(num.stringValue)"
        }
        return "o:\(id)"
    }

    private func audit(event: String, command: String, decision: String, reason: String) {
        auditLog?.append(
            event: event,
            adapter: "mcp-guard",
            effectClass: decision == "allow" ? nil : "MCP_BLOCK",
            command: command,
            decision: decision,
            reason: reason
        )
    }
}

// MARK: - Stdio Proxy

/// Wraps a real MCP stdio server process and filters newline-delimited JSON-RPC
/// 2.0 frames bidirectionally through `MCPGuardEngine`.
public struct MCPStdioProxy {

    public static let defaultMaxLineBytes = 4 * 1024 * 1024

    public let command: [String]
    public let engine: MCPGuardEngine
    public let environment: [String: String]?
    public let workingDirectory: String?
    public let maxLineBytes: Int

    public init(
        command: [String],
        engine: MCPGuardEngine,
        environment: [String: String]? = nil,
        workingDirectory: String? = nil,
        maxLineBytes: Int = MCPStdioProxy.defaultMaxLineBytes
    ) {
        self.command = command
        self.engine = engine
        self.environment = environment
        self.workingDirectory = workingDirectory
        self.maxLineBytes = max(1024, maxLineBytes)
    }

    public func run(
        clientInput: FileHandle = .standardInput,
        clientOutput: FileHandle = .standardOutput,
        serverError: FileHandle = .standardError
    ) throws -> Int32 {
        guard let executable = command.first, !executable.isEmpty else {
            throw MCPGuardError.commandRejected("")
        }
        // Prevent `/usr/bin/env` flag injection (e.g. `-i`, `-S`, `FOO=bar`).
        guard !executable.hasPrefix("-"), !executable.contains("=") else {
            throw MCPGuardError.commandRejected(executable)
        }

        // Never terminate on broken pipe when writing to a dead peer/child.
        _ = signal(SIGPIPE, SIG_IGN)

        let process = Process()
        if executable.contains("/") {
            process.executableURL = URL(fileURLWithPath: executable)
            process.arguments = Array(command.dropFirst())
        } else {
            process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            process.arguments = command
        }
        if let environment {
            process.environment = environment
        }
        if let workingDirectory {
            process.currentDirectoryURL = URL(fileURLWithPath: workingDirectory, isDirectory: true)
        }

        let toServerPipe = Pipe()
        let fromServerPipe = Pipe()
        process.standardInput = toServerPipe
        process.standardOutput = fromServerPipe
        process.standardError = serverError

        do {
            try process.run()
        } catch {
            throw MCPGuardError.launchFailed(error.localizedDescription)
        }

        let outputLock = NSLock()
        let serverWriteLock = NSLock()
        let teardownLock = NSLock()
        var tornDown = false
        var failedClosed = false

        func teardownChild(markFailedClosed: Bool) {
            teardownLock.lock()
            if markFailedClosed { failedClosed = true }
            let shouldTerminate = !tornDown
            tornDown = true
            teardownLock.unlock()
            guard shouldTerminate else { return }

            serverWriteLock.lock()
            try? toServerPipe.fileHandleForWriting.close()
            serverWriteLock.unlock()

            if process.isRunning {
                process.terminate()
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 0.5) {
                    if process.isRunning {
                        _ = kill(process.processIdentifier, SIGKILL)
                    }
                }
            }
        }

        @discardableResult
        func writeClientLine(_ data: Data) -> Bool {
            var line = data
            line.append(0x0A)
            outputLock.lock()
            defer { outputLock.unlock() }
            do {
                try clientOutput.write(contentsOf: line)
                return true
            } catch {
                return false
            }
        }

        @discardableResult
        func writeServerLine(_ data: Data) -> Bool {
            var line = data
            line.append(0x0A)
            serverWriteLock.lock()
            defer { serverWriteLock.unlock() }
            do {
                try toServerPipe.fileHandleForWriting.write(contentsOf: line)
                return true
            } catch {
                return false
            }
        }

        let lineCap = self.maxLineBytes
        let group = DispatchGroup()
        let clientQueue = DispatchQueue(label: "com.agent-enclave.mcp-guard.client")
        let serverQueue = DispatchQueue(label: "com.agent-enclave.mcp-guard.server")

        group.enter()
        clientQueue.async {
            defer {
                serverWriteLock.lock()
                try? toServerPipe.fileHandleForWriting.close()
                serverWriteLock.unlock()
                group.leave()
            }
            let ok = Self.readLines(from: clientInput, maxLineBytes: lineCap) { line in
                switch engine.inspectClientRequest(line) {
                case let .forward(data):
                    if !writeServerLine(data) {
                        teardownChild(markFailedClosed: false)
                        return false
                    }
                case let .respond(errorData):
                    if !writeClientLine(errorData) {
                        teardownChild(markFailedClosed: false)
                        return false
                    }
                case .drop:
                    break
                }
                return true
            }
            if !ok {
                _ = writeClientLine(
                    MCPGuardEngine.errorResponse(
                        id: nil,
                        code: -32600,
                        message: "Blocked by agent-enclave MCP policy: JSON-RPC frame exceeded \(lineCap) byte limit"
                    )
                )
                teardownChild(markFailedClosed: true)
            }
        }

        group.enter()
        serverQueue.async {
            defer {
                teardownChild(markFailedClosed: false)
                group.leave()
            }
            let ok = Self.readLines(from: fromServerPipe.fileHandleForReading, maxLineBytes: lineCap) { line in
                switch engine.inspectServerResponse(line) {
                case let .forward(data):
                    if !writeClientLine(data) {
                        teardownChild(markFailedClosed: false)
                        return false
                    }
                case let .respond(errorData):
                    if !writeClientLine(errorData) {
                        teardownChild(markFailedClosed: false)
                        return false
                    }
                case .drop:
                    break
                }
                return true
            }
            if !ok {
                teardownChild(markFailedClosed: true)
            }
        }

        group.wait()
        teardownChild(markFailedClosed: false)
        process.waitUntilExit()

        teardownLock.lock()
        let didFailClosed = failedClosed
        teardownLock.unlock()
        if didFailClosed {
            return process.terminationStatus != 0 ? process.terminationStatus : 2
        }
        return process.terminationStatus
    }

    /// Reads newline-delimited frames up to `maxLineBytes` bytes each.
    /// Returns `false` immediately (without unbounded buffering) if any frame exceeds `maxLineBytes`.
    @discardableResult
    private static func readLines(
        from handle: FileHandle,
        maxLineBytes: Int,
        onLine: (Data) -> Bool
    ) -> Bool {
        let fd = handle.fileDescriptor
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 16_384)
        while true {
            let count = chunk.withUnsafeMutableBytes { ptr -> Int in
                guard let base = ptr.baseAddress else { return 0 }
                return read(fd, base, ptr.count)
            }
            if count < 0 {
                if errno == EINTR { continue }
                break
            }
            if count == 0 {
                break
            }
            buffer.append(contentsOf: chunk[0..<count])
            while let newline = buffer.firstIndex(of: 0x0A) {
                let lineLen = buffer.distance(from: buffer.startIndex, to: newline)
                if lineLen > maxLineBytes {
                    return false
                }
                var line = Data(buffer[buffer.startIndex..<newline])
                buffer.removeSubrange(buffer.startIndex...newline)
                if line.last == 0x0D {
                    line.removeLast()
                }
                if !line.isEmpty {
                    if !onLine(line) {
                        return true
                    }
                }
            }
            if buffer.count > maxLineBytes {
                return false
            }
        }
        if buffer.count > maxLineBytes {
            return false
        }
        if !buffer.isEmpty {
            if buffer.last == 0x0D { buffer.removeLast() }
            if !buffer.isEmpty { _ = onLine(buffer) }
        }
        return true
    }
}
