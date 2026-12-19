import Foundation
import CryptoKit
import Darwin

/// The narrow set of effects a UX-amortisation grant may cover.
///
/// A grant is convenience, never a security boundary: it can only ever stand in
/// for a prompt on reversible, local work. Irreversible, network, production and
/// self-target operations always ask.
public enum GrantScope: String, Codable, Equatable, CaseIterable {
    case workspaceDelete = "workspace:delete"
    case gitLocal = "git:local"
    case snapshotExec = "exec:snapshot"

    /// Coarse eligibility by effect class. Callers authorizing an actual command
    /// MUST call `covers(_ match: ClassificationMatch)` so remote force-pushes
    /// and hardened/out-of-workspace deletes are never amortized.
    public func covers(_ effectClass: EffectClass) -> Bool {
        switch (self, effectClass) {
        case (.workspaceDelete, .deleteRecursive):
            return true
        case (.gitLocal, .historyDestruct):
            return true
        case (.snapshotExec, .deleteRecursive):
            return true
        default:
            return false
        }
    }

    /// Authoritative grant eligibility check against a full `ClassificationMatch`.
    ///
    /// Never covers remote operations (`git push --force`), hardened/protected
    /// paths (`~/.ssh`, `/etc`, `~`, `/`), workspace escapes, or irreversible classes.
    public func covers(_ match: ClassificationMatch, snapshotCaptured: Bool = false) -> Bool {
        switch (self, match.effectClass) {
        case (.workspaceDelete, .deleteRecursive):
            return !match.targetsHardenedPath && !match.escapesWorkspace
        case (.gitLocal, .historyDestruct):
            return !match.isRemote
        case (.snapshotExec, .deleteRecursive):
            return snapshotCaptured && !match.targetsHardenedPath && !match.escapesWorkspace
        default:
            return false
        }
    }
}

/// A signed, expiring permission for one scope inside one workspace.
public struct GrantToken: Codable, Equatable {

    public var id: String
    public var scope: GrantScope
    public var workspace: String
    public var createdAt: Double
    public var expiresAt: Double
    public var nonce: String
    public var hw: Bool
    public var signature: String?

    public init(
        id: String = UUID().uuidString.lowercased(),
        scope: GrantScope,
        workspace: String,
        createdAt: Double,
        expiresAt: Double,
        nonce: String = ApprovalRequest.makeNonce(),
        hw: Bool = false,
        signature: String? = nil
    ) {
        self.id = id
        self.scope = scope
        self.workspace = workspace
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.nonce = nonce
        self.hw = hw
        self.signature = signature
    }

    /// Canonical bytes the authority key signs.
    public var signingPayload: Data {
        let fields = [
            "ae-grant-v1",
            id,
            scope.rawValue,
            workspace,
            String(format: "%.3f", createdAt),
            String(format: "%.3f", expiresAt),
            nonce,
            hw ? "true" : "false",
        ]
        return Data(fields.joined(separator: "|").utf8)
    }
}

/// Mints, verifies and revokes `GrantToken`s.
///
/// The 15-minute cap is enforced twice — when minting and again when verifying —
/// so a hand-edited `grants.json` cannot buy a longer window even if it carries
/// a signature the authority key really produced.
public final class GrantStore {

    public static let maxDurationSeconds: Double = 900
    public static let defaultDurationSeconds: Double = 900

    public let stateDir: URL
    public let fileURL: URL

    /// Resolved lazily so a `status`-style call never touches the Secure Enclave.
    private let keyProvider: () -> SecureEnclaveKey?

    public init(stateDir: URL, key: SecureEnclaveKey?) {
        let provided = key
        self.stateDir = stateDir
        self.fileURL = stateDir.appendingPathComponent("grants.json", isDirectory: false)
        self.keyProvider = { provided }
    }

    public init(stateDir: URL, keyProvider: @escaping () -> SecureEnclaveKey?) {
        self.stateDir = stateDir
        self.fileURL = stateDir.appendingPathComponent("grants.json", isDirectory: false)
        self.keyProvider = keyProvider
    }

    public convenience init(stateDir: URL) {
        self.init(stateDir: stateDir, keyProvider: {
            SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDir)
        })
    }

    // MARK: - Mint

    public func mint(
        scope: GrantScope,
        workspace: String,
        durationSeconds: Double = GrantStore.defaultDurationSeconds,
        authority: BiometricAuthority
    ) -> Result<GrantToken, DenialReason> {
        let clamped = min(max(durationSeconds, 0), Self.maxDurationSeconds)
        guard clamped >= 1 else { return .failure(.internalError) }
        guard let key = keyProvider() else { return .failure(.enclaveUnavailable) }

        let resolved = Self.canonicalWorkspace(workspace)
        let seconds = Int(clamped)
        let outcome = authority.authorize(
            agentDisplayName: "agent-enclave",
            dangerVerb: "trust \(scope.rawValue) here for \(seconds)s",
            command: "agent-enclave grant \(scope.rawValue) --cwd \(resolved) --for \(seconds)s"
        )
        guard outcome.approved else { return .failure(outcome.reason ?? .userDeclined) }

        let now = Date().timeIntervalSince1970
        var token = GrantToken(
            scope: scope,
            workspace: resolved,
            createdAt: now,
            expiresAt: now + clamped,
            hw: key.hardwareBacked
        )
        guard let signature = key.sign(token.signingPayload, authenticationContext: outcome.context) else {
            return .failure(.internalError)
        }
        token.signature = signature.base64EncodedString()

        var tokens = loadTokens()
        tokens.removeAll { $0.scope == scope && $0.workspace == resolved }
        tokens.append(token)
        save(tokens)
        return .success(token)
    }

    // MARK: - Verify

    public func isGranted(
        scope: GrantScope,
        workspace: String,
        now: Double = Date().timeIntervalSince1970
    ) -> Bool {
        guard let key = keyProvider() else { return false }
        let resolved = Self.canonicalWorkspace(workspace)
        for token in loadTokens() where token.scope == scope {
            guard token.expiresAt > now else { continue }
            guard token.expiresAt - token.createdAt <= Self.maxDurationSeconds + 1 else { continue }
            guard token.expiresAt - now <= Self.maxDurationSeconds + 1 else { continue }
            // A software-signed token must never authenticate a hardware key.
            if key.hardwareBacked && !token.hw { continue }
            guard let encoded = token.signature,
                  let signature = Data(base64Encoded: encoded),
                  key.verify(signature: signature, for: token.signingPayload) else { continue }
            if PathResolver.isInsideWorkspace(resolved, workspace: token.workspace) { return true }
        }
        return false
    }

    public func activeGrants(now: Double = Date().timeIntervalSince1970) -> [GrantToken] {
        guard let key = keyProvider() else { return [] }
        return loadTokens().filter { token in
            guard token.expiresAt > now else { return false }
            guard token.expiresAt - token.createdAt <= Self.maxDurationSeconds + 1 else { return false }
            if key.hardwareBacked && !token.hw { return false }
            guard let encoded = token.signature,
                  let signature = Data(base64Encoded: encoded) else { return false }
            return key.verify(signature: signature, for: token.signingPayload)
        }
    }

    @discardableResult
    public func revokeAll() -> Int {
        let count = loadTokens().count
        try? FileManager.default.removeItem(at: fileURL)
        return count
    }

    // MARK: - Persistence

    public func loadTokens() -> [GrantToken] {
        guard let data = try? Data(contentsOf: fileURL) else { return [] }
        return (try? JSONDecoder().decode([GrantToken].self, from: data)) ?? []
    }

    private func save(_ tokens: [GrantToken]) {
        _ = try? StateDirectory.ensurePrivate(stateDir)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(tokens) else { return }
        try? data.write(to: fileURL, options: .atomic)
        _ = chmod(fileURL.path, 0o600)
    }

    static func canonicalWorkspace(_ raw: String) -> String {
        PathResolver.canonicalize(
            raw,
            cwd: FileManager.default.currentDirectoryPath,
            homeDir: NSHomeDirectory()
        )
    }
}
