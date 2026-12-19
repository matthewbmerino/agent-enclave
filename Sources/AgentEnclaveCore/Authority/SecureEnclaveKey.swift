import Foundation
import CryptoKit
import LocalAuthentication
import Security
import Darwin

/// Where agent-enclave keeps its keys, receipts and audit trail.
///
/// `AGENT_ENCLAVE_STATE_DIR` overrides the location; tests and CI point it at a
/// temporary directory so they never touch a real user's state.
public enum StateDirectory {
    public static let environmentKey = "AGENT_ENCLAVE_STATE_DIR"

    public static func defaultURL(environment: [String: String] = ProcessInfo.processInfo.environment) -> URL {
        if let override = environment[environmentKey], !override.isEmpty {
            let expanded = (override as NSString).expandingTildeInPath
            return URL(fileURLWithPath: expanded, isDirectory: true)
        }
        let home = environment["HOME"] ?? NSHomeDirectory()
        return URL(fileURLWithPath: home, isDirectory: true)
            .appendingPathComponent(".cache", isDirectory: true)
            .appendingPathComponent("agent-enclave", isDirectory: true)
    }

    @discardableResult
    public static func ensure(_ url: URL) throws -> URL {
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: nil)
        return url
    }

    /// Creates a directory that only the current user can traverse, and tightens
    /// permissions even when the directory already existed with looser mode bits.
    @discardableResult
    public static func ensurePrivate(_ url: URL) throws -> URL {
        try FileManager.default.createDirectory(
            at: url,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        _ = chmod(url.path, 0o700)
        return url
    }
}

/// A P-256 signing key anchored in the Secure Enclave when one is available.
///
/// Key material is written to `<stateDir>/keys/<kind>.se.blob` with mode 0600.
/// When the Secure Enclave cannot be used (Intel Mac, Rosetta, a build without
/// the keychain entitlement) the class transparently falls back to a software
/// P-256 key and reports `hardwareBacked == false`, so callers can decide
/// whether software signatures are good enough.
public final class SecureEnclaveKey {

    /// The ACL the Secure Enclave enforces before a signature is produced.
    public enum AccessPolicy: String, Codable, Equatable {
        /// No user-presence gate. Only used for the audit chain, which must be
        /// appendable while the user is away.
        case none
        /// Touch ID, Apple Watch or the login password.
        case userPresence
        /// Touch ID / Apple Watch only. Enrolling a new finger or setting a new
        /// password invalidates the key, so a password downgrade cannot sign
        /// with a high-assurance key.
        case biometryCurrentSet
    }

    public enum Kind: String, Equatable {
        case audit
        case authority
        /// The OpenSSH / Git signing identity exposed by `enclave ssh`.
        case ssh

        /// High-assurance default per key purpose.
        var defaultAccessPolicy: AccessPolicy {
            switch self {
            case .audit: return .none
            case .authority: return .userPresence
            case .ssh: return .biometryCurrentSet
            }
        }
    }

    public enum KeyError: Error, CustomStringConvertible {
        case cannotCreateDirectory(String)
        case cannotPersist(String)
        case cannotLoad(String)

        public var description: String {
            switch self {
            case let .cannotCreateDirectory(path): return "cannot create \(path)"
            case let .cannotPersist(path): return "cannot write key to \(path)"
            case let .cannotLoad(path): return "cannot load key from \(path)"
            }
        }
    }

    public let kind: Kind
    public let blobURL: URL
    /// True when signatures are produced by the Secure Enclave itself.
    public private(set) var hardwareBacked: Bool
    /// The actual Secure Enclave ACL achieved when the key was created (or
    /// `.none` for software / unauthenticated audit keys). Callers can inspect
    /// this to detect a downgrade from `.biometryCurrentSet` to `.userPresence`.
    public private(set) var effectiveAccessPolicy: AccessPolicy = .none
    /// True only when a pre-existing blob was present on disk, could not be
    /// loaded (code-signature mismatch, corruption, revoked biometric set) and
    /// was replaced by a freshly minted key during this initialisation.
    public private(set) var wasRotated: Bool = false
    /// SHA-256 hex of the orphaned blob that forced the rotation, when there was one.
    public private(set) var previousBlobSha256: String?

    private let enclaveKey: SecureEnclave.P256.Signing.PrivateKey?
    private let softwareKey: P256.Signing.PrivateKey?

    public init(kind: Kind, stateDir: URL, accessPolicy: AccessPolicy? = nil) throws {
        self.kind = kind
        let keysDirectory = stateDir.appendingPathComponent("keys", isDirectory: true)
        do {
            try StateDirectory.ensurePrivate(stateDir)
            try StateDirectory.ensurePrivate(keysDirectory)
        } catch {
            throw KeyError.cannotCreateDirectory(keysDirectory.path)
        }
        let blobURL = keysDirectory.appendingPathComponent("\(kind.rawValue).se.blob", isDirectory: false)
        self.blobURL = blobURL

        let policy = accessPolicy ?? kind.defaultAccessPolicy
        var orphan: Data?

        if let existing = try? Data(contentsOf: blobURL), !existing.isEmpty {
            if let loaded = Self.loadExisting(existing, authenticationContext: nil) {
                self.enclaveKey = loaded.enclave
                self.softwareKey = loaded.software
                self.hardwareBacked = loaded.enclave != nil
                self.effectiveAccessPolicy = loaded.enclave != nil ? policy : .none
                return
            }
            orphan = existing
        }

        // Nothing usable on disk: mint a fresh key and persist it exclusively so
        // two concurrent hook processes cannot clobber each other.
        let generated = Self.generate(kind: kind, accessPolicy: policy)
        if Self.writeExclusive(generated.blob, to: blobURL) {
            self.enclaveKey = generated.enclave
            self.softwareKey = generated.software
            self.hardwareBacked = generated.enclave != nil
            self.effectiveAccessPolicy = generated.effectivePolicy
            return
        }

        // Another process won the race; adopt whatever it wrote.
        if let raced = try? Data(contentsOf: blobURL), !raced.isEmpty,
           let loaded = Self.loadExisting(raced, authenticationContext: nil) {
            self.enclaveKey = loaded.enclave
            self.softwareKey = loaded.software
            self.hardwareBacked = loaded.enclave != nil
            self.effectiveAccessPolicy = loaded.enclave != nil ? policy : .none
            return
        }

        // A corrupt blob is blocking us: replace it rather than failing every
        // future command. Losing the key only invalidates old signatures, and
        // those are rejected either way — but the caller can now tell the user
        // that their SSH / Git identity changed under them.
        if orphan == nil, let stale = try? Data(contentsOf: blobURL), !stale.isEmpty {
            orphan = stale
        }
        try? FileManager.default.removeItem(at: blobURL)
        guard Self.writeExclusive(generated.blob, to: blobURL) else {
            throw KeyError.cannotLoad(blobURL.path)
        }
        self.enclaveKey = generated.enclave
        self.softwareKey = generated.software
        self.hardwareBacked = generated.enclave != nil
        self.effectiveAccessPolicy = generated.effectivePolicy
        if let orphan {
            self.wasRotated = true
            self.previousBlobSha256 = Self.sha256Hex(orphan)
        }
    }

    // MARK: - Capability

    /// Secure Enclave plus "not running under Rosetta".
    public static func isHardwareAvailable(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> Bool {
        if environment["AGENT_ENCLAVE_NO_SE"] == "1" { return false }
        guard SecureEnclave.isAvailable else { return false }
        var translated: Int32 = 0
        var size = MemoryLayout<Int32>.size
        let result = sysctlbyname("sysctl.proc_translated", &translated, &size, nil, 0)
        if result == 0 && translated == 1 { return false }
        return true
    }

    public var publicKeyData: Data? {
        if let enclaveKey { return enclaveKey.publicKey.compressedRepresentation }
        if let softwareKey { return softwareKey.publicKey.compressedRepresentation }
        return nil
    }

    /// `0x04 || X(32) || Y(32)` — the point format OpenSSH wants inside an
    /// `ecdsa-sha2-nistp256` public key blob.
    public var publicKeyUncompressedData: Data? {
        if let enclaveKey { return enclaveKey.publicKey.x963Representation }
        if let softwareKey { return softwareKey.publicKey.x963Representation }
        return nil
    }

    // MARK: - Signing

    public func sign(_ data: Data, authenticationContext: LAContext? = nil) -> Data? {
        if let enclaveKey {
            if let authenticationContext,
               let bound = try? SecureEnclave.P256.Signing.PrivateKey(
                   dataRepresentation: enclaveKey.dataRepresentation,
                   authenticationContext: authenticationContext
               ) {
                return (try? bound.signature(for: data))?.derRepresentation
            }
            return (try? enclaveKey.signature(for: data))?.derRepresentation
        }
        if let softwareKey {
            return (try? softwareKey.signature(for: data))?.derRepresentation
        }
        return nil
    }

    /// Raw `r(32) || s(32)` ECDSA, exactly what OpenSSH expects inside an
    /// `ecdsa-sha2-nistp256` signature blob.
    public func signRaw(_ data: Data, authenticationContext: LAContext? = nil) -> Data? {
        if let enclaveKey {
            if let authenticationContext,
               let bound = try? SecureEnclave.P256.Signing.PrivateKey(
                   dataRepresentation: enclaveKey.dataRepresentation,
                   authenticationContext: authenticationContext
               ) {
                return (try? bound.signature(for: data))?.rawRepresentation
            }
            return (try? enclaveKey.signature(for: data))?.rawRepresentation
        }
        if let softwareKey {
            return (try? softwareKey.signature(for: data))?.rawRepresentation
        }
        return nil
    }

    public func verify(signature: Data, for data: Data) -> Bool {
        guard let signature = try? P256.Signing.ECDSASignature(derRepresentation: signature) else {
            return false
        }
        if let enclaveKey {
            return enclaveKey.publicKey.isValidSignature(signature, for: data)
        }
        if let softwareKey {
            return softwareKey.publicKey.isValidSignature(signature, for: data)
        }
        return false
    }

    // MARK: - Key material

    struct Generated {
        var enclave: SecureEnclave.P256.Signing.PrivateKey?
        var software: P256.Signing.PrivateKey?
        var blob: Data
        var effectivePolicy: AccessPolicy
    }

    static func generate(kind: Kind, accessPolicy: AccessPolicy? = nil) -> Generated {
        let policy = accessPolicy ?? kind.defaultAccessPolicy
        if isHardwareAvailable() {
            // The authority and SSH keys are anchored inside the Secure Enclave
            // itself, so no same-UID process can silently sign without macOS
            // enforcing Touch ID / Apple Watch.
            if let enclave = Self.makeEnclaveKey(policy: policy) {
                return Generated(enclave: enclave, software: nil, blob: enclave.dataRepresentation, effectivePolicy: policy)
            }
            // A machine without enrolled biometry refuses `.biometryCurrentSet`;
            // `.userPresence` still demands a human, just with the password
            // fallback allowed. Never fall back to an ACL-less Secure Enclave key
            // when a user-presence policy was requested.
            if policy == .biometryCurrentSet,
               let fallback = Self.makeEnclaveKey(policy: .userPresence) {
                return Generated(enclave: fallback, software: nil, blob: fallback.dataRepresentation, effectivePolicy: .userPresence)
            }
            if policy == .none, let enclave = try? SecureEnclave.P256.Signing.PrivateKey() {
                return Generated(enclave: enclave, software: nil, blob: enclave.dataRepresentation, effectivePolicy: .none)
            }
        }
        // Secure Enclave unavailable or refused the request: a software key still
        // gives us tamper evidence, and `hardwareBacked` tells the caller the
        // difference.
        let software = P256.Signing.PrivateKey()
        return Generated(enclave: nil, software: software, blob: software.rawRepresentation, effectivePolicy: .none)
    }

    static func makeEnclaveKey(policy: AccessPolicy) -> SecureEnclave.P256.Signing.PrivateKey? {
        switch policy {
        case .none:
            return try? SecureEnclave.P256.Signing.PrivateKey()
        case .userPresence:
            return makeEnclaveKey(flags: [.privateKeyUsage, .userPresence])
        case .biometryCurrentSet:
            return makeEnclaveKey(flags: [.privateKeyUsage, .biometryCurrentSet])
        }
    }

    private static func makeEnclaveKey(flags: SecAccessControlCreateFlags) -> SecureEnclave.P256.Signing.PrivateKey? {
        var aclError: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            flags,
            &aclError
        ) else {
            return nil
        }
        return try? SecureEnclave.P256.Signing.PrivateKey(accessControl: acl)
    }

    struct Loaded {
        var enclave: SecureEnclave.P256.Signing.PrivateKey?
        var software: P256.Signing.PrivateKey?
    }

    static func loadExisting(_ data: Data, authenticationContext: LAContext?) -> Loaded? {
        if isHardwareAvailable(),
           let enclave = try? SecureEnclave.P256.Signing.PrivateKey(
               dataRepresentation: data,
               authenticationContext: authenticationContext
           ) {
            return Loaded(enclave: enclave, software: nil)
        }
        if let software = try? P256.Signing.PrivateKey(rawRepresentation: data) {
            return Loaded(enclave: nil, software: software)
        }
        return nil
    }

    /// Loads an existing key without ever minting one. Returns nil when no key
    /// has been written yet, so read-only verbs (status, audit verify, pause
    /// check on the fast path) cannot accidentally rotate the key.
    public static func loadIfExists(kind: Kind, stateDir: URL) -> SecureEnclaveKey? {
        let url = stateDir
            .appendingPathComponent("keys", isDirectory: true)
            .appendingPathComponent("\(kind.rawValue).se.blob", isDirectory: false)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        return try? SecureEnclaveKey(kind: kind, stateDir: stateDir)
    }

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /// Atomically publishes `data` at `url` (mode 0600) only when `url` does not
    /// exist yet. Writes to a private sibling temp file, flushes with `fsync`,
    /// then uses `link(2)` so a racing reader never observes a partial blob.
    static func writeExclusive(_ data: Data, to url: URL) -> Bool {
        let directory = url.deletingLastPathComponent()
        let tempName = ".\(url.lastPathComponent).tmp.\(getpid()).\(UInt32.random(in: 0...UInt32.max))"
        let tempURL = directory.appendingPathComponent(tempName, isDirectory: false)

        let descriptor = open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        if descriptor < 0 { return false }
        defer { _ = unlink(tempURL.path) }

        var written = 0
        let bytes = [UInt8](data)
        while written < bytes.count {
            let slice = Array(bytes[written...])
            let result = slice.withUnsafeBytes { buffer -> Int in
                guard let base = buffer.baseAddress else { return -1 }
                return write(descriptor, base, buffer.count)
            }
            if result <= 0 { break }
            written += result
        }
        _ = fchmod(descriptor, 0o600)
        let synced = fsync(descriptor) == 0
        close(descriptor)

        guard written == bytes.count, synced else {
            return false
        }
        return link(tempURL.path, url.path) == 0
    }
}
