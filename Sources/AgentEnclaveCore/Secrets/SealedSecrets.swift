import Foundation
import CryptoKit
import LocalAuthentication
import Security
import Darwin

// MARK: - Agreement key

/// A P-256 key-agreement key anchored in the Secure Enclave when one is
/// available, used to wrap agent credentials for `enclave run --env`.
///
/// The key is minted with a user-presence ACL (`biometryCurrentSet`, falling
/// back to `userPresence` when no biometry is enrolled) and is therefore
/// **never** readable by a same-UID process without a live human. There is no
/// ACL-less Secure Enclave fallback: an unauthenticated agreement key would let
/// any local process decrypt the sealed store, which is the exact threat this
/// layer exists to stop.
///
/// Key material lives at `<stateDir>/keys/secrets.se.blob` (`0600`) and is
/// published with an atomic `temp + fsync + link(2)` so a concurrent reader can
/// never observe a half-written blob.
public final class SecureEnclaveAgreementKey {

    public static let blobName = "secrets.se.blob"

    public let blobURL: URL
    /// True when the private key lives inside the Secure Enclave.
    public private(set) var hardwareBacked: Bool
    /// The ACL requested for this key. It is definitive at creation time; a
    /// reloaded hardware key reports the default policy for the same reason
    /// `SecureEnclaveKey` does — the ACL is not recoverable from the blob.
    public private(set) var effectiveAccessPolicy: SecureEnclaveKey.AccessPolicy
    /// True only when a pre-existing blob could not be loaded and was replaced.
    public private(set) var wasRotated: Bool
    /// SHA-256 hex of the orphaned blob that forced the rotation, when known.
    public private(set) var previousBlobSha256: String?

    private let enclaveKey: SecureEnclave.P256.KeyAgreement.PrivateKey?
    private let softwareKey: P256.KeyAgreement.PrivateKey?

    // MARK: - Lifecycle

    public init(
        stateDir: URL,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) throws {
        let keysDirectory = stateDir.appendingPathComponent("keys", isDirectory: true)
        do {
            try StateDirectory.ensurePrivate(stateDir)
            try StateDirectory.ensurePrivate(keysDirectory)
        } catch {
            throw SecureEnclaveKey.KeyError.cannotCreateDirectory(keysDirectory.path)
        }
        let blobURL = keysDirectory.appendingPathComponent(Self.blobName, isDirectory: false)
        self.blobURL = blobURL

        var orphan: Data?
        let requestedPolicy: SecureEnclaveKey.AccessPolicy = .biometryCurrentSet

        if let existing = try? Data(contentsOf: blobURL), !existing.isEmpty {
            if let loaded = Self.loadExisting(existing, environment: environment) {
                self.enclaveKey = loaded.enclave
                self.softwareKey = loaded.software
                self.hardwareBacked = loaded.enclave != nil
                self.effectiveAccessPolicy = loaded.enclave != nil ? requestedPolicy : .none
                self.wasRotated = false
                self.previousBlobSha256 = nil
                return
            }
            orphan = existing
        }

        // Nothing usable on disk: mint a fresh key and publish it exclusively so
        // two concurrent processes cannot clobber each other.
        let generated = Self.generate(environment: environment)
        if Self.writeExclusive(generated.blob, to: blobURL) {
            self.enclaveKey = generated.enclave
            self.softwareKey = generated.software
            self.hardwareBacked = generated.enclave != nil
            self.effectiveAccessPolicy = generated.effectivePolicy
            self.wasRotated = false
            self.previousBlobSha256 = nil
            return
        }

        // Another process won the race; adopt whatever it wrote.
        if let raced = try? Data(contentsOf: blobURL), !raced.isEmpty,
           let loaded = Self.loadExisting(raced, environment: environment) {
            self.enclaveKey = loaded.enclave
            self.softwareKey = loaded.software
            self.hardwareBacked = loaded.enclave != nil
            self.effectiveAccessPolicy = loaded.enclave != nil ? requestedPolicy : .none
            self.wasRotated = false
            self.previousBlobSha256 = nil
            return
        }

        // A corrupt blob is blocking us: replace it rather than failing every
        // future command, and remember the orphan so the rotation can be audited.
        if orphan == nil, let stale = try? Data(contentsOf: blobURL), !stale.isEmpty {
            orphan = stale
        }
        try? FileManager.default.removeItem(at: blobURL)
        guard Self.writeExclusive(generated.blob, to: blobURL) else {
            throw SecureEnclaveKey.KeyError.cannotLoad(blobURL.path)
        }
        self.enclaveKey = generated.enclave
        self.softwareKey = generated.software
        self.hardwareBacked = generated.enclave != nil
        self.effectiveAccessPolicy = generated.effectivePolicy
        if let orphan {
            self.wasRotated = true
            self.previousBlobSha256 = SecureEnclaveKey.sha256Hex(orphan)
        } else {
            self.wasRotated = false
            self.previousBlobSha256 = nil
        }
    }

    // MARK: - Loading

    /// Loads an existing agreement key without ever minting one. Returns nil
    /// when no key has been written yet, so read-only verbs (`status`,
    /// `secret list`) cannot accidentally rotate the key.
    public static func loadIfExists(
        stateDir: URL,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> SecureEnclaveAgreementKey? {
        let url = stateDir
            .appendingPathComponent("keys", isDirectory: true)
            .appendingPathComponent(blobName, isDirectory: false)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        return try? SecureEnclaveAgreementKey(stateDir: stateDir, environment: environment)
    }

    // MARK: - Cryptography

    public var publicKey: P256.KeyAgreement.PublicKey? {
        if let enclaveKey { return enclaveKey.publicKey }
        if let softwareKey { return softwareKey.publicKey }
        return nil
    }

    /// Derives the ECIES shared secret.
    ///
    /// `authenticationContext` is the `LAContext` a caller already satisfied for
    /// this profile, so a hardware key asks for Touch ID exactly once no matter
    /// how many envelopes it unwraps.
    public func sharedSecret(
        with ephemeralPublicKey: P256.KeyAgreement.PublicKey,
        authenticationContext: LAContext? = nil
    ) throws -> SharedSecret {
        if let enclaveKey {
            if let authenticationContext,
               let bound = try? SecureEnclave.P256.KeyAgreement.PrivateKey(
                   dataRepresentation: enclaveKey.dataRepresentation,
                   authenticationContext: authenticationContext
               ) {
                return try bound.sharedSecretFromKeyAgreement(with: ephemeralPublicKey)
            }
            return try enclaveKey.sharedSecretFromKeyAgreement(with: ephemeralPublicKey)
        }
        if let softwareKey {
            return try softwareKey.sharedSecretFromKeyAgreement(with: ephemeralPublicKey)
        }
        throw SecretError.keyUnavailable
    }

    // MARK: - Key material

    struct Generated {
        var enclave: SecureEnclave.P256.KeyAgreement.PrivateKey?
        var software: P256.KeyAgreement.PrivateKey?
        var blob: Data
        var effectivePolicy: SecureEnclaveKey.AccessPolicy
    }

    static func generate(environment: [String: String]) -> Generated {
        if SecureEnclaveKey.isHardwareAvailable(environment: environment) {
            // `.biometryCurrentSet` invalidates the key if a new finger is
            // enrolled, so a password downgrade cannot unwrap the store.
            if let enclave = makeEnclaveKey(flags: [.privateKeyUsage, .biometryCurrentSet]) {
                return Generated(
                    enclave: enclave,
                    software: nil,
                    blob: enclave.dataRepresentation,
                    effectivePolicy: .biometryCurrentSet
                )
            }
            // A Mac with no enrolled biometry refuses that ACL; `.userPresence`
            // still demands a live human, just with the password fallback.
            if let fallback = makeEnclaveKey(flags: [.privateKeyUsage, .userPresence]) {
                return Generated(
                    enclave: fallback,
                    software: nil,
                    blob: fallback.dataRepresentation,
                    effectivePolicy: .userPresence
                )
            }
            // Deliberately no ACL-less Secure Enclave key here: an agreement key
            // any same-UID process can use is not a secret store.
        }
        let software = P256.KeyAgreement.PrivateKey()
        return Generated(
            enclave: nil,
            software: software,
            blob: software.rawRepresentation,
            effectivePolicy: .none
        )
    }

    private static func makeEnclaveKey(
        flags: SecAccessControlCreateFlags
    ) -> SecureEnclave.P256.KeyAgreement.PrivateKey? {
        var aclError: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            flags,
            &aclError
        ) else {
            return nil
        }
        return try? SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: acl)
    }

    struct Loaded {
        var enclave: SecureEnclave.P256.KeyAgreement.PrivateKey?
        var software: P256.KeyAgreement.PrivateKey?
    }

    static func loadExisting(_ data: Data, environment: [String: String]) -> Loaded? {
        if SecureEnclaveKey.isHardwareAvailable(environment: environment),
           let enclave = try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: data) {
            return Loaded(enclave: enclave, software: nil)
        }
        if let software = try? P256.KeyAgreement.PrivateKey(rawRepresentation: data) {
            return Loaded(enclave: nil, software: software)
        }
        return nil
    }

    /// Atomic, exclusive `0600` publication. Shared with `SecureEnclaveKey` so
    /// both key families use the identical `link(2)` discipline.
    @discardableResult
    static func writeExclusive(_ data: Data, to url: URL) -> Bool {
        SecureEnclaveKey.writeExclusive(data, to: url)
    }
}

// MARK: - Envelope

/// One sealed secret. Every field is ASCII-safe JSON so an envelope can be
/// copied between machines without a binary transport.
public struct SealedEnvelope: Codable, Equatable {
    public var v: Int
    public var profile: String
    public var keyName: String
    /// 33-byte compressed P-256 point.
    public var ephemeralPublicKeyBase64: String
    /// 12-byte random AES-GCM nonce.
    public var nonceBase64: String
    public var ciphertextBase64: String
    /// 16-byte GCM authentication tag.
    public var tagBase64: String
    public var createdAt: Double
    public var hw: Bool

    public init(
        v: Int = 1,
        profile: String,
        keyName: String,
        ephemeralPublicKeyBase64: String,
        nonceBase64: String,
        ciphertextBase64: String,
        tagBase64: String,
        createdAt: Double,
        hw: Bool
    ) {
        self.v = v
        self.profile = profile
        self.keyName = keyName
        self.ephemeralPublicKeyBase64 = ephemeralPublicKeyBase64
        self.nonceBase64 = nonceBase64
        self.ciphertextBase64 = ciphertextBase64
        self.tagBase64 = tagBase64
        self.createdAt = createdAt
        self.hw = hw
    }
}

/// Metadata about one sealed key. Never carries plaintext.
public struct SealedKeyMetadata: Equatable {
    public var keyName: String
    public var createdAt: Double
    public var hw: Bool

    public init(keyName: String, createdAt: Double, hw: Bool) {
        self.keyName = keyName
        self.createdAt = createdAt
        self.hw = hw
    }
}

/// On-disk shape of `<stateDir>/secrets/<profile>.json`.
public struct SealedProfile: Codable, Equatable {
    public var v: Int
    public var profile: String
    public var keys: [SealedEnvelope]

    public init(v: Int = 1, profile: String, keys: [SealedEnvelope]) {
        self.v = v
        self.profile = profile
        self.keys = keys
    }
}

/// Every way sealing or unsealing can refuse.
public enum SecretError: Error, CustomStringConvertible, Equatable {
    case invalidProfileName(String)
    case invalidKeyName(String)
    case forbiddenKeyName(String)
    case profileNotFound(String)
    case keyNotFound(String, String)
    case keyUnavailable
    case hardwareDowngrade
    case decryptionFailed(String)
    case storageFailed(String)

    public var description: String {
        switch self {
        case let .invalidProfileName(name):
            return "invalid profile name '\(name)' — use letters, digits, '.', '_' or '-'"
        case let .invalidKeyName(name):
            return "invalid key name '\(name)' — use A-Z, 0-9 and '_', starting with a letter"
        case let .forbiddenKeyName(name):
            return "'\(name)' cannot be sealed: it would let a secret hijack the child process"
        case let .profileNotFound(profile):
            return "no sealed secrets for profile '\(profile)'"
        case let .keyNotFound(profile, key):
            return "profile '\(profile)' has no sealed key '\(key)'"
        case .keyUnavailable:
            return "the sealed-secrets key is unavailable"
        case .hardwareDowngrade:
            return "a software-sealed secret cannot be opened by a hardware key"
        case let .decryptionFailed(detail):
            return "could not open the sealed secret — \(detail)"
        case let .storageFailed(detail):
            return "could not write the sealed store — \(detail)"
        }
    }
}

// MARK: - Store

/// ECIES-P256-HKDF-SHA256-AES256GCM sealed secret store.
///
/// Sealing needs only the public key, so adding a credential never raises a
/// prompt. Unsealing happens strictly in memory inside `enclave run --env`,
/// which asks for Touch ID once per profile and hands the plaintext straight to
/// the child's environment. Nothing on disk, in argv, or in the audit log ever
/// contains a secret value.
public final class SealedSecretStore {

    public static let envelopeVersion = 1

    public let stateDir: URL
    public let secretsDirectory: URL
    public let agreementKeyURL: URL

    private let environment: [String: String]
    private var cachedKey: SecureEnclaveAgreementKey?

    public init(
        stateDir: URL,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) {
        self.stateDir = stateDir
        self.secretsDirectory = stateDir.appendingPathComponent("secrets", isDirectory: true)
        self.agreementKeyURL = stateDir
            .appendingPathComponent("keys", isDirectory: true)
            .appendingPathComponent(SecureEnclaveAgreementKey.blobName, isDirectory: false)
        self.environment = environment
    }

    // MARK: - Names

    /// `^[A-Za-z0-9._-]{1,64}$`, and never a path traversal or a hidden file.
    public static func isValidProfileName(_ name: String) -> Bool {
        guard !name.isEmpty, name.count <= 64 else { return false }
        guard name != ".", name != ".." else { return false }
        guard !name.hasPrefix("."), !name.hasPrefix("/") else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
        return name.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    /// `^[A-Z_][A-Z0-9_]{0,127}$`.
    public static func isValidKeyName(_ name: String) -> Bool {
        guard !name.isEmpty, name.count <= 128 else { return false }
        guard let first = name.first, first == "_" || (first >= "A" && first <= "Z") else {
            return false
        }
        return name.dropFirst().allSatisfy { character in
            character == "_" || (character >= "A" && character <= "Z") || (character >= "0" && character <= "9")
        }
    }

    /// Names that would let a planted "secret" hijack the dynamic linker,
    /// shell, runtime interpreter, git/SSH transport, or proxy of the child process.
    public static func isForbiddenKeyName(_ name: String) -> Bool {
        let forbiddenPrefixes = [
            "DYLD_", "LD_", "PERL5", "GIT_SSH", "GIT_EXEC", "GIT_CONFIG", "GIT_PROXY",
        ]
        if forbiddenPrefixes.contains(where: { name.hasPrefix($0) }) { return true }
        return forbiddenExactNames.contains(name)
    }

    static let forbiddenExactNames: Set<String> = [
        "PATH", "IFS", "ENV", "BASH_ENV", "PROMPT_COMMAND", "ZDOTDIR", "FPATH", "CDPATH",
        "HOME", "SHELL", "USER", "TMPDIR",
        "NODE_OPTIONS", "NODE_PATH", "NODE_EXTRA_CA_CERTS", "NPM_CONFIG_USERCONFIG",
        "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE",
        "RUBYOPT", "RUBYLIB", "GEM_HOME", "GEM_PATH",
        "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH",
        "EDITOR", "VISUAL", "PAGER",
        "SSH_AUTH_SOCK", "SSH_ASKPASS", "SUDO_ASKPASS",
        "OPENSSL_CONF", "CURL_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR",
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    ]

    // MARK: - Sealing

    /// Seals `plaintext` for `profile`/`keyName` using the public half of the
    /// agreement key only, so no Touch ID prompt is raised while adding a secret.
    @discardableResult
    public func seal(profile: String, keyName: String, plaintext: Data) throws -> SealedEnvelope {
        try Self.validate(profile: profile, keyName: keyName)

        let key = try agreementKey()
        guard let recipient = key.publicKey else { throw SecretError.keyUnavailable }

        let ephemeral = P256.KeyAgreement.PrivateKey()
        let ephemeralPublicKey = ephemeral.publicKey
        let sharedSecret: SharedSecret
        do {
            sharedSecret = try ephemeral.sharedSecretFromKeyAgreement(with: recipient)
        } catch {
            throw SecretError.decryptionFailed("key agreement failed")
        }

        let symmetricKey = Self.deriveKey(
            sharedSecret: sharedSecret,
            profile: profile,
            keyName: keyName,
            ephemeralPublicKey: ephemeralPublicKey,
            recipientPublicKey: recipient
        )
        let aad = Self.additionalData(profile: profile, keyName: keyName, hardware: key.hardwareBacked)

        let nonce = AES.GCM.Nonce()
        let sealed: AES.GCM.SealedBox
        do {
            sealed = try AES.GCM.seal(plaintext, using: symmetricKey, nonce: nonce, authenticating: aad)
        } catch {
            throw SecretError.decryptionFailed("encryption failed")
        }

        let envelope = SealedEnvelope(
            profile: profile,
            keyName: keyName,
            ephemeralPublicKeyBase64: ephemeralPublicKey.compressedRepresentation.base64EncodedString(),
            nonceBase64: Data(nonce).base64EncodedString(),
            ciphertextBase64: sealed.ciphertext.base64EncodedString(),
            tagBase64: sealed.tag.base64EncodedString(),
            createdAt: Date().timeIntervalSince1970,
            hw: key.hardwareBacked
        )
        try store(envelope: envelope)
        return envelope
    }

    // MARK: - Listing

    public func listProfiles() -> [String] {
        guard let entries = try? FileManager.default.contentsOfDirectory(
            at: secretsDirectory,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) else {
            return []
        }
        return entries
            .filter { $0.pathExtension == "json" }
            .map { $0.deletingPathExtension().lastPathComponent }
            .filter { Self.isValidProfileName($0) }
            .sorted()
    }

    public func listKeys(profile: String) -> [SealedKeyMetadata] {
        loadEnvelopes(profile: profile)
            .map { SealedKeyMetadata(keyName: $0.keyName, createdAt: $0.createdAt, hw: $0.hw) }
            .sorted { $0.keyName < $1.keyName }
    }

    public func loadEnvelopes(profile: String) -> [SealedEnvelope] {
        guard Self.isValidProfileName(profile) else { return [] }
        guard let data = try? Data(contentsOf: profileURL(profile)),
              let file = try? JSONDecoder().decode(SealedProfile.self, from: data),
              file.profile == profile else {
            return []
        }
        return file.keys
    }

    public func hasProfile(_ profile: String) -> Bool {
        !loadEnvelopes(profile: profile).isEmpty
    }

    @discardableResult
    public func removeKey(profile: String, keyName: String) throws -> Bool {
        guard Self.isValidProfileName(profile) else { throw SecretError.invalidProfileName(profile) }
        guard Self.isValidKeyName(keyName) else { throw SecretError.invalidKeyName(keyName) }

        guard let data = try? Data(contentsOf: profileURL(profile)),
              var file = try? JSONDecoder().decode(SealedProfile.self, from: data) else {
            return false
        }
        let original = file.keys.count
        file.keys.removeAll { $0.keyName == keyName }
        guard file.keys.count != original else { return false }

        if file.keys.isEmpty {
            try? FileManager.default.removeItem(at: profileURL(profile))
            return true
        }
        try write(file)
        return true
    }

    // MARK: - Unsealing

    /// Decrypts every secret in `profile` with **one** biometric prompt.
    ///
    /// `Result.failure` carries a `DenialReason` because that is what the
    /// caller renders; a wrong key or tampered envelope maps to
    /// `.tamperSuspected`, a missing store maps to `.internalError`.
    public func unsealProfile(
        profile: String,
        authority: BiometricAuthority,
        auditLog: AuditLog,
        commandPreview: String,
        notifyLume: Bool = true,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> Result<[String: String], DenialReason> {
        guard Self.isValidProfileName(profile) else { return .failure(.internalError) }
        let envelopes = loadEnvelopes(profile: profile)
        guard !envelopes.isEmpty else { return .failure(.internalError) }
        guard let key = SecureEnclaveAgreementKey.loadIfExists(
            stateDir: stateDir,
            environment: environment
        ) else {
            return .failure(.enclaveUnavailable)
        }
        if key.wasRotated {
            auditLog.recordKeyRotation(
                kind: "secrets",
                previousBlobSha256: key.previousBlobSha256,
                hardwareBacked: key.hardwareBacked
            )
        }

        // Reject any invalid or forbidden key names BEFORE prompting the user,
        // and surface the exact key names on the Touch ID sheet so a planted
        // variable can never hide behind an opaque count.
        var sortedNames: [String] = []
        sortedNames.reserveCapacity(envelopes.count)
        for envelope in envelopes {
            guard !Self.isForbiddenKeyName(envelope.keyName),
                  Self.isValidKeyName(envelope.keyName) else {
                auditLog.append(
                    event: "secret_unseal",
                    adapter: "run",
                    effectClass: "SECRET_UNSEAL",
                    command: "run --env \(profile) (forbidden key \(envelope.keyName)): \(commandPreview)",
                    decision: "deny",
                    reason: DenialReason.tamperSuspected.rawValue
                )
                return .failure(.tamperSuspected)
            }
            sortedNames.append(envelope.keyName)
        }
        let keySummary = sortedNames.sorted().joined(separator: ", ")

        var glowPid: pid_t?
        if notifyLume {
            glowPid = AgentLumeNotifier.startApprovalGlow(preset: "approval", environment: environment)
        }
        func finishGlow(approved: Bool) {
            if let glowPid {
                AgentLumeNotifier.stopApprovalGlow(glowPid, approved: approved)
            }
        }

        let outcome = authority.authorize(
            agentDisplayName: "agent-enclave",
            dangerVerb: "unseal \(profile) [\(keySummary)]",
            command: "[\(keySummary)] \(commandPreview)"
        )
        guard outcome.approved else {
            let reason = outcome.reason ?? .userDeclined
            auditLog.append(
                event: "secret_unseal",
                adapter: "run",
                effectClass: "SECRET_UNSEAL",
                command: "run --env \(profile) [\(keySummary)]: \(commandPreview)",
                decision: "deny",
                reason: reason.rawValue
            )
            finishGlow(approved: false)
            return .failure(reason)
        }

        var values: [String: String] = [:]
        for envelope in envelopes {
            guard let plaintext = try? decrypt(
                envelope,
                key: key,
                profile: profile,
                authenticationContext: outcome.context
            ) else {
                auditLog.append(
                    event: "secret_unseal",
                    adapter: "run",
                    effectClass: "SECRET_UNSEAL",
                    command: "run --env \(profile) [\(keySummary)]: \(commandPreview)",
                    decision: "deny",
                    reason: DenialReason.tamperSuspected.rawValue
                )
                finishGlow(approved: false)
                return .failure(.tamperSuspected)
            }
            guard let value = String(data: plaintext, encoding: .utf8) else {
                auditLog.append(
                    event: "secret_unseal",
                    adapter: "run",
                    effectClass: "SECRET_UNSEAL",
                    command: "run --env \(profile) [\(keySummary)]: \(commandPreview)",
                    decision: "deny",
                    reason: DenialReason.tamperSuspected.rawValue
                )
                finishGlow(approved: false)
                return .failure(.tamperSuspected)
            }
            values[envelope.keyName] = value
        }

        // The audit line records profile, key names and command preview — never a value.
        auditLog.append(
            event: "secret_unseal",
            adapter: "run",
            effectClass: "SECRET_UNSEAL",
            command: "run --env \(profile) [\(keySummary)]: \(commandPreview)",
            decision: "allow"
        )
        finishGlow(approved: true)
        return .success(values)
    }

    private func decrypt(
        _ envelope: SealedEnvelope,
        key: SecureEnclaveAgreementKey,
        profile: String,
        authenticationContext: LAContext?
    ) throws -> Data {
        guard envelope.v == Self.envelopeVersion else {
            throw SecretError.decryptionFailed("envelope version \(envelope.v) is not supported")
        }
        guard envelope.profile == profile else {
            throw SecretError.decryptionFailed("envelope belongs to a different profile")
        }
        guard Self.isValidKeyName(envelope.keyName) else {
            throw SecretError.decryptionFailed("envelope key name is invalid")
        }
        // A hardware key must never accept a software-sealed envelope: that is
        // precisely the downgrade an attacker with write access would attempt.
        guard !(key.hardwareBacked && !envelope.hw) else {
            throw SecretError.hardwareDowngrade
        }
        guard let ephemeralData = Data(base64Encoded: envelope.ephemeralPublicKeyBase64),
              let ephemeralPublicKey = try? P256.KeyAgreement.PublicKey(
                  compressedRepresentation: ephemeralData
              ),
              let recipient = key.publicKey,
              let nonceData = Data(base64Encoded: envelope.nonceBase64),
              let nonce = try? AES.GCM.Nonce(data: nonceData),
              let ciphertext = Data(base64Encoded: envelope.ciphertextBase64),
              let tag = Data(base64Encoded: envelope.tagBase64) else {
            throw SecretError.decryptionFailed("envelope fields are malformed")
        }

        let sharedSecret: SharedSecret
        do {
            sharedSecret = try key.sharedSecret(
                with: ephemeralPublicKey,
                authenticationContext: authenticationContext
            )
        } catch {
            throw SecretError.decryptionFailed("key agreement failed")
        }
        let symmetricKey = Self.deriveKey(
            sharedSecret: sharedSecret,
            profile: profile,
            keyName: envelope.keyName,
            ephemeralPublicKey: ephemeralPublicKey,
            recipientPublicKey: recipient
        )
        let aad = Self.additionalData(
            profile: profile,
            keyName: envelope.keyName,
            hardware: envelope.hw
        )

        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
        do {
            return try AES.GCM.open(box, using: symmetricKey, authenticating: aad)
        } catch {
            throw SecretError.decryptionFailed("authentication failed")
        }
    }

    // MARK: - Key handling

    /// Loads the agreement key, minting it on first use and auditing a rotation.
    private func agreementKey() throws -> SecureEnclaveAgreementKey {
        if let cachedKey { return cachedKey }
        let key: SecureEnclaveAgreementKey
        do {
            key = try SecureEnclaveAgreementKey(stateDir: stateDir, environment: environment)
        } catch {
            throw SecretError.keyUnavailable
        }
        if key.wasRotated {
            let log = AuditLog(stateDir: stateDir) { [stateDir] in
                SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDir)
            }
            log.recordKeyRotation(
                kind: "secrets",
                previousBlobSha256: key.previousBlobSha256,
                hardwareBacked: key.hardwareBacked
            )
        }
        cachedKey = key
        return key
    }

    // MARK: - Crypto parameters

    static func deriveKey(
        sharedSecret: SharedSecret,
        profile: String,
        keyName: String,
        ephemeralPublicKey: P256.KeyAgreement.PublicKey,
        recipientPublicKey: P256.KeyAgreement.PublicKey
    ) -> SymmetricKey {
        let salt = Data("enclave-ecies-v1|\(profile)|\(keyName)".utf8)
        var sharedInfo = ephemeralPublicKey.compressedRepresentation
        sharedInfo.append(recipientPublicKey.compressedRepresentation)
        return sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: sharedInfo,
            outputByteCount: 32
        )
    }

    static func additionalData(profile: String, keyName: String, hardware: Bool) -> Data {
        Data("enclave-ecies-v1|\(profile)|\(keyName)|\(hardware ? "1" : "0")".utf8)
    }

    static func validate(profile: String, keyName: String) throws {
        guard isValidProfileName(profile) else { throw SecretError.invalidProfileName(profile) }
        guard isValidKeyName(keyName) else { throw SecretError.invalidKeyName(keyName) }
        guard !isForbiddenKeyName(keyName) else { throw SecretError.forbiddenKeyName(keyName) }
    }

    // MARK: - Persistence

    func profileURL(_ profile: String) -> URL {
        secretsDirectory.appendingPathComponent("\(profile).json", isDirectory: false)
    }

    private func store(envelope: SealedEnvelope) throws {
        var file: SealedProfile
        if let data = try? Data(contentsOf: profileURL(envelope.profile)),
           let existing = try? JSONDecoder().decode(SealedProfile.self, from: data),
           existing.profile == envelope.profile {
            file = existing
        } else {
            file = SealedProfile(profile: envelope.profile, keys: [])
        }
        file.keys.removeAll { $0.keyName == envelope.keyName }
        file.keys.append(envelope)
        file.keys.sort { $0.keyName < $1.keyName }
        try write(file)
    }

    private func write(_ file: SealedProfile) throws {
        do {
            try StateDirectory.ensurePrivate(secretsDirectory)
        } catch {
            throw SecretError.storageFailed(secretsDirectory.path)
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard let data = try? encoder.encode(file) else {
            throw SecretError.storageFailed(profileURL(file.profile).path)
        }
        let url = profileURL(file.profile)
        do {
            try data.write(to: url, options: .atomic)
        } catch {
            throw SecretError.storageFailed(url.path)
        }
        _ = chmod(url.path, 0o600)
    }
}
