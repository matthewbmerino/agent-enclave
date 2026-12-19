import Foundation
import CryptoKit

// Foundation and CryptoKit only: this file is shared verbatim with the iOS
// companion app, so it must not import Darwin, AppKit, LocalAuthentication or
// CoreGraphics.

// MARK: - Devices

/// A phone (or other peer) that has been paired with this Mac.
public struct PairedDevice: Codable, Equatable {
    public var deviceId: String
    public var displayName: String
    /// Base64 of the device's compressed P-256 public key.
    public var publicKeyBase64: String
    public var pairedAt: Double
    public var lastSeenAt: Double?

    public init(deviceId: String, displayName: String, publicKeyBase64: String, pairedAt: Double, lastSeenAt: Double? = nil) {
        self.deviceId = deviceId
        self.displayName = displayName
        self.publicKeyBase64 = publicKeyBase64
        self.pairedAt = pairedAt
        self.lastSeenAt = lastSeenAt
    }
}

/// The payload encoded into the pairing QR code the Mac displays.
public struct PairingQRPayload: Codable, Equatable {
    public var v: Int
    public var deviceId: String
    public var displayName: String
    public var publicKeyBase64: String
    public var serviceName: String
    public var createdAt: Double

    public init(
        v: Int = 1,
        deviceId: String,
        displayName: String,
        publicKeyBase64: String,
        serviceName: String,
        createdAt: Double = Date().timeIntervalSince1970
    ) {
        self.v = v
        self.deviceId = deviceId
        self.displayName = displayName
        self.publicKeyBase64 = publicKeyBase64
        self.serviceName = serviceName
        self.createdAt = createdAt
    }
}

// MARK: - Challenge

/// What the Mac asks a paired phone to approve.
///
/// `macSig` proves the challenge came from this Mac; the phone echoes
/// `challengeId`, `nonce` and `cmdSha256` back inside its verdict so one
/// approval can never be replayed against a different command.
public struct ApprovalChallenge: Codable, Equatable {
    public var v: Int
    public var challengeId: String
    public var nonce: String
    public var agent: String
    public var effectClass: String
    public var dangerVerb: String
    public var command: String
    public var cmdSha256: String
    public var cwd: String
    public var expiresAt: Double
    public var macSig: String?
    /// Whether the requester already captured a pre-execution snapshot.
    ///
    /// Deliberately **not** part of `signingPayload`: the v1 challenge payload is
    /// frozen, and this flag cannot be used to escalate anything. Only the
    /// already-authenticated requester can set it, and it merely tells the
    /// remote approver that a `DELETE_RECURSIVE` is recoverable. A requester that
    /// lies weakens only its own machine's protection, which is why the
    /// authoritative snapshot check stays local, before the request is made.
    public var hasSnapshot: Bool?

    public init(
        v: Int = 1,
        challengeId: String,
        nonce: String,
        agent: String,
        effectClass: String,
        dangerVerb: String,
        command: String,
        cmdSha256: String,
        cwd: String,
        expiresAt: Double,
        macSig: String? = nil,
        hasSnapshot: Bool? = nil
    ) {
        self.v = v
        self.challengeId = challengeId
        self.nonce = nonce
        self.agent = agent
        self.effectClass = effectClass
        self.dangerVerb = dangerVerb
        self.command = command
        self.cmdSha256 = cmdSha256
        self.cwd = cwd
        self.expiresAt = expiresAt
        self.macSig = macSig
        self.hasSnapshot = hasSnapshot
    }

    /// `ae-challenge-v1|v|challengeId|nonce|agent|effectClass|dangerVerb|command|cmdSha256|cwd|expiresAt`
    public var signingPayload: Data {
        let fields = [
            "ae-challenge-v1",
            String(v),
            challengeId,
            nonce,
            agent,
            effectClass,
            dangerVerb,
            command,
            cmdSha256,
            cwd,
            PeerCrypto.formatTimestamp(expiresAt),
        ]
        return Data(fields.joined(separator: "|").utf8)
    }
}

/// The phone's answer.
public enum VerdictDecision: String, Codable, Equatable {
    case allow
    case deny
}

public struct ApprovalVerdict: Codable, Equatable {
    public var v: Int
    public var challengeId: String
    public var nonce: String
    public var cmdSha256: String
    public var decision: VerdictDecision
    public var deviceId: String
    public var respondedAt: Double
    public var iosSig: String?

    public init(
        v: Int = 1,
        challengeId: String,
        nonce: String,
        cmdSha256: String,
        decision: VerdictDecision,
        deviceId: String,
        respondedAt: Double = Date().timeIntervalSince1970,
        iosSig: String? = nil
    ) {
        self.v = v
        self.challengeId = challengeId
        self.nonce = nonce
        self.cmdSha256 = cmdSha256
        self.decision = decision
        self.deviceId = deviceId
        self.respondedAt = respondedAt
        self.iosSig = iosSig
    }

    /// `ae-verdict-v1|v|challengeId|nonce|cmdSha256|decision|deviceId|respondedAt`
    public var signingPayload: Data {
        let fields = [
            "ae-verdict-v1",
            String(v),
            challengeId,
            nonce,
            cmdSha256,
            decision.rawValue,
            deviceId,
            PeerCrypto.formatTimestamp(respondedAt),
        ]
        return Data(fields.joined(separator: "|").utf8)
    }
}

// MARK: - Crypto

/// Signing and verification for the pairing handshake.
///
/// Signing is injected as a closure so callers can supply a Secure Enclave key
/// (macOS) or a plain `P256.Signing.PrivateKey` (iOS) without this file ever
/// touching either framework.
public enum PeerCrypto {

    /// Timestamps are rendered identically on both ends: fixed six decimals,
    /// C locale, so `signingPayload` is byte-stable across platforms.
    public static func formatTimestamp(_ value: Double) -> String {
        String(format: "%.6f", value)
    }

    public static func sha256Hex(_ text: String) -> String {
        sha256Hex(Data(text.utf8))
    }

    public static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    public static func publicKeyBase64(_ key: P256.Signing.PrivateKey) -> String {
        key.publicKey.compressedRepresentation.base64EncodedString()
    }

    public static func publicKey(fromBase64 base64: String) -> P256.Signing.PublicKey? {
        guard let data = Data(base64Encoded: base64) else { return nil }
        if let key = try? P256.Signing.PublicKey(compressedRepresentation: data) { return key }
        return try? P256.Signing.PublicKey(rawRepresentation: data)
    }

    static func verify(signatureBase64: String?, payload: Data, key: P256.Signing.PublicKey) -> Bool {
        guard let signatureBase64,
              let data = Data(base64Encoded: signatureBase64),
              let signature = try? P256.Signing.ECDSASignature(derRepresentation: data) else {
            return false
        }
        return key.isValidSignature(signature, for: payload)
    }

    // MARK: Challenges

    public static func signChallenge(
        _ challenge: ApprovalChallenge,
        signer: (Data) -> Data?
    ) -> ApprovalChallenge? {
        guard let signature = signer(challenge.signingPayload), !signature.isEmpty else { return nil }
        var signed = challenge
        signed.macSig = signature.base64EncodedString()
        return signed
    }

    public static func verifyChallenge(
        _ challenge: ApprovalChallenge,
        publicKeyBase64: String,
        now: Double = Date().timeIntervalSince1970
    ) -> Bool {
        guard challenge.v == 1 else { return false }
        guard !challenge.nonce.isEmpty, !challenge.challengeId.isEmpty else { return false }
        guard challenge.expiresAt > now else { return false }
        guard challenge.cmdSha256 == sha256Hex(challenge.command) else { return false }
        guard let key = publicKey(fromBase64: publicKeyBase64) else { return false }
        return verify(signatureBase64: challenge.macSig, payload: challenge.signingPayload, key: key)
    }

    // MARK: Verdicts

    public static func signVerdict(
        _ verdict: ApprovalVerdict,
        signer: (Data) -> Data?
    ) -> ApprovalVerdict? {
        guard let signature = signer(verdict.signingPayload), !signature.isEmpty else { return nil }
        var signed = verdict
        signed.iosSig = signature.base64EncodedString()
        return signed
    }

    /// Verifies the phone's signature *and* that it answered this exact
    /// challenge — the nonce, id and command digest must all line up.
    public static func verifyVerdict(
        _ verdict: ApprovalVerdict,
        against challenge: ApprovalChallenge,
        publicKeyBase64: String,
        now: Double = Date().timeIntervalSince1970
    ) -> Bool {
        guard verdict.v == 1 else { return false }
        guard verdict.challengeId == challenge.challengeId else { return false }
        guard verdict.nonce == challenge.nonce else { return false }
        guard verdict.cmdSha256 == challenge.cmdSha256 else { return false }
        guard challenge.expiresAt > now else { return false }
        guard verdict.respondedAt <= now + 60, verdict.respondedAt <= challenge.expiresAt + 60 else { return false }
        guard !verdict.deviceId.isEmpty else { return false }
        guard let key = publicKey(fromBase64: publicKeyBase64) else { return false }
        return verify(signatureBase64: verdict.iosSig, payload: verdict.signingPayload, key: key)
    }

    // MARK: Minting

    /// Builds a fresh challenge with a random nonce and id.
    public static func makeChallenge(
        agent: String,
        effectClass: String,
        dangerVerb: String,
        command: String,
        cwd: String,
        lifetimeSeconds: Double = 120,
        now: Double = Date().timeIntervalSince1970
    ) -> ApprovalChallenge {
        ApprovalChallenge(
            v: 1,
            challengeId: UUID().uuidString,
            nonce: randomNonce(),
            agent: agent,
            effectClass: effectClass,
            dangerVerb: dangerVerb,
            command: command,
            cmdSha256: sha256Hex(command),
            cwd: cwd,
            expiresAt: now + lifetimeSeconds,
            macSig: nil
        )
    }

    static func randomNonce() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        for index in bytes.indices {
            bytes[index] = UInt8.random(in: 0...UInt8.max)
        }
        return Data(bytes).base64EncodedString()
    }
}

// MARK: - Storage

/// Signed envelope persisted to `paired-devices.json` so a same-UID process
/// cannot silently inject a rogue public key into the trust store.
public struct PairedDeviceBundle: Codable, Equatable {
    public var v: Int
    public var devices: [PairedDevice]
    public var signature: String?

    public init(v: Int = 1, devices: [PairedDevice], signature: String? = nil) {
        self.v = v
        self.devices = devices
        self.signature = signature
    }

    public static func signingPayload(v: Int, devices: [PairedDevice]) -> Data? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard let body = try? encoder.encode(devices) else { return nil }
        var payload = Data("ae-paired-devices-v\(v)|".utf8)
        payload.append(body)
        return payload
    }
}

public enum PairedDeviceStoreError: Error, CustomStringConvertible, Equatable {
    case signingFailed

    public var description: String {
        switch self {
        case .signingFailed: return "could not sign paired device store"
        }
    }
}

/// The Mac's record of paired phones.
///
/// Uses `FileManager` permissions rather than `chmod` so the same code compiles
/// unchanged on iOS, where `Darwin` is unavailable. When `signer`/`verifier`
/// closures are supplied (bound to the Secure Enclave authority key on macOS),
/// the persisted bundle is authenticated and any tampered or unsigned file
/// fails closed to an empty device list.
public struct PairedDeviceStore {

    public let stateDir: URL
    private let signer: ((Data) -> Data?)?
    private let verifier: ((Data, Data) -> Bool)?

    public init(
        stateDir: URL,
        signer: ((Data) -> Data?)? = nil,
        verifier: ((Data, Data) -> Bool)? = nil
    ) {
        self.stateDir = stateDir
        self.signer = signer
        self.verifier = verifier
    }

    public var fileURL: URL {
        stateDir.appendingPathComponent("paired-devices.json", isDirectory: false)
    }

    public func list() -> [PairedDevice] {
        guard let data = FileManager.default.contents(atPath: fileURL.path) else { return [] }
        if let bundle = try? JSONDecoder().decode(PairedDeviceBundle.self, from: data) {
            guard bundle.v == 1 else { return [] }
            if let verifier {
                guard let encoded = bundle.signature,
                      let signature = Data(base64Encoded: encoded),
                      let payload = PairedDeviceBundle.signingPayload(v: bundle.v, devices: bundle.devices),
                      verifier(signature, payload) else {
                    return []
                }
            }
            return bundle.devices
        }
        // Reject legacy unsigned arrays whenever signature verification is enforced.
        guard verifier == nil else { return [] }
        guard let devices = try? JSONDecoder().decode([PairedDevice].self, from: data) else { return [] }
        return devices
    }

    public func device(id: String) -> PairedDevice? {
        list().first { $0.deviceId == id }
    }

    public func upsert(_ device: PairedDevice) throws {
        var devices = list()
        if let index = devices.firstIndex(where: { $0.deviceId == device.deviceId }) {
            devices[index] = device
        } else {
            devices.append(device)
        }
        try save(devices)
    }

    @discardableResult
    public func remove(id: String) throws -> Bool {
        var devices = list()
        guard let index = devices.firstIndex(where: { $0.deviceId == id }) else { return false }
        devices.remove(at: index)
        try save(devices)
        return true
    }

    private func save(_ devices: [PairedDevice]) throws {
        try FileManager.default.createDirectory(
            at: stateDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        var signatureBase64: String?
        if let signer {
            guard let payload = PairedDeviceBundle.signingPayload(v: 1, devices: devices),
                  let signature = signer(payload), !signature.isEmpty else {
                throw PairedDeviceStoreError.signingFailed
            }
            signatureBase64 = signature.base64EncodedString()
        }
        let bundle = PairedDeviceBundle(v: 1, devices: devices, signature: signatureBase64)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(bundle)
        try data.write(to: fileURL, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
    }
}

// MARK: - Pairing URI

extension PairingQRPayload {

    /// `enclave://pair?payload=<base64url-no-padding>`
    ///
    /// The payload is the JSON object above, base64url-encoded without padding,
    /// so the whole thing fits inside a QR code and can be pasted into a
    /// terminal without shell quoting.
    public static let uriPrefix = "enclave://pair?payload="

    public func toURI() -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = (try? encoder.encode(self)) ?? Data()
        return Self.uriPrefix + Self.base64URLEncode(data)
    }

    /// Parses and validates a pairing URI. Anything unexpected — wrong scheme,
    /// wrong version, empty fields, a public key that is not a valid P-256
    /// point — yields `nil`, never a half-trusted payload.
    public static func fromURI(_ uri: String) -> PairingQRPayload? {
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix(uriPrefix) else { return nil }
        let encoded = String(trimmed.dropFirst(uriPrefix.count))
        guard !encoded.isEmpty, !encoded.contains("&"), !encoded.contains("#") else { return nil }
        guard let data = base64URLDecode(encoded),
              let payload = try? JSONDecoder().decode(PairingQRPayload.self, from: data) else {
            return nil
        }
        guard payload.v == 1 else { return nil }
        guard !payload.deviceId.isEmpty,
              !payload.displayName.isEmpty,
              !payload.serviceName.isEmpty else {
            return nil
        }
        guard PeerCrypto.publicKey(fromBase64: payload.publicKeyBase64) != nil else { return nil }
        return payload
    }

    static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func base64URLDecode(_ value: String) -> Data? {
        var normalized = value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = normalized.count % 4
        if remainder > 0 {
            normalized += String(repeating: "=", count: 4 - remainder)
        }
        return Data(base64Encoded: normalized)
    }
}

// MARK: - Remote eligibility

/// Which effect classes another Mac (or a phone) may approve over the wire.
///
/// Fail closed by construction: only the enumerated classes are reachable, and
/// `DELETE_RECURSIVE` additionally requires a pre-execution snapshot. An
/// unrecognised class is refused, so a new classifier category can never become
/// remotely approvable by accident.
public enum RemoteEligibility {

    /// Never approvable from a remote peer — irreversible self-tamper or
    /// privilege escalation on the machine that would run the command.
    public static let refusedEffectClasses: Set<String> = [
        "DISK_DESTRUCT",
        "SELF_TARGET",
        "PRIV_ESC",
        "RCE_PIPE",
    ]

    /// Approvable when a human on the paired device explicitly accepts.
    public static let allowedEffectClasses: Set<String> = [
        "HISTORY_DESTRUCT",
        "DB_DESTRUCT",
        "INFRA_DESTRUCT",
        "PERM_MUTATE",
        "TRUNCATE",
        "CREDENTIAL_READ",
    ]

    public static func isRemoteEligible(effectClass: String, hasSnapshot: Bool) -> Bool {
        if refusedEffectClasses.contains(effectClass) { return false }
        if effectClass == "DELETE_RECURSIVE" { return hasSnapshot }
        return allowedEffectClasses.contains(effectClass)
    }
}

// MARK: - Replay tracking

/// Remembers which `challengeId`s have already been consumed so a signed,
/// unexpired `ApprovalVerdict` cannot be replayed against a fresh connection.
///
/// Thread-safe and bounded: expired ids are pruned on every use and the oldest
/// entries are evicted once `maxTracked` is reached, so a flood of challenges
/// can never grow the set without limit.
public final class ConsumedChallengeTracker {

    public static let defaultMaxTracked = 4_096

    public let maxTracked: Int

    private let lock = NSLock()
    private var expiresAt: [String: Double] = [:]
    private var insertionOrder: [String] = []

    public init(maxTracked: Int = ConsumedChallengeTracker.defaultMaxTracked) {
        self.maxTracked = max(1, maxTracked)
    }

    /// Returns `true` exactly once per `challengeId`, and only while it is still
    /// unexpired. Replays, empty ids and already-expired challenges return `false`.
    public func consumeIfUnused(
        challengeId: String,
        expiresAt challengeExpiry: Double,
        now: Double = Date().timeIntervalSince1970
    ) -> Bool {
        guard !challengeId.isEmpty, challengeExpiry > now else { return false }

        lock.lock()
        defer { lock.unlock() }

        pruneExpired(now: now)
        guard expiresAt[challengeId] == nil else { return false }

        expiresAt[challengeId] = challengeExpiry
        insertionOrder.append(challengeId)
        while insertionOrder.count > maxTracked {
            let evicted = insertionOrder.removeFirst()
            expiresAt.removeValue(forKey: evicted)
        }
        return true
    }

    public var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return expiresAt.count
    }

    private func pruneExpired(now: Double) {
        guard !insertionOrder.isEmpty else { return }
        var kept: [String] = []
        kept.reserveCapacity(insertionOrder.count)
        for challengeId in insertionOrder {
            if let expiry = expiresAt[challengeId], expiry > now {
                kept.append(challengeId)
            } else {
                expiresAt.removeValue(forKey: challengeId)
            }
        }
        insertionOrder = kept
    }
}

// MARK: - Peer handshake

/// The mutually authenticated hello exchanged before any encrypted frame.
///
/// `nonce` is fresh per connection; the responder echoes the initiator's nonce
/// in `peerNonce`, so a recorded responder hello cannot be replayed against a
/// later connection. `identitySig` is the long-term identity key's signature
/// over `signingPayload`, pinned against `PairedDeviceStore`.
public struct PeerHello: Codable, Equatable {
    public var v: Int
    public var deviceId: String
    /// Base64 of a compressed (33-byte) P-256 key-agreement public key.
    public var ephemeralPublicKeyBase64: String
    public var nonce: String
    public var peerNonce: String?
    public var timestamp: Double
    public var identitySig: String?

    public init(
        v: Int = 1,
        deviceId: String,
        ephemeralPublicKeyBase64: String,
        nonce: String,
        peerNonce: String? = nil,
        timestamp: Double = Date().timeIntervalSince1970,
        identitySig: String? = nil
    ) {
        self.v = v
        self.deviceId = deviceId
        self.ephemeralPublicKeyBase64 = ephemeralPublicKeyBase64
        self.nonce = nonce
        self.peerNonce = peerNonce
        self.timestamp = timestamp
        self.identitySig = identitySig
    }

    /// `ae-hello-v1|v|deviceId|ephemeralPublicKeyBase64|nonce|peerNonce|timestamp`
    public var signingPayload: Data {
        let fields = [
            "ae-hello-v1",
            String(v),
            deviceId,
            ephemeralPublicKeyBase64,
            nonce,
            peerNonce ?? "",
            PeerCrypto.formatTimestamp(timestamp),
        ]
        return Data(fields.joined(separator: "|").utf8)
    }

    private enum CodingKeys: String, CodingKey {
        case v
        case deviceId
        case ephemeralPublicKeyBase64
        case nonce
        case peerNonce
        case timestamp
        case identitySig
    }

    /// Tolerant decode: a missing `v` reads as 1, optional fields read as nil.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.v = try container.decodeIfPresent(Int.self, forKey: .v) ?? 1
        self.deviceId = try container.decode(String.self, forKey: .deviceId)
        self.ephemeralPublicKeyBase64 = try container.decode(String.self, forKey: .ephemeralPublicKeyBase64)
        self.nonce = try container.decode(String.self, forKey: .nonce)
        self.peerNonce = try container.decodeIfPresent(String.self, forKey: .peerNonce)
        self.timestamp = try container.decode(Double.self, forKey: .timestamp)
        self.identitySig = try container.decodeIfPresent(String.self, forKey: .identitySig)
    }
}

extension PeerCrypto {

    // MARK: Peer hellos

    public static func signHello(_ hello: PeerHello, signer: (Data) -> Data?) -> PeerHello? {
        guard let signature = signer(hello.signingPayload), !signature.isEmpty else { return nil }
        var signed = hello
        signed.identitySig = signature.base64EncodedString()
        return signed
    }

    /// Verifies the hello end to end: version, non-empty identity fields, the
    /// echoed nonce (nil for an initiator hello), a ±120s timestamp window, a
    /// valid compressed P-256 ephemeral key and the pinned identity signature.
    public static func verifyHello(
        _ hello: PeerHello,
        expectedPeerNonce: String?,
        publicKeyBase64: String,
        now: Double = Date().timeIntervalSince1970
    ) -> Bool {
        guard hello.v == 1 else { return false }
        guard !hello.deviceId.isEmpty, !hello.nonce.isEmpty else { return false }
        guard hello.peerNonce == expectedPeerNonce else { return false }
        guard abs(now - hello.timestamp) <= 120 else { return false }
        guard let ephemeral = Data(base64Encoded: hello.ephemeralPublicKeyBase64),
              ephemeral.count == 33,
              (try? P256.KeyAgreement.PublicKey(compressedRepresentation: ephemeral)) != nil else {
            return false
        }
        guard let key = publicKey(fromBase64: publicKeyBase64) else { return false }
        return verify(signatureBase64: hello.identitySig, payload: hello.signingPayload, key: key)
    }
}

// MARK: - Session cipher

/// AES-256-GCM framing on top of an ephemeral ECDH shared secret.
///
/// Each side derives two directional keys, so a nonce is never reused in both
/// directions; the frame counter is strict and monotonic, which makes
/// out-of-order, dropped, duplicated or replayed frames a hard error rather
/// than a silent accept.
public final class PeerSessionCipher {

    public enum Role {
        case initiator
        case responder
    }

    public enum CipherError: Error, CustomStringConvertible, Equatable {
        case counterExhausted
        case frameTooShort
        case counterMismatch(expected: UInt64, actual: UInt64)
        case invalidNonce

        public var description: String {
            switch self {
            case .counterExhausted: return "frame counter exhausted"
            case .frameTooShort: return "frame is shorter than counter + tag"
            case let .counterMismatch(expected, actual): return "frame counter \(actual) out of order (expected \(expected))"
            case .invalidNonce: return "frame nonce is invalid"
            }
        }
    }

    public let role: Role

    private let sendKey: SymmetricKey
    private let receiveKey: SymmetricKey
    private let sendDirection: UInt32
    private let receiveDirection: UInt32
    private let lock = NSLock()
    private var sendCounter: UInt64 = 0
    private var receiveCounter: UInt64 = 0

    public init(
        role: Role,
        sharedSecret: SharedSecret,
        initiatorNonce: String,
        responderNonce: String,
        initiatorEphemeralPublicKey: Data,
        responderEphemeralPublicKey: Data,
        initiatorDeviceId: String,
        responderDeviceId: String
    ) {
        self.role = role

        let salt = Data("enclave-peer-v1|\(initiatorNonce)|\(responderNonce)".utf8)
        var sharedInfo = Data()
        sharedInfo.append(initiatorEphemeralPublicKey)
        sharedInfo.append(responderEphemeralPublicKey)
        Self.appendLengthPrefixed(Data(initiatorDeviceId.utf8), to: &sharedInfo)
        Self.appendLengthPrefixed(Data(responderDeviceId.utf8), to: &sharedInfo)

        // One HKDF expansion per direction: distinct `sharedInfo` labels give
        // distinct keys, which is what makes the 32-bit direction prefix in the
        // nonce safe to reuse.
        let initiatorToResponder = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: sharedInfo + Data("|i2r".utf8),
            outputByteCount: 32
        )
        let responderToInitiator = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: sharedInfo + Data("|r2i".utf8),
            outputByteCount: 32
        )

        switch role {
        case .initiator:
            self.sendKey = SymmetricKey(data: initiatorToResponder)
            self.receiveKey = SymmetricKey(data: responderToInitiator)
            self.sendDirection = 1
            self.receiveDirection = 2
        case .responder:
            self.sendKey = SymmetricKey(data: responderToInitiator)
            self.receiveKey = SymmetricKey(data: initiatorToResponder)
            self.sendDirection = 2
            self.receiveDirection = 1
        }
    }

    public var sentFrames: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return sendCounter
    }

    public var receivedFrames: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return receiveCounter
    }

    /// `counter(8) || ciphertext || tag(16)`
    public func encrypt(_ plaintext: Data) throws -> Data {
        lock.lock()
        defer { lock.unlock() }

        guard sendCounter < UInt64.max else { throw CipherError.counterExhausted }
        let counter = sendCounter
        sendCounter += 1

        let nonceData = Self.nonce(direction: sendDirection, counter: counter)
        guard let nonce = try? AES.GCM.Nonce(data: nonceData) else { throw CipherError.invalidNonce }
        let aad = Data("ae-frame-v1|\(sendDirection)|\(counter)".utf8)
        let sealed = try AES.GCM.seal(plaintext, using: sendKey, nonce: nonce, authenticating: aad)

        var frame = Data(capacity: 8 + sealed.ciphertext.count + sealed.tag.count)
        frame.append(Self.bigEndianBytes(counter))
        frame.append(sealed.ciphertext)
        frame.append(sealed.tag)
        return frame
    }

    /// Strictly in-order: the frame counter must equal the next expected value.
    public func decrypt(_ frame: Data) throws -> Data {
        guard frame.count >= 8 + 16 else { throw CipherError.frameTooShort }

        lock.lock()
        defer { lock.unlock() }

        guard receiveCounter < UInt64.max else { throw CipherError.counterExhausted }
        let counter = Self.readBigEndianUInt64(frame.prefix(8))
        guard counter == receiveCounter else {
            throw CipherError.counterMismatch(expected: receiveCounter, actual: counter)
        }

        let ciphertextStart = frame.index(frame.startIndex, offsetBy: 8)
        let tagStart = frame.index(frame.endIndex, offsetBy: -16)
        let ciphertext = Data(frame[ciphertextStart..<tagStart])
        let tag = Data(frame[tagStart..<frame.endIndex])

        let nonceData = Self.nonce(direction: receiveDirection, counter: counter)
        guard let nonce = try? AES.GCM.Nonce(data: nonceData) else { throw CipherError.invalidNonce }
        let aad = Data("ae-frame-v1|\(receiveDirection)|\(counter)".utf8)
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
        let plaintext = try AES.GCM.open(box, using: receiveKey, authenticating: aad)

        receiveCounter += 1
        return plaintext
    }

    static func nonce(direction: UInt32, counter: UInt64) -> Data {
        var data = Data(capacity: 12)
        var directionBE = direction.bigEndian
        withUnsafeBytes(of: &directionBE) { data.append(contentsOf: $0) }
        data.append(bigEndianBytes(counter))
        return data
    }

    static func appendLengthPrefixed(_ bytes: Data, to target: inout Data) {
        var length = UInt32(bytes.count).bigEndian
        withUnsafeBytes(of: &length) { target.append(contentsOf: $0) }
        target.append(bytes)
    }

    static func bigEndianBytes(_ value: UInt64) -> Data {
        var bigEndian = value.bigEndian
        return withUnsafeBytes(of: &bigEndian) { Data($0) }
    }

    static func readBigEndianUInt64(_ data: Data) -> UInt64 {
        var value: UInt64 = 0
        for byte in data {
            value = (value << 8) | UInt64(byte)
        }
        return value
    }
}
