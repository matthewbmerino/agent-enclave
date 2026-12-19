import Foundation
import CryptoKit
import LocalAuthentication
import Security
import Darwin

/// A signed "protection is off until X" receipt.
public struct PauseReceipt: Codable, Equatable {
    public var createdAt: Double
    public var pausedUntil: Double
    public var nonce: String
    public var hw: Bool
    public var signature: String?

    public init(
        createdAt: Double = Date().timeIntervalSince1970,
        pausedUntil: Double,
        nonce: String,
        hw: Bool,
        signature: String? = nil
    ) {
        self.createdAt = createdAt
        self.pausedUntil = pausedUntil
        self.nonce = nonce
        self.hw = hw
        self.signature = signature
    }

    /// The exact bytes the signature covers. Includes every field that matters
    /// to the decision, so a receipt cannot be re-dated or downgraded.
    public var signingPayload: Data {
        Data("v2|\(String(format: "%.3f", createdAt))|\(String(format: "%.3f", pausedUntil))|\(nonce)|\(hw)".utf8)
    }
}

public enum PauseActivation: Equatable {
    case activated(PauseReceipt)
    case denied(DenialReason)
}

/// Stores the pause receipt and refuses to honour anything it did not sign.
///
/// A pause is a *reduction* in protection, so the receipt is the one file in
/// the system whose forgery would disable the gate. It is therefore always
/// signature-checked — including the `hw == false` case, which exists only to
/// record that a software key was used.
public final class PauseStore {

    public static let maxDurationSeconds: Double = 4 * 3600
    public static let defaultDurationSeconds: Double = 1800
    public static let minimumDurationSeconds: Double = 60

    public let stateDir: URL
    public let receiptURL: URL
    private let key: SecureEnclaveKey?

    public init(stateDir: URL, key: SecureEnclaveKey? = nil) {
        self.stateDir = stateDir
        self.receiptURL = stateDir.appendingPathComponent("pause.json", isDirectory: false)
        self.key = key
    }

    // MARK: - Reading

    /// Cheap existence check used on the fast path, so a machine with no pause
    /// receipt never loads a key at all.
    public static func hasReceipt(stateDirectory: URL) -> Bool {
        FileManager.default.fileExists(
            atPath: stateDirectory.appendingPathComponent("pause.json", isDirectory: false).path
        )
    }

    public func current() -> PauseReceipt? {
        guard let data = try? Data(contentsOf: receiptURL) else { return nil }
        return Self.decode(data)
    }

    public static func decode(_ data: Data) -> PauseReceipt? {
        try? JSONDecoder().decode(PauseReceipt.self, from: data)
    }

    /// True only for an unexpired, bounded receipt carrying a valid signature.
    public func isPaused(now: Double = Date().timeIntervalSince1970) -> Bool {
        guard let receipt = current() else { return false }
        guard isValidWindow(receipt, now: now) else { return false }
        guard !receipt.nonce.isEmpty else { return false }
        return verify(receipt)
    }

    public func remainingSeconds(now: Double = Date().timeIntervalSince1970) -> Double {
        guard let receipt = current(), isValidWindow(receipt, now: now), verify(receipt) else { return 0 }
        return receipt.pausedUntil - now
    }

    /// Enforces the 4-hour maximum at *verification* time too, so a forged or
    /// back-dated receipt can never permanently disarm protection.
    func isValidWindow(_ receipt: PauseReceipt, now: Double) -> Bool {
        guard receipt.pausedUntil > now else { return false }
        guard receipt.pausedUntil > receipt.createdAt else { return false }
        let span = receipt.pausedUntil - receipt.createdAt
        guard span <= Self.maxDurationSeconds + 1 else { return false }
        let remaining = receipt.pausedUntil - now
        guard remaining <= Self.maxDurationSeconds + 1 else { return false }
        // Prevent software-key downgrade when Secure Enclave hardware is present.
        if let key, key.hardwareBacked, !receipt.hw { return false }
        return true
    }

    func verify(_ receipt: PauseReceipt) -> Bool {
        guard let key else { return false }
        if key.hardwareBacked && !receipt.hw { return false }
        guard let encoded = receipt.signature, let signature = Data(base64Encoded: encoded) else { return false }
        return key.verify(signature: signature, for: receipt.signingPayload)
    }

    // MARK: - Writing

    /// Requires live approval, then writes a signed receipt.
    public func activate(
        durationSeconds: Double = PauseStore.defaultDurationSeconds,
        agentDisplayName: String = "agent-enclave",
        authority: BiometricAuthority
    ) -> PauseActivation {
        let clamped = min(max(durationSeconds, Self.minimumDurationSeconds), Self.maxDurationSeconds)
        guard let key else {
            return .denied(.enclaveUnavailable)
        }
        let outcome = authority.authorize(
            agentDisplayName: agentDisplayName,
            dangerVerb: "switch off command protection",
            command: "agent-enclave pause --for \(Self.describe(clamped))"
        )
        guard outcome.approved else {
            return .denied(outcome.reason ?? .userDeclined)
        }

        let now = Date().timeIntervalSince1970
        var receipt = PauseReceipt(
            createdAt: now,
            pausedUntil: now + clamped,
            nonce: Self.makeNonce(),
            hw: key.hardwareBacked,
            signature: nil
        )
        let signContext: LAContext?
        if let existing = outcome.context {
            signContext = existing
        } else if key.hardwareBacked {
            let ctx = LAContext()
            ctx.localizedReason = Biometrics.formatReason(
                agentDisplayName: agentDisplayName,
                dangerVerb: "sign pause receipt in Secure Enclave",
                command: "agent-enclave pause --for \(Self.describe(clamped))"
            )
            signContext = ctx
        } else {
            signContext = nil
        }
        guard let signed = key.sign(receipt.signingPayload, authenticationContext: signContext) else {
            return .denied(.enclaveUnavailable)
        }
        receipt.signature = signed.base64EncodedString()
        do {
            try write(receipt)
        } catch {
            return .denied(.internalError)
        }
        return .activated(receipt)
    }

    /// Re-arms immediately. No prompt: restoring protection is never dangerous.
    @discardableResult
    public func resume() -> Bool {
        guard FileManager.default.fileExists(atPath: receiptURL.path) else { return false }
        return (try? FileManager.default.removeItem(at: receiptURL)) != nil
    }

    func write(_ receipt: PauseReceipt) throws {
        try StateDirectory.ensurePrivate(stateDir)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(receipt)
        try data.write(to: receiptURL, options: .atomic)
        _ = chmod(receiptURL.path, 0o600)
    }

    static func makeNonce() -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        if status != errSecSuccess {
            bytes = (0..<16).map { _ in UInt8.random(in: 0...255) }
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Durations

    /// Parses `90`, `45s`, `15m`, `2h`, `1h30m`.
    public static func parseDuration(_ raw: String) -> Double? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return nil }
        if let bare = Double(trimmed) {
            return bare > 0 ? bare : nil
        }
        var total: Double = 0
        var number = ""
        var sawUnit = false
        for character in trimmed {
            if character.isNumber || character == "." {
                number.append(character)
                continue
            }
            guard let value = Double(number), value > 0 else { return nil }
            let multiplier: Double
            switch character {
            case "s": multiplier = 1
            case "m": multiplier = 60
            case "h": multiplier = 3600
            default: return nil
            }
            total += value * multiplier
            number = ""
            sawUnit = true
        }
        guard number.isEmpty else { return nil }
        guard sawUnit else { return nil }
        return total > 0 ? total : nil
    }

    public static func describe(_ seconds: Double) -> String {
        let rounded = Int(seconds.rounded())
        if rounded % 3600 == 0 && rounded >= 3600 { return "\(rounded / 3600)h" }
        if rounded % 60 == 0 { return "\(rounded / 60)m" }
        return "\(rounded)s"
    }
}
