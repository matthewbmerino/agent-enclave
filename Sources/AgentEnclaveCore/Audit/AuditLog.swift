import Foundation
import CryptoKit
import Darwin

/// One append-only record of a decision.
public struct AuditEntry: Codable, Equatable {
    public var seq: Int
    public var ts: Double
    /// SHA-256 of the previous line's raw bytes, or `genesis` for line one.
    public var prev: String
    public var event: String
    public var adapter: String
    public var effectClass: String?
    public var cmdSha256: String
    public var cmdHead: String
    public var decision: String
    public var reason: String?
    public var hw: Bool
    public var sig: String?

    public init(
        seq: Int,
        ts: Double,
        prev: String,
        event: String,
        adapter: String,
        effectClass: String? = nil,
        cmdSha256: String,
        cmdHead: String,
        decision: String,
        reason: String? = nil,
        hw: Bool = false,
        sig: String? = nil
    ) {
        self.seq = seq
        self.ts = ts
        self.prev = prev
        self.event = event
        self.adapter = adapter
        self.effectClass = effectClass
        self.cmdSha256 = cmdSha256
        self.cmdHead = cmdHead
        self.decision = decision
        self.reason = reason
        self.hw = hw
        self.sig = sig
    }

    /// Deterministic bytes for signing, independent of JSON encoding details.
    public var signingPayload: Data {
        let fields = [
            "v1",
            String(seq),
            String(format: "%.3f", ts),
            prev,
            event,
            adapter,
            effectClass ?? "",
            cmdSha256,
            cmdHead,
            decision,
            reason ?? "",
        ]
        return Data(fields.joined(separator: "|").utf8)
    }
}

public enum AuditVerifyResult: Equatable {
    case valid(count: Int, hardwareSigned: Bool)
    case broken(line: Int, detail: String)

    public var isValid: Bool {
        if case .valid = self { return true }
        return false
    }
}

// MARK: - Checkpoints

/// A signed anchor over `(seq, headHash)` of the audit chain.
///
/// The hash chain alone catches an edited middle line, but a same-UID process
/// can always delete whole lines or replace the file wholesale. A checkpoint
/// pinned to the newest line it saw makes both of those detectable: the log may
/// keep growing, it may never shrink or restart.
public struct AuditCheckpoint: Codable, Equatable {
    public var v: Int
    public var seq: Int
    public var headHash: String
    public var createdAt: Double
    public var hw: Bool
    public var signature: String?

    public init(
        v: Int = 1,
        seq: Int,
        headHash: String,
        createdAt: Double,
        hw: Bool = false,
        signature: String? = nil
    ) {
        self.v = v
        self.seq = seq
        self.headHash = headHash
        self.createdAt = createdAt
        self.hw = hw
        self.signature = signature
    }

    /// Deterministic bytes for signing, independent of JSON encoding details.
    public var signingPayload: Data {
        let fields = [
            "ae-checkpoint-v1",
            String(v),
            String(seq),
            headHash,
            String(format: "%.3f", createdAt),
            hw ? "1" : "0",
        ]
        return Data(fields.joined(separator: "|").utf8)
    }
}

public enum AuditCheckpointResult: Equatable {
    /// No checkpoint has been written yet.
    case missing
    /// The chain still contains the anchored entry, unchanged.
    case valid(seq: Int)
    /// The checkpoint does not match the log or its signature does not verify.
    case broken(detail: String)

    public var isValid: Bool {
        if case .valid = self { return true }
        return false
    }
}

public enum AuditCheckpointError: Error, CustomStringConvertible, Equatable {
    case brokenChain(String)
    case signingUnavailable
    case cannotWrite(String)

    public var description: String {
        switch self {
        case let .brokenChain(detail): return "cannot checkpoint a broken chain — \(detail)"
        case .signingUnavailable: return "the audit key could not sign the checkpoint"
        case let .cannotWrite(path): return "could not write the checkpoint to \(path)"
        }
    }
}

/// Hash-chained JSONL audit trail.
///
/// Every line carries the SHA-256 of the previous line, so deleting or editing
/// a middle line breaks the chain. Challenge decisions are additionally signed
/// by the Secure Enclave key, which makes silent tampering detectable even for
/// the newest line.
public final class AuditLog {

    public let stateDir: URL
    public let fileURL: URL
    public let lockURL: URL
    public let checkpointURL: URL

    /// Resolved lazily: an `.allow` decision must never touch the Secure
    /// Enclave, which is the entire point of the fast path.
    private let signerProvider: () -> SecureEnclaveKey?

    public init(stateDir: URL, signerProvider: @escaping () -> SecureEnclaveKey? = { nil }) {
        self.stateDir = stateDir
        self.fileURL = stateDir.appendingPathComponent("audit.jsonl", isDirectory: false)
        self.lockURL = stateDir.appendingPathComponent("audit.lock", isDirectory: false)
        self.checkpointURL = stateDir.appendingPathComponent("audit.checkpoint.json", isDirectory: false)
        self.signerProvider = signerProvider
    }

    // MARK: - Append

    @discardableResult
    public func append(
        event: String,
        adapter: String,
        effectClass: String? = nil,
        command: String,
        decision: String,
        reason: String? = nil
    ) -> AuditEntry? {
        let digest = Self.sha256Hex(Data(command.utf8))
        let head = String(command.prefix(80))

        return withLock {
            _ = try? StateDirectory.ensurePrivate(stateDir)
            let descriptor = open(fileURL.path, O_RDWR | O_CREAT | O_APPEND, 0o600)
            guard descriptor >= 0 else { return nil }
            defer { close(descriptor) }

            let size = Int(lseek(descriptor, 0, SEEK_END))
            let previous = size > 0 ? lastLine(descriptor: descriptor, size: size) : nil
            var (seq, prev) = (1, "genesis")
            if let previous, let decoded = Self.decode(previous) {
                seq = decoded.seq + 1
                prev = Self.sha256Hex(previous)
            } else if let previous {
                // Corrupt tail: keep going but start a fresh chain rather than
                // refusing to log (logging must never be the thing that fails).
                prev = Self.sha256Hex(previous)
                seq = 1
            }

            var entry = AuditEntry(
                seq: seq,
                ts: Date().timeIntervalSince1970,
                prev: prev,
                event: event,
                adapter: adapter,
                effectClass: effectClass,
                cmdSha256: digest,
                cmdHead: head,
                decision: decision,
                reason: reason,
                hw: false,
                sig: nil
            )

            // Skip SE signing on fast-path benign allows (effectClass == nil),
            // but always hardware-sign every challenged decision (approved or denied).
            if (decision != "allow" || effectClass != nil), let signer = signerProvider(), let signature = signer.sign(entry.signingPayload) {
                entry.hw = true
                entry.sig = signature.base64EncodedString()
            }

            guard let line = Self.encode(entry) else { return nil }
            var payload = line
            payload.append(0x0A)
            payload.withUnsafeBytes { buffer in
                guard let base = buffer.baseAddress else { return }
                var written = 0
                while written < buffer.count {
                    let result = write(descriptor, base.advanced(by: written), buffer.count - written)
                    if result <= 0 { break }
                    written += result
                }
            }
            _ = chmod(fileURL.path, 0o600)
            return entry
        }
    }

    // MARK: - Reading

    /// SHA-256 hex of the newest line, or `genesis` when the file is empty or
    /// absent. This is the anchor a peer or receipt can pin the whole chain to.
    /// Reads only the tail, so a long audit trail does not get slurped.
    public func headHash() -> String {
        let descriptor = open(fileURL.path, O_RDONLY)
        guard descriptor >= 0 else { return "genesis" }
        defer { close(descriptor) }
        let size = Int(lseek(descriptor, 0, SEEK_END))
        guard size > 0, let last = lastLine(descriptor: descriptor, size: size) else {
            return "genesis"
        }
        return Self.sha256Hex(last)
    }

    /// Records that a key had to be replaced because the blob on disk could no
    /// longer be loaded. The orphaned blob's digest (when known) is kept so a
    /// user can tell an ordinary first run from a silent identity change.
    @discardableResult
    public func recordKeyRotation(
        kind: String,
        previousBlobSha256: String?,
        hardwareBacked: Bool
    ) -> AuditEntry? {
        append(
            event: "key_rotated",
            adapter: "enclave",
            effectClass: "KEY_ROTATED",
            command: "rotate:\(kind):\(previousBlobSha256 ?? "unknown")",
            decision: "rotated",
            reason: hardwareBacked ? "hardware" : "software"
        )
    }

    // MARK: - Checkpoints

    /// Anchors the current chain head with a signature from the audit key.
    ///
    /// Refuses to checkpoint a chain that does not verify: a checkpoint over
    /// tampered history would launder the tampering.
    @discardableResult
    public func saveCheckpoint(using key: SecureEnclaveKey) throws -> AuditCheckpoint {
        let snapshot: (count: Int, headHash: String) = try withLock {
            guard case let .valid(count, _) = verify() else {
                throw AuditCheckpointError.brokenChain("the hash chain does not verify")
            }
            let hash: String
            if let logData = try? Data(contentsOf: fileURL),
               let last = Self.splitLines(logData).last {
                hash = Self.sha256Hex(last)
            } else {
                hash = "genesis"
            }
            return (count, hash)
        }

        var checkpoint = AuditCheckpoint(
            seq: snapshot.count,
            headHash: snapshot.headHash,
            createdAt: Date().timeIntervalSince1970,
            hw: key.hardwareBacked,
            signature: nil
        )
        guard let signature = key.sign(checkpoint.signingPayload) else {
            throw AuditCheckpointError.signingUnavailable
        }
        checkpoint.signature = signature.base64EncodedString()

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard let data = try? encoder.encode(checkpoint) else {
            throw AuditCheckpointError.cannotWrite(checkpointURL.path)
        }
        _ = try? StateDirectory.ensurePrivate(stateDir)
        do {
            try data.write(to: checkpointURL, options: .atomic)
        } catch {
            throw AuditCheckpointError.cannotWrite(checkpointURL.path)
        }
        _ = chmod(checkpointURL.path, 0o600)
        return checkpoint
    }

    /// Confirms the log still contains the anchored entry.
    ///
    /// Forward growth is fine — `audit.jsonl` may have gained lines since the
    /// checkpoint was written. Shrinking below `seq`, replacing line `seq`,
    /// missing the audit key, or breaking the signature is not.
    public func verifyCheckpoint(using key: SecureEnclaveKey?) -> AuditCheckpointResult {
        guard FileManager.default.fileExists(atPath: checkpointURL.path) else { return .missing }
        guard let data = try? Data(contentsOf: checkpointURL),
              let checkpoint = try? JSONDecoder().decode(AuditCheckpoint.self, from: data) else {
            return .broken(detail: "audit.checkpoint.json is not valid JSON")
        }
        guard checkpoint.v == 1 else {
            return .broken(detail: "checkpoint version \(checkpoint.v) is not supported")
        }
        guard checkpoint.seq >= 0 else {
            return .broken(detail: "checkpoint sequence is negative")
        }
        guard let encoded = checkpoint.signature,
              let signature = Data(base64Encoded: encoded) else {
            return .broken(detail: "checkpoint is unsigned")
        }
        guard let key else {
            return .broken(detail: "checkpoint is signed but no audit key is available")
        }
        // A hardware key must never accept a software-signed checkpoint.
        if key.hardwareBacked && !checkpoint.hw {
            return .broken(detail: "checkpoint was signed in software under a hardware key")
        }
        guard key.verify(signature: signature, for: checkpoint.signingPayload) else {
            return .broken(detail: "checkpoint signature does not verify")
        }

        guard let logData = try? Data(contentsOf: fileURL) else {
            return checkpoint.seq == 0
                ? .valid(seq: 0)
                : .broken(detail: "audit.jsonl is missing but the checkpoint anchors \(checkpoint.seq) entries")
        }
        let lines = Self.splitLines(logData)
        guard lines.count >= checkpoint.seq else {
            return .broken(
                detail: "audit.jsonl was truncated: \(lines.count) of \(checkpoint.seq) entries remain"
            )
        }
        if checkpoint.seq > 0 {
            // Hash the raw line, not the decoded entry: a forged replacement is
            // still valid JSON, but it cannot reproduce the anchored bytes.
            let anchored = Self.sha256Hex(lines[checkpoint.seq - 1])
            guard anchored == checkpoint.headHash else {
                return .broken(
                    detail: "audit.jsonl entry \(checkpoint.seq) no longer matches the checkpoint"
                )
            }
        }
        return .valid(seq: checkpoint.seq)
    }

    public func entries() -> [AuditEntry] {
        guard let data = try? Data(contentsOf: fileURL) else { return [] }
        return Self.splitLines(data).compactMap { Self.decode($0) }
    }

    public func tail(_ count: Int) -> [AuditEntry] {
        guard count > 0 else { return [] }
        let all = entries()
        guard all.count > count else { return all }
        return Array(all.suffix(count))
    }

    /// Walks the whole file: monotonic sequence numbers, a correct `prev` link
    /// on every line, and a valid signature wherever `hw` is true.
    public func verify() -> AuditVerifyResult {
        guard let data = try? Data(contentsOf: fileURL) else {
            return .valid(count: 0, hardwareSigned: false)
        }
        let lines = Self.splitLines(data)
        guard !lines.isEmpty else { return .valid(count: 0, hardwareSigned: false) }

        let signer = signerProvider()
        var previous: Data?
        var expectedSeq = 1
        var hardwareSigned = true

        for (offset, line) in lines.enumerated() {
            guard let entry = Self.decode(line) else {
                return .broken(line: offset + 1, detail: "line is not valid JSON")
            }
            let expectedPrev = previous.map { Self.sha256Hex($0) } ?? "genesis"
            if entry.prev != expectedPrev {
                return .broken(line: offset + 1, detail: "hash chain does not match the previous line")
            }
            if entry.seq != expectedSeq {
                return .broken(
                    line: offset + 1,
                    detail: "sequence \(entry.seq) found where \(expectedSeq) was expected"
                )
            }
            if entry.hw {
                guard let signer else {
                    return .broken(line: offset + 1, detail: "signed entry but no audit key is available")
                }
                guard let encoded = entry.sig, let signature = Data(base64Encoded: encoded),
                      signer.verify(signature: signature, for: entry.signingPayload) else {
                    return .broken(line: offset + 1, detail: "signature does not verify")
                }
            } else {
                hardwareSigned = false
            }
            previous = line
            expectedSeq += 1
        }
        return .valid(count: lines.count, hardwareSigned: hardwareSigned && !lines.isEmpty)
    }

    // MARK: - Serialisation

    public static func encode(_ entry: AuditEntry) -> Data? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try? encoder.encode(entry)
    }

    public static func decode(_ data: Data) -> AuditEntry? {
        try? JSONDecoder().decode(AuditEntry.self, from: data)
    }

    public static func splitLines(_ data: Data) -> [Data] {
        var lines: [Data] = []
        var start = data.startIndex
        var index = data.startIndex
        while index < data.endIndex {
            if data[index] == 0x0A {
                if index > start {
                    lines.append(Data(data[start..<index]))
                }
                start = index + 1
            }
            index += 1
        }
        if start < data.endIndex {
            lines.append(Data(data[start..<data.endIndex]))
        }
        return lines
    }

    public static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Internals

    private func lastLine(descriptor: Int32, size: Int) -> Data? {
        let window = min(size, 65_536)
        guard window > 0 else { return nil }
        var buffer = [UInt8](repeating: 0, count: window)
        let count = buffer.withUnsafeMutableBufferPointer { pointer -> Int in
            guard let base = pointer.baseAddress else { return 0 }
            return pread(descriptor, base, window, off_t(size - window))
        }
        guard count > 0 else { return nil }
        let slice = Array(buffer[0..<count])
        var end = slice.count
        while end > 0 && slice[end - 1] == 0x0A { end -= 1 }
        guard end > 0 else { return nil }
        var start = end
        while start > 0 && slice[start - 1] != 0x0A { start -= 1 }
        return Data(slice[start..<end])
    }

    private func withLock<T>(_ body: () throws -> T) rethrows -> T {
        _ = try? StateDirectory.ensurePrivate(stateDir)
        let descriptor = open(lockURL.path, O_RDWR | O_CREAT, 0o600)
        if descriptor < 0 { return try body() }
        _ = flock(descriptor, LOCK_EX)
        defer {
            _ = flock(descriptor, LOCK_UN)
            close(descriptor)
        }
        return try body()
    }
}
