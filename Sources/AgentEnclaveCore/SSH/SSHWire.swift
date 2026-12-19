import Foundation
import CryptoKit

// RFC 4251 / OpenSSH `PROTOCOL.agent` / `PROTOCOL.sshsig` encoding.
//
// Every reader is bounds-checked: a truncated or hostile frame returns nil
// instead of trapping, because these functions run inside a signing agent that
// other local processes can talk to.

/// Big-endian SSH wire encoder.
public struct SSHWriter {

    public private(set) var bytes: Data

    public init() {
        self.bytes = Data()
    }

    public mutating func writeUInt32(_ value: UInt32) {
        bytes.append(UInt8((value >> 24) & 0xFF))
        bytes.append(UInt8((value >> 16) & 0xFF))
        bytes.append(UInt8((value >> 8) & 0xFF))
        bytes.append(UInt8(value & 0xFF))
    }

    public mutating func writeByte(_ value: UInt8) {
        bytes.append(value)
    }

    /// Appends raw bytes with no length prefix (`SSHSIG` magic and friends).
    public mutating func writeRaw(_ value: Data) {
        bytes.append(value)
    }

    public mutating func writeString(_ value: Data) {
        writeUInt32(UInt32(clamping: value.count))
        bytes.append(value)
    }

    public mutating func writeString(_ value: String) {
        writeString(Data(value.utf8))
    }

    /// RFC 4251 `mpint`: two's-complement big-endian, so a leading zero is only
    /// present when the high bit of the value is set.
    public mutating func writeMPInt(_ value: Data) {
        var magnitude = value
        while let first = magnitude.first, first == 0x00 {
            magnitude.removeFirst()
        }
        guard !magnitude.isEmpty else {
            writeUInt32(0)
            return
        }
        if let first = magnitude.first, first >= 0x80 {
            magnitude.insert(0x00, at: magnitude.startIndex)
        }
        writeString(magnitude)
    }
}

/// Big-endian SSH wire decoder. Every read is optional and leaves the cursor
/// untouched when the buffer is too short.
public struct SSHReader {

    private let bytes: Data
    private var offset: Int

    public init(_ data: Data) {
        // Re-base so `startIndex` is always zero, even for a slice.
        self.bytes = Data(data)
        self.offset = 0
    }

    public var isAtEnd: Bool { offset >= bytes.count }

    public var remaining: Int { max(0, bytes.count - offset) }

    public mutating func readByte() -> UInt8? {
        guard offset < bytes.count else { return nil }
        let value = bytes[bytes.startIndex + offset]
        offset += 1
        return value
    }

    public mutating func readUInt32() -> UInt32? {
        guard remaining >= 4 else { return nil }
        var value: UInt32 = 0
        for _ in 0..<4 {
            value = (value << 8) | UInt32(bytes[bytes.startIndex + offset])
            offset += 1
        }
        return value
    }

    public mutating func readRaw(count: Int) -> Data? {
        guard count >= 0, remaining >= count else { return nil }
        let start = bytes.startIndex + offset
        offset += count
        return Data(bytes[start..<(start + count)])
    }

    public mutating func readString() -> Data? {
        guard let length = readUInt32() else { return nil }
        guard UInt64(length) <= UInt64(remaining) else { return nil }
        return readRaw(count: Int(length))
    }

    /// Reads an `mpint` and drops the sign-padding zero, leaving the magnitude.
    public mutating func readMPInt() -> Data? {
        guard var value = readString() else { return nil }
        if let first = value.first, first == 0x00 {
            value.removeFirst()
        }
        return value
    }
}

/// `ecdsa-sha2-nistp256` public key blobs, fingerprints and authorized_keys lines.
public enum SSHPublicKey {

    public static let keyType = "ecdsa-sha2-nistp256"
    public static let curveName = "nistp256"

    /// `string("ecdsa-sha2-nistp256") || string("nistp256") || string(0x04 || X || Y)`
    public static func blob(fromUncompressedX963 x963: Data) -> Data? {
        guard x963.count == 65, x963.first == 0x04 else { return nil }
        var writer = SSHWriter()
        writer.writeString(keyType)
        writer.writeString(curveName)
        writer.writeString(x963)
        return writer.bytes
    }

    public static func authorizedKeyLine(blob: Data, comment: String) -> String {
        "\(keyType) \(blob.base64EncodedString()) \(comment)"
    }

    /// `SHA256:<base64 without padding>`, byte-identical to `ssh-keygen -lf`.
    public static func fingerprintSHA256(blob: Data) -> String {
        var encoded = Data(SHA256.hash(data: blob)).base64EncodedString()
        while encoded.hasSuffix("=") { encoded.removeLast() }
        return "SHA256:\(encoded)"
    }

    public static func p256PublicKey(fromBlob blob: Data) -> P256.Signing.PublicKey? {
        var reader = SSHReader(blob)
        guard let type = reader.readString(),
              String(data: type, encoding: .utf8) == keyType else { return nil }
        guard let curve = reader.readString(),
              String(data: curve, encoding: .utf8) == curveName else { return nil }
        guard let point = reader.readString(),
              point.count == 65, point.first == 0x04 else { return nil }
        guard reader.isAtEnd else { return nil }
        return try? P256.Signing.PublicKey(x963Representation: point)
    }
}

/// OpenSSH `ecdsa-sha2-nistp256` signature blobs.
public enum SSHSignature {

    /// `string("ecdsa-sha2-nistp256") || string(mpint(r) || mpint(s))`
    public static func encodeECDSA(rawRS: Data) -> Data? {
        guard rawRS.count == 64 else { return nil }
        let r = Data(rawRS.prefix(32))
        let s = Data(rawRS.suffix(32))

        var inner = SSHWriter()
        inner.writeMPInt(r)
        inner.writeMPInt(s)

        var outer = SSHWriter()
        outer.writeString(SSHPublicKey.keyType)
        outer.writeString(inner.bytes)
        return outer.bytes
    }

    /// Inverse of `encodeECDSA`, left-padding each half back to 32 bytes.
    public static func decodeECDSAToRawRS(_ sshSigBlob: Data) -> Data? {
        var outer = SSHReader(sshSigBlob)
        guard let type = outer.readString(),
              String(data: type, encoding: .utf8) == SSHPublicKey.keyType,
              let inner = outer.readString(),
              outer.isAtEnd else { return nil }

        var reader = SSHReader(inner)
        guard let r = reader.readMPInt(), let s = reader.readMPInt(), reader.isAtEnd else { return nil }
        guard let rBytes = leftPad32(r), let sBytes = leftPad32(s) else { return nil }
        return rBytes + sBytes
    }

    /// Strips sign padding, rejects values that do not fit in 32 bytes, and
    /// left-pads to the fixed width CryptoKit wants.
    static func leftPad32(_ value: Data) -> Data? {
        var bytes = value
        while let first = bytes.first, first == 0x00 {
            bytes.removeFirst()
        }
        guard bytes.count <= 32 else { return nil }
        guard !bytes.isEmpty else { return Data(repeating: 0, count: 32) }
        return Data(repeating: 0, count: 32 - bytes.count) + bytes
    }
}

/// OpenSSH `PROTOCOL.sshsig` v1 — the format `git` and `ssh-keygen -Y` speak.
public enum SSHSIG {

    public static let magic = Data("SSHSIG".utf8)
    public static let version: UInt32 = 1

    public static func messageDigest(_ message: Data, hashAlgorithm: String) -> Data {
        switch hashAlgorithm {
        case "sha256": return Data(SHA256.hash(data: message))
        default: return Data(SHA512.hash(data: message))
        }
    }

    /// The exact bytes the private key signs.
    public static func signingPreimage(
        message: Data,
        namespace: String,
        hashAlgorithm: String = "sha512"
    ) -> Data {
        var writer = SSHWriter()
        writer.writeRaw(magic)
        writer.writeString(namespace)
        writer.writeString("")
        writer.writeString(hashAlgorithm)
        writer.writeString(messageDigest(message, hashAlgorithm: hashAlgorithm))
        return writer.bytes
    }

    /// Base64 armour wrapped at 70 columns, as `ssh-keygen -Y sign` emits it.
    public static func armor(
        publicKeyBlob: Data,
        namespace: String,
        sshSignatureBlob: Data,
        hashAlgorithm: String = "sha512"
    ) -> String {
        var writer = SSHWriter()
        writer.writeRaw(magic)
        writer.writeUInt32(version)
        writer.writeString(publicKeyBlob)
        writer.writeString(namespace)
        writer.writeString("")
        writer.writeString(hashAlgorithm)
        writer.writeString(sshSignatureBlob)

        let base64 = writer.bytes.base64EncodedString()
        var lines = ["-----BEGIN SSH SIGNATURE-----"]
        var index = base64.startIndex
        while index < base64.endIndex {
            let end = base64.index(index, offsetBy: 70, limitedBy: base64.endIndex) ?? base64.endIndex
            lines.append(String(base64[index..<end]))
            index = end
        }
        lines.append("-----END SSH SIGNATURE-----")
        return lines.joined(separator: "\n") + "\n"
    }

    /// Verifies an armoured SSHSIG blob against the message and the exact key.
    public static func verify(
        armored: String,
        message: Data,
        namespace: String,
        expectedPublicKeyBlob: Data
    ) -> Bool {
        guard let blob = decodeArmor(armored) else { return false }

        var reader = SSHReader(blob)
        guard let magicBytes = reader.readRaw(count: magic.count), magicBytes == magic else { return false }
        guard let version = reader.readUInt32(), version == SSHSIG.version else { return false }
        guard let keyBlob = reader.readString(), keyBlob == expectedPublicKeyBlob else { return false }
        guard let namespaceData = reader.readString(),
              String(data: namespaceData, encoding: .utf8) == namespace else { return false }
        guard let reserved = reader.readString(), reserved.isEmpty else { return false } // reserved must be empty in v1
        guard let algorithmData = reader.readString(),
              let hashAlgorithm = String(data: algorithmData, encoding: .utf8),
              hashAlgorithm == "sha512" || hashAlgorithm == "sha256" else { return false }
        guard let signatureBlob = reader.readString(), reader.isAtEnd else { return false }

        let preimage = signingPreimage(message: message, namespace: namespace, hashAlgorithm: hashAlgorithm)
        guard let rawRS = SSHSignature.decodeECDSAToRawRS(signatureBlob),
              let publicKey = SSHPublicKey.p256PublicKey(fromBlob: keyBlob),
              let signature = try? P256.Signing.ECDSASignature(rawRepresentation: rawRS) else { return false }
        return publicKey.isValidSignature(signature, for: preimage)
    }

    static func decodeArmor(_ armored: String) -> Data? {
        var base64 = ""
        var started = false
        var finished = false
        for line in armored.split(separator: "\n", omittingEmptySubsequences: false) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed == "-----BEGIN SSH SIGNATURE-----" {
                started = true
                continue
            }
            if trimmed == "-----END SSH SIGNATURE-----" {
                finished = true
                break
            }
            if started { base64 += trimmed }
        }
        guard started, finished, !base64.isEmpty else { return nil }
        return Data(base64Encoded: base64)
    }
}
