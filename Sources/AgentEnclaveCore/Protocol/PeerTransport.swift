import Foundation
import CryptoKit
import Network
import Darwin

// The macOS side of the peer transport. Everything here is built on
// Network.framework (`NWListener`, `NWConnection`, `NWBrowser`) and CryptoKit;
// the shared wire contract lives in PeerProtocol.swift, which stays free of
// Network so the iOS companion can compile it verbatim.

// MARK: - Errors

public enum PeerTransportError: Error, CustomStringConvertible, Equatable {
    case listenerFailed(String)
    case timeout
    case connectionClosed
    case invalidFrame
    case io(String)
    case notPaired
    case handshakeRejected(String)
    case challengeRejected(String)
    case verdictRejected(String)
    case cryptographicFailure(String)
    case invalidEndpoint(String)

    public var description: String {
        switch self {
        case let .listenerFailed(detail): return "listener failed: \(detail)"
        case .timeout: return "timed out waiting for the peer"
        case .connectionClosed: return "the peer closed the connection"
        case .invalidFrame: return "invalid frame on the peer connection"
        case let .io(detail): return "connection error: \(detail)"
        case .notPaired: return "peer is not paired with this Mac"
        case let .handshakeRejected(detail): return "handshake rejected: \(detail)"
        case let .challengeRejected(detail): return "challenge rejected: \(detail)"
        case let .verdictRejected(detail): return "verdict rejected: \(detail)"
        case let .cryptographicFailure(detail): return "cryptographic failure: \(detail)"
        case let .invalidEndpoint(detail): return "invalid endpoint: \(detail)"
        }
    }
}

// MARK: - Framing

/// `uint32 big-endian length || payload`
///
/// Frames are rejected, never truncated: a zero-length or oversized header is a
/// protocol error, so a malicious peer cannot use the framing layer to make the
/// receiver allocate unbounded memory.
public enum PeerFraming {

    public static let maxFrameBytes = 65_536
    public static let headerBytes = 4

    public static func frame(_ payload: Data) throws -> Data {
        guard !payload.isEmpty, payload.count <= maxFrameBytes else {
            throw PeerTransportError.invalidFrame
        }
        var frame = Data(capacity: headerBytes + payload.count)
        var length = UInt32(payload.count).bigEndian
        withUnsafeBytes(of: &length) { frame.append(contentsOf: $0) }
        frame.append(payload)
        return frame
    }

    /// Pops one complete frame from `buffer`, or returns `nil` when more bytes
    /// are needed. Malformed headers throw.
    public static func decode(from buffer: inout Data) throws -> Data? {
        guard buffer.count >= headerBytes else { return nil }

        var length: UInt32 = 0
        for offset in 0..<headerBytes {
            let index = buffer.index(buffer.startIndex, offsetBy: offset)
            length = (length << 8) | UInt32(buffer[index])
        }
        let size = Int(length)
        guard size > 0, size <= maxFrameBytes else { throw PeerTransportError.invalidFrame }
        guard buffer.count >= headerBytes + size else { return nil }

        let start = buffer.index(buffer.startIndex, offsetBy: headerBytes)
        let end = buffer.index(start, offsetBy: size)
        let payload = Data(buffer[start..<end])
        buffer.removeSubrange(buffer.startIndex..<end)
        return payload
    }
}

// MARK: - Local identity

/// The stable identity of this Mac on the peer network.
///
/// The device id lives at `<stateDir>/device-id` (mode 0600) so a Mac keeps the
/// same id across restarts; the long-term signing identity is the `authority`
/// Secure Enclave key, and `PairedDeviceStore` is bound to it so a tampered
/// `paired-devices.json` fails closed.
public struct LocalDeviceIdentity {

    public let stateDir: URL
    public let deviceId: String

    public init(stateDir: URL) throws {
        self.stateDir = stateDir
        self.deviceId = try Self.deviceId(stateDir: stateDir)
    }

    public var fileURL: URL {
        stateDir.appendingPathComponent("device-id", isDirectory: false)
    }

    /// Reads the persisted device id, minting one on first use.
    public static func deviceId(stateDir: URL) throws -> String {
        let fileURL = stateDir.appendingPathComponent("device-id", isDirectory: false)

        if let existing = try? Data(contentsOf: fileURL),
           let text = String(data: existing, encoding: .utf8) {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return trimmed }
        }

        try FileManager.default.createDirectory(
            at: stateDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let fresh = UUID().uuidString.lowercased()
        // Atomic, exclusive, 0600: two concurrent hook processes cannot both win.
        if SecureEnclaveKey.writeExclusive(Data((fresh + "\n").utf8), to: fileURL) {
            _ = chmod(fileURL.path, 0o600)
            return fresh
        }
        if let raced = try? Data(contentsOf: fileURL),
           let text = String(data: raced, encoding: .utf8) {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return trimmed }
        }
        throw PeerTransportError.listenerFailed("cannot persist device-id at \(fileURL.path)")
    }

    /// A `PairedDeviceStore` whose bundle is signed and verified by the
    /// authority key. Without a key the store refuses every read and every
    /// write — fail closed, never open.
    public static func signedDeviceStore(
        stateDir: URL,
        authorityKey: SecureEnclaveKey?
    ) -> PairedDeviceStore {
        guard let authorityKey else {
            return PairedDeviceStore(
                stateDir: stateDir,
                signer: { _ in nil },
                verifier: { _, _ in false }
            )
        }
        return PairedDeviceStore(
            stateDir: stateDir,
            signer: { authorityKey.sign($0) },
            verifier: { signature, payload in authorityKey.verify(signature: signature, for: payload) }
        )
    }
}

// MARK: - Synchronous channel

/// Small lock box so a listener state handler can hand its result back without
/// touching Swift concurrency.
final class PeerLockedBox<Value> {

    private let lock = NSLock()
    private var storage: Value

    init(_ value: Value) {
        self.storage = value
    }

    var value: Value {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }

    func set(_ value: Value) {
        lock.lock()
        storage = value
        lock.unlock()
    }
}

/// Turns an `NWConnection` into blocking-with-timeout primitives.
///
/// The server and the client both need to run a strict request/response
/// handshake; expressing that as synchronous calls keeps the state machine
/// readable and makes every wait bounded. Each channel owns one serial queue and
/// one background receive pump.
final class PeerSyncChannel {

    private let connection: NWConnection
    private let queue: DispatchQueue
    private let condition = NSCondition()

    private var buffer = Data()
    private var isReady = false
    private var failure: PeerTransportError?

    init(connection: NWConnection, queue: DispatchQueue) {
        self.connection = connection
        self.queue = queue
    }

    func start() {
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            self.condition.lock()
            switch state {
            case .ready:
                self.isReady = true
            case let .failed(error):
                if self.failure == nil { self.failure = .io(error.localizedDescription) }
            case .cancelled:
                if self.failure == nil { self.failure = .connectionClosed }
            default:
                break
            }
            self.condition.broadcast()
            self.condition.unlock()
        }
        connection.start(queue: queue)
        pump()
    }

    func waitForReady(timeout: Double) throws {
        let deadline = Date().addingTimeInterval(timeout)
        condition.lock()
        defer { condition.unlock() }
        while !isReady {
            if let failure { throw failure }
            if Date() >= deadline { throw PeerTransportError.timeout }
            _ = condition.wait(until: min(deadline, Date().addingTimeInterval(0.25)))
        }
    }

    func sendFrame(_ payload: Data, timeout: Double) throws {
        let framed = try PeerFraming.frame(payload)
        let semaphore = DispatchSemaphore(value: 0)
        let errorBox = PeerLockedBox<PeerTransportError?>(nil)

        connection.send(content: framed, completion: .contentProcessed { error in
            if let error {
                errorBox.set(.io(error.localizedDescription))
            }
            semaphore.signal()
        })

        guard semaphore.wait(timeout: .now() + timeout) == .success else {
            throw PeerTransportError.timeout
        }
        if let error = errorBox.value { throw error }
    }

    func receiveFrame(timeout: Double) throws -> Data {
        let deadline = Date().addingTimeInterval(timeout)
        condition.lock()
        defer { condition.unlock() }

        while true {
            if let frame = try PeerFraming.decode(from: &buffer) { return frame }
            if let failure { throw failure }
            if Date() >= deadline { throw PeerTransportError.timeout }
            _ = condition.wait(until: min(deadline, Date().addingTimeInterval(0.25)))
        }
    }

    func close() {
        connection.stateUpdateHandler = nil
        connection.cancel()
        condition.lock()
        if failure == nil { failure = .connectionClosed }
        condition.broadcast()
        condition.unlock()
    }

    private static let maxBufferBytes = (PeerFraming.maxFrameBytes + PeerFraming.headerBytes) * 2

    private func pump() {
        connection.receive(
            minimumIncompleteLength: 1,
            maximumLength: PeerFraming.maxFrameBytes + PeerFraming.headerBytes
        ) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            var overflowed = false
            self.condition.lock()
            if let data, !data.isEmpty {
                if self.buffer.count + data.count > Self.maxBufferBytes {
                    self.failure = .invalidFrame
                    overflowed = true
                } else {
                    self.buffer.append(data)
                }
            }
            if !overflowed {
                if let error {
                    self.failure = .io(error.localizedDescription)
                } else if isComplete {
                    self.failure = .connectionClosed
                }
            }
            self.condition.broadcast()
            self.condition.unlock()
            if overflowed {
                self.connection.cancel()
                return
            }
            if error == nil && !isComplete { self.pump() }
        }
    }
}

// MARK: - Server

/// Serves `_enclave._tcp` to paired Macs.
///
/// Every connection is mutually authenticated against the authority-signed
/// `PairedDeviceStore`, then runs inside a `PeerSessionCipher`. Challenges are
/// single-use (`ConsumedChallengeTracker`), signature-checked, and gated by
/// `RemoteEligibility` before the operator is ever prompted.
public struct PeerRejection: Equatable {
    public var reason: String
    public var peerDeviceId: String?
    public var peerDisplayName: String?
    public var effectClass: String?
    public var command: String?

    public init(
        reason: String,
        peerDeviceId: String? = nil,
        peerDisplayName: String? = nil,
        effectClass: String? = nil,
        command: String? = nil
    ) {
        self.reason = reason
        self.peerDeviceId = peerDeviceId
        self.peerDisplayName = peerDisplayName
        self.effectClass = effectClass
        self.command = command
    }
}

public final class PeerTransportServer {

    public static let bonjourServiceType = "_enclave._tcp"
    public static let maxConcurrentConnections = 16

    public let requestedPort: UInt16
    public let localDeviceId: String

    private let authorityKey: SecureEnclaveKey
    private let deviceStore: PairedDeviceStore
    private let approvalHandler: (ApprovalChallenge, PairedDevice) -> ApprovalVerdict
    private let onRejected: ((PeerRejection) -> Void)?
    private let advertiseName: String?
    private let tracker: ConsumedChallengeTracker

    private let queue = DispatchQueue(label: "com.matthewbmerino.agent-enclave.peer.listener")
    private let lock = NSLock()
    private var listener: NWListener?
    private var connections: [NWConnection] = []
    private var boundPort: UInt16?

    public init(
        port: UInt16 = 0,
        advertiseBonjourName: String? = nil,
        localDeviceId: String,
        authorityKey: SecureEnclaveKey,
        deviceStore: PairedDeviceStore,
        onRejected: ((PeerRejection) -> Void)? = nil,
        approvalHandler: @escaping (ApprovalChallenge, PairedDevice) -> ApprovalVerdict
    ) {
        self.requestedPort = port
        self.localDeviceId = localDeviceId
        self.authorityKey = authorityKey
        self.deviceStore = deviceStore
        self.onRejected = onRejected
        self.approvalHandler = approvalHandler
        self.tracker = ConsumedChallengeTracker()
        self.advertiseName = advertiseBonjourName
    }

    deinit {
        stop()
    }

    /// The port the listener actually bound (useful when `port == 0`).
    public var listeningPort: UInt16? {
        lock.lock()
        defer { lock.unlock() }
        return boundPort
    }

    public var activeConnections: Int {
        lock.lock()
        defer { lock.unlock() }
        return connections.count
    }

    /// Binds the listener and waits (up to five seconds) for `.ready`.
    /// Returns the real port, so hermetic tests can pass `port: 0`.
    public func start() throws -> UInt16 {
        let parameters = NWParameters.tcp
        parameters.allowLocalEndpointReuse = true

        let endpointPort = NWEndpoint.Port(rawValue: requestedPort) ?? .any
        let listener: NWListener
        do {
            listener = try NWListener(using: parameters, on: endpointPort)
        } catch {
            throw PeerTransportError.listenerFailed(String(describing: error))
        }

        if let advertiseName, !advertiseName.isEmpty {
            listener.service = NWListener.Service(name: advertiseName, type: Self.bonjourServiceType)
        }

        let semaphore = DispatchSemaphore(value: 0)
        let outcome = PeerLockedBox<Result<UInt16, PeerTransportError>?>(nil)

        listener.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if outcome.value == nil {
                    let port = listener.port?.rawValue ?? endpointPort.rawValue
                    outcome.set(.success(port))
                    semaphore.signal()
                }
            case let .failed(error):
                if outcome.value == nil {
                    outcome.set(.failure(.listenerFailed(error.localizedDescription)))
                    semaphore.signal()
                }
            case .cancelled:
                if outcome.value == nil {
                    outcome.set(.failure(.listenerFailed("listener was cancelled before it became ready")))
                    semaphore.signal()
                }
            default:
                break
            }
        }
        listener.newConnectionHandler = { [weak self] connection in
            self?.accept(connection)
        }

        lock.lock()
        self.listener = listener
        lock.unlock()

        listener.start(queue: queue)

        guard semaphore.wait(timeout: .now() + 5) == .success,
              let result = outcome.value else {
            listener.cancel()
            listener.stateUpdateHandler = nil
            listener.newConnectionHandler = nil
            lock.lock()
            if self.listener === listener { self.listener = nil }
            lock.unlock()
            throw PeerTransportError.timeout
        }

        switch result {
        case let .success(port):
            lock.lock()
            boundPort = port
            lock.unlock()
            return port
        case let .failure(error):
            listener.cancel()
            listener.stateUpdateHandler = nil
            listener.newConnectionHandler = nil
            lock.lock()
            if self.listener === listener { self.listener = nil }
            lock.unlock()
            throw error
        }
    }

    /// Cancels the listener and every live connection. Idempotent.
    public func stop() {
        lock.lock()
        let current = listener
        listener = nil
        boundPort = nil
        let live = connections
        connections.removeAll()
        lock.unlock()

        current?.newConnectionHandler = nil
        current?.stateUpdateHandler = nil
        current?.cancel()

        for connection in live {
            connection.stateUpdateHandler = nil
            connection.cancel()
        }
    }

    // MARK: Connections

    private func accept(_ connection: NWConnection) {
        lock.lock()
        let overCapacity = listener == nil || connections.count >= Self.maxConcurrentConnections
        if !overCapacity { connections.append(connection) }
        lock.unlock()

        guard !overCapacity else {
            connection.cancel()
            return
        }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.serve(connection)
        }
    }

    private func release(_ connection: NWConnection) {
        lock.lock()
        if let index = connections.firstIndex(where: { $0 === connection }) {
            connections.remove(at: index)
        }
        lock.unlock()
        connection.stateUpdateHandler = nil
        connection.cancel()
    }

    private func serve(_ connection: NWConnection) {
        let channel = PeerSyncChannel(
            connection: connection,
            queue: DispatchQueue(label: "com.matthewbmerino.agent-enclave.peer.connection")
        )
        defer {
            channel.close()
            release(connection)
        }
        channel.start()

        do {
            try channel.waitForReady(timeout: 10)

            // 1. Initiator hello, pinned against the signed device store.
            let helloPayload = try channel.receiveFrame(timeout: 10)
            let initiatorHello = try JSONDecoder().decode(PeerHello.self, from: helloPayload)
            guard let peer = deviceStore.device(id: initiatorHello.deviceId) else {
                onRejected?(PeerRejection(reason: "not_paired", peerDeviceId: initiatorHello.deviceId))
                throw PeerTransportError.notPaired
            }
            guard PeerCrypto.verifyHello(
                initiatorHello,
                expectedPeerNonce: nil,
                publicKeyBase64: peer.publicKeyBase64
            ) else {
                onRejected?(PeerRejection(
                    reason: "bad_handshake",
                    peerDeviceId: peer.deviceId,
                    peerDisplayName: peer.displayName
                ))
                throw PeerTransportError.handshakeRejected("initiator hello did not verify")
            }
            guard let initiatorEphemeralData = Data(base64Encoded: initiatorHello.ephemeralPublicKeyBase64),
                  let initiatorEphemeral = try? P256.KeyAgreement.PublicKey(
                      compressedRepresentation: initiatorEphemeralData
                  ) else {
                onRejected?(PeerRejection(
                    reason: "bad_handshake",
                    peerDeviceId: peer.deviceId,
                    peerDisplayName: peer.displayName
                ))
                throw PeerTransportError.handshakeRejected("initiator ephemeral key is invalid")
            }

            // 2. Responder hello, echoing the initiator nonce and signed by the
            //    authority key the peer has pinned.
            let responderKey = P256.KeyAgreement.PrivateKey()
            let responderEphemeral = responderKey.publicKey.compressedRepresentation
            let responderNonce = PeerCrypto.randomNonce()
            let responderHello = PeerHello(
                deviceId: localDeviceId,
                ephemeralPublicKeyBase64: responderEphemeral.base64EncodedString(),
                nonce: responderNonce,
                peerNonce: initiatorHello.nonce
            )
            guard let signedHello = PeerCrypto.signHello(responderHello, signer: { authorityKey.sign($0) }) else {
                throw PeerTransportError.cryptographicFailure("could not sign the responder hello")
            }
            try channel.sendFrame(try JSONEncoder().encode(signedHello), timeout: 10)

            // 3. Ephemeral ECDH -> directional AES-256-GCM keys.
            let shared = try responderKey.sharedSecretFromKeyAgreement(with: initiatorEphemeral)
            let cipher = PeerSessionCipher(
                role: .responder,
                sharedSecret: shared,
                initiatorNonce: initiatorHello.nonce,
                responderNonce: responderNonce,
                initiatorEphemeralPublicKey: initiatorEphemeralData,
                responderEphemeralPublicKey: responderEphemeral,
                initiatorDeviceId: initiatorHello.deviceId,
                responderDeviceId: localDeviceId
            )

            // 4. Encrypted challenge.
            let challengeFrame = try channel.receiveFrame(timeout: 30)
            let challengePayload = try cipher.decrypt(challengeFrame)
            let challenge = try JSONDecoder().decode(ApprovalChallenge.self, from: challengePayload)

            guard PeerCrypto.verifyChallenge(challenge, publicKeyBase64: peer.publicKeyBase64) else {
                onRejected?(PeerRejection(
                    reason: "bad_challenge",
                    peerDeviceId: peer.deviceId,
                    peerDisplayName: peer.displayName,
                    effectClass: challenge.effectClass,
                    command: challenge.command
                ))
                try sendVerdict(.deny, challenge: challenge, cipher: cipher, channel: channel)
                throw PeerTransportError.challengeRejected("challenge signature did not verify")
            }
            guard tracker.consumeIfUnused(
                challengeId: challenge.challengeId,
                expiresAt: challenge.expiresAt
            ) else {
                onRejected?(PeerRejection(
                    reason: "replay",
                    peerDeviceId: peer.deviceId,
                    peerDisplayName: peer.displayName,
                    effectClass: challenge.effectClass,
                    command: challenge.command
                ))
                try sendVerdict(.deny, challenge: challenge, cipher: cipher, channel: channel)
                throw PeerTransportError.challengeRejected("challenge was already consumed")
            }
            guard RemoteEligibility.isRemoteEligible(
                effectClass: challenge.effectClass,
                hasSnapshot: challenge.hasSnapshot == true
            ) else {
                onRejected?(PeerRejection(
                    reason: "not_eligible",
                    peerDeviceId: peer.deviceId,
                    peerDisplayName: peer.displayName,
                    effectClass: challenge.effectClass,
                    command: challenge.command
                ))
                try sendVerdict(.deny, challenge: challenge, cipher: cipher, channel: channel)
                throw PeerTransportError.challengeRejected("\(challenge.effectClass) cannot be approved remotely")
            }

            // 5. Human decision, then a signed verdict.
            let decision = approvalHandler(challenge, peer).decision
            try sendVerdict(decision, challenge: challenge, cipher: cipher, channel: channel)
        } catch {
            // Every failure path closes the connection; no plaintext is ever sent.
            return
        }
    }

    private func sendVerdict(
        _ decision: VerdictDecision,
        challenge: ApprovalChallenge,
        cipher: PeerSessionCipher,
        channel: PeerSyncChannel
    ) throws {
        let verdict = ApprovalVerdict(
            challengeId: challenge.challengeId,
            nonce: challenge.nonce,
            cmdSha256: challenge.cmdSha256,
            decision: decision,
            deviceId: localDeviceId
        )
        guard let signed = PeerCrypto.signVerdict(verdict, signer: { authorityKey.sign($0) }) else {
            throw PeerTransportError.cryptographicFailure("could not sign the verdict")
        }
        let payload = try JSONEncoder().encode(signed)
        try channel.sendFrame(try cipher.encrypt(payload), timeout: 10)
    }
}

// MARK: - Client

public enum PeerTransportClient {

    /// Runs the client half of the handshake and returns a verified verdict.
    ///
    /// The challenge is signed here when the caller has not already signed it,
    /// so the wire never carries an unsigned challenge.
    public static func requestApproval(
        challenge: ApprovalChallenge,
        host: String,
        port: UInt16,
        targetDevice: PairedDevice,
        localDeviceId: String,
        authorityKey: SecureEnclaveKey,
        timeoutSeconds: Double = 30
    ) -> Result<ApprovalVerdict, PeerTransportError> {
        guard let endpointPort = NWEndpoint.Port(rawValue: port) else {
            return .failure(.invalidEndpoint("port \(port) is not a valid TCP port"))
        }
        let deadline = Date().addingTimeInterval(max(timeoutSeconds, 1))
        func remaining() -> Double { max(0.1, deadline.timeIntervalSinceNow) }

        let connection = NWConnection(
            host: NWEndpoint.Host(host),
            port: endpointPort,
            using: .tcp
        )
        let channel = PeerSyncChannel(
            connection: connection,
            queue: DispatchQueue(label: "com.matthewbmerino.agent-enclave.peer.client")
        )
        defer { channel.close() }
        channel.start()

        do {
            try channel.waitForReady(timeout: remaining())

            let ephemeral = P256.KeyAgreement.PrivateKey()
            let ephemeralPublic = ephemeral.publicKey.compressedRepresentation
            let nonce = PeerCrypto.randomNonce()
            let hello = PeerHello(
                deviceId: localDeviceId,
                ephemeralPublicKeyBase64: ephemeralPublic.base64EncodedString(),
                nonce: nonce
            )
            guard let signedHello = PeerCrypto.signHello(hello, signer: { authorityKey.sign($0) }) else {
                throw PeerTransportError.cryptographicFailure("could not sign the hello")
            }
            try channel.sendFrame(try JSONEncoder().encode(signedHello), timeout: remaining())

            let replyPayload = try channel.receiveFrame(timeout: remaining())
            let responderHello = try JSONDecoder().decode(PeerHello.self, from: replyPayload)
            guard PeerCrypto.verifyHello(
                responderHello,
                expectedPeerNonce: nonce,
                publicKeyBase64: targetDevice.publicKeyBase64
            ) else {
                throw PeerTransportError.handshakeRejected("responder hello did not verify")
            }
            guard responderHello.deviceId == targetDevice.deviceId else {
                throw PeerTransportError.handshakeRejected("responder identified as \(responderHello.deviceId)")
            }
            guard let responderEphemeralData = Data(base64Encoded: responderHello.ephemeralPublicKeyBase64),
                  let responderEphemeral = try? P256.KeyAgreement.PublicKey(
                      compressedRepresentation: responderEphemeralData
                  ) else {
                throw PeerTransportError.handshakeRejected("responder ephemeral key is invalid")
            }

            let shared = try ephemeral.sharedSecretFromKeyAgreement(with: responderEphemeral)
            let cipher = PeerSessionCipher(
                role: .initiator,
                sharedSecret: shared,
                initiatorNonce: nonce,
                responderNonce: responderHello.nonce,
                initiatorEphemeralPublicKey: ephemeralPublic,
                responderEphemeralPublicKey: responderEphemeralData,
                initiatorDeviceId: localDeviceId,
                responderDeviceId: responderHello.deviceId
            )

            let signedChallenge: ApprovalChallenge
            if challenge.macSig == nil {
                guard let signed = PeerCrypto.signChallenge(challenge, signer: { authorityKey.sign($0) }) else {
                    throw PeerTransportError.cryptographicFailure("could not sign the challenge")
                }
                signedChallenge = signed
            } else {
                signedChallenge = challenge
            }

            let challengePayload = try JSONEncoder().encode(signedChallenge)
            try channel.sendFrame(try cipher.encrypt(challengePayload), timeout: remaining())

            let verdictFrame = try channel.receiveFrame(timeout: remaining())
            let verdictPayload = try cipher.decrypt(verdictFrame)
            let verdict = try JSONDecoder().decode(ApprovalVerdict.self, from: verdictPayload)

            guard verdict.deviceId == targetDevice.deviceId else {
                throw PeerTransportError.verdictRejected("verdict came from \(verdict.deviceId)")
            }
            guard PeerCrypto.verifyVerdict(
                verdict,
                against: signedChallenge,
                publicKeyBase64: targetDevice.publicKeyBase64
            ) else {
                throw PeerTransportError.verdictRejected("verdict signature did not verify")
            }
            return .success(verdict)
        } catch let error as PeerTransportError {
            return .failure(error)
        } catch {
            return .failure(.cryptographicFailure(String(describing: error)))
        }
    }
}

// MARK: - Discovery

public enum PeerBonjourBrowser {

    public struct DiscoveredPeer: Equatable {
        public var name: String
        public var type: String
        public var domain: String

        public init(name: String, type: String, domain: String) {
            self.name = name
            self.type = type
            self.domain = domain
        }
    }

    /// Browses `_enclave._tcp` for `timeoutSeconds` and returns what answered.
    ///
    /// A browser that cannot start (no local network permission, no Bonjour) is
    /// reported as "nothing found" rather than an error: discovery is advisory.
    public static func discover(timeoutSeconds: Double = 2.0) -> [DiscoveredPeer] {
        let parameters = NWParameters.tcp
        parameters.includePeerToPeer = true
        let browser = NWBrowser(
            for: .bonjour(type: PeerTransportServer.bonjourServiceType, domain: nil),
            using: parameters
        )

        let condition = NSCondition()
        var peers: [DiscoveredPeer] = []
        var stopped = false

        browser.browseResultsChangedHandler = { results, _ in
            let found: [DiscoveredPeer] = results.compactMap { result in
                guard case let .service(name, type, domain, _) = result.endpoint else { return nil }
                return DiscoveredPeer(name: name, type: type, domain: domain)
            }
            condition.lock()
            peers = found
            condition.broadcast()
            condition.unlock()
        }
        browser.stateUpdateHandler = { state in
            switch state {
            case .failed, .cancelled:
                condition.lock()
                stopped = true
                condition.broadcast()
                condition.unlock()
            default:
                break
            }
        }

        browser.start(queue: DispatchQueue(label: "com.matthewbmerino.agent-enclave.peer.browser"))
        let deadline = Date().addingTimeInterval(max(timeoutSeconds, 0.1))
        condition.lock()
        while !stopped {
            if Date() >= deadline { break }
            _ = condition.wait(until: min(deadline, Date().addingTimeInterval(0.25)))
        }
        let snapshot = peers
        condition.unlock()

        browser.browseResultsChangedHandler = nil
        browser.stateUpdateHandler = nil
        browser.cancel()

        return snapshot.sorted {
            ($0.name, $0.domain) < ($1.name, $1.domain)
        }
    }
}
