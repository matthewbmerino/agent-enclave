import Foundation
import CryptoKit
import LocalAuthentication
import Darwin

/// OpenSSH `PROTOCOL.agent` message numbers.
public enum SSHAgentProtocol {
    public static let SSH_AGENT_FAILURE: UInt8 = 5
    public static let SSH_AGENTC_REQUEST_IDENTITIES: UInt8 = 11
    public static let SSH_AGENT_IDENTITIES_ANSWER: UInt8 = 12
    public static let SSH_AGENTC_SIGN_REQUEST: UInt8 = 13
    public static let SSH_AGENT_SIGN_RESPONSE: UInt8 = 14
}

/// Answers `ssh-agent` protocol requests with one immutable Secure Enclave key.
///
/// The key cannot be added, removed, locked or unlocked through the protocol:
/// every mutating message is answered with `SSH_AGENT_FAILURE`. Signing always
/// goes through the biometric authority first, and every attempt is audited.
public final class SSHAgentHandler {

    public static let agentDisplayName = "SSH Agent"
    public static let dangerVerb = "sign with Secure Enclave SSH key"

    public let key: SecureEnclaveKey
    public let comment: String
    public let authority: BiometricAuthority
    public let auditLog: AuditLog
    public let notifyLume: Bool
    /// Injectable so tests can point the glow at a hermetic stub.
    public let environment: [String: String]

    public init(
        key: SecureEnclaveKey,
        comment: String,
        authority: BiometricAuthority,
        auditLog: AuditLog,
        notifyLume: Bool,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) {
        self.key = key
        self.comment = comment
        self.authority = authority
        self.auditLog = auditLog
        self.notifyLume = notifyLume
        self.environment = environment
    }

    /// The `ecdsa-sha2-nistp256` blob this agent is willing to sign with.
    public var publicKeyBlob: Data? {
        guard let x963 = key.publicKeyUncompressedData else { return nil }
        return SSHPublicKey.blob(fromUncompressedX963: x963)
    }

    /// One request, one response. Never throws and never traps.
    public func handleMessage(_ payload: Data) -> Data {
        guard let type = payload.first else { return failure() }
        switch type {
        case SSHAgentProtocol.SSH_AGENTC_REQUEST_IDENTITIES:
            return identities()
        case SSHAgentProtocol.SSH_AGENTC_SIGN_REQUEST:
            return sign(payload: payload)
        default:
            // ADD_IDENTITY, REMOVE_IDENTITY, REMOVE_ALL_IDENTITIES, LOCK,
            // UNLOCK and every extension: the hardware key is immutable.
            return failure()
        }
    }

    // MARK: - Messages

    private func failure() -> Data {
        Data([SSHAgentProtocol.SSH_AGENT_FAILURE])
    }

    private func identities() -> Data {
        guard let blob = publicKeyBlob else { return failure() }
        var writer = SSHWriter()
        writer.writeByte(SSHAgentProtocol.SSH_AGENT_IDENTITIES_ANSWER)
        writer.writeUInt32(1)
        writer.writeString(blob)
        writer.writeString(comment)
        return writer.bytes
    }

    private func sign(payload: Data) -> Data {
        var reader = SSHReader(payload)
        _ = reader.readByte()
        guard let keyBlob = reader.readString(),
              let dataToSign = reader.readString(),
              reader.readUInt32() != nil else {
            return failure()
        }

        guard let ours = publicKeyBlob, keyBlob == ours else {
            audit(success: false, data: dataToSign, reason: "unknown_key")
            return failure()
        }

        let digest = AuditLog.sha256Hex(dataToSign)
        let command = "ssh-sign (\(dataToSign.count) bytes, sha256:\(String(digest.prefix(12))))"

        var glowPid: pid_t?
        if notifyLume {
            glowPid = AgentLumeNotifier.startApprovalGlow(preset: "approval", environment: environment)
        }
        let outcome = authority.authorize(
            agentDisplayName: Self.agentDisplayName,
            dangerVerb: Self.dangerVerb,
            command: command
        )
        if let glowPid {
            AgentLumeNotifier.stopApprovalGlow(glowPid, approved: outcome.approved)
        }

        guard outcome.approved else {
            audit(success: false, data: dataToSign, reason: (outcome.reason ?? .userDeclined).rawValue)
            return failure()
        }
        guard let rawRS = key.signRaw(dataToSign, authenticationContext: outcome.context),
              let signatureBlob = SSHSignature.encodeECDSA(rawRS: rawRS) else {
            audit(success: false, data: dataToSign, reason: DenialReason.internalError.rawValue)
            return failure()
        }

        audit(success: true, data: dataToSign, reason: "approved")
        var writer = SSHWriter()
        writer.writeByte(SSHAgentProtocol.SSH_AGENT_SIGN_RESPONSE)
        writer.writeString(signatureBlob)
        return writer.bytes
    }

    private func audit(success: Bool, data: Data, reason: String) {
        let digest = AuditLog.sha256Hex(data)
        auditLog.append(
            event: "ssh_sign",
            adapter: "ssh-agent",
            effectClass: "SSH_SIGN",
            command: "ssh-sign sha256:\(digest)",
            decision: success ? "allow" : "deny",
            reason: reason
        )
    }
}

/// Everything that can stop the agent socket from being created.
public enum SSHAgentServerError: Error, CustomStringConvertible, Equatable {
    case pathTooLong(Int)
    case socketCreationFailed(Int32)
    case bindFailed(Int32)
    case listenFailed(Int32)

    public var description: String {
        switch self {
        case let .pathTooLong(count):
            return "socket path is \(count) bytes, the limit is \(SSHAgentServer.maxPathBytes - 1)"
        case let .socketCreationFailed(code):
            return "could not create the ssh-agent socket (errno \(code))"
        case let .bindFailed(code):
            return "could not bind the ssh-agent socket (errno \(code))"
        case let .listenFailed(code):
            return "could not listen on the ssh-agent socket (errno \(code))"
        }
    }
}

/// Pure-Swift `ssh-agent` over a UNIX domain socket.
///
/// Same hardening standards as the companion socket: a 0700 directory, a 0600
/// socket, `SO_NOSIGPIPE`, a `getpeereid` check on every accepted peer, a
/// liveness test before unlinking a stale socket file, and a bounded frame
/// reader that closes the connection instead of growing without limit.
public final class SSHAgentServer {

    /// `sockaddr_un.sun_path` holds 104 bytes including the NUL terminator.
    public static let maxPathBytes = 104
    /// Hard cap on one agent frame (matches OpenSSH's own 256 KiB ceiling).
    public static let maxMessageBytes = 262_144
    /// Cap concurrent agent client connections so a flood cannot exhaust fds.
    public static let maxConcurrentClients = 32

    public static func defaultSocketURL(stateDir: URL) -> URL {
        stateDir.appendingPathComponent("ssh-agent.sock", isDirectory: false)
    }

    public let socketURL: URL

    private let handler: SSHAgentHandler
    private let lock = NSLock()
    private let lifecycleLock = NSLock()
    private let acceptQueue = DispatchQueue(label: "agent-enclave.ssh-agent.accept")
    private let clientQueue = DispatchQueue(label: "agent-enclave.ssh-agent.clients", attributes: .concurrent)

    private var listenDescriptor: Int32 = -1
    private var running = false
    private var generation = 0
    private var activeLoops = 0
    private var activeClients = 0
    private var ownsSocketPath = false

    public init(socketURL: URL, handler: SSHAgentHandler) {
        self.socketURL = socketURL
        self.handler = handler
    }

    deinit {
        stop()
    }

    // MARK: Lifecycle

    public func start() throws {
        lifecycleLock.lock()
        defer { lifecycleLock.unlock() }

        let path = socketURL.path
        let length = path.utf8.count
        guard length > 0, length < Self.maxPathBytes, !path.utf8.contains(0) else {
            throw SSHAgentServerError.pathTooLong(length)
        }

        lock.lock()
        let alreadyRunning = running
        lock.unlock()
        if alreadyRunning { return }

        try StateDirectory.ensurePrivate(socketURL.deletingLastPathComponent())

        var existingInfo = stat()
        if lstat(path, &existingInfo) == 0 {
            // Never unlink an arbitrary regular file or directory passed to `--socket`.
            guard (existingInfo.st_mode & S_IFMT) == S_IFSOCK else {
                throw SSHAgentServerError.bindFailed(EEXIST)
            }
            if Self.isLiveListener(path) {
                throw SSHAgentServerError.bindFailed(EADDRINUSE)
            }
            unlink(path)
        }

        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else {
            throw SSHAgentServerError.socketCreationFailed(errno)
        }
        SocketSupport.setNoSigPipe(descriptor)
        SocketSupport.setNonBlocking(descriptor)

        guard var address = SocketSupport.address(for: path) else {
            close(descriptor)
            throw SSHAgentServerError.pathTooLong(length)
        }
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        let bound = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketAddress in
                Darwin.bind(descriptor, socketAddress, size)
            }
        }
        guard bound == 0 else {
            let code = errno
            close(descriptor)
            throw SSHAgentServerError.bindFailed(code)
        }
        guard Darwin.listen(descriptor, 16) == 0 else {
            let code = errno
            close(descriptor)
            unlink(path)
            throw SSHAgentServerError.listenFailed(code)
        }
        chmod(path, 0o600)

        lock.lock()
        generation += 1
        let token = generation
        listenDescriptor = descriptor
        running = true
        activeLoops += 1
        ownsSocketPath = true
        lock.unlock()

        acceptQueue.async { [weak self] in
            self?.acceptLoop(descriptor, token: Int32(token))
        }
    }

    /// Idempotent. Waits briefly for the accept loop to unwind so the socket
    /// file is gone by the time this returns.
    public func stop() {
        lock.lock()
        let descriptor = listenDescriptor
        let wasRunning = running
        let owned = ownsSocketPath
        listenDescriptor = -1
        running = false
        generation += 1
        ownsSocketPath = false
        lock.unlock()

        guard wasRunning || owned || descriptor >= 0 else { return }

        if descriptor >= 0 {
            shutdown(descriptor, SHUT_RDWR)
            let deadline = Date().addingTimeInterval(1.0)
            while Date() < deadline {
                lock.lock()
                let alive = activeLoops
                lock.unlock()
                if alive == 0 { break }
                usleep(2_000)
            }
        }
        if owned {
            unlink(socketURL.path)
        }
    }

    // MARK: Accept loop

    private func isRunning(_ token: Int32) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return running && Int32(generation) == token
    }

    private func acceptLoop(_ listener: Int32, token: Int32) {
        defer {
            close(listener)
            lock.lock()
            activeLoops = max(0, activeLoops - 1)
            lock.unlock()
        }
        while isRunning(token) {
            guard SocketSupport.pollReady(listener, events: Int16(POLLIN), timeoutSeconds: 0.1) > 0 else {
                continue
            }
            let client = Darwin.accept(listener, nil, nil)
            if client < 0 {
                if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { continue }
                if errno == EBADF || errno == EINVAL { return }
                usleep(5_000)
                continue
            }
            SocketSupport.setNoSigPipe(client)
            SocketSupport.setNonBlocking(client)
            guard SocketSupport.peerIsCurrentUser(client) else {
                close(client)
                continue
            }
            lock.lock()
            let canAccept = activeClients < Self.maxConcurrentClients
            if canAccept { activeClients += 1 }
            lock.unlock()
            guard canAccept else {
                close(client)
                continue
            }
            clientQueue.async { [weak self] in
                guard let self else {
                    close(client)
                    return
                }
                self.serve(client)
            }
        }
    }

    /// Real `ssh` sends REQUEST_IDENTITIES and SIGN_REQUEST on the same
    /// connection, so keep reading frames until the peer hangs up.
    private func serve(_ descriptor: Int32) {
        defer {
            close(descriptor)
            lock.lock()
            activeClients = max(0, activeClients - 1)
            lock.unlock()
        }
        while true {
            guard let payload = Self.readMessage(descriptor, timeoutSeconds: 300) else { return }
            let response = handler.handleMessage(payload)
            guard Self.writeMessage(descriptor, response) else { return }
        }
    }

    // MARK: Framing

    /// `uint32 big-endian length || payload`, bounded by `maxMessageBytes`.
    static func readMessage(_ descriptor: Int32, timeoutSeconds: Double = 30) -> Data? {
        guard let header = readExactly(descriptor, count: 4, timeoutSeconds: timeoutSeconds) else { return nil }
        var reader = SSHReader(header)
        guard let length = reader.readUInt32() else { return nil }
        guard length > 0, length <= UInt32(maxMessageBytes) else { return nil }
        return readExactly(descriptor, count: Int(length), timeoutSeconds: timeoutSeconds)
    }

    static func writeMessage(_ descriptor: Int32, _ payload: Data) -> Bool {
        var frame = SSHWriter()
        frame.writeUInt32(UInt32(clamping: payload.count))
        frame.writeRaw(payload)
        return SocketSupport.writeAll(descriptor, frame.bytes, timeoutSeconds: 30)
    }

    static func readExactly(_ descriptor: Int32, count: Int, timeoutSeconds: Double = 30) -> Data? {
        guard count > 0 else { return Data() }
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: min(count, 65_536))
        while buffer.count < count {
            let want = min(count - buffer.count, chunk.count)
            guard SocketSupport.pollReady(descriptor, events: Int16(POLLIN), timeoutSeconds: timeoutSeconds) > 0 else {
                return nil
            }
            let readCount = chunk.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return 0 }
                return read(descriptor, base, want)
            }
            if readCount == 0 { return nil }
            if readCount < 0 {
                if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { continue }
                return nil
            }
            buffer.append(contentsOf: chunk[0..<readCount])
        }
        return buffer
    }

    // MARK: Stale socket detection

    /// True only when something is actually accepting on `path`.
    static func isLiveListener(_ path: String) -> Bool {
        var info = stat()
        guard lstat(path, &info) == 0 else { return false }
        guard (info.st_mode & S_IFMT) == S_IFSOCK else { return false }

        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { return false }
        defer { close(descriptor) }
        SocketSupport.setNoSigPipe(descriptor)
        SocketSupport.setNonBlocking(descriptor)

        guard var address = SocketSupport.address(for: path) else { return false }
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketAddress in
                Darwin.connect(descriptor, socketAddress, size)
            }
        }
        if result == 0 { return true }
        // EAGAIN on AF_UNIX connect indicates a full listen backlog — the listener is live.
        if errno == EAGAIN || errno == EWOULDBLOCK { return true }
        if errno == EINPROGRESS {
            let ready = SocketSupport.pollReady(descriptor, events: Int16(POLLOUT), timeoutSeconds: 0.25)
            guard ready > 0 else { return false }
            var socketError: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &socketError, &length) == 0 else {
                return false
            }
            return socketError == 0
        }
        return false
    }
}

/// Minimal client used by `enclave ssh status` and the tests.
public struct SSHAgentClient {

    public let socketURL: URL

    public init(socketURL: URL) {
        self.socketURL = socketURL
    }

    public init(stateDir: URL) {
        self.socketURL = SSHAgentServer.defaultSocketURL(stateDir: stateDir)
    }

    /// Asks the agent for its identities. `responseTimeoutSeconds` is bounded so
    /// a passive status refresh (the companion app polls this) can never hang on
    /// a wedged agent.
    public func requestIdentities(responseTimeoutSeconds: Double = 30) -> [(blob: Data, comment: String)]? {
        guard let reply = transact(
            Data([SSHAgentProtocol.SSH_AGENTC_REQUEST_IDENTITIES]),
            responseTimeoutSeconds: responseTimeoutSeconds
        ) else { return nil }
        var reader = SSHReader(reply)
        guard reader.readByte() == SSHAgentProtocol.SSH_AGENT_IDENTITIES_ANSWER,
              let count = reader.readUInt32(), count <= 1_024 else { return nil }
        var identities: [(blob: Data, comment: String)] = []
        for _ in 0..<count {
            guard let blob = reader.readString(), let rawComment = reader.readString() else { return nil }
            identities.append((blob, String(data: rawComment, encoding: .utf8) ?? ""))
        }
        return identities
    }

    /// Returns the encoded SSH signature blob, or nil on any failure or denial.
    public func sign(keyBlob: Data, data: Data, flags: UInt32 = 0) -> Data? {
        var writer = SSHWriter()
        writer.writeByte(SSHAgentProtocol.SSH_AGENTC_SIGN_REQUEST)
        writer.writeString(keyBlob)
        writer.writeString(data)
        writer.writeUInt32(flags)
        guard let reply = transact(writer.bytes, responseTimeoutSeconds: 160) else { return nil }
        var reader = SSHReader(reply)
        guard reader.readByte() == SSHAgentProtocol.SSH_AGENT_SIGN_RESPONSE,
              let signature = reader.readString() else { return nil }
        return signature
    }

    // MARK: Transport

    private func transact(
        _ payload: Data,
        connectTimeoutSeconds: Double = 1,
        responseTimeoutSeconds: Double = 30
    ) -> Data? {
        guard socketURL.path.utf8.count < SSHAgentServer.maxPathBytes else { return nil }
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { return nil }
        defer { close(descriptor) }

        SocketSupport.setNoSigPipe(descriptor)
        SocketSupport.setNonBlocking(descriptor)
        guard SocketSupport.connect(descriptor, path: socketURL.path, timeoutSeconds: connectTimeoutSeconds) else {
            return nil
        }

        var frame = SSHWriter()
        frame.writeUInt32(UInt32(clamping: payload.count))
        frame.writeRaw(payload)
        guard SocketSupport.writeAll(descriptor, frame.bytes, timeoutSeconds: connectTimeoutSeconds + 1) else {
            return nil
        }
        return SSHAgentServer.readMessage(descriptor, timeoutSeconds: responseTimeoutSeconds)
    }
}
