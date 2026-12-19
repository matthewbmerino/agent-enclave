import Foundation
import CryptoKit
import LocalAuthentication
import Security
import Darwin

// MARK: - Messages

/// A pending approval the companion app may present to the user.
///
/// One request is one line of compact JSON on the UNIX socket. Every field is a
/// value type so the payload can be logged or replayed without side effects.
public struct ApprovalRequest: Codable, Equatable {
    public var v: Int
    public var requestId: String
    /// Per-request cryptographic nonce bound into the companion's authority signature.
    public var nonce: String
    public var agent: String
    public var agentDisplayName: String
    public var effectClass: String
    public var dangerVerb: String
    public var detail: String
    public var command: String
    public var cwd: String
    public var matchedCommand: String
    /// Paths the companion app may snapshot before the command runs.
    public var snapshotTargets: [String]
    public var createdAt: Double
    public var timeoutSeconds: Double

    public init(
        v: Int = 1,
        requestId: String = "",
        nonce: String = ApprovalRequest.makeNonce(),
        agent: String = "",
        agentDisplayName: String = "",
        effectClass: String = "",
        dangerVerb: String = "",
        detail: String = "",
        command: String = "",
        cwd: String = "",
        matchedCommand: String = "",
        snapshotTargets: [String] = [],
        createdAt: Double = Date().timeIntervalSince1970,
        timeoutSeconds: Double = 150
    ) {
        self.v = v
        self.requestId = requestId
        self.nonce = nonce
        self.agent = agent
        self.agentDisplayName = agentDisplayName
        self.effectClass = effectClass
        self.dangerVerb = dangerVerb
        self.detail = detail
        self.command = command
        self.cwd = cwd
        self.matchedCommand = matchedCommand
        self.snapshotTargets = snapshotTargets
        self.createdAt = createdAt
        self.timeoutSeconds = timeoutSeconds
    }

    public static func makeNonce() -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        if SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) != errSecSuccess {
            bytes = (0..<16).map { _ in UInt8.random(in: 0...255) }
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }
}

/// The companion app's verdict on a request.
public struct ApprovalResponse: Codable, Equatable {
    public var v: Int
    public var requestId: String
    public var approved: Bool
    public var denialReason: String?
    public var hardwareBacked: Bool
    public var snapshotId: String?
    public var snapshotPath: String?
    public var respondedAt: Double
    /// Base64 DER ECDSA signature from the Secure Enclave authority key over
    /// `signingPayload(for:)`. Required before any CLI caller trusts `approved == true`.
    public var authoritySig: String?

    public init(
        v: Int = 1,
        requestId: String,
        approved: Bool,
        denialReason: String? = nil,
        hardwareBacked: Bool = false,
        snapshotId: String? = nil,
        snapshotPath: String? = nil,
        respondedAt: Double = Date().timeIntervalSince1970,
        authoritySig: String? = nil
    ) {
        self.v = v
        self.requestId = requestId
        self.approved = approved
        self.denialReason = denialReason
        self.hardwareBacked = hardwareBacked
        self.snapshotId = snapshotId
        self.snapshotPath = snapshotPath
        self.respondedAt = respondedAt
        self.authoritySig = authoritySig
    }

    /// Canonical bytes bound to the exact request, command digest, nonce, and verdict.
    public func signingPayload(for request: ApprovalRequest) -> Data {
        let cmdHash = SHA256.hash(data: Data(request.command.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
        let fields = [
            "ae-ipc-v1",
            String(v),
            requestId,
            request.nonce,
            approved ? "1" : "0",
            request.effectClass,
            cmdHash,
            String(format: "%.3f", respondedAt),
            hardwareBacked ? "1" : "0",
            snapshotId ?? "",
        ]
        return Data(fields.joined(separator: "|").utf8)
    }

    /// Signs a response with the local authority key (reusing a pre-authenticated
    /// `LAContext` so Touch ID is never prompted twice).
    public static func sign(
        _ response: ApprovalResponse,
        for request: ApprovalRequest,
        with key: SecureEnclaveKey,
        authenticationContext: LAContext? = nil
    ) -> ApprovalResponse? {
        var copy = response
        copy.hardwareBacked = key.hardwareBacked
        guard let sig = key.sign(copy.signingPayload(for: request), authenticationContext: authenticationContext) else {
            return nil
        }
        copy.authoritySig = sig.base64EncodedString()
        return copy
    }

    /// Verifies that an approval came from the genuine authority key for this exact
    /// request and was not forged by a same-UID process squatting `ui.sock`.
    public static func verify(
        _ response: ApprovalResponse,
        for request: ApprovalRequest,
        with key: SecureEnclaveKey,
        now: Double = Date().timeIntervalSince1970
    ) -> Bool {
        guard response.v == 1 else { return false }
        guard response.requestId == request.requestId else { return false }
        guard !request.nonce.isEmpty else { return false }
        // Bound timestamp drift to prevent replay of stale or far-future signatures.
        guard abs(now - response.respondedAt) <= 300 else { return false }
        // Prevent software-key downgrade when Secure Enclave hardware is present.
        if key.hardwareBacked && !response.hardwareBacked { return false }
        guard let encoded = response.authoritySig,
              let sig = Data(base64Encoded: encoded) else {
            return false
        }
        return key.verify(signature: sig, for: response.signingPayload(for: request))
    }
}

/// Every way the local approval socket can refuse to be set up.
public enum ApprovalSocketError: Error, CustomStringConvertible, Equatable {
    case pathTooLong(Int)
    case bindFailed(Int32)
    case listenFailed(Int32)
    case socketCreationFailed(Int32)

    public var description: String {
        switch self {
        case let .pathTooLong(count):
            return "socket path is \(count) bytes, the limit is \(ApprovalSocketServer.maxPathBytes - 1)"
        case let .bindFailed(code):
            return "could not bind the approval socket (errno \(code))"
        case let .listenFailed(code):
            return "could not listen on the approval socket (errno \(code))"
        case let .socketCreationFailed(code):
            return "could not create the approval socket (errno \(code))"
        }
    }
}

// MARK: - Socket plumbing

/// Thin, allocation-light wrappers over the handful of BSD calls both ends
/// need. Everything here is failure-tolerant: a socket that misbehaves is
/// closed, never fatal.
enum SocketSupport {

    static func setNoSigPipe(_ descriptor: Int32) {
        var on: Int32 = 1
        _ = setsockopt(
            descriptor,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &on,
            socklen_t(MemoryLayout<Int32>.size)
        )
    }

    static func setNonBlocking(_ descriptor: Int32) {
        let flags = fcntl(descriptor, F_GETFL, 0)
        guard flags >= 0 else { return }
        _ = fcntl(descriptor, F_SETFL, flags | O_NONBLOCK)
    }

    /// Builds a `sockaddr_un` for `path`, or `nil` when it cannot fit.
    ///
    /// `sun_path` is 104 bytes including the NUL terminator, so anything at or
    /// beyond that is refused rather than silently truncated — a truncated path
    /// would connect to a *different* socket.
    static func address(for path: String) -> sockaddr_un? {
        let bytes = path.utf8.count
        guard bytes > 0, bytes < ApprovalSocketServer.maxPathBytes else { return nil }
        // A NUL inside the path would silently truncate the address.
        guard !path.utf8.contains(0) else { return nil }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let offset = MemoryLayout<sockaddr_un>.offset(of: \.sun_path) ?? 2
        address.sun_len = UInt8(truncatingIfNeeded: offset + bytes + 1)
        withUnsafeMutablePointer(to: &address.sun_path) { pointer in
            pointer.withMemoryRebound(to: CChar.self, capacity: ApprovalSocketServer.maxPathBytes) { destination in
                path.withCString { source in
                    _ = memcpy(destination, source, min(Int(strlen(source)) + 1, ApprovalSocketServer.maxPathBytes))
                }
            }
        }
        return address
    }

    /// `poll` that survives EINTR. Returns the raw poll result (> 0 ready,
    /// 0 timeout, < 0 error).
    static func pollReady(_ descriptor: Int32, events: Int16, timeoutSeconds: Double) -> Int32 {
        var ready = pollfd(fd: descriptor, events: events, revents: 0)
        let clamped = max(0, min(timeoutSeconds, 3_600))
        let milliseconds = Int32(clamped * 1_000)
        while true {
            let result = poll(&ready, 1, milliseconds)
            if result < 0 && errno == EINTR { continue }
            return result
        }
    }

    static func peerIsCurrentUser(_ descriptor: Int32) -> Bool {
        var euid: uid_t = 0
        var egid: gid_t = 0
        guard getpeereid(descriptor, &euid, &egid) == 0 else { return false }
        return euid == geteuid()
    }

    /// Non-blocking connect with a bounded wait for the handshake.
    static func connect(_ descriptor: Int32, path: String, timeoutSeconds: Double) -> Bool {
        guard var address = address(for: path) else { return false }
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketAddress in
                Darwin.connect(descriptor, socketAddress, size)
            }
        }
        if result == 0 { return true }
        guard errno == EINPROGRESS || errno == EALREADY else { return false }
        guard pollReady(descriptor, events: Int16(POLLOUT), timeoutSeconds: timeoutSeconds) > 0 else {
            return false
        }
        var socketError: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &socketError, &length) == 0 else { return false }
        return socketError == 0
    }

    static func writeAll(_ descriptor: Int32, _ data: Data, timeoutSeconds: Double) -> Bool {
        let bytes = [UInt8](data)
        var offset = 0
        while offset < bytes.count {
            let written = bytes.withUnsafeBytes { buffer -> Int in
                guard let base = buffer.baseAddress else { return 0 }
                return write(descriptor, base.advanced(by: offset), bytes.count - offset)
            }
            if written > 0 {
                offset += written
                continue
            }
            if written == 0 { return false }
            if errno == EINTR { continue }
            if errno == EAGAIN || errno == EWOULDBLOCK {
                guard pollReady(descriptor, events: Int16(POLLOUT), timeoutSeconds: timeoutSeconds) > 0 else {
                    return false
                }
                continue
            }
            return false
        }
        return true
    }

    /// Reads one newline-terminated frame, bounded by `timeoutSeconds` and
    /// `limit` bytes. Returns `nil` on close, timeout, error or overflow.
    static func readFrame(_ descriptor: Int32, timeoutSeconds: Double, limit: Int) -> Data? {
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 16_384)
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while true {
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 { return nil }
            guard pollReady(descriptor, events: Int16(POLLIN), timeoutSeconds: remaining) > 0 else {
                return nil
            }
            let count = chunk.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return 0 }
                return read(descriptor, base, raw.count)
            }
            if count == 0 { return nil }
            if count < 0 {
                if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { continue }
                return nil
            }
            buffer.append(contentsOf: chunk[0..<count])
            if buffer.count > limit { return nil }
            if let newline = buffer.firstIndex(of: 0x0A) {
                return Data(buffer[buffer.startIndex..<newline])
            }
        }
    }
}

// MARK: - Client

/// Best-effort caller for the companion app's approval socket.
///
/// Every failure mode — no socket, a stale socket, a hung UI, a malformed
/// reply — collapses to `nil` so the CLI can fall back to Touch ID. It never
/// throws and never traps, because it runs inside a hook subprocess.
public struct ApprovalSocketClient {

    public let socketURL: URL

    public init(stateDir: URL) {
        self.socketURL = Self.socketURL(stateDir: stateDir)
    }

    public init(socketURL: URL) {
        self.socketURL = socketURL
    }

    public static func socketURL(stateDir: URL) -> URL {
        stateDir.appendingPathComponent("ui.sock", isDirectory: false)
    }

    public static func isAvailable(stateDir: URL) -> Bool {
        isAvailable(socketURL: socketURL(stateDir: stateDir))
    }

    public static func isAvailable(socketURL: URL) -> Bool {
        access(socketURL.path, F_OK) == 0
    }

    /// Sends one request and waits for the verdict.
    ///
    /// Returns `nil` when the companion app is absent, slow, disconnects, sends
    /// an oversized or malformed frame, or answers a different request.
    public func requestApproval(
        _ request: ApprovalRequest,
        connectTimeoutSeconds: Double = 0.5,
        responseTimeoutSeconds: Double = 155
    ) -> ApprovalResponse? {
        let path = socketURL.path
        guard path.utf8.count < ApprovalSocketServer.maxPathBytes else { return nil }
        guard let frame = Self.frame(for: request) else { return nil }

        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { return nil }
        defer { close(descriptor) }

        SocketSupport.setNoSigPipe(descriptor)
        SocketSupport.setNonBlocking(descriptor)

        guard SocketSupport.connect(descriptor, path: path, timeoutSeconds: connectTimeoutSeconds) else {
            return nil
        }
        guard SocketSupport.writeAll(descriptor, frame, timeoutSeconds: connectTimeoutSeconds + 1) else {
            return nil
        }
        guard let line = SocketSupport.readFrame(
            descriptor,
            timeoutSeconds: responseTimeoutSeconds,
            limit: ApprovalSocketServer.maxFrameBytes
        ) else {
            return nil
        }
        guard let response = try? JSONDecoder().decode(ApprovalResponse.self, from: line) else {
            return nil
        }
        guard response.v == 1, response.requestId == request.requestId else { return nil }
        return response
    }

    static func frame(for request: ApprovalRequest) -> Data? {
        guard var data = try? JSONEncoder().encode(request) else { return nil }
        data.append(0x0A)
        return data.count <= ApprovalSocketServer.maxFrameBytes ? data : nil
    }
}

// MARK: - Server

/// The companion app's end of the approval socket.
///
/// The listener is private to the current user (0700 directory, 0600 socket),
/// and every accepted peer is verified with `getpeereid` so a different local
/// account cannot inject approvals. Each client is served on a concurrent queue
/// so one slow prompt cannot block teardown or the next request.
public final class ApprovalSocketServer {

    /// `sockaddr_un.sun_path` holds 104 bytes including the NUL terminator.
    public static let maxPathBytes = 104
    /// Hard cap on one request or response frame: 256 KiB.
    public static let maxFrameBytes = 262_144

    public let socketURL: URL

    private let handler: (ApprovalRequest) -> ApprovalResponse
    private let lock = NSLock()
    private let lifecycleLock = NSLock()
    private let acceptQueue = DispatchQueue(label: "agent-enclave.approval-socket.accept")
    private let clientQueue = DispatchQueue(
        label: "agent-enclave.approval-socket.clients",
        attributes: .concurrent
    )

    private var listenDescriptor: Int32 = -1
    private var running = false
    private var generation = 0
    private var activeLoops = 0
    private var ownsSocketPath = false

    public init(socketURL: URL, handler: @escaping (ApprovalRequest) -> ApprovalResponse) {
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
        guard length > 0, length < Self.maxPathBytes else {
            throw ApprovalSocketError.pathTooLong(length)
        }

        lock.lock()
        let alreadyRunning = running
        lock.unlock()
        if alreadyRunning { return }

        try StateDirectory.ensurePrivate(socketURL.deletingLastPathComponent())

        if FileManager.default.fileExists(atPath: path) {
            if Self.isLiveListener(path) {
                throw ApprovalSocketError.bindFailed(EADDRINUSE)
            }
            unlink(path)
        }

        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else {
            throw ApprovalSocketError.socketCreationFailed(errno)
        }
        SocketSupport.setNoSigPipe(descriptor)
        SocketSupport.setNonBlocking(descriptor)

        guard var address = SocketSupport.address(for: path) else {
            close(descriptor)
            throw ApprovalSocketError.pathTooLong(length)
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
            throw ApprovalSocketError.bindFailed(code)
        }
        guard Darwin.listen(descriptor, 16) == 0 else {
            let code = errno
            close(descriptor)
            unlink(path)
            throw ApprovalSocketError.listenFailed(code)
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
            clientQueue.async { [weak self] in
                guard let self else {
                    close(client)
                    return
                }
                self.serve(client)
            }
        }
    }

    private func serve(_ descriptor: Int32) {
        defer { close(descriptor) }
        guard let line = SocketSupport.readFrame(
            descriptor,
            timeoutSeconds: 155,
            limit: Self.maxFrameBytes
        ) else {
            return
        }
        guard let request = try? JSONDecoder().decode(ApprovalRequest.self, from: line),
              request.v == 1 else {
            return
        }
        let response = handler(request)
        guard var data = try? JSONEncoder().encode(response) else { return }
        data.append(0x0A)
        _ = SocketSupport.writeAll(descriptor, data, timeoutSeconds: 5)
    }

    // MARK: Stale socket detection

    /// True only when something is actually accepting on `path`. A leftover
    /// file from a crashed process refuses the connection and is safe to unlink.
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
