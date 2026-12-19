import SwiftUI
import CryptoKit
import LocalAuthentication
import Network
import Security
#if canImport(ActivityKit)
import ActivityKit
#endif
#if canImport(UIKit)
import UIKit
#endif

/// The companion app: the phone half of `agent-enclave peer`.
///
/// The wire contract itself (PairingQRPayload, ApprovalChallenge, PeerHello,
/// PeerSessionCipher, ConsumedChallengeTracker, RemoteEligibility) comes from
/// `../../Sources/AgentEnclaveCore/Protocol/PeerProtocol.swift`, compiled
/// verbatim into this target. Everything in this file is the iOS-only shell:
/// Keychain-backed Secure Enclave identity, the `_enclave._tcp` responder, and
/// the SwiftUI surface.
@main
struct EnclaveCompanionApp: App {

    @StateObject private var model = CompanionModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .task { await model.start() }
                .onOpenURL { url in model.handleOpenURL(url) }
        }
    }
}

struct RootView: View {

    @EnvironmentObject private var model: CompanionModel
    @State private var copiedURI = false

    var body: some View {
        NavigationStack {
            List {
                Section("This iPhone") {
                    LabeledContent("Device id", value: model.deviceId)
                    LabeledContent("Identity", value: model.identityDescription)
                    LabeledContent("Listener", value: model.status)
                    if !model.pairingURI.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Pairing URI (for `enclave peer pair '<uri>'` on your Mac)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(model.pairingURI)
                                .font(.system(.caption2, design: .monospaced))
                                .lineLimit(2)
                                .textSelection(.enabled)
                            HStack(spacing: 12) {
                                Button(copiedURI ? "Copied" : "Copy URI") {
                                    #if canImport(UIKit)
                                    UIPasteboard.general.string = model.pairingURI
                                    #endif
                                    copiedURI = true
                                }
                                .buttonStyle(.bordered)
                                ShareLink(item: model.pairingURI) {
                                    Label("Share", systemImage: "square.and.arrow.up")
                                }
                                .buttonStyle(.bordered)
                            }
                            .font(.caption)
                        }
                        .padding(.vertical, 4)
                    }
                }

                Section("Paired Macs") {
                    if model.macs.isEmpty {
                        Text("No Macs yet. Import the URI printed by `agent-enclave peer id`.")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(model.macs, id: \.deviceId) { mac in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(mac.displayName).font(.headline)
                                Text(mac.deviceId).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                    NavigationLink("Pair a Mac") { PairingView() }
                }
            }
            .navigationTitle("Agent Enclave")
            .sheet(isPresented: $model.showingPairingSheet) {
                NavigationStack {
                    PairingView()
                        .environmentObject(model)
                }
            }
            .overlay {
                if let pending = model.pending {
                    BlastRadiusCardView(approval: pending) { decision in
                        Task { await model.resolve(decision) }
                    }
                    .padding()
                    .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 24))
                    .padding()
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
            .animation(.spring(duration: 0.35), value: model.pending?.id)
        }
    }
}

// MARK: - Secure Enclave identity

/// The phone's long-term signing identity.
///
/// The private key never leaves the Secure Enclave; only its opaque
/// `dataRepresentation` is stored in the Keychain. The key is created with
/// `.biometryCurrentSet`, so enrolling a new face invalidates it — a coerced
/// face cannot sign with the old key, and the Mac detects the pin mismatch.
///
/// One Face ID authentication unlocks a short reuse window (like
/// `ssh agent --reuse` on the Mac), so connecting and then approving costs a
/// single prompt rather than two.
final class SecureEnclaveIdentity {

    enum IdentityError: Error, CustomStringConvertible {
        case keychain(OSStatus)
        case unavailable
        case notAuthenticated

        var description: String {
            switch self {
            case let .keychain(status): return "keychain error \(status)"
            case .unavailable: return "the Secure Enclave is unavailable on this device"
            case .notAuthenticated: return "Face ID did not authenticate"
            }
        }
    }

    static let service = "com.matthewbmerino.agent-enclave.companion"
    static let account = "identity.p256"
    static let reuseSeconds: Double = 120

    private(set) var publicKeyBase64: String = ""

    private var cachedContext: LAContext?
    private var cachedUntil: Date?

    private var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account,
        ]
    }

    /// Loads the stored key, minting one on first launch. Creating a key only
    /// applies the ACL; it does not prompt.
    func loadOrCreate() throws {
        if let data = readKeyData(),
           let key = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data) {
            publicKeyBase64 = key.publicKey.compressedRepresentation.base64EncodedString()
            return
        }
        guard SecureEnclave.isAvailable else { throw IdentityError.unavailable }

        var error: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &error
        ) else {
            throw IdentityError.keychain(errSecAuthFailed)
        }
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl)
        try storeKeyData(key.dataRepresentation)
        publicKeyBase64 = key.publicKey.compressedRepresentation.base64EncodedString()
    }

    /// Evaluates a fresh Face ID prompt without using any cached context.
    func authenticate(reason: String) async throws -> LAContext {
        let context = LAContext()
        context.localizedReason = reason
        let ok = try await context.evaluatePolicy(
            .deviceOwnerAuthenticationWithBiometrics,
            localizedReason: reason
        )
        guard ok else { throw IdentityError.notAuthenticated }
        return context
    }

    /// Signs with Face ID. Destructive approvals (`requireFreshBiometry: true`)
    /// always demand a fresh Face ID prompt; handshake/denial paths may reuse a
    /// briefly cached context.
    func sign(_ payload: Data, reason: String, requireFreshBiometry: Bool = true) async throws -> Data {
        let context: LAContext
        if requireFreshBiometry {
            context = try await authenticate(reason: reason)
        } else {
            context = try await authenticatedContext(reason: reason)
        }
        guard let data = readKeyData() else { throw IdentityError.notAuthenticated }
        let key = try SecureEnclave.P256.Signing.PrivateKey(
            dataRepresentation: data,
            authenticationContext: context
        )
        return try key.signature(for: payload).derRepresentation
    }

    private func authenticatedContext(reason: String) async throws -> LAContext {
        if let cachedContext, let cachedUntil, cachedUntil > Date() {
            return cachedContext
        }
        let context = try await authenticate(reason: reason)
        cachedContext = context
        cachedUntil = Date().addingTimeInterval(Self.reuseSeconds)
        return context
    }

    private func readKeyData() -> Data? {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return nil }
        return item as? Data
    }

    private func storeKeyData(_ data: Data) throws {
        SecItemDelete(baseQuery as CFDictionary)
        var query = baseQuery
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw IdentityError.keychain(status) }
    }
}

// MARK: - Framing

/// `uint32 big-endian length || payload`, mirroring `PeerFraming` on the Mac.
enum EnclaveFraming {

    static let maxFrameBytes = 65_536

    static func frame(_ payload: Data) -> Data {
        var frame = Data(capacity: payload.count + 4)
        var length = UInt32(payload.count).bigEndian
        withUnsafeBytes(of: &length) { frame.append(contentsOf: $0) }
        frame.append(payload)
        return frame
    }

    static func pop(from buffer: inout Data) throws -> Data? {
        guard buffer.count >= 4 else { return nil }
        var length: UInt32 = 0
        for offset in 0..<4 {
            let index = buffer.index(buffer.startIndex, offsetBy: offset)
            length = (length << 8) | UInt32(buffer[index])
        }
        let size = Int(length)
        guard size > 0, size <= maxFrameBytes else { throw PeerChannel.ChannelError.malformed }
        guard buffer.count >= 4 + size else { return nil }
        let start = buffer.index(buffer.startIndex, offsetBy: 4)
        let end = buffer.index(start, offsetBy: size)
        let payload = Data(buffer[start..<end])
        buffer.removeSubrange(buffer.startIndex..<end)
        return payload
    }
}

/// A `NWConnection` with bounded, timeout-enforced async send/receive framing.
final class PeerChannel {

    enum ChannelError: Error {
        case closed
        case malformed
        case timeout
    }

    static let maxBufferBytes = (EnclaveFraming.maxFrameBytes + 4) * 2
    static let maxQueuedFrames = 4

    private let connection: NWConnection
    private let queue = DispatchQueue(label: "com.matthewbmerino.agent-enclave.companion.channel")
    private let lock = NSLock()

    private var buffer = Data()
    private var frames: [Data] = []
    private var waiters: [CheckedContinuation<Data, Error>] = []
    private var failure: Error?
    private var isReady = false
    private var readyContinuation: CheckedContinuation<Void, Error>?

    init(connection: NWConnection) {
        self.connection = connection
    }

    func start() {
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.lock.lock()
                self.isReady = true
                let waiter = self.readyContinuation
                self.readyContinuation = nil
                self.lock.unlock()
                waiter?.resume()
                self.pump()
            case let .failed(error):
                self.fail(error)
            case .cancelled:
                self.fail(ChannelError.closed)
            default:
                break
            }
        }
        connection.start(queue: queue)
    }

    func waitForReady(timeoutSeconds: Double = 10) async throws {
        let timer = DispatchWorkItem { [weak self] in
            self?.fail(ChannelError.timeout)
        }
        queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: timer)
        defer { timer.cancel() }

        try await withCheckedThrowingContinuation { continuation in
            lock.lock()
            if isReady {
                lock.unlock()
                continuation.resume()
                return
            }
            if let failure {
                lock.unlock()
                continuation.resume(throwing: failure)
                return
            }
            readyContinuation = continuation
            lock.unlock()
        }
    }

    func send(_ payload: Data) async throws {
        let framed = EnclaveFraming.frame(payload)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            connection.send(content: framed, completion: .contentProcessed { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            })
        }
    }

    func receive(timeoutSeconds: Double = 30) async throws -> Data {
        let timer = DispatchWorkItem { [weak self] in
            self?.fail(ChannelError.timeout)
        }
        queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: timer)
        defer { timer.cancel() }

        return try await withCheckedThrowingContinuation { continuation in
            lock.lock()
            if !frames.isEmpty {
                let frame = frames.removeFirst()
                lock.unlock()
                continuation.resume(returning: frame)
                return
            }
            if let failure {
                lock.unlock()
                continuation.resume(throwing: failure)
                return
            }
            waiters.append(continuation)
            lock.unlock()
        }
    }

    func close() {
        connection.stateUpdateHandler = nil
        connection.cancel()
        fail(ChannelError.closed)
    }

    private func pump() {
        connection.receive(
            minimumIncompleteLength: 1,
            maximumLength: EnclaveFraming.maxFrameBytes + 4
        ) { [weak self] data, _, isComplete, error in
            guard let self else { return }

            var delivered: [(CheckedContinuation<Data, Error>, Data)] = []
            var protocolError: Error?

            self.lock.lock()
            if let data, !data.isEmpty {
                if self.buffer.count + data.count > Self.maxBufferBytes {
                    protocolError = ChannelError.malformed
                } else {
                    self.buffer.append(data)
                }
            }
            if protocolError == nil {
                do {
                    while let frame = try EnclaveFraming.pop(from: &self.buffer) {
                        if self.waiters.isEmpty {
                            if self.frames.count >= Self.maxQueuedFrames {
                                protocolError = ChannelError.malformed
                                break
                            }
                            self.frames.append(frame)
                        } else {
                            delivered.append((self.waiters.removeFirst(), frame))
                        }
                    }
                } catch {
                    protocolError = error
                }
            }
            self.lock.unlock()

            for (waiter, frame) in delivered {
                waiter.resume(returning: frame)
            }

            if let protocolError {
                self.connection.cancel()
                self.fail(protocolError)
            } else if let error {
                self.fail(error)
            } else if isComplete {
                self.fail(ChannelError.closed)
            } else {
                self.pump()
            }
        }
    }

    private func fail(_ error: Error) {
        lock.lock()
        if failure == nil { failure = error }
        let pending = waiters
        waiters.removeAll()
        let ready = readyContinuation
        readyContinuation = nil
        lock.unlock()
        for waiter in pending { waiter.resume(throwing: error) }
        ready?.resume(throwing: error)
    }
}

// MARK: - Responder

/// Answers approval requests from paired Macs over `_enclave._tcp`.
final class PeerResponder {

    static let serviceType = "_enclave._tcp"
    static let decisionTimeoutSeconds: Double = 60
    static let maxConcurrentConnections = 16

    /// A challenge waiting on the operator.
    struct Pending: Identifiable {
        let id = UUID()
        var challenge: ApprovalChallenge
        var peer: PairedDevice
        var reply: (VerdictDecision) -> Void
    }

    /// Guarantees exactly one resume of the awaiting decision, whichever of the
    /// operator or the timeout fires first.
    final class DecisionGate {

        private let lock = NSLock()
        private var continuation: CheckedContinuation<VerdictDecision, Never>?

        init(_ continuation: CheckedContinuation<VerdictDecision, Never>) {
            self.continuation = continuation
        }

        func resolve(_ decision: VerdictDecision) {
            lock.lock()
            let waiter = continuation
            continuation = nil
            lock.unlock()
            waiter?.resume(returning: decision)
        }
    }

    private let identity: SecureEnclaveIdentity
    private let deviceStore: PairedDeviceStore
    private let localDeviceId: String
    private let consumed = ConsumedChallengeTracker()
    private let lock = NSLock()
    private var activeConnections = 0
    private var listener: NWListener?

    init(identity: SecureEnclaveIdentity, deviceStore: PairedDeviceStore, localDeviceId: String) {
        self.identity = identity
        self.deviceStore = deviceStore
        self.localDeviceId = localDeviceId
    }

    /// Called on the main actor when a challenge arrives.
    var onPending: (@MainActor (Pending) -> Void)?
    var onStatus: (@MainActor (String) -> Void)?

    func start(port: UInt16 = 0) throws {
        let parameters = NWParameters.tcp
        parameters.allowLocalEndpointReuse = true
        let listener = try NWListener(using: parameters, on: NWEndpoint.Port(rawValue: port) ?? .any)
        listener.service = NWListener.Service(name: "AgentEnclave iPhone", type: Self.serviceType)
        listener.newConnectionHandler = { [weak self] connection in
            self?.accept(connection)
        }
        listener.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                let port = listener.port?.rawValue ?? 0
                Task { @MainActor in self?.onStatus?("listening on \(port)") }
            case let .failed(error):
                Task { @MainActor in self?.onStatus?("listener failed: \(error.localizedDescription)") }
            default:
                break
            }
        }
        listener.start(queue: DispatchQueue(label: "com.matthewbmerino.agent-enclave.companion.listener"))
        self.listener = listener
    }

    func stop() {
        listener?.stateUpdateHandler = nil
        listener?.newConnectionHandler = nil
        listener?.cancel()
        listener = nil
    }

    private func accept(_ connection: NWConnection) {
        lock.lock()
        let overCapacity = activeConnections >= Self.maxConcurrentConnections
        if !overCapacity { activeConnections += 1 }
        lock.unlock()

        guard !overCapacity else {
            connection.cancel()
            return
        }

        let channel = PeerChannel(connection: connection)
        channel.start()
        Task { [weak self] in
            guard let self else {
                channel.close()
                return
            }
            defer {
                channel.close()
                self.lock.lock()
                self.activeConnections = max(0, self.activeConnections - 1)
                self.lock.unlock()
            }
            do {
                try await self.serve(channel: channel)
            } catch {
                await MainActor.run { self.onStatus?("connection closed: \(error)") }
            }
        }
    }

    private func serve(channel: PeerChannel) async throws {
        try await channel.waitForReady(timeoutSeconds: 10)

        // 1. Initiator hello, pinned against the stored Mac key.
        let helloFrame = try await channel.receive(timeoutSeconds: 10)
        let initiatorHello = try JSONDecoder().decode(PeerHello.self, from: helloFrame)
        guard let peer = deviceStore.device(id: initiatorHello.deviceId),
              PeerCrypto.verifyHello(
                  initiatorHello,
                  expectedPeerNonce: nil,
                  publicKeyBase64: peer.publicKeyBase64
              ) else {
            throw PeerChannel.ChannelError.malformed
        }
        guard let initiatorEphemeralData = Data(base64Encoded: initiatorHello.ephemeralPublicKeyBase64),
              let initiatorEphemeral = try? P256.KeyAgreement.PublicKey(
                  compressedRepresentation: initiatorEphemeralData
              ) else {
            throw PeerChannel.ChannelError.malformed
        }

        // 2. Responder hello, echoing the initiator nonce and signed with the
        //    phone's identity key (handshake may reuse a briefly cached context;
        //    actual command approvals always demand fresh Face ID below).
        let responderKey = P256.KeyAgreement.PrivateKey()
        let responderEphemeral = responderKey.publicKey.compressedRepresentation
        let responderNonce = PeerCrypto.randomNonce()
        var hello = PeerHello(
            deviceId: localDeviceId,
            ephemeralPublicKeyBase64: responderEphemeral.base64EncodedString(),
            nonce: responderNonce,
            peerNonce: initiatorHello.nonce
        )
        let helloSignature = try await identity.sign(
            hello.signingPayload,
            reason: "Connect to \(peer.displayName)",
            requireFreshBiometry: false
        )
        hello.identitySig = helloSignature.base64EncodedString()
        try await channel.send(JSONEncoder().encode(hello))

        // 3. Session cipher.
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

        // 4. Decrypt, authorize, reply.
        let challengeFrame = try await channel.receive(timeoutSeconds: 30)
        let challenge = try JSONDecoder().decode(ApprovalChallenge.self, from: cipher.decrypt(challengeFrame))

        guard PeerCrypto.verifyChallenge(challenge, publicKeyBase64: peer.publicKeyBase64),
              consumed.consumeIfUnused(challengeId: challenge.challengeId, expiresAt: challenge.expiresAt),
              RemoteEligibility.isRemoteEligible(
                  effectClass: challenge.effectClass,
                  hasSnapshot: challenge.hasSnapshot == true
              ) else {
            try await send(.deny, challenge: challenge, cipher: cipher, channel: channel)
            return
        }

        let decision = await withCheckedContinuation { (continuation: CheckedContinuation<VerdictDecision, Never>) in
            let gate = DecisionGate(continuation)
            let pending = Pending(challenge: challenge, peer: peer) { decision in
                gate.resolve(decision)
            }
            Task { @MainActor in self.onPending?(pending) }
            Task {
                try? await Task.sleep(nanoseconds: UInt64(Self.decisionTimeoutSeconds * 1_000_000_000))
                gate.resolve(.deny)
            }
        }
        try await send(decision, challenge: challenge, cipher: cipher, channel: channel)
    }

    private func send(
        _ decision: VerdictDecision,
        challenge: ApprovalChallenge,
        cipher: PeerSessionCipher,
        channel: PeerChannel
    ) async throws {
        var verdict = ApprovalVerdict(
            challengeId: challenge.challengeId,
            nonce: challenge.nonce,
            cmdSha256: challenge.cmdSha256,
            decision: decision,
            deviceId: localDeviceId
        )
        let signature = try await identity.sign(
            verdict.signingPayload,
            reason: decision == .allow ? "Approve \(challenge.effectClass)" : "Deny \(challenge.effectClass)",
            requireFreshBiometry: decision == .allow
        )
        verdict.iosSig = signature.base64EncodedString()
        try await channel.send(cipher.encrypt(JSONEncoder().encode(verdict)))
    }
}

// MARK: - Model

@MainActor
final class CompanionModel: ObservableObject {

    @Published private(set) var deviceId: String = ""
    @Published private(set) var macs: [PairedDevice] = []
    @Published private(set) var pending: PeerResponder.Pending?
    @Published private(set) var status: String = "starting"
    @Published private(set) var identityDescription: String = "locked"
    @Published private(set) var pairingURI: String = ""
    @Published var incomingPairURI: String?
    @Published var showingPairingSheet: Bool = false

    let identity = SecureEnclaveIdentity()

    private var responder: PeerResponder?
    private var deviceStore: PairedDeviceStore?
    #if canImport(ActivityKit)
    private var activeLiveActivity: Activity<EnclaveActivityAttributes>?
    #endif

    var documents: URL {
        URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
            .appendingPathComponent("Documents", isDirectory: true)
    }

    func start() async {
        do {
            try identity.loadOrCreate()
            identityDescription = "Face ID · \(identity.publicKeyBase64.prefix(12))…"
        } catch {
            identityDescription = "unavailable"
            status = "identity error: \(error)"
            return
        }

        let store = PairedDeviceStore(stateDir: documents)
        deviceStore = store
        deviceId = (try? LocalIdentityFile.deviceId(in: documents)) ?? ""
        macs = store.list()

        if !deviceId.isEmpty, !identity.publicKeyBase64.isEmpty {
            #if canImport(UIKit)
            let displayName = UIDevice.current.name
            #else
            let displayName = "iPhone"
            #endif
            pairingURI = PairingQRPayload(
                deviceId: deviceId,
                displayName: displayName,
                publicKeyBase64: identity.publicKeyBase64,
                serviceName: PeerResponder.serviceType
            ).toURI()
        }

        let responder = PeerResponder(identity: identity, deviceStore: store, localDeviceId: deviceId)
        responder.onStatus = { [weak self] text in
            self?.status = text
        }
        responder.onPending = { [weak self] pending in
            guard let self else {
                pending.reply(.deny)
                return
            }
            if self.pending != nil {
                // Fail closed on overlapping concurrent challenges instead of
                // dropping the active prompt on the floor.
                pending.reply(.deny)
                return
            }
            self.pending = pending
            self.startLiveActivity(for: pending)
        }
        do {
            try responder.start()
            self.responder = responder
        } catch {
            status = "listener error: \(error)"
        }
    }

    /// Handles `enclave://pair?payload=...` and `enclave://approve?challenge=...` deep links.
    func handleOpenURL(_ url: URL) {
        guard url.scheme?.lowercased() == "enclave" else { return }
        switch url.host?.lowercased() {
        case "pair":
            let uri = url.absoluteString
            if PairingQRPayload.fromURI(uri) != nil {
                incomingPairURI = uri
                showingPairingSheet = true
            }
        case "approve":
            showingPairingSheet = false
        default:
            break
        }
    }

    /// Called from the card after Face ID (or a Deny tap).
    func resolve(_ decision: VerdictDecision) async {
        guard let pending else { return }
        self.pending = nil
        await endLiveActivity()
        pending.reply(decision)
    }

    /// Pairs a Mac only after a fresh Face ID prompt.
    func pair(uri: String) async -> String {
        guard let payload = PairingQRPayload.fromURI(uri) else {
            return "That is not an enclave pairing URI."
        }
        guard let store = deviceStore else { return "Storage is not ready yet." }
        do {
            _ = try await identity.authenticate(reason: "Trust \(payload.displayName) to request approvals")
        } catch {
            return "Not paired — Face ID failed (\(error))."
        }
        let device = PairedDevice(
            deviceId: payload.deviceId,
            displayName: payload.displayName,
            publicKeyBase64: payload.publicKeyBase64,
            pairedAt: Date().timeIntervalSince1970
        )
        do {
            try store.upsert(device)
            macs = store.list()
            return "Paired \(payload.displayName)."
        } catch {
            return "Could not save the pairing: \(error)"
        }
    }

    private func startLiveActivity(for pending: PeerResponder.Pending) {
        #if canImport(ActivityKit)
        guard ActivityAuthorizationInfo().areActivitiesEnabled else { return }
        let attributes = EnclaveActivityAttributes(
            challengeId: pending.challenge.challengeId,
            peerDeviceId: pending.peer.deviceId
        )
        let state = EnclaveActivityAttributes.ContentState(
            agent: pending.challenge.agent.isEmpty ? pending.peer.displayName : pending.challenge.agent,
            effectClass: pending.challenge.effectClass,
            dangerVerb: pending.challenge.dangerVerb,
            command: pending.challenge.command,
            macName: pending.peer.displayName,
            expiresAt: Date(timeIntervalSince1970: pending.challenge.expiresAt)
        )
        let content = ActivityContent(state: state, staleDate: state.expiresAt)
        activeLiveActivity = try? Activity<EnclaveActivityAttributes>.request(
            attributes: attributes,
            content: content,
            pushType: nil
        )
        #endif
    }

    private func endLiveActivity() async {
        #if canImport(ActivityKit)
        guard let activity = activeLiveActivity else { return }
        activeLiveActivity = nil
        await activity.end(nil, dismissalPolicy: .immediate)
        #endif
    }
}

/// Tiny device-id file helper for the iOS side (`LocalDeviceIdentity` is macOS
/// only because it links against `SecureEnclaveKey`).
enum LocalIdentityFile {

    static func deviceId(in directory: URL) throws -> String {
        let url = directory.appendingPathComponent("device-id", isDirectory: false)
        if let data = try? Data(contentsOf: url),
           let text = String(data: data, encoding: .utf8) {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return trimmed }
        }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let fresh = "ios-" + UUID().uuidString.lowercased()
        try Data((fresh + "\n").utf8).write(to: url, options: .atomic)
        return fresh
    }
}
