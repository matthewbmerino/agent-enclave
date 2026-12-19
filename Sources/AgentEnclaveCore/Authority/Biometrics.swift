import Foundation
import LocalAuthentication
import Darwin

/// Result of an approval attempt.
public struct BiometricOutcome: Equatable {
    public var approved: Bool
    public var reason: DenialReason?
    public var hardwareBacked: Bool
    /// Pre-authenticated `LAContext` when live biometrics succeeded, so Secure
    /// Enclave `.userPresence` signing reuses the same prompt without asking twice.
    public var context: LAContext?

    public init(
        approved: Bool,
        reason: DenialReason? = nil,
        hardwareBacked: Bool = false,
        context: LAContext? = nil
    ) {
        self.approved = approved
        self.reason = reason
        self.hardwareBacked = hardwareBacked
        self.context = context
    }

    public static func == (lhs: BiometricOutcome, rhs: BiometricOutcome) -> Bool {
        lhs.approved == rhs.approved
            && lhs.reason == rhs.reason
            && lhs.hardwareBacked == rhs.hardwareBacked
    }

    public static func allowed(hardwareBacked: Bool, context: LAContext? = nil) -> BiometricOutcome {
        BiometricOutcome(approved: true, reason: nil, hardwareBacked: hardwareBacked, context: context)
    }

    public static func denied(_ reason: DenialReason) -> BiometricOutcome {
        BiometricOutcome(approved: false, reason: reason, hardwareBacked: false, context: nil)
    }
}

/// Anything that can ask the user for approval. Tests inject a stub so the
/// suite never raises a system sheet.
public protocol BiometricAuthority {
    func authorize(agentDisplayName: String, dangerVerb: String, command: String) -> BiometricOutcome
}

/// Pure formatting helpers, kept free of LocalAuthentication so they are cheap
/// to unit-test.
public enum Biometrics {

    public static let headlineLimit = 60
    public static let commandLimit = 80

    /// Five minutes. Long enough to sign a handful of commits or several
    /// sudo commands in a row, short enough that walking away re-arms the gate.
    public static let maxReuseDurationSeconds: TimeInterval = 300

    /// Clamps a caller-supplied biometric reuse window into `0...300`.
    public static func clampReuseDuration(_ seconds: Double) -> TimeInterval {
        min(max(seconds, 0), maxReuseDurationSeconds)
    }

    /// Two lines: what is about to happen, then the resource with its dangerous
    /// tail preserved. Apple Watch only shows the first line, so it stays short
    /// and self-contained.
    public static func formatReason(subject: String, verb: String, resource: String) -> String {
        let headline = truncateTrailing("\(subject) wants to \(verb)", limit: headlineLimit)
        let flattened = flatten(resource)
        let body = truncateMiddle(flattened, limit: commandLimit)
        return headline + "\n" + body
    }

    /// Adapter-shaped convenience kept for every existing hook caller.
    public static func formatReason(agentDisplayName: String, dangerVerb: String, command: String) -> String {
        formatReason(subject: agentDisplayName, verb: dangerVerb, resource: command)
    }

    /// Collapses newlines and tabs so a multi-line payload stays one line.
    public static func flatten(_ text: String) -> String {
        var output = ""
        output.reserveCapacity(text.count)
        var lastWasSpace = false
        for character in text {
            let isSpace = character == "\n" || character == "\r" || character == "\t"
            if isSpace {
                if !lastWasSpace { output.append(" ") }
                lastWasSpace = true
            } else {
                output.append(character)
                lastWasSpace = false
            }
        }
        return output.trimmingCharacters(in: .whitespaces)
    }

    /// Keeps the head, drops the middle, keeps the tail.
    public static func truncateMiddle(_ text: String, limit: Int) -> String {
        guard limit > 1 else { return String(text.prefix(max(limit, 0))) }
        guard text.count > limit else { return text }
        let budget = limit - 1
        let tailCount = max(1, Int((Double(budget) * 0.6).rounded()))
        let headCount = max(0, budget - tailCount)
        return String(text.prefix(headCount)) + "\u{2026}" + String(text.suffix(tailCount))
    }

    /// Keeps the head and appends a single ellipsis.
    public static func truncateTrailing(_ text: String, limit: Int) -> String {
        guard limit > 1 else { return String(text.prefix(max(limit, 0))) }
        guard text.count > limit else { return text }
        return String(text.prefix(limit - 1)) + "\u{2026}"
    }
}

/// Asks macOS for Touch ID (or the login password) after proving the user is
/// actually sitting in front of an unlocked, awake console.
public struct LiveBiometricAuthority: BiometricAuthority {

    public let stateDir: URL
    public let probe: SessionProbe
    public let awayIdleSeconds: Int
    public let timeoutSeconds: Double
    public let notifyViaAgentLume: Bool
    /// How long a successful Touch ID can be reused before macOS prompts again.
    /// `0` means "ask every time" (the historical behaviour).
    public let reuseDurationSeconds: TimeInterval

    public init(
        stateDir: URL,
        probe: SessionProbe = LiveSessionProbe(),
        awayIdleSeconds: Int = 600,
        timeoutSeconds: Double = 150,
        notifyViaAgentLume: Bool = true,
        reuseDurationSeconds: TimeInterval = 0
    ) {
        self.stateDir = stateDir
        self.probe = probe
        self.awayIdleSeconds = awayIdleSeconds
        self.timeoutSeconds = timeoutSeconds
        self.notifyViaAgentLume = notifyViaAgentLume
        self.reuseDurationSeconds = reuseDurationSeconds
    }

    public func authorize(agentDisplayName: String, dangerVerb: String, command: String) -> BiometricOutcome {
        // Presence first: if nobody is here, never raise a sheet that nobody
        // will answer.
        let snapshot = probe.snapshot()
        if let reason = snapshot.blockReason(awayIdleSeconds: awayIdleSeconds) {
            return .denied(reason)
        }

        let lock = PromptLock(stateDir: stateDir)
        guard lock.acquire(timeoutSeconds: 5) else {
            return .denied(.internalError)
        }
        defer { lock.release() }

        let reason = Biometrics.formatReason(
            agentDisplayName: agentDisplayName,
            dangerVerb: dangerVerb,
            command: command
        )

        var glowPid: pid_t?
        if notifyViaAgentLume {
            glowPid = AgentLumeNotifier.startApprovalGlow()
        }

        let outcome = evaluate(reason: reason)
        if let glowPid {
            AgentLumeNotifier.stopApprovalGlow(glowPid, approved: outcome.approved)
        }
        return outcome
    }

    // MARK: - LocalAuthentication

    private func evaluate(reason: String) -> BiometricOutcome {
        let context = LAContext()
        context.localizedCancelTitle = "Deny"
        context.localizedFallbackTitle = "Use Password"
        if reuseDurationSeconds > 0 {
            context.touchIDAuthenticationAllowableReuseDuration = Biometrics.clampReuseDuration(reuseDurationSeconds)
        }

        var policyError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &policyError) else {
            return .denied(Self.map(error: policyError))
        }

        let semaphore = DispatchSemaphore(value: 0)
        let state = ApprovalState()

        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
            state.record(success: success, error: error)
            semaphore.signal()
        }

        // A cancelled hook must not leave an orphan sheet behind.
        let queue = DispatchQueue(label: "com.matthewbmerino.agent-enclave.signals")
        var sources: [DispatchSourceSignal] = []
        var previousHandlers: [Int32: sig_t] = [:]
        for number in [SIGINT, SIGTERM] {
            previousHandlers[number] = signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: queue)
            source.setEventHandler { [context] in
                state.markCancelled()
                context.invalidate()
                semaphore.signal()
            }
            source.resume()
            sources.append(source)
        }
        defer {
            for source in sources { source.cancel() }
            for (number, handler) in previousHandlers {
                signal(number, handler)
            }
        }

        let deadline = DispatchTime.now() + timeoutSeconds
        if semaphore.wait(timeout: deadline) == .timedOut {
            context.invalidate()
            return .denied(.laTimeout)
        }
        if state.cancelled {
            return .denied(.userDeclined)
        }
        if state.success {
            return .allowed(hardwareBacked: SecureEnclaveKey.isHardwareAvailable(), context: context)
        }
        return .denied(Self.map(error: state.error as NSError?))
    }

    static func map(error: NSError?) -> DenialReason {
        guard let error else { return .internalError }
        guard error.domain == LAError.errorDomain,
              let code = LAError.Code(rawValue: error.code) else {
            return .internalError
        }
        switch code {
        case .userCancel, .systemCancel, .appCancel, .userFallback:
            return .userDeclined
        case .authenticationFailed:
            return .biometryFailed
        case .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout, .passcodeNotSet:
            return .biometryFailed
        case .notInteractive:
            return .nonGuiSession
        case .touchIDLockout:
            return .biometryFailed
        default:
            return .internalError
        }
    }

    private final class ApprovalState {
        private let lock = NSLock()
        private var _success = false
        private var _cancelled = false
        private var _error: Error?

        func record(success: Bool, error: Error?) {
            lock.lock()
            if success {
                _success = true
            } else if let error {
                _error = error
                if let laError = error as? LAError, laError.code == .appCancel || laError.code == .systemCancel {
                    _cancelled = true
                }
            } else {
                _cancelled = true
            }
            lock.unlock()
        }

        func markCancelled() {
            lock.lock()
            _cancelled = true
            lock.unlock()
        }

        var success: Bool {
            lock.lock(); defer { lock.unlock() }
            return _success
        }

        var cancelled: Bool {
            lock.lock(); defer { lock.unlock() }
            return _cancelled
        }

        var error: Error? {
            lock.lock(); defer { lock.unlock() }
            return _error
        }
    }
}

/// Optional hand-off to the sibling agent-lume binary so the screen edge glows
/// while the prompt is up. Entirely best-effort: a missing binary is normal.
public enum AgentLumeNotifier {

    public static func locate(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> String? {
        if environment["AGENT_ENCLAVE_NO_LUME"] == "1" { return nil }
        let home = environment["HOME"] ?? NSHomeDirectory()
        let candidates = [
            "\(home)/.local/bin/agent-lume",
            "/opt/homebrew/bin/agent-lume",
            "/usr/local/bin/agent-lume",
        ]
        for candidate in candidates where FileManager.default.isExecutableFile(atPath: candidate) {
            return candidate
        }
        if let path = environment["PATH"] {
            for directory in path.split(separator: ":") {
                let candidate = "\(directory)/agent-lume"
                if FileManager.default.isExecutableFile(atPath: candidate) { return candidate }
            }
        }
        return nil
    }

    /// Builds the `agent-lume` invocation for holding a breathing approval aura
    /// until Touch ID completes. Defaults to the crimson `error` preset for
    /// destructive commands; callers may pass `"approval"` for amber prompts.
    public static func approvalGlowArguments(binary: String, preset: String = "error") -> [String] {
        let resolved = preset.trimmingCharacters(in: .whitespacesAndNewlines)
        let agent = resolved.isEmpty ? "error" : resolved
        return [binary, "notify", "--agent", agent, "--hold", "--no-revisit", "--mode", "lively"]
    }

    /// Signal delivered to the held `agent-lume` process once Touch ID resolves:
    /// `SIGUSR1` morphs the aura to emerald greenlight; `SIGTERM` dissolves it.
    public static func signalForDecision(approved: Bool) -> Int32 {
        approved ? SIGUSR1 : SIGTERM
    }

    /// Starts a gently breathing screen-edge glow that stays up for the
    /// full duration of the Touch ID / Apple Watch prompt. Returns the child PID
    /// so `stopApprovalGlow` can morph it to emerald green on approval (SIGUSR1)
    /// or cleanly dissolve on denial (SIGTERM).
    ///
    /// `environment` is injectable so tests can point both discovery and the
    /// child at a hermetic `$HOME` instead of the operator's real one.
    public static func startApprovalGlow(
        preset: String = "error",
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> pid_t? {
        guard let binary = locate(environment: environment) else { return nil }
        return spawnDetached(
            binary: binary,
            arguments: approvalGlowArguments(binary: binary, preset: preset),
            environment: environment
        )
    }

    public static func stopApprovalGlow(_ pid: pid_t, approved: Bool) {
        guard pid > 0 else { return }
        _ = kill(pid, signalForDecision(approved: approved))
        // Reap asynchronously if it already exited; never block the hook exit
        // waiting for the fade-out animation.
        var status: Int32 = 0
        _ = waitpid(pid, &status, WNOHANG)
    }

    /// Fire-and-forget child in its own session, returning its PID so the caller
    /// can signal it to fade out when the biometric sheet closes.
    @discardableResult
    static func spawnDetached(
        binary: String,
        arguments: [String],
        environment: [String: String]? = nil
    ) -> pid_t? {
        var attributes: posix_spawnattr_t?
        guard posix_spawnattr_init(&attributes) == 0 else { return nil }
        defer { posix_spawnattr_destroy(&attributes) }

        let flags = Int16(POSIX_SPAWN_SETSID)
        guard posix_spawnattr_setflags(&attributes, flags) == 0 else { return nil }

        var fileActions: posix_spawn_file_actions_t?
        guard posix_spawn_file_actions_init(&fileActions) == 0 else { return nil }
        defer { posix_spawn_file_actions_destroy(&fileActions) }
        // Never spawn with inherited descriptors: the glow must not hold a
        // hook's stdin/stdout pipes open, and a failure here is fatal to the
        // spawn rather than a silent leak.
        guard posix_spawn_file_actions_addopen(&fileActions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0,
              posix_spawn_file_actions_addopen(&fileActions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0) == 0,
              posix_spawn_file_actions_addopen(&fileActions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0 else {
            return nil
        }

        var argv: [UnsafeMutablePointer<CChar>?] = arguments.map { strdup($0) }
        argv.append(nil)
        defer {
            for pointer in argv {
                if let pointer { free(pointer) }
            }
        }

        var pid: pid_t = 0
        let status: Int32
        if let environment {
            var envp: [UnsafeMutablePointer<CChar>?] = environment.keys.sorted().compactMap { key in
                guard let value = environment[key] else { return nil }
                return strdup("\(key)=\(value)")
            }
            envp.append(nil)
            defer {
                for pointer in envp {
                    if let pointer { free(pointer) }
                }
            }
            status = argv.withUnsafeMutableBufferPointer { buffer in
                envp.withUnsafeMutableBufferPointer { environmentBuffer in
                    posix_spawn(
                        &pid,
                        binary,
                        &fileActions,
                        &attributes,
                        buffer.baseAddress,
                        environmentBuffer.baseAddress
                    )
                }
            }
        } else {
            status = argv.withUnsafeMutableBufferPointer { buffer in
                posix_spawn(&pid, binary, &fileActions, &attributes, buffer.baseAddress, environ)
            }
        }
        return status == 0 ? pid : nil
    }
}
