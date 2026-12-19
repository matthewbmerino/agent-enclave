import Foundation
import CoreGraphics
import Darwin

/// Why a challenge was refused instead of shown.
public enum DenialReason: String, Codable, Equatable {
    case userDeclined = "user_declined"
    case userAbsent = "user_absent"
    case sessionLocked = "session_locked"
    case displayAsleep = "display_asleep"
    case nonGuiSession = "non_gui_session"
    case biometryFailed = "biometry_failed"
    case laTimeout = "la_timeout"
    case enclaveUnavailable = "enclave_unavailable"
    case tamperSuspected = "tamper_suspected"
    case internalError = "internal_error"

    /// One-line explanation written into the hook's stderr and audit log.
    public var explanation: String {
        switch self {
        case .userDeclined: return "the user declined the request"
        case .userAbsent: return "the user is away from this Mac"
        case .sessionLocked: return "the screen is locked"
        case .displayAsleep: return "the display is asleep"
        case .nonGuiSession: return "no interactive GUI session is available"
        case .biometryFailed: return "Touch ID did not recognise the user"
        case .laTimeout: return "the authentication request timed out"
        case .enclaveUnavailable: return "the Secure Enclave is unavailable"
        case .tamperSuspected: return "a signature did not verify"
        case .internalError: return "an internal error occurred"
        }
    }
}

/// A point-in-time view of whether the user is actually sitting at this Mac.
public struct SessionSnapshot: Equatable {
    public var isScreenLocked: Bool
    public var isDisplayAsleep: Bool
    public var isOnConsole: Bool
    public var isSSH: Bool
    public var idleSeconds: Double

    public init(
        isScreenLocked: Bool = false,
        isDisplayAsleep: Bool = false,
        isOnConsole: Bool = true,
        isSSH: Bool = false,
        idleSeconds: Double = 0
    ) {
        self.isScreenLocked = isScreenLocked
        self.isDisplayAsleep = isDisplayAsleep
        self.isOnConsole = isOnConsole
        self.isSSH = isSSH
        self.idleSeconds = idleSeconds
    }

    /// First blocking condition in fail-closed order, or nil when the user is
    /// present at an unlocked, awake, console session.
    public func blockReason(awayIdleSeconds: Int = 600) -> DenialReason? {
        if isSSH { return .nonGuiSession }
        if isScreenLocked { return .sessionLocked }
        if isDisplayAsleep { return .displayAsleep }
        if !isOnConsole { return .nonGuiSession }
        if awayIdleSeconds > 0 && idleSeconds >= Double(awayIdleSeconds) { return .userAbsent }
        return nil
    }

    public var isPresent: Bool { blockReason() == nil }
}

/// Anything that can answer "is the user here right now?".
public protocol SessionProbe {
    func snapshot() -> SessionSnapshot
}

/// Reads the real session state from CoreGraphics and the environment.
public struct LiveSessionProbe: SessionProbe {
    public init() {}

    public func snapshot() -> SessionSnapshot {
        let environment = ProcessInfo.processInfo.environment
        let ssh = environment["SSH_TTY"] != nil
            || environment["SSH_CLIENT"] != nil
            || environment["SSH_CONNECTION"] != nil
        let hasConsoleIdentifier = environment["SECURITYSESSIONID"] != nil

        var onConsole = true
        var locked = false
        if let session = CGSessionCopyCurrentDictionary() as? [String: Any] {
            if let value = session["kCGSSessionOnConsoleKey"] as? Bool {
                onConsole = value
            } else if let value = session["kCGSSessionOnConsoleKey"] as? NSNumber {
                onConsole = value.boolValue
            }
            if let value = session["CGSSessionScreenIsLocked"] as? Bool {
                locked = value
            } else if let value = session["CGSSessionScreenIsLocked"] as? NSNumber {
                locked = value.boolValue
            }
        } else if !hasConsoleIdentifier {
            // No session dictionary and no security session: not a GUI login.
            onConsole = false
        }

        let displayAsleep = CGDisplayIsAsleep(CGMainDisplayID()) != 0
        return SessionSnapshot(
            isScreenLocked: locked,
            isDisplayAsleep: displayAsleep,
            isOnConsole: onConsole,
            isSSH: ssh,
            idleSeconds: Self.idleSeconds()
        )
    }

    /// Seconds since the last HID event in any session. Returns 0 when the
    /// system will not answer, which is the permissive direction: the other
    /// signals (lock, sleep, SSH) already gate the risky cases.
    public static func idleSeconds() -> Double {
        guard let anyEvent = CGEventType(rawValue: ~0) else { return 0 }
        let seconds = CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: anyEvent)
        if !seconds.isFinite || seconds < 0 { return 0 }
        return seconds
    }
}
