import Foundation

// MARK: - Risk presentation

/// How loudly the companion app should say something.
public enum RiskSeverity: String, Equatable, Codable, CaseIterable {
    /// Irreversible loss of data, infrastructure or protection.
    case critical
    /// Reversible but expensive: history, permissions, remote code.
    case high
    /// Narrow, scoped damage such as one overwritten file.
    case elevated
}

/// Everything the HUD and the ledger need in order to describe one challenged
/// command in plain English.
///
/// Pure value type with no AppKit/SwiftUI imports, so the presentation rules are
/// unit-testable on their own.
public struct RiskPresentation: Equatable {

    /// Short, uppercase pill text, e.g. `OUTSIDE WORKSPACE`.
    public var badgeTitle: String
    public var severity: RiskSeverity
    /// One sentence naming the verb and the concrete blast radius.
    public var summaryLine: String
    /// Range of `matchedCommand` inside `command`, for crimson underlining.
    public var highlightRange: Range<String.Index>?

    public init(
        badgeTitle: String,
        severity: RiskSeverity,
        summaryLine: String,
        highlightRange: Range<String.Index>? = nil
    ) {
        self.badgeTitle = badgeTitle
        self.severity = severity
        self.summaryLine = summaryLine
        self.highlightRange = highlightRange
    }

    /// Badge text used when the effect class is not one this build knows.
    public static let unknownBadgeTitle = "RISKY COMMAND"

    public static func build(for request: ApprovalRequest) -> RiskPresentation {
        let style = style(forEffectClass: request.effectClass)
        return RiskPresentation(
            badgeTitle: style.badgeTitle,
            severity: style.severity,
            summaryLine: summaryLine(for: request),
            highlightRange: highlightRange(for: request)
        )
    }

    /// Badge + severity for one effect class. Unknown classes get a generic
    /// badge rather than an empty pill, so a newer CLI can never render a blank
    /// HUD.
    public static func style(forEffectClass effectClass: String) -> (badgeTitle: String, severity: RiskSeverity) {
        switch effectClass {
        case "DELETE_RECURSIVE":
            return ("OUTSIDE WORKSPACE", .critical)
        case "HISTORY_DESTRUCT":
            return ("FORCE PUSH", .high)
        case "DB_DESTRUCT":
            return ("DB DESTROY", .critical)
        case "INFRA_DESTRUCT":
            return ("INFRA DESTROY", .critical)
        case "DISK_DESTRUCT":
            return ("DISK ERASE", .critical)
        case "PERM_MUTATE":
            return ("PERMISSIONS", .high)
        case "PRIV_ESC":
            return ("PRIVILEGE ESCALATION", .critical)
        case "RCE_PIPE":
            return ("REMOTE CODE PIPE", .high)
        case "TRUNCATE":
            return ("PROTECTED FILE", .elevated)
        case "SELF_TARGET":
            return ("SELF TAMPER", .critical)
        case "CREDENTIAL_READ":
            return ("CREDENTIAL READ", .elevated)
        default:
            return (unknownBadgeTitle, .high)
        }
    }

    /// "This will delete files outside this project — deletes ~/Downloads."
    ///
    /// A missing verb or detail degrades to a sentence that still says what is
    /// about to happen, never to an empty string.
    public static func summaryLine(for request: ApprovalRequest) -> String {
        let verb = request.dangerVerb.trimmingCharacters(in: .whitespacesAndNewlines)
        let sentence = "This will " + (verb.isEmpty ? "run a destructive command" : verb)
        let detail = request.detail.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !detail.isEmpty else { return terminated(sentence) }
        return terminated(sentence + " — " + detail)
    }

    /// First occurrence of `matchedCommand` inside `command`.
    ///
    /// Returns `nil` when either side is empty or the token does not appear, so
    /// the HUD simply draws the command without an underline.
    public static func highlightRange(for request: ApprovalRequest) -> Range<String.Index>? {
        let needle = request.matchedCommand.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !needle.isEmpty, !request.command.isEmpty else { return nil }
        return request.command.range(of: needle)
    }

    private static func terminated(_ text: String) -> String {
        guard let last = text.last else { return text }
        if ".,;:!?".contains(last) { return text }
        return text + "."
    }
}

// MARK: - Menu bar shield

/// What the menu-bar icon and tooltip should show right now.
public enum MenuBarShieldState: Equatable {
    case armed
    case paused(remainingSeconds: Int)
    case awayAlert(unreadCount: Int)

    /// Priority is `awayAlert` → `paused` → `armed`: a command blocked because
    /// nobody was at the Mac is a security event and outranks a pause the user
    /// chose deliberately.
    public static func compute(
        isPaused: Bool,
        pausedRemaining: Double,
        unreadAwayBlocks: Int
    ) -> MenuBarShieldState {
        if unreadAwayBlocks > 0 {
            return .awayAlert(unreadCount: unreadAwayBlocks)
        }
        if isPaused {
            let rounded = pausedRemaining.isFinite ? Int(pausedRemaining.rounded()) : 0
            return .paused(remainingSeconds: max(0, rounded))
        }
        return .armed
    }

    /// Compact `mm:ss` used by the paused tooltip and the popover header.
    public static func countdown(_ seconds: Int) -> String {
        let clamped = max(0, seconds)
        return String(format: "%d:%02d", clamped / 60, clamped % 60)
    }
}

// MARK: - Ledger filtering

/// Segmented control in the popover's activity section.
public enum LedgerFilter: String, CaseIterable, Equatable {
    case all
    case blocked
    case approved
    case snapshots

    public var title: String {
        switch self {
        case .all: return "All"
        case .blocked: return "Blocked"
        case .approved: return "Approved"
        case .snapshots: return "Snapshots"
        }
    }

    public static func filter(_ entries: [AuditEntry], by filter: LedgerFilter) -> [AuditEntry] {
        switch filter {
        case .all:
            return entries
        case .blocked:
            return entries.filter { $0.decision == "deny" }
        case .approved:
            return entries.filter { $0.decision == "allow" }
        case .snapshots:
            // The CLI records an approved-with-snapshot line as
            // `reason: "approved (snapshot:<id>)"`; older builds wrote a
            // dedicated `snapshot` decision. Honour both.
            return entries.filter { entry in
                if entry.decision == "snapshot" { return true }
                if entry.event.lowercased().contains("snapshot") { return true }
                return entry.reason?.lowercased().contains("snapshot") ?? false
            }
        }
    }

    /// Denials that were caused by the user being *away*, including a Touch ID
    /// prompt that timed out with nobody there to answer it.
    public static let awayDenialReasons: Set<String> = [
        "user_absent",
        "session_locked",
        "display_asleep",
        "non_gui_session",
        "la_timeout",
    ]

    /// Number of away-blocked challenges the user has not looked at yet.
    ///
    /// Only `deny` lines strictly newer than `lastViewedTs` count, so benign
    /// allows, user-declined prompts and anything already seen are ignored.
    public static func countUnreadAwayBlocks(in entries: [AuditEntry], since lastViewedTs: Double) -> Int {
        var count = 0
        for entry in entries {
            guard entry.decision == "deny" else { continue }
            guard entry.ts > lastViewedTs else { continue }
            guard let reason = entry.reason, awayDenialReasons.contains(reason) else { continue }
            count += 1
        }
        return count
    }
}

// MARK: - Hardware summary (v2.0)

/// The Tier-2 custody facts the popover shows without ever touching a key.
///
/// Pure value type: the view model fills it on a background queue, the view
/// renders it, and the tests assert the wording rules without a GUI.
public struct HardwareSummary: Equatable {

    /// `SHA256:…` of the Secure Enclave SSH key, when one exists.
    public var sshFingerprint: String?
    /// True only when something is actually accepting on `ssh-agent.sock`.
    public var sshAgentRunning: Bool
    /// Apple's official `sudo_local` Touch ID hook.
    public var sudoState: SudoLocalState
    /// Live short-lived grants.
    public var activeGrants: Int
    /// Profiles sealed under the agreement key.
    public var secretProfiles: Int

    public init(
        sshFingerprint: String?,
        sshAgentRunning: Bool,
        sudoState: SudoLocalState,
        activeGrants: Int,
        secretProfiles: Int
    ) {
        self.sshFingerprint = sshFingerprint
        self.sshAgentRunning = sshAgentRunning
        self.sudoState = sudoState
        self.activeGrants = activeGrants
        self.secretProfiles = secretProfiles
    }

    public static let empty = HardwareSummary(
        sshFingerprint: nil,
        sshAgentRunning: false,
        sudoState: .absent,
        activeGrants: 0,
        secretProfiles: 0
    )

    public var hasActiveGrants: Bool { activeGrants > 0 }

    /// `SHA256:… · agent running`, or a plain "none yet" that never reads as ok.
    public var sshLine: String {
        guard let fingerprint = sshFingerprint, !fingerprint.isEmpty else {
            return "No Secure Enclave SSH key yet"
        }
        return sshAgentRunning
            ? "\(fingerprint) · agent running"
            : "\(fingerprint) · agent stopped"
    }

    public var sudoLine: String {
        switch sudoState {
        case .enabled: return "sudo Touch ID enabled"
        case .disabled: return "sudo Touch ID available, disabled"
        case .absent: return "sudo Touch ID not configured"
        case .custom: return "sudo_local has custom rules"
        }
    }

    public var grantsLine: String {
        activeGrants == 0 ? "No active grants" : "\(activeGrants) active 15m grant(s)"
    }

    public var secretsLine: String {
        secretProfiles == 0 ? "No sealed profiles" : "\(secretProfiles) sealed profile(s)"
    }
}
