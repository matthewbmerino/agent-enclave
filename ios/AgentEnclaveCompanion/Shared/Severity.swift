import SwiftUI

/// A small, fixed vocabulary so the phone never invents reassurance: the
/// severity comes straight from the signed `effectClass`.
///
/// Shared by the app target (approval card) and the widget target (Live
/// Activity), which is why it lives in `Shared/`.
struct Severity {

    let label: String
    let tint: Color
    let symbol: String
    let blastRadius: [String]

    static func from(effectClass: String) -> Severity {
        switch effectClass {
        case "DELETE_RECURSIVE":
            return Severity(
                label: "destructive",
                tint: Color(red: 0.85, green: 0.12, blue: 0.20),
                symbol: "trash.slash",
                blastRadius: [
                    "Permanently deletes files outside the project workspace.",
                    "Recoverable only from the pre-execution snapshot on the Mac.",
                ]
            )
        case "HISTORY_DESTRUCT":
            return Severity(
                label: "history",
                tint: .orange,
                symbol: "clock.arrow.circlepath",
                blastRadius: [
                    "Discards uncommitted work in the repository.",
                    "Local commits may become unreachable.",
                ]
            )
        case "DB_DESTRUCT":
            return Severity(
                label: "database",
                tint: Color(red: 0.85, green: 0.25, blue: 0.10),
                symbol: "cylinder.split.1x2",
                blastRadius: [
                    "Runs destructive SQL against a live database.",
                    "Data loss is immediate and usually unrecoverable.",
                ]
            )
        case "INFRA_DESTRUCT":
            return Severity(
                label: "infrastructure",
                tint: Color(red: 0.80, green: 0.30, blue: 0.05),
                symbol: "server.rack",
                blastRadius: [
                    "Destroys managed infrastructure (Terraform, cloud resources).",
                    "Rebuilding may take hours and cost money.",
                ]
            )
        case "DISK_DESTRUCT":
            return Severity(
                label: "disk",
                tint: Color(red: 0.75, green: 0.05, blue: 0.25),
                symbol: "externaldrive.badge.xmark",
                blastRadius: [
                    "Erases a disk or volume.",
                    "Everything on the target device is lost.",
                ]
            )
        case "PERM_MUTATE":
            return Severity(
                label: "permissions",
                tint: .yellow,
                symbol: "lock.open.trianglebadge.exclamationmark",
                blastRadius: [
                    "Changes system file permissions.",
                    "Other processes — including agents — gain new access.",
                ]
            )
        case "PRIV_ESC":
            return Severity(
                label: "privilege",
                tint: Color(red: 0.60, green: 0.10, blue: 0.60),
                symbol: "key.horizontal",
                blastRadius: [
                    "Runs with elevated privileges.",
                    "The command can do anything root can do.",
                ]
            )
        case "RCE_PIPE":
            return Severity(
                label: "remote code",
                tint: Color(red: 0.70, green: 0.05, blue: 0.35),
                symbol: "network.badge.shield.half.filled",
                blastRadius: [
                    "Executes code downloaded from the network.",
                    "The payload is unreviewed and can do anything.",
                ]
            )
        case "TRUNCATE":
            return Severity(
                label: "overwrite",
                tint: .orange,
                symbol: "doc.badge.minus",
                blastRadius: [
                    "Overwrites a protected file.",
                    "Previous contents are gone.",
                ]
            )
        case "SELF_TARGET":
            return Severity(
                label: "self-tamper",
                tint: Color(red: 0.55, green: 0.05, blue: 0.05),
                symbol: "shield.slash",
                blastRadius: [
                    "Modifies agent-enclave or the agent's own hooks.",
                    "This is never approvable remotely and is refused on the Mac.",
                ]
            )
        case "CREDENTIAL_READ":
            return Severity(
                label: "credentials",
                tint: .pink,
                symbol: "eye.trianglebadge.exclamationmark",
                blastRadius: [
                    "Reads sensitive credentials or keychain secrets.",
                    "Assume anything read is compromised.",
                ]
            )
        default:
            return Severity(
                label: "review",
                tint: .gray,
                symbol: "questionmark.circle",
                blastRadius: ["Unrecognised effect class — treat as destructive."]
            )
        }
    }
}
