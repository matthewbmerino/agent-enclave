import Foundation
import Darwin

/// What `/etc/pam.d/sudo_local` currently says about Touch ID for `sudo`.
public enum SudoLocalState: String, Codable, Equatable {
    /// An active `pam_tid.so` line is present.
    case enabled
    /// Only a commented-out `pam_tid.so` line is present (Apple's template).
    case disabled
    /// The file does not exist.
    case absent
    /// Anything else: a hand-written file with no `pam_tid.so` at all.
    case custom
}

public enum SudoLocalError: Error, CustomStringConvertible, Equatable {
    case unreadable(String)
    case unwritable(String)

    public var description: String {
        switch self {
        case let .unreadable(path): return "cannot read \(path)"
        case let .unwritable(path): return "cannot write \(path) — try running this with sudo"
        }
    }
}

/// Safe, backup-first manager for Apple's official `sudo_local` Touch ID hook.
///
/// The edit functions are pure (`String?` in, `SetupEdit` out) so they can be
/// exhaustively tested without root, and every rule is deliberately additive:
/// a hand-configured `pam_tid.so` line is never duplicated, and `remove` only
/// ever deletes lines carrying the `# managed by enclave` marker.
public enum SudoLocalSetup {

    public static let defaultPath = "/etc/pam.d/sudo_local"
    public static let managedLine = "auth       sufficient     pam_tid.so # managed by enclave"
    public static let backupSuffix = ".bak-enclave"
    public static let managedMarker = "# managed by enclave"

    public static func inspect(text: String?) -> SudoLocalState {
        guard let text else { return .absent }
        var sawCommented = false
        for rawLine in text.components(separatedBy: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            if line.hasPrefix("#") {
                if line.contains("pam_tid.so") { sawCommented = true }
                continue
            }
            let uncommented: String
            if let hash = line.firstIndex(of: "#") {
                uncommented = String(line[..<hash]).trimmingCharacters(in: .whitespaces)
            } else {
                uncommented = line
            }
            let fields = uncommented.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard fields.count >= 3, fields[0] == "auth" else { continue }
            let module = (fields[2] as NSString).lastPathComponent
            if module == "pam_tid.so" || module == "pam_tid.so.2" { return .enabled }
        }
        return sawCommented ? .disabled : .custom
    }

    public static func apply(text: String?) -> SetupEdit {
        let existing = text ?? ""
        if inspect(text: text) == .enabled {
            // Someone already configured Touch ID for sudo — never duplicate it.
            return .noChange(existing)
        }
        var base = existing
        if !base.isEmpty && !base.hasSuffix("\n") { base += "\n" }
        return .update(base + managedLine + "\n")
    }

    public static func remove(text: String?) -> SetupEdit {
        guard let text else { return .noChange("") }
        let lines = text.components(separatedBy: "\n")
        var kept: [String] = []
        var removed = false
        for line in lines {
            if line.contains(managedMarker) {
                removed = true
            } else {
                kept.append(line)
            }
        }
        guard removed else { return .noChange(text) }
        return .update(kept.joined(separator: "\n"))
    }
}

/// File-level wrapper around `SudoLocalSetup` with `.bak-enclave` backups and a
/// dry-run mode. The URL is injectable so tests stay entirely inside `/tmp`.
public struct SudoLocalFile {

    public let url: URL
    public let dryRun: Bool

    public init(url: URL = URL(fileURLWithPath: SudoLocalSetup.defaultPath), dryRun: Bool = false) {
        self.url = url
        self.dryRun = dryRun
    }

    public func read() -> String? {
        guard let data = FileManager.default.contents(atPath: url.path) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public func state() -> SudoLocalState {
        SudoLocalSetup.inspect(text: read())
    }

    @discardableResult
    public func apply() throws -> SetupEdit {
        let original = read()
        let edit = SudoLocalSetup.apply(text: original)
        guard edit.changed else { return edit }
        try write(edit.text, original: original)
        return edit
    }

    @discardableResult
    public func remove() throws -> SetupEdit {
        let original = read()
        let edit = SudoLocalSetup.remove(text: original)
        guard edit.changed else { return edit }
        try write(edit.text, original: original)
        return edit
    }

    // MARK: - Writing

    private func write(_ text: String, original: String?) throws {
        guard !dryRun else { return }
        let fileManager = FileManager.default
        let parent = url.deletingLastPathComponent()
        guard fileManager.fileExists(atPath: parent.path) else {
            throw SudoLocalError.unwritable(url.path)
        }

        if let original {
            let backup = URL(fileURLWithPath: url.path + SudoLocalSetup.backupSuffix)
            if !fileManager.fileExists(atPath: backup.path) {
                do {
                    try Data(original.utf8).write(to: backup, options: .atomic)
                    try? fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: backup.path)
                } catch {
                    throw SudoLocalError.unwritable(backup.path)
                }
            }
        }

        do {
            try Data(text.utf8).write(to: url, options: .atomic)
            try fileManager.setAttributes([.posixPermissions: 0o644], ofItemAtPath: url.path)
        } catch {
            throw SudoLocalError.unwritable(url.path)
        }
    }
}
