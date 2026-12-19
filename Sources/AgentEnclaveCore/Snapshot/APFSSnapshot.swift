import Foundation
import Darwin

// MARK: - Manifest types

/// One file or directory captured before a destructive command runs.
public struct SnapshotItem: Codable, Equatable {
    /// Absolute, symlink-resolved path the command would have destroyed.
    public var originalPath: String
    /// Location of the copy, relative to the snapshot directory.
    public var relativeBackupName: String
    public var isDirectory: Bool
    /// True when the copy came from the filesystem's own `clonefile(2)`.
    public var usedClonefile: Bool

    public init(originalPath: String, relativeBackupName: String, isDirectory: Bool, usedClonefile: Bool) {
        self.originalPath = originalPath
        self.relativeBackupName = relativeBackupName
        self.isDirectory = isDirectory
        self.usedClonefile = usedClonefile
    }
}

/// Everything needed to describe and undo one snapshot.
public struct SnapshotManifest: Codable, Equatable {
    public var id: String
    public var createdAt: Double
    public var agent: String
    public var command: String
    public var cwd: String
    public var items: [SnapshotItem]
    public var restoredAt: Double?

    public init(
        id: String,
        createdAt: Double,
        agent: String,
        command: String,
        cwd: String,
        items: [SnapshotItem],
        restoredAt: Double? = nil
    ) {
        self.id = id
        self.createdAt = createdAt
        self.agent = agent
        self.command = command
        self.cwd = cwd
        self.items = items
        self.restoredAt = restoredAt
    }
}

/// Failure modes that the CLI turns into a plain sentence.
public enum SnapshotError: Error, CustomStringConvertible, Equatable {
    case invalidSnapshotID(String)
    case snapshotNotFound(String)
    case noEligibleTargets
    case copyFailed(String, String)
    case restoreFailed(String, String)

    public var description: String {
        switch self {
        case let .invalidSnapshotID(id):
            return "'\(id)' is not a valid snapshot id"
        case let .snapshotNotFound(id):
            return "snapshot '\(id)' was not found"
        case .noEligibleTargets:
            return "nothing eligible to snapshot"
        case let .copyFailed(path, reason):
            return "could not copy \(path): \(reason)"
        case let .restoreFailed(path, reason):
            return "could not restore \(path): \(reason)"
        }
    }
}

// MARK: - Store

/// Copy-on-write snapshots of the files a command is about to destroy.
///
/// `clonefile(2)` makes the copy free on APFS — a directory tree is captured in
/// constant time and only starts consuming space once either side changes. When
/// the destination volume cannot clone (a different volume, a non-APFS disk) the
/// store falls back to a real byte copy.
public struct APFSSnapshotStore {

    public let stateDir: URL
    public let homeDir: String

    /// Hard cap on how many paths one snapshot may carry.
    public static let maxTargets = 32

    public init(stateDir: URL, homeDir: String = NSHomeDirectory()) {
        self.stateDir = stateDir
        self.homeDir = homeDir
    }

    // MARK: Locations

    public var snapshotsRoot: URL {
        stateDir.appendingPathComponent("snapshots", isDirectory: true)
    }

    public func snapshotDirectory(id: String) -> URL {
        snapshotsRoot.appendingPathComponent(id, isDirectory: true)
    }

    public func manifestURL(id: String) -> URL {
        snapshotDirectory(id: id).appendingPathComponent("manifest.json", isDirectory: false)
    }

    // MARK: ID validation

    /// `../evil` and friends are refused everywhere an id is accepted.
    public static func isValidSnapshotID(_ id: String) -> Bool {
        guard !id.isEmpty, id.count <= 128 else { return false }
        guard id != ".", id != ".." else { return false }
        for character in id.unicodeScalars {
            switch character {
            case "A"..."Z", "a"..."z", "0"..."9", "-", "_":
                continue
            default:
                return false
            }
        }
        return true
    }

    /// Sortable, collision-resistant: `yyyyMMdd-HHmmss-<8 hex>`.
    static func makeID(now: Date = Date()) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.dateFormat = "yyyyMMdd-HHmmss"
        let stamp = formatter.string(from: now)
        let suffix = String(format: "%08x", UInt32.random(in: 0...UInt32.max))
        return "\(stamp)-\(suffix)"
    }

    // MARK: Create

    public func createSnapshot(
        targets: [String],
        agent: String,
        command: String,
        cwd: String
    ) throws -> SnapshotManifest {
        var eligible: [String] = []
        var seen = Set<String>()
        for raw in targets {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            // Relative targets resolve against the command's working directory,
            // so a snapshot taken from a workspace subdirectory still lands right.
            let resolved = PathResolver.canonicalize(trimmed, cwd: cwd, homeDir: homeDir)
            guard seen.insert(resolved).inserted else { continue }
            guard Self.fileExists(resolved) else { continue }
            guard !Self.isDangerousRoot(resolved) else { continue }
            eligible.append(resolved)
            if eligible.count >= Self.maxTargets { break }
        }
        guard !eligible.isEmpty else { throw SnapshotError.noEligibleTargets }

        let id = Self.makeID()
        let directory = snapshotDirectory(id: id)
        let payload = directory.appendingPathComponent("payload", isDirectory: true)
        do {
            try StateDirectory.ensurePrivate(snapshotsRoot)
            try FileManager.default.createDirectory(
                at: payload,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            throw SnapshotError.copyFailed(directory.path, "\(error)")
        }

        var items: [SnapshotItem] = []
        items.reserveCapacity(eligible.count)
        do {
            for (index, source) in eligible.enumerated() {
                let isDirectory = Self.isDirectory(source)
                let name = "\(index)-\(Self.sanitizedBasename(source))"
                let destination = payload.appendingPathComponent(name, isDirectory: isDirectory)
                let cloned = try Self.cloneItem(source, to: destination.path)
                items.append(SnapshotItem(
                    originalPath: source,
                    relativeBackupName: "payload/\(name)",
                    isDirectory: isDirectory,
                    usedClonefile: cloned
                ))
            }
        } catch {
            try? FileManager.default.removeItem(at: directory)
            throw error
        }

        let manifest = SnapshotManifest(
            id: id,
            createdAt: Date().timeIntervalSince1970,
            agent: agent,
            command: command,
            cwd: cwd,
            items: items,
            restoredAt: nil
        )
        try Self.write(manifest, to: manifestURL(id: id))
        return manifest
    }

    // MARK: Read

    public func listSnapshots() -> [SnapshotManifest] {
        let entries: [URL]
        do {
            entries = try FileManager.default.contentsOfDirectory(
                at: snapshotsRoot,
                includingPropertiesForKeys: [.isDirectoryKey],
                options: [.skipsHiddenFiles]
            )
        } catch {
            return []
        }

        var manifests: [SnapshotManifest] = []
        for entry in entries {
            let id = entry.lastPathComponent
            guard Self.isValidSnapshotID(id) else { continue }
            guard let manifest = loadSnapshot(id: id) else { continue }
            manifests.append(manifest)
        }
        return manifests.sorted { left, right in
            if left.createdAt != right.createdAt { return left.createdAt > right.createdAt }
            return left.id > right.id
        }
    }

    public func loadSnapshot(id: String) -> SnapshotManifest? {
        guard Self.isValidSnapshotID(id) else { return nil }
        guard let data = FileManager.default.contents(atPath: manifestURL(id: id).path) else { return nil }
        guard let manifest = try? JSONDecoder().decode(SnapshotManifest.self, from: data) else { return nil }
        guard manifest.id == id else { return nil }
        return manifest
    }

    // MARK: Restore

    /// Puts every captured path back, replacing whatever is there now.
    ///
    /// Replacement never destroys the current file before the replacement exists:
    /// the payload is copied to a sibling temp path first, then swapped in.
    /// Hardened targets (e.g. `~/.zshrc`, `~/.ssh`, `~/Library`) are refused
    /// unless `allowHardened` is explicitly granted by a biometrically-authenticated caller.
    @discardableResult
    public func restoreSnapshot(id: String, allowHardened: Bool = false) throws -> [String] {
        guard Self.isValidSnapshotID(id) else { throw SnapshotError.invalidSnapshotID(id) }
        guard var manifest = loadSnapshot(id: id) else { throw SnapshotError.snapshotNotFound(id) }

        let directory = snapshotDirectory(id: id)
        let root = PathResolver.resolveSymlinks(PathResolver.normalize(directory.path))
        var restored: [String] = []
        restored.reserveCapacity(manifest.items.count)

        for item in manifest.items {
            // A manifest lives in a 0700 directory, but the agent runs as the same
            // user — so a planted manifest must not be able to turn `restore`
            // into a write primitive for system files, hardened paths, or agent-enclave's own keys.
            let resolvedTarget = PathResolver.resolveSymlinks(PathResolver.normalize(item.originalPath))
            guard !Self.isDangerousRoot(item.originalPath), !Self.isDangerousRoot(resolvedTarget) else {
                throw SnapshotError.restoreFailed(item.originalPath, "refusing to restore over a system location")
            }
            let stateRoot = PathResolver.resolveSymlinks(PathResolver.normalize(stateDir.path))
            guard resolvedTarget != stateRoot, !resolvedTarget.hasPrefix(stateRoot + "/") else {
                throw SnapshotError.restoreFailed(item.originalPath, "refusing to restore into agent-enclave's own state")
            }
            guard !PathResolver.isSelfTarget(resolvedTarget, homeDir: homeDir) else {
                throw SnapshotError.restoreFailed(item.originalPath, "refusing to restore over agent-enclave or hook configuration")
            }
            if !allowHardened, PathResolver.isHardenedTarget(resolvedTarget, homeDir: homeDir) {
                throw SnapshotError.restoreFailed(item.originalPath, "refusing to restore over a hardened target without explicit authorisation")
            }
            guard !item.relativeBackupName.split(separator: "/").contains("..") else {
                throw SnapshotError.restoreFailed(item.originalPath, "the backup path escapes the snapshot")
            }

            let payload = directory.appendingPathComponent(item.relativeBackupName, isDirectory: item.isDirectory)
            let resolvedPayload = PathResolver.resolveSymlinks(PathResolver.normalize(payload.path))
            guard resolvedPayload.hasPrefix(root + "/") else {
                throw SnapshotError.restoreFailed(item.originalPath, "the backup path escapes the snapshot")
            }
            guard Self.fileExists(payload.path) else {
                throw SnapshotError.restoreFailed(item.originalPath, "the backup payload is missing")
            }

            let target = item.originalPath
            let parent = (target as NSString).deletingLastPathComponent
            if !parent.isEmpty {
                do {
                    try FileManager.default.createDirectory(
                        at: URL(fileURLWithPath: parent, isDirectory: true),
                        withIntermediateDirectories: true
                    )
                } catch {
                    throw SnapshotError.restoreFailed(target, "\(error)")
                }
            }

            if !Self.fileExists(target) {
                do {
                    try Self.replace(payload.path, target: target)
                } catch {
                    throw SnapshotError.restoreFailed(target, "\(error)")
                }
                restored.append(target)
                continue
            }

            let name = (target as NSString).lastPathComponent
            let suffix = Self.randomSuffix()
            let parentPrefix = parent.isEmpty ? "" : parent + "/"
            let temporary = parentPrefix + ".\(name).ae-restore-\(suffix)"
            do {
                try Self.replace(payload.path, target: temporary)
            } catch {
                throw SnapshotError.restoreFailed(target, "\(error)")
            }

            // Keep the current copy until the replacement is in place: rename the
            // old one aside, rename the new one in, then drop the old one.
            let previous = parentPrefix + ".\(name).ae-old-\(suffix)"
            do {
                try FileManager.default.moveItem(atPath: target, toPath: previous)
            } catch {
                try? FileManager.default.removeItem(atPath: temporary)
                throw SnapshotError.restoreFailed(target, "\(error)")
            }
            do {
                try FileManager.default.moveItem(atPath: temporary, toPath: target)
                try? FileManager.default.removeItem(atPath: previous)
            } catch {
                try? FileManager.default.moveItem(atPath: previous, toPath: target)
                try? FileManager.default.removeItem(atPath: temporary)
                throw SnapshotError.restoreFailed(target, "\(error)")
            }
            restored.append(target)
        }

        manifest.restoredAt = Date().timeIntervalSince1970
        try Self.write(manifest, to: manifestURL(id: id))
        return restored
    }

    // MARK: Prune

    /// Keeps the newest `keepLatest` snapshots and deletes the rest.
    @discardableResult
    public func pruneSnapshots(keepLatest: Int = 50) -> Int {
        let manifests = listSnapshots()
        let keep = max(0, keepLatest)
        guard manifests.count > keep else { return 0 }
        var removed = 0
        for manifest in manifests.dropFirst(keep) {
            if (try? FileManager.default.removeItem(at: snapshotDirectory(id: manifest.id))) != nil {
                removed += 1
            }
        }
        return removed
    }

    // MARK: Static target extraction

    /// Paths a shell line would delete or overwrite, before anything runs.
    ///
    /// Only static, existing, non-glob paths are returned: this feeds an offer to
    /// snapshot, so guessing is worse than staying quiet.
    public static func extractDeletableTargets(command: String, cwd: String, homeDir: String) -> [String] {
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }

        let verbs: Set<String> = ["rm", "rmdir", "unlink", "shred", "mv", "truncate"]
        let parsed = CommandParser.parse(trimmed, cwd: cwd, homeDir: homeDir)

        var targets: [String] = []
        var seen = Set<String>()
        for segment in parsed.allSegments {
            var candidates: [String] = []
            if verbs.contains(segment.commandName) {
                var afterTerminator = false
                for argument in segment.arguments {
                    if argument == "--" {
                        afterTerminator = true
                        continue
                    }
                    if afterTerminator {
                        candidates.append(argument)
                        continue
                    }
                    if argument.hasPrefix("-") && argument != "-" { continue }
                    candidates.append(argument)
                }
            }
            for redirect in segment.redirects where !redirect.isAppend {
                candidates.append(redirect.target)
            }

            for raw in candidates {
                let trimmedRaw = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmedRaw.isEmpty else { continue }
                guard !PathResolver.hasUnexpandedVariable(trimmedRaw) else { continue }
                guard !PathResolver.hasGlob(trimmedRaw) else { continue }
                let resolved = PathResolver.canonicalize(trimmedRaw, cwd: segment.cwd, homeDir: homeDir)
                guard Self.fileExists(resolved) else { continue }
                guard !Self.isDangerousRoot(resolved) else { continue }
                guard seen.insert(resolved).inserted else { continue }
                targets.append(resolved)
                if targets.count >= maxTargets { return targets }
            }
        }
        return targets
    }

    // MARK: Filesystem helpers

    static func fileExists(_ path: String) -> Bool {
        var info = stat()
        return lstat(path, &info) == 0
    }

    static func isDirectory(_ path: String) -> Bool {
        var info = stat()
        guard lstat(path, &info) == 0 else { return false }
        return (info.st_mode & S_IFMT) == S_IFDIR
    }

    /// Roots that must never be snapshotted — and never restored over.
    static func isDangerousRoot(_ path: String) -> Bool {
        let normalized = PathResolver.normalize(path)
        if normalized == "/" { return true }
        let roots = [
            "/System", "/Library", "/usr", "/bin", "/sbin",
            "/etc", "/private/etc", "/private/var", "/cores",
            "/Network", "/opt", "/dev", "/Volumes", "/Applications",
        ]
        for root in roots where normalized == root || normalized.hasPrefix(root + "/") {
            return true
        }
        return false
    }

    static func sanitizedBasename(_ path: String) -> String {
        let base = (path as NSString).lastPathComponent
        var safe = ""
        for character in base {
            if character.isLetter || character.isNumber || character == "." || character == "_" || character == "-" {
                safe.append(character)
            } else {
                safe.append("_")
            }
            if safe.count >= 64 { break }
        }
        let trimmed = safe.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        return trimmed.isEmpty ? "item" : trimmed
    }

    static func randomSuffix() -> String {
        String(format: "%08x", UInt32.random(in: 0...UInt32.max))
    }

    /// `clonefile` when the volume supports it, a real copy when it does not.
    /// Returns true when the clone succeeded.
    static func cloneItem(_ source: String, to destination: String) throws -> Bool {
        if clonefile(source, destination, 0) == 0 { return true }
        let code = errno
        guard code == EXDEV || code == ENOTSUP || code == EOPNOTSUPP else {
            throw SnapshotError.copyFailed(source, String(cString: strerror(code)))
        }
        do {
            try FileManager.default.copyItem(atPath: source, toPath: destination)
        } catch {
            throw SnapshotError.copyFailed(source, "\(error)")
        }
        return false
    }

    /// Copies a payload into place without ever destroying what is already at
    /// `target` — used both for the temp-and-swap dance and for fresh restores.
    static func replace(_ source: String, target: String) throws {
        if clonefile(source, target, 0) == 0 { return }
        try FileManager.default.copyItem(atPath: source, toPath: target)
    }

    static func write(_ manifest: SnapshotManifest, to url: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(manifest)
        do {
            try FileManager.default.createDirectory(
                at: url.deletingLastPathComponent(),
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            try data.write(to: url, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        } catch {
            throw SnapshotError.copyFailed(url.path, "\(error)")
        }
    }
}
