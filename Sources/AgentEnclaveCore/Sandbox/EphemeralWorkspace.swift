import Foundation
import CryptoKit
import Darwin

// MARK: - Models

/// One place a credential pattern was found inside the clone.
public struct SecretFinding: Codable, Equatable {
    public var relativePath: String
    public var rule: String
    public var line: Int

    public init(relativePath: String, rule: String, line: Int) {
        self.relativePath = relativePath
        self.rule = rule
        self.line = line
    }
}

/// The on-disk record of one ephemeral session.
public struct EphemeralSessionManifest: Codable, Equatable {
    public var v: Int
    public var sessionId: String
    public var originPath: String
    public var workspacePath: String
    public var policyHash: String
    public var presetName: String
    public var createdAt: Double
    public var status: String
    /// Relative path -> SHA-256 hex. `.git` is deliberately excluded.
    public var baseFiles: [String: String]

    public init(
        v: Int = 1,
        sessionId: String,
        originPath: String,
        workspacePath: String,
        policyHash: String,
        presetName: String,
        createdAt: Double,
        status: String,
        baseFiles: [String: String]
    ) {
        self.v = v
        self.sessionId = sessionId
        self.originPath = originPath
        self.workspacePath = workspacePath
        self.policyHash = policyHash
        self.presetName = presetName
        self.createdAt = createdAt
        self.status = status
        self.baseFiles = baseFiles
    }
}

/// What changed in a clone since it was created.
public struct WorkspaceDiff: Codable, Equatable {
    public var sessionId: String
    public var originPath: String
    public var added: [String]
    public var modified: [String]
    public var deleted: [String]
    /// `.git` paths that were added or changed: never promotable.
    public var blockedGitPaths: [String]
    public var secretFindings: [SecretFinding]
    public var diffSha256: String

    public init(
        sessionId: String,
        originPath: String,
        added: [String],
        modified: [String],
        deleted: [String],
        blockedGitPaths: [String],
        secretFindings: [SecretFinding],
        diffSha256: String
    ) {
        self.sessionId = sessionId
        self.originPath = originPath
        self.added = added
        self.modified = modified
        self.deleted = deleted
        self.blockedGitPaths = blockedGitPaths
        self.secretFindings = secretFindings
        self.diffSha256 = diffSha256
    }
}

// MARK: - Store

/// Copy-on-write workspaces under `<stateDir>/sessions/<id>/workspace`.
///
/// The agent never touches the real tree: it works on an APFS clone, and only
/// an explicit `promote` writes anything back — after the secret scan, after the
/// `.git` guard, and only for paths that stay inside the origin.
public struct EphemeralWorkspaceStore {

    public static let manifestName = "manifest.json"
    public static let workspaceName = "workspace"
    public static let statusActive = "active"
    public static let statusPromoted = "promoted"
    public static let statusDiscarded = "discarded"

    public let stateDir: URL
    public let homeDir: String
    public let sessionsRoot: URL

    public init(stateDir: URL, homeDir: String = NSHomeDirectory()) {
        self.stateDir = stateDir
        self.homeDir = homeDir
        self.sessionsRoot = stateDir.appendingPathComponent("sessions", isDirectory: true)
    }

    // MARK: - Creation

    public func create(
        originPath: String,
        policyHash: String,
        presetName: String,
        homeDir: String
    ) throws -> EphemeralSessionManifest {
        let originForms = try SandboxProfileCompiler.expandAndCanonicalize(originPath, homeDir: homeDir)
        guard let origin = originForms.first else { throw SandboxError.invalidPath(originPath) }
        try Self.validateOrigin(origin, forms: originForms, homeDir: homeDir, stateDir: stateDir, sessionsRoot: sessionsRoot)

        var info = stat()
        guard lstat(origin, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR else {
            throw SandboxError.invalidPath(originPath)
        }

        do {
            try StateDirectory.ensurePrivate(sessionsRoot)
        } catch {
            throw SandboxError.ioFailure("cannot create \(sessionsRoot.path)")
        }
        let sessionId = Self.makeSessionId()
        let sessionDir = sessionsRoot.appendingPathComponent(sessionId, isDirectory: true)
        do {
            try StateDirectory.ensurePrivate(sessionDir)
        } catch {
            throw SandboxError.ioFailure("cannot create \(sessionDir.path)")
        }

        let workspace = sessionDir.appendingPathComponent(Self.workspaceName, isDirectory: true)
        try Self.cloneTree(from: origin, to: workspace.path)
        let baseFiles = try Self.hashTree(root: workspace.path, includeGit: false)

        let manifest = EphemeralSessionManifest(
            sessionId: sessionId,
            originPath: origin,
            workspacePath: workspace.path,
            policyHash: policyHash,
            presetName: presetName,
            createdAt: Date().timeIntervalSince1970,
            status: Self.statusActive,
            baseFiles: baseFiles
        )
        try Self.writeManifest(manifest, to: sessionDir)
        return manifest
    }

    static func validateOrigin(
        _ origin: String,
        forms: [String],
        homeDir: String,
        stateDir: URL,
        sessionsRoot: URL
    ) throws {
        let homeForms = try SandboxProfileCompiler.expandAndCanonicalize(homeDir, homeDir: homeDir)
        let stateForms = try SandboxProfileCompiler.expandAndCanonicalize(stateDir.path, homeDir: homeDir)
        let sessionForms = try SandboxProfileCompiler.expandAndCanonicalize(
            sessionsRoot.path,
            homeDir: homeDir
        )
        var forbiddenSubtrees: [String] = []
        forbiddenSubtrees.append(contentsOf: stateForms)
        forbiddenSubtrees.append(contentsOf: sessionForms)
        for directory in SandboxProfileCompiler.sensitiveDirectories(homeDir: homeDir) {
            forbiddenSubtrees.append(contentsOf: try SandboxProfileCompiler.expandAndCanonicalize(directory, homeDir: homeDir))
        }
        for file in SandboxProfileCompiler.sensitiveFiles(homeDir: homeDir) {
            forbiddenSubtrees.append(contentsOf: try SandboxProfileCompiler.expandAndCanonicalize(file, homeDir: homeDir))
        }
        for form in forms {
            guard form != "/", !homeForms.contains(form) else {
                throw SandboxError.workspaceRejected(origin)
            }
            for homeForm in homeForms where SandboxProfileCompiler.isWithin(homeForm, form) {
                throw SandboxError.workspaceRejected(origin)
            }
            for root in forbiddenSubtrees where SandboxProfileCompiler.isWithin(form, root)
                || SandboxProfileCompiler.isWithin(root, form) {
                throw SandboxError.workspaceRejected(origin)
            }
        }
    }

    static func makeSessionId() -> String {
        let stamp = Int(Date().timeIntervalSince1970)
        let suffix = String(UUID().uuidString.prefix(8)).lowercased()
        return "s-\(stamp)-\(suffix)"
    }

    public static func isValidSessionId(_ id: String) -> Bool {
        guard !id.isEmpty, id.count <= 64 else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
        return id.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    // MARK: - Listing / loading

    public func list() -> [EphemeralSessionManifest] {
        guard let entries = try? FileManager.default.contentsOfDirectory(
            at: sessionsRoot,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) else {
            return []
        }
        var manifests: [EphemeralSessionManifest] = []
        for entry in entries where Self.isValidSessionId(entry.lastPathComponent) {
            if let manifest = try? load(sessionId: entry.lastPathComponent) {
                manifests.append(manifest)
            }
        }
        return manifests.sorted {
            $0.createdAt == $1.createdAt
                ? $0.sessionId > $1.sessionId
                : $0.createdAt > $1.createdAt
        }
    }

    public func load(sessionId: String) throws -> EphemeralSessionManifest {
        guard Self.isValidSessionId(sessionId) else { throw SandboxError.sessionNotFound(sessionId) }
        let url = sessionsRoot
            .appendingPathComponent(sessionId, isDirectory: true)
            .appendingPathComponent(Self.manifestName, isDirectory: false)
        guard let data = try? Data(contentsOf: url),
              let manifest = try? JSONDecoder().decode(EphemeralSessionManifest.self, from: data),
              manifest.sessionId == sessionId else {
            throw SandboxError.sessionNotFound(sessionId)
        }
        return manifest
    }

    // MARK: - Manifest validation

    func validateManifest(_ manifest: EphemeralSessionManifest) throws -> String {
        let expectedWorkspace = sessionsRoot
            .appendingPathComponent(manifest.sessionId, isDirectory: true)
            .appendingPathComponent(Self.workspaceName, isDirectory: true)
            .path
        guard manifest.workspacePath == expectedWorkspace else {
            throw SandboxError.unsafePath(manifest.workspacePath)
        }
        var wsInfo = stat()
        guard lstat(expectedWorkspace, &wsInfo) == 0,
              (wsInfo.st_mode & S_IFMT) == S_IFDIR else {
            throw SandboxError.ioFailure("the clone for \(manifest.sessionId) is missing")
        }

        let originForms = try SandboxProfileCompiler.expandAndCanonicalize(
            manifest.originPath,
            homeDir: homeDir
        )
        guard let origin = originForms.first else {
            throw SandboxError.invalidPath(manifest.originPath)
        }
        try Self.validateOrigin(
            origin,
            forms: originForms,
            homeDir: homeDir,
            stateDir: stateDir,
            sessionsRoot: sessionsRoot
        )
        var originInfo = stat()
        guard lstat(origin, &originInfo) == 0,
              (originInfo.st_mode & S_IFMT) == S_IFDIR else {
            throw SandboxError.invalidPath(manifest.originPath)
        }
        return origin
    }

    // MARK: - Diff

    public func diff(sessionId: String) throws -> WorkspaceDiff {
        let manifest = try load(sessionId: sessionId)
        _ = try validateManifest(manifest)
        return try computeDiff(manifest: manifest).diff
    }

    func computeDiff(manifest: EphemeralSessionManifest) throws -> (diff: WorkspaceDiff, currentHashes: [String: String]) {
        let workspace = manifest.workspacePath
        guard FileManager.default.fileExists(atPath: workspace) else {
            throw SandboxError.ioFailure("the clone for \(manifest.sessionId) is missing")
        }

        var current: [String: String] = [:]
        var clonedGit: [String: String] = [:]
        try Self.walk(root: workspace, includeGit: true) { relative, absolute in
            guard let hash = Self.sha256File(absolute) else { return }
            if Self.isGitPath(relative) {
                clonedGit[relative] = hash
            } else {
                current[relative] = hash
            }
        }

        let added = current.keys.filter { manifest.baseFiles[$0] == nil }.sorted()
        let deleted = manifest.baseFiles.keys.filter { current[$0] == nil }.sorted()
        let modified = current.keys.filter { relative in
            guard let base = manifest.baseFiles[relative] else { return false }
            return base != current[relative]
        }.sorted()

        var blocked: [String] = []
        if !clonedGit.isEmpty {
            var originGit: [String: String] = [:]
            var originInfo = stat()
            if lstat(manifest.originPath, &originInfo) == 0,
               (originInfo.st_mode & S_IFMT) == S_IFDIR {
                try Self.walk(root: manifest.originPath, includeGit: true) { relative, absolute in
                    guard Self.isGitPath(relative) else { return }
                    guard let hash = Self.sha256File(absolute) else { return }
                    originGit[relative] = hash
                }
            }
            for relative in clonedGit.keys.sorted() where originGit[relative] != clonedGit[relative] {
                blocked.append(relative)
            }
        }

        let findings = try Self.scanSecrets(
            workspace: workspace,
            relativePaths: Array(Set(added + modified))
        )
        let digest = Self.diffDigest(
            added: added,
            modified: modified,
            deleted: deleted,
            current: current,
            base: manifest.baseFiles
        )
        let result = WorkspaceDiff(
            sessionId: manifest.sessionId,
            originPath: manifest.originPath,
            added: added,
            modified: modified,
            deleted: deleted,
            blockedGitPaths: blocked,
            secretFindings: findings,
            diffSha256: digest
        )
        return (result, current)
    }

    static func diffDigest(
        added: [String],
        modified: [String],
        deleted: [String],
        current: [String: String],
        base: [String: String]
    ) -> String {
        var records: [String] = []
        for path in added.sorted() { records.append("added|\(path)|\(current[path] ?? "")") }
        for path in modified.sorted() { records.append("modified|\(path)|\(current[path] ?? "")") }
        for path in deleted.sorted() { records.append("deleted|\(path)|\(base[path] ?? "")") }
        return sha256Hex(Data(records.joined(separator: "\n").utf8))
    }

    // MARK: - Promote

    public func promote(
        sessionId: String,
        allowSecrets: Bool = false,
        expectedDiffSha256: String? = nil
    ) throws -> WorkspaceDiff {
        guard Self.isValidSessionId(sessionId) else { throw SandboxError.sessionNotFound(sessionId) }
        let sessionDir = sessionsRoot.appendingPathComponent(sessionId, isDirectory: true)
        var sessionDirInfo = stat()
        guard lstat(sessionDir.path, &sessionDirInfo) == 0,
              (sessionDirInfo.st_mode & S_IFMT) == S_IFDIR else {
            throw SandboxError.sessionNotFound(sessionId)
        }

        return try Self.withSessionLock(sessionDir: sessionDir) {
            var manifest = try load(sessionId: sessionId)
            guard manifest.status == Self.statusActive else {
                throw SandboxError.sessionStatus(manifest.status)
            }
            let origin = try validateManifest(manifest)
            let (diff, currentHashes) = try computeDiff(manifest: manifest)
            if let expected = expectedDiffSha256, diff.diffSha256 != expected {
                throw SandboxError.diffChangedSinceReview
            }
            if !diff.secretFindings.isEmpty && !allowSecrets {
                throw SandboxError.secretsDetected(diff.secretFindings)
            }

            let writeTargets = (diff.added + diff.modified).filter { !Self.isGitPath($0) }
            let deleteTargets = diff.deleted.filter { !Self.isGitPath($0) }

            // Pre-validate every source and destination path before mutating a single file.
            for relative in writeTargets {
                try Self.validateRelativePath(relative)
                let (srcFd, _) = try Self.openSourceFileNoFollow(workspace: manifest.workspacePath, relative: relative)
                close(srcFd)
                try Self.prevalidateDestination(origin: origin, relative: relative)
            }
            for relative in deleteTargets {
                try Self.validateRelativePath(relative)
                try Self.prevalidateDestination(origin: origin, relative: relative)
            }

            for relative in writeTargets {
                try Self.applyFile(
                    workspace: manifest.workspacePath,
                    origin: origin,
                    relative: relative,
                    expectedSha256: currentHashes[relative]
                )
            }
            for relative in deleteTargets {
                try Self.removeFile(origin: origin, relative: relative)
            }

            manifest.status = Self.statusPromoted
            try Self.writeManifest(manifest, to: sessionDir)
            return diff
        }
    }

    static func withSessionLock<T>(sessionDir: URL, _ body: () throws -> T) throws -> T {
        let lockPath = sessionDir.appendingPathComponent(".promote.lock", isDirectory: false).path
        let fd = open(lockPath, O_RDWR | O_CREAT | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw SandboxError.ioFailure("cannot open session lock \(lockPath)")
        }
        defer { close(fd) }
        while flock(fd, LOCK_EX) != 0 {
            if errno == EINTR { continue }
            throw SandboxError.ioFailure("cannot lock session \(sessionDir.lastPathComponent)")
        }
        defer { _ = flock(fd, LOCK_UN) }
        return try body()
    }

    static func isGitPath(_ relative: String) -> Bool {
        relative.split(separator: "/").contains { $0.lowercased() == ".git" }
    }

    static func validateRelativePath(_ relative: String) throws {
        guard !relative.isEmpty,
              !relative.hasPrefix("/"),
              EnclavePolicy.hasNoControlCharacters(relative) else {
            throw SandboxError.unsafePath(relative)
        }
        let components = relative.split(separator: "/", omittingEmptySubsequences: false)
        guard !components.isEmpty, !components.contains(where: { $0 == ".." || $0 == "." || $0.isEmpty }) else {
            throw SandboxError.unsafePath(relative)
        }
    }

    /// Walks directory components relative to `root` strictly with `O_DIRECTORY | O_NOFOLLOW`.
    /// Returns `-1` when `createMissing` is false and an intermediate directory does not exist.
    static func openDirectoryNoFollow(
        root: String,
        components: [Substring],
        createMissing: Bool,
        label: String
    ) throws -> Int32 {
        let resolvedRoot = SandboxProfileCompiler.realPath(root) ?? root
        var dirFd = open(resolvedRoot, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard dirFd >= 0 else {
            throw SandboxError.unsafePath(label)
        }
        for component in components {
            let name = String(component)
            var nextFd = openat(dirFd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
            if nextFd < 0 {
                if errno == ENOENT {
                    if !createMissing {
                        close(dirFd)
                        return -1
                    }
                    if mkdirat(dirFd, name, 0o755) != 0 && errno != EEXIST {
                        close(dirFd)
                        throw SandboxError.ioFailure("cannot create directory for \(label)")
                    }
                    nextFd = openat(dirFd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
                    if nextFd < 0 {
                        close(dirFd)
                        throw SandboxError.unsafePath(label)
                    }
                } else {
                    close(dirFd)
                    throw SandboxError.unsafePath(label)
                }
            }
            close(dirFd)
            dirFd = nextFd
        }
        return dirFd
    }

    static func openSourceFileNoFollow(workspace: String, relative: String) throws -> (fd: Int32, info: stat) {
        try validateRelativePath(relative)
        let components = relative.split(separator: "/")
        guard let leaf = components.last else { throw SandboxError.unsafePath(relative) }
        let parents = Array(components.dropLast())
        let parentFd = try openDirectoryNoFollow(
            root: workspace,
            components: parents,
            createMissing: false,
            label: relative
        )
        guard parentFd >= 0 else { throw SandboxError.unsafePath(relative) }
        defer { close(parentFd) }

        let fd = openat(parentFd, String(leaf), O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else { throw SandboxError.unsafePath(relative) }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG else {
            close(fd)
            throw SandboxError.unsafePath(relative)
        }
        return (fd, info)
    }

    static func readAllAndHash(descriptor: Int32, label: String) throws -> (data: Data, sha256: String) {
        var data = Data()
        var hasher = SHA256()
        var buffer = [UInt8](repeating: 0, count: 65_536)
        while true {
            let count = buffer.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return read(descriptor, base, raw.count)
            }
            if count == 0 { break }
            if count < 0 {
                if errno == EINTR { continue }
                throw SandboxError.ioFailure("cannot read \(label)")
            }
            let slice = buffer[0..<count]
            data.append(contentsOf: slice)
            hasher.update(data: slice)
        }
        let digest = hasher.finalize().map { String(format: "%02x", $0) }.joined()
        return (data, digest)
    }

    static func prevalidateDestination(origin: String, relative: String) throws {
        let components = relative.split(separator: "/")
        guard let leaf = components.last else { throw SandboxError.unsafePath(relative) }
        let parents = Array(components.dropLast())
        let parentFd = try openDirectoryNoFollow(
            root: origin,
            components: parents,
            createMissing: false,
            label: relative
        )
        guard parentFd >= 0 else {
            // An intermediate directory does not yet exist; walk up to it was already
            // symlink-free (openDirectoryNoFollow threw on ELOOP/ENOTDIR).
            return
        }
        defer { close(parentFd) }

        var leafInfo = stat()
        if fstatat(parentFd, String(leaf), &leafInfo, AT_SYMLINK_NOFOLLOW) == 0 {
            guard (leafInfo.st_mode & S_IFMT) == S_IFREG else {
                throw SandboxError.unsafePath(relative)
            }
        } else if errno != ENOENT {
            throw SandboxError.unsafePath(relative)
        }
    }

    static func applyFile(
        workspace: String,
        origin: String,
        relative: String,
        expectedSha256: String? = nil
    ) throws {
        try validateRelativePath(relative)
        let (srcFd, sourceInfo) = try openSourceFileNoFollow(workspace: workspace, relative: relative)
        defer { close(srcFd) }

        let (data, actualSha256) = try readAllAndHash(descriptor: srcFd, label: relative)
        if let expected = expectedSha256, actualSha256 != expected {
            throw SandboxError.diffChangedSinceReview
        }

        let components = relative.split(separator: "/")
        guard let leaf = components.last else { throw SandboxError.unsafePath(relative) }
        let leafName = String(leaf)
        let parents = Array(components.dropLast())

        let destParentFd = try openDirectoryNoFollow(
            root: origin,
            components: parents,
            createMissing: true,
            label: relative
        )
        guard destParentFd >= 0 else { throw SandboxError.unsafePath(relative) }
        defer { close(destParentFd) }

        var destinationInfo = stat()
        if fstatat(destParentFd, leafName, &destinationInfo, AT_SYMLINK_NOFOLLOW) == 0 {
            guard (destinationInfo.st_mode & S_IFMT) == S_IFREG else {
                throw SandboxError.unsafePath(relative)
            }
        } else if errno != ENOENT {
            throw SandboxError.ioFailure("cannot stat \(relative)")
        }

        let tempName = ".enclave-\(getpid())-\(UInt32.random(in: 0...UInt32.max)).tmp"
        let descriptor = openat(destParentFd, tempName, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard descriptor >= 0 else { throw SandboxError.ioFailure("cannot write \(relative)") }
        var published = false
        defer {
            close(descriptor)
            if !published { _ = unlinkat(destParentFd, tempName, 0) }
        }

        try Self.writeAll(data, to: descriptor, label: relative)
        guard fchmod(descriptor, sourceInfo.st_mode & 0o777) == 0 else {
            throw SandboxError.ioFailure("cannot set permissions on \(relative)")
        }
        guard fsync(descriptor) == 0 else { throw SandboxError.ioFailure("cannot flush \(relative)") }

        // Re-check destination leaf right before atomic renameat.
        if fstatat(destParentFd, leafName, &destinationInfo, AT_SYMLINK_NOFOLLOW) == 0 {
            guard (destinationInfo.st_mode & S_IFMT) == S_IFREG else {
                throw SandboxError.unsafePath(relative)
            }
        } else if errno != ENOENT {
            throw SandboxError.ioFailure("cannot stat \(relative)")
        }

        guard renameat(destParentFd, tempName, destParentFd, leafName) == 0 else {
            throw SandboxError.ioFailure("cannot publish \(relative)")
        }
        published = true
    }

    static func removeFile(origin: String, relative: String) throws {
        try validateRelativePath(relative)
        let components = relative.split(separator: "/")
        guard let leaf = components.last else { throw SandboxError.unsafePath(relative) }
        let leafName = String(leaf)
        let parents = Array(components.dropLast())

        let destParentFd = try openDirectoryNoFollow(
            root: origin,
            components: parents,
            createMissing: false,
            label: relative
        )
        guard destParentFd >= 0 else { return }
        defer { close(destParentFd) }

        var info = stat()
        if fstatat(destParentFd, leafName, &info, AT_SYMLINK_NOFOLLOW) != 0 {
            if errno == ENOENT { return }
            throw SandboxError.ioFailure("cannot stat \(relative)")
        }
        guard (info.st_mode & S_IFMT) == S_IFREG else {
            throw SandboxError.unsafePath(relative)
        }
        guard unlinkat(destParentFd, leafName, 0) == 0 else {
            throw SandboxError.ioFailure("cannot delete \(relative)")
        }
    }

    // MARK: - Discard

    public func discard(sessionId: String) throws {
        guard Self.isValidSessionId(sessionId) else { throw SandboxError.sessionNotFound(sessionId) }
        let directory = sessionsRoot.appendingPathComponent(sessionId, isDirectory: true)
        var info = stat()
        guard lstat(directory.path, &info) == 0 else { return }
        guard (info.st_mode & S_IFMT) == S_IFDIR else {
            throw SandboxError.unsafePath(sessionId)
        }
        do {
            try FileManager.default.removeItem(at: directory)
        } catch {
            throw SandboxError.ioFailure("cannot remove \(directory.path)")
        }
    }

    // MARK: - Cloning

    static func cloneTree(from source: String, to destination: String) throws {
        if clonefile(source, destination, 0) == 0 { return }
        let code = errno
        // Cross-volume and non-APFS destinations cannot clone; copy instead.
        guard code == EXDEV || code == ENOTSUP || code == EOPNOTSUPP else {
            throw SandboxError.ioFailure("clonefile \(source): \(String(cString: strerror(code)))")
        }
        try copyTree(from: source, to: destination)
    }

    static func copyTree(from source: String, to destination: String) throws {
        do {
            try FileManager.default.createDirectory(
                atPath: destination,
                withIntermediateDirectories: false,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            throw SandboxError.ioFailure("cannot create \(destination)")
        }
        let names: [String]
        do {
            names = try FileManager.default.contentsOfDirectory(atPath: source)
        } catch {
            throw SandboxError.ioFailure("cannot list \(source)")
        }
        for name in names.sorted() {
            let sourcePath = source + "/" + name
            let destinationPath = destination + "/" + name
            var info = stat()
            guard lstat(sourcePath, &info) == 0 else { continue }
            switch info.st_mode & S_IFMT {
            case S_IFDIR:
                try copyTree(from: sourcePath, to: destinationPath)
            case S_IFLNK:
                // Copy the link itself; never follow it out of the tree.
                var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
                let length = readlink(sourcePath, &buffer, buffer.count - 1)
                if length > 0 {
                    _ = symlink(buffer, destinationPath)
                }
            case S_IFREG:
                do {
                    try FileManager.default.copyItem(atPath: sourcePath, toPath: destinationPath)
                } catch {
                    throw SandboxError.ioFailure("cannot copy \(sourcePath)")
                }
            default:
                continue
            }
        }
    }

    // MARK: - Hashing

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func sha256File(_ path: String) -> String? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG else { return nil }
        var hasher = SHA256()
        var buffer = [UInt8](repeating: 0, count: 65_536)
        while true {
            let count = buffer.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return read(fd, base, raw.count)
            }
            if count == 0 { break }
            if count < 0 {
                if errno == EINTR { continue }
                return nil
            }
            hasher.update(data: buffer[0..<count])
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    public static func hashTree(root: String, includeGit: Bool) throws -> [String: String] {
        var result: [String: String] = [:]
        try walk(root: root, includeGit: includeGit) { relative, absolute in
            if let hash = sha256File(absolute) { result[relative] = hash }
        }
        return result
    }

    /// Iterative-friendly recursion over regular files. Symlinks are never
    /// followed and `.git` is optionally skipped entirely.
    static func walk(
        root: String,
        includeGit: Bool,
        visit: (String, String) throws -> Void
    ) throws {
        func recurse(_ directory: String, _ relative: String) throws {
            let names: [String]
            do {
                names = try FileManager.default.contentsOfDirectory(atPath: directory)
            } catch {
                throw SandboxError.ioFailure("cannot list \(directory)")
            }
            for name in names.sorted() {
                if !includeGit && name.lowercased() == ".git" { continue }
                let absolute = directory + "/" + name
                let childRelative = relative.isEmpty ? name : relative + "/" + name
                var info = stat()
                guard lstat(absolute, &info) == 0 else { continue }
                switch info.st_mode & S_IFMT {
                case S_IFDIR:
                    try recurse(absolute, childRelative)
                case S_IFREG:
                    try visit(childRelative, absolute)
                default:
                    continue
                }
            }
        }
        try recurse(root, "")
    }

    // MARK: - Secret scanning

    static let secretRules: [(rule: String, pattern: String)] = [
        ("aws_access_key", "(AKIA|ASIA)[0-9A-Z]{16}"),
        ("github_token", "(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
        ("google_api_key", "AIza[0-9A-Za-z_-]{35}"),
        ("gitlab_token", "glpat-[A-Za-z0-9_-]{20,}"),
        ("api_secret_key", "sk-(proj-|ant-)?[A-Za-z0-9_-]{20,}"),
        ("private_key_pem", "-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        ("slack_token", "xox[baprs]-[A-Za-z0-9-]{10,}"),
    ]

    static let scanChunkBytes = 1_048_576
    static let scanOverlapBytes = 4_096

    static func scanSecrets(workspace: String, relativePaths: [String]) throws -> [SecretFinding] {
        let compiled: [(String, NSRegularExpression)] = secretRules.compactMap { entry in
            guard let expression = try? NSRegularExpression(pattern: entry.pattern) else { return nil }
            return (entry.rule, expression)
        }
        var findings: [SecretFinding] = []
        var buffer = [UInt8](repeating: 0, count: scanChunkBytes)

        for relative in relativePaths.sorted() {
            guard let (fd, _) = try? openSourceFileNoFollow(workspace: workspace, relative: relative) else {
                continue
            }
            defer { close(fd) }

            var tailBytes: [UInt8] = []
            var tailStartLine = 1
            var seen = Set<String>()

            while true {
                let count = buffer.withUnsafeMutableBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return -1 }
                    return read(fd, base, raw.count)
                }
                if count == 0 { break }
                if count < 0 {
                    if errno == EINTR { continue }
                    break
                }

                // Sanitize NUL bytes to LF so binary prefixes cannot hide secrets.
                var sanitized = [UInt8]()
                sanitized.reserveCapacity(count)
                for i in 0..<count {
                    let byte = buffer[i]
                    sanitized.append(byte == 0x00 ? 0x0A : byte)
                }

                var combined: [UInt8]
                if tailBytes.isEmpty {
                    combined = sanitized
                } else {
                    combined = tailBytes
                    combined.append(contentsOf: sanitized)
                }

                // Lossy UTF-8 decode ensures invalid byte sequences never blind the scanner.
                let text = String(decoding: combined, as: UTF8.self)
                let lines = text.components(separatedBy: "\n")
                for (index, line) in lines.enumerated() {
                    let lineNumber = tailStartLine + index
                    let range = NSRange(line.startIndex..<line.endIndex, in: line)
                    for (rule, expression) in compiled
                    where expression.firstMatch(in: line, options: [], range: range) != nil {
                        let dedupKey = "\(rule)|\(lineNumber)"
                        if seen.insert(dedupKey).inserted {
                            findings.append(SecretFinding(relativePath: relative, rule: rule, line: lineNumber))
                        }
                    }
                }

                if combined.count <= scanOverlapBytes {
                    tailBytes = combined
                } else {
                    let dropCount = combined.count - scanOverlapBytes
                    var droppedNewlines = 0
                    for i in 0..<dropCount where combined[i] == 0x0A {
                        droppedNewlines += 1
                    }
                    tailStartLine += droppedNewlines
                    tailBytes = Array(combined[dropCount...])
                }
            }
        }
        return findings
    }

    // MARK: - Persistence

    static func writeAll(_ data: Data, to descriptor: Int32, label: String) throws {
        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var written = 0
            while written < rawBuffer.count {
                let result = write(descriptor, base.advanced(by: written), rawBuffer.count - written)
                if result < 0 {
                    if errno == EINTR { continue }
                    throw SandboxError.ioFailure("cannot write \(label)")
                }
                if result == 0 {
                    throw SandboxError.ioFailure("cannot write \(label)")
                }
                written += result
            }
        }
    }

    static func writeManifest(_ manifest: EphemeralSessionManifest, to sessionDir: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard let data = try? encoder.encode(manifest) else {
            throw SandboxError.ioFailure("cannot encode the session manifest")
        }
        let url = sessionDir.appendingPathComponent(Self.manifestName, isDirectory: false)
        let tempPath = sessionDir.path + "/.\(Self.manifestName).\(getpid()).\(UInt32.random(in: 0...UInt32.max)).tmp"
        let descriptor = open(tempPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard descriptor >= 0 else {
            throw SandboxError.ioFailure("cannot write \(url.path)")
        }
        var published = false
        defer {
            close(descriptor)
            if !published { _ = unlink(tempPath) }
        }
        try writeAll(data, to: descriptor, label: url.lastPathComponent)
        guard fchmod(descriptor, 0o600) == 0 else {
            throw SandboxError.ioFailure("cannot set permissions on \(url.path)")
        }
        guard fsync(descriptor) == 0 else {
            throw SandboxError.ioFailure("cannot flush \(url.path)")
        }
        guard rename(tempPath, url.path) == 0 else {
            throw SandboxError.ioFailure("cannot publish \(url.path)")
        }
        published = true
    }
}
