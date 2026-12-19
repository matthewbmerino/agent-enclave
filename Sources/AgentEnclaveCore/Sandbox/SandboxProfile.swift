import Foundation
import Darwin

/// Every way the sandbox layer refuses.
public enum SandboxError: Error, CustomStringConvertible, Equatable {
    case invalidPolicy(String)
    case invalidEscaping(String)
    case invalidPath(String)
    case workspaceRejected(String)
    case sensitivePath(String)
    case unsupportedBackend(String)
    case commandRejected(String)
    case sessionNotFound(String)
    case sessionStatus(String)
    case unsafePath(String)
    case secretsDetected([SecretFinding])
    case diffChangedSinceReview
    case ioFailure(String)
    case executionFailed(String)

    public var description: String {
        switch self {
        case let .invalidPolicy(detail):
            return "policy is invalid — \(detail)"
        case let .invalidEscaping(value):
            return "'\(value)' cannot be represented in a Seatbelt profile"
        case let .invalidPath(path):
            return "'\(path)' is not a usable absolute path"
        case let .workspaceRejected(path):
            return "refusing to sandbox '\(path)': it is the filesystem root, the home directory, or inside a secret store"
        case let .sensitivePath(path):
            return "refusing to operate on '\(path)': it is a secret store"
        case let .unsupportedBackend(backend):
            return "sandbox backend '\(backend)' is not supported"
        case let .commandRejected(argument):
            return "command '\(argument)' cannot start with '-' or contain '='"
        case let .sessionNotFound(id):
            return "no ephemeral session '\(id)'"
        case let .sessionStatus(status):
            return "session is '\(status)', not active"
        case let .unsafePath(path):
            return "refusing to touch '\(path)': it escapes the workspace or is a symlink"
        case let .secretsDetected(findings):
            let described = findings.prefix(3).map { "\($0.relativePath):\($0.line) \($0.rule)" }.joined(separator: ", ")
            return "refusing to promote: \(findings.count) secret(s) detected (\(described))"
        case .diffChangedSinceReview:
            return "refusing to promote: the ephemeral workspace changed since review — run `session diff` again"
        case let .ioFailure(detail):
            return detail
        case let .executionFailed(detail):
            return "could not run the sandbox — \(detail)"
        }
    }
}

/// Turns an `EnclavePolicy` into a Seatbelt profile (SBPL).
///
/// In SBPL the **last matching rule wins**, so the profile is emitted in a
/// deliberate order: deny everything writable, re-open exactly the paths the
/// policy allows, and then hard-deny the secret stores last. That is what makes
/// a `<stateDir>` placed under `/tmp` still unreadable inside the sandbox.
public enum SandboxProfileCompiler {

    /// Always denied, even when a policy tries to open the home directory up.
    public static let sensitiveHomeDirectories: [String] = [
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        ".config/gh",
        ".config/gcloud",
        ".azure",
        ".cache/agent-enclave",
        "Library/Keychains",
        "Library/Safari",
        "Library/Cookies",
        "Library/Application Support/Google/Chrome",
        "Library/Application Support/Arc",
        "Library/Application Support/Firefox",
    ]

    /// Credential files that are always denied, too.
    public static let sensitiveHomeFiles: [String] = [
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        ".env",
        ".env.local",
    ]

    static let allowedDevices = [
        "/dev/null",
        "/dev/zero",
        "/dev/tty",
        "/dev/urandom",
        "/dev/dtracehelper",
    ]

    // MARK: - Secret roots

    public static func sensitiveDirectories(homeDir: String) -> [String] {
        sensitiveHomeDirectories.map { join(homeDir, $0) }
    }

    public static func sensitiveFiles(homeDir: String) -> [String] {
        sensitiveHomeFiles.map { join(homeDir, $0) }
    }

    static func join(_ root: String, _ relative: String) -> String {
        root.hasSuffix("/") ? root + relative : root + "/" + relative
    }

    // MARK: - Escaping

    /// Escapes one SBPL string literal at the Unicode scalar level so combining
    /// marks cannot hide a raw quote or backslash inside a grapheme cluster.
    /// Any ASCII control scalar (0x00...0x1F or 0x7F) is refused outright.
    public static func escapeSBPL(_ value: String) throws -> String {
        var output = ""
        output.unicodeScalars.reserveCapacity(value.unicodeScalars.count + 8)
        for scalar in value.unicodeScalars {
            if scalar.value < 0x20 || scalar.value == 0x7F {
                throw SandboxError.invalidEscaping(value)
            }
            switch scalar.value {
            case 0x5C: // '\'
                output.append("\\\\")
            case 0x22: // '"'
                output.append("\\\"")
            default:
                output.unicodeScalars.append(scalar)
            }
        }
        return output
    }

    // MARK: - Paths

    /// Expands `~`, rejects control characters, and returns both the canonical
    /// lexical path and the `realpath(3)` form so `/var` ↔ `/private/var` and
    /// `/tmp` ↔ `/private/tmp` are both covered by the profile.
    public static func expandAndCanonicalize(_ path: String, homeDir: String) throws -> [String] {
        let expanded = expand(path, homeDir: homeDir)
        guard !expanded.isEmpty else { throw SandboxError.invalidPath(path) }
        for scalar in expanded.unicodeScalars where scalar.value < 0x20 || scalar.value == 0x7F {
            throw SandboxError.invalidPath(path)
        }
        guard expanded.hasPrefix("/") else { throw SandboxError.invalidPath(path) }

        let lexical = (expanded as NSString).standardizingPath
        var forms: [String] = []
        func add(_ candidate: String) {
            guard !candidate.isEmpty, !forms.contains(candidate) else { return }
            forms.append(candidate)
        }
        add(lexical)
        if let resolved = realPathOrAncestor(lexical) { add(resolved) }
        return forms
    }

    static func expand(_ path: String, homeDir: String) -> String {
        if path == "~" { return homeDir }
        if path.hasPrefix("~/") { return homeDir + String(path.dropFirst(1)) }
        return path
    }

    static func realPath(_ path: String) -> String? {
        guard let buffer = realpath(path, nil) else { return nil }
        defer { free(buffer) }
        return String(cString: buffer)
    }

    /// Resolves `realpath(3)` directly when `path` exists, or resolves the
    /// nearest existing ancestor and re-appends the remaining suffix so
    /// not-yet-created paths under `/tmp` or `/var` still get their `/private`
    /// form in SBPL.
    static func realPathOrAncestor(_ path: String) -> String? {
        if let direct = realPath(path) { return direct }
        var current = path
        var suffix: [String] = []
        while current != "/" && !current.isEmpty {
            let name = (current as NSString).lastPathComponent
            let parent = (current as NSString).deletingLastPathComponent
            if parent == current { break }
            suffix.append(name)
            current = parent
            if let resolvedParent = realPath(current) {
                let tail = suffix.reversed().joined(separator: "/")
                return resolvedParent == "/" ? "/" + tail : resolvedParent + "/" + tail
            }
        }
        return nil
    }

    public static func isWithin(_ path: String, _ root: String) -> Bool {
        path == root || path.hasPrefix(root.hasSuffix("/") ? root : root + "/")
    }

    static func isWithinCaseInsensitive(_ path: String, _ root: String) -> Bool {
        let lp = path.lowercased()
        let lr = root.lowercased()
        return lp == lr || lp.hasPrefix(lr.hasSuffix("/") ? lr : lr + "/")
    }

    // MARK: - Compile

    public static func compile(
        policy: EnclavePolicy,
        workspacePath: String,
        tempDir: String,
        stateDir: String,
        homeDir: String,
        brokerPort: UInt16? = nil,
        originPath: String? = nil,
        additionalDeniedPaths: [String] = [],
        allowedWorkspaceWriteSubpaths: [String] = []
    ) throws -> String {
        do {
            try policy.validate()
        } catch {
            throw SandboxError.invalidPolicy("\(error)")
        }
        guard policy.sandbox.backend == "seatbelt" || policy.sandbox.backend == "auto" else {
            throw SandboxError.unsupportedBackend(policy.sandbox.backend)
        }

        let homeForms = try expandAndCanonicalize(homeDir, homeDir: homeDir)
        guard let home = homeForms.first else { throw SandboxError.invalidPath(homeDir) }

        let workspaceForms = try expandAndCanonicalize(workspacePath, homeDir: home)
        guard !workspaceForms.isEmpty else {
            throw SandboxError.invalidPath(workspacePath)
        }
        let tempForms = try expandAndCanonicalize(tempDir, homeDir: home)
        let stateForms = try expandAndCanonicalize(stateDir, homeDir: home)

        // Identify whether `workspacePath` is a legitimate ephemeral clone
        // `<stateDir>/sessions/<validId>/workspace` with a real sibling manifest.
        let ephemeralSession = validatedEphemeralSession(
            workspaceForms: workspaceForms,
            stateForms: stateForms
        )
        let ephemeralSessionId = ephemeralSession?.sessionId

        // Collect all canonical forms of sensitive secret directories and files.
        var sensitiveDirForms: [String] = []
        for directory in sensitiveDirectories(homeDir: home) {
            sensitiveDirForms.append(contentsOf: try expandAndCanonicalize(directory, homeDir: home))
        }
        var sensitiveFileForms: [String] = []
        for file in sensitiveFiles(homeDir: home) {
            sensitiveFileForms.append(contentsOf: try expandAndCanonicalize(file, homeDir: home))
        }

        // Fail closed on a workspace that is `/` or `$HOME`, inside any
        // sensitive secret store or the enclave's own state, OR an ancestor of
        // any sensitive directory, sensitive file, or stateDir (e.g. ~/Library, ~/.config).
        let forbiddenSubtrees = sensitiveDirForms + sensitiveFileForms + stateForms
        for form in workspaceForms {
            guard form != "/", !homeForms.contains(form) else {
                throw SandboxError.workspaceRejected(workspacePath)
            }
            for homeForm in homeForms where isWithin(homeForm, form) {
                throw SandboxError.workspaceRejected(workspacePath)
            }
            if ephemeralSessionId != nil {
                // Even for an ephemeral session workspace, never allow it inside
                // or an ancestor of non-state sensitive directories (e.g. ~/.ssh, ~/.aws).
                for root in sensitiveDirForms + sensitiveFileForms {
                    let rootIsState = stateForms.contains { isWithin(root, $0) || isWithin($0, root) }
                    if !rootIsState && (isWithin(form, root) || isWithin(root, form)) {
                        throw SandboxError.workspaceRejected(workspacePath)
                    }
                }
            } else {
                for root in forbiddenSubtrees where isWithin(form, root) || isWithin(root, form) {
                    throw SandboxError.workspaceRejected(workspacePath)
                }
            }
        }
        // A workspace that contains the state directory would expose the audit
        // chain, keys and manifests to the child.
        for form in workspaceForms {
            for state in stateForms where isWithin(state, form) {
                throw SandboxError.workspaceRejected(workspacePath)
            }
        }

        var rules: [String] = []
        rules.append("(version 1)")
        rules.append("(allow default)")
        rules.append("(deny file-write*)")

        // 1. Re-open writes: the run's private temp dir, the device nodes every
        //    process expects, and (only when the policy says so) the workspace.
        var writeFilters: [String] = []
        for form in tempForms {
            writeFilters.append(try filter("subpath", form))
        }
        for device in allowedDevices {
            writeFilters.append(try filter("literal", device))
        }
        writeFilters.append(#"(regex #"^/dev/fd/")"#)
        rules.append("(allow file-write* " + writeFilters.joined(separator: " ") + ")")

        var normalizedWriteSubpaths: [String] = []
        for rawSubpath in allowedWorkspaceWriteSubpaths {
            guard let normalized = CapabilityAttenuator.normalizeRelativePath(rawSubpath) else {
                throw SandboxError.unsafePath(rawSubpath)
            }
            if !normalizedWriteSubpaths.contains(normalized) {
                normalizedWriteSubpaths.append(normalized)
            }
        }

        func workspaceWriteFilters() throws -> [String] {
            var filters: [String] = []
            var seenFilters = Set<String>()
            if normalizedWriteSubpaths.isEmpty {
                for form in workspaceForms {
                    let rendered = try filter("subpath", form)
                    if seenFilters.insert(rendered).inserted {
                        filters.append(rendered)
                    }
                }
                return filters
            }
            for subpath in normalizedWriteSubpaths {
                let components = subpath.split(separator: "/")
                for wsForm in workspaceForms {
                    // Walk every component under this workspace root with `lstat(2)` so
                    // an intra-workspace symlink (e.g. `Sources/escape -> ..` or
                    // `Sources/hooks -> ../.git/hooks`) fails closed immediately.
                    var walked = wsForm
                    for component in components {
                        walked = join(walked, String(component))
                        var st = stat()
                        if lstat(walked, &st) == 0 {
                            if (st.st_mode & S_IFMT) == S_IFLNK {
                                throw SandboxError.unsafePath(subpath)
                            }
                        } else if errno == ENOENT || errno == ENOTDIR {
                            break
                        } else {
                            throw SandboxError.unsafePath(subpath)
                        }
                    }

                    let candidate = join(wsForm, subpath)
                    let expandedForms = try expandAndCanonicalize(candidate, homeDir: home)
                    for expanded in expandedForms {
                        let exactSubpathMatch = workspaceForms.contains { form in
                            expanded.lowercased() == join(form, subpath).lowercased()
                        }
                        guard exactSubpathMatch else {
                            throw SandboxError.unsafePath(subpath)
                        }
                        if ephemeralSessionId != nil {
                            for root in sensitiveDirForms + sensitiveFileForms {
                                let rootIsState = stateForms.contains { isWithin(root, $0) || isWithin($0, root) }
                                if !rootIsState && (isWithin(expanded, root) || isWithin(root, expanded)) {
                                    throw SandboxError.unsafePath(subpath)
                                }
                            }
                        } else {
                            for root in forbiddenSubtrees where isWithin(expanded, root) || isWithin(root, expanded) {
                                throw SandboxError.unsafePath(subpath)
                            }
                        }
                        let rendered = try filter("subpath", expanded)
                        if seenFilters.insert(rendered).inserted {
                            filters.append(rendered)
                        }
                    }
                }
            }
            return filters
        }

        if policy.filesystem.allowWorkspaceWrite && ephemeralSessionId == nil {
            let filters = try workspaceWriteFilters()
            if !filters.isEmpty {
                rules.append("(allow file-write* " + filters.joined(separator: " ") + ")")
            }
        }

        if !policy.filesystem.additionalWritePaths.isEmpty {
            var filters: [String] = []
            for path in policy.filesystem.additionalWritePaths {
                let extraForms = try expandAndCanonicalize(path, homeDir: home)
                for form in extraForms {
                    guard form != "/", !homeForms.contains(form) else {
                        throw SandboxError.sensitivePath(path)
                    }
                    for homeForm in homeForms where isWithin(homeForm, form) {
                        throw SandboxError.sensitivePath(path)
                    }
                    for root in forbiddenSubtrees where isWithin(form, root) || isWithin(root, form) {
                        throw SandboxError.sensitivePath(path)
                    }
                    filters.append(try filter("subpath", form))
                }
            }
            if !filters.isEmpty {
                rules.append("(allow file-write* " + filters.joined(separator: " ") + ")")
            }
        }

        // 2. Hard denies, emitted after general allows so nothing above can
        //    re-open them. The state directory is in this block on purpose: it
        //    must stay unreadable even when it lives under a writable /tmp.
        var denyFilters: [String] = []
        var seen = Set<String>()
        func deny(_ operation: String, _ value: String) throws {
            let rendered = try filter(operation, value)
            guard seen.insert(rendered).inserted else { return }
            denyFilters.append(rendered)
        }

        for form in sensitiveDirForms {
            try deny("subpath", form)
        }
        for form in sensitiveFileForms {
            try deny("literal", form)
        }
        for form in stateForms {
            try deny("subpath", form)
        }
        for path in additionalDeniedPaths {
            for form in try expandAndCanonicalize(path, homeDir: home) {
                try deny("literal", form)
            }
        }
        if ephemeralSessionId == nil {
            for path in policy.filesystem.deniedReadPaths {
                for form in try expandAndCanonicalize(path, homeDir: home) {
                    try deny("subpath", form)
                    try deny("literal", form)
                }
            }
        }
        if !denyFilters.isEmpty {
            rules.append("(deny file-read* file-write* " + denyFilters.joined(separator: " ") + ")")
        }

        // 2b. For a validated ephemeral session workspace inside
        //     `<stateDir>/sessions/<id>/workspace`, re-open ONLY the clone
        //     workspace subtree (and parent metadata for getcwd/traversal) while
        //     keeping `keys/`, `secrets/`, `audit.jsonl`, `manifest.json`, and
        //     other sessions strictly denied. Remap any `deniedReadPaths` that
        //     live inside the origin workspace onto the ephemeral clone too.
        if let sessionId = ephemeralSessionId {
            var metaFilters: [String] = []
            var seenMeta = Set<String>()
            for stateForm in stateForms {
                for ancestor in [
                    stateForm,
                    join(stateForm, "sessions"),
                    join(stateForm, "sessions/\(sessionId)"),
                ] {
                    let rendered = try filter("literal", ancestor)
                    if seenMeta.insert(rendered).inserted {
                        metaFilters.append(rendered)
                    }
                }
            }
            if !metaFilters.isEmpty {
                rules.append("(allow file-read-metadata " + metaFilters.joined(separator: " ") + ")")
            }
            var wsFilters: [String] = []
            for form in workspaceForms {
                wsFilters.append(try filter("subpath", form))
            }
            rules.append("(allow file-read* " + wsFilters.joined(separator: " ") + ")")
            if policy.filesystem.allowWorkspaceWrite {
                let writeSubpathFilters = try workspaceWriteFilters()
                if !writeSubpathFilters.isEmpty {
                    rules.append("(allow file-write* " + writeSubpathFilters.joined(separator: " ") + ")")
                }
            }
            if !policy.filesystem.deniedReadPaths.isEmpty {
                var originForms: [String] = []
                if let effectiveOrigin = originPath ?? ephemeralSession?.manifestOriginPath {
                    originForms = (try? expandAndCanonicalize(effectiveOrigin, homeDir: home)) ?? []
                }
                var extraDeny: [String] = []
                var seenExtra = Set<String>()
                func addExtraDeny(_ operation: String, _ value: String) throws {
                    let rendered = try filter(operation, value)
                    if seenExtra.insert(rendered).inserted {
                        extraDeny.append(rendered)
                    }
                }
                for path in policy.filesystem.deniedReadPaths {
                    for deniedForm in try expandAndCanonicalize(path, homeDir: home) {
                        try addExtraDeny("subpath", deniedForm)
                        try addExtraDeny("literal", deniedForm)
                        for originForm in originForms where isWithin(deniedForm, originForm) {
                            let prefix = originForm.hasSuffix("/") ? originForm : originForm + "/"
                            let suffix = deniedForm == originForm ? "" : String(deniedForm.dropFirst(prefix.count))
                            for wsForm in workspaceForms {
                                let remapped = suffix.isEmpty ? wsForm : join(wsForm, suffix)
                                try addExtraDeny("subpath", remapped)
                                try addExtraDeny("literal", remapped)
                            }
                        }
                    }
                }
                if !extraDeny.isEmpty {
                    rules.append("(deny file-read* file-write* " + extraDeny.joined(separator: " ") + ")")
                }
            }
        }

        // 3. Network.
        switch policy.network.mode {
        case .off:
            rules.append("(deny network*)")
            rules.append(#"(deny mach-lookup (global-name "com.apple.dnssd.service") (global-name "com.apple.SystemConfiguration.DNSConfiguration"))"#)
        case .broker:
            rules.append("(deny network*)")
            if let port = brokerPort {
                // Seatbelt only accepts `*` or `localhost` in `(remote tcp ...)`
                // filters; `localhost:<port>` permits both 127.0.0.1 and ::1.
                rules.append("(allow network-outbound (remote tcp \"localhost:\(port)\"))")
            }
        case .unrestricted:
            break
        }

        return rules.joined(separator: "\n") + "\n"
    }

    /// Validates that `workspacePath` is a usable directory that is not `/`,
    /// `$HOME`, an ancestor of `$HOME`, inside a secret store, or an ancestor
    /// of any secret store (while permitting legitimate ephemeral session clones).
    /// Returns the canonical resolved workspace path.
    public static func validateWorkspace(
        _ workspacePath: String,
        homeDir: String,
        stateDir: String
    ) throws -> String {
        let homeForms = try expandAndCanonicalize(homeDir, homeDir: homeDir)
        guard let home = homeForms.first else { throw SandboxError.invalidPath(homeDir) }
        let workspaceForms = try expandAndCanonicalize(workspacePath, homeDir: home)
        guard let primary = workspaceForms.first else {
            throw SandboxError.invalidPath(workspacePath)
        }
        let stateForms = try expandAndCanonicalize(stateDir, homeDir: home)
        let ephemeralSession = validatedEphemeralSession(
            workspaceForms: workspaceForms,
            stateForms: stateForms
        )

        var sensitiveDirForms: [String] = []
        for directory in sensitiveDirectories(homeDir: home) {
            sensitiveDirForms.append(contentsOf: try expandAndCanonicalize(directory, homeDir: home))
        }
        var sensitiveFileForms: [String] = []
        for file in sensitiveFiles(homeDir: home) {
            sensitiveFileForms.append(contentsOf: try expandAndCanonicalize(file, homeDir: home))
        }

        let forbiddenSubtrees = sensitiveDirForms + sensitiveFileForms + stateForms
        for form in workspaceForms {
            guard form != "/", !homeForms.contains(form) else {
                throw SandboxError.workspaceRejected(workspacePath)
            }
            for homeForm in homeForms where isWithin(homeForm, form) {
                throw SandboxError.workspaceRejected(workspacePath)
            }
            if ephemeralSession != nil {
                for root in sensitiveDirForms + sensitiveFileForms {
                    let rootIsState = stateForms.contains { isWithin(root, $0) || isWithin($0, root) }
                    if !rootIsState && (isWithin(form, root) || isWithin(root, form)) {
                        throw SandboxError.workspaceRejected(workspacePath)
                    }
                }
            } else {
                for root in forbiddenSubtrees where isWithin(form, root) || isWithin(root, form) {
                    throw SandboxError.workspaceRejected(workspacePath)
                }
            }
        }
        return realPath(primary) ?? primary
    }

    static func validatedEphemeralSession(
        workspaceForms: [String],
        stateForms: [String]
    ) -> (sessionId: String, manifestOriginPath: String?)? {
        for stateForm in stateForms {
            let prefix = join(stateForm, "sessions") + "/"
            for wsForm in workspaceForms where wsForm.hasPrefix(prefix) {
                let tail = String(wsForm.dropFirst(prefix.count))
                let parts = tail.split(separator: "/", omittingEmptySubsequences: false)
                guard parts.count == 2,
                      parts[1] == EphemeralWorkspaceStore.workspaceName else {
                    continue
                }
                let sessionId = String(parts[0])
                guard EphemeralWorkspaceStore.isValidSessionId(sessionId) else { continue }
                let manifestPath = join(stateForm, "sessions/\(sessionId)/\(EphemeralWorkspaceStore.manifestName)")
                var manifestInfo = stat()
                var wsInfo = stat()
                guard lstat(manifestPath, &manifestInfo) == 0,
                      (manifestInfo.st_mode & S_IFMT) == S_IFREG,
                      lstat(wsForm, &wsInfo) == 0,
                      (wsInfo.st_mode & S_IFMT) == S_IFDIR else {
                    continue
                }
                var manifestOrigin: String?
                if let data = try? Data(contentsOf: URL(fileURLWithPath: manifestPath)),
                   let manifest = try? JSONDecoder().decode(EphemeralSessionManifest.self, from: data),
                   manifest.sessionId == sessionId {
                    manifestOrigin = manifest.originPath
                }
                return (sessionId, manifestOrigin)
            }
        }
        return nil
    }

    static func filter(_ operation: String, _ value: String) throws -> String {
        "(\(operation) \"\(try escapeSBPL(value))\")"
    }
}
