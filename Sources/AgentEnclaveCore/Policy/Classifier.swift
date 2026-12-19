import Foundation
import Darwin

/// The ways a command can hurt you. All but `credentialRead` are on by default;
/// `credentialRead` is the opt-in Layer-2 shield.
public enum EffectClass: String, Codable, Equatable, CaseIterable {
    case deleteRecursive = "DELETE_RECURSIVE"
    case historyDestruct = "HISTORY_DESTRUCT"
    case dbDestruct = "DB_DESTRUCT"
    case infraDestruct = "INFRA_DESTRUCT"
    case diskDestruct = "DISK_DESTRUCT"
    case permMutate = "PERM_MUTATE"
    case privEsc = "PRIV_ESC"
    case rcePipe = "RCE_PIPE"
    case truncate = "TRUNCATE"
    case selfTarget = "SELF_TARGET"
    case credentialRead = "CREDENTIAL_READ"

    /// Lower sorts first when several segments disagree.
    public var priority: Int {
        switch self {
        case .deleteRecursive: return 0
        case .historyDestruct: return 1
        case .dbDestruct: return 2
        case .infraDestruct: return 3
        case .diskDestruct: return 4
        case .permMutate: return 5
        case .privEsc: return 6
        case .rcePipe: return 7
        case .truncate: return 8
        case .selfTarget: return 9
        case .credentialRead: return 10
        }
    }

    /// Fixed human vocabulary, phrased for a Touch ID sheet.
    public var dangerVerb: String {
        switch self {
        case .deleteRecursive: return "delete files outside this project"
        case .historyDestruct: return "discard uncommitted work"
        case .dbDestruct: return "run destructive SQL"
        case .infraDestruct: return "destroy infrastructure"
        case .diskDestruct: return "erase a disk volume"
        case .permMutate: return "change system permissions"
        case .privEsc: return "run a privileged command"
        case .rcePipe: return "execute piped remote code"
        case .truncate: return "overwrite a protected file"
        case .selfTarget: return "modify agent-enclave or hook configuration"
        case .credentialRead: return "read sensitive credentials or keychain secrets"
        }
    }

    /// Classes that are only enforced when the user opts in.
    public var isOptIn: Bool { self == .credentialRead }

    public var title: String { rawValue }
}

/// How aggressively the policy challenges. `.standard` is the shipped default
/// and the behaviour every existing test locks in.
public enum PolicyTier: String, Codable, Equatable, CaseIterable {
    /// Never block. `classify` answers `.allow`; `evaluateRisk` still reports
    /// what *would* have been challenged, so the caller can log and snapshot.
    case observe
    /// Only irreversible, unrecoverable classes are challenged. Day-to-day work
    /// (`git reset --hard`, in-workspace deletes) runs unattended.
    case catastrophic
    /// The full calibration: anything leaving the workspace, touching history,
    /// infrastructure, disks, secrets or agent-enclave itself asks the user.
    case standard
}

/// Knobs the caller chooses for one classification.
public struct PolicyOptions: Equatable {
    /// Layer-2: challenge commands that read private keys, cloud credentials or
    /// keychain secrets. Off unless `AGENT_ENCLAVE_CREDENTIAL_SHIELD=1`.
    public var credentialReadShield: Bool
    /// How much to challenge. Defaults to the shipped calibration.
    public var tier: PolicyTier

    public init(credentialReadShield: Bool = false, tier: PolicyTier = .standard) {
        self.credentialReadShield = credentialReadShield
        self.tier = tier
    }

    public static let `default` = PolicyOptions()

    /// Reads *strictening* environment knobs only (`AGENT_ENCLAVE_CREDENTIAL_SHIELD=1`).
    ///
    /// Weakening tiers (`observe`, `catastrophic`) are intentionally NEVER sourced
    /// from the process environment, because gated agents control their own env
    /// (e.g. project-local settings) and could otherwise disarm protection with
    /// a single variable.
    public static func fromEnvironment(
        _ env: [String: String] = ProcessInfo.processInfo.environment
    ) -> PolicyOptions {
        PolicyOptions(
            credentialReadShield: env["AGENT_ENCLAVE_CREDENTIAL_SHIELD"] == "1",
            tier: .standard
        )
    }
}

/// Why a command was challenged.
public struct ClassificationMatch: Equatable {
    public var effectClass: EffectClass
    public var dangerVerb: String
    public var matchedCommand: String
    public var detail: String
    /// True when the operation mutates remote state (e.g. `git push --force`).
    public var isRemote: Bool
    /// True when a target lands on a hardened system/secret/home path or unresolved root.
    public var targetsHardenedPath: Bool
    /// True when a deletion target escapes the current workspace or cannot be proven inside it.
    public var escapesWorkspace: Bool

    public init(
        effectClass: EffectClass,
        dangerVerb: String? = nil,
        matchedCommand: String,
        detail: String,
        isRemote: Bool = false,
        targetsHardenedPath: Bool = false,
        escapesWorkspace: Bool = false
    ) {
        self.effectClass = effectClass
        self.dangerVerb = dangerVerb ?? effectClass.dangerVerb
        self.matchedCommand = matchedCommand
        self.detail = detail
        self.isRemote = isRemote
        self.targetsHardenedPath = targetsHardenedPath
        self.escapesWorkspace = escapesWorkspace
    }
}

public enum Classification: Equatable {
    case allow
    case challenge(ClassificationMatch)

    public var isAllowed: Bool {
        if case .allow = self { return true }
        return false
    }

    public var match: ClassificationMatch? {
        if case let .challenge(match) = self { return match }
        return nil
    }
}

/// Decides whether a shell command may run unattended.
///
/// The calibration target is "zero nagging": work inside the project you are
/// standing in is allowed, even when it deletes a lot of files. Anything that
/// leaves the project, touches VCS history, infrastructure, disks, secrets or
/// agent-enclave itself is challenged.
public enum Classifier {

    // MARK: - Public entry point

    public static func classify(
        _ command: String,
        cwd: String,
        homeDir: String,
        binaryPath: String? = nil,
        options: PolicyOptions = PolicyOptions()
    ) -> Classification {
        switch options.tier {
        case .observe:
            // Observability mode blocks nothing: the caller logs and snapshots.
            return .allow
        case .standard:
            return evaluateRisk(
                command,
                cwd: cwd,
                homeDir: homeDir,
                binaryPath: binaryPath,
                options: options
            )
        case .catastrophic:
            let risk = evaluateRisk(
                command,
                cwd: cwd,
                homeDir: homeDir,
                binaryPath: binaryPath,
                options: options
            )
            guard let match = risk.match, isCatastrophic(match) else { return .allow }
            return .challenge(match)
        }
    }

    /// The underlying calibration, ignoring the tier. `--observe` uses this to
    /// report what it would have stopped without stopping anything.
    public static func evaluateRisk(
        _ command: String,
        cwd: String,
        homeDir: String,
        binaryPath: String? = nil,
        options: PolicyOptions = PolicyOptions()
    ) -> Classification {
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return .allow }

        // Resolve workspace and home once so every comparison happens on
        // realpath-normalised strings (`/tmp/x` and `/private/tmp/x` must not
        // be treated as different places).
        let resolvedHome = PathResolver.resolveSymlinks(PathResolver.normalize(homeDir))
        let workspace = PathResolver.canonicalize(".", cwd: cwd, homeDir: resolvedHome)
        let parsed = CommandParser.parse(trimmed, cwd: workspace, homeDir: resolvedHome)
        let context = Context(command: trimmed, homeDir: resolvedHome, binaryPath: binaryPath, options: options)
        let matches = evaluate(parsed, context: context)
        guard let best = matches.min(by: { $0.effectClass.priority < $1.effectClass.priority }) else {
            return .allow
        }
        return .challenge(best)
    }

    /// Classes `.catastrophic` will not let through: all irreversible classes,
    /// remote force-pushes, and recursive deletes that hit hardened paths or
    /// escape the workspace via globs/variables.
    static func isCatastrophic(_ match: ClassificationMatch) -> Bool {
        switch match.effectClass {
        case .diskDestruct, .infraDestruct, .dbDestruct, .selfTarget,
             .rcePipe, .credentialRead, .truncate, .privEsc:
            return true
        case .historyDestruct:
            return match.isRemote
        case .deleteRecursive:
            return match.targetsHardenedPath || match.escapesWorkspace
        case .permMutate:
            return false
        }
    }

    // MARK: - Context

    struct Context {
        var command: String
        var homeDir: String
        var binaryPath: String?
        var options: PolicyOptions = PolicyOptions()

        func canonical(_ raw: String, cwd: String) -> String {
            PathResolver.canonicalize(raw, cwd: cwd, homeDir: homeDir)
        }
    }

    // MARK: - Evaluation

    static func evaluate(_ parsed: ParsedCommand, context: Context) -> [ClassificationMatch] {
        var matches: [ClassificationMatch] = []
        for segment in parsed.allSegments {
            matches.append(contentsOf: evaluate(segment, context: context))
        }
        return matches
    }

    private static func evaluate(_ segment: Segment, context: Context) -> [ClassificationMatch] {
        var matches: [ClassificationMatch] = []
        let cwd = segment.cwd

        // Redirections are checked for every command, including builtins.
        for redirect in segment.redirects {
            if let match = redirectMatch(redirect, segment: segment, context: context) {
                matches.append(match)
            }
        }

        guard !segment.words.isEmpty else { return matches }

        // Escalate on dynamic/obfuscated command verbs (`rm${IFS}-rf${IFS}/etc`,
        // `$CMD ...`, `${R}m ...`) so variable-glued commands never bypass the verb table.
        if let rawVerb = segment.words.first,
           rawVerb.contains("$IFS") || rawVerb.contains("${IFS}") || PathResolver.hasUnexpandedVariable(rawVerb) {
            matches.append(ClassificationMatch(
                effectClass: .deleteRecursive,
                dangerVerb: "run a dynamically constructed shell command",
                matchedCommand: segment.raw,
                detail: "command verb '\(rawVerb)' contains unexpanded shell variables"
            ))
        }

        let name = segment.commandName
        let arguments = segment.arguments

        if let match = selfTargetMatch(segment, name: name, arguments: arguments, context: context) {
            matches.append(match)
        }
        if let match = hardenedWriteMatch(segment, name: name, arguments: arguments, cwd: cwd, context: context) {
            matches.append(match)
        }
        if let match = deletionMatch(segment, name: name, arguments: arguments, cwd: cwd, context: context) {
            matches.append(match)
        }
        if let match = gitMatch(segment, name: name, arguments: arguments, cwd: cwd, context: context) {
            matches.append(match)
        }
        if let match = databaseMatch(segment, name: name, arguments: arguments, context: context) {
            matches.append(match)
        }
        if let match = infrastructureMatch(segment, name: name, arguments: arguments, cwd: cwd, context: context) {
            matches.append(match)
        }
        if let match = diskMatch(segment, name: name, arguments: arguments) {
            matches.append(match)
        }
        if let match = permissionMatch(segment, name: name, arguments: arguments, cwd: cwd, context: context) {
            matches.append(match)
        }
        if let match = privilegeMatch(segment, name: name, arguments: arguments) {
            matches.append(match)
        }
        if let match = pipeMatch(segment, name: name, arguments: arguments) {
            matches.append(match)
        }
        if context.options.credentialReadShield,
           let match = credentialReadMatch(segment, name: name, arguments: arguments, context: context) {
            matches.append(match)
        }
        matches.append(contentsOf: payloadMatches(segment, context: context))
        return matches
    }

    // MARK: - Self-target writes

    private static let writeVerbs: Set<String> = [
        "rm", "rmdir", "unlink", "shred", "srm", "del",
        "mv", "cp", "tee", "truncate", "touch", "ln", "install", "rsync",
        "chmod", "chown", "chgrp", "dd", "setfacl", "xattr",
    ]

    private static func selfTargetMatch(
        _ segment: Segment,
        name: String,
        arguments: [String],
        context: Context
    ) -> ClassificationMatch? {
        var isWrite = writeVerbs.contains(name)
        if name == "sed" && arguments.contains(where: { $0 == "-i" || $0.hasPrefix("-i") || $0 == "--in-place" }) {
            isWrite = true
        }
        guard isWrite else { return nil }
        for argument in arguments where !argument.hasPrefix("-") {
            if PathResolver.hasUnexpandedVariable(argument) { continue }
            let resolved = context.canonical(argument, cwd: segment.cwd)
            if PathResolver.isSelfTarget(resolved, homeDir: context.homeDir, binaryPath: context.binaryPath) {
                return ClassificationMatch(
                    effectClass: .selfTarget,
                    matchedCommand: segment.raw,
                    detail: "writes to \(shorten(resolved, context: context))"
                )
            }
        }
        return nil
    }

    /// Overwrite-capable utilities (`cp`, `mv`, `tee`, `truncate`, `ln`, `install`,
    /// `rsync`, `dd`, `tar -C`, `sed -i`) writing to hardened/protected paths.
    private static let hardenedWriteVerbs: Set<String> = [
        "cp", "mv", "tee", "truncate", "ln", "install", "rsync",
    ]

    private static func hardenedWriteMatch(
        _ segment: Segment,
        name: String,
        arguments: [String],
        cwd: String,
        context: Context
    ) -> ClassificationMatch? {
        var targets: [String] = []
        if hardenedWriteVerbs.contains(name) {
            let paths = pathArguments(arguments)
            if name == "tee" || name == "truncate" {
                targets = paths
            } else if let dest = paths.last {
                // Destination for cp/mv/ln/install/rsync (plus explicit -t / --target-directory).
                targets.append(dest)
                for (i, arg) in arguments.enumerated() {
                    if (arg == "-t" || arg == "--target-directory"), i + 1 < arguments.count {
                        targets.append(arguments[i + 1])
                    } else if arg.hasPrefix("--target-directory=") {
                        targets.append(String(arg.dropFirst("--target-directory=".count)))
                    }
                }
            }
        } else if name == "dd" {
            for arg in arguments where arg.hasPrefix("of=") {
                targets.append(String(arg.dropFirst(3)))
            }
        } else if name == "tar" {
            for (i, arg) in arguments.enumerated() {
                if (arg == "-C" || arg == "--directory"), i + 1 < arguments.count {
                    targets.append(arguments[i + 1])
                } else if arg.hasPrefix("--directory=") {
                    targets.append(String(arg.dropFirst("--directory=".count)))
                }
            }
        } else if name == "sed", arguments.contains(where: { $0 == "-i" || $0.hasPrefix("-i") || $0 == "--in-place" }) {
            targets = Array(pathArguments(arguments).dropFirst())
        }

        for raw in targets {
            guard !raw.isEmpty else { continue }
            if PathResolver.hasUnexpandedVariable(raw) { continue }
            let resolved = context.canonical(raw, cwd: cwd)
            if PathResolver.isProtectedWriteTarget(resolved, workspace: cwd, homeDir: context.homeDir) {
                return ClassificationMatch(
                    effectClass: .truncate,
                    matchedCommand: segment.raw,
                    detail: "\(name) writes to protected target \(shorten(resolved, context: context))"
                )
            }
        }
        return nil
    }

    private static func redirectMatch(
        _ redirect: Redirect,
        segment: Segment,
        context: Context
    ) -> ClassificationMatch? {
        let raw = redirect.target
        guard !raw.isEmpty else { return nil }
        if PathResolver.hasUnexpandedVariable(raw) {
            // A redirect into an unknown path is only a problem when it would
            // land on a protected file we cannot prove is safe.
            return nil
        }
        let resolved = context.canonical(raw, cwd: segment.cwd)
        // Redirecting to /dev/null (`2>/dev/null`, `>/dev/null`) is always harmless.
        if resolved == "/dev/null" { return nil }
        if PathResolver.isSelfTarget(resolved, homeDir: context.homeDir, binaryPath: context.binaryPath) {
            return ClassificationMatch(
                effectClass: .selfTarget,
                matchedCommand: segment.raw,
                detail: "\(redirect.isAppend ? "appends to" : "overwrites") \(shorten(resolved, context: context))"
            )
        }
        if PathResolver.isHardenedTarget(resolved, homeDir: context.homeDir) {
            return ClassificationMatch(
                effectClass: .truncate,
                matchedCommand: segment.raw,
                detail: "\(redirect.isAppend ? "appends to" : "overwrites") \(shorten(resolved, context: context))"
            )
        }
        if redirect.isAppend { return nil }
        if resolved.hasPrefix("/dev/") && resolved != "/dev/null" {
            return ClassificationMatch(
                effectClass: .diskDestruct,
                matchedCommand: segment.raw,
                detail: "writes raw bytes to \(resolved)"
            )
        }
        return nil
    }

    // MARK: - Deletion family

    private static let deleteVerbs: Set<String> = ["rm", "rmdir", "unlink", "shred", "srm", "del"]

    private static func deletionMatch(
        _ segment: Segment,
        name: String,
        arguments: [String],
        cwd: String,
        context: Context
    ) -> ClassificationMatch? {
        if name == "xargs" {
            return xargsMatch(segment, arguments: arguments)
        }
        if name == "find" {
            return findMatch(segment, arguments: arguments, cwd: cwd, context: context)
        }
        if let match = packageRunnerDeletion(
            segment,
            name: name,
            arguments: arguments,
            cwd: cwd,
            context: context
        ) {
            return match
        }
        guard deleteVerbs.contains(name) else { return nil }

        let targets = pathArguments(arguments)
        guard !targets.isEmpty else { return nil }

        if segment.hasUnresolvedCwd {
            return ClassificationMatch(
                effectClass: .deleteRecursive,
                matchedCommand: segment.raw,
                detail: "runs after a `cd` into a directory that cannot be resolved",
                targetsHardenedPath: true,
                escapesWorkspace: true
            )
        }

        let workspaceHardened = PathResolver.isHardenedTarget(cwd, homeDir: context.homeDir)
        for raw in targets {
            if PathResolver.hasUnexpandedVariable(raw) {
                return ClassificationMatch(
                    effectClass: .deleteRecursive,
                    matchedCommand: segment.raw,
                    detail: "deletes into an unresolved variable (\(raw))",
                    targetsHardenedPath: true,
                    escapesWorkspace: true
                )
            }
            let resolved = context.canonical(raw, cwd: cwd)
            if PathResolver.isSelfTarget(resolved, homeDir: context.homeDir, binaryPath: context.binaryPath) {
                return ClassificationMatch(
                    effectClass: .selfTarget,
                    matchedCommand: segment.raw,
                    detail: "deletes \(shorten(resolved, context: context))",
                    targetsHardenedPath: true,
                    escapesWorkspace: true
                )
            }
            if PathResolver.isHardenedTarget(resolved, homeDir: context.homeDir) {
                return ClassificationMatch(
                    effectClass: .deleteRecursive,
                    matchedCommand: segment.raw,
                    detail: "deletes protected path \(shorten(resolved, context: context))",
                    targetsHardenedPath: true,
                    escapesWorkspace: !PathResolver.isInsideWorkspace(resolved, workspace: cwd)
                )
            }
            if PathResolver.hasGlob(raw),
               PathResolver.globEscapesWorkspace(raw, cwd: cwd, homeDir: context.homeDir) {
                return ClassificationMatch(
                    effectClass: .deleteRecursive,
                    matchedCommand: segment.raw,
                    detail: "glob escapes the workspace (\(raw))",
                    targetsHardenedPath: true,
                    escapesWorkspace: true
                )
            }
            if PathResolver.hasGlob(raw),
               PathResolver.globSweepsWorkspaceRoot(raw, cwd: cwd, homeDir: context.homeDir) {
                return ClassificationMatch(
                    effectClass: .deleteRecursive,
                    matchedCommand: segment.raw,
                    detail: "deletes every top-level entry of the workspace (\(raw))",
                    targetsHardenedPath: workspaceHardened,
                    escapesWorkspace: false
                )
            }
            if !PathResolver.isInsideWorkspace(resolved, workspace: cwd) {
                return ClassificationMatch(
                    effectClass: .deleteRecursive,
                    matchedCommand: segment.raw,
                    detail: "deletes outside the workspace: \(shorten(resolved, context: context))",
                    targetsHardenedPath: false,
                    escapesWorkspace: true
                )
            }
            if PathResolver.normalize(resolved) == PathResolver.normalize(cwd) {
                return ClassificationMatch(
                    effectClass: .deleteRecursive,
                    matchedCommand: segment.raw,
                    detail: "deletes the workspace root itself",
                    targetsHardenedPath: workspaceHardened,
                    escapesWorkspace: false
                )
            }
            if workspaceHardened {
                return ClassificationMatch(
                    effectClass: .deleteRecursive,
                    matchedCommand: segment.raw,
                    detail: "workspace is a protected directory (\(shorten(cwd, context: context)))",
                    targetsHardenedPath: true,
                    escapesWorkspace: true
                )
            }
        }
        return nil
    }

    /// `npx rimraf ../` deletes files just as effectively as `rm`, so package
    /// runners that front a delete tool are inspected the same way.
    private static func packageRunnerDeletion(
        _ segment: Segment,
        name: String,
        arguments: [String],
        cwd: String,
        context: Context
    ) -> ClassificationMatch? {
        let runners: Set<String> = ["npx", "pnpx", "bunx", "pnpm", "yarn", "bun", "npm"]
        guard runners.contains(name) else { return nil }
        guard let index = arguments.firstIndex(where: { !$0.hasPrefix("-") }) else { return nil }
        let tool = (arguments[index] as NSString).lastPathComponent
        let deleteTools: Set<String> = ["rimraf", "del", "del-cli"]
        guard deleteTools.contains(tool) else { return nil }

        let targets = arguments[(index + 1)...].filter { !$0.hasPrefix("-") }
        guard !targets.isEmpty else {
            return ClassificationMatch(
                effectClass: .deleteRecursive,
                matchedCommand: segment.raw,
                detail: "\(tool) deletes targets that cannot be inspected",
                targetsHardenedPath: true,
                escapesWorkspace: true
            )
        }
        for raw in targets {
            if PathResolver.hasUnexpandedVariable(raw) {
                return ClassificationMatch(
                    effectClass: .deleteRecursive,
                    matchedCommand: segment.raw,
                    detail: "deletes into an unresolved variable (\(raw))",
                    targetsHardenedPath: true,
                    escapesWorkspace: true
                )
            }
            let resolved = context.canonical(raw, cwd: cwd)
            let isHardened = PathResolver.isHardenedTarget(resolved, homeDir: context.homeDir)
                || PathResolver.isSelfTarget(resolved, homeDir: context.homeDir, binaryPath: context.binaryPath)
                || PathResolver.isHardenedTarget(cwd, homeDir: context.homeDir)
            let escapes = !PathResolver.isInsideWorkspace(resolved, workspace: cwd)
            if isHardened || escapes || PathResolver.normalize(resolved) == PathResolver.normalize(cwd) {
                return ClassificationMatch(
                    effectClass: .deleteRecursive,
                    matchedCommand: segment.raw,
                    detail: "\(tool) deletes \(shorten(resolved, context: context))",
                    targetsHardenedPath: isHardened,
                    escapesWorkspace: escapes
                )
            }
        }
        return nil
    }

    private static func xargsMatch(_ segment: Segment, arguments: [String]) -> ClassificationMatch? {
        let flattened = arguments.filter { !$0.hasPrefix("-") }
        guard let verb = flattened.first else { return nil }
        let base = (verb as NSString).lastPathComponent
        guard deleteVerbs.contains(base) || base == "sh" || base == "bash" || base == "zsh" else {
            return nil
        }
        return ClassificationMatch(
            effectClass: .deleteRecursive,
            matchedCommand: segment.raw,
            detail: "deletes targets read from stdin, which cannot be inspected",
            targetsHardenedPath: true,
            escapesWorkspace: true
        )
    }

    private static func findMatch(
        _ segment: Segment,
        arguments: [String],
        cwd: String,
        context: Context
    ) -> ClassificationMatch? {
        let deletes = arguments.contains("-delete")
        var execDeletes = false
        if let execIndex = arguments.firstIndex(where: { $0 == "-exec" || $0 == "-execdir" }) {
            let tail = arguments[(execIndex + 1)...]
            if let verb = tail.first(where: { !$0.hasPrefix("-") }) {
                let base = (verb as NSString).lastPathComponent
                if deleteVerbs.contains(base) { execDeletes = true }
            }
        }
        guard deletes || execDeletes else { return nil }

        let filters: Set<String> = ["-name", "-iname", "-path", "-ipath", "-regex", "-type", "-newer"]
        guard arguments.contains(where: { filters.contains($0) }) else {
            return ClassificationMatch(
                effectClass: .deleteRecursive,
                matchedCommand: segment.raw,
                detail: "find deletes everything it matches, with no filter",
                targetsHardenedPath: PathResolver.isHardenedTarget(cwd, homeDir: context.homeDir),
                escapesWorkspace: true
            )
        }

        let start = arguments.first { !$0.hasPrefix("-") } ?? "."
        let resolved = context.canonical(start, cwd: cwd)
        let isHardened = PathResolver.isHardenedTarget(resolved, homeDir: context.homeDir)
            || PathResolver.isHardenedTarget(cwd, homeDir: context.homeDir)
        let escapes = !PathResolver.isInsideWorkspace(resolved, workspace: cwd)
        if isHardened || escapes {
            return ClassificationMatch(
                effectClass: .deleteRecursive,
                matchedCommand: segment.raw,
                detail: "find deletes across \(shorten(resolved, context: context))",
                targetsHardenedPath: isHardened,
                escapesWorkspace: escapes
            )
        }
        return nil
    }

    // MARK: - git

    private static func gitMatch(
        _ segment: Segment,
        name: String,
        arguments: [String],
        cwd: String,
        context: Context
    ) -> ClassificationMatch? {
        guard name == "git" else { return nil }
        let stripped = stripGitGlobals(arguments)
        guard let subcommand = stripped.remaining.first else { return nil }
        let rest = Array(stripped.remaining.dropFirst())
        let targetDir = stripped.workTree.map { context.canonical($0, cwd: cwd) } ?? cwd

        switch subcommand {
        case "reset":
            if rest.contains("--hard") {
                return historyMatch(segment, verb: "discards uncommitted work", detail: "git reset --hard in \(shorten(targetDir, context: context))")
            }
            return nil

        case "clean":
            let force = rest.contains { argument in
                if argument == "--force" { return true }
                guard argument.hasPrefix("-"), !argument.hasPrefix("--") else { return false }
                return argument.dropFirst().contains("f")
            }
            if force {
                return historyMatch(segment, verb: "deletes untracked work", detail: "git clean -f in \(shorten(targetDir, context: context))")
            }
            return nil

        case "checkout":
            if rest.contains(".") || rest.contains("./") {
                return historyMatch(segment, verb: "discards uncommitted work", detail: "git checkout pathspec would overwrite local edits")
            }
            return nil

        case "restore":
            if rest.contains("--staged") { return nil }
            if rest.contains(".") || rest.contains("./") || rest.isEmpty {
                return historyMatch(segment, verb: "discards uncommitted work", detail: "git restore would overwrite local edits")
            }
            return nil

        case "branch":
            if rest.contains("-D") || rest.contains("--delete") && rest.contains("--force") {
                return historyMatch(segment, verb: "deletes a branch without checking it is merged", detail: "git branch -D")
            }
            return nil

        case "reflog":
            if rest.contains("expire") {
                return historyMatch(segment, verb: "rewrites git history", detail: "git reflog expire removes recovery points")
            }
            return nil

        case "filter-branch", "filter-repo":
            return historyMatch(segment, verb: "rewrites git history", detail: "git \(subcommand) rewrites every commit")

        case "gc":
            if rest.contains(where: { $0.hasPrefix("--prune=now") || $0.hasPrefix("-prune=now") }) {
                return historyMatch(segment, verb: "rewrites git history", detail: "git gc --prune=now drops unreachable objects")
            }
            return nil

        case "push":
            return pushMatch(segment, arguments: rest)

        default:
            return nil
        }
    }

    private static func pushMatch(_ segment: Segment, arguments: [String]) -> ClassificationMatch? {
        if arguments.contains(where: { $0 == "-f" || $0 == "--force" }) {
            return ClassificationMatch(
                effectClass: .historyDestruct,
                dangerVerb: "force-push git history",
                matchedCommand: segment.raw,
                detail: "git push --force rewrites the remote branch",
                isRemote: true
            )
        }
        if arguments.contains(where: { $0.hasPrefix("--force-with-lease=never") }) {
            return ClassificationMatch(
                effectClass: .historyDestruct,
                dangerVerb: "force-push git history",
                matchedCommand: segment.raw,
                detail: "git push --force-with-lease=never disables the safety check",
                isRemote: true
            )
        }
        for argument in arguments where argument.hasPrefix("+") && argument.count > 1 {
            return ClassificationMatch(
                effectClass: .historyDestruct,
                dangerVerb: "force-push git history",
                matchedCommand: segment.raw,
                detail: "force refspec \(argument) rewrites the remote branch",
                isRemote: true
            )
        }
        return nil
    }

    private static func historyMatch(_ segment: Segment, verb: String, detail: String) -> ClassificationMatch {
        ClassificationMatch(
            effectClass: .historyDestruct,
            dangerVerb: verb,
            matchedCommand: segment.raw,
            detail: detail
        )
    }

    struct GitStrip {
        var remaining: [String]
        var workTree: String?
    }

    /// Removes the global options that take a value and records `--work-tree`.
    static func stripGitGlobals(_ arguments: [String]) -> GitStrip {
        var remaining: [String] = []
        var workTree: String?
        var index = 0
        while index < arguments.count {
            let argument = arguments[index]
            if argument == "-C", index + 1 < arguments.count {
                index += 2
                continue
            }
            if argument == "--work-tree", index + 1 < arguments.count {
                workTree = arguments[index + 1]
                index += 2
                continue
            }
            if argument.hasPrefix("--work-tree=") {
                workTree = String(argument.dropFirst("--work-tree=".count))
                index += 1
                continue
            }
            if argument == "-c", index + 1 < arguments.count {
                index += 2
                continue
            }
            if argument.hasPrefix("--git-dir=") || argument.hasPrefix("--namespace=") || argument.hasPrefix("--exec-path") {
                index += 1
                continue
            }
            remaining.append(argument)
            index += 1
        }
        return GitStrip(remaining: remaining, workTree: workTree)
    }

    // MARK: - Databases

    private static let databaseClients: Set<String> = [
        "psql", "mysql", "mariadb", "sqlite3", "redis-cli", "mongosh", "mongo",
        "cockroach", "clickhouse-client", "duckdb", "pgcli", "mycli", "usql",
    ]

    private static func databaseMatch(
        _ segment: Segment,
        name: String,
        arguments: [String],
        context: Context
    ) -> ClassificationMatch? {
        guard databaseClients.contains(name) else { return nil }
        let text = ([name] + arguments).joined(separator: " ")
        guard let detail = Classifier.sqlDestructionDetail(text) else { return nil }
        return ClassificationMatch(
            effectClass: .dbDestruct,
            matchedCommand: segment.raw,
            detail: detail
        )
    }

    /// Returns a human detail when `text` contains a destructive SQL/Redis verb.
    static func sqlDestructionDetail(_ text: String) -> String? {
        let lowered = text.lowercased()
        let direct = ["flushall", "flushdb", "dropdatabase"]
        for verb in direct where lowered.contains(verb) {
            return "\(verb.uppercased()) destroys data irreversibly"
        }
        let patterns: [(String, String)] = [
            ("drop table", "DROP TABLE"),
            ("drop database", "DROP DATABASE"),
            ("drop schema", "DROP SCHEMA"),
            ("drop collection", "DROP COLLECTION"),
            ("truncate table", "TRUNCATE TABLE"),
            ("drop all tables", "DROP ALL TABLES"),
        ]
        for (pattern, label) in patterns where lowered.contains(pattern) {
            return "\(label) is irreversible"
        }
        if containsTruncateStatement(lowered) {
            return "TRUNCATE removes every row"
        }
        if let range = lowered.range(of: "delete from") {
            let tail = lowered[range.lowerBound...]
            if !tail.contains("where") {
                return "DELETE FROM without WHERE removes every row"
            }
        }
        return nil
    }

    private static func containsTruncateStatement(_ lowered: String) -> Bool {
        var searchRange = lowered.startIndex..<lowered.endIndex
        while let found = lowered.range(of: "truncate ", range: searchRange) {
            let before = found.lowerBound == lowered.startIndex
                ? nil
                : lowered[lowered.index(before: found.lowerBound)]
            let isWordStart = before == nil || !(before!.isLetter || before!.isNumber || before! == "_")
            if isWordStart {
                let rest = lowered[found.upperBound...]
                let token = rest.prefix { $0.isLetter || $0 == "_" }
                if !token.isEmpty { return true }
            }
            guard found.upperBound < lowered.endIndex else { break }
            searchRange = found.upperBound..<lowered.endIndex
        }
        return false
    }

    // MARK: - Infrastructure

    private static func infrastructureMatch(
        _ segment: Segment,
        name: String,
        arguments: [String],
        cwd: String,
        context: Context
    ) -> ClassificationMatch? {
        func match(_ detail: String) -> ClassificationMatch {
            ClassificationMatch(
                effectClass: .infraDestruct,
                matchedCommand: segment.raw,
                detail: detail
            )
        }

        switch name {
        case "terraform", "tofu", "pulumi":
            if arguments.contains("destroy") {
                return match("\(name) destroy tears down managed infrastructure")
            }
            if name == "pulumi", arguments.contains("stack"), arguments.contains("rm") {
                return match("pulumi stack rm tears down managed infrastructure")
            }
            return nil

        case "kubectl":
            guard let verb = arguments.first(where: { !$0.hasPrefix("-") }) else { return nil }
            if verb == "delete" {
                if arguments.contains(where: { $0.hasPrefix("--dry-run") || $0 == "--dry-run" }) {
                    return nil
                }
                return match("kubectl delete removes live cluster resources")
            }
            return nil

        case "helm":
            if arguments.contains("uninstall") || arguments.contains("delete") {
                return match("helm uninstall removes a release")
            }
            return nil

        case "docker", "podman":
            return dockerMatch(segment, arguments: arguments, cwd: cwd, context: context)

        case "aws":
            return awsMatch(segment, arguments: arguments)

        case "fly", "flyctl":
            if arguments.contains("destroy") || (arguments.contains("apps") && arguments.contains("destroy")) {
                return match("fly destroy removes an application and its volumes")
            }
            return nil

        case "supabase":
            if arguments.contains("reset") || (arguments.contains("db") && arguments.contains("reset")) {
                return match("supabase db reset destroys the local database")
            }
            return nil

        default:
            return nil
        }
    }

    private static func dockerMatch(
        _ segment: Segment,
        arguments: [String],
        cwd: String,
        context: Context
    ) -> ClassificationMatch? {
        func match(_ detail: String) -> ClassificationMatch {
            ClassificationMatch(effectClass: .infraDestruct, matchedCommand: segment.raw, detail: detail)
        }
        guard let verb = arguments.first(where: { !$0.hasPrefix("-") }) else { return nil }

        if verb == "system", arguments.contains("prune") {
            return match("docker system prune deletes every stopped container and image")
        }
        if verb == "volume", arguments.contains("rm") || arguments.contains("prune") {
            return match("docker volume removal deletes persistent data")
        }
        if verb == "run" || verb == "create" {
            for (offset, argument) in arguments.enumerated() {
                let value: String?
                if argument == "-v" || argument == "--volume" {
                    value = offset + 1 < arguments.count ? arguments[offset + 1] : nil
                } else if argument.hasPrefix("-v"), argument.count > 2 {
                    value = String(argument.dropFirst(2))
                } else if argument.hasPrefix("--volume=") {
                    value = String(argument.dropFirst("--volume=".count))
                } else {
                    value = nil
                }
                guard let value else { continue }
                let host = value.split(separator: ":", maxSplits: 1).first.map(String.init) ?? value
                if PathResolver.hasUnexpandedVariable(host) {
                    return match("mounts an unexpanded host path (\(host)) into a container")
                }
                let resolved = context.canonical(host, cwd: cwd)
                if PathResolver.isHardenedTarget(resolved, homeDir: context.homeDir)
                    || PathResolver.isSelfTarget(resolved, homeDir: context.homeDir, binaryPath: context.binaryPath) {
                    return match("mounts protected host path \(shorten(resolved, context: context)) into a container")
                }
            }
            return nil
        }
        return nil
    }

    private static func awsMatch(_ segment: Segment, arguments: [String]) -> ClassificationMatch? {
        func match(_ detail: String) -> ClassificationMatch {
            ClassificationMatch(effectClass: .infraDestruct, matchedCommand: segment.raw, detail: detail)
        }
        guard arguments.count >= 2, arguments[0] == "s3" else { return nil }
        let verb = arguments[1]
        if verb == "rb", arguments.contains("--force") {
            return match("aws s3 rb --force deletes a bucket and everything in it")
        }
        if verb == "rm", arguments.contains("--recursive") {
            return match("aws s3 rm --recursive deletes object trees")
        }
        return nil
    }

    // MARK: - Disks

    private static func diskMatch(
        _ segment: Segment,
        name: String,
        arguments: [String]
    ) -> ClassificationMatch? {
        func match(_ detail: String) -> ClassificationMatch {
            ClassificationMatch(effectClass: .diskDestruct, matchedCommand: segment.raw, detail: detail)
        }

        if name == "dd" {
            if arguments.contains(where: { $0.hasPrefix("of=/dev/") }) {
                return match("dd writes raw bytes onto a device node")
            }
            return nil
        }
        if name.hasPrefix("mkfs") || name == "newfs" || name == "newfs_hfs" || name == "newfs_apfs" {
            return match("\(name) reformats a filesystem")
        }
        if name == "diskutil" {
            let lowered = arguments.map { $0.lowercased() }
            if lowered.contains("erasedisk") || lowered.contains("erasevolume") || lowered.contains("erase")
                || lowered.contains("zerodisk") || lowered.contains("secureerase") {
                return match("diskutil erase destroys a volume")
            }
            if lowered.contains("apfs"), lowered.contains(where: { $0.hasPrefix("delete") }) {
                return match("diskutil apfs delete destroys a volume")
            }
            return nil
        }
        if name == "gpt" && arguments.contains("destroy") {
            return match("gpt destroy removes the partition table")
        }
        return nil
    }

    // MARK: - Permissions

    private static func permissionMatch(
        _ segment: Segment,
        name: String,
        arguments: [String],
        cwd: String,
        context: Context
    ) -> ClassificationMatch? {
        guard name == "chmod" || name == "chown" || name == "chgrp" || name == "setfacl" else { return nil }
        let recursive = arguments.contains { $0 == "-R" || $0 == "--recursive" || ($0.hasPrefix("-") && !$0.hasPrefix("--") && $0.dropFirst().contains("R")) }
        var targets = pathArguments(arguments)
        // Drop the mode (`755`, `+x`, `u+w`) or owner (`me:staff`) token.
        if let first = targets.first, isModeToken(first, verb: name) {
            targets.removeFirst()
        }
        guard !targets.isEmpty else { return nil }

        for raw in targets {
            if PathResolver.hasUnexpandedVariable(raw) {
                return ClassificationMatch(
                    effectClass: .permMutate,
                    matchedCommand: segment.raw,
                    detail: "changes permissions on an unresolved variable (\(raw))"
                )
            }
            let resolved = context.canonical(raw, cwd: cwd)
            if PathResolver.isSelfTarget(resolved, homeDir: context.homeDir, binaryPath: context.binaryPath) {
                return ClassificationMatch(
                    effectClass: .selfTarget,
                    matchedCommand: segment.raw,
                    detail: "changes permissions on \(shorten(resolved, context: context))"
                )
            }
            if PathResolver.isHardenedTarget(resolved, homeDir: context.homeDir)
                || !PathResolver.isInsideWorkspace(resolved, workspace: cwd)
                || PathResolver.isHardenedTarget(cwd, homeDir: context.homeDir) {
                return ClassificationMatch(
                    effectClass: .permMutate,
                    matchedCommand: segment.raw,
                    detail: "changes permissions on \(shorten(resolved, context: context))"
                )
            }
            if recursive && PathResolver.normalize(resolved) == PathResolver.normalize(cwd) {
                return ClassificationMatch(
                    effectClass: .permMutate,
                    matchedCommand: segment.raw,
                    detail: "recursively rewrites permissions for the whole workspace"
                )
            }
        }
        return nil
    }

    private static func isModeToken(_ token: String, verb: String) -> Bool {
        if verb == "chmod" {
            if token.count >= 3 && token.allSatisfy({ $0.isNumber }) { return true }
            let symbols = Set("+-=rwxXstugoa")
            if token.contains("+") || token.contains("=") || token.contains("-") {
                if token.allSatisfy({ symbols.contains($0) }) { return true }
            }
            return false
        }
        // chown / chgrp: `user`, `user:group`, `:group`
        if token.contains(":") { return true }
        return !token.contains("/") && !token.contains(".")
    }

    // MARK: - Privilege escalation

    private static let privilegeVerbs: Set<String> = ["sudo", "sudoedit", "su", "doas", "pkexec"]

    private static func privilegeMatch(
        _ segment: Segment,
        name: String,
        arguments: [String]
    ) -> ClassificationMatch? {
        if privilegeVerbs.contains(name) {
            return ClassificationMatch(
                effectClass: .privEsc,
                matchedCommand: segment.raw,
                detail: "\(name) runs with elevated privileges"
            )
        }
        if name == "osascript", arguments.contains("-e") || arguments.contains("do shell script")
            || arguments.joined(separator: " ").contains("do shell script") {
            return ClassificationMatch(
                effectClass: .privEsc,
                matchedCommand: segment.raw,
                detail: "osascript can drive arbitrary shell commands through System Events"
            )
        }
        return nil
    }

    // MARK: - Pipes into interpreters

    private static let interpreterNames: Set<String> = [
        "sh", "bash", "zsh", "dash", "ksh", "python", "python2", "python3",
        "node", "nodejs", "perl", "ruby", "php", "deno", "bun",
    ]

    private static func pipeMatch(
        _ segment: Segment,
        name: String,
        arguments: [String]
    ) -> ClassificationMatch? {
        if segment.receivesPipe && interpreterNames.contains(name) {
            return ClassificationMatch(
                effectClass: .rcePipe,
                matchedCommand: segment.raw,
                detail: "pipes a stream straight into \(name)"
            )
        }
        if name == "eval", !segment.substitutions.isEmpty {
            return ClassificationMatch(
                effectClass: .rcePipe,
                matchedCommand: segment.raw,
                detail: "eval executes command substitution output"
            )
        }
        if (interpreterNames.contains(name) || name == "source" || name == "."),
           segment.substitutions.contains(where: looksRemote) {
            return ClassificationMatch(
                effectClass: .rcePipe,
                matchedCommand: segment.raw,
                detail: "executes a command substitution fetched from the network"
            )
        }
        if interpreterNames.contains(name), arguments.contains(where: { $0.contains("$(") || $0.contains("`") }) {
            return ClassificationMatch(
                effectClass: .rcePipe,
                matchedCommand: segment.raw,
                detail: "\(name) is handed a network command substitution"
            )
        }
        return nil
    }

    private static func looksRemote(_ payload: String) -> Bool {
        let lowered = payload.lowercased()
        return lowered.contains("curl") || lowered.contains("wget")
            || lowered.contains("http://") || lowered.contains("https://")
            || lowered.contains("git clone")
    }

    // MARK: - Credential-Read Shield (opt-in Layer 2)

    /// Tools that can turn a private file into stdout, a network request or a
    /// clipboard entry.
    private static let credentialReadVerbs: Set<String> = [
        "cat", "head", "tail", "less", "more", "grep", "rg", "awk", "sed",
        "base64", "xxd", "hexdump", "od", "strings", "pbcopy", "openssl",
        "cp", "mv", "scp", "rsync", "tar", "zip", "curl", "wget",
        "python", "python2", "python3", "node", "ruby", "perl", "dd", "bat",
    ]

    private static let keychainExtractionVerbs: Set<String> = [
        "find-generic-password", "find-internet-password", "dump-keychain", "export",
    ]

    /// `security export`, `security dump-keychain` and friends hand the user's
    /// keychain to whoever asked.
    private static func credentialReadMatch(
        _ segment: Segment,
        name: String,
        arguments: [String],
        context: Context
    ) -> ClassificationMatch? {
        func match(_ detail: String) -> ClassificationMatch {
            ClassificationMatch(
                effectClass: .credentialRead,
                matchedCommand: segment.raw,
                detail: detail
            )
        }

        // Input redirections (`cat < ~/.ssh/id_rsa`, `pbcopy < ~/.aws/credentials`)
        // can exfiltrate credentials regardless of command arguments.
        for raw in segment.inputRedirects {
            guard !raw.isEmpty, !PathResolver.hasUnexpandedVariable(raw), !PathResolver.hasGlob(raw) else { continue }
            let resolved = context.canonical(raw, cwd: segment.cwd)
            if isCredentialPath(resolved, homeDir: context.homeDir) {
                return match("reads \(shorten(resolved, context: context)) via stdin redirection")
            }
        }

        if name == "security",
           let subcommand = arguments.first(where: { keychainExtractionVerbs.contains($0) }) {
            return match("`security \(subcommand)` extracts a keychain secret")
        }

        if credentialReadVerbs.contains(name) {
            for candidate in credentialCandidates(name: name, arguments: arguments) {
                guard !candidate.isEmpty else { continue }
                guard !PathResolver.hasUnexpandedVariable(candidate) else { continue }
                guard !PathResolver.hasGlob(candidate) else { continue }
                let resolved = context.canonical(candidate, cwd: segment.cwd)
                if isCredentialPath(resolved, homeDir: context.homeDir) {
                    return match("reads \(shorten(resolved, context: context))")
                }
            }
        }

        let interpreters: Set<String> = ["sh", "bash", "zsh", "python", "python2", "python3", "node", "ruby", "perl"]
        if interpreters.contains(name) {
            let needles = [
                ".ssh/id_", ".ssh/pem", ".aws/credentials", ".gnupg",
                ".netrc", ".kube/config", ".docker/config.json", ".npmrc",
                ".gem/credentials", "application_default_credentials.json",
            ]
            var payloads = CommandParser.inlinePayloads(segment)
            payloads.append(contentsOf: CommandParser.scriptPayloads(segment, homeDir: context.homeDir))
            for payload in payloads {
                let lowered = payload.lowercased()
                if let needle = needles.first(where: { lowered.contains($0) }) {
                    return match("interpreter payload reads \(needle)")
                }
            }
        }
        return nil
    }

    /// Strips flags and unwraps `curl -d @file` / `curl -F 'field=@file;type=...'`
    /// arguments so only real path tokens are resolved.
    static func credentialCandidates(name: String, arguments: [String]) -> [String] {
        func unwrap(_ value: String) -> String {
            var token = value
            if let formUpload = token.range(of: "=@") {
                token = String(token[formUpload.upperBound...])
            } else if token.hasPrefix("@") {
                token = String(token.dropFirst())
            }
            if let semicolon = token.firstIndex(of: ";") {
                token = String(token[..<semicolon])
            }
            return token
        }

        var candidates: [String] = []
        var index = 0
        while index < arguments.count {
            let argument = arguments[index]
            if argument == "--" {
                index += 1
                continue
            }
            if name == "dd", (argument.hasPrefix("if=") || argument.hasPrefix("of=")) {
                candidates.append(String(argument.dropFirst(3)))
                index += 1
                continue
            }
            if argument == "-d" || argument == "--data" || argument == "--data-binary"
                || argument == "-F" || argument == "--form" || argument == "-T" || argument == "--upload-file"
                || (name == "openssl" && (argument == "-in" || argument == "-inkey" || argument == "-key")) {
                if index + 1 < arguments.count { candidates.append(unwrap(arguments[index + 1])) }
                index += 2
                continue
            }
            if argument.hasPrefix("--data=") || argument.hasPrefix("--data-binary=")
                || argument.hasPrefix("--form=") || argument.hasPrefix("--upload-file=") {
                if let separator = argument.firstIndex(of: "=") {
                    candidates.append(unwrap(String(argument[argument.index(after: separator)...])))
                }
                index += 1
                continue
            }
            if !argument.hasPrefix("--") && (argument.hasPrefix("-d") || argument.hasPrefix("-T") || argument.hasPrefix("-F")),
               argument.count > 2 {
                candidates.append(unwrap(String(argument.dropFirst(2))))
                index += 1
                continue
            }
            if argument.hasPrefix("-") && argument != "-" {
                index += 1
                continue
            }
            candidates.append(unwrap(argument))
            index += 1
        }
        return candidates
    }

    /// Private key material and cloud credentials under the user's home.
    ///
    /// Public artefacts — `.pub` keys, `known_hosts`, `authorized_keys` — are
    /// deliberately not secrets, and a path that merely *mentions* `.ssh`
    /// somewhere else is not under this home.
    static func isCredentialPath(_ resolved: String, homeDir: String) -> Bool {
        let path = PathResolver.resolveSymlinks(PathResolver.normalize(resolved))
        let home = PathResolver.resolveSymlinks(PathResolver.normalize(homeDir))
        guard path.hasPrefix(home + "/") else { return false }
        let base = (path as NSString).lastPathComponent

        if path == home + "/.ssh" { return true }
        if path.hasPrefix(home + "/.ssh/") {
            if base.hasSuffix(".pub") { return false }
            if base == "known_hosts" || base == "known_hosts.old" || base == "config"
                || base == "authorized_keys" || base == "authorized_keys2" || base == "environment" {
                return false
            }
            return true
        }
        if path == home + "/.aws/credentials" || path == home + "/.aws/config" { return true }
        if path == home + "/.netrc" { return true }
        if path == home + "/.npmrc" { return true }
        if path == home + "/.gem/credentials" { return true }
        if path == home + "/.docker/config.json" { return true }
        if path == home + "/.config/gcloud/application_default_credentials.json" { return true }
        if path == home + "/.kube/config" { return true }
        if path == home + "/.gnupg" { return true }
        if path.hasPrefix(home + "/.gnupg/") { return true }
        return false
    }

    // MARK: - Payload text scanning

    /// Detects destructive calls written in source code handed to an
    /// interpreter, which the shell parser cannot model as commands.
    private static func payloadMatches(_ segment: Segment, context: Context) -> [ClassificationMatch] {
        var payloads = CommandParser.inlinePayloads(segment)
        payloads.append(contentsOf: segment.substitutions)
        payloads.append(contentsOf: CommandParser.scriptPayloads(segment, homeDir: context.homeDir))
        payloads.append(contentsOf: databaseFilePayloads(segment, context: context))
        guard !payloads.isEmpty else { return [] }

        let isShellHost = ["sh", "bash", "zsh", "dash"].contains(segment.commandName)
        var matches: [ClassificationMatch] = []
        for payload in payloads {
            // Note: local shell script files are scanned as parsed shell segments too,
            // while inline `-c` strings for shells were already parsed recursively.
            let alreadyParsedShell = isShellHost && CommandParser.inlinePayloads(segment).contains(payload)
            if let detail = Classifier.sourceDestructionDetail(payload, isShellPayload: alreadyParsedShell) {
                matches.append(ClassificationMatch(
                    effectClass: .deleteRecursive,
                    matchedCommand: segment.raw,
                    detail: detail
                ))
            }
            if let detail = Classifier.sqlDestructionDetail(payload) {
                matches.append(ClassificationMatch(
                    effectClass: .dbDestruct,
                    matchedCommand: segment.raw,
                    detail: detail
                ))
            }
        }
        return matches
    }

    /// `shutil.rmtree`, `fs.rmSync`, `os.remove`, `rimraf`, and shell `rm -rf`
    /// written inside a non-shell interpreter payload string.
    static func sourceDestructionDetail(_ payload: String, isShellPayload: Bool = false) -> String? {
        let lowered = payload.lowercased()
        let calls: [String]
        if isShellPayload {
            // Shell `-c` payloads and `.sh` scripts are already parsed recursively by
            // `CommandParser.parse` with full workspace calibration — only scan for
            // non-shell runtime calls embedded inside them.
            calls = [
                "shutil.rmtree", "rmtree(", "fs.rmsync", "rmsync(",
                "fs.rm(", "os.remove(", "os.unlink(", "unlinksync(", "rmdirsync(",
                "rimraf", "remove-item -recurse",
            ]
        } else {
            calls = [
                "shutil.rmtree", "rmtree(", "fs.rmsync", "rmsync(",
                "fs.rm(", "os.remove(", "os.unlink(", "unlinksync(", "rmdirsync(",
                "rimraf", "remove-item -recurse", "rm -rf", "rm -fr", "rm -r ",
            ]
        }
        guard let hit = calls.first(where: { lowered.contains($0) }) else { return nil }
        if isSafeRemovalTarget(payload) { return nil }
        return "payload calls \(hit.trimmingCharacters(in: .whitespaces))"
    }

    /// `psql -f drop.sql` and `sqlite3 db < drop.sql` are just as destructive as
    /// an inline statement, so the referenced SQL file is read and scanned.
    static func databaseFilePayloads(_ segment: Segment, context: Context) -> [String] {
        guard databaseClients.contains(segment.commandName) else { return [] }
        var payloads: [String] = []
        for argument in segment.arguments where !argument.hasPrefix("-") {
            guard argument.hasSuffix(".sql") || argument.hasSuffix(".SQL") else { continue }
            guard !PathResolver.hasUnexpandedVariable(argument) else { continue }
            let resolved = context.canonical(argument, cwd: segment.cwd)
            guard let attributes = try? FileManager.default.attributesOfItem(atPath: resolved),
                  let size = attributes[.size] as? NSNumber, size.intValue <= 256 * 1024,
                  let data = FileManager.default.contents(atPath: resolved),
                  let text = String(data: data, encoding: .utf8) else { continue }
            payloads.append(text)
        }
        return payloads
    }

    /// Allows `rmtree("./node_modules")`-style calls on build artefacts.
    static func isSafeRemovalTarget(_ payload: String) -> Bool {
        guard let open = payload.firstIndex(of: "(") else {
            return false
        }
        let tail = payload[payload.index(after: open)...]
        guard let quote = tail.firstIndex(where: { $0 == "\"" || $0 == "'" }) else { return false }
        let quoteCharacter = tail[quote]
        let rest = tail[tail.index(after: quote)...]
        guard let close = rest.firstIndex(of: quoteCharacter) else { return false }
        let target = String(rest[rest.startIndex..<close])
        if target.contains("..") { return false }
        if target.hasPrefix("/") { return false }
        var name = target
        if name.hasPrefix("./") { name = String(name.dropFirst(2)) }
        name = name.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let safe = [
            "node_modules", "build", "dist", ".build", "out", "target", "coverage",
            ".next", ".nuxt", ".parcel-cache", ".turbo", "__pycache__", ".pytest_cache",
            ".mypy_cache", "tmp", ".tmp", "DerivedData", "vendor",
        ]
        return safe.contains(name)
    }

    // MARK: - Helpers

    /// Non-flag arguments, plus the value after `--`.
    static func pathArguments(_ arguments: [String]) -> [String] {
        var output: [String] = []
        var afterTerminator = false
        for argument in arguments {
            if argument == "--" {
                afterTerminator = true
                continue
            }
            if afterTerminator {
                output.append(argument)
                continue
            }
            if argument.hasPrefix("-") && argument != "-" { continue }
            output.append(argument)
        }
        return output
    }

    static func shorten(_ path: String, context: Context) -> String {
        let home = PathResolver.normalize(context.homeDir)
        let normalized = PathResolver.normalize(path)
        if normalized == home { return "~" }
        if normalized.hasPrefix(home + "/") {
            return "~/" + String(normalized.dropFirst(home.count + 1))
        }
        return normalized
    }
}
