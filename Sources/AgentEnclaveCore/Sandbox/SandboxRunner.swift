import Foundation
import Darwin

/// Everything one confined run needs to know.
public struct SandboxExecutionRequest {
    public var policy: EnclavePolicy
    public var command: [String]
    public var workspacePath: String
    public var stateDir: URL
    public var homeDir: String
    public var inheritedEnvironment: [String: String]
    public var brokerPort: UInt16?
    public var originPath: String?
    /// Extra zero-secret variables (e.g. `BrokerEnvironment`) merged after sanitization.
    public var additionalEnvironment: [String: String]
    /// Optional relative workspace subpath prefixes allowed for writes when
    /// narrowed by an attenuated capability token. Empty means full workspace root.
    public var allowedWorkspaceWriteSubpaths: [String]

    public init(
        policy: EnclavePolicy,
        command: [String],
        workspacePath: String,
        stateDir: URL,
        homeDir: String,
        inheritedEnvironment: [String: String],
        brokerPort: UInt16? = nil,
        originPath: String? = nil,
        additionalEnvironment: [String: String] = [:],
        allowedWorkspaceWriteSubpaths: [String] = []
    ) {
        self.policy = policy
        self.command = command
        self.workspacePath = workspacePath
        self.stateDir = stateDir
        self.homeDir = homeDir
        self.inheritedEnvironment = inheritedEnvironment
        self.brokerPort = brokerPort
        self.originPath = originPath
        self.additionalEnvironment = additionalEnvironment
        self.allowedWorkspaceWriteSubpaths = allowedWorkspaceWriteSubpaths
    }
}

/// What actually happened.
public struct SandboxExecutionResult: Equatable {
    public var exitCode: Int32
    public var backend: String
    public var workspacePath: String
    /// Every inherited variable the child never saw, sorted.
    public var strippedEnvKeys: [String]
    /// Set only while the profile still exists on disk.
    public var profilePath: String?

    public init(
        exitCode: Int32,
        backend: String,
        workspacePath: String,
        strippedEnvKeys: [String],
        profilePath: String?
    ) {
        self.exitCode = exitCode
        self.backend = backend
        self.workspacePath = workspacePath
        self.strippedEnvKeys = strippedEnvKeys
        self.profilePath = profilePath
    }
}

/// Pluggable containment backend: macOS kernel Seatbelt (`SeatbeltBackend`)
/// or hardware-virtualized Linux microVM (`AppleContainerBackend`).
public protocol SandboxBackend {
    var name: String { get }
    func run(_ request: SandboxExecutionRequest) throws -> SandboxExecutionResult
}

public struct SeatbeltBackend: SandboxBackend {

    public let name = "seatbelt"

    /// Variables a child always needs, and which carry no secret.
    public static let safeEnvironmentKeys: Set<String> = [
        "PATH", "HOME", "USER", "LOGNAME", "SHELL",
        "TERM", "LANG", "COLORTERM", "NO_COLOR",
    ]

    /// Standard POSIX locale variables only — arbitrary `LC_*` names could carry secrets.
    public static let safeLocaleKeys: Set<String> = [
        "LC_ALL", "LC_CTYPE", "LC_COLLATE", "LC_MESSAGES",
        "LC_MONETARY", "LC_NUMERIC", "LC_TIME",
    ]

    public init() {}

    // MARK: - Environment

    /// Builds the child's environment from scratch: a fixed baseline, standard
    /// POSIX `LC_*` variables, and only the variables the policy explicitly
    /// allows through. Everything else is reported in `stripped` — including
    /// loaded credentials such as `OPENAI_API_KEY` and `AWS_SECRET_ACCESS_KEY`.
    public static func sanitizedEnvironment(
        from inherited: [String: String],
        policy: EnclavePolicy,
        tempDir: String,
        homeDir: String? = nil
    ) -> (env: [String: String], stripped: [String]) {
        var kept = Set<String>()
        for key in safeEnvironmentKeys where inherited[key] != nil {
            kept.insert(key)
        }
        for key in safeLocaleKeys where inherited[key] != nil {
            kept.insert(key)
        }
        for key in policy.sandbox.passthroughEnv where inherited[key] != nil {
            // The dynamic linker and interpreter hijack names are never allowed,
            // even when a policy asks for them.
            guard !SealedSecretStore.isForbiddenKeyName(key),
                  !SealedSecretStore.isForbiddenKeyName(key.uppercased()),
                  EnclavePolicy.isValidEnvironmentName(key) else { continue }
            kept.insert(key)
        }

        var env: [String: String] = [:]
        for key in kept {
            env[key] = inherited[key]
        }
        if let homeDir {
            env["HOME"] = homeDir
        }
        env["TMPDIR"] = tempDir
        env["AGENT_ENCLAVE_SANDBOX"] = "1"
        if let hash = policy.policySha256() {
            env["AGENT_ENCLAVE_POLICY_HASH"] = hash
        }
        let stripped = inherited.keys.filter { env[$0] == nil }.sorted()
        return (env, stripped)
    }

    // MARK: - Run

    public func run(_ request: SandboxExecutionRequest) throws -> SandboxExecutionResult {
        guard let executable = request.command.first, !executable.isEmpty else {
            throw SandboxError.commandRejected("")
        }
        // `/usr/bin/env -i ...` or `FOO=bar cmd` would defeat the whole
        // allowlist, so the program name is checked before anything runs.
        guard !executable.hasPrefix("-"), !executable.contains("=") else {
            throw SandboxError.commandRejected(executable)
        }

        // Keep `profile.sb` outside the child's writable `TMPDIR` and deny
        // reading it in SBPL so the child cannot inspect or tamper with its own
        // Seatbelt profile.
        let runRoot = try Self.makeRunDirectory()
        defer { try? FileManager.default.removeItem(atPath: runRoot) }
        let childTempDir = try Self.makeChildTempDirectory(under: runRoot)
        let profilePath = runRoot + "/profile.sb"

        var (environment, stripped) = Self.sanitizedEnvironment(
            from: request.inheritedEnvironment,
            policy: request.policy,
            tempDir: childTempDir,
            homeDir: request.homeDir
        )
        // Merge broker-provided zero-secret variables while refusing any
        // dynamic linker or interpreter hijack keys.
        let allowedProxyKeys: Set<String> = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"]
        for (key, value) in request.additionalEnvironment {
            guard EnclavePolicy.isValidEnvironmentName(key) else { continue }
            let upper = key.uppercased()
            if !allowedProxyKeys.contains(upper) && SealedSecretStore.isForbiddenKeyName(upper) {
                continue
            }
            environment[key] = value
        }
        let profile = try SandboxProfileCompiler.compile(
            policy: request.policy,
            workspacePath: request.workspacePath,
            tempDir: childTempDir,
            stateDir: request.stateDir.path,
            homeDir: request.homeDir,
            brokerPort: request.brokerPort,
            originPath: request.originPath,
            additionalDeniedPaths: [profilePath],
            allowedWorkspaceWriteSubpaths: request.allowedWorkspaceWriteSubpaths
        )
        try Self.writeProfile(profile, to: profilePath)

        // Launch in its own process group atomically so detached background
        // grandchildren can be reaped cleanly when the primary child exits.
        var attributes: posix_spawnattr_t?
        guard posix_spawnattr_init(&attributes) == 0 else {
            throw SandboxError.executionFailed("posix_spawnattr_init failed")
        }
        defer { posix_spawnattr_destroy(&attributes) }

        let flags = Int16(POSIX_SPAWN_SETPGROUP)
        guard posix_spawnattr_setflags(&attributes, flags) == 0,
              posix_spawnattr_setpgroup(&attributes, 0) == 0 else {
            throw SandboxError.executionFailed("posix_spawnattr_setpgroup failed")
        }

        var fileActions: posix_spawn_file_actions_t?
        guard posix_spawn_file_actions_init(&fileActions) == 0 else {
            throw SandboxError.executionFailed("posix_spawn_file_actions_init failed")
        }
        defer { posix_spawn_file_actions_destroy(&fileActions) }

        let chdirResult: Int32
        if #available(macOS 26.0, *) {
            chdirResult = posix_spawn_file_actions_addchdir(&fileActions, request.workspacePath)
        } else {
            chdirResult = posix_spawn_file_actions_addchdir_np(&fileActions, request.workspacePath)
        }
        guard chdirResult == 0 else {
            throw SandboxError.executionFailed("posix_spawn_file_actions_addchdir failed")
        }

        let arguments = ["/usr/bin/sandbox-exec", "-f", profilePath, "--", "/usr/bin/env"] + request.command
        var argv: [UnsafeMutablePointer<CChar>?] = arguments.map { strdup($0) }
        argv.append(nil)
        defer {
            for pointer in argv {
                if let pointer { free(pointer) }
            }
        }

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

        var pid: pid_t = 0
        let spawnStatus: Int32 = argv.withUnsafeMutableBufferPointer { argvBuffer in
            envp.withUnsafeMutableBufferPointer { envpBuffer in
                posix_spawn(
                    &pid,
                    "/usr/bin/sandbox-exec",
                    &fileActions,
                    &attributes,
                    argvBuffer.baseAddress,
                    envpBuffer.baseAddress
                )
            }
        }
        guard spawnStatus == 0, pid > 0 else {
            throw SandboxError.executionFailed("posix_spawn: \(String(cString: strerror(spawnStatus)))")
        }

        // Reap any surviving members of the child's process group before
        // removing `runRoot` or returning to the caller.
        defer {
            _ = kill(-pid, SIGKILL)
        }

        var waitStatus: Int32 = 0
        while true {
            let waited = waitpid(pid, &waitStatus, 0)
            if waited == pid { break }
            if waited < 0 && errno == EINTR { continue }
            throw SandboxError.executionFailed("waitpid: \(String(cString: strerror(errno)))")
        }

        let exitCode: Int32
        let signalNumber = waitStatus & 0x7F
        if signalNumber == 0 {
            exitCode = (waitStatus >> 8) & 0xFF
        } else if signalNumber != 0x7F {
            exitCode = 128 + signalNumber
        } else {
            exitCode = 1
        }
        return SandboxExecutionResult(
            exitCode: exitCode,
            backend: name,
            workspacePath: request.workspacePath,
            strippedEnvKeys: stripped,
            profilePath: nil
        )
    }

    static func makeRunDirectory() throws -> String {
        let base = NSTemporaryDirectory()
        let name = "agent-enclave-sandbox-\(getpid())-\(String(UUID().uuidString.prefix(8)).lowercased())"
        let path = base.hasSuffix("/") ? base + name : base + "/" + name
        do {
            try FileManager.default.createDirectory(
                atPath: path,
                withIntermediateDirectories: false,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            throw SandboxError.ioFailure("cannot create \(path)")
        }
        _ = chmod(path, 0o700)
        return path
    }

    static func makeChildTempDirectory(under runRoot: String) throws -> String {
        let path = runRoot + "/tmp"
        do {
            try FileManager.default.createDirectory(
                atPath: path,
                withIntermediateDirectories: false,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            throw SandboxError.ioFailure("cannot create \(path)")
        }
        _ = chmod(path, 0o700)
        return path
    }

    static func writeProfile(_ text: String, to path: String) throws {
        let descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard descriptor >= 0 else { throw SandboxError.ioFailure("cannot write \(path)") }
        var ok = false
        defer {
            close(descriptor)
            if !ok { _ = unlink(path) }
        }
        try EphemeralWorkspaceStore.writeAll(Data(text.utf8), to: descriptor, label: path)
        guard fchmod(descriptor, 0o600) == 0 else { throw SandboxError.ioFailure("cannot chmod \(path)") }
        guard fsync(descriptor) == 0 else { throw SandboxError.ioFailure("cannot flush \(path)") }
        ok = true
    }
}
