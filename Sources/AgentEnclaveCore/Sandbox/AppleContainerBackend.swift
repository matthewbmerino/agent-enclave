import Foundation
import Darwin

/// Hardware-virtualized microVM sandbox backend powered by Apple's official
/// `container` CLI (`Virtualization.framework` on Apple Silicon).
///
/// Each invocation runs inside a fresh, disposable Linux microVM with its own
/// kernel—eliminating shared-kernel attack surface for hostile or untrusted
/// code. Host credential stores (`~/.ssh`, `~/.aws`, Keychains, browser state)
/// are never mounted into the VM at all.
public struct AppleContainerBackend: SandboxBackend {

    public static let defaultImage = "docker.io/library/alpine:3.21"
    public static let defaultCPUs = 2
    public static let defaultMemory = "2G"

    public let name = "container"
    public let binaryPath: String
    public let image: String
    public let cpus: Int
    public let memory: String

    public init(
        binaryPath: String,
        image: String = AppleContainerBackend.defaultImage,
        cpus: Int = AppleContainerBackend.defaultCPUs,
        memory: String = AppleContainerBackend.defaultMemory
    ) {
        self.binaryPath = binaryPath
        self.image = image
        self.cpus = max(1, min(cpus, 8))
        self.memory = memory
    }

    // MARK: - Binary discovery

    /// Locates Apple's `container` CLI without invoking a shell.
    /// Honors `AGENT_ENCLAVE_CONTAINER_BIN` when it points to an executable
    /// absolute path without `..` traversal.
    public static func findContainerBinary(environment: [String: String] = ProcessInfo.processInfo.environment) -> String? {
        if let override = environment["AGENT_ENCLAVE_CONTAINER_BIN"], !override.isEmpty {
            guard override.hasPrefix("/"),
                  !override.split(separator: "/").contains(".."),
                  EnclavePolicy.hasNoControlCharacters(override),
                  isExecutableFile(override) else {
                return nil
            }
            return override
        }

        var candidates = [
            "/usr/local/bin/container",
            "/opt/homebrew/bin/container",
        ]
        if let pathEnv = environment["PATH"] {
            for entry in pathEnv.split(separator: ":") {
                let dir = String(entry)
                guard dir.hasPrefix("/") else { continue }
                let candidate = dir.hasSuffix("/") ? dir + "container" : dir + "/container"
                if !candidates.contains(candidate) {
                    candidates.append(candidate)
                }
            }
        }
        for path in candidates where isExecutableFile(path) {
            return path
        }
        return nil
    }

    private static func isExecutableFile(_ path: String) -> Bool {
        var st = stat()
        guard stat(path, &st) == 0 else { return false }
        let isRegular = (st.st_mode & S_IFMT) == S_IFREG
        return isRegular && access(path, X_OK) == 0
    }

    // MARK: - Argument & volume construction (pure, hermetic, testable)

    public struct PreparedInvocation: Equatable {
        public var binaryPath: String
        public var arguments: [String]
        public var strippedEnvKeys: [String]
        public var resolvedWorkspacePath: String
    }

    /// Validates paths, policy posture, and environment variables, then builds
    /// the exact `container run ...` argument vector.
    public func prepare(_ request: SandboxExecutionRequest) throws -> PreparedInvocation {
        guard let executable = request.command.first, !executable.isEmpty else {
            throw SandboxError.commandRejected("")
        }
        guard !executable.hasPrefix("-"), !executable.contains("=") else {
            throw SandboxError.commandRejected(executable)
        }
        guard EnclavePolicy.isValidContainerImage(image) else {
            throw SandboxError.invalidPolicy("invalid container image '\(image)'")
        }

        // Fail closed on host-loopback broker mode: inside a Linux microVM,
        // `127.0.0.1` is the guest loopback, not the macOS host broker. Never
        // silently widen to unrestricted networking or bind the broker to 0.0.0.0.
        if request.policy.network.mode == .broker {
            throw SandboxError.executionFailed(
                "container microVM backend currently supports --network off or --network unrestricted; "
                    + "use --backend seatbelt for host-loopback --network broker"
            )
        }

        // Reject root, home, or credential directories as workspace mounts.
        let workspacePath = try SandboxProfileCompiler.validateWorkspace(
            request.workspacePath,
            homeDir: request.homeDir,
            stateDir: request.stateDir.path
        )
        try Self.validateMountSourcePath(workspacePath)

        let (sanitizedEnv, stripped) = SeatbeltBackend.sanitizedEnvironment(
            from: request.inheritedEnvironment,
            policy: request.policy,
            tempDir: "/tmp",
            homeDir: "/tmp"
        )

        var args: [String] = [
            "run",
            "--rm",
            "--cpus", String(cpus),
            "--memory", memory,
            "--workdir", "/workspace",
        ]

        // Network isolation: default airgap (`--network none`) for `.off`.
        switch request.policy.network.mode {
        case .off:
            args.append(contentsOf: ["--network", "none"])
        case .unrestricted:
            break
        case .broker:
            // Unreachable due to fail-closed guard above.
            throw SandboxError.executionFailed("broker mode unsupported on container backend")
        }

        // Workspace mount: honor read-only policies and attenuated subpath scopes.
        if !request.policy.filesystem.allowWorkspaceWrite {
            args.append(contentsOf: ["--volume", "\(workspacePath):/workspace:ro"])
        } else if request.allowedWorkspaceWriteSubpaths.isEmpty {
            args.append(contentsOf: ["--volume", "\(workspacePath):/workspace"])
        } else {
            // Mount the root read-only, then overlay ONLY validated, non-escaping
            // relative subpaths as read-write so attenuated tokens stay monotonic.
            args.append(contentsOf: ["--volume", "\(workspacePath):/workspace:ro"])
            var seen = Set<String>()
            for rawSubpath in request.allowedWorkspaceWriteSubpaths.sorted() {
                let normalized = try Self.validateRelativeSubpath(rawSubpath)
                guard seen.insert(normalized).inserted else { continue }
                let hostSubpath = workspacePath + "/" + normalized
                guard let resolvedSubpath = SandboxProfileCompiler.realPath(hostSubpath),
                      SandboxProfileCompiler.isWithin(resolvedSubpath, workspacePath) else {
                    throw SandboxError.unsafePath(rawSubpath)
                }
                try Self.validateMountSourcePath(resolvedSubpath)
                args.append(contentsOf: ["--volume", "\(resolvedSubpath):/workspace/\(normalized)"])
            }
        }

        // Inject sanitized environment variables explicitly. Skip host `PATH`
        // (macOS `/usr/bin:/opt/homebrew/bin` is wrong inside a Linux guest)
        // and reject any variable value containing NUL bytes.
        let guestExcludedKeys: Set<String> = ["PATH", "SHELL", "HOME", "TMPDIR"]
        for key in sanitizedEnv.keys.sorted() where !guestExcludedKeys.contains(key) {
            guard let value = sanitizedEnv[key], !value.contains("\0") else { continue }
            args.append(contentsOf: ["-e", "\(key)=\(value)"])
        }
        args.append(contentsOf: ["-e", "HOME=/tmp", "-e", "TMPDIR=/tmp"])

        args.append(image)
        args.append(contentsOf: request.command)

        return PreparedInvocation(
            binaryPath: binaryPath,
            arguments: args,
            strippedEnvKeys: stripped,
            resolvedWorkspacePath: workspacePath
        )
    }

    private static func validateMountSourcePath(_ path: String) throws {
        guard !path.isEmpty,
              EnclavePolicy.hasNoControlCharacters(path),
              !path.contains(":"),
              !path.contains(",") else {
            throw SandboxError.invalidPath(path)
        }
    }

    private static func validateRelativeSubpath(_ raw: String) throws -> String {
        let trimmed = raw.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !trimmed.isEmpty,
              !raw.hasPrefix("/"),
              EnclavePolicy.hasNoControlCharacters(trimmed),
              !trimmed.contains(":"),
              !trimmed.contains(",") else {
            throw SandboxError.unsafePath(raw)
        }
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard !parts.isEmpty, !parts.contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) else {
            throw SandboxError.unsafePath(raw)
        }
        return parts.joined(separator: "/")
    }

    // MARK: - Execution

    public func run(_ request: SandboxExecutionRequest) throws -> SandboxExecutionResult {
        let prepared = try prepare(request)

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

        let fullArgs = [prepared.binaryPath] + prepared.arguments
        var argv: [UnsafeMutablePointer<CChar>?] = fullArgs.map { strdup($0) }
        argv.append(nil)
        defer {
            for ptr in argv { if let ptr { free(ptr) } }
        }

        // Pass a minimal host environment to the `container` CLI itself so
        // ambient developer secrets are never inherited by the CLI process.
        var cliEnv: [String: String] = [:]
        for key in ["PATH", "HOME", "USER", "TMPDIR", "TERM", "LANG"] {
            if let value = request.inheritedEnvironment[key] {
                cliEnv[key] = value
            }
        }
        var envp: [UnsafeMutablePointer<CChar>?] = cliEnv.keys.sorted().compactMap { key in
            guard let value = cliEnv[key] else { return nil }
            return strdup("\(key)=\(value)")
        }
        envp.append(nil)
        defer {
            for ptr in envp { if let ptr { free(ptr) } }
        }

        var pid: pid_t = 0
        let spawnStatus: Int32 = argv.withUnsafeMutableBufferPointer { argvBuffer in
            envp.withUnsafeMutableBufferPointer { envpBuffer in
                posix_spawn(
                    &pid,
                    prepared.binaryPath,
                    nil,
                    &attributes,
                    argvBuffer.baseAddress,
                    envpBuffer.baseAddress
                )
            }
        }
        guard spawnStatus == 0, pid > 0 else {
            throw SandboxError.executionFailed("posix_spawn(\(prepared.binaryPath)): \(String(cString: strerror(spawnStatus)))")
        }

        defer { _ = kill(-pid, SIGKILL) }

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
            workspacePath: prepared.resolvedWorkspacePath,
            strippedEnvKeys: prepared.strippedEnvKeys,
            profilePath: nil
        )
    }
}

/// Resolves the active `SandboxBackend` from policy + CLI selection while
/// failing closed whenever `container` is explicitly requested but absent.
public enum SandboxBackendResolver {

    public static func resolve(
        kind: SandboxBackendKind,
        networkMode: SandboxNetworkMode,
        image: String?,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) throws -> any SandboxBackend {
        let resolvedImage = image ?? AppleContainerBackend.defaultImage
        switch kind {
        case .seatbelt:
            return SeatbeltBackend()

        case .container:
            guard let bin = AppleContainerBackend.findContainerBinary(environment: environment) else {
                throw SandboxError.executionFailed(
                    "Apple 'container' CLI was not found on PATH (/usr/local/bin/container or /opt/homebrew/bin/container). "
                        + "Install it from https://github.com/apple/container or use --backend seatbelt."
                )
            }
            return AppleContainerBackend(binaryPath: bin, image: resolvedImage)

        case .auto:
            // Auto prefers microVM when installed and compatible with the
            // requested network posture; falls back to Seatbelt otherwise.
            if networkMode != .broker,
               let bin = AppleContainerBackend.findContainerBinary(environment: environment) {
                return AppleContainerBackend(binaryPath: bin, image: resolvedImage)
            }
            return SeatbeltBackend()
        }
    }
}
