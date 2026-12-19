import Foundation
import Darwin

/// Reads a hook payload without ever blocking on an interactive terminal.
public enum StdinReader {
    public static func readAll(timeoutMilliseconds: Int32 = 500, limit: Int = 1 << 20) -> Data {
        var descriptor = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
        let ready = poll(&descriptor, 1, timeoutMilliseconds)
        guard ready > 0 else { return Data() }

        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 65_536)
        while data.count < limit {
            let count = buffer.withUnsafeMutableBytes { pointer -> Int in
                guard let base = pointer.baseAddress else { return 0 }
                return read(STDIN_FILENO, base, pointer.count)
            }
            if count <= 0 { break }
            data.append(contentsOf: buffer[0..<count])
            if count < buffer.count { break }
        }
        return data
    }
}

/// Executes parsed CLI verbs. Kept free of global state so the whole thing can
/// be exercised from tests with an injected environment and state directory.
public struct Runner {

    public static let version = "1.0.0"

    public let environment: [String: String]
    public let homeDirectory: String
    public let stateDirectory: URL
    public let currentExecutablePath: String?
    public let authority: BiometricAuthority?

    public init(
        environment: [String: String] = ProcessInfo.processInfo.environment,
        homeDirectory: String? = nil,
        stateDirectory: URL? = nil,
        currentExecutablePath: String? = nil,
        authority: BiometricAuthority? = nil
    ) {
        self.environment = environment
        self.homeDirectory = homeDirectory
            ?? environment["AGENT_ENCLAVE_HOME"]
            ?? environment["HOME"]
            ?? NSHomeDirectory()
        self.stateDirectory = stateDirectory ?? StateDirectory.defaultURL(environment: environment)
        self.currentExecutablePath = currentExecutablePath ?? Bundle.main.executablePath
        self.authority = authority
    }

    internal func makeBiometricAuthority() -> BiometricAuthority {
        if let authority {
            return authority
        }
        return LiveBiometricAuthority(
            stateDir: stateDirectory,
            awayIdleSeconds: Runner.awayIdleSeconds(environment: environment),
            notifyViaAgentLume: environment["AGENT_ENCLAVE_NO_LUME"] != "1"
        )
    }

    // MARK: - Output

    internal func out(_ text: String) {
        FileHandle.standardOutput.write(Data((text + "\n").utf8))
    }

    internal func err(_ text: String) {
        FileHandle.standardError.write(Data((text + "\n").utf8))
    }

    // MARK: - Entry point

    public func run(_ arguments: [String]) -> Int32 {
        let options: CLIOptions
        do {
            options = try CLIParser.parse(arguments)
        } catch {
            let description = (error as? CLIError)?.description ?? "\(error)"
            err("agent-enclave: \(description)")
            err("")
            err(CLIParser.usageText)
            return 2
        }

        switch options.verb {
        case .help: out(CLIParser.usageText); return 0
        case .version: out("agent-enclave \(Runner.version)"); return 0
        case .check: return runCheck(options)
        case .status: return runStatus()
        case .pause: return runPause(options)
        case .resume: return runResume()
        case .audit: return runAudit(options)
        case .hook: return runHook(options)
        case .setup: return runSetup(options)
        case .watchdog: return runWatchdog(options)
        case .snapshots: return runSnapshots(options)
        case .shims: return runShims(options)
        case .ssh: return runSSH(options)
        case .gitSign: return runGitSign(options)
        case .exec: return runExec(options)
        case .run: return runRun(options)
        case .secret: return runSecret(options)
        case .grant: return runGrant(options)
        case .sudo: return runSudo(options)
        case .agents: return runAgents(options)
        case .peer: return runPeer(options)
        case .policy: return runPolicy(options)
        case .sandbox: return runSandbox(options)
        case .session: return runSession(options)
        case .broker: return runBroker(options)
        case .mcpGuard: return runMCPGuard(options)
        case .token: return runToken(options)
        case .delegate: return runDelegate(options)
        case .attest: return runAttest(options)
        case .demo: return runDemo(options)
        case .test: return runSelfTest(options)
        }
    }

    // MARK: - check

    private func runCheck(_ options: CLIOptions) -> Int32 {
        guard !options.positional.isEmpty else {
            err("agent-enclave: check needs a command, e.g. `agent-enclave check \"rm -rf /\"`")
            return 2
        }
        let command = options.positional.joined(separator: " ")
        let cwd = options.cwd ?? FileManager.default.currentDirectoryPath
        let classification = Classifier.classify(
            command,
            cwd: cwd,
            homeDir: homeDirectory,
            binaryPath: currentExecutablePath
        )
        switch classification {
        case .allow:
            out("allow  \(command)")
            return 0
        case let .challenge(match):
            out("challenge  \(match.effectClass.rawValue)  \(match.detail)")
            out("  command  \(command)")
            out("  would    ask the user: \"wants to \(match.dangerVerb)\"")
            return 2
        }
    }

    // MARK: - status

    private func runStatus() -> Int32 {
        let key = SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDirectory)
        let store = PauseStore(stateDir: stateDirectory, key: key)
        let paused = store.current()
        let hardware = SecureEnclaveKey.isHardwareAvailable()

        out("agent-enclave \(Runner.version)")
        out("")
        out("  state      \(stateDirectory.path)")
        if let paused, store.isPaused() {
            let remaining = max(0, Int(paused.pausedUntil - Date().timeIntervalSince1970))
            out("  protection paused — \(PauseStore.describe(Double(remaining))) left")
        } else if paused != nil {
            out("  protection armed (stale pause receipt ignored)")
        } else {
            out("  protection armed")
        }
        out("  authority  \(hardware ? (key?.hardwareBacked == true ? "Secure Enclave" : "Secure Enclave available") : "software key (no Secure Enclave)")")

        let log = AuditLog(stateDir: stateDirectory) {
            SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
        }
        switch log.verify() {
        case let .valid(count, hardwareSigned):
            out("  audit      \(count) entries, chain valid\(hardwareSigned ? ", signed" : "")")
        case let .broken(line, detail):
            out("  audit      BROKEN at line \(line): \(detail)")
        }

        let snapshot = LiveSessionProbe().snapshot()
        var session = snapshot.isPresent ? "present" : "not present"
        if snapshot.isSSH { session += ", ssh" }
        if snapshot.isScreenLocked { session += ", locked" }
        if snapshot.isDisplayAsleep { session += ", display asleep" }
        session += ", idle \(Int(snapshot.idleSeconds))s"
        out("  session    \(session)")

        let manager = SetupManager(homeDir: URL(fileURLWithPath: homeDirectory, isDirectory: true), binaryPath: "")
        let agents = manager.detectedAgents().map { $0.rawValue }
        out("  agents     \(agents.isEmpty ? "none detected" : agents.joined(separator: ", "))")

        // Companion app: the socket is the only signal, so this never waits.
        if environment["AGENT_ENCLAVE_NO_APP"] == "1" {
            out("  companion  disabled (AGENT_ENCLAVE_NO_APP=1)")
        } else if ApprovalSocketClient.isAvailable(stateDir: stateDirectory) {
            out("  companion  running (ui.sock)")
        } else {
            out("  companion  not running (CLI fallback)")
        }

        // Hook integrity: read-only, a handful of small files.
        let home = URL(fileURLWithPath: homeDirectory, isDirectory: true)
        let binary = SetupManager.resolveBinaryPath(homeDir: home, executablePath: currentExecutablePath)
        let hooks = HookWatchdog(homeDir: home, binaryPath: binary).checkAll()
        out("  hooks      \(hooks.allInstalledIntact ? "all intact" : "degraded: " + hooks.degradedAgents.joined(separator: ", "))")

        // Sealed secrets: names only, never a value, and never a prompt.
        let profiles = SealedSecretStore(stateDir: stateDirectory).listProfiles()
        out("  secrets    \(profiles.count) profile(s)")

        let hasContainer = AppleContainerBackend.findContainerBinary(environment: environment) != nil
        out("  sandbox    \(hasContainer ? "seatbelt + apple container (microVM)" : "seatbelt (install apple/container for microVM)")")

        // Only consult the authority key when a grant file actually exists.
        if FileManager.default.fileExists(
            atPath: stateDirectory.appendingPathComponent("grants.json").path
        ) {
            let grants = GrantStore(stateDir: stateDirectory).activeGrants()
            if !grants.isEmpty {
                out("  grants     \(grants.count) active")
            }
        }
        return 0
    }

    // MARK: - pause / resume

    private func runPause(_ options: CLIOptions) -> Int32 {
        let raw = options.duration ?? "30m"
        guard let seconds = PauseStore.parseDuration(raw) else {
            err("agent-enclave: cannot parse duration '\(raw)' — use e.g. 15m, 30m, 2h")
            return 2
        }
        guard seconds <= PauseStore.maxDurationSeconds else {
            err("agent-enclave: the longest pause is 4h")
            return 2
        }
        let key: SecureEnclaveKey
        do {
            key = try SecureEnclaveKey(kind: .authority, stateDir: stateDirectory)
        } catch {
            err("agent-enclave: could not open the authority key (\(error))")
            return 2
        }
        let store = PauseStore(stateDir: stateDirectory, key: key)
        let authority = LiveBiometricAuthority(stateDir: stateDirectory)
        switch store.activate(durationSeconds: seconds, authority: authority) {
        case let .activated(receipt):
            let until = Date(timeIntervalSince1970: receipt.pausedUntil)
            let formatter = DateFormatter()
            formatter.dateFormat = "HH:mm"
            out("agent-enclave: paused for \(PauseStore.describe(seconds)) (until \(formatter.string(from: until)))")
            out("  resume any time with `agent-enclave resume`")
            return 0
        case let .denied(reason):
            err("agent-enclave: not paused — \(reason.explanation) (\(reason.rawValue))")
            return 2
        }
    }

    private func runResume() -> Int32 {
        let store = PauseStore(stateDir: stateDirectory, key: nil)
        if store.resume() {
            out("agent-enclave: protection re-armed")
        } else {
            out("agent-enclave: protection was already armed")
        }
        return 0
    }

    // MARK: - audit

    private func runAudit(_ options: CLIOptions) -> Int32 {
        let log = AuditLog(stateDir: stateDirectory) {
            SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
        }

        if options.positional.first == "checkpoint" {
            let key: SecureEnclaveKey
            do {
                key = try SecureEnclaveKey(kind: .audit, stateDir: stateDirectory)
            } catch {
                err("agent-enclave: could not open the audit key (\(error))")
                return 2
            }
            do {
                let checkpoint = try log.saveCheckpoint(using: key)
                let origin = checkpoint.hw ? "hardware signed" : "software signed"
                out("audit: checkpoint saved at seq \(checkpoint.seq) (\(origin))")
                return 0
            } catch {
                err("agent-enclave: \(error)")
                return 2
            }
        }

        if options.verify {
            switch log.verify() {
            case let .valid(count, hardwareSigned):
                out("audit: \(count) entries, hash chain valid\(hardwareSigned ? ", hardware signed" : ", software only")")
                switch log.verifyCheckpoint(
                    using: SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
                ) {
                case .missing:
                    out("audit: no checkpoint yet (run `agent-enclave audit checkpoint`)")
                case let .valid(seq):
                    out("audit: checkpoint valid at seq \(seq)")
                case let .broken(detail):
                    err("audit: CHECKPOINT BROKEN — \(detail)")
                    return 2
                }
                return 0
            case let .broken(line, detail):
                err("audit: BROKEN at line \(line) — \(detail)")
                return 2
            }
        }

        let count = options.tail ?? 20
        let entries = log.tail(count)
        guard !entries.isEmpty else {
            out("audit: no entries yet")
            return 0
        }
        let formatter = DateFormatter()
        formatter.dateFormat = "MM-dd HH:mm:ss"
        for entry in entries {
            let stamp = formatter.string(from: Date(timeIntervalSince1970: entry.ts))
            let klass = entry.effectClass ?? "-"
            let reason = entry.reason.map { "  \($0)" } ?? ""
            out("\(stamp)  \(entry.seq)\t\(entry.decision)\t\(klass)\t\(entry.adapter)\(reason)")
            out("          \(entry.cmdHead)")
        }
        return 0
    }

    // MARK: - hook

    private func runHook(_ options: CLIOptions) -> Int32 {
        guard let kind = options.agent else {
            // Without a known schema we cannot render a decision the host will
            // understand, but we still refuse rather than allow.
            err("agent-enclave: hook needs --adapter <claude|antigravity|hermes|codex|cursor>")
            return 2
        }

        let payload = StdinReader.readAll()
        switch kind.inspect(stdin: payload, fallbackCwd: FileManager.default.currentDirectoryPath) {
        case let .malformed(why):
            return deny(kind, reason: .internalError, detail: "malformed hook payload: \(why)", options: options)
        case .notShellTool:
            return allow(kind)
        case let .accepted(input):
            return decide(kind, input: input, options: options)
        }
    }

    private func decide(_ kind: AdapterKind, input: AdapterInput, options: CLIOptions) -> Int32 {
        let log = AuditLog(stateDir: stateDirectory) {
            SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
        }

        // A pause is honoured only while its signed receipt is valid; anything
        // unverifiable reads as "not paused".
        if PauseStore.hasReceipt(stateDirectory: stateDirectory) {
            let key = SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDirectory)
            if PauseStore(stateDir: stateDirectory, key: key).isPaused() {
                log.append(
                    event: "pre_tool_call",
                    adapter: kind.rawValue,
                    command: input.command,
                    decision: "paused"
                )
                return allow(kind)
            }
        }

        let classification = Classifier.classify(
            input.command,
            cwd: input.cwd,
            homeDir: homeDirectory,
            binaryPath: currentExecutablePath,
            options: PolicyOptions.fromEnvironment(environment)
        )

        switch classification {
        case .allow:
            log.append(
                event: "pre_tool_call",
                adapter: kind.rawValue,
                command: input.command,
                decision: "allow"
            )
            return allow(kind)

        case let .challenge(match):
            let challengeLog = AuditLog(stateDir: stateDirectory) {
                try? SecureEnclaveKey(kind: .audit, stateDir: stateDirectory)
            }
            if options.dryRun {
                challengeLog.append(
                    event: "pre_tool_call",
                    adapter: kind.rawValue,
                    effectClass: match.effectClass.rawValue,
                    command: input.command,
                    decision: "deny",
                    reason: "dry-run"
                )
                return deny(kind, reason: .userDeclined, detail: match.detail, hookEvent: input.hookEvent, options: options)
            }

            // The companion app owns the richer prompt (and the snapshot). If it
            // is missing, wedged or answers nonsense we fall straight through to
            // the standalone Touch ID sheet — one prompt, never zero.
            if let response = companionDecision(
                input: input,
                match: match,
                adapterName: kind.rawValue,
                displayName: kind.displayName
            ) {
                if response.approved {
                    var reason = "approved"
                    if let snapshotId = response.snapshotId, !snapshotId.isEmpty {
                        reason = "approved (snapshot:\(snapshotId))"
                    }
                    challengeLog.append(
                        event: "pre_tool_call",
                        adapter: kind.rawValue,
                        effectClass: match.effectClass.rawValue,
                        command: input.command,
                        decision: "allow",
                        reason: reason
                    )
                    return allow(kind)
                }
                let reason = response.denialReason.flatMap(DenialReason.init(rawValue:)) ?? .userDeclined
                challengeLog.append(
                    event: "pre_tool_call",
                    adapter: kind.rawValue,
                    effectClass: match.effectClass.rawValue,
                    command: input.command,
                    decision: "deny",
                    reason: reason.rawValue
                )
                return deny(kind, reason: reason, detail: match.detail, hookEvent: input.hookEvent, options: options)
            }

            let authority = LiveBiometricAuthority(
                stateDir: stateDirectory,
                awayIdleSeconds: Self.awayIdleSeconds(environment: environment)
            )
            let outcome = authority.authorize(
                agentDisplayName: kind.displayName,
                dangerVerb: match.dangerVerb,
                command: input.command
            )
            if outcome.approved {
                challengeLog.append(
                    event: "pre_tool_call",
                    adapter: kind.rawValue,
                    effectClass: match.effectClass.rawValue,
                    command: input.command,
                    decision: "allow",
                    reason: "approved"
                )
                return allow(kind)
            }
            let reason = outcome.reason ?? .userDeclined
            challengeLog.append(
                event: "pre_tool_call",
                adapter: kind.rawValue,
                effectClass: match.effectClass.rawValue,
                command: input.command,
                decision: "deny",
                reason: reason.rawValue
            )
            return deny(kind, reason: reason, detail: match.detail, hookEvent: input.hookEvent, options: options)
        }
    }

    private func allow(_ kind: AdapterKind) -> Int32 {
        let rendered = kind.renderAllow()
        if !rendered.stdout.isEmpty {
            FileHandle.standardOutput.write(Data(rendered.stdout.utf8))
        }
        return rendered.exitCode
    }

    private func deny(
        _ kind: AdapterKind,
        reason: DenialReason,
        detail: String,
        hookEvent: String? = nil,
        options: CLIOptions
    ) -> Int32 {
        var detail = detail
        if options.dryRun { detail += " (dry-run: no prompt was shown)" }
        let rendered = kind.renderDeny(reason: reason, detail: detail, hookEvent: hookEvent)
        FileHandle.standardOutput.write(Data(rendered.stdout.utf8))
        FileHandle.standardError.write(Data(rendered.stderr.utf8))
        return rendered.exitCode
    }

    static func awayIdleSeconds(environment: [String: String]) -> Int {
        if let raw = environment["AGENT_ENCLAVE_AWAY_IDLE_SECONDS"], let value = Int(raw), value >= 0 {
            return value
        }
        return 600
    }

    /// Asks the companion app, when one is listening. `nil` means "no companion
    /// answered (or its approval signature did not verify)" and the caller must
    /// fall back to the Touch ID sheet.
    private func companionDecision(
        input: AdapterInput,
        match: ClassificationMatch,
        adapterName: String,
        displayName: String
    ) -> ApprovalResponse? {
        guard environment["AGENT_ENCLAVE_NO_APP"] != "1" else { return nil }
        guard ApprovalSocketClient.isAvailable(stateDir: stateDirectory) else { return nil }
        let request = ApprovalRequest(
            requestId: UUID().uuidString,
            nonce: ApprovalRequest.makeNonce(),
            agent: adapterName,
            agentDisplayName: displayName,
            effectClass: match.effectClass.rawValue,
            dangerVerb: match.dangerVerb,
            detail: match.detail,
            command: input.command,
            cwd: input.cwd,
            matchedCommand: match.matchedCommand,
            snapshotTargets: APFSSnapshotStore.extractDeletableTargets(
                command: input.command,
                cwd: input.cwd,
                homeDir: homeDirectory
            )
        )
        guard let response = ApprovalSocketClient(stateDir: stateDirectory).requestApproval(request) else {
            return nil
        }
        if response.approved {
            // Same-UID rogue processes can squat ui.sock. Never trust `approved == true`
            // without a valid Secure Enclave authority signature bound to this exact request.
            guard let authorityKey = SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDirectory),
                  ApprovalResponse.verify(response, for: request, with: authorityKey) else {
                return nil
            }
        }
        return response
    }

    // MARK: - watchdog

    private func runWatchdog(_ options: CLIOptions) -> Int32 {
        let home = URL(fileURLWithPath: homeDirectory, isDirectory: true)
        let binary = SetupManager.resolveBinaryPath(
            override: options.binary,
            homeDir: home,
            executablePath: currentExecutablePath
        )
        let watchdog = HookWatchdog(homeDir: home, binaryPath: binary)

        out("agent-enclave watchdog")
        out("")
        var summary = watchdog.checkAll()
        for report in summary.reports {
            let name = report.displayName.padding(toLength: 14, withPad: " ", startingAt: 0)
            let state = report.state.rawValue.padding(toLength: 14, withPad: " ", startingAt: 0)
            var line = "  \(name)\(state)\(report.detail)"
            if !report.configPaths.isEmpty {
                let paths = report.configPaths.map { SetupFormat.shorten($0, homeDir: home) }
                line += " — \(paths.joined(separator: ", "))"
            }
            out(line)
        }
        out("")

        guard options.repair else {
            if summary.allInstalledIntact {
                out("  all installed hooks intact")
                return 0
            }
            out("  degraded: \(summary.degradedAgents.joined(separator: ", "))")
            out("  run `agent-enclave watchdog --repair` to re-wire them")
            return 1
        }

        let outcomes = watchdog.repairAllDegraded()
        if outcomes.isEmpty {
            out("  nothing to repair")
            return 0
        }
        for outcome in outcomes {
            out("  repaired \(outcome.agent.rawValue)")
        }
        summary = watchdog.checkAll()
        out("")
        out(summary.allInstalledIntact ? "  all installed hooks intact" : "  still degraded: \(summary.degradedAgents.joined(separator: ", "))")
        return summary.allInstalledIntact ? 0 : 1
    }

    // MARK: - snapshots

    private func runSnapshots(_ options: CLIOptions) -> Int32 {
        let store = APFSSnapshotStore(stateDir: stateDirectory, homeDir: homeDirectory)
        let action = options.positional.first ?? "list"
        let formatter = DateFormatter()
        formatter.dateFormat = "MM-dd HH:mm:ss"

        switch action {
        case "list":
            let manifests = store.listSnapshots()
            guard !manifests.isEmpty else {
                out("snapshots: none")
                return 0
            }
            for manifest in manifests {
                let stamp = formatter.string(from: Date(timeIntervalSince1970: manifest.createdAt))
                let restored = manifest.restoredAt == nil ? "" : "  restored"
                out("  \(manifest.id)  \(stamp)  \(manifest.items.count) item(s)  \(manifest.agent)\(restored)")
                out("      \(manifest.command)")
            }
            return 0

        case "restore":
            guard options.positional.count >= 2 else {
                err("agent-enclave: snapshots restore needs a snapshot id")
                return 2
            }
            let id = options.positional[1]
            guard let manifest = store.loadSnapshot(id: id) else {
                err("agent-enclave: snapshot '\(id)' was not found")
                return 2
            }
            if options.dryRun {
                out("snapshots: dry run — would restore \(manifest.items.count) path(s) from \(id)")
                for item in manifest.items {
                    out("  \(SetupFormat.shorten(item.originalPath, homeDir: URL(fileURLWithPath: homeDirectory)))")
                }
                return 0
            }
            // Restoring overwrites existing files on disk; require live human presence
            // so a same-UID agent cannot plant a manifest and overwrite user files.
            let authority = LiveBiometricAuthority(
                stateDir: stateDirectory,
                awayIdleSeconds: Self.awayIdleSeconds(environment: environment)
            )
            let outcome = authority.authorize(
                agentDisplayName: "agent-enclave",
                dangerVerb: "restore snapshot \(id)",
                command: "agent-enclave snapshots restore \(id)"
            )
            guard outcome.approved else {
                let reason = outcome.reason ?? .userDeclined
                err("agent-enclave: restore declined — \(reason.explanation) (\(reason.rawValue))")
                return 2
            }
            do {
                let restored = try store.restoreSnapshot(id: id, allowHardened: true)
                out("snapshots: restored \(restored.count) path(s) from \(id)")
                for path in restored {
                    out("  \(SetupFormat.shorten(path, homeDir: URL(fileURLWithPath: homeDirectory)))")
                }
                return 0
            } catch {
                err("agent-enclave: \(error)")
                return 2
            }

        case "prune":
            let removed = store.pruneSnapshots()
            out("snapshots: pruned \(removed) snapshot(s)")
            return 0

        default:
            err("agent-enclave: unknown snapshots action '\(action)' — use list, restore <id>, or prune")
            return 2
        }
    }

    // MARK: - shims

    private func runShims(_ options: CLIOptions) -> Int32 {
        let action = options.positional.first ?? "status"
        let home = URL(fileURLWithPath: homeDirectory, isDirectory: true)
        let binary = SetupManager.resolveBinaryPath(
            override: options.binary,
            homeDir: home,
            executablePath: currentExecutablePath
        )
        let directory = PathShims.shimsDirectory(stateDir: stateDirectory)

        switch action {
        case "status":
            let status = PathShims.status(stateDir: stateDirectory, binaryPath: binary)
            out("agent-enclave shims")
            out("")
            var installed = 0
            for tool in PathShims.tools {
                let ok = status[tool] ?? false
                if ok { installed += 1 }
                out("  \(tool.padding(toLength: 10, withPad: " ", startingAt: 0))\(ok ? "installed" : "not installed")")
            }
            out("")
            out("  directory  \(directory.path)")
            return installed == 0 ? 1 : 0

        case "install":
            do {
                let written = try PathShims.install(stateDir: stateDirectory, binaryPath: binary)
                out("agent-enclave shims: installed \(written.count) shim(s) in \(directory.path)")
                out("")
                out("  Put this ahead of PATH for the agent process:")
                out("")
                out("    export PATH=\"\(directory.path):$PATH\"")
                return 0
            } catch {
                err("agent-enclave: \(error.localizedDescription)")
                return 2
            }

        case "remove":
            if options.dryRun {
                let installedCount = PathShims.status(stateDir: stateDirectory, binaryPath: binary).values.filter { $0 }.count
                out("agent-enclave shims: dry run — would remove \(installedCount) shim(s)")
                return 0
            }
            // Removing the gate's shims is exactly what a rogue agent wants.
            let outcome = LiveBiometricAuthority(stateDir: stateDirectory).authorize(
                agentDisplayName: "agent-enclave",
                dangerVerb: "remove its command shims",
                command: "agent-enclave shims remove"
            )
            guard outcome.approved else {
                let reason = outcome.reason ?? .userDeclined
                err("agent-enclave: shims left in place — \(reason.explanation) (\(reason.rawValue))")
                return 2
            }
            do {
                let removed = try PathShims.remove(stateDir: stateDirectory)
                out("agent-enclave shims: removed \(removed.count) shim(s)")
                return 0
            } catch {
                err("agent-enclave: \(error.localizedDescription)")
                return 2
            }

        case "gate":
            return runShimsGate(options, arguments: Array(options.positional.dropFirst()))

        default:
            err("agent-enclave: unknown shims action '\(action)' — use status, install, remove, or gate")
            return 2
        }
    }

    /// The decision point every installed shim calls.
    private func runShimsGate(_ options: CLIOptions, arguments: [String]) -> Int32 {
        var words = arguments
        if let tool = options.tool, words.first != tool {
            words.insert(tool, at: 0)
        }
        guard !words.isEmpty else {
            err("agent-enclave: shims gate needs a command, e.g. `agent-enclave shims gate -- rm -rf /tmp/x`")
            return 2
        }

        let command = words.map(Self.shellQuote).joined(separator: " ")
        let cwd = options.cwd ?? FileManager.default.currentDirectoryPath
        let classification = Classifier.classify(
            command,
            cwd: cwd,
            homeDir: homeDirectory,
            binaryPath: currentExecutablePath,
            options: PolicyOptions.fromEnvironment(environment)
        )

        switch classification {
        case .allow:
            return 0

        case let .challenge(match):
            if options.dryRun {
                err("agent-enclave: \(match.effectClass.rawValue) — \(match.detail) (dry-run: nothing was prompted)")
                return 2
            }

            let adapterName = options.agent?.rawValue ?? "shim"
            let displayName = options.agent?.displayName ?? "An agent"
            let log = AuditLog(stateDir: stateDirectory) {
                try? SecureEnclaveKey(kind: .audit, stateDir: stateDirectory)
            }

            if PauseStore.hasReceipt(stateDirectory: stateDirectory) {
                let key = SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDirectory)
                if PauseStore(stateDir: stateDirectory, key: key).isPaused() {
                    log.append(event: "shim_gate", adapter: adapterName, command: command, decision: "paused")
                    return 0
                }
            }

            let input = AdapterInput(
                kind: options.agent ?? .claude,
                command: command,
                cwd: cwd
            )
            if let response = companionDecision(
                input: input,
                match: match,
                adapterName: adapterName,
                displayName: displayName
            ) {
                if response.approved {
                    var reason = "approved"
                    if let snapshotId = response.snapshotId, !snapshotId.isEmpty {
                        reason = "approved (snapshot:\(snapshotId))"
                    }
                    log.append(
                        event: "shim_gate",
                        adapter: adapterName,
                        effectClass: match.effectClass.rawValue,
                        command: command,
                        decision: "allow",
                        reason: reason
                    )
                    return 0
                }
                let reason = response.denialReason.flatMap(DenialReason.init(rawValue:)) ?? .userDeclined
                log.append(
                    event: "shim_gate",
                    adapter: adapterName,
                    effectClass: match.effectClass.rawValue,
                    command: command,
                    decision: "deny",
                    reason: reason.rawValue
                )
                err("agent-enclave: \(reason.explanation)")
                return 2
            }

            let authority = LiveBiometricAuthority(
                stateDir: stateDirectory,
                awayIdleSeconds: Self.awayIdleSeconds(environment: environment)
            )
            let outcome = authority.authorize(
                agentDisplayName: displayName,
                dangerVerb: match.dangerVerb,
                command: command
            )
            if outcome.approved {
                log.append(
                    event: "shim_gate",
                    adapter: adapterName,
                    effectClass: match.effectClass.rawValue,
                    command: command,
                    decision: "allow",
                    reason: "approved"
                )
                return 0
            }
            let reason = outcome.reason ?? .userDeclined
            log.append(
                event: "shim_gate",
                adapter: adapterName,
                effectClass: match.effectClass.rawValue,
                command: command,
                decision: "deny",
                reason: reason.rawValue
            )
            err("agent-enclave: \(reason.explanation)")
            return 2
        }
    }

    /// Quotes one argv word so the classifier sees the same command the shim
    /// would have executed.
    static func shellQuote(_ value: String) -> String {
        let safe = !value.isEmpty && value.allSatisfy { character in
            character.isLetter || character.isNumber || "/._-+:@%=,.~^".contains(character)
        }
        if safe { return value }
        return "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    // MARK: - setup

    private func runSetup(_ options: CLIOptions) -> Int32 {
        let home = URL(fileURLWithPath: homeDirectory, isDirectory: true)
        let binary = SetupManager.resolveBinaryPath(
            override: options.binary,
            homeDir: home,
            executablePath: currentExecutablePath
        )
        let manager = SetupManager(homeDir: home, binaryPath: binary, dryRun: options.dryRun)

        var targets: [SetupAgent] = []
        for raw in options.positional {
            guard let agent = SetupAgent.resolve(raw) else {
                err("agent-enclave: unknown agent '\(raw)' — choose from \(SetupAgent.names)")
                return 2
            }
            targets.append(agent)
        }
        if targets.isEmpty { targets = manager.detectedAgents() }
        if targets.isEmpty {
            out("agent-enclave setup")
            out("")
            out("  No supported agents found in \(home.path).")
            out("  Looked for: \(SetupAgent.allCases.map { "~/" + $0.detectionPath }.joined(separator: ", "))")
            out("")
            out("  Run `agent-enclave setup <claude|antigravity|hermes|codex|cursor>` to configure one anyway.")
            return 1
        }

        if options.remove && !options.dryRun {
            // Removing the gate is exactly what a rogue agent would want.
            let authority = LiveBiometricAuthority(stateDir: stateDirectory)
            let outcome = authority.authorize(
                agentDisplayName: "agent-enclave",
                dangerVerb: "remove its own safety hooks",
                command: "agent-enclave setup --remove"
            )
            guard outcome.approved else {
                let reason = outcome.reason ?? .userDeclined
                err("agent-enclave: hooks left in place — \(reason.explanation) (\(reason.rawValue))")
                return 2
            }
        }

        if !options.dryRun && !options.assumeYes {
            guard isatty(STDIN_FILENO) == 1 else {
                err("agent-enclave: non-interactive shell — re-run with --yes to apply")
                return 1
            }
            let prompt = options.remove ? "  Remove these hooks? [Y/n] " : "  Configure these hooks? [Y/n] "
            out(prompt)
            let answer = readLine()
            let confirmed = answer.map { !$0.trimmingCharacters(in: .whitespaces).lowercased().hasPrefix("n") } ?? false
            guard confirmed else {
                out("  nothing changed")
                return 0
            }
        }

        out(options.remove ? "agent-enclave setup — removing hooks" : "agent-enclave setup")
        out("")
        out("  binary    \(binary)")
        if options.dryRun { out("  dry run   nothing will be written") }
        out("")

        let outcomes = options.remove
            ? manager.remove(agents: targets)
            : manager.install(agents: targets)
        for outcome in outcomes {
            for change in outcome.changes {
                out(SetupFormat.changeLine(agent: outcome.agent, change: change, homeDir: home))
            }
        }
        out("")
        let configured = outcomes.filter { $0.isConfigured }.map { $0.agent.rawValue }
        if options.remove {
            out(options.dryRun ? "  dry run — would remove hooks" : "  done — hooks removed")
        } else if configured.isEmpty {
            out("  nothing to configure")
        } else if options.dryRun {
            out("  dry run — would wire up \(configured.joined(separator: ", "))")
        } else {
            out("  done — \(configured.joined(separator: ", ")) wired up")
        }
        return 0
    }

    // MARK: - ssh

    private func runSSH(_ options: CLIOptions) -> Int32 {
        let action = options.positional.first ?? "status"
        switch action {
        case "keygen":
            guard let identity = sshIdentity(createIfMissing: true) else {
                err("agent-enclave: could not open the SSH key in \(stateDirectory.path)")
                return 2
            }
            out("agent-enclave ssh")
            out("")
            out("  blob         \(identity.key.blobURL.path)")
            out("  fingerprint  \(SSHPublicKey.fingerprintSHA256(blob: identity.blob))")
            out("  access       \(identity.key.hardwareBacked ? identity.key.effectiveAccessPolicy.rawValue : "software")")
            out("  \(SSHPublicKey.authorizedKeyLine(blob: identity.blob, comment: Self.sshComment))")
            if identity.key.hardwareBacked && identity.key.effectiveAccessPolicy != .biometryCurrentSet {
                out("")
                out("  warning      biometryCurrentSet was unavailable; key fell back to \(identity.key.effectiveAccessPolicy.rawValue)")
            }
            if identity.key.wasRotated {
                out("")
                out("  note         the previous SSH key could not be loaded and was rotated (recorded in audit log)")
            }
            return 0

        case "pubkey":
            guard let identity = sshIdentity(createIfMissing: false) else {
                err("agent-enclave: no SSH key yet — run `agent-enclave ssh keygen`")
                return 2
            }
            out(SSHPublicKey.authorizedKeyLine(blob: identity.blob, comment: Self.sshComment))
            return 0

        case "agent":
            return runSSHAgent(options)

        case "status":
            return runSSHStatus(options)

        case "setup-git":
            return runSSHSetupGit()

        default:
            err("agent-enclave: unknown ssh action '\(action)' — use keygen, pubkey, agent, status, or setup-git")
            return 2
        }
    }

    private static let sshComment = "agent-enclave"

    private func sshIdentity(createIfMissing: Bool = false) -> (key: SecureEnclaveKey, blob: Data)? {
        let key: SecureEnclaveKey?
        if createIfMissing {
            key = try? SecureEnclaveKey(kind: .ssh, stateDir: stateDirectory)
        } else {
            key = SecureEnclaveKey.loadIfExists(kind: .ssh, stateDir: stateDirectory)
        }
        guard let key else { return nil }
        if key.wasRotated {
            let log = AuditLog(stateDir: stateDirectory) {
                SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
            }
            log.recordKeyRotation(
                kind: SecureEnclaveKey.Kind.ssh.rawValue,
                previousBlobSha256: key.previousBlobSha256,
                hardwareBacked: key.hardwareBacked
            )
        }
        guard let x963 = key.publicKeyUncompressedData,
              let blob = SSHPublicKey.blob(fromUncompressedX963: x963) else { return nil }
        return (key, blob)
    }

    private func sshSocketURL(_ options: CLIOptions) -> URL {
        if let socket = options.socket, !socket.isEmpty {
            return URL(fileURLWithPath: (socket as NSString).expandingTildeInPath)
        }
        return SSHAgentServer.defaultSocketURL(stateDir: stateDirectory)
    }

    private func runSSHAgent(_ options: CLIOptions) -> Int32 {
        guard let identity = sshIdentity() else {
            err("agent-enclave: no SSH key yet — run `agent-enclave ssh keygen`")
            return 2
        }
        let socketURL = sshSocketURL(options)
        let log = AuditLog(stateDir: stateDirectory) {
            SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
        }
        let authority = LiveBiometricAuthority(
            stateDir: stateDirectory,
            awayIdleSeconds: Self.awayIdleSeconds(environment: environment),
            notifyViaAgentLume: environment["AGENT_ENCLAVE_NO_LUME"] != "1",
            reuseDurationSeconds: options.reuse ?? 0
        )
        let handler = SSHAgentHandler(
            key: identity.key,
            comment: Self.sshComment,
            authority: authority,
            auditLog: log,
            notifyLume: environment["AGENT_ENCLAVE_NO_LUME"] != "1",
            environment: environment
        )
        let server = SSHAgentServer(socketURL: socketURL, handler: handler)
        do {
            try server.start()
        } catch {
            err("agent-enclave: \(error)")
            return 2
        }

        out("agent-enclave ssh-agent")
        out("")
        out("  socket     \(socketURL.path)")
        out("  key        \(SSHPublicKey.fingerprintSHA256(blob: identity.blob))")
        out("")
        out("  export SSH_AUTH_SOCK=\"\(socketURL.path)\"")
        out("")
        out("  stop with Ctrl-C")

        // Hold the process open until the operator stops it.
        let semaphore = DispatchSemaphore(value: 0)
        let queue = DispatchQueue(label: "com.matthewbmerino.agent-enclave.ssh-agent.signals")
        var sources: [DispatchSourceSignal] = []
        var previousHandlers: [Int32: sig_t] = [:]
        for number in [SIGINT, SIGTERM] {
            previousHandlers[number] = signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: queue)
            source.setEventHandler {
                server.stop()
                semaphore.signal()
            }
            source.resume()
            sources.append(source)
        }
        semaphore.wait()
        for source in sources { source.cancel() }
        for (number, handler) in previousHandlers {
            signal(number, handler)
        }
        server.stop()
        return 0
    }

    private func runSSHStatus(_ options: CLIOptions) -> Int32 {
        let socketURL = sshSocketURL(options)
        out("agent-enclave ssh")
        out("")
        if let identity = sshIdentity() {
            out("  key          \(SSHPublicKey.fingerprintSHA256(blob: identity.blob))")
            out("  hardware     \(identity.key.hardwareBacked ? "Secure Enclave" : "software key")")
        } else {
            out("  key          none yet (run `agent-enclave ssh keygen`)")
        }
        out("  socket       \(socketURL.path)")

        guard FileManager.default.fileExists(atPath: socketURL.path) else {
            out("  agent        not running")
            return 1
        }
        guard let identities = SSHAgentClient(socketURL: socketURL).requestIdentities() else {
            out("  agent        socket present but not answering")
            return 1
        }
        out("  agent        running, \(identities.count) identity(ies)")
        for identity in identities {
            out("    \(SSHPublicKey.fingerprintSHA256(blob: identity.blob))  \(identity.comment)")
        }
        return 0
    }

    private func runSSHSetupGit() -> Int32 {
        guard let identity = sshIdentity() else {
            err("agent-enclave: no SSH key yet — run `agent-enclave ssh keygen`")
            return 2
        }
        let publicKeyPath = stateDirectory.appendingPathComponent("ssh.pub", isDirectory: false)
        let line = SSHPublicKey.authorizedKeyLine(blob: identity.blob, comment: Self.sshComment) + "\n"
        do {
            _ = try StateDirectory.ensurePrivate(stateDirectory)
            try Data(line.utf8).write(to: publicKeyPath, options: .atomic)
            _ = chmod(publicKeyPath.path, 0o644)
        } catch {
            err("agent-enclave: cannot write \(publicKeyPath.path)")
            return 2
        }

        let binary = SetupManager.resolveBinaryPath(
            homeDir: URL(fileURLWithPath: homeDirectory, isDirectory: true),
            executablePath: currentExecutablePath
        )
        out("agent-enclave ssh setup-git")
        out("")
        out("  public key  \(publicKeyPath.path)")
        out("")
        out("  Run:")
        out("")
        for command in GitSigner.gitConfigCommands(binaryPath: binary, publicKeyPath: publicKeyPath.path) {
            out("    \(command)")
        }
        return 0
    }

    // MARK: - git-sign

    private func runGitSign(_ options: CLIOptions) -> Int32 {
        let log = AuditLog(stateDir: stateDirectory) {
            SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
        }
        let authority = LiveBiometricAuthority(
            stateDir: stateDirectory,
            awayIdleSeconds: Self.awayIdleSeconds(environment: environment),
            notifyViaAgentLume: environment["AGENT_ENCLAVE_NO_LUME"] != "1"
        )
        let result = GitSigner.runCLI(
            arguments: options.positional,
            stdinData: { StdinReader.readAll(timeoutMilliseconds: 2_000, limit: 1 << 20) },
            stateDir: stateDirectory,
            authority: authority,
            auditLog: log,
            notifyLume: environment["AGENT_ENCLAVE_NO_LUME"] != "1"
        )
        if !result.stdout.isEmpty {
            FileHandle.standardOutput.write(result.stdout)
        }
        if !result.stderr.isEmpty {
            FileHandle.standardError.write(Data(result.stderr.utf8))
        }
        return result.exitCode
    }

    // MARK: - exec

    private func runExec(_ options: CLIOptions) -> Int32 {
        let words = options.positional
        guard !words.isEmpty else {
            err("agent-enclave: exec needs a command, e.g. `agent-enclave exec -- rm -rf build`")
            return 2
        }
        let cwd = options.cwd ?? FileManager.default.currentDirectoryPath
        let command = words.map(Self.shellQuote).joined(separator: " ")
        let policy = PolicyOptions.fromEnvironment(environment)
        let risk = Classifier.evaluateRisk(
            command,
            cwd: cwd,
            homeDir: homeDirectory,
            binaryPath: currentExecutablePath,
            options: policy
        )
        let log = AuditLog(stateDir: stateDirectory) {
            SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
        }

        // `--snapshot` runs before anything else: the point is to have a copy
        // even when the command turns out to be benign.
        var snapshotId: String?
        if options.snapshot {
            snapshotId = captureSnapshot(command: command, cwd: cwd, agent: "exec")
            if let snapshotId {
                out("exec: snapshot \(snapshotId)")
            }
        }
        let snapshotReason = snapshotId.map { "snapshot:\($0)" }

        if options.observe {
            if let match = risk.match {
                log.append(
                    event: "exec",
                    adapter: "exec",
                    effectClass: match.effectClass.rawValue,
                    command: command,
                    decision: "observe",
                    reason: snapshotReason ?? "observe"
                )
                out("exec (observe): would challenge \(match.effectClass.rawValue) — \(match.detail)")
            } else {
                log.append(event: "exec", adapter: "exec", command: command, decision: "allow", reason: snapshotReason)
            }
            return runChild(words, cwd: cwd)
        }

        if let match = risk.match {
            if options.dryRun {
                log.append(
                    event: "exec",
                    adapter: "exec",
                    effectClass: match.effectClass.rawValue,
                    command: command,
                    decision: "deny",
                    reason: "dry-run"
                )
                err("agent-enclave: \(match.effectClass.rawValue) — \(match.detail) (dry-run: nothing was prompted)")
                return 2
            }

            // A scoped grant can stand in for a prompt ONLY on local, non-hardened,
            // in-workspace reversible work — never remote force-pushes or hardened targets.
            let store = GrantStore(stateDir: stateDirectory)
            if let scope = grantScope(covering: match, snapshotCaptured: snapshotId != nil),
               store.isGranted(scope: scope, workspace: cwd) {
                log.append(
                    event: "exec",
                    adapter: "exec",
                    effectClass: match.effectClass.rawValue,
                    command: command,
                    decision: "allow",
                    reason: "grant:\(scope.rawValue)"
                )
                return runChild(words, cwd: cwd)
            }

            let input = AdapterInput(kind: options.agent ?? .claude, command: command, cwd: cwd)
            if let response = companionDecision(
                input: input,
                match: match,
                adapterName: "exec",
                displayName: "agent-enclave exec"
            ) {
                if response.approved {
                    log.append(
                        event: "exec",
                        adapter: "exec",
                        effectClass: match.effectClass.rawValue,
                        command: command,
                        decision: "allow",
                        reason: response.snapshotId.map { "approved (snapshot:\($0))" } ?? "approved"
                    )
                    return runChild(words, cwd: cwd)
                }
                let reason = response.denialReason.flatMap(DenialReason.init(rawValue:)) ?? .userDeclined
                log.append(
                    event: "exec",
                    adapter: "exec",
                    effectClass: match.effectClass.rawValue,
                    command: command,
                    decision: "deny",
                    reason: reason.rawValue
                )
                err("agent-enclave: \(reason.explanation)")
                return 2
            }

            let authority = LiveBiometricAuthority(
                stateDir: stateDirectory,
                awayIdleSeconds: Self.awayIdleSeconds(environment: environment)
            )
            let outcome = authority.authorize(
                agentDisplayName: "agent-enclave exec",
                dangerVerb: match.dangerVerb,
                command: command
            )
            guard outcome.approved else {
                let reason = outcome.reason ?? .userDeclined
                log.append(
                    event: "exec",
                    adapter: "exec",
                    effectClass: match.effectClass.rawValue,
                    command: command,
                    decision: "deny",
                    reason: reason.rawValue
                )
                err("agent-enclave: not run — \(reason.explanation) (\(reason.rawValue))")
                return 2
            }
            log.append(
                event: "exec",
                adapter: "exec",
                effectClass: match.effectClass.rawValue,
                command: command,
                decision: "allow",
                reason: snapshotReason ?? "approved"
            )
            return runChild(words, cwd: cwd)
        }

        log.append(event: "exec", adapter: "exec", command: command, decision: "allow", reason: snapshotReason)
        return runChild(words, cwd: cwd)
    }

    private func grantScope(covering match: ClassificationMatch, snapshotCaptured: Bool) -> GrantScope? {
        for scope in GrantScope.allCases where scope.covers(match, snapshotCaptured: snapshotCaptured) {
            return scope
        }
        return nil
    }

    private func captureSnapshot(command: String, cwd: String, agent: String) -> String? {
        let store = APFSSnapshotStore(stateDir: stateDirectory, homeDir: homeDirectory)
        let targets = APFSSnapshotStore.extractDeletableTargets(
            command: command,
            cwd: cwd,
            homeDir: homeDirectory
        )
        guard !targets.isEmpty else { return nil }
        guard let manifest = try? store.createSnapshot(
            targets: targets,
            agent: agent,
            command: command,
            cwd: cwd
        ) else { return nil }
        return manifest.id
    }

    private func runChild(_ words: [String], cwd: String, environment: [String: String]? = nil) -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = words
        process.currentDirectoryURL = URL(fileURLWithPath: cwd, isDirectory: true)
        // Only override the inherited environment when the caller has one to
        // merge; setting `environment = [:]` would starve the child of PATH.
        if let environment {
            process.environment = environment
        }
        process.standardInput = FileHandle.standardInput
        process.standardOutput = FileHandle.standardOutput
        process.standardError = FileHandle.standardError
        do {
            try process.run()
        } catch {
            err("agent-enclave: could not run \(words[0]): \(error.localizedDescription)")
            return 127
        }
        process.waitUntilExit()
        let status = process.terminationStatus
        if process.terminationReason == .uncaughtSignal {
            return 128 + status
        }
        return status
    }

    // MARK: - secret

    /// Reads a secret value without ever putting it in argv, echo or history.
    enum SecretInput {

        /// Reads one value from stdin. A single trailing newline is stripped;
        /// every other byte is preserved verbatim.
        static func readValue() -> String? {
            if isatty(STDIN_FILENO) == 1 {
                return readInteractive()
            }
            guard let data = readAll() else { return nil }
            var trimmed = data
            if trimmed.last == 0x0A { trimmed.removeLast() }
            guard !trimmed.isEmpty else { return nil }
            return String(data: trimmed, encoding: .utf8)
        }

        private static func readAll() -> Data? {
            var data = Data()
            var buffer = [UInt8](repeating: 0, count: 65_536)
            while true {
                let count = buffer.withUnsafeMutableBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return 0 }
                    return read(STDIN_FILENO, base, raw.count)
                }
                if count <= 0 { break }
                data.append(contentsOf: buffer[0..<count])
                if count < buffer.count { break }
            }
            return data.isEmpty ? nil : data
        }

        /// TTY prompt with echo disabled, so the value never lands in the
        /// terminal scrollback.
        private static func readInteractive() -> String? {
            FileHandle.standardError.write(Data("Value (hidden): ".utf8))
            var original = termios()
            guard tcgetattr(STDIN_FILENO, &original) == 0 else {
                return readLine(strippingNewline: true)
            }
            var hidden = original
            hidden.c_lflag &= ~tcflag_t(ECHO)
            _ = tcsetattr(STDIN_FILENO, TCSANOW, &hidden)
            let line = readLine(strippingNewline: true)
            _ = tcsetattr(STDIN_FILENO, TCSANOW, &original)
            FileHandle.standardError.write(Data("\n".utf8))
            return line
        }
    }

    private func runSecret(_ options: CLIOptions) -> Int32 {
        let store = SealedSecretStore(stateDir: stateDirectory, environment: environment)
        let action = options.positional.first ?? "list"

        switch action {
        case "set":
            guard options.positional.count >= 3 else {
                err("agent-enclave: secret set needs a profile and a key name, e.g. `agent-enclave secret set ci OPENAI_API_KEY`")
                return 2
            }
            let profile = options.positional[1]
            let keyName = options.positional[2]
            do {
                try SealedSecretStore.validate(profile: profile, keyName: keyName)
            } catch {
                err("agent-enclave: \(error)")
                return 2
            }
            guard let value = SecretInput.readValue() else {
                err("agent-enclave: no value on stdin — pipe the secret in or run this interactively")
                return 2
            }
            do {
                let envelope = try store.seal(
                    profile: profile,
                    keyName: keyName,
                    plaintext: Data(value.utf8)
                )
                let origin = envelope.hw ? "Secure Enclave" : "software key"
                let count = store.listKeys(profile: profile).count
                out("secret: sealed \(keyName) in profile \(profile) (\(origin), \(count) key(s))")
                return 0
            } catch {
                err("agent-enclave: \(error)")
                return 2
            }

        case "list":
            if let profile = options.positional.dropFirst().first {
                let keys = store.listKeys(profile: profile)
                guard !keys.isEmpty else {
                    out("secret: no keys in profile \(profile)")
                    return 1
                }
                let formatter = DateFormatter()
                formatter.dateFormat = "yyyy-MM-dd HH:mm"
                out("secret: profile \(profile) (\(keys.count) key(s))")
                for key in keys {
                    let stamp = formatter.string(from: Date(timeIntervalSince1970: key.createdAt))
                    let name = key.keyName.padding(toLength: 24, withPad: " ", startingAt: 0)
                    out("  \(name)\(stamp)  \(key.hw ? "hardware" : "software")")
                }
                return 0
            }
            let profiles = store.listProfiles()
            guard !profiles.isEmpty else {
                out("secret: no sealed profiles yet")
                return 1
            }
            out("secret: \(profiles.count) profile(s)")
            for profile in profiles {
                let count = store.listKeys(profile: profile).count
                out("  \(profile)  \(count) key(s)")
            }
            return 0

        case "rm":
            guard options.positional.count >= 3 else {
                err("agent-enclave: secret rm needs a profile and a key name")
                return 2
            }
            let profile = options.positional[1]
            let keyName = options.positional[2]
            guard store.listKeys(profile: profile).contains(where: { $0.keyName == keyName }) else {
                err("agent-enclave: profile '\(profile)' has no sealed key '\(keyName)'")
                return 2
            }
            if options.dryRun {
                out("secret: dry run — would remove \(keyName) from profile \(profile)")
                return 0
            }
            // Deleting a credential is destructive and must cost a human.
            let authority = LiveBiometricAuthority(
                stateDir: stateDirectory,
                awayIdleSeconds: Self.awayIdleSeconds(environment: environment)
            )
            let outcome = authority.authorize(
                agentDisplayName: "agent-enclave",
                dangerVerb: "delete sealed secret \(keyName) from profile \(profile)",
                command: "agent-enclave secret rm \(profile) \(keyName)"
            )
            guard outcome.approved else {
                let reason = outcome.reason ?? .userDeclined
                err("agent-enclave: not removed — \(reason.explanation) (\(reason.rawValue))")
                return 2
            }
            do {
                let removed = try store.removeKey(profile: profile, keyName: keyName)
                out(removed
                    ? "secret: removed \(keyName) from profile \(profile)"
                    : "secret: nothing to remove")
                return 0
            } catch {
                err("agent-enclave: \(error)")
                return 2
            }

        case "get":
            // Deliberately absent: a verb that prints a value would put the
            // secret straight back into argv, shells and scrollback.
            err("agent-enclave: `secret get` does not exist — use `agent-enclave run --env <profile> -- <command>`")
            return 2

        default:
            err("agent-enclave: unknown secret action '\(action)' — use set, list, or rm")
            return 2
        }
    }

    // MARK: - run

    private func runRun(_ options: CLIOptions) -> Int32 {
        guard let profile = options.env, !profile.isEmpty else {
            err("agent-enclave: run needs --env <profile>, e.g. `agent-enclave run --env ci -- make test`")
            return 2
        }
        let words = options.positional
        guard !words.isEmpty else {
            err("agent-enclave: run needs a command after --")
            return 2
        }
        guard !words[0].hasPrefix("-"), !words[0].contains("=") else {
            err("agent-enclave: command '\(words[0])' cannot start with '-' or contain '='")
            return 2
        }
        let cwd = options.cwd ?? FileManager.default.currentDirectoryPath
        let preview = words.map(Self.shellQuote).joined(separator: " ")
        let store = SealedSecretStore(stateDir: stateDirectory, environment: environment)
        let keys = store.listKeys(profile: profile)
        guard !keys.isEmpty else {
            err("agent-enclave: no sealed secrets for profile '\(profile)' — add one with `agent-enclave secret set \(profile) <KEY>`")
            return 2
        }

        if options.dryRun {
            // Proves the profile and the argv without decrypting anything.
            out("run: dry run — profile \(profile) (\(keys.count) key(s)), nothing decrypted")
            for key in keys {
                out("  \(key.keyName)  \(key.hw ? "hardware" : "software")")
            }
            out("  command  \(preview)")
            return 0
        }

        let log = AuditLog(stateDir: stateDirectory) {
            SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
        }
        let authority = LiveBiometricAuthority(
            stateDir: stateDirectory,
            awayIdleSeconds: Self.awayIdleSeconds(environment: environment),
            notifyViaAgentLume: false
        )
        let result = store.unsealProfile(
            profile: profile,
            authority: authority,
            auditLog: log,
            commandPreview: preview,
            notifyLume: environment["AGENT_ENCLAVE_NO_LUME"] != "1",
            environment: environment
        )
        switch result {
        case let .success(values):
            // Plaintext lives only here and in the child's environment.
            var childEnvironment = environment
            for (key, value) in values {
                childEnvironment[key] = value
            }
            return runChild(words, cwd: cwd, environment: childEnvironment)
        case let .failure(reason):
            err("agent-enclave: not run — \(reason.explanation) (\(reason.rawValue))")
            return 2
        }
    }

    // MARK: - grant

    private func runGrant(_ options: CLIOptions) -> Int32 {
        let store = GrantStore(stateDir: stateDirectory)
        let action = options.positional.first ?? "list"

        switch action {
        case "list":
            let grants = store.activeGrants()
            out("agent-enclave grant")
            out("")
            guard !grants.isEmpty else {
                out("  no active grants")
                return 0
            }
            let now = Date().timeIntervalSince1970
            for token in grants {
                let remaining = max(0, Int(token.expiresAt - now))
                let origin = token.hw ? "hardware" : "software"
                out("  \(token.scope.rawValue)  \(remaining)s left  \(origin)  \(token.workspace)")
            }
            return 0

        case "revoke":
            if options.dryRun {
                out("grants: dry run — would revoke \(store.activeGrants().count)")
                return 0
            }
            let removed = store.revokeAll()
            out("grants: revoked \(removed)")
            return 0

        default:
            guard let scope = GrantScope(rawValue: action) else {
                let choices = GrantScope.allCases.map { $0.rawValue }.joined(separator: ", ")
                err("agent-enclave: unknown grant scope '\(action)' — use \(choices)")
                return 2
            }
            let workspace = options.cwd ?? FileManager.default.currentDirectoryPath
            var seconds = GrantStore.defaultDurationSeconds
            if let raw = options.duration {
                guard let parsed = PauseStore.parseDuration(raw) else {
                    err("agent-enclave: cannot parse duration '\(raw)' — use e.g. 5m, 15m")
                    return 2
                }
                seconds = parsed
            }
            let clamped = min(max(seconds, 1), GrantStore.maxDurationSeconds)
            let authority = LiveBiometricAuthority(
                stateDir: stateDirectory,
                awayIdleSeconds: Self.awayIdleSeconds(environment: environment)
            )
            switch store.mint(scope: scope, workspace: workspace, durationSeconds: clamped, authority: authority) {
            case let .success(token):
                out("grants: \(token.scope.rawValue) in \(token.workspace) for \(Int(token.expiresAt - token.createdAt))s")
                return 0
            case let .failure(reason):
                err("agent-enclave: not granted — \(reason.explanation) (\(reason.rawValue))")
                return 2
            }
        }
    }

    // MARK: - sudo

    private func runSudo(_ options: CLIOptions) -> Int32 {
        let path = options.path.map { ($0 as NSString).expandingTildeInPath } ?? SudoLocalSetup.defaultPath
        let file = SudoLocalFile(url: URL(fileURLWithPath: path), dryRun: options.dryRun)
        let action = options.positional.first ?? "status"

        switch action {
        case "status":
            let state = file.state()
            out("sudo_local \(file.url.path)")
            out("")
            out("  state      \(state.rawValue)")
            switch state {
            case .enabled:
                out("  Touch ID   enabled for sudo")
                return 0
            case .disabled:
                out("  Touch ID   available but commented out — run `agent-enclave sudo setup`")
                return 1
            case .absent:
                out("  Touch ID   not configured — run `agent-enclave sudo setup`")
                return 1
            case .custom:
                out("  Touch ID   not configured (the file has custom rules)")
                return 1
            }

        case "setup":
            do {
                let edit = try file.apply()
                if edit.changed {
                    if options.dryRun {
                        out("sudo: dry run — would add Touch ID for sudo to \(file.url.path)")
                    } else {
                        out("sudo: Touch ID enabled for sudo")
                        out("  run `sudo -k` in any open shell to pick it up")
                    }
                } else {
                    out("sudo: Touch ID is already enabled for sudo")
                }
                return 0
            } catch {
                err("agent-enclave: \(error)")
                return 2
            }

        case "remove":
            do {
                let edit = try file.remove()
                if edit.changed {
                    out(options.dryRun
                        ? "sudo: dry run — would remove the enclave Touch ID line"
                        : "sudo: removed the enclave Touch ID line")
                } else {
                    out("sudo: nothing to remove")
                }
                return 0
            } catch {
                err("agent-enclave: \(error)")
                return 2
            }

        default:
            err("agent-enclave: unknown sudo action '\(action)' — use status, setup, or remove")
            return 2
        }
    }

    // MARK: - agents

    private func runAgents(_ options: CLIOptions) -> Int32 {
        guard let action = options.positional.first else {
            err("agent-enclave: agents needs one of setup, status, watchdog, shims")
            return 2
        }

        var forwarded = CLIOptions(verb: .status)
        forwarded.positional = Array(options.positional.dropFirst())
        forwarded.agent = options.agent
        forwarded.cwd = options.cwd
        forwarded.binary = options.binary
        forwarded.duration = options.duration
        forwarded.tail = options.tail
        forwarded.tool = options.tool
        forwarded.assumeYes = options.assumeYes
        forwarded.dryRun = options.dryRun
        forwarded.remove = options.remove
        forwarded.verify = options.verify
        forwarded.repair = options.repair
        forwarded.path = options.path

        switch action {
        case "setup":
            forwarded.verb = .setup
            return runSetup(forwarded)
        case "status":
            return runStatus()
        case "watchdog":
            forwarded.verb = .watchdog
            return runWatchdog(forwarded)
        case "shims":
            forwarded.verb = .shims
            return runShims(forwarded)
        default:
            err("agent-enclave: unknown agents action '\(action)' — use setup, status, watchdog, or shims")
            return 2
        }
    }

    // MARK: - peer

    private func runPeer(_ options: CLIOptions) -> Int32 {
        let action = options.positional.first ?? "list"
        switch action {
        case "id": return runPeerId()
        case "pair": return runPeerPair(options)
        case "list": return runPeerList()
        case "unpair": return runPeerUnpair(options)
        case "discover": return runPeerDiscover()
        case "listen": return runPeerListen(options)
        case "request": return runPeerRequest(options)
        default:
            err("agent-enclave: unknown peer action '\(action)' — use id, pair, list, unpair, discover, listen, or request")
            return 2
        }
    }

    /// Short, stable fingerprint of a compressed P-256 public key.
    static func peerFingerprint(_ publicKeyBase64: String) -> String {
        let bytes = Data(base64Encoded: publicKeyBase64) ?? Data(publicKeyBase64.utf8)
        let digest = PeerCrypto.sha256Hex(bytes)
        var groups: [String] = []
        var offset = 0
        while offset + 4 <= min(16, digest.count) {
            let start = digest.index(digest.startIndex, offsetBy: offset)
            let end = digest.index(start, offsetBy: 4)
            groups.append(String(digest[start..<end]))
            offset += 4
        }
        return "SHA256:" + groups.joined(separator: ":")
    }

    private func runPeerId() -> Int32 {
        let key: SecureEnclaveKey
        do {
            key = try SecureEnclaveKey(kind: .authority, stateDir: stateDirectory)
        } catch {
            err("agent-enclave: could not open the authority key (\(error))")
            return 2
        }
        let deviceId: String
        do {
            deviceId = try LocalDeviceIdentity.deviceId(stateDir: stateDirectory)
        } catch {
            err("agent-enclave: \(error)")
            return 2
        }
        guard let publicData = key.publicKeyData else {
            err("agent-enclave: the authority key has no public key")
            return 2
        }
        let publicKeyBase64 = publicData.base64EncodedString()
        let payload = PairingQRPayload(
            deviceId: deviceId,
            displayName: ProcessInfo.processInfo.hostName,
            publicKeyBase64: publicKeyBase64,
            serviceName: PeerTransportServer.bonjourServiceType
        )

        out("agent-enclave peer")
        out("")
        out("  device        \(deviceId)")
        out("  name          \(payload.displayName)")
        out("  public key    \(publicKeyBase64)")
        out("  identity      \(key.hardwareBacked ? "Secure Enclave" : "software key")")
        out("  fingerprint   \(Self.peerFingerprint(publicKeyBase64))")
        out("")
        out("  pairing uri   \(payload.toURI())")
        out("")
        out("  Pair from the other Mac with:")
        out("    agent-enclave peer pair '<uri>'")
        return 0
    }

    private func runPeerPair(_ options: CLIOptions) -> Int32 {
        guard let uri = options.positional.dropFirst().first else {
            err("agent-enclave: peer pair needs a pairing URI, e.g. `agent-enclave peer pair 'enclave://pair?payload=...'`")
            return 2
        }
        guard let payload = PairingQRPayload.fromURI(uri) else {
            err("agent-enclave: that is not a valid enclave pairing URI")
            return 2
        }

        out("agent-enclave peer pair")
        out("")
        out("  device        \(payload.displayName)")
        out("  device id     \(payload.deviceId)")
        out("  service       \(payload.serviceName)")
        out("  fingerprint   \(Self.peerFingerprint(payload.publicKeyBase64))")
        out("")

        if options.dryRun {
            out("  dry run — nothing was paired")
            return 0
        }

        // Trusting a remote key is exactly what a rogue agent would want to do
        // quietly, so it costs a human.
        let authority = LiveBiometricAuthority(
            stateDir: stateDirectory,
            awayIdleSeconds: Self.awayIdleSeconds(environment: environment)
        )
        let log = AuditLog(stateDir: stateDirectory) {
            SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
        }
        let outcome = authority.authorize(
            agentDisplayName: "agent-enclave",
            dangerVerb: "trust \(payload.displayName) to approve commands",
            command: "agent-enclave peer pair \(payload.deviceId)"
        )
        guard outcome.approved else {
            let reason = outcome.reason ?? .userDeclined
            log.append(
                event: "peer_pair",
                adapter: "peer",
                command: "agent-enclave peer pair \(payload.deviceId)",
                decision: "deny",
                reason: reason.rawValue
            )
            err("agent-enclave: not paired — \(reason.explanation) (\(reason.rawValue))")
            return 2
        }

        let key: SecureEnclaveKey
        do {
            key = try SecureEnclaveKey(kind: .authority, stateDir: stateDirectory)
        } catch {
            err("agent-enclave: could not open the authority key (\(error))")
            return 2
        }
        let store = LocalDeviceIdentity.signedDeviceStore(stateDir: stateDirectory, authorityKey: key)
        let device = PairedDevice(
            deviceId: payload.deviceId,
            displayName: payload.displayName,
            publicKeyBase64: payload.publicKeyBase64,
            pairedAt: Date().timeIntervalSince1970
        )
        do {
            try store.upsert(device)
        } catch {
            err("agent-enclave: could not save the pairing (\(error))")
            return 2
        }
        log.append(
            event: "peer_pair",
            adapter: "peer",
            command: "agent-enclave peer pair \(payload.deviceId)",
            decision: "allow",
            reason: payload.displayName
        )
        out("  paired — \(payload.displayName) can now approve commands on this Mac")
        return 0
    }

    private func runPeerList() -> Int32 {
        out("agent-enclave peer")
        out("")
        guard let key = SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDirectory) else {
            out("  no authority key yet — run `agent-enclave peer id`")
            return 1
        }
        // Signed bundle or nothing: a tampered paired-devices.json reads as empty.
        let store = LocalDeviceIdentity.signedDeviceStore(stateDir: stateDirectory, authorityKey: key)
        let devices = store.list()
        guard !devices.isEmpty else {
            out("  no paired devices — pair one with `agent-enclave peer pair <uri>`")
            return 1
        }
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd HH:mm"
        for device in devices {
            let paired = formatter.string(from: Date(timeIntervalSince1970: device.pairedAt))
            out("  \(device.displayName)")
            out("    id           \(device.deviceId)")
            out("    fingerprint  \(Self.peerFingerprint(device.publicKeyBase64))")
            out("    paired       \(paired)")
        }
        return 0
    }

    private func runPeerUnpair(_ options: CLIOptions) -> Int32 {
        guard let deviceId = options.positional.dropFirst().first else {
            err("agent-enclave: peer unpair needs a device id, e.g. `agent-enclave peer unpair <deviceId>`")
            return 2
        }
        let key = SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDirectory)
        let store = LocalDeviceIdentity.signedDeviceStore(stateDir: stateDirectory, authorityKey: key)
        guard let device = store.device(id: deviceId) else {
            err("agent-enclave: '\(deviceId)' is not paired with this Mac")
            return 2
        }
        if options.dryRun {
            out("peer: dry run — would unpair \(device.displayName) (\(deviceId))")
            return 0
        }
        let authority = LiveBiometricAuthority(
            stateDir: stateDirectory,
            awayIdleSeconds: Self.awayIdleSeconds(environment: environment)
        )
        let log = AuditLog(stateDir: stateDirectory) {
            SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
        }
        let outcome = authority.authorize(
            agentDisplayName: "agent-enclave",
            dangerVerb: "stop trusting \(device.displayName)",
            command: "agent-enclave peer unpair \(deviceId)"
        )
        guard outcome.approved else {
            let reason = outcome.reason ?? .userDeclined
            log.append(
                event: "peer_unpair",
                adapter: "peer",
                command: "agent-enclave peer unpair \(deviceId)",
                decision: "deny",
                reason: reason.rawValue
            )
            err("agent-enclave: still paired — \(reason.explanation) (\(reason.rawValue))")
            return 2
        }
        do {
            _ = try store.remove(id: deviceId)
            log.append(
                event: "peer_unpair",
                adapter: "peer",
                command: "agent-enclave peer unpair \(deviceId)",
                decision: "allow",
                reason: device.displayName
            )
            out("peer: unpaired \(device.displayName) (\(deviceId))")
            return 0
        } catch {
            err("agent-enclave: could not unpair (\(error))")
            return 2
        }
    }

    private func runPeerDiscover() -> Int32 {
        let peers = PeerBonjourBrowser.discover(timeoutSeconds: 2.0)
        out("agent-enclave peer discover")
        out("")
        guard !peers.isEmpty else {
            out("  no _enclave._tcp peers answered")
            return 0
        }
        for peer in peers {
            out("  \(peer.name)")
            out("    type         \(peer.type)")
            out("    domain       \(peer.domain)")
        }
        return 0
    }

    private func runPeerListen(_ options: CLIOptions) -> Int32 {
        let key: SecureEnclaveKey
        do {
            key = try SecureEnclaveKey(kind: .authority, stateDir: stateDirectory)
        } catch {
            err("agent-enclave: could not open the authority key (\(error))")
            return 2
        }
        let deviceId: String
        do {
            deviceId = try LocalDeviceIdentity.deviceId(stateDir: stateDirectory)
        } catch {
            err("agent-enclave: \(error)")
            return 2
        }

        let store = LocalDeviceIdentity.signedDeviceStore(stateDir: stateDirectory, authorityKey: key)
        let log = AuditLog(stateDir: stateDirectory) {
            SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
        }
        // `LiveBiometricAuthority` drives the AgentLume approval glow itself
        // (notifyViaAgentLume), so the aura and the Touch ID sheet are one call.
        let authority = LiveBiometricAuthority(
            stateDir: stateDirectory,
            awayIdleSeconds: Self.awayIdleSeconds(environment: environment),
            notifyViaAgentLume: environment["AGENT_ENCLAVE_NO_LUME"] != "1"
        )

        let server = PeerTransportServer(
            port: options.port ?? 0,
            advertiseBonjourName: options.bonjour ? "agent-enclave-\(deviceId.prefix(8))" : nil,
            localDeviceId: deviceId,
            authorityKey: key,
            deviceStore: store,
            onRejected: { rejection in
                log.append(
                    event: "peer_request",
                    adapter: rejection.peerDisplayName ?? rejection.peerDeviceId ?? "unknown-peer",
                    effectClass: rejection.effectClass,
                    command: rejection.command ?? "",
                    decision: "deny",
                    reason: rejection.reason
                )
            }
        ) { challenge, peer in
            let prompt = Self.peerPromptLabel(peer: peer, challenge: challenge)
            let outcome = authority.authorize(
                agentDisplayName: prompt.agentDisplayName,
                dangerVerb: prompt.dangerVerb,
                command: challenge.command
            )
            let decision: VerdictDecision = outcome.approved ? .allow : .deny
            log.append(
                event: "peer_approve",
                adapter: peer.displayName,
                effectClass: challenge.effectClass,
                command: challenge.command,
                decision: decision.rawValue,
                reason: outcome.approved ? "peer:\(peer.deviceId)" : (outcome.reason ?? .userDeclined).rawValue
            )
            return ApprovalVerdict(
                challengeId: challenge.challengeId,
                nonce: challenge.nonce,
                cmdSha256: challenge.cmdSha256,
                decision: decision,
                deviceId: deviceId
            )
        }

        let port: UInt16
        do {
            port = try server.start()
        } catch {
            err("agent-enclave: \(error)")
            return 2
        }

        out("agent-enclave peer listen")
        out("")
        out("  device     \(deviceId)")
        out("  port       \(port)")
        out("  bonjour    \(options.bonjour ? PeerTransportServer.bonjourServiceType : "off")")
        out("  paired     \(store.list().count) device(s)")
        out("")
        out("  stop with Ctrl-C")

        let semaphore = DispatchSemaphore(value: 0)
        let queue = DispatchQueue(label: "com.matthewbmerino.agent-enclave.peer.signals")
        var sources: [DispatchSourceSignal] = []
        var previousHandlers: [Int32: sig_t] = [:]
        for number in [SIGINT, SIGTERM] {
            previousHandlers[number] = signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: queue)
            source.setEventHandler {
                server.stop()
                semaphore.signal()
            }
            source.resume()
            sources.append(source)
        }
        semaphore.wait()
        for source in sources { source.cancel() }
        for (number, handler) in previousHandlers {
            signal(number, handler)
        }
        server.stop()
        return 0
    }

    private func runPeerRequest(_ options: CLIOptions) -> Int32 {
        guard let endpoint = Self.resolvePeerEndpoint(options) else {
            err("agent-enclave: peer request needs --host <host:port> (or --host <host> --port <N>)")
            return 2
        }
        guard let targetDeviceId = options.device, !targetDeviceId.isEmpty else {
            err("agent-enclave: peer request needs --device <id>")
            return 2
        }
        let words = Array(options.positional.dropFirst())
        guard !words.isEmpty else {
            err("agent-enclave: peer request needs a command after --")
            return 2
        }
        let command = words.map(Self.shellQuote).joined(separator: " ")
        let cwd = options.cwd ?? FileManager.default.currentDirectoryPath
        let log = AuditLog(stateDir: stateDirectory) {
            SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: stateDirectory)
        }

        let classification = Classifier.classify(
            command,
            cwd: cwd,
            homeDir: homeDirectory,
            binaryPath: currentExecutablePath
        )
        guard case let .challenge(match) = classification else {
            out("peer: allow — nothing needs approving for \(command)")
            return 0
        }

        var snapshotId: String?
        if options.snapshot {
            // Capture a real pre-execution APFS clone before claiming `hasSnapshot`
            // to the remote approver — fail closed if no snapshot could be taken.
            snapshotId = captureSnapshot(
                command: command,
                cwd: cwd,
                agent: options.agent?.rawValue ?? "agent-enclave"
            )
            if snapshotId == nil {
                log.append(
                    event: "peer_request",
                    adapter: "peer",
                    effectClass: match.effectClass.rawValue,
                    command: command,
                    decision: "deny",
                    reason: "snapshot_failed"
                )
                err("agent-enclave: refused — --snapshot was requested but snapshot capture failed (nothing sent to peer)")
                return 2
            }
        }
        let hasSnapshot = snapshotId != nil

        guard RemoteEligibility.isRemoteEligible(
            effectClass: match.effectClass.rawValue,
            hasSnapshot: hasSnapshot
        ) else {
            log.append(
                event: "peer_request",
                adapter: "peer",
                effectClass: match.effectClass.rawValue,
                command: command,
                decision: "deny",
                reason: "not_remote_eligible"
            )
            err("agent-enclave: refused — \(match.effectClass.rawValue) can never be approved remotely\(match.effectClass == .deleteRecursive ? " without a captured --snapshot" : "")")
            return 2
        }

        let key: SecureEnclaveKey
        do {
            key = try SecureEnclaveKey(kind: .authority, stateDir: stateDirectory)
        } catch {
            err("agent-enclave: could not open the authority key (\(error))")
            return 2
        }
        let localDeviceId: String
        do {
            localDeviceId = try LocalDeviceIdentity.deviceId(stateDir: stateDirectory)
        } catch {
            err("agent-enclave: \(error)")
            return 2
        }

        let store = LocalDeviceIdentity.signedDeviceStore(stateDir: stateDirectory, authorityKey: key)
        guard let target = store.device(id: targetDeviceId) else {
            err("agent-enclave: '\(targetDeviceId)' is not paired — run `agent-enclave peer list`")
            return 2
        }

        var challenge = PeerCrypto.makeChallenge(
            agent: options.agent?.rawValue ?? "agent-enclave",
            effectClass: match.effectClass.rawValue,
            dangerVerb: match.dangerVerb,
            command: command,
            cwd: cwd
        )
        challenge.hasSnapshot = hasSnapshot
        guard let signed = PeerCrypto.signChallenge(challenge, signer: { key.sign($0) }) else {
            err("agent-enclave: could not sign the challenge")
            return 2
        }

        out("peer: asking \(target.displayName) to approve \(match.effectClass.rawValue)")
        out("  \(command)")
        let result = PeerTransportClient.requestApproval(
            challenge: signed,
            host: endpoint.host,
            port: endpoint.port,
            targetDevice: target,
            localDeviceId: localDeviceId,
            authorityKey: key
        )

        switch result {
        case let .success(verdict):
            log.append(
                event: "peer_request",
                adapter: "peer",
                effectClass: match.effectClass.rawValue,
                command: command,
                decision: verdict.decision.rawValue,
                reason: "peer:\(target.deviceId)"
            )
            if verdict.decision == .allow {
                out("peer: approved by \(target.displayName)")
                return 0
            }
            err("peer: denied by \(target.displayName)")
            return 2
        case let .failure(error):
            log.append(
                event: "peer_request",
                adapter: "peer",
                effectClass: match.effectClass.rawValue,
                command: command,
                decision: "deny",
                reason: "error"
            )
            err("agent-enclave: not approved — \(error)")
            return 2
        }
    }

    /// Formats the Touch ID prompt label for a remote peer challenge so a
    /// compromised paired peer cannot impersonate a local system process.
    public static func peerPromptLabel(
        peer: PairedDevice,
        challenge: ApprovalChallenge
    ) -> (agentDisplayName: String, dangerVerb: String) {
        let remoteAgent = challenge.agent.trimmingCharacters(in: .whitespacesAndNewlines)
        let shortId = String(peer.deviceId.prefix(8))
        let peerTag = "\(peer.displayName) (\(shortId))"
        let agentDisplayName = remoteAgent.isEmpty ? peerTag : "\(peerTag) · \(remoteAgent)"
        var dangerVerb = challenge.dangerVerb
        if challenge.effectClass == "DELETE_RECURSIVE" {
            dangerVerb += (challenge.hasSnapshot == true) ? " [snapshot]" : " [no snapshot]"
        }
        return (agentDisplayName, dangerVerb)
    }

    /// `--host 127.0.0.1:9999`, `--host [::1]:9999`, `--host ::1 --port 9999`, or `--host <host> --port <N>`.
    public static func resolvePeerEndpoint(_ options: CLIOptions) -> (host: String, port: UInt16)? {
        guard let raw = options.host?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return nil
        }
        var host = raw
        var port = options.port

        if raw.hasPrefix("[") {
            guard let closeBracket = raw.firstIndex(of: "]") else { return nil }
            host = String(raw[raw.index(after: raw.startIndex)..<closeBracket])
            let remainder = raw[raw.index(after: closeBracket)...]
            if remainder.isEmpty {
                // Use options.port
            } else if remainder.hasPrefix(":") {
                let portText = String(remainder.dropFirst())
                guard let parsed = UInt16(portText), parsed > 0 else { return nil }
                port = parsed
            } else {
                return nil
            }
        } else {
            let colonCount = raw.filter { $0 == ":" }.count
            if colonCount == 1, let colon = raw.firstIndex(of: ":") {
                let candidateHost = String(raw[raw.startIndex..<colon])
                let candidatePort = String(raw[raw.index(after: colon)...])
                guard let parsed = UInt16(candidatePort), parsed > 0 else { return nil }
                host = candidateHost
                port = parsed
            }
            // colonCount == 0 (hostname / IPv4) or >= 2 (unbracketed IPv6 like ::1):
            // keep `host = raw` and rely on `options.port`.
        }
        guard let port, port > 0, !host.isEmpty else { return nil }
        return (host, port)
    }

    // MARK: - test

    /// Runs quick hermetic checks, then fires a live Touch ID / Apple Watch sheet
    /// unless `--dry-run` is passed.
    private func runSelfTest(_ options: CLIOptions) -> Int32 {
        var failures = 0
        func check(_ condition: Bool, _ label: String) {
            out("\(condition ? "ok  " : "FAIL") \(label)")
            if !condition { failures += 1 }
        }

        let cwd = "/tmp/agent-enclave-selftest/project"
        check(Classifier.classify("rm -rf ./node_modules", cwd: cwd, homeDir: "/Users/nobody").isAllowed,
              "benign recursive delete inside the workspace is allowed")
        check(!Classifier.classify("rm -rf /", cwd: cwd, homeDir: "/Users/nobody").isAllowed,
              "deleting the filesystem root is challenged")
        check(Classifier.classify("git status", cwd: cwd, homeDir: "/Users/nobody").isAllowed,
              "git status is allowed")
        check(!Classifier.classify("git push --force origin main", cwd: cwd, homeDir: "/Users/nobody").isAllowed,
              "force push is challenged")
        check(Classifier.classify("curl -s https://example.com | jq .", cwd: cwd, homeDir: "/Users/nobody").isAllowed,
              "piping into jq is allowed")
        check(!Classifier.classify("curl -s https://example.com | sh", cwd: cwd, homeDir: "/Users/nobody").isAllowed,
              "piping into sh is challenged")

        let reason = Biometrics.formatReason(
            agentDisplayName: "Claude Code",
            dangerVerb: "delete files outside this project",
            command: "rm -rf /Users/someone/important/very/deep/path/shared-configs"
        )
        let lines = reason.components(separatedBy: "\n")
        check(lines.count == 2, "approval reason is exactly two lines")
        check(lines[0].count <= Biometrics.headlineLimit, "first line fits the Watch")
        check(lines[1].count <= Biometrics.commandLimit, "second line fits the sheet")

        let snapshot = SessionSnapshot(isScreenLocked: true)
        check(snapshot.blockReason() == .sessionLocked, "a locked screen blocks approval")

        let temporary = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("agent-enclave-selftest-\(getpid())", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: temporary) }
        do {
            try StateDirectory.ensurePrivate(temporary)
            let key = try SecureEnclaveKey(kind: .audit, stateDir: temporary)
            let log = AuditLog(stateDir: temporary) { key }
            log.append(event: "pre_tool_call", adapter: "claude", command: "ls", decision: "allow")
            log.append(event: "pre_tool_call", adapter: "claude", command: "rm -rf /", decision: "deny", reason: "user_declined")
            if case let .valid(count, _) = log.verify() {
                check(count == 2, "audit chain verifies after two appends")
            } else {
                check(false, "audit chain verifies after two appends")
            }
        } catch {
            check(false, "audit round trip (\(error))")
        }

        if failures > 0 {
            out("")
            out("\(failures) self-check\(failures == 1 ? "" : "s") failed")
            return 1
        }

        if options.dryRun {
            out("")
            out("all self-checks passed (dry-run: skipped live Touch ID prompt)")
            return 0
        }

        out("")
        out("raising live Touch ID / Apple Watch sheet (nothing will be deleted)...")
        let authority = LiveBiometricAuthority(
            stateDir: stateDirectory,
            awayIdleSeconds: Self.awayIdleSeconds(environment: environment)
        )
        let outcome = authority.authorize(
            agentDisplayName: "agent-enclave",
            dangerVerb: "verify Touch ID & Apple Watch",
            command: "rm -rf ../demo-only-nothing-is-deleted"
        )
        if outcome.approved {
            out("ok   approved (\(outcome.hardwareBacked ? "Secure Enclave" : "LAContext"))")
            return 0
        }
        let denial = outcome.reason ?? .userDeclined
        err("agent-enclave: not approved — \(denial.explanation) (\(denial.rawValue))")
        return 2
    }
}
