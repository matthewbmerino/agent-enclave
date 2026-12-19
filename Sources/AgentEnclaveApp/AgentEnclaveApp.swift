import AppKit
import Combine
import SwiftUI
import AgentEnclaveCore

// MARK: - Entry point

@main
enum AgentEnclaveMain {
    static func main() {
        let application = NSApplication.shared
        let delegate = AppDelegate()
        AppDelegateBox.shared = delegate
        application.delegate = delegate
        // Belt and braces alongside `LSUIElement = true`: no Dock icon, no
        // application menu, no windows unless a challenge arrives.
        application.setActivationPolicy(.accessory)
        application.run()
    }
}

/// `NSApplication.delegate` is unowned, so the delegate needs an owner that
/// outlives `run()`.
enum AppDelegateBox {
    static var shared: AppDelegate?
}

// MARK: - Delegate

final class AppDelegate: NSObject, NSApplicationDelegate {

    private var viewModel: CompanionViewModel?
    private var coordinator: ApprovalCoordinator?
    private var server: ApprovalSocketServer?
    private var menuBar: MenuBarController?
    private var signalSources: [DispatchSourceSignal] = []
    private var shuttingDown = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        let stateDir = StateDirectory.defaultURL()
        let homeDir = URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
        let binaryPath = Self.resolveBinaryPath(homeDir: homeDir)
        let awayIdleSeconds = Self.awayIdleSeconds()

        let model = CompanionViewModel(stateDir: stateDir, homeDir: homeDir, binaryPath: binaryPath)
        let coordinator = ApprovalCoordinator(
            stateDir: stateDir,
            homeDir: homeDir,
            awayIdleSeconds: awayIdleSeconds
        )
        coordinator.onStateChanged = { [weak model] in
            // A decision just landed: re-read the ledger and the snapshot list
            // immediately rather than waiting for the next slow tick.
            model?.refreshNow(forceFull: true)
        }

        let socketURL = ApprovalSocketClient.socketURL(stateDir: stateDir)
        let server = ApprovalSocketServer(socketURL: socketURL) { [weak coordinator] request in
            guard let coordinator else {
                return ApprovalResponse(
                    requestId: request.requestId,
                    approved: false,
                    denialReason: DenialReason.internalError.rawValue
                )
            }
            return coordinator.handle(request)
        }

        do {
            try server.start()
            model.setSocketState(running: true, error: nil)
        } catch {
            model.setSocketState(running: false, error: "\(error)")
        }

        self.viewModel = model
        self.coordinator = coordinator
        self.server = server
        self.menuBar = MenuBarController(model: model)

        installSignalHandlers()
        model.start()
    }

    func applicationWillTerminate(_ notification: Notification) {
        shutdown()
    }

    // MARK: Lifecycle

    private func shutdown() {
        guard !shuttingDown else { return }
        shuttingDown = true
        for source in signalSources {
            source.cancel()
        }
        signalSources.removeAll()
        coordinator?.cancelActivePrompt()
        server?.stop()
        menuBar?.invalidate()
        viewModel?.stop()
    }

    private func installSignalHandlers() {
        for number in [SIGINT, SIGTERM] {
            signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
            source.setEventHandler { [weak self] in
                guard let self else { return }
                self.shutdown()
                NSApp.terminate(nil)
            }
            source.resume()
            signalSources.append(source)
        }
    }

    // MARK: Environment

    /// Absolute path to the `agent-enclave` binary the hooks call, preferring a
    /// `PATH`-independent install so GUI-launched launches always find it.
    static func resolveBinaryPath(homeDir: URL) -> String {
        let environment = ProcessInfo.processInfo.environment
        if let override = environment["AGENT_ENCLAVE_BINARY"],
           !override.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return SetupManager.resolveBinaryPath(override: override, homeDir: homeDir)
        }
        let candidates = [
            homeDir.appendingPathComponent(".local/bin/agent-enclave").path,
            "/opt/homebrew/bin/agent-enclave",
            "/usr/local/bin/agent-enclave",
        ]
        for candidate in candidates where FileManager.default.isExecutableFile(atPath: candidate) {
            return candidate
        }
        return SetupManager.resolveBinaryPath(homeDir: homeDir)
    }

    static func awayIdleSeconds() -> Int {
        if let raw = ProcessInfo.processInfo.environment["AGENT_ENCLAVE_AWAY_IDLE_SECONDS"],
           let value = Int(raw), value >= 0 {
            return value
        }
        return 600
    }
}

// MARK: - Viewed-pointer persistence

/// Remembers when the user last looked at the away ledger, so the crimson menu
/// bar dot survives a relaunch of the companion app.
enum CompanionStateStore {

    static let fileName = "companion-viewed.json"

    private struct Record: Codable {
        var lastViewedTs: Double
    }

    static func loadLastViewed(stateDir: URL) -> Double? {
        let url = stateDir.appendingPathComponent(fileName, isDirectory: false)
        guard let data = try? Data(contentsOf: url),
              let record = try? JSONDecoder().decode(Record.self, from: data) else {
            return nil
        }
        return record.lastViewedTs
    }

    static func saveLastViewed(_ timestamp: Double, stateDir: URL) {
        let url = stateDir.appendingPathComponent(fileName, isDirectory: false)
        guard let data = try? JSONEncoder().encode(Record(lastViewedTs: timestamp)) else { return }
        _ = try? StateDirectory.ensurePrivate(stateDir)
        try? data.write(to: url, options: .atomic)
        _ = chmod(url.path, 0o600)
    }
}

// MARK: - View model

/// Everything the menu-bar popover renders, refreshed off the main thread.
final class CompanionViewModel: ObservableObject {

    let stateDir: URL
    let homeDir: URL
    let binaryPath: String

    @Published private(set) var shieldState: MenuBarShieldState = .armed
    @Published private(set) var isPaused = false
    @Published private(set) var pausedRemainingSeconds = 0
    @Published private(set) var hardwareBacked = false
    @Published private(set) var socketRunning = false
    @Published private(set) var socketError: String?
    @Published private(set) var watchdogSummary = WatchdogSummary(
        checkedAt: 0,
        reports: [],
        allInstalledIntact: true,
        degradedAgents: []
    )
    @Published private(set) var auditEntries: [AuditEntry] = []
    @Published private(set) var auditVerify: AuditVerifyResult = .valid(count: 0, hardwareSigned: false)
    @Published private(set) var checkpoint: AuditCheckpointResult = .missing
    @Published private(set) var hardware = HardwareSummary.empty
    @Published private(set) var snapshots: [SnapshotManifest] = []
    @Published private(set) var unreadAwayBlocks = 0
    @Published private(set) var statusMessage: String?
    @Published private(set) var isWorking = false
    /// Segmented control selection in the activity section.
    @Published var ledgerFilter: LedgerFilter = .all

    private let workQueue = DispatchQueue(
        label: "com.matthewbmerino.agent-enclave.companion.refresh",
        qos: .utility
    )

    private var ledgerTimer: Timer?
    private var pauseTimer: Timer?
    private var statusTimer: Timer?
    private var refreshInFlight = false
    private var pendingRefresh = false
    private var pendingForceFull = false
    private var refreshTick = 0
    private var lastViewedTs: Double = 0

    init(stateDir: URL, homeDir: URL, binaryPath: String) {
        self.stateDir = stateDir
        self.homeDir = homeDir
        self.binaryPath = binaryPath
    }

    deinit {
        ledgerTimer?.invalidate()
        pauseTimer?.invalidate()
        statusTimer?.invalidate()
    }

    // MARK: Lifecycle

    /// Records whether the approval socket came up.
    func setSocketState(running: Bool, error: String?) {
        socketRunning = running
        socketError = error
    }

    func start() {
        if let stored = CompanionStateStore.loadLastViewed(stateDir: stateDir) {
            lastViewedTs = stored
        } else {
            // First launch: only blocks that happen from now on are "unread", so
            // a long-standing audit file does not greet the user with crimson.
            lastViewedTs = Date().timeIntervalSince1970
            CompanionStateStore.saveLastViewed(lastViewedTs, stateDir: stateDir)
        }
        // Cheap capability check: never loads or mints a key, so no prompt can
        // be raised from a passive refresh.
        hardwareBacked = SecureEnclaveKey.isHardwareAvailable()

        refreshNow(forceFull: true)

        let timer = Timer(timeInterval: 5.0, repeats: true) { [weak self] _ in
            self?.refreshNow()
        }
        RunLoop.main.add(timer, forMode: .common)
        ledgerTimer = timer
    }

    func stop() {
        ledgerTimer?.invalidate()
        ledgerTimer = nil
        pauseTimer?.invalidate()
        pauseTimer = nil
        statusTimer?.invalidate()
        statusTimer = nil
    }

    // MARK: Refresh

    /// `forceFull` also re-sweeps the watchdog, the snapshot list and the audit
    /// chain instead of waiting for the next slow tick.
    func refreshNow(forceFull: Bool = false) {
        if refreshInFlight {
            pendingRefresh = true
            if forceFull { pendingForceFull = true }
            return
        }
        refreshInFlight = true
        if forceFull { refreshTick = 0 }
        let tick = refreshTick
        let full = tick % 3 == 0
        refreshTick += 1

        workQueue.async { [weak self] in
            guard let self else { return }
            let pause = self.readPauseState()
            let auditLog = AuditLog(stateDir: self.stateDir, signerProvider: {
                SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: self.stateDir)
            })
            let entries = AuditLog(stateDir: self.stateDir).tail(60)
            let verify: AuditVerifyResult? = full ? auditLog.verify() : nil
            let checkpoint: AuditCheckpointResult? = full
                ? auditLog.verifyCheckpoint(
                    using: SecureEnclaveKey.loadIfExists(kind: .audit, stateDir: self.stateDir)
                )
                : nil
            let hardware: HardwareSummary? = full ? self.readHardwareSummary() : nil
            let watchdog: WatchdogSummary? = full
                ? HookWatchdog(homeDir: self.homeDir, binaryPath: self.binaryPath).checkAll()
                : nil
            let snapshots: [SnapshotManifest]? = full
                ? APFSSnapshotStore(stateDir: self.stateDir, homeDir: self.homeDir.path).listSnapshots()
                : nil

            DispatchQueue.main.async {
                self.apply(
                    pause: pause,
                    entries: entries,
                    verify: verify,
                    checkpoint: checkpoint,
                    hardware: hardware,
                    watchdog: watchdog,
                    snapshots: snapshots
                )
            }
        }
    }

    private func apply(
        pause: (active: Bool, remaining: Int),
        entries: [AuditEntry],
        verify: AuditVerifyResult?,
        checkpoint: AuditCheckpointResult?,
        hardware: HardwareSummary?,
        watchdog: WatchdogSummary?,
        snapshots: [SnapshotManifest]?
    ) {
        isPaused = pause.active
        pausedRemainingSeconds = pause.remaining
        auditEntries = Array(entries.reversed())
        if let verify { auditVerify = verify }
        if let checkpoint { self.checkpoint = checkpoint }
        if let hardware { self.hardware = hardware }
        if let watchdog { watchdogSummary = watchdog }
        if let snapshots { self.snapshots = snapshots }
        unreadAwayBlocks = LedgerFilter.countUnreadAwayBlocks(in: entries, since: lastViewedTs)
        recomputeShield()
        syncPauseTimer()
        refreshInFlight = false
        if pendingRefresh {
            let followUpFull = pendingForceFull
            pendingRefresh = false
            pendingForceFull = false
            refreshNow(forceFull: followUpFull)
        }
    }

    /// Reads the Tier-2 custody facts. Never prompts: loading an SSH key blob
    /// and reading `sudo_local` are both passive.
    private func readHardwareSummary() -> HardwareSummary {
        var fingerprint: String?
        if let key = SecureEnclaveKey.loadIfExists(kind: .ssh, stateDir: stateDir),
           let x963 = key.publicKeyUncompressedData,
           let blob = SSHPublicKey.blob(fromUncompressedX963: x963) {
            fingerprint = SSHPublicKey.fingerprintSHA256(blob: blob)
        }

        let socketURL = SSHAgentServer.defaultSocketURL(stateDir: stateDir)
        var agentRunning = false
        if FileManager.default.fileExists(atPath: socketURL.path) {
            agentRunning = SSHAgentClient(socketURL: socketURL).requestIdentities(responseTimeoutSeconds: 2) != nil
        }

        var grants = 0
        if FileManager.default.fileExists(
            atPath: stateDir.appendingPathComponent("grants.json").path
        ) {
            grants = GrantStore(stateDir: stateDir).activeGrants().count
        }

        return HardwareSummary(
            sshFingerprint: fingerprint,
            sshAgentRunning: agentRunning,
            sudoState: SudoLocalFile().state(),
            activeGrants: grants,
            secretProfiles: SealedSecretStore(stateDir: stateDir).listProfiles().count
        )
    }

    private func readPauseState() -> (active: Bool, remaining: Int) {
        guard PauseStore.hasReceipt(stateDirectory: stateDir) else { return (false, 0) }
        let key = SecureEnclaveKey.loadIfExists(kind: .authority, stateDir: stateDir)
        let store = PauseStore(stateDir: stateDir, key: key)
        guard store.isPaused() else { return (false, 0) }
        let remaining = store.remainingSeconds()
        return (true, max(0, Int(remaining.rounded())))
    }

    private func recomputeShield() {
        shieldState = MenuBarShieldState.compute(
            isPaused: isPaused,
            pausedRemaining: Double(pausedRemainingSeconds),
            unreadAwayBlocks: unreadAwayBlocks
        )
    }

    /// A 1 Hz timer only while paused, so the menu-bar countdown ticks without
    /// running a faster clock the rest of the time.
    private func syncPauseTimer() {
        if isPaused {
            guard pauseTimer == nil else { return }
            let timer = Timer(timeInterval: 1.0, repeats: true) { [weak self] _ in
                self?.tickPause()
            }
            RunLoop.main.add(timer, forMode: .common)
            pauseTimer = timer
        } else if let timer = pauseTimer {
            timer.invalidate()
            pauseTimer = nil
        }
    }

    private func tickPause() {
        guard pausedRemainingSeconds > 0 else {
            pauseTimer?.invalidate()
            pauseTimer = nil
            refreshNow(forceFull: true)
            return
        }
        pausedRemainingSeconds -= 1
        if pausedRemainingSeconds == 0 {
            pauseTimer?.invalidate()
            pauseTimer = nil
            refreshNow(forceFull: true)
            return
        }
        recomputeShield()
    }

    // MARK: User actions

    /// Opening the popover clears the crimson dot and remembers the moment.
    func markAwayAlertsRead() {
        lastViewedTs = Date().timeIntervalSince1970
        CompanionStateStore.saveLastViewed(lastViewedTs, stateDir: stateDir)
        unreadAwayBlocks = 0
        recomputeShield()
    }

    func pauseProtection() {
        guard !isWorking else { return }
        isWorking = true
        showStatus("Waiting for Touch ID…")
        workQueue.async { [weak self] in
            guard let self else { return }
            let message: String
            if let key = try? SecureEnclaveKey(kind: .authority, stateDir: self.stateDir) {
                let store = PauseStore(stateDir: self.stateDir, key: key)
                let authority = LiveBiometricAuthority(
                    stateDir: self.stateDir,
                    awayIdleSeconds: 0,
                    notifyViaAgentLume: false
                )
                switch store.activate(
                    durationSeconds: PauseStore.defaultDurationSeconds,
                    authority: authority
                ) {
                case .activated:
                    message = "Protection paused for \(PauseStore.describe(PauseStore.defaultDurationSeconds))"
                case let .denied(reason):
                    message = "Pause declined — \(reason.explanation)"
                }
            } else {
                message = "Pause unavailable — no authority key on this Mac"
            }
            DispatchQueue.main.async {
                self.isWorking = false
                self.showStatus(message)
                self.refreshNow(forceFull: true)
            }
        }
    }

    func resumeProtection() {
        guard !isWorking else { return }
        let resumed = PauseStore(stateDir: stateDir).resume()
        showStatus(resumed ? "Protection re-armed" : "Already armed")
        refreshNow(forceFull: true)
    }

    /// Revoking is always safe, so it needs no prompt — only a click.
    func revokeGrants() {
        let removed = GrantStore(stateDir: stateDir).revokeAll()
        showStatus(removed == 0 ? "No grants to revoke" : "Revoked \(removed) grant(s)")
        refreshNow(forceFull: true)
    }

    func repair(agent: String) {
        guard !isWorking, let setupAgent = SetupAgent(rawValue: agent) else { return }
        isWorking = true
        workQueue.async { [weak self] in
            guard let self else { return }
            let watchdog = HookWatchdog(homeDir: self.homeDir, binaryPath: self.binaryPath)
            let outcome = watchdog.repair(agent: setupAgent)
            let message = outcome.isConfigured
                ? "Re-wired \(setupAgent.displayName) hooks"
                : "Could not re-wire \(setupAgent.displayName)"
            DispatchQueue.main.async {
                self.isWorking = false
                self.showStatus(message)
                self.refreshNow(forceFull: true)
            }
        }
    }

    func repairAll() {
        guard !isWorking else { return }
        isWorking = true
        workQueue.async { [weak self] in
            guard let self else { return }
            let watchdog = HookWatchdog(homeDir: self.homeDir, binaryPath: self.binaryPath)
            let outcomes = watchdog.repairAllDegraded()
            let repaired = outcomes.filter(\.isConfigured).count
            let message = outcomes.isEmpty
                ? "Nothing to repair"
                : "Re-wired \(repaired) of \(outcomes.count) degraded agent(s)"
            DispatchQueue.main.async {
                self.isWorking = false
                self.showStatus(message)
                self.refreshNow(forceFull: true)
            }
        }
    }

    func restoreSnapshot(id: String) {
        guard !isWorking else { return }
        isWorking = true
        showStatus("Waiting for Touch ID…")
        workQueue.async { [weak self] in
            guard let self else { return }
            let authority = LiveBiometricAuthority(
                stateDir: self.stateDir,
                awayIdleSeconds: 0,
                notifyViaAgentLume: false
            )
            let outcome = authority.authorize(
                agentDisplayName: "agent-enclave",
                dangerVerb: "restore a snapshot over your current files",
                command: "agent-enclave snapshots restore \(id)"
            )
            let message: String
            if outcome.approved {
                let store = APFSSnapshotStore(stateDir: self.stateDir, homeDir: self.homeDir.path)
                do {
                    let restored = try store.restoreSnapshot(id: id, allowHardened: true)
                    let noun = restored.count == 1 ? "path" : "paths"
                    message = "Restored \(restored.count) \(noun) from \(id)"
                } catch {
                    message = "Restore failed — \(error)"
                }
            } else {
                message = "Restore declined — \((outcome.reason ?? .userDeclined).explanation)"
            }
            DispatchQueue.main.async {
                self.isWorking = false
                self.showStatus(message)
                self.refreshNow(forceFull: true)
            }
        }
    }

    // MARK: Status banner

    func showStatus(_ message: String?) {
        statusMessage = message
        statusTimer?.invalidate()
        statusTimer = nil
        guard message != nil else { return }
        let timer = Timer(timeInterval: 7.0, repeats: false) { [weak self] _ in
            self?.statusMessage = nil
            self?.statusTimer = nil
        }
        RunLoop.main.add(timer, forMode: .common)
        statusTimer = timer
    }
}

// MARK: - Approval coordinator

/// Turns one `ApprovalRequest` into one `ApprovalResponse`.
///
/// Requests are serialised on a private queue, so a burst of hooks queues up
/// instead of fighting over the HUD, the `agent-lume` glow and the Secure
/// Enclave prompt.
final class ApprovalCoordinator {

    let stateDir: URL
    let homeDir: URL
    let awayIdleSeconds: Int

    /// Called on the main queue whenever the audit ledger may have changed.
    var onStateChanged: (() -> Void)?

    private let queue = DispatchQueue(
        label: "com.matthewbmerino.agent-enclave.approval-coordinator",
        qos: .userInitiated
    )
    private let lock = NSLock()
    private var activeHUD: BlastRadiusHUDController?
    private var glowPid: pid_t?
    private var cancelled = false

    init(stateDir: URL, homeDir: URL, awayIdleSeconds: Int) {
        self.stateDir = stateDir
        self.homeDir = homeDir
        self.awayIdleSeconds = awayIdleSeconds
    }

    func handle(_ request: ApprovalRequest) -> ApprovalResponse {
        queue.sync {
            decide(request)
        }
    }

    /// Shutdown path: drop the visible HUD and dissolve any glow.
    func cancelActivePrompt() {
        lock.lock()
        cancelled = true
        let hud = activeHUD
        activeHUD = nil
        let pid = glowPid
        glowPid = nil
        lock.unlock()

        DispatchQueue.main.async {
            hud?.cancel()
        }
        if let pid {
            AgentLumeNotifier.stopApprovalGlow(pid, approved: false)
        }
    }

    // MARK: Decision

    private func decide(_ request: ApprovalRequest) -> ApprovalResponse {
        // Fail closed when nobody is here: no HUD, no sheet, an immediate deny.
        let session = LiveSessionProbe().snapshot()
        if let reason = session.blockReason(awayIdleSeconds: awayIdleSeconds) {
            notifyStateChanged()
            // The CLI writes its deny line just after this response, so read the
            // ledger once more shortly afterwards to light the crimson dot.
            notifyStateChanged(after: 1.5)
            return ApprovalResponse(
                requestId: request.requestId,
                approved: false,
                denialReason: reason.rawValue
            )
        }

        lock.lock()
        let isCancelled = cancelled
        lock.unlock()
        guard !isCancelled else {
            return ApprovalResponse(
                requestId: request.requestId,
                approved: false,
                denialReason: DenialReason.internalError.rawValue
            )
        }

        let timeout = max(10, min(request.timeoutSeconds, 150))
        guard let (choice, hud) = presentHUD(request: request, timeout: timeout) else {
            notifyStateChanged()
            return ApprovalResponse(
                requestId: request.requestId,
                approved: false,
                denialReason: DenialReason.internalError.rawValue
            )
        }
        defer { clearActiveHUD() }

        switch choice {
        case .deny, .timeout:
            stopGlow(approved: false)
            notifyStateChanged()
            return ApprovalResponse(
                requestId: request.requestId,
                approved: false,
                denialReason: choice == .timeout
                    ? DenialReason.laTimeout.rawValue
                    : DenialReason.userDeclined.rawValue
            )

        case let .approve(snapshotEnabled):
            return approve(request: request, hud: hud, timeout: timeout, snapshotEnabled: snapshotEnabled)
        }
    }

    private func approve(
        request: ApprovalRequest,
        hud: BlastRadiusHUDController,
        timeout: Double,
        snapshotEnabled: Bool
    ) -> ApprovalResponse {
        let authority = LiveBiometricAuthority(
            stateDir: stateDir,
            awayIdleSeconds: awayIdleSeconds,
            timeoutSeconds: timeout,
            // The HUD owns the glow so it can morph crimson → emerald once,
            // after the verdict is known.
            notifyViaAgentLume: false
        )
        let outcome = authority.authorize(
            agentDisplayName: request.agentDisplayName,
            dangerVerb: request.dangerVerb,
            command: request.command
        )
        guard outcome.approved else {
            hud.dismiss(approved: false)
            stopGlow(approved: false)
            notifyStateChanged()
            return ApprovalResponse(
                requestId: request.requestId,
                approved: false,
                denialReason: (outcome.reason ?? .userDeclined).rawValue
            )
        }

        var snapshotId: String?
        var snapshotPath: String?
        if snapshotEnabled && !request.snapshotTargets.isEmpty {
            let store = APFSSnapshotStore(stateDir: stateDir, homeDir: homeDir.path)
            do {
                let manifest = try store.createSnapshot(
                    targets: request.snapshotTargets,
                    agent: request.agent,
                    command: request.command,
                    cwd: request.cwd
                )
                snapshotId = manifest.id
                snapshotPath = store.snapshotDirectory(id: manifest.id).path
            } catch {
                // The user explicitly clicked "Snapshot & Approve". Never let the
                // destructive command proceed without the promised restore point.
                hud.dismiss(approved: false)
                stopGlow(approved: false)
                notifyStateChanged()
                return ApprovalResponse(
                    requestId: request.requestId,
                    approved: false,
                    denialReason: DenialReason.internalError.rawValue
                )
            }
        }

        let unsigned = ApprovalResponse(
            requestId: request.requestId,
            approved: true,
            denialReason: nil,
            hardwareBacked: outcome.hardwareBacked,
            snapshotId: snapshotId,
            snapshotPath: snapshotPath
        )

        guard let key = try? SecureEnclaveKey(kind: .authority, stateDir: stateDir),
              let signed = ApprovalResponse.sign(
                unsigned,
                for: request,
                with: key,
                authenticationContext: outcome.context
              ) else {
            hud.dismiss(approved: false)
            stopGlow(approved: false)
            notifyStateChanged()
            return ApprovalResponse(
                requestId: request.requestId,
                approved: false,
                denialReason: DenialReason.enclaveUnavailable.rawValue
            )
        }

        hud.dismiss(approved: true)
        stopGlow(approved: true)
        notifyStateChanged()
        return signed
    }

    // MARK: HUD

    /// Blocks until the user decides, the HUD's countdown expires, or the
    /// backstop fires — whichever comes first.
    private func presentHUD(
        request: ApprovalRequest,
        timeout: Double
    ) -> (ApprovalChoice, BlastRadiusHUDController)? {
        let semaphore = DispatchSemaphore(value: 0)
        let box = ChoiceBox()
        let controller = BlastRadiusHUDController(remainingSeconds: Int(timeout.rounded()))

        lock.lock()
        guard !cancelled else {
            lock.unlock()
            return nil
        }
        activeHUD = controller
        lock.unlock()

        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.startGlow()
            controller.show(request: request) { choice in
                box.store(choice)
                semaphore.signal()
            }
        }

        // The HUD's own countdown answers first; this is the wedged-main-thread
        // backstop, which fails closed rather than hanging the hook.
        if semaphore.wait(timeout: .now() + timeout + 5) == .timedOut {
            DispatchQueue.main.async {
                controller.cancel()
            }
            lock.lock()
            if activeHUD === controller { activeHUD = nil }
            lock.unlock()
            stopGlow(approved: false)
            return nil
        }

        guard let choice = box.value else { return nil }
        return (choice, controller)
    }

    private func clearActiveHUD() {
        lock.lock()
        activeHUD = nil
        lock.unlock()
    }

    // MARK: Glow

    private func startGlow() {
        let pid = AgentLumeNotifier.startApprovalGlow()
        lock.lock()
        glowPid = pid
        lock.unlock()
    }

    private func stopGlow(approved: Bool) {
        lock.lock()
        let pid = glowPid
        glowPid = nil
        lock.unlock()
        if let pid {
            AgentLumeNotifier.stopApprovalGlow(pid, approved: approved)
        }
    }

    private func notifyStateChanged(after delay: TimeInterval = 0) {
        guard delay > 0 else {
            DispatchQueue.main.async { [weak self] in
                self?.onStateChanged?()
            }
            return
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self] in
            self?.onStateChanged?()
        }
    }
}

/// Hand-off for the HUD's verdict across the queue boundary.
final class ChoiceBox {
    private let lock = NSLock()
    private var stored: ApprovalChoice?

    func store(_ choice: ApprovalChoice) {
        lock.lock()
        if stored == nil { stored = choice }
        lock.unlock()
    }

    var value: ApprovalChoice? {
        lock.lock()
        defer { lock.unlock() }
        return stored
    }
}
