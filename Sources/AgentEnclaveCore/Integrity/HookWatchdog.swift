import Foundation

// MARK: - Health vocabulary

/// What the watchdog found for one agent's hook configuration.
public enum HookHealthState: String, Codable, Equatable {
    /// The hook is installed exactly as agent-enclave would write it.
    case intact
    /// The agent is installed but no agent-enclave hook is wired up.
    case missing
    /// A hook exists but no longer matches what agent-enclave would write, or the
    /// configuration cannot be read safely.
    case tampered
    /// The agent itself is not installed on this Mac.
    case notInstalled = "not_installed"
}

/// One agent's verdict.
public struct AgentHookReport: Codable, Equatable {
    public var agent: String
    public var displayName: String
    public var state: HookHealthState
    public var configPaths: [String]
    public var detail: String

    public init(agent: String, displayName: String, state: HookHealthState, configPaths: [String], detail: String) {
        self.agent = agent
        self.displayName = displayName
        self.state = state
        self.configPaths = configPaths
        self.detail = detail
    }
}

/// A point-in-time sweep of every supported agent.
public struct WatchdogSummary: Codable, Equatable {
    public var checkedAt: Double
    public var reports: [AgentHookReport]
    public var allInstalledIntact: Bool
    public var degradedAgents: [String]

    public init(checkedAt: Double, reports: [AgentHookReport], allInstalledIntact: Bool, degradedAgents: [String]) {
        self.checkedAt = checkedAt
        self.reports = reports
        self.allInstalledIntact = allInstalledIntact
        self.degradedAgents = degradedAgents
    }
}

// MARK: - Watchdog

/// Detects hooks that an agent quietly removed, or that drifted away from what
/// agent-enclave installed.
///
/// Checking is entirely read-only: it runs the setup editors in dry-run mode and
/// inspects the resulting change list, so it never rewrites a user's config to
/// find out whether it is healthy.
public struct HookWatchdog {

    public let homeDir: URL
    public let binaryPath: String

    public init(homeDir: URL, binaryPath: String) {
        self.homeDir = homeDir
        self.binaryPath = binaryPath
    }

    // MARK: Sweep

    public func checkAll() -> WatchdogSummary {
        let reports = SetupAgent.allCases.map { check(agent: $0) }
        let degraded = reports
            .filter { $0.state == .missing || $0.state == .tampered }
            .map(\.agent)
        let intact = reports.allSatisfy { $0.state == .intact || $0.state == .notInstalled }
        return WatchdogSummary(
            checkedAt: Date().timeIntervalSince1970,
            reports: reports,
            allInstalledIntact: intact,
            degradedAgents: degraded
        )
    }

    public func check(agent: SetupAgent) -> AgentHookReport {
        let detection = homeDir.appendingPathComponent(agent.detectionPath, isDirectory: true)
        guard FileManager.default.fileExists(atPath: detection.path) else {
            return report(agent, state: .notInstalled, paths: [], detail: "not installed")
        }

        let manager = SetupManager(homeDir: homeDir, binaryPath: binaryPath, dryRun: true)
        let changes = manager.install(agent: agent).changes
        let paths = changes.map(\.path)
        guard !changes.isEmpty else {
            return report(agent, state: .missing, paths: paths, detail: "no hook configuration found")
        }

        if let skipped = changes.first(where: { $0.status == .skipped }) {
            return report(
                agent,
                state: .tampered,
                paths: paths,
                detail: skipped.detail ?? "the hook configuration could not be read"
            )
        }
        if changes.allSatisfy({ $0.status == .unchanged }) {
            return report(agent, state: .intact, paths: paths, detail: "hooks intact")
        }
        // Any changed file counts, not just the first one: Hermes keeps one
        // config per profile, so a drifted hook can live in a profile while the
        // default config is clean. Drift outranks a freshly created file
        // elsewhere, which would otherwise mask a stale hook as "missing".
        let changed = changes.filter { $0.status == .updated || $0.status == .removed }
        if !changed.isEmpty {
            let drifted = changed.contains { change in
                let text = (try? String(contentsOfFile: change.path, encoding: .utf8)) ?? ""
                return text.contains("agent-enclave")
            }
            if drifted {
                return report(
                    agent,
                    state: .tampered,
                    paths: paths,
                    detail: "the hook entry has drifted from the expected command"
                )
            }
        }
        if changes.contains(where: { $0.status == .created }) {
            return report(agent, state: .missing, paths: paths, detail: "the hook is not installed")
        }
        return report(agent, state: .missing, paths: paths, detail: "the hook is not installed")
    }

    // MARK: Repair

    public func repair(agent: SetupAgent) -> SetupAgentOutcome {
        SetupManager(homeDir: homeDir, binaryPath: binaryPath, dryRun: false).install(agent: agent)
    }

    /// Only reinstalls agents the sweep actually flagged, so a healthy install is
    /// never rewritten.
    public func repairAllDegraded() -> [SetupAgentOutcome] {
        let degraded = SetupAgent.allCases.filter { agent in
            let state = check(agent: agent).state
            return state == .missing || state == .tampered
        }
        guard !degraded.isEmpty else { return [] }
        return degraded.map { repair(agent: $0) }
    }

    // MARK: Support

    private func report(
        _ agent: SetupAgent,
        state: HookHealthState,
        paths: [String],
        detail: String
    ) -> AgentHookReport {
        AgentHookReport(
            agent: agent.rawValue,
            displayName: agent.displayName,
            state: state,
            configPaths: paths,
            detail: detail
        )
    }
}
