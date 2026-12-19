import AppKit
import Combine
import SwiftUI
import AgentEnclaveCore

// MARK: - Status item

/// Owns the menu-bar shield and the 380×500 popover.
final class MenuBarController: NSObject {

    private let model: CompanionViewModel
    private let statusItem: NSStatusItem
    private let popover = NSPopover()
    private var shieldObservation: AnyCancellable?

    init(model: CompanionViewModel) {
        self.model = model
        self.statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        super.init()

        popover.behavior = .transient
        popover.animates = true
        popover.contentSize = NSSize(width: 380, height: 560)
        popover.contentViewController = NSHostingController(rootView: MenuBarPopoverView(model: model))

        if let button = statusItem.button {
            button.target = self
            button.action = #selector(togglePopover(_:))
            button.imagePosition = .imageOnly
        }

        shieldObservation = model.$shieldState
            .receive(on: RunLoop.main)
            .sink { [weak self] state in
                self?.apply(state)
            }
        apply(model.shieldState)
    }

    /// Removes the icon and closes the popover during shutdown.
    func invalidate() {
        shieldObservation?.cancel()
        shieldObservation = nil
        popover.performClose(nil)
        statusItem.button?.target = nil
        statusItem.button?.action = nil
        NSStatusBar.system.removeStatusItem(statusItem)
    }

    // MARK: Actions

    @objc private func togglePopover(_ sender: Any?) {
        if popover.isShown {
            popover.performClose(sender)
            return
        }
        guard let button = statusItem.button else { return }
        model.markAwayAlertsRead()
        model.refreshNow()
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        popover.contentViewController?.view.window?.makeKey()
    }

    // MARK: Icon

    private func apply(_ state: MenuBarShieldState) {
        guard let button = statusItem.button else { return }
        switch state {
        case .armed:
            button.image = Self.shieldImage(glyph: "checkmark.shield", dot: nil)
            button.toolTip = "agent-enclave · Armed"
        case let .paused(remainingSeconds):
            button.image = Self.shieldImage(glyph: "shield", dot: .systemOrange)
            button.toolTip = "agent-enclave · Paused · \(MenuBarShieldState.countdown(remainingSeconds)) left"
        case let .awayAlert(unreadCount):
            button.image = Self.shieldImage(glyph: "exclamationmark.shield", dot: .systemRed)
            let noun = unreadCount == 1 ? "command" : "commands"
            button.toolTip = "agent-enclave · \(unreadCount) \(noun) blocked while away"
        }
        button.setAccessibilityLabel(button.toolTip)
    }

    /// Template-free composite: a label-coloured shield plus an optional
    /// amber/crimson status dot, so the icon still adapts to light and dark
    /// menu bars while the dot keeps its meaning.
    private static func shieldImage(glyph: String, dot: NSColor?) -> NSImage {
        let size = NSSize(width: 20, height: 18)
        let image = NSImage(size: size, flipped: false) { _ in
            let symbolRect = NSRect(x: 0, y: 1, width: 16, height: 16)
            if let symbol = NSImage(systemSymbolName: glyph, accessibilityDescription: nil) {
                let configuration = NSImage.SymbolConfiguration(pointSize: 14, weight: .regular)
                let configured = symbol.withSymbolConfiguration(configuration) ?? symbol
                configured.draw(in: symbolRect)
                NSColor.labelColor.set()
                symbolRect.fill(using: .sourceAtop)
            }
            if let dot {
                dot.set()
                NSBezierPath(ovalIn: NSRect(x: 13, y: 0.5, width: 6, height: 6)).fill()
            }
            return true
        }
        image.isTemplate = false
        return image
    }
}

// MARK: - Popover content

struct MenuBarPopoverView: View {

    @ObservedObject var model: CompanionViewModel

    private let green = Color(red: 0.20, green: 0.72, blue: 0.45)
    private let amber = Color(red: 0.95, green: 0.65, blue: 0.18)
    private let crimson = Color(red: 0.86, green: 0.21, blue: 0.25)

    /// `@State` is a macro this toolchain cannot expand, so the segmented
    /// control's selection lives on the view model.
    private var filterBinding: Binding<LedgerFilter> {
        Binding(
            get: { model.ledgerFilter },
            set: { model.ledgerFilter = $0 }
        )
    }

    private var filter: LedgerFilter { model.ledgerFilter }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    statusCard
                    hardwareCard
                    agentsCard
                    ledgerCard
                }
                .padding(12)
            }
            if let message = model.statusMessage {
                banner(message)
            }
            footer
        }
        .frame(width: 380, height: 560)
    }

    // MARK: Status

    private var statusCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 9) {
                Image(systemName: shieldSymbol)
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(shieldTint)

                VStack(alignment: .leading, spacing: 3) {
                    Text(shieldTitle)
                        .font(.system(size: 13, weight: .semibold))
                    HStack(spacing: 6) {
                        badge(
                            model.hardwareBacked ? "Secure Enclave" : "Software Key",
                            symbol: model.hardwareBacked ? "lock.shield" : "lock.open",
                            tint: model.hardwareBacked ? green : amber
                        )
                        badge(
                            model.socketRunning ? "ui.sock" : "ui.sock down",
                            symbol: "bolt.horizontal",
                            tint: model.socketRunning ? green : crimson
                        )
                        .help(model.socketError ?? "Approval socket for the agent CLI hooks")
                    }
                }

                Spacer(minLength: 6)

                Button(model.isPaused ? "Resume Now" : "Pause 30m") {
                    if model.isPaused {
                        model.resumeProtection()
                    } else {
                        model.pauseProtection()
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(model.isWorking)
            }
        }
        .padding(11)
        .background(cardBackground)
    }

    private var shieldSymbol: String {
        switch model.shieldState {
        case .armed: return "checkmark.shield"
        case .paused: return "shield"
        case .awayAlert: return "exclamationmark.shield"
        }
    }

    private var shieldTint: Color {
        switch model.shieldState {
        case .armed: return green
        case .paused: return amber
        case .awayAlert: return crimson
        }
    }

    private var shieldTitle: String {
        switch model.shieldState {
        case .armed:
            return "Armed"
        case let .paused(remainingSeconds):
            return "Paused · \(MenuBarShieldState.countdown(remainingSeconds)) left"
        case let .awayAlert(unreadCount):
            let noun = unreadCount == 1 ? "command" : "commands"
            return "\(unreadCount) \(noun) blocked while away"
        }
    }

    // MARK: Hardware & system

    private var hardwareCard: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack(spacing: 6) {
                Text("Hardware & System")
                    .font(.system(size: 11, weight: .bold))
                    .textCase(.uppercase)
                    .foregroundStyle(.secondary)
                Spacer()
                if model.hardware.hasActiveGrants {
                    Button("Revoke All") { model.revokeGrants() }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                }
            }

            summaryRow(
                symbol: "key.horizontal.fill",
                tint: model.hardware.sshFingerprint == nil ? Color.secondary : green,
                title: model.hardware.sshLine,
                detail: model.hardware.sshAgentRunning ? "Secure Enclave SSH · agent" : "Secure Enclave SSH"
            )
            summaryRow(
                symbol: "touchid",
                tint: model.hardware.sudoState == .enabled ? green : amber,
                title: model.hardware.sudoLine,
                detail: "Apple sudo_local hook"
            )
            summaryRow(
                symbol: "clock.arrow.circlepath",
                tint: model.hardware.hasActiveGrants ? amber : Color.secondary,
                title: model.hardware.grantsLine,
                detail: "Scoped, expiring grants"
            )
            summaryRow(
                symbol: "lock.doc.fill",
                tint: model.hardware.secretProfiles > 0 ? green : Color.secondary,
                title: model.hardware.secretsLine,
                detail: "enclave run --env"
            )
        }
        .padding(11)
        .background(cardBackground)
    }

    private func summaryRow(symbol: String, tint: Color, title: String, detail: String) -> some View {
        HStack(spacing: 7) {
            Image(systemName: symbol)
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(tint)
                .frame(width: 13)
            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.system(size: 11, weight: .medium))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(detail)
                    .font(.system(size: 9))
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 4)
        }
    }

    // MARK: Agents

    private var agentsCard: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack(spacing: 6) {
                Text("Wired Agents")
                    .font(.system(size: 11, weight: .bold))
                    .textCase(.uppercase)
                    .foregroundStyle(.secondary)
                Spacer()
                if !model.watchdogSummary.degradedAgents.isEmpty {
                    Button("Repair All") { model.repairAll() }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                        .disabled(model.isWorking)
                }
            }

            if model.watchdogSummary.reports.isEmpty {
                emptyRow("No agent sweep yet")
            } else {
                ForEach(model.watchdogSummary.reports, id: \.agent) { report in
                    agentRow(report)
                }
            }
        }
        .padding(11)
        .background(cardBackground)
    }

    private func agentRow(_ report: AgentHookReport) -> some View {
        HStack(spacing: 7) {
            Image(systemName: agentSymbol(report.state))
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(agentTint(report.state))
                .frame(width: 13)

            VStack(alignment: .leading, spacing: 1) {
                Text(report.displayName)
                    .font(.system(size: 12, weight: .medium))
                Text(agentDetail(report))
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            Spacer(minLength: 6)

            if report.state == .missing || report.state == .tampered {
                Button("Repair") { model.repair(agent: report.agent) }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .disabled(model.isWorking)
            }
        }
    }

    private func agentSymbol(_ state: HookHealthState) -> String {
        switch state {
        case .intact: return "checkmark.circle.fill"
        case .missing: return "exclamationmark.triangle.fill"
        case .tampered: return "xmark.octagon.fill"
        case .notInstalled: return "minus.circle"
        }
    }

    private func agentTint(_ state: HookHealthState) -> Color {
        switch state {
        case .intact: return green
        case .missing: return amber
        case .tampered: return crimson
        case .notInstalled: return Color.secondary.opacity(0.6)
        }
    }

    private func agentDetail(_ report: AgentHookReport) -> String {
        switch report.state {
        case .intact: return report.detail
        case .notInstalled: return "Not installed"
        case .missing, .tampered: return report.detail
        }
    }

    // MARK: Ledger

    private var ledgerCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Text("Recent Activity")
                    .font(.system(size: 11, weight: .bold))
                    .textCase(.uppercase)
                    .foregroundStyle(.secondary)
                Spacer()
                checkpointBadge
                verifyBadge
            }

            Picker("Ledger filter", selection: filterBinding) {
                ForEach(LedgerFilter.allCases, id: \.self) { option in
                    Text(option.title).tag(option)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)

            if filter == .snapshots {
                if model.snapshots.isEmpty {
                    emptyRow("No snapshots yet")
                } else {
                    ForEach(Array(model.snapshots.prefix(25)), id: \.id) { manifest in
                        snapshotRow(manifest)
                    }
                }
            } else if filteredEntries.isEmpty {
                emptyRow("Nothing here yet")
            } else {
                ForEach(filteredEntries, id: \.seq) { entry in
                    auditRow(entry)
                }
            }
        }
        .padding(11)
        .background(cardBackground)
    }

    private var verifyBadge: some View {
        let isValid = model.auditVerify.isValid
        let title: String
        if case let .valid(count, hardwareSigned) = model.auditVerify {
            title = hardwareSigned && count > 0 ? "Hardware Chain Verified" : "Chain Verified"
        } else {
            title = "Chain Broken"
        }
        return badge(
            title,
            symbol: isValid ? "checkmark.seal" : "exclamationmark.triangle.fill",
            tint: isValid ? green : crimson
        )
        .help(verifyDetail)
    }

    @ViewBuilder
    private var checkpointBadge: some View {
        switch model.checkpoint {
        case .missing:
            badge("No Checkpoint", symbol: "bookmark", tint: Color.secondary)
                .help("Run `agent-enclave audit checkpoint` to anchor the chain head")
        case let .valid(seq):
            badge("CP #\(seq)", symbol: "bookmark.fill", tint: green)
                .help("Signed checkpoint anchored at audit entry \(seq)")
        case let .broken(detail):
            badge("Checkpoint Broken", symbol: "exclamationmark.triangle.fill", tint: crimson)
                .help(detail)
        }
    }

    private var verifyDetail: String {
        switch model.auditVerify {
        case let .valid(count, hardwareSigned):
            return "\(count) audit entries, hash chain intact\(hardwareSigned ? ", hardware signed" : "")"
        case let .broken(line, detail):
            return "audit.jsonl is broken at line \(line): \(detail)"
        }
    }

    private var filteredEntries: [AuditEntry] {
        Array(LedgerFilter.filter(model.auditEntries, by: filter).prefix(25))
    }

    private func auditRow(_ entry: AuditEntry) -> some View {
        HStack(alignment: .top, spacing: 7) {
            Image(systemName: decisionSymbol(entry.decision))
                .font(.system(size: 10, weight: .semibold))
                .foregroundStyle(decisionTint(entry.decision))
                .frame(width: 12)
                .padding(.top, 1)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    Text(entry.adapter)
                        .font(.system(size: 11, weight: .medium))
                    if let effect = entry.effectClass {
                        Text(effect)
                            .font(.system(size: 8, weight: .bold))
                            .padding(.horizontal, 4)
                            .padding(.vertical, 1)
                            .background(
                                RoundedRectangle(cornerRadius: 3, style: .continuous)
                                    .fill(Color.secondary.opacity(0.16))
                            )
                    }
                    Spacer(minLength: 4)
                    Text(relativeTime(entry.ts))
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                Text(entry.cmdHead)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .truncationMode(.middle)
                if let reason = entry.reason, !reason.isEmpty {
                    Text(reason)
                        .font(.system(size: 9))
                        .foregroundStyle(entry.decision == "deny" ? crimson : Color.secondary)
                        .lineLimit(1)
                }
            }
        }
        .padding(.vertical, 1)
    }

    private func snapshotRow(_ manifest: SnapshotManifest) -> some View {
        HStack(alignment: .top, spacing: 7) {
            Image(systemName: manifest.restoredAt == nil ? "camera.on.rectangle" : "arrow.uturn.backward.circle")
                .font(.system(size: 10, weight: .semibold))
                .foregroundStyle(manifest.restoredAt == nil ? Color.secondary : green)
                .frame(width: 12)
                .padding(.top, 1)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    Text(manifest.agent)
                        .font(.system(size: 11, weight: .medium))
                    Text("\(manifest.items.count) item\(manifest.items.count == 1 ? "" : "s")")
                        .font(.system(size: 9))
                        .foregroundStyle(.secondary)
                    if manifest.restoredAt != nil {
                        Text("RESTORED")
                            .font(.system(size: 8, weight: .bold))
                            .foregroundStyle(green)
                    }
                    Spacer(minLength: 4)
                    Text(relativeTime(manifest.createdAt))
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                Text(manifest.command)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .truncationMode(.middle)
            }

            Button("Restore") { model.restoreSnapshot(id: manifest.id) }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .disabled(model.isWorking)
        }
        .padding(.vertical, 1)
    }

    private func decisionSymbol(_ decision: String) -> String {
        switch decision {
        case "allow": return "checkmark.circle.fill"
        case "deny": return "hand.raised.fill"
        case "paused": return "pause.circle.fill"
        default: return "circle.fill"
        }
    }

    private func decisionTint(_ decision: String) -> Color {
        switch decision {
        case "allow": return green
        case "deny": return crimson
        case "paused": return amber
        default: return Color.secondary
        }
    }

    // MARK: Chrome

    private func badge(_ text: String, symbol: String, tint: Color) -> some View {
        HStack(spacing: 3) {
            Image(systemName: symbol)
                .font(.system(size: 8, weight: .semibold))
            Text(text)
                .font(.system(size: 9, weight: .medium))
                .lineLimit(1)
        }
        .foregroundStyle(tint)
        .padding(.horizontal, 5)
        .padding(.vertical, 2)
        .background(Capsule().fill(tint.opacity(0.14)))
    }

    private func emptyRow(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 10))
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.vertical, 4)
    }

    private func banner(_ message: String) -> some View {
        Text(message)
            .font(.system(size: 10))
            .foregroundStyle(.secondary)
            .lineLimit(2)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(Color.secondary.opacity(0.10))
    }

    private var footer: some View {
        HStack(spacing: 8) {
            Text("agent-enclave 2.0.0")
                .font(.system(size: 9, design: .monospaced))
                .foregroundStyle(.secondary)

            Spacer()

            if model.isWorking {
                ProgressView()
                    .controlSize(.small)
                    .scaleEffect(0.6)
                    .frame(width: 14, height: 14)
            }

            Button {
                model.refreshNow()
            } label: {
                Image(systemName: "arrow.clockwise")
                    .font(.system(size: 10))
            }
            .buttonStyle(.borderless)
            .help("Refresh status, ledger and snapshots")

            Button("Quit") {
                NSApp.terminate(nil)
            }
            .buttonStyle(.borderless)
            .font(.system(size: 10))
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background(Divider(), alignment: .top)
    }

    private var cardBackground: some View {
        RoundedRectangle(cornerRadius: 10, style: .continuous)
            .fill(Color.primary.opacity(0.045))
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .stroke(Color.primary.opacity(0.08), lineWidth: 1)
            )
    }

    private func relativeTime(_ timestamp: Double) -> String {
        let delta = Date().timeIntervalSince1970 - timestamp
        if delta < 60 { return "now" }
        if delta < 3_600 { return "\(Int(delta / 60))m" }
        if delta < 86_400 { return "\(Int(delta / 3_600))h" }
        return "\(Int(delta / 86_400))d"
    }
}
