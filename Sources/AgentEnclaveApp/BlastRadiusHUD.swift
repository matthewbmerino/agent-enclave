import AppKit
import SwiftUI
import AgentEnclaveCore

// MARK: - Decision

/// What the user chose in the blast-radius HUD.
enum ApprovalChoice: Equatable {
    case deny
    case timeout
    case approve(snapshot: Bool)
}

// MARK: - Live HUD state

/// Mutable bits the HUD redraws while it is on screen: the countdown and the
/// "Touch ID is evaluating" spinner.
final class HUDState: ObservableObject {
    @Published var remainingSeconds: Int
    @Published var isAuthenticating: Bool
    /// Set once the coordinator has the final verdict: `true` flashes the accent
    /// bar emerald before the panel fades.
    @Published var verdictApproved: Bool?
    /// The APFS snapshot toggle, defaulted on for every request.
    @Published var snapshotEnabled: Bool

    init(remainingSeconds: Int, isAuthenticating: Bool = false) {
        self.remainingSeconds = max(0, remainingSeconds)
        self.isAuthenticating = isAuthenticating
        self.verdictApproved = nil
        self.snapshotEnabled = true
    }
}

// MARK: - Palette & metrics

enum HUDPalette {
    static let crimson = Color(red: 0.86, green: 0.21, blue: 0.25)
    static let amber = Color(red: 0.95, green: 0.65, blue: 0.18)
    static let emerald = Color(red: 0.18, green: 0.72, blue: 0.46)
    static let body = Color.white.opacity(0.92)
    static let subtle = Color.white.opacity(0.62)
}

enum HUDMetrics {
    static let width: CGFloat = 520
    static let padding: CGFloat = 22
    static let cornerRadius: CGFloat = 20
    static let topInset: CGFloat = 26

    static func height(hasSnapshots: Bool) -> CGFloat {
        hasSnapshots ? 524 : 442
    }
}

private func severityColor(_ severity: RiskSeverity) -> Color {
    switch severity {
    case .critical: return HUDPalette.crimson
    case .high: return Color(red: 0.95, green: 0.47, blue: 0.20)
    case .elevated: return HUDPalette.amber
    }
}

// MARK: - Panel

/// Borderless floating panel that can take key focus (so Esc / Return work)
/// without pulling the agent's app to the front.
private final class HUDWindow: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
}

// MARK: - Controller

/// Owns the translucent HUD for exactly one approval request at a time.
///
/// All entry points are called on the main thread; the coordinator blocks on a
/// background queue and this controller never blocks it.
final class BlastRadiusHUDController {

    let state: HUDState

    private var panel: NSPanel?
    private var timer: Timer?
    private var onDecision: ((ApprovalChoice) -> Void)?
    private var decided = false

    init(remainingSeconds: Int) {
        self.state = HUDState(remainingSeconds: remainingSeconds)
    }

    deinit {
        timer?.invalidate()
    }

    /// Shows the HUD and starts the countdown. `onDecision` fires exactly once.
    func show(request: ApprovalRequest, onDecision: @escaping (ApprovalChoice) -> Void) {
        guard panel == nil, !decided else { return }
        self.onDecision = onDecision

        let hasSnapshots = !request.snapshotTargets.isEmpty
        let presentation = RiskPresentation.build(for: request)
        let size = NSSize(
            width: HUDMetrics.width,
            height: HUDMetrics.height(hasSnapshots: hasSnapshots)
        )

        let window = HUDWindow(
            contentRect: NSRect(origin: .zero, size: size),
            styleMask: [.nonactivatingPanel, .borderless, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.level = .floating
        window.isOpaque = false
        window.backgroundColor = .clear
        window.hasShadow = true
        window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient]
        window.hidesOnDeactivate = false
        window.isMovableByWindowBackground = false
        window.animationBehavior = .none
        window.becomesKeyOnlyIfNeeded = false
        window.setContentSize(size)

        let root = BlastRadiusHUDView(
            state: state,
            request: request,
            presentation: presentation,
            height: size.height
        ) { [weak self] choice in
            self?.finish(choice)
        }
        window.contentView = NSHostingView(rootView: root)
        position(window)
        window.alphaValue = 0
        window.makeKeyAndOrderFront(nil)
        window.orderFrontRegardless()
        NSAnimationContext.runAnimationGroup { context in
            context.duration = 0.18
            context.timingFunction = CAMediaTimingFunction(name: .easeOut)
            window.animator().alphaValue = 1
        }

        panel = window
        startCountdown()
    }

    /// Hides the HUD once the verdict is final (signature produced, or denied).
    /// Approvals flash the accent bar emerald for a beat first.
    func dismiss(approved: Bool) {
        let work = { [weak self] in
            guard let self else { return }
            self.state.isAuthenticating = false
            self.state.verdictApproved = approved
            if approved {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.22) { [weak self] in
                    self?.hidePanel(duration: 0.30)
                }
            } else {
                self.hidePanel(duration: 0.12)
            }
        }
        if Thread.isMainThread {
            work()
        } else {
            DispatchQueue.main.async(execute: work)
        }
    }

    /// Tears the HUD down without firing the decision callback (shutdown).
    func cancel() {
        decided = true
        onDecision = nil
        timer?.invalidate()
        timer = nil
        hidePanel()
    }

    // MARK: Internals

    private func startCountdown() {
        timer?.invalidate()
        let timer = Timer(timeInterval: 1.0, repeats: true) { [weak self] _ in
            guard let self else { return }
            if self.state.remainingSeconds <= 1 {
                self.state.remainingSeconds = 0
                self.finish(.timeout)
                return
            }
            self.state.remainingSeconds -= 1
        }
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    private func finish(_ choice: ApprovalChoice) {
        guard !decided else { return }
        decided = true
        timer?.invalidate()
        timer = nil
        let callback = onDecision
        onDecision = nil
        if case .approve = choice {
            // Keep the panel up: the coordinator is about to raise Touch ID and
            // the primary button shows its spinner until the verdict is in.
            state.isAuthenticating = true
        } else {
            hidePanel()
        }
        callback?(choice)
    }

    private func hidePanel(duration: Double = 0.16) {
        guard let window = panel else { return }
        panel = nil
        NSAnimationContext.runAnimationGroup({ context in
            context.duration = duration
            context.timingFunction = CAMediaTimingFunction(name: .easeIn)
            window.animator().alphaValue = 0
        }, completionHandler: {
            window.orderOut(nil)
            window.contentView = nil
        })
    }

    private func position(_ window: NSWindow) {
        let screen = NSScreen.main ?? NSScreen.screens.first
        guard let frame = screen?.visibleFrame else {
            window.center()
            return
        }
        let size = window.frame.size
        let origin = NSPoint(
            x: frame.midX - size.width / 2,
            y: frame.maxY - size.height - HUDMetrics.topInset
        )
        window.setFrameOrigin(origin)
    }
}

// MARK: - View

struct BlastRadiusHUDView: View {

    @ObservedObject var state: HUDState
    let request: ApprovalRequest
    let presentation: RiskPresentation
    let height: CGFloat
    let onDecision: (ApprovalChoice) -> Void

    private var hasSnapshots: Bool { !request.snapshotTargets.isEmpty }

    /// `@State` is a macro in this SDK and the Command Line Tools toolchain ships
    /// no SwiftUI macro plugin, so mutable view state lives in `HUDState`.
    private var snapshotBinding: Binding<Bool> {
        Binding(
            get: { state.snapshotEnabled },
            set: { state.snapshotEnabled = $0 }
        )
    }

    private var accentColor: Color {
        if state.verdictApproved == true { return HUDPalette.emerald }
        return severityColor(presentation.severity)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            accentBar
            VStack(alignment: .leading, spacing: 14) {
                header
                headline
                commandCard
                if hasSnapshots {
                    snapshotSection
                }
                footer
            }
            .padding(HUDMetrics.padding)
        }
        .frame(width: HUDMetrics.width, height: height, alignment: .top)
        .background(
            ZStack {
                RoundedRectangle(cornerRadius: HUDMetrics.cornerRadius, style: .continuous)
                    .fill(.ultraThinMaterial)
                RoundedRectangle(cornerRadius: HUDMetrics.cornerRadius, style: .continuous)
                    .fill(Color.black.opacity(0.28))
            }
        )
        .overlay(
            RoundedRectangle(cornerRadius: HUDMetrics.cornerRadius, style: .continuous)
                .stroke(Color.white.opacity(0.22), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: HUDMetrics.cornerRadius, style: .continuous))
        .accessibilityElement(children: .contain)
        .accessibilityLabel(presentation.summaryLine)
    }

    // MARK: Pieces

    private var accentBar: some View {
        Capsule(style: .continuous)
            .fill(
                LinearGradient(
                    colors: [accentColor, accentColor.opacity(0.05)],
                    startPoint: .leading,
                    endPoint: .trailing
                )
            )
            .frame(width: 148, height: 3)
            .shadow(color: accentColor.opacity(0.75), radius: 6)
            .frame(maxWidth: .infinity)
            .padding(.top, 10)
    }

    private var header: some View {
        HStack(spacing: 8) {
            Text(request.agentDisplayName)
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(HUDPalette.body)
                .padding(.horizontal, 9)
                .padding(.vertical, 3)
                .background(Capsule().fill(Color.white.opacity(0.12)))

            Text(presentation.badgeTitle)
                .font(.system(size: 10, weight: .heavy))
                .tracking(0.6)
                .foregroundStyle(accentColor)
                .padding(.horizontal, 9)
                .padding(.vertical, 3)
                .background(Capsule().fill(accentColor.opacity(0.16)))
                .overlay(Capsule().stroke(accentColor.opacity(0.45), lineWidth: 1))
                .help(presentation.summaryLine)

            Spacer(minLength: 8)

            HStack(spacing: 4) {
                Image(systemName: "timer")
                    .font(.system(size: 10, weight: .semibold))
                Text(MenuBarShieldState.countdown(state.remainingSeconds))
                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                    .monospacedDigit()
            }
            .foregroundStyle(state.remainingSeconds <= 15 ? HUDPalette.crimson : HUDPalette.subtle)
        }
    }

    private var headline: some View {
        VStack(alignment: .leading, spacing: 7) {
            Text("\(request.agentDisplayName) wants to \(request.dangerVerb)")
                .font(.system(size: 17, weight: .semibold))
                .foregroundStyle(HUDPalette.body)
                .fixedSize(horizontal: false, vertical: true)

            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(request.detail)
                    .font(.system(size: 11.5))
                    .foregroundStyle(HUDPalette.subtle)
                    .fixedSize(horizontal: false, vertical: true)

                Text(shortPath(request.cwd))
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(HUDPalette.subtle)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(Color.white.opacity(0.08)))
            }
        }
    }

    private var commandCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("COMMAND")
                .font(.system(size: 9, weight: .bold))
                .tracking(1.1)
                .foregroundStyle(HUDPalette.subtle)

            ScrollView(.vertical) {
                Text(highlightedCommand)
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(HUDPalette.body)
                    .lineSpacing(2)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxHeight: 118, alignment: .topLeading)
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color.black.opacity(0.38))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(Color.white.opacity(0.09), lineWidth: 1)
        )
    }

    private var snapshotSection: some View {
        VStack(alignment: .leading, spacing: 5) {
            Toggle(isOn: snapshotBinding) {
                Text("APFS CoW snapshot before approving (\(request.snapshotTargets.count) path\(request.snapshotTargets.count == 1 ? "" : "s"))")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(HUDPalette.body)
            }
            .toggleStyle(.switch)
            .controlSize(.small)

            Text("~5 ms copy-on-write backup · 1-click Restore in ledger")
                .font(.system(size: 10.5))
                .foregroundStyle(HUDPalette.subtle)

            Text(targetPreview)
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(HUDPalette.subtle)
                .lineLimit(2)
                .truncationMode(.middle)
        }
        .padding(11)
        .background(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .fill(Color.white.opacity(0.06))
        )
        .opacity(state.isAuthenticating ? 0.55 : 1)
    }

    private var footer: some View {
        HStack(spacing: 10) {
            Button("Deny") {
                onDecision(.deny)
            }
            .buttonStyle(.bordered)
            .keyboardShortcut(.escape, modifiers: [])
            .disabled(state.isAuthenticating)

            Spacer(minLength: 12)

            Button {
                onDecision(.approve(snapshot: hasSnapshots ? state.snapshotEnabled : false))
            } label: {
                HStack(spacing: 6) {
                    if state.isAuthenticating {
                        ProgressView()
                            .controlSize(.small)
                            .scaleEffect(0.7)
                    } else {
                        Image(systemName: "touchid")
                    }
                    Text(approveTitle)
                        .font(.system(size: 12.5, weight: .semibold))
                }
                .frame(minWidth: 168)
            }
            .buttonStyle(.borderedProminent)
            .tint(HUDPalette.crimson)
            .keyboardShortcut(.defaultAction)
            .disabled(state.isAuthenticating)
        }
    }

    // MARK: Derived strings

    private var approveTitle: String {
        hasSnapshots && state.snapshotEnabled ? "Snapshot & Approve" : "Approve with Touch ID"
    }

    private var targetPreview: String {
        let visible = request.snapshotTargets.prefix(3).map(shortPath)
        let remaining = request.snapshotTargets.count - visible.count
        guard remaining > 0 else { return visible.joined(separator: "  ·  ") }
        return visible.joined(separator: "  ·  ") + "  ·  +\(remaining) more"
    }

    private var highlightedCommand: AttributedString {
        guard let range = presentation.highlightRange else {
            return AttributedString(request.command)
        }
        var hit = AttributedString(String(request.command[range]))
        hit.foregroundColor = HUDPalette.crimson
        hit.backgroundColor = HUDPalette.crimson.opacity(0.22)

        var attributed = AttributedString(String(request.command[request.command.startIndex..<range.lowerBound]))
        attributed.append(hit)
        attributed.append(AttributedString(String(request.command[range.upperBound...])))
        return attributed
    }

    private func shortPath(_ path: String) -> String {
        let home = NSHomeDirectory()
        guard !home.isEmpty, path.hasPrefix(home + "/") else { return path }
        return "~" + path.dropFirst(home.count)
    }
}
