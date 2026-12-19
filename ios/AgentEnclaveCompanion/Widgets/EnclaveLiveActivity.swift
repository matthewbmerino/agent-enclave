import ActivityKit
import SwiftUI
import WidgetKit

// MARK: - Widget bundle

@main
struct EnclaveWidgetsBundle: WidgetBundle {
    var body: some Widget {
        EnclaveLiveActivityWidget()
    }
}

// MARK: - Live Activity

struct EnclaveLiveActivityWidget: Widget {

    var body: some WidgetConfiguration {
        ActivityConfiguration(for: EnclaveActivityAttributes.self) { context in
            LockScreenApprovalView(context: context)
                .activityBackgroundTint(Color.black.opacity(0.55))
                .activitySystemActionForegroundColor(.white)
        } dynamicIsland: { context in
            DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    Label {
                        Text(context.state.agent)
                            .font(.caption.weight(.semibold))
                    } icon: {
                        Image(systemName: "exclamationmark.shield.fill")
                            .foregroundStyle(severity(context).tint)
                    }
                    .lineLimit(1)
                }

                DynamicIslandExpandedRegion(.trailing) {
                    Text(severity(context).label.uppercased())
                        .font(.caption2.weight(.bold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(
                            Capsule().fill(severity(context).tint.opacity(0.22))
                        )
                        .foregroundStyle(severity(context).tint)
                }

                DynamicIslandExpandedRegion(.center) {
                    Text(context.state.dangerVerb)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }

                DynamicIslandExpandedRegion(.bottom) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(context.state.command)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(Color(red: 1.0, green: 0.35, blue: 0.40))
                            .lineLimit(2)
                        HStack {
                            Text("from \(context.state.macName)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Spacer()
                            CountdownLabel(expiresAt: context.state.expiresAt, tint: severity(context).tint)
                        }
                    }
                }
            } compactLeading: {
                Image(systemName: "exclamationmark.shield.fill")
                    .foregroundStyle(severity(context).tint)
            } compactTrailing: {
                CountdownLabel(expiresAt: context.state.expiresAt, tint: severity(context).tint)
                    .labelsHidden()
            } minimal: {
                Image(systemName: "shield.lefthalf.filled")
                    .foregroundStyle(severity(context).tint)
            }
            .keylineTint(severity(context).tint)
        }
    }

    private func severity(_ context: ActivityViewContext<EnclaveActivityAttributes>) -> Severity {
        Severity.from(effectClass: context.state.effectClass)
    }
}

// MARK: - Lock Screen

struct LockScreenApprovalView: View {

    let context: ActivityViewContext<EnclaveActivityAttributes>

    private var severity: Severity { Severity.from(effectClass: context.state.effectClass) }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: severity.symbol)
                    .foregroundStyle(severity.tint)
                Text(context.state.agent)
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Text(severity.label.uppercased())
                    .font(.caption2.weight(.bold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Capsule().fill(severity.tint.opacity(0.22)))
                    .foregroundStyle(severity.tint)
            }

            Text(context.state.dangerVerb)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .lineLimit(2)

            Text(context.state.command)
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(Color(red: 1.0, green: 0.35, blue: 0.40))
                .lineLimit(3)

            HStack {
                Text("from \(context.state.macName)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                CountdownLabel(expiresAt: context.state.expiresAt, tint: severity.tint)
            }

            Link(destination: Self.approveURL(challengeId: context.attributes.challengeId)) {
                Label("Open to approve with Face ID", systemImage: "faceid")
                    .font(.caption.weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
            }
            .buttonStyle(.borderedProminent)
            .tint(severity.tint)
        }
        .padding(12)
    }

    private static func approveURL(challengeId: String) -> URL {
        var components = URLComponents()
        components.scheme = "enclave"
        components.host = "approve"
        components.queryItems = [URLQueryItem(name: "challenge", value: challengeId)]
        return components.url ?? URL(string: "enclave://approve")!
    }
}

// MARK: - Countdown

struct CountdownLabel: View {

    let expiresAt: Date
    let tint: Color

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { timeline in
            let remaining = max(0, Int(expiresAt.timeIntervalSince(timeline.date)))
            Text(remaining > 0 ? "\(remaining)s" : "expired")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(remaining <= 10 ? tint : .secondary)
        }
    }
}
