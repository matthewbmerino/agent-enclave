import SwiftUI

/// The Face ID approval card: what the phone shows when a paired Mac asks for
/// permission to run a destructive command.
///
/// Everything here is derived from the signed `ApprovalChallenge` — the command
/// string is rendered verbatim in crimson so it cannot be dressed up, and the
/// blast-radius block names exactly what the effect class implies. `Severity`
/// itself lives in `Shared/` because the Live Activity uses the same vocabulary.
struct BlastRadiusCardView: View {

    let approval: PeerResponder.Pending
    var onDecision: (VerdictDecision) -> Void

    private var challenge: ApprovalChallenge { approval.challenge }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            header
            blastRadius
            command
            footer
        }
        .padding(20)
        .background(
            RoundedRectangle(cornerRadius: 24, style: .continuous)
                .fill(Color(.secondarySystemBackground))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 24, style: .continuous)
                .strokeBorder(severity.tint.opacity(0.55), lineWidth: 1)
        )
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Approval request from \(approval.peer.displayName)")
    }

    var severity: Severity { Severity.from(effectClass: challenge.effectClass) }

    // MARK: Header

    private var header: some View {
        HStack(alignment: .top, spacing: 12) {
            avatar

            VStack(alignment: .leading, spacing: 3) {
                Text(challenge.agent.isEmpty ? approval.peer.displayName : challenge.agent)
                    .font(.headline)
                Text(challenge.dangerVerb)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer(minLength: 8)

            SeverityPill(severity: severity)
        }
    }

    private var avatar: some View {
        ZStack {
            Circle()
                .fill(severity.tint.opacity(0.18))
                .frame(width: 40, height: 40)
            Image(systemName: severity.symbol)
                .font(.system(size: 18, weight: .semibold))
                .foregroundStyle(severity.tint)
        }
        .accessibilityHidden(true)
    }

    // MARK: Blast radius

    private var blastRadius: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(severity.blastRadius, id: \.self) { line in
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.caption2)
                        .foregroundStyle(severity.tint)
                    Text(line)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    // MARK: Command

    private var command: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            Text(challenge.command)
                .font(.system(.footnote, design: .monospaced))
                .foregroundStyle(Color(red: 0.85, green: 0.12, blue: 0.20))
                .padding(.horizontal, 12)
                .padding(.vertical, 10)
                .background(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(Color(red: 0.85, green: 0.12, blue: 0.20).opacity(0.10))
                )
                .textSelection(.enabled)
        }
        .accessibilityLabel("Command: \(challenge.command)")
    }

    // MARK: Footer

    private var footer: some View {
        VStack(spacing: 10) {
            HStack(spacing: 6) {
                Image(systemName: "lock.shield")
                    .font(.caption2)
                Text("from \(approval.peer.displayName)")
                Spacer()
                CountdownText(expiresAt: challenge.expiresAt, tint: severity.tint)
            }
            .font(.caption)
            .foregroundStyle(.secondary)

            HStack(spacing: 12) {
                Button(role: .destructive) {
                    onDecision(.deny)
                } label: {
                    Text("Deny")
                        .font(.headline)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 12)
                }
                .buttonStyle(.bordered)

                Button {
                    onDecision(.allow)
                } label: {
                    Label("Approve with Face ID", systemImage: "faceid")
                        .font(.headline)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 12)
                }
                .buttonStyle(.borderedProminent)
                .tint(severity.tint)
            }
        }
    }
}

/// Severity pill shown next to the agent name.
struct SeverityPill: View {

    let severity: Severity

    var body: some View {
        Text(severity.label)
            .font(.caption2.weight(.bold))
            .textCase(.uppercase)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(Capsule().fill(severity.tint.opacity(0.16)))
            .foregroundStyle(severity.tint)
    }
}

// MARK: - Countdown

/// Ticks down to `expiresAt`; the challenge is dead on the Mac after that, so
/// the card shows the same deadline rather than inventing its own.
struct CountdownText: View {

    let expiresAt: Double
    let tint: Color

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let remaining = max(0, Int(expiresAt - context.date.timeIntervalSince1970))
            HStack(spacing: 4) {
                Image(systemName: remaining <= 10 ? "timer" : "hourglass")
                Text(remaining > 0 ? "\(remaining)s left" : "expired")
                    .monospacedDigit()
            }
            .foregroundStyle(remaining <= 10 ? tint : .secondary)
        }
    }
}

#if DEBUG
struct BlastRadiusCardView_Previews: PreviewProvider {

    static var previews: some View {
        let challenge = ApprovalChallenge(
            challengeId: "preview",
            nonce: "preview-nonce",
            agent: "Claude Code",
            effectClass: "DELETE_RECURSIVE",
            dangerVerb: "delete files outside this project",
            command: "rm -rf /Users/matthew/Documents/important",
            cmdSha256: "0",
            cwd: "/Users/matthew/work/meridian",
            expiresAt: Date().timeIntervalSince1970 + 120,
            hasSnapshot: true
        )
        let peer = PairedDevice(
            deviceId: "mac-b",
            displayName: "MacBook Pro",
            publicKeyBase64: "",
            pairedAt: 0
        )
        return BlastRadiusCardView(
            approval: PeerResponder.Pending(challenge: challenge, peer: peer) { _ in }
        ) { _ in }
        .padding()
        .previewLayout(.sizeThatFits)
    }
}
#endif
