import SwiftUI

/// Pairing: import an `enclave://pair?payload=…` URI from a Mac, inspect exactly
/// what is being trusted, and confirm.
///
/// The URI carries the Mac's device id, display name and compressed P-256
/// authority public key. Pairing stores that key; every later connection must
/// present a `PeerHello` signed by it or it is dropped before any challenge is
/// read.
struct PairingView: View {

    @EnvironmentObject private var model: CompanionModel
    @Environment(\.dismiss) private var dismiss

    @State private var uriText = ""
    @State private var message: String?
    @State private var isPairing = false

    private var parsed: PairingQRPayload? {
        PairingQRPayload.fromURI(uriText)
    }

    var body: some View {
        Form {
            Section("Pairing URI") {
                TextEditor(text: $uriText)
                    .font(.system(.footnote, design: .monospaced))
                    .frame(minHeight: 96)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .overlay(alignment: .topLeading) {
                        if uriText.isEmpty {
                            Text("Paste the URI printed by `agent-enclave peer id`")
                                .font(.footnote)
                                .foregroundStyle(.tertiary)
                                .padding(.top, 8)
                                .allowsHitTesting(false)
                        }
                    }

                PasteButton(payloadType: String.self) { strings in
                    if let first = strings.first {
                        uriText = first.trimmingCharacters(in: .whitespacesAndNewlines)
                    }
                }
            }

            Section("What you are trusting") {
                if let parsed {
                    LabeledContent("Mac", value: parsed.displayName)
                    LabeledContent("Device id", value: parsed.deviceId)
                    LabeledContent("Service", value: parsed.serviceName)
                    LabeledContent("Key", value: fingerprint(parsed.publicKeyBase64))
                        .font(.system(.footnote, design: .monospaced))
                    LabeledContent("Issued", value: issued(parsed.createdAt))
                } else {
                    Text(uriText.isEmpty
                         ? "Nothing imported yet."
                         : "That is not a valid enclave pairing URI.")
                        .foregroundStyle(uriText.isEmpty ? .secondary : .red)
                }
            }

            Section {
                Button {
                    guard let parsed else { return }
                    isPairing = true
                    Task {
                        let result = await model.pair(uri: parsed.toURI())
                        message = result
                        isPairing = false
                    }
                } label: {
                    Label("Pair this Mac with Face ID", systemImage: "faceid")
                        .frame(maxWidth: .infinity)
                }
                .disabled(parsed == nil || isPairing)
            } footer: {
                Text("Pairing trusts this Mac to ask for approvals. It cannot read your files, run commands on the phone, or sign anything without Face ID.")
                    .font(.footnote)
            }

            if let message {
                Section { Text(message).font(.footnote) }
            }

            Section("Paired Macs") {
                if model.macs.isEmpty {
                    Text("None yet.").foregroundStyle(.secondary)
                } else {
                    ForEach(model.macs, id: \.deviceId) { mac in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(mac.displayName).font(.headline)
                            Text(mac.deviceId)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(fingerprint(mac.publicKeyBase64))
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.tertiary)
                        }
                    }
                }
            }

            Section("Scanning a QR code") {
                Text("Point the Mac's `enclave://pair` QR at the camera using the system Camera app; iOS offers it as a link, and the payload lands here. A in-app scanner (VisionKit `DataScannerViewController`) is a later addition — the URI path is the source of truth.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
        .navigationTitle("Pair a Mac")
        .onAppear {
            if let incoming = model.incomingPairURI, !incoming.isEmpty {
                uriText = incoming
                model.incomingPairURI = nil
            }
        }
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Done") { dismiss() }
            }
        }
    }

    private func fingerprint(_ base64: String) -> String {
        let bytes = Data(base64Encoded: base64) ?? Data(base64.utf8)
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

    private func issued(_ createdAt: Double) -> String {
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        return formatter.string(from: Date(timeIntervalSince1970: createdAt))
    }
}

#if DEBUG
struct PairingView_Previews: PreviewProvider {
    static var previews: some View {
        NavigationStack {
            PairingView().environmentObject(CompanionModel())
        }
    }
}
#endif
