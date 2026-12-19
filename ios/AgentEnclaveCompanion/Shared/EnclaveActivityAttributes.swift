#if canImport(ActivityKit)
import ActivityKit
import Foundation

/// The Live Activity payload shared between the main iOS companion app and its
/// WidgetKit extension.
///
/// The payload is deliberately a *mirror* of the signed challenge, not an
/// authority: the verdict can only be produced by the app after fresh Face ID.
struct EnclaveActivityAttributes: ActivityAttributes {

    public struct ContentState: Codable, Hashable {
        var agent: String
        var effectClass: String
        var dangerVerb: String
        var command: String
        var macName: String
        var expiresAt: Date
    }

    var challengeId: String
    var peerDeviceId: String
}
#endif
