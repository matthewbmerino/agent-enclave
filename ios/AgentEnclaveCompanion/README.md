# AgentEnclave Companion (iOS)

The iOS half of `agent-enclave`'s peer transport. A paired iPhone becomes the
second factor for destructive commands on a Mac: the Mac sends a signed
`ApprovalChallenge` over an encrypted, mutually authenticated connection, the
phone shows a Face ID approval card (and a Live Activity), and the verdict is
signed by a Secure Enclave key whose public half the Mac pinned at pairing time.

This directory is a **scaffold**: it is intentionally outside `Sources/` so the
macOS CLI and app builds are untouched. Nothing here is needed to build or test
the Mac product.

## What it shares with the Mac

`project.yml` compiles `../../Sources/AgentEnclaveCore/Protocol/PeerProtocol.swift`
**verbatim** into both the app and the widget extension. That file imports only
`Foundation` and `CryptoKit`, so both platforms run byte-identical code for:

- `PairingQRPayload` (`enclave://pair?payload=…`) URI encoding,
- `ApprovalChallenge` / `ApprovalVerdict` signing payloads,
- `PeerHello` handshake signing and verification,
- `PeerSessionCipher` (AES-256-GCM, directional counters),
- `ConsumedChallengeTracker` and `RemoteEligibility`.

Do not add `Network`, `Darwin`, `LocalAuthentication` or `CoreGraphics` imports
to that file — the iOS target is exactly why.

## Requirements

| Item | Notes |
| --- | --- |
| macOS with Xcode 16+ | XcodeGen is a Homebrew formula, not part of Xcode. |
| `xcodegen` | `brew install xcodegen` |
| Apple Developer Program | $99/yr. Required for Face ID entitlement, Local Network, ActivityKit push tokens and TestFlight/App Store distribution. A free personal team can run on-device for 7 days but cannot use Push Notifications or a stable bundle id. |
| Physical iPhone (iOS 17+) | Face ID and Secure Enclave do not exist in the Simulator. Local Network and ActivityKit do work in the Simulator for layout. |

## Generate and open

```sh
cd ios/AgentEnclaveCompanion
xcodegen generate
open AgentEnclaveCompanion.xcodeproj
```

Then set your team under **Signing & Capabilities** for both
`AgentEnclaveCompanion` and `AgentEnclaveWidgets`.

## Capabilities to enable

1. **Face ID** — `NSFaceIDUsageDescription` (already in `project.yml`).
   The identity key is created with `.biometryCurrentSet`, so enrolling a new
   face invalidates it: a coerced face cannot sign with the old key.
2. **Local Network** — `NSLocalNetworkUsageDescription` plus
   `NSBonjourServices = ["_enclave._tcp", "_enclave._tcp."]`.
   Browsing/advertising `_enclave._tcp` fails silently without it.
3. **ActivityKit (Live Activities)** — `NSSupportsLiveActivities = YES` on the
   app target. The widget extension declares its `EnclaveWidgetsBundle` with the
   `Widgets/EnclaveLiveActivity.swift` file already included.
4. **Push Notifications (optional)** — only needed for *distant* approvals when
   the app is suspended. The local-network path (app in foreground) and the
   Live Activity path work without APNs.
5. **iCloud/CloudKit (optional)** — for syncing the paired-Mac list across
   devices. Everything works with a local store; CloudKit is a convenience.

## Distribution

- **Developer ID is not applicable to iOS.** App Store / TestFlight signing uses
  an Apple Distribution certificate; notarization is a macOS-only step (the Mac
  side already ad-hoc signs `dist/AgentEnclave.app`).
- TestFlight is the sane way to keep an internal build on your own phone without
  a 7-day re-sign cycle.

## How the handshake maps onto the Mac side

1. Mac: `agent-enclave peer id` prints `enclave://pair?payload=…` (device id,
   display name, compressed P-256 authority public key, `_enclave._tcp`).
2. Phone: `PairingView` parses that URI and stores the Mac as a trusted approver.
   Pairing the phone onto the Mac is the mirror step (`agent-enclave peer pair`).
3. Mac: `agent-enclave peer request --host <mac>:<port> --device <id> -- <cmd>`
   opens a TCP connection and sends a signed `PeerHello`.
4. Phone: verifies the hello against the pinned Mac key, replies with its own
   signed hello echoing the initiator nonce, derives the session cipher, decrypts
   the challenge, shows the blast-radius card, and signs a verdict with the
   Secure Enclave key after Face ID.

## Security invariants

- No plaintext challenge or verdict ever crosses the wire: both ride inside
  `PeerSessionCipher` frames with strict, monotonic counters.
- `RemoteEligibility` refuses `DISK_DESTRUCT`, `SELF_TARGET`, `PRIV_ESC`,
  `RCE_PIPE` outright and allows `DELETE_RECURSIVE` only with a snapshot.
- `ConsumedChallengeTracker` makes every challenge single-use, so a recorded
  verdict cannot be replayed.
- The app never stores the Mac's private keys; it only holds *its own* identity
  key, inside the Secure Enclave, behind Face ID.
