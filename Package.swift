// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "agent-enclave",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "agent-enclave", targets: ["AgentEnclave"]),
        .executable(name: "AgentEnclaveApp", targets: ["AgentEnclaveApp"]),
        .library(name: "AgentEnclaveCore", targets: ["AgentEnclaveCore"]),
    ],
    targets: [
        .target(
            name: "AgentEnclaveCore",
            linkerSettings: [
                .linkedFramework("LocalAuthentication"),
                .linkedFramework("CryptoKit"),
                .linkedFramework("Security"),
                .linkedFramework("CoreGraphics"),
                .linkedFramework("Network"),
            ]
        ),
        .executableTarget(name: "AgentEnclave", dependencies: ["AgentEnclaveCore"], path: "Sources/agent-enclave"),
        .executableTarget(name: "AgentEnclaveApp", dependencies: ["AgentEnclaveCore"], path: "Sources/AgentEnclaveApp"),
        .testTarget(name: "AgentEnclaveCoreTests", dependencies: ["AgentEnclaveCore"]),
    ]
)
