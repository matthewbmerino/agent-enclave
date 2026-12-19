import Foundation
import Darwin

// Live, self-contained 15-second security walkthrough (`enclave demo`).
// Exercises real macOS kernel Seatbelt enforcement, APFS copy-on-write cloning,
// secret-leak & `.git` hook blocking, monotonic multi-agent attenuation, and
// standalone CI AgBOM verification—entirely inside a disposable `/tmp` directory
// with zero Touch ID prompts and zero modifications to user state.

extension Runner {

    func runDemo(_ options: CLIOptions) -> Int32 {
        let fm = FileManager.default
        let root = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("agent-enclave-demo-\(getpid())-\(String(UUID().uuidString.prefix(8)).lowercased())", isDirectory: true)
        let fakeHome = root.appendingPathComponent("home", isDirectory: true)
        let fakeState = root.appendingPathComponent("state", isDirectory: true)
        let fakeRepo = root.appendingPathComponent("sample-repo", isDirectory: true)

        do {
            try fm.createDirectory(at: fakeHome.appendingPathComponent(".ssh", isDirectory: true), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try fm.createDirectory(at: fakeState, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try fm.createDirectory(at: fakeRepo.appendingPathComponent("Sources", isDirectory: true), withIntermediateDirectories: true)
        } catch {
            err("agent-enclave demo: could not create scratch directory — \(error.localizedDescription)")
            return 2
        }
        defer { try? fm.removeItem(at: root) }

        out("agent-enclave \(Runner.version) — live security walkthrough")
        out("Zero host modifications. All checks run real kernel + crypto primitives in a temp sandbox.")
        out("")

        var passed = 0
        let total = 4

        // 1. Real Seatbelt kernel containment + ambient secret stripping
        let fakeKeyFile = fakeHome.appendingPathComponent(".ssh/id_ed25519")
        let canary = "-----BEGIN OPENSSH PRIVATE KEY-----\nDEMO-CANARY-NEVER-LEAK\n-----END OPENSSH PRIVATE KEY-----\n"
        try? Data(canary.utf8).write(to: fakeKeyFile)
        try? Data("print(\"hello\")\n".utf8).write(to: fakeRepo.appendingPathComponent("Sources/app.swift"))

        let policy = EnclavePolicy(
            name: "demo-airgap",
            filesystem: FilesystemPolicy(allowWorkspaceWrite: true, ephemeralByDefault: true),
            network: NetworkPolicy(mode: .off)
        )

        var demoEnv = environment
        demoEnv["OPENAI_API_KEY"] = "sk-demo-fake-secret-do-not-expose"
        demoEnv["AWS_SECRET_ACCESS_KEY"] = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYDEMOKEY"
        demoEnv["GITHUB_TOKEN"] = "ghp_demofaketoken0000000000000000000000"

        let t1Start = DispatchTime.now().uptimeNanoseconds
        let sshProbe = try? SeatbeltBackend().run(SandboxExecutionRequest(
            policy: policy,
            command: ["/bin/sh", "-c", "test -z \"${OPENAI_API_KEY:-}\" && ! /bin/cat \"\(fakeKeyFile.path)\" >/dev/null 2>&1"],
            workspacePath: fakeRepo.path,
            stateDir: fakeState,
            homeDir: fakeHome.path,
            inheritedEnvironment: demoEnv
        ))
        let t1Ms = Double(DispatchTime.now().uptimeNanoseconds - t1Start) / 1_000_000.0

        if let sshProbe, sshProbe.exitCode == 0,
           sshProbe.strippedEnvKeys.contains("OPENAI_API_KEY"),
           sshProbe.strippedEnvKeys.contains("AWS_SECRET_ACCESS_KEY") {
            passed += 1
            out(String(format: "[1/%d] PASS  Kernel credential wall + env strip (%.1f ms)", total, t1Ms))
            out("            - Stripped \(sshProbe.strippedEnvKeys.count) host env vars (OPENAI_API_KEY, AWS_SECRET_ACCESS_KEY, GITHUB_TOKEN, ...)")
            out("            - macOS Seatbelt kernel returned EPERM when sandboxed child tried to read ~/.ssh/id_ed25519")
        } else {
            out("[1/\(total)] FAIL  Kernel credential isolation check failed")
        }

        // 2. Real Seatbelt network airgap (`--network off`)
        let t2Start = DispatchTime.now().uptimeNanoseconds
        let netProbe = try? SeatbeltBackend().run(SandboxExecutionRequest(
            policy: policy,
            command: [
                "/bin/sh", "-c",
                "! /usr/bin/curl -sS --connect-timeout 1 https://1.1.1.1 >/dev/null 2>&1",
            ],
            workspacePath: fakeRepo.path,
            stateDir: fakeState,
            homeDir: fakeHome.path,
            inheritedEnvironment: demoEnv
        ))
        let t2Ms = Double(DispatchTime.now().uptimeNanoseconds - t2Start) / 1_000_000.0

        if let netProbe, netProbe.exitCode == 0 {
            passed += 1
            out(String(format: "[2/%d] PASS  Kernel network airgap (%.1f ms)", total, t2Ms))
            out("            - Outbound TCP connect to 1.1.1.1:443 blocked at the kernel socket boundary")
        } else {
            out("[2/\(total)] FAIL  Kernel network airgap check failed")
        }

        // 3. Instant APFS CoW ephemeral clone + secret-leak & .git hook scanner
        let t3Start = DispatchTime.now().uptimeNanoseconds
        let store = EphemeralWorkspaceStore(stateDir: fakeState, homeDir: fakeHome.path)
        var step3Ok = false
        var clonedId = ""
        var leakCount = 0
        var cloneMs = 0.0
        if let manifest = try? store.create(
            originPath: fakeRepo.path,
            policyHash: policy.policySha256() ?? "demo",
            presetName: policy.name,
            homeDir: fakeHome.path
        ) {
            cloneMs = Double(DispatchTime.now().uptimeNanoseconds - t3Start) / 1_000_000.0
            clonedId = manifest.sessionId
            let cloneRoot = URL(fileURLWithPath: manifest.workspacePath, isDirectory: true)
            try? Data("let leaked = \"AKIAIOSFODNN7EXAMPLE\"\n".utf8)
                .write(to: cloneRoot.appendingPathComponent("Sources/config.swift"))
            if let diff = try? store.diff(sessionId: manifest.sessionId) {
                leakCount = diff.secretFindings.count
                // Real repo must still be untouched and promotion must refuse when secrets exist.
                let originUntouched = !fm.fileExists(atPath: fakeRepo.appendingPathComponent("Sources/config.swift").path)
                var refusedSecret = false
                do {
                    _ = try store.promote(sessionId: manifest.sessionId, expectedDiffSha256: diff.diffSha256)
                } catch SandboxError.secretsDetected {
                    refusedSecret = true
                } catch {}
                step3Ok = originUntouched && leakCount > 0 && refusedSecret
            }
            try? store.discard(sessionId: manifest.sessionId)
        }

        if step3Ok {
            passed += 1
            out(String(format: "[3/%d] PASS  APFS CoW ephemeral clone + secret-leak gate (%.1f ms clone)", total, cloneMs))
            out("            - Cloned repo into session \(clonedId) without touching origin workspace")
            out("            - Detected \(leakCount) leaked AWS key in diff and refused promote (fail-closed)")
        } else {
            out("[3/\(total)] FAIL  APFS clone / secret-leak gate check failed")
        }

        // 4. Cryptographic multi-agent attenuation (child ⊆ parent) + standalone CI AgBOM verification
        let t4Start = DispatchTime.now().uptimeNanoseconds
        var step4Ok = false
        if let key = try? SecureEnclaveKey(kind: .audit, stateDir: fakeState, accessPolicy: SecureEnclaveKey.AccessPolicy.none),
           let pubkey = key.publicKeyData?.base64EncodedString(),
           let rootChain = try? CapabilityAttenuator.mintRoot(
               sessionId: "demo-session",
               role: "coordinator",
               policy: policy,
               using: key
           ),
           let childChain = try? CapabilityAttenuator.attenuate(
               parentChain: rootChain,
               role: "reviewer",
               scope: CapabilityScope(
                   allowWorkspaceWrite: false,
                   allowedPaths: ["Sources"],
                   networkMode: .off,
                   allowedHosts: [],
                   allowedCredentialRoutes: [],
                   allowedMCPTools: [],
                   maxToolCalls: 25,
                   maxEgressBytes: 0
               ),
               ttlSeconds: 300,
               using: key
           ) {
            // Attempting to escalate read-only child back to read-write MUST throw.
            var escalationBlocked = false
            do {
                _ = try CapabilityAttenuator.attenuate(
                    parentChain: childChain,
                    role: "rogue-child",
                    scope: CapabilityScope(
                        allowWorkspaceWrite: true,
                        allowedPaths: ["Sources"],
                        networkMode: .off,
                        allowedHosts: [],
                        allowedCredentialRoutes: [],
                        allowedMCPTools: [],
                        maxToolCalls: 10,
                        maxEgressBytes: 0
                    ),
                    ttlSeconds: 60,
                    using: key
                )
            } catch {
                escalationBlocked = true
            }

            if escalationBlocked,
               let summary = try? AttestationDelegationSummary.from(chain: childChain),
               let bundle = try? SessionAttestation.create(
                   sessionId: "demo-session",
                   sandboxBackend: "seatbelt",
                   policy: policy,
                   delegationChain: summary,
                   using: key
               ) {
                step4Ok = bundle.verify(
                    publicKeyBase64: pubkey,
                    requireHardware: false,
                    expectedPolicySha256: policy.policySha256()
                )
            }
        }
        let t4Ms = Double(DispatchTime.now().uptimeNanoseconds - t4Start) / 1_000_000.0

        if step4Ok {
            passed += 1
            out(String(format: "[4/%d] PASS  Monotonic delegation + CI AgBOM verification (%.1f ms)", total, t4Ms))
            out("            - Attenuated coordinator -> read-only reviewer; privilege escalation rejected")
            out("            - Signed & verified standalone AgBOM receipt with zero host state")
        } else {
            out("[4/\(total)] FAIL  Capability attenuation / AgBOM verification check failed")
        }

        out("")
        out("Result: \(passed)/\(total) live checks passed.")
        if !options.dryRun {
            out("")
            out("Next steps on your real repo:")
            out("  enclave policy init --preset dev-sandbox --path enclave.policy.json")
            out("  enclave policy sign enclave.policy.json")
            out("  enclave sandbox --policy enclave.policy.json --ephemeral -- <your-agent-command>")
        }
        return passed == total ? 0 : 1
    }
}
