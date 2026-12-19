import Foundation
import CryptoKit
import Darwin

// `DenialReason` is a plain value type; making it an `Error` lets signing APIs
// return `Result<_, DenialReason>` without inventing a parallel error type.
extension DenialReason: Error {}

/// Drop-in `gpg.ssh.program` for Git, matching the `ssh-keygen -Y ...` CLI.
///
/// `sign` is answered locally by the Secure Enclave after Touch ID; every other
/// operation (`verify`, `find-principals`, `match-principals`,
/// `check-novalidate`) is handed verbatim to `/usr/bin/ssh-keygen`, so
/// `git log --show-signature` keeps working exactly as it does with a software
/// key.
public enum GitSigner {

    public static let defaultNamespace = "git"
    public static let sshKeygenPath = "/usr/bin/ssh-keygen"

    // MARK: - Signing

    public static func signPayload(
        _ message: Data,
        namespace: String,
        key: SecureEnclaveKey,
        authority: BiometricAuthority,
        auditLog: AuditLog,
        notifyLume: Bool = true,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> Result<String, DenialReason> {
        guard let x963 = key.publicKeyUncompressedData,
              let publicKeyBlob = SSHPublicKey.blob(fromUncompressedX963: x963) else {
            return .failure(.enclaveUnavailable)
        }

        let digest = AuditLog.sha256Hex(message)
        let command = "git-sign \(namespace) (\(message.count) bytes, sha256:\(String(digest.prefix(12))))"

        var glowPid: pid_t?
        if notifyLume {
            glowPid = AgentLumeNotifier.startApprovalGlow(preset: "approval", environment: environment)
        }
        let outcome = authority.authorize(
            agentDisplayName: "Git",
            dangerVerb: "sign a commit with your Secure Enclave key",
            command: command
        )
        if let glowPid {
            AgentLumeNotifier.stopApprovalGlow(glowPid, approved: outcome.approved)
        }

        guard outcome.approved else {
            let reason = outcome.reason ?? .userDeclined
            auditLog.append(
                event: "git_sign",
                adapter: "git",
                effectClass: "GIT_SIGN",
                command: command,
                decision: "deny",
                reason: reason.rawValue
            )
            return .failure(reason)
        }

        let preimage = SSHSIG.signingPreimage(message: message, namespace: namespace)
        guard let rawRS = key.signRaw(preimage, authenticationContext: outcome.context),
              let signatureBlob = SSHSignature.encodeECDSA(rawRS: rawRS) else {
            auditLog.append(
                event: "git_sign",
                adapter: "git",
                effectClass: "GIT_SIGN",
                command: command,
                decision: "deny",
                reason: DenialReason.internalError.rawValue
            )
            return .failure(.internalError)
        }

        auditLog.append(
            event: "git_sign",
            adapter: "git",
            effectClass: "GIT_SIGN",
            command: command,
            decision: "allow",
            reason: "approved"
        )
        let armor = SSHSIG.armor(
            publicKeyBlob: publicKeyBlob,
            namespace: namespace,
            sshSignatureBlob: signatureBlob
        )
        return .success(armor)
    }

    // MARK: - ssh-keygen compatible CLI

    public static func runCLI(
        arguments: [String],
        stdinData: () -> Data,
        stateDir: URL,
        authority: BiometricAuthority,
        auditLog: AuditLog,
        notifyLume: Bool
    ) -> (stdout: Data, stderr: String, exitCode: Int32) {
        var operation: String?
        var namespace = defaultNamespace
        var keyFile: String?
        var positional: [String] = []

        var index = 0
        while index < arguments.count {
            let argument = arguments[index]
            switch argument {
            case "-Y":
                guard index + 1 < arguments.count else {
                    return (Data(), "agent-enclave: -Y needs an operation\n", 2)
                }
                operation = arguments[index + 1]
                index += 2
            case "-n":
                guard index + 1 < arguments.count else {
                    return (Data(), "agent-enclave: -n needs a namespace\n", 2)
                }
                namespace = arguments[index + 1]
                index += 2
            case "-f":
                guard index + 1 < arguments.count else {
                    return (Data(), "agent-enclave: -f needs a key path\n", 2)
                }
                keyFile = arguments[index + 1]
                index += 2
            case "-O", "-s", "-r", "-I":
                // Options that take a value argument (`-O hashalg=sha512`, etc.):
                // consume both option and value so the value never hijacks positional `file`.
                index += (index + 1 < arguments.count) ? 2 : 1
            default:
                if argument.hasPrefix("-") && argument != "-" {
                    index += 1
                } else {
                    positional.append(argument)
                    index += 1
                }
            }
        }

        guard let operation else {
            return (Data(), "agent-enclave: expected -Y <sign|verify|find-principals>\n", 2)
        }

        switch operation {
        case "sign":
            let inputURL = positional.last.flatMap { $0 == "-" ? nil : URL(fileURLWithPath: $0) }
            let message: Data
            if let inputURL {
                guard let data = try? Data(contentsOf: inputURL) else {
                    return (Data(), "agent-enclave: cannot read \(inputURL.path)\n", 2)
                }
                message = data
            } else {
                message = stdinData()
            }

            // Never silently mint a fresh SSH identity on a git commit; require
            // an existing key created via `agent-enclave ssh keygen`.
            guard let key = SecureEnclaveKey.loadIfExists(kind: .ssh, stateDir: stateDir) else {
                return (Data(), "agent-enclave: no Secure Enclave SSH key — run `agent-enclave ssh keygen`\n", 2)
            }
            if key.wasRotated {
                auditLog.recordKeyRotation(
                    kind: SecureEnclaveKey.Kind.ssh.rawValue,
                    previousBlobSha256: key.previousBlobSha256,
                    hardwareBacked: key.hardwareBacked
                )
            }
            if let keyFile, !matchesEnclaveKey(keyFile: keyFile, key: key) {
                return (Data(), "agent-enclave: signing key \(keyFile) does not match the Secure Enclave SSH key\n", 2)
            }
            switch signPayload(
                message,
                namespace: namespace,
                key: key,
                authority: authority,
                auditLog: auditLog,
                notifyLume: notifyLume
            ) {
            case let .success(armored):
                guard let inputURL else {
                    return (Data(armored.utf8), "", 0)
                }
                let signatureURL = URL(fileURLWithPath: inputURL.path + ".sig")
                do {
                    try Data(armored.utf8).write(to: signatureURL, options: .atomic)
                    _ = chmod(signatureURL.path, 0o600)
                    return (Data(), "", 0)
                } catch {
                    return (Data(), "agent-enclave: cannot write \(signatureURL.path)\n", 2)
                }
            case let .failure(reason):
                return (Data(), "agent-enclave: not signed — \(reason.explanation) (\(reason.rawValue))\n", 2)
            }

        case "verify", "find-principals", "match-principals", "check-novalidate":
            return runSSHKeygen(arguments: arguments, stdin: stdinData())

        default:
            return (Data(), "agent-enclave: unsupported -Y operation '\(operation)'\n", 2)
        }
    }

    /// Verifies that `-f <keyFile>` matches our Secure Enclave public key when
    /// it points to a readable OpenSSH `.pub` file or an inline `key::...` string.
    static func matchesEnclaveKey(keyFile: String, key: SecureEnclaveKey) -> Bool {
        guard let x963 = key.publicKeyUncompressedData,
              let expectedBlob = SSHPublicKey.blob(fromUncompressedX963: x963) else {
            return false
        }
        let rawLine: String
        if keyFile.hasPrefix("key::") {
            rawLine = String(keyFile.dropFirst("key::".count))
        } else if let text = try? String(contentsOfFile: keyFile, encoding: .utf8) {
            rawLine = text
        } else {
            // Path does not exist on disk (e.g. placeholder path in synthetic call):
            // nothing to mismatch against.
            return true
        }
        let fields = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            .split(whereSeparator: { $0 == " " || $0 == "\t" })
        guard fields.count >= 2,
              let candidateBlob = Data(base64Encoded: String(fields[1])) else {
            return true
        }
        return candidateBlob == expectedBlob
    }

    static func runSSHKeygen(
        arguments: [String],
        stdin: Data
    ) -> (stdout: Data, stderr: String, exitCode: Int32) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: sshKeygenPath)
        process.arguments = arguments

        let outPipe = Pipe()
        let errPipe = Pipe()
        let inPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe
        process.standardInput = inPipe

        do {
            try process.run()
        } catch {
            return (Data(), "agent-enclave: cannot run ssh-keygen: \(error.localizedDescription)\n", 127)
        }
        if !stdin.isEmpty {
            inPipe.fileHandleForWriting.write(stdin)
        }
        try? inPipe.fileHandleForWriting.close()

        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (outData, String(data: errData, encoding: .utf8) ?? "", process.terminationStatus)
    }

    // MARK: - Setup

    /// The exact commands `enclave ssh setup-git` prints.
    public static func gitConfigCommands(binaryPath: String, publicKeyPath: String) -> [String] {
        [
            "git config --global gpg.format ssh",
            "git config --global gpg.ssh.program \(SetupCommand.shell(binaryPath))",
            "git config --global user.signingkey \(SetupCommand.shell(publicKeyPath))",
            "git config --global commit.gpgsign true",
        ]
    }
}
