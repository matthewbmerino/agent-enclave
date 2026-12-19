import Foundation
import CryptoKit
import LocalAuthentication

// MARK: - Errors

/// Every way a session attestation bundle (AgBOM) can fail creation or decoding.
public enum SessionAttestationError: Error, CustomStringConvertible, Equatable {
    case invalidField(String)
    case invalidPolicy(String)
    case signingKeyUnavailable
    case signingFailed
    case malformedBundle(String)
    case ioFailure(String)

    public var description: String {
        switch self {
        case let .invalidField(detail):
            return "invalid attestation field — \(detail)"
        case let .invalidPolicy(detail):
            return "invalid policy for attestation — \(detail)"
        case .signingKeyUnavailable:
            return "authority key has no public key"
        case .signingFailed:
            return "authority key could not sign the attestation bundle"
        case let .malformedBundle(detail):
            return "could not decode attestation bundle — \(detail)"
        case let .ioFailure(detail):
            return "attestation I/O failure — \(detail)"
        }
    }
}

// MARK: - Models

/// Compact cryptographic summary of one link in the capability delegation chain.
public struct AttestationDelegationSummary: Codable, Equatable {
    public var tokenId: String
    public var role: String
    public var depth: Int
    public var allowWorkspaceWrite: Bool
    public var networkMode: String
    public var tokenSha256: String

    public init(
        tokenId: String,
        role: String,
        depth: Int,
        allowWorkspaceWrite: Bool,
        networkMode: String,
        tokenSha256: String
    ) {
        self.tokenId = tokenId
        self.role = role
        self.depth = depth
        self.allowWorkspaceWrite = allowWorkspaceWrite
        self.networkMode = networkMode
        self.tokenSha256 = tokenSha256
    }

    public static func from(chain: CapabilityChain) throws -> [AttestationDelegationSummary] {
        var summaries: [AttestationDelegationSummary] = []
        summaries.reserveCapacity(chain.tokens.count)
        for token in chain.tokens {
            guard let hash = token.tokenSha256() else {
                throw SessionAttestationError.invalidField("unsigned capability token at depth \(token.depth)")
            }
            summaries.append(
                AttestationDelegationSummary(
                    tokenId: token.tokenId,
                    role: token.role,
                    depth: token.depth,
                    allowWorkspaceWrite: token.scope.allowWorkspaceWrite,
                    networkMode: token.scope.networkMode.rawValue,
                    tokenSha256: hash
                )
            )
        }
        return summaries
    }
}

/// Proof of a human or peer approval event bound to this session.
public struct AttestationApprovalProof: Codable, Equatable {
    /// `"local_biometric"` or `"peer_verdict"`.
    public var kind: String
    public var deviceId: String
    public var timestamp: Double
    public var decision: String

    public init(
        kind: String,
        deviceId: String,
        timestamp: Double,
        decision: String
    ) {
        self.kind = kind
        self.deviceId = deviceId
        self.timestamp = timestamp
        self.decision = decision
    }
}

/// Standalone, CI/CD-verifiable Execution Attestation Bundle (AgBOM).
///
/// Binds policy hash, optional workspace diff digest, git commit SHA,
/// multi-agent delegation chain, pinned MCP tool schemas, human approval proofs,
/// and audit chain head under a single P-256 signature verifiable with ONLY the
/// signer's public key.
public struct SessionAttestation: Codable, Equatable {
    public var v: Int
    public var attestationId: String
    public var sessionId: String
    public var createdAt: Double
    public var agent: String
    public var sandboxBackend: String
    public var policySha256: String
    public var policyName: String
    public var diffSha256: String?
    public var gitCommitSha: String?
    public var delegationChain: [AttestationDelegationSummary]
    public var mcpToolPins: [String: [MCPToolPin]]
    public var approvals: [AttestationApprovalProof]
    public var auditHeadHash: String?
    public var hardwareBacked: Bool
    public var signerPublicKeyBase64: String
    public var signature: String?

    public init(
        v: Int = 1,
        attestationId: String = UUID().uuidString,
        sessionId: String,
        createdAt: Double = Date().timeIntervalSince1970,
        agent: String,
        sandboxBackend: String,
        policySha256: String,
        policyName: String,
        diffSha256: String? = nil,
        gitCommitSha: String? = nil,
        delegationChain: [AttestationDelegationSummary] = [],
        mcpToolPins: [String: [MCPToolPin]] = [:],
        approvals: [AttestationApprovalProof] = [],
        auditHeadHash: String? = nil,
        hardwareBacked: Bool,
        signerPublicKeyBase64: String,
        signature: String? = nil
    ) {
        self.v = v
        self.attestationId = attestationId
        self.sessionId = sessionId
        self.createdAt = createdAt
        self.agent = agent
        self.sandboxBackend = sandboxBackend
        self.policySha256 = policySha256
        self.policyName = policyName
        self.diffSha256 = diffSha256
        self.gitCommitSha = gitCommitSha
        self.delegationChain = delegationChain
        self.mcpToolPins = mcpToolPins.mapValues { $0.sorted { $0.name < $1.name } }
        self.approvals = approvals
        self.auditHeadHash = auditHeadHash
        self.hardwareBacked = hardwareBacked
        self.signerPublicKeyBase64 = signerPublicKeyBase64
        self.signature = signature
    }

    // MARK: - Canonical Signing Payload

    private struct CanonicalApproval: Encodable {
        let kind: String
        let deviceId: String
        let timestamp: String
        let decision: String
    }

    private struct UnsignedPayload: Encodable {
        let v: Int
        let attestationId: String
        let sessionId: String
        let createdAt: String
        let agent: String
        let sandboxBackend: String
        let policySha256: String
        let policyName: String
        let diffSha256: String
        let gitCommitSha: String
        let delegationChain: [AttestationDelegationSummary]
        let mcpToolPins: [String: [MCPToolPin]]
        let approvals: [CanonicalApproval]
        let auditHeadHash: String
        let hardwareBacked: Bool
        let signerPublicKeyBase64: String
    }

    /// `ae-attest-v1|...` over canonical sorted-key JSON of all unsigned fields,
    /// including `hardwareBacked` and `signerPublicKeyBase64`.
    public func signingPayload() -> Data? {
        guard createdAt.isFinite else { return nil }
        var canonicalApprovals: [CanonicalApproval] = []
        canonicalApprovals.reserveCapacity(approvals.count)
        for proof in approvals {
            guard proof.timestamp.isFinite else { return nil }
            canonicalApprovals.append(
                CanonicalApproval(
                    kind: proof.kind,
                    deviceId: proof.deviceId,
                    timestamp: PeerCrypto.formatTimestamp(proof.timestamp),
                    decision: proof.decision
                )
            )
        }

        let sortedPins = mcpToolPins.mapValues { pins in
            pins.sorted {
                $0.name == $1.name
                    ? $0.schemaSha256 < $1.schemaSha256
                    : $0.name < $1.name
            }
        }

        let unsigned = UnsignedPayload(
            v: v,
            attestationId: attestationId,
            sessionId: sessionId,
            createdAt: PeerCrypto.formatTimestamp(createdAt),
            agent: agent,
            sandboxBackend: sandboxBackend,
            policySha256: policySha256,
            policyName: policyName,
            diffSha256: diffSha256 ?? "",
            gitCommitSha: gitCommitSha ?? "",
            delegationChain: delegationChain,
            mcpToolPins: sortedPins,
            approvals: canonicalApprovals,
            auditHeadHash: auditHeadHash ?? "",
            hardwareBacked: hardwareBacked,
            signerPublicKeyBase64: signerPublicKeyBase64
        )

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard let encoded = try? encoder.encode(unsigned) else { return nil }
        var data = Data("ae-attest-v1|".utf8)
        data.append(encoded)
        return data
    }

    // MARK: - Creation

    public static func create(
        attestationId: String = UUID().uuidString,
        sessionId: String,
        createdAt: Double = Date().timeIntervalSince1970,
        agent: String = "agent-enclave",
        sandboxBackend: String = "seatbelt",
        policy: EnclavePolicy,
        diffSha256: String? = nil,
        gitCommitSha: String? = nil,
        delegationChain: [AttestationDelegationSummary] = [],
        mcpToolPins: [String: [MCPToolPin]] = [:],
        approvals: [AttestationApprovalProof] = [],
        auditHeadHash: String? = nil,
        using key: SecureEnclaveKey,
        authenticationContext: LAContext? = nil
    ) throws -> SessionAttestation {
        do {
            try policy.validate()
        } catch {
            throw SessionAttestationError.invalidPolicy("\(error)")
        }
        guard let policySha256 = policy.policySha256() else {
            throw SessionAttestationError.invalidPolicy("could not hash policy")
        }
        return try create(
            attestationId: attestationId,
            sessionId: sessionId,
            createdAt: createdAt,
            agent: agent,
            sandboxBackend: sandboxBackend,
            policySha256: policySha256,
            policyName: policy.name,
            diffSha256: diffSha256,
            gitCommitSha: gitCommitSha,
            delegationChain: delegationChain,
            mcpToolPins: mcpToolPins,
            approvals: approvals,
            auditHeadHash: auditHeadHash,
            using: key,
            authenticationContext: authenticationContext
        )
    }

    public static func create(
        attestationId: String = UUID().uuidString,
        sessionId: String,
        createdAt: Double = Date().timeIntervalSince1970,
        agent: String = "agent-enclave",
        sandboxBackend: String = "seatbelt",
        policySha256: String,
        policyName: String,
        diffSha256: String? = nil,
        gitCommitSha: String? = nil,
        delegationChain: [AttestationDelegationSummary] = [],
        mcpToolPins: [String: [MCPToolPin]] = [:],
        approvals: [AttestationApprovalProof] = [],
        auditHeadHash: String? = nil,
        using key: SecureEnclaveKey,
        authenticationContext: LAContext? = nil
    ) throws -> SessionAttestation {
        guard !attestationId.isEmpty, EnclavePolicy.hasNoControlCharacters(attestationId) else {
            throw SessionAttestationError.invalidField("attestationId")
        }
        guard !sessionId.isEmpty, EnclavePolicy.hasNoControlCharacters(sessionId) else {
            throw SessionAttestationError.invalidField("sessionId")
        }
        guard createdAt.isFinite else {
            throw SessionAttestationError.invalidField("createdAt")
        }
        guard !agent.isEmpty, EnclavePolicy.hasNoControlCharacters(agent) else {
            throw SessionAttestationError.invalidField("agent")
        }
        guard !sandboxBackend.isEmpty, EnclavePolicy.hasNoControlCharacters(sandboxBackend) else {
            throw SessionAttestationError.invalidField("sandboxBackend")
        }
        guard CapabilityAttenuator.isValidSha256Hex(policySha256) else {
            throw SessionAttestationError.invalidField("policySha256 must be 64 lowercase hex characters")
        }
        guard !policyName.isEmpty, EnclavePolicy.hasNoControlCharacters(policyName) else {
            throw SessionAttestationError.invalidField("policyName")
        }
        if let diffSha256 {
            guard CapabilityAttenuator.isValidSha256Hex(diffSha256) else {
                throw SessionAttestationError.invalidField("diffSha256 must be 64 lowercase hex characters")
            }
        }
        if let gitCommitSha {
            guard isValidGitCommitSha(gitCommitSha) else {
                throw SessionAttestationError.invalidField("gitCommitSha must be 7-64 hex characters")
            }
        }
        if let auditHeadHash {
            guard CapabilityAttenuator.isValidSha256Hex(auditHeadHash) else {
                throw SessionAttestationError.invalidField("auditHeadHash must be 64 lowercase hex characters")
            }
        }
        for proof in approvals {
            guard isValidApprovalProof(proof) else {
                throw SessionAttestationError.invalidField("approval proof has invalid kind, decision, deviceId, or timestamp")
            }
        }
        for link in delegationChain {
            guard isValidDelegationSummary(link) else {
                throw SessionAttestationError.invalidField("delegationChain contains invalid fields")
            }
        }
        for (server, pins) in mcpToolPins {
            guard !server.isEmpty, EnclavePolicy.hasNoControlCharacters(server) else {
                throw SessionAttestationError.invalidField("mcpToolPins server name")
            }
            for pin in pins {
                guard !pin.name.isEmpty,
                      EnclavePolicy.hasNoControlCharacters(pin.name),
                      CapabilityAttenuator.isValidSha256Hex(pin.schemaSha256) else {
                    throw SessionAttestationError.invalidField("mcpToolPins entry for \(server)")
                }
            }
        }
        guard let publicKeyData = key.publicKeyData else {
            throw SessionAttestationError.signingKeyUnavailable
        }

        var bundle = SessionAttestation(
            v: 1,
            attestationId: attestationId,
            sessionId: sessionId,
            createdAt: createdAt,
            agent: agent,
            sandboxBackend: sandboxBackend,
            policySha256: policySha256,
            policyName: policyName,
            diffSha256: diffSha256,
            gitCommitSha: gitCommitSha,
            delegationChain: delegationChain,
            mcpToolPins: mcpToolPins,
            approvals: approvals,
            auditHeadHash: auditHeadHash,
            hardwareBacked: key.hardwareBacked,
            signerPublicKeyBase64: publicKeyData.base64EncodedString(),
            signature: nil
        )
        guard let payload = bundle.signingPayload(),
              let sig = key.sign(payload, authenticationContext: authenticationContext) else {
            throw SessionAttestationError.signingFailed
        }
        bundle.signature = sig.base64EncodedString()
        return bundle
    }

    // MARK: - Standalone CI/CD Verification

    /// Pure standalone verification requiring ZERO host state or local keystore.
    /// Safe to run in GitHub Actions / CI with only the developer's or org's
    /// pinned compressed P-256 public key.
    public func verify(
        publicKeyBase64: String,
        requireHardware: Bool = false,
        expectedPolicySha256: String? = nil,
        expectedDiffSha256: String? = nil
    ) -> Bool {
        guard v == 1 else { return false }
        guard !attestationId.isEmpty,
              EnclavePolicy.hasNoControlCharacters(attestationId),
              !sessionId.isEmpty,
              EnclavePolicy.hasNoControlCharacters(sessionId),
              !agent.isEmpty,
              EnclavePolicy.hasNoControlCharacters(agent),
              !sandboxBackend.isEmpty,
              EnclavePolicy.hasNoControlCharacters(sandboxBackend),
              !policyName.isEmpty,
              EnclavePolicy.hasNoControlCharacters(policyName),
              createdAt.isFinite else {
            return false
        }
        guard CapabilityAttenuator.isValidSha256Hex(policySha256) else { return false }
        if let diffSha256, !CapabilityAttenuator.isValidSha256Hex(diffSha256) {
            return false
        }
        if let gitCommitSha, !Self.isValidGitCommitSha(gitCommitSha) {
            return false
        }
        if let auditHeadHash, !CapabilityAttenuator.isValidSha256Hex(auditHeadHash) {
            return false
        }
        for proof in approvals {
            guard Self.isValidApprovalProof(proof) else { return false }
        }
        for link in delegationChain {
            guard Self.isValidDelegationSummary(link) else { return false }
        }
        for (server, pins) in mcpToolPins {
            guard !server.isEmpty, EnclavePolicy.hasNoControlCharacters(server) else { return false }
            for pin in pins {
                guard !pin.name.isEmpty,
                      EnclavePolicy.hasNoControlCharacters(pin.name),
                      CapabilityAttenuator.isValidSha256Hex(pin.schemaSha256) else {
                    return false
                }
            }
        }
        guard signerPublicKeyBase64 == publicKeyBase64 else { return false }
        if requireHardware && !hardwareBacked { return false }
        if let expectedPolicySha256, policySha256 != expectedPolicySha256 {
            return false
        }
        if let expectedDiffSha256, diffSha256 != expectedDiffSha256 {
            return false
        }
        guard let publicKey = PeerCrypto.publicKey(fromBase64: publicKeyBase64) else {
            return false
        }
        guard let payload = signingPayload() else { return false }
        return PeerCrypto.verify(signatureBase64: signature, payload: payload, key: publicKey)
    }

    // MARK: - Loading & Helpers

    public static func load(from url: URL) throws -> SessionAttestation {
        let data: Data
        do {
            data = try CapabilityChain.readBoundedRegularFile(at: url, maxBytes: CapabilityChain.maxFileBytes)
        } catch let CapabilityTokenError.ioFailure(detail) {
            throw SessionAttestationError.ioFailure(detail)
        } catch {
            throw SessionAttestationError.ioFailure("cannot read \(url.path)")
        }
        do {
            return try JSONDecoder().decode(SessionAttestation.self, from: data)
        } catch {
            throw SessionAttestationError.malformedBundle(url.lastPathComponent)
        }
    }

    public static func isValidApprovalProof(_ proof: AttestationApprovalProof) -> Bool {
        guard proof.kind == "local_biometric" || proof.kind == "peer_verdict" else { return false }
        guard proof.decision == "allow" || proof.decision == "deny" else { return false }
        let trimmedDevice = proof.deviceId.trimmingCharacters(in: .whitespaces)
        guard !trimmedDevice.isEmpty,
              proof.deviceId == trimmedDevice,
              proof.deviceId.count <= 128,
              EnclavePolicy.hasNoControlCharacters(proof.deviceId) else {
            return false
        }
        guard proof.timestamp.isFinite else { return false }
        return true
    }

    private static func isValidDelegationSummary(_ link: AttestationDelegationSummary) -> Bool {
        guard !link.tokenId.isEmpty,
              link.tokenId.count <= 64,
              EnclavePolicy.hasNoControlCharacters(link.tokenId),
              CapabilityAttenuator.isValidRole(link.role),
              link.depth >= 0 && link.depth <= CapabilityAttenuator.maxAllowedDepth,
              SandboxNetworkMode(rawValue: link.networkMode) != nil,
              CapabilityAttenuator.isValidSha256Hex(link.tokenSha256) else {
            return false
        }
        return true
    }

    public static func isValidGitCommitSha(_ sha: String) -> Bool {
        guard (7...64).contains(sha.count) else { return false }
        return sha.unicodeScalars.allSatisfy { scalar in
            (scalar.value >= 0x30 && scalar.value <= 0x39)
                || (scalar.value >= 0x61 && scalar.value <= 0x66)
                || (scalar.value >= 0x41 && scalar.value <= 0x46)
        }
    }
}
