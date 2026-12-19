import Foundation
import CryptoKit
import Network
import Security
import Darwin

// MARK: - Errors

/// Every way the Zero-Secret Capability Broker refuses or fails.
public enum BrokerError: Error, CustomStringConvertible, Equatable {
    case invalidPolicy(String)
    case listenerFailed(String)
    case invalidHost(String)
    case dnsResolutionFailed(String)
    case ssrfBlocked(host: String, ip: String)
    case budgetTripped(String)
    case io(String)

    public var description: String {
        switch self {
        case let .invalidPolicy(detail):
            return "invalid broker policy — \(detail)"
        case let .listenerFailed(detail):
            return "broker listener failed — \(detail)"
        case let .invalidHost(host):
            return "invalid host '\(host)'"
        case let .dnsResolutionFailed(host):
            return "could not resolve host '\(host)'"
        case let .ssrfBlocked(host, ip):
            return "SSRF blocked: '\(host)' resolved to private or reserved address \(ip)"
        case let .budgetTripped(reason):
            return "session budget tripped — \(reason)"
        case let .io(detail):
            return "broker I/O error — \(detail)"
        }
    }
}

// MARK: - Budget & Circuit Breaker

/// Thread-safe (`NSLock`) budget and circuit-breaker tracker enforcing
/// `SessionBudgets` across broker requests, CONNECT tunnels, and MCP calls.
///
/// Once any ceiling trips, every subsequent request fails closed until a human
/// explicitly resets or starts a new session.
public struct BrokerBudgetTracker {

    private final class Storage {
        let lock = NSLock()
        let budgets: SessionBudgets
        let startTime: Date
        let clock: () -> Date

        var isTripped = false
        var tripReason: String?
        var totalCalls = 0
        var totalEgressBytes = 0
        var consecutiveErrors = 0
        var callTimestampsByTool: [String: [Date]] = [:]

        init(budgets: SessionBudgets, startTime: Date, clock: @escaping () -> Date) {
            self.budgets = budgets
            self.startTime = startTime
            self.clock = clock
        }
    }

    private let storage: Storage

    public init(
        budgets: SessionBudgets,
        startTime: Date? = nil,
        clock: @escaping () -> Date = Date.init
    ) {
        let initial = startTime ?? clock()
        self.storage = Storage(budgets: budgets, startTime: initial, clock: clock)
    }

    public var budgets: SessionBudgets { storage.budgets }

    public var isTripped: Bool {
        storage.lock.lock()
        defer { storage.lock.unlock() }
        return storage.isTripped
    }

    public var tripReason: String? {
        storage.lock.lock()
        defer { storage.lock.unlock() }
        return storage.tripReason
    }

    public var totalCalls: Int {
        storage.lock.lock()
        defer { storage.lock.unlock() }
        return storage.totalCalls
    }

    public var totalEgressBytes: Int {
        storage.lock.lock()
        defer { storage.lock.unlock() }
        return storage.totalEgressBytes
    }

    public var consecutiveErrors: Int {
        storage.lock.lock()
        defer { storage.lock.unlock() }
        return storage.consecutiveErrors
    }

    public var remainingEgressBytes: Int {
        storage.lock.lock()
        defer { storage.lock.unlock() }
        return max(0, storage.budgets.maxEgressBytes - storage.totalEgressBytes)
    }

    public var remainingDurationSeconds: TimeInterval {
        storage.lock.lock()
        defer { storage.lock.unlock() }
        let elapsed = storage.clock().timeIntervalSince(storage.startTime)
        return max(0, Double(storage.budgets.maxDurationSeconds) - elapsed)
    }

    /// Checks whether the circuit breaker is already tripped or session duration
    /// has expired (tripping the breaker if expired).
    public func checkNotTrippedOrExpired() -> Result<Void, BrokerError> {
        storage.lock.lock()
        defer { storage.lock.unlock() }
        if storage.isTripped {
            return .failure(.budgetTripped(storage.tripReason ?? "circuit breaker tripped"))
        }
        let now = storage.clock()
        if now.timeIntervalSince(storage.startTime) > Double(storage.budgets.maxDurationSeconds) {
            let reason = "session duration exceeded (\(storage.budgets.maxDurationSeconds)s)"
            storage.isTripped = true
            storage.tripReason = reason
            return .failure(.budgetTripped(reason))
        }
        return .success(())
    }

    /// Checks all session budgets (and optional per-tool calls/minute limit)
    /// and atomically charges the call + egress bytes when allowed.
    @discardableResult
    public func checkAndRecordCall(
        egressBytes: Int = 0,
        toolKey: String? = nil,
        maxCallsPerMinute: Int? = nil
    ) -> Result<Void, BrokerError> {
        storage.lock.lock()
        defer { storage.lock.unlock() }

        if storage.isTripped {
            return .failure(.budgetTripped(storage.tripReason ?? "circuit breaker tripped"))
        }

        let now = storage.clock()
        if now.timeIntervalSince(storage.startTime) > Double(storage.budgets.maxDurationSeconds) {
            let reason = "session duration exceeded (\(storage.budgets.maxDurationSeconds)s)"
            storage.isTripped = true
            storage.tripReason = reason
            return .failure(.budgetTripped(reason))
        }

        if storage.totalCalls + 1 > storage.budgets.maxToolCalls {
            let reason = "max tool/request calls exceeded (\(storage.budgets.maxToolCalls))"
            storage.isTripped = true
            storage.tripReason = reason
            return .failure(.budgetTripped(reason))
        }

        if egressBytes < 0 || storage.totalEgressBytes > storage.budgets.maxEgressBytes - egressBytes {
            let reason = "max egress bytes exceeded (\(storage.budgets.maxEgressBytes))"
            storage.isTripped = true
            storage.tripReason = reason
            return .failure(.budgetTripped(reason))
        }

        if let toolKey, let limit = maxCallsPerMinute {
            let windowStart = now.addingTimeInterval(-60.0)
            let recent = (storage.callTimestampsByTool[toolKey] ?? []).filter { $0 > windowStart }
            if recent.count >= limit {
                storage.callTimestampsByTool[toolKey] = recent
                let reason = "rate limit exceeded for '\(toolKey)' (\(limit)/min)"
                return .failure(.budgetTripped(reason))
            }
            var updated = recent
            updated.append(now)
            storage.callTimestampsByTool[toolKey] = updated
        }

        storage.totalCalls += 1
        storage.totalEgressBytes += egressBytes
        return .success(())
    }

    /// Charges incremental egress bytes (e.g. during a streaming CONNECT tunnel).
    /// Returns `false` and trips the breaker if the byte or duration budget is exceeded.
    @discardableResult
    public func recordEgressBytes(_ bytes: Int) -> Bool {
        guard bytes >= 0 else { return false }
        storage.lock.lock()
        defer { storage.lock.unlock() }

        if storage.isTripped { return false }
        let now = storage.clock()
        if now.timeIntervalSince(storage.startTime) > Double(storage.budgets.maxDurationSeconds) {
            storage.isTripped = true
            storage.tripReason = "session duration exceeded (\(storage.budgets.maxDurationSeconds)s)"
            return false
        }
        if storage.totalEgressBytes > storage.budgets.maxEgressBytes - bytes {
            storage.isTripped = true
            storage.tripReason = "max egress bytes exceeded (\(storage.budgets.maxEgressBytes))"
            return false
        }
        storage.totalEgressBytes += bytes
        return true
    }

    /// Resets the consecutive-error counter on a healthy response.
    public func recordSuccess() {
        storage.lock.lock()
        storage.consecutiveErrors = 0
        storage.lock.unlock()
    }

    /// Increments the consecutive-error counter; returns `true` if the circuit
    /// breaker tripped on this error.
    @discardableResult
    public func recordError(detail: String? = nil) -> Bool {
        storage.lock.lock()
        defer { storage.lock.unlock() }

        storage.consecutiveErrors += 1
        if storage.consecutiveErrors >= storage.budgets.maxConsecutiveErrors {
            storage.isTripped = true
            let suffix = detail.map { ": \($0)" } ?? ""
            storage.tripReason = "consecutive error ceiling reached (\(storage.budgets.maxConsecutiveErrors))\(suffix)"
            return true
        }
        return false
    }

    public func trip(reason: String) {
        storage.lock.lock()
        storage.isTripped = true
        storage.tripReason = reason
        storage.lock.unlock()
    }

    public func reset() {
        storage.lock.lock()
        storage.isTripped = false
        storage.tripReason = nil
        storage.consecutiveErrors = 0
        storage.lock.unlock()
    }
}

// MARK: - Broker Security Primitives

public enum BrokerSecurity {

    public typealias DNSResolver = (_ host: String, _ port: UInt16) throws -> [(ip: String, family: Int32)]

    public static let redactionMarker = "[REDACTED_BY_ENCLAVE]"

    /// Returns `true` for any loopback, RFC 1918, link-local / cloud metadata,
    /// CGNAT, unspecified, unique-local, IPv4-mapped IPv6, multicast, reserved,
    /// or unparseable IP address (fail-closed).
    public static func isPrivateOrReservedIP(_ ip: String) -> Bool {
        let trimmed = ip.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return true }
        // Scoped IPv6 addresses (e.g. fe80::1%en0) are always link-local / private.
        if trimmed.contains("%") { return true }

        let cleaned: String
        if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") {
            cleaned = String(trimmed.dropFirst().dropLast())
        } else {
            cleaned = trimmed
        }

        // IPv4 strict dotted-quad check via inet_pton(AF_INET).
        var addr4 = in_addr()
        if cleaned.withCString({ inet_pton(AF_INET, $0, &addr4) }) == 1 {
            let v4 = UInt32(bigEndian: addr4.s_addr)
            return isPrivateOrReservedIPv4(v4)
        }

        // IPv6 check via inet_pton(AF_INET6).
        var addr6 = in6_addr()
        if cleaned.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 {
            let bytes = withUnsafeBytes(of: &addr6) { Array($0) }
            guard bytes.count == 16 else { return true }
            return isPrivateOrReservedIPv6(bytes)
        }

        // Fail closed on malformed / non-canonical IP literals (octal, hex, etc.).
        return true
    }

    private static func isPrivateOrReservedIPv4(_ v4: UInt32) -> Bool {
        if (v4 & 0xFF00_0000) == 0x0000_0000 { return true } // 0.0.0.0/8 unspecified
        if (v4 & 0xFF00_0000) == 0x0A00_0000 { return true } // 10.0.0.0/8 RFC 1918
        if (v4 & 0xFFC0_0000) == 0x6440_0000 { return true } // 100.64.0.0/10 CGNAT / Tailscale
        if (v4 & 0xFF00_0000) == 0x7F00_0000 { return true } // 127.0.0.0/8 loopback
        if (v4 & 0xFFFF_0000) == 0xA9FE_0000 { return true } // 169.254.0.0/16 link-local & cloud metadata
        if (v4 & 0xFFF0_0000) == 0xAC10_0000 { return true } // 172.16.0.0/12 RFC 1918
        if (v4 & 0xFFFF_FF00) == 0xC000_0000 { return true } // 192.0.0.0/24 IETF protocol assignments
        if (v4 & 0xFFFF_FF00) == 0xC000_0200 { return true } // 192.0.2.0/24 TEST-NET-1
        if (v4 & 0xFFFF_0000) == 0xC0A8_0000 { return true } // 192.168.0.0/16 RFC 1918
        if (v4 & 0xFFFE_0000) == 0xC612_0000 { return true } // 198.18.0.0/15 benchmarking
        if (v4 & 0xFFFF_FF00) == 0xC633_6400 { return true } // 198.51.100.0/24 TEST-NET-2
        if (v4 & 0xFFFF_FF00) == 0xCB00_7100 { return true } // 203.0.113.0/24 TEST-NET-3
        if (v4 & 0xF000_0000) == 0xE000_0000 { return true } // 224.0.0.0/4 multicast
        if (v4 & 0xF000_0000) == 0xF000_0000 { return true } // 240.0.0.0/4 reserved & broadcast
        return false
    }

    private static func isPrivateOrReservedIPv6(_ bytes: [UInt8]) -> Bool {
        // :: (unspecified)
        if bytes.allSatisfy({ $0 == 0 }) { return true }
        // ::1 (loopback)
        if bytes[0..<15].allSatisfy({ $0 == 0 }) && bytes[15] == 1 { return true }
        // ::/96 (deprecated IPv4-compatible)
        if bytes[0..<12].allSatisfy({ $0 == 0 }) { return true }
        // ::ffff:0:0/96 (IPv4-mapped IPv6 — always blocked to stop mapped SSRF)
        if bytes[0..<10].allSatisfy({ $0 == 0 }) && bytes[10] == 0xFF && bytes[11] == 0xFF {
            return true
        }
        // ::ffff:0:0:0/96 (RFC 2765 IPv4-translated IPv6)
        if bytes[0..<8].allSatisfy({ $0 == 0 })
            && bytes[8] == 0xFF && bytes[9] == 0xFF
            && bytes[10] == 0x00 && bytes[11] == 0x00 {
            return true
        }
        // 64:ff9b::/96 & 64:ff9b:1::/48 (NAT64 translation)
        if bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xFF && bytes[3] == 0x9B {
            return true
        }
        // 100::/64 (discard-only)
        if bytes[0] == 0x01 && bytes[1] == 0x00 && bytes[2..<8].allSatisfy({ $0 == 0 }) {
            return true
        }
        // 2001::/32 (Teredo tunneling, RFC 4380)
        if bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x00 && bytes[3] == 0x00 {
            return true
        }
        // 2001:10::/28 (ORCHID, RFC 4843) & 2001:20::/28 (ORCHIDv2, RFC 7343)
        if bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x00
            && ((bytes[3] & 0xF0) == 0x10 || (bytes[3] & 0xF0) == 0x20) {
            return true
        }
        // 2001:db8::/32 (documentation)
        if bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0D && bytes[3] == 0xB8 {
            return true
        }
        // 2002::/16 (6to4 tunneling, RFC 3056 — embeds IPv4 in bytes[2..<6])
        if bytes[0] == 0x20 && bytes[1] == 0x02 {
            return true
        }
        // fc00::/7 (unique local)
        if (bytes[0] & 0xFE) == 0xFC { return true }
        // fe80::/10 (link-local)
        if bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80 { return true }
        // fec0::/10 (deprecated site-local)
        if bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0xC0 { return true }
        // ff00::/8 (multicast)
        if bytes[0] == 0xFF { return true }
        return false
    }

    /// Resolves a hostname using POSIX `getaddrinfo`.
    public static func systemDNSResolve(_ host: String, port: UInt16) throws -> [(ip: String, family: Int32)] {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        let status = host.withCString { hostC in
            String(port).withCString { portC in
                getaddrinfo(hostC, portC, &hints, &result)
            }
        }
        guard status == 0, let head = result else {
            throw BrokerError.dnsResolutionFailed(host)
        }
        defer { freeaddrinfo(head) }

        var addresses: [(ip: String, family: Int32)] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = head
        while let current = cursor {
            let family = current.pointee.ai_family
            if family == AF_INET, let sa = current.pointee.ai_addr {
                let sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                var addr = sin.sin_addr
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    addresses.append((String(cString: buf), AF_INET))
                }
            } else if family == AF_INET6, let sa = current.pointee.ai_addr {
                let sin6 = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                var addr = sin6.sin6_addr
                var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                if inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                    addresses.append((String(cString: buf), AF_INET6))
                }
            }
            cursor = current.pointee.ai_next
        }
        guard !addresses.isEmpty else {
            throw BrokerError.dnsResolutionFailed(host)
        }
        return addresses
    }

    /// Validates that `host` is a bare public hostname (no IP literals, no
    /// wildcards, no localhost/.local), resolves all DNS records, and rejects
    /// the host if ANY resolved IP is private or reserved.
    ///
    /// Returns the first validated public `(ip, family)` so callers can dial
    /// the validated IP directly (anti-DNS-rebinding).
    public static func resolveAndValidatePublicHost(
        _ host: String,
        port: UInt16,
        resolver: DNSResolver? = nil
    ) throws -> (ip: String, family: Int32) {
        guard EnclavePolicy.isValidHostname(host) else {
            throw BrokerError.invalidHost(host)
        }
        let resolved = try (resolver ?? systemDNSResolve)(host, port)
        guard !resolved.isEmpty else {
            throw BrokerError.dnsResolutionFailed(host)
        }
        for entry in resolved {
            if isPrivateOrReservedIP(entry.ip) {
                throw BrokerError.ssrfBlocked(host: host, ip: entry.ip)
            }
        }
        if let ipv4 = resolved.first(where: { $0.family == AF_INET }) {
            return ipv4
        }
        return resolved[0]
    }

    /// Scrubs every non-empty secret (plus JSON-escaped, URL-encoded, Base64,
    /// and Base64URL variants when length >= 8) from `data`, replacing matches
    /// with `"[REDACTED_BY_ENCLAVE]"`.
    public static func scrubSecrets(_ data: Data, secrets: [String]) -> Data {
        guard !data.isEmpty, !secrets.isEmpty else { return data }

        var needleSet = Set<Data>()
        for secret in secrets where !secret.isEmpty {
            let raw = Data(secret.utf8)
            needleSet.insert(raw)

            // JSON-escaped variants (`\` -> `\\`, `"` -> `\"`, `/` -> `\/`).
            let jsonBasic = secret
                .replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
            let jsonWithSlashes = jsonBasic.replacingOccurrences(of: "/", with: "\\/")
            let slashOnly = secret.replacingOccurrences(of: "/", with: "\\/")
            for variant in [jsonBasic, jsonWithSlashes, slashOnly] where !variant.isEmpty {
                needleSet.insert(Data(variant.utf8))
            }

            if secret.count >= 8 {
                let encodedUpper = percentEncodeRFC3986(secret, uppercaseHex: true)
                let encodedLower = percentEncodeRFC3986(secret, uppercaseHex: false)
                if !encodedUpper.isEmpty { needleSet.insert(Data(encodedUpper.utf8)) }
                if !encodedLower.isEmpty { needleSet.insert(Data(encodedLower.utf8)) }
                if let queryEncoded = secret.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed),
                   !queryEncoded.isEmpty {
                    needleSet.insert(Data(queryEncoded.utf8))
                }
                let b64 = raw.base64EncodedString()
                if !b64.isEmpty {
                    needleSet.insert(Data(b64.utf8))
                    let b64urlPadded = b64
                        .replacingOccurrences(of: "+", with: "-")
                        .replacingOccurrences(of: "/", with: "_")
                    if !b64urlPadded.isEmpty { needleSet.insert(Data(b64urlPadded.utf8)) }
                    let unpadded = b64.trimmingCharacters(in: CharacterSet(charactersIn: "="))
                    if !unpadded.isEmpty { needleSet.insert(Data(unpadded.utf8)) }
                    let b64url = unpadded
                        .replacingOccurrences(of: "+", with: "-")
                        .replacingOccurrences(of: "/", with: "_")
                    if !b64url.isEmpty { needleSet.insert(Data(b64url.utf8)) }
                }
            }
        }
        let needles = needleSet.sorted { $0.count > $1.count }
        guard !needles.isEmpty else { return data }

        let replacement = Data(redactionMarker.utf8)
        var current = data
        for needle in needles where !needle.isEmpty {
            current = replaceAllOccurrences(of: needle, with: replacement, in: current)
        }
        return current
    }

    /// Constant-time string comparison for phantom bearer tokens.
    public static func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        let lhs = Array(a.utf8)
        let rhs = Array(b.utf8)
        var diff: UInt8 = lhs.count == rhs.count ? 0 : 1
        let maxLen = max(lhs.count, rhs.count)
        for index in 0..<maxLen {
            let x: UInt8 = index < lhs.count ? lhs[index] : 0
            let y: UInt8 = index < rhs.count ? rhs[index] : 0
            diff |= (x ^ y)
        }
        return diff == 0
    }

    /// Mints a 256-bit cryptographically random session phantom token.
    public static func mintPhantomToken() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        if status != errSecSuccess {
            for index in 0..<bytes.count {
                bytes[index] = UInt8.random(in: 0...255)
            }
        }
        let hex = bytes.map { String(format: "%02x", $0) }.joined()
        return "enclave_tok_\(hex)"
    }

    /// Strictly validates and splits a route rest-path into `(pathOnly, fullPathWithQuery)`.
    /// Rejects `..`, `.`, `%2e`, `%2f`, `%5c`, `\`, `\0`, `@`, `#`, CRLF, and `//`.
    public static func validateAndNormalizeRoutePath(_ raw: String) -> (pathOnly: String, fullPath: String)? {
        guard !raw.isEmpty else { return ("/", "/") }
        for scalar in raw.unicodeScalars where scalar.value < 0x20 || scalar.value == 0x7F {
            return nil
        }
        if raw.contains("#") || raw.contains("\\") { return nil }

        let pathPart: String
        let queryPart: String?
        if let qIndex = raw.firstIndex(of: "?") {
            pathPart = String(raw[..<qIndex])
            queryPart = String(raw[raw.index(after: qIndex)...])
        } else {
            pathPart = raw
            queryPart = nil
        }

        let normalizedPath = pathPart.isEmpty ? "/" : pathPart
        guard normalizedPath.hasPrefix("/") else { return nil }
        guard !normalizedPath.contains("//") else { return nil }
        guard !normalizedPath.contains("@") else { return nil }

        let lowerPath = normalizedPath.lowercased()
        for forbidden in ["%2e", "%2f", "%5c", "%00", "%0d", "%0a", "%40", "%25", "%3b"] {
            if lowerPath.contains(forbidden) { return nil }
        }
        if let query = queryPart {
            let lowerQuery = query.lowercased()
            for forbidden in ["%00", "%0d", "%0a"] {
                if lowerQuery.contains(forbidden) { return nil }
            }
        }

        let segments = normalizedPath.split(separator: "/", omittingEmptySubsequences: false)
        for segment in segments {
            if segment == "." || segment == ".." || segment.contains(";") { return nil }
        }

        let full = queryPart.map { "\(normalizedPath)?\($0)" } ?? normalizedPath
        return (normalizedPath, full)
    }

    /// Checks whether `normalizedPath` is permitted by any prefix in `allowedPrefixes`
    /// with segment-boundary safety (`/v1/chat` matches `/v1/chat` and `/v1/chat/...`,
    /// never `/v1/chat-evil`).
    public static func pathMatchesPrefixes(_ normalizedPath: String, allowedPrefixes: [String]) -> Bool {
        for prefix in allowedPrefixes {
            if prefix == "/" {
                if normalizedPath.hasPrefix("/") { return true }
            } else if prefix.hasSuffix("/") {
                if normalizedPath.hasPrefix(prefix) { return true }
            } else {
                if normalizedPath == prefix || normalizedPath.hasPrefix(prefix + "/") {
                    return true
                }
            }
        }
        return false
    }

    private static func percentEncodeRFC3986(_ text: String, uppercaseHex: Bool) -> String {
        let format = uppercaseHex ? "%%%02X" : "%%%02x"
        var result = ""
        result.reserveCapacity(text.utf8.count * 2)
        for byte in text.utf8 {
            let isUnreserved =
                (byte >= 0x41 && byte <= 0x5A) // A-Z
                || (byte >= 0x61 && byte <= 0x7A) // a-z
                || (byte >= 0x30 && byte <= 0x39) // 0-9
                || byte == 0x2D || byte == 0x2E || byte == 0x5F || byte == 0x7E // - . _ ~
            if isUnreserved {
                result.append(Character(UnicodeScalar(byte)))
            } else {
                result.append(String(format: format, byte))
            }
        }
        return result
    }

    private static func replaceAllOccurrences(of needle: Data, with replacement: Data, in haystack: Data) -> Data {
        guard !needle.isEmpty, haystack.count >= needle.count else { return haystack }
        var output = Data()
        var searchStart = haystack.startIndex
        var modified = false
        while searchStart < haystack.endIndex,
              let range = haystack.range(of: needle, options: [], in: searchStart..<haystack.endIndex) {
            if !modified {
                output.reserveCapacity(haystack.count)
                modified = true
            }
            output.append(haystack[searchStart..<range.lowerBound])
            output.append(replacement)
            searchStart = range.upperBound
        }
        guard modified else { return haystack }
        if searchStart < haystack.endIndex {
            output.append(haystack[searchStart..<haystack.endIndex])
        }
        return output
    }
}

// MARK: - Upstream Transport

public struct BrokerUpstreamRequest: Equatable {
    public var method: String
    public var url: URL
    public var headers: [(String, String)]
    public var body: Data
    public var resolvedIP: String?

    public init(
        method: String,
        url: URL,
        headers: [(String, String)],
        body: Data,
        resolvedIP: String? = nil
    ) {
        self.method = method
        self.url = url
        self.headers = headers
        self.body = body
        self.resolvedIP = resolvedIP
    }

    public static func == (lhs: BrokerUpstreamRequest, rhs: BrokerUpstreamRequest) -> Bool {
        guard lhs.method == rhs.method,
              lhs.url == rhs.url,
              lhs.body == rhs.body,
              lhs.resolvedIP == rhs.resolvedIP,
              lhs.headers.count == rhs.headers.count else {
            return false
        }
        for (a, b) in zip(lhs.headers, rhs.headers) {
            if a.0 != b.0 || a.1 != b.1 { return false }
        }
        return true
    }

    public func headerValue(named name: String) -> String? {
        headers.first { $0.0.caseInsensitiveCompare(name) == .orderedSame }?.1
    }
}

public struct BrokerUpstreamResponse: Equatable {
    public var statusCode: Int
    public var reasonPhrase: String
    public var headers: [(String, String)]
    public var body: Data

    public init(
        statusCode: Int,
        reasonPhrase: String = "OK",
        headers: [(String, String)] = [],
        body: Data = Data()
    ) {
        self.statusCode = statusCode
        self.reasonPhrase = reasonPhrase
        self.headers = headers
        self.body = body
    }

    public static func == (lhs: BrokerUpstreamResponse, rhs: BrokerUpstreamResponse) -> Bool {
        guard lhs.statusCode == rhs.statusCode,
              lhs.reasonPhrase == rhs.reasonPhrase,
              lhs.body == rhs.body,
              lhs.headers.count == rhs.headers.count else {
            return false
        }
        for (a, b) in zip(lhs.headers, rhs.headers) {
            if a.0 != b.0 || a.1 != b.1 { return false }
        }
        return true
    }
}

public typealias BrokerUpstreamTransport = (BrokerUpstreamRequest) throws -> BrokerUpstreamResponse

// MARK: - Incremental Overflow-Safe HTTP/1.1 Chunked Decoder

/// O(N) incremental, overflow-safe HTTP/1.1 chunked transfer decoder shared by
/// `CapabilityBroker` (client request bodies) and `BrokerDirectIPTransport`
/// (upstream response bodies).
internal struct IncrementalChunkedDecoder {

    enum DecodeResult {
        case needMore
        case done(Data)
        case invalid(String)
        case tooLarge
        case budgetExceeded
    }

    private enum State {
        case readingSizeLine
        case readingChunkData(remaining: Int)
        case readingChunkCRLF
        case readingTrailers(trailerBytes: Int)
        case finished
    }

    private static let crlf = Data([0x0D, 0x0A])
    private static let maxSizeLineBytes = 1024
    private static let maxTrailerBytes = 8192

    let maxBodyBytes: Int
    let maxBudgetBytes: Int?

    private var state: State = .readingSizeLine
    private var pending = Data()
    private var readOffset = 0
    private var decoded = Data()

    init(maxBodyBytes: Int, maxBudgetBytes: Int? = nil) {
        self.maxBodyBytes = max(0, maxBodyBytes)
        self.maxBudgetBytes = maxBudgetBytes.map { max(0, $0) }
    }

    mutating func append(_ chunk: Data) -> DecodeResult {
        if !chunk.isEmpty {
            pending.append(chunk)
        }
        defer { compactIfNeeded() }

        while true {
            let base = pending.startIndex
            let available = pending.count - readOffset

            switch state {
            case .finished:
                return .done(decoded)

            case .readingSizeLine:
                let searchStart = base + readOffset
                guard let lineEnd = pending.range(of: Self.crlf, options: [], in: searchStart..<pending.endIndex) else {
                    if available > Self.maxSizeLineBytes {
                        return .invalid("chunk size line exceeds limit")
                    }
                    return .needMore
                }
                let lineLen = pending.distance(from: searchStart, to: lineEnd.lowerBound)
                if lineLen == 0 || lineLen > Self.maxSizeLineBytes {
                    return .invalid("invalid chunk size line length")
                }
                let lineSlice = pending[searchStart..<lineEnd.lowerBound]
                for byte in lineSlice {
                    if byte == 0x0D || byte == 0x0A || byte == 0x00 {
                        return .invalid("control byte in chunk size line")
                    }
                }
                guard let sizeLine = String(data: lineSlice, encoding: .utf8) else {
                    return .invalid("non-UTF8 chunk size line")
                }
                let rawToken = sizeLine.split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
                let sizeToken = rawToken.trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
                guard !sizeToken.isEmpty, sizeToken.utf8.allSatisfy(Self.isASCIIHexDigit) else {
                    return .invalid("malformed hex chunk size")
                }
                let stripped = sizeToken.drop(while: { $0 == "0" })
                let parsedSize: UInt64
                if stripped.isEmpty {
                    parsedSize = 0
                } else if stripped.count > 16 {
                    return .tooLarge
                } else if let u = UInt64(stripped, radix: 16) {
                    parsedSize = u
                } else {
                    return .tooLarge
                }
                if parsedSize > UInt64(maxBodyBytes) {
                    return .tooLarge
                }
                let chunkSize = Int(parsedSize)
                if chunkSize > maxBodyBytes || decoded.count > maxBodyBytes - chunkSize {
                    return .tooLarge
                }
                if let maxBudgetBytes,
                   chunkSize > maxBudgetBytes || decoded.count > maxBudgetBytes - chunkSize {
                    return .budgetExceeded
                }

                readOffset = pending.distance(from: base, to: lineEnd.upperBound)
                if chunkSize == 0 {
                    state = .readingTrailers(trailerBytes: 0)
                } else {
                    state = .readingChunkData(remaining: chunkSize)
                }

            case let .readingChunkData(remaining):
                guard available > 0 else { return .needMore }
                let take = min(available, remaining)
                let start = base + readOffset
                decoded.append(pending[start..<(start + take)])
                readOffset += take
                let left = remaining - take
                if left == 0 {
                    state = .readingChunkCRLF
                } else {
                    state = .readingChunkData(remaining: left)
                }

            case .readingChunkCRLF:
                guard available >= 2 else { return .needMore }
                let idx = base + readOffset
                guard pending[idx] == 0x0D && pending[idx + 1] == 0x0A else {
                    return .invalid("missing CRLF after chunk payload")
                }
                readOffset += 2
                state = .readingSizeLine

            case var .readingTrailers(trailerBytes):
                let searchStart = base + readOffset
                guard let lineEnd = pending.range(of: Self.crlf, options: [], in: searchStart..<pending.endIndex) else {
                    if trailerBytes + available > Self.maxTrailerBytes {
                        return .invalid("chunk trailers exceed limit")
                    }
                    return .needMore
                }
                let lineLen = pending.distance(from: searchStart, to: lineEnd.lowerBound)
                if lineLen == 0 {
                    readOffset = pending.distance(from: base, to: lineEnd.upperBound)
                    state = .finished
                    return .done(decoded)
                }
                if trailerBytes + lineLen + 2 > Self.maxTrailerBytes {
                    return .invalid("chunk trailers exceed limit")
                }
                let lineSlice = pending[searchStart..<lineEnd.lowerBound]
                for byte in lineSlice {
                    if byte == 0x0D || byte == 0x0A || byte == 0x00 {
                        return .invalid("control byte in chunk trailer")
                    }
                }
                trailerBytes += lineLen + 2
                readOffset = pending.distance(from: base, to: lineEnd.upperBound)
                state = .readingTrailers(trailerBytes: trailerBytes)
            }
        }
    }

    private mutating func compactIfNeeded() {
        if readOffset == 0 { return }
        if readOffset >= pending.count {
            pending.removeAll(keepingCapacity: true)
            readOffset = 0
        } else if readOffset > 4096 {
            let start = pending.startIndex + readOffset
            pending = Data(pending[start...])
            readOffset = 0
        }
    }

    private static func isASCIIHexDigit(_ byte: UInt8) -> Bool {
        (byte >= 0x30 && byte <= 0x39)
            || (byte >= 0x41 && byte <= 0x46)
            || (byte >= 0x61 && byte <= 0x66)
    }
}

/// Anti-DNS-rebinding direct-IP `Network.framework` HTTP/1.1 upstream transport.
///
/// Dials `NWEndpoint.Host(request.resolvedIP ?? upstreamHost)` directly so no
/// second unvalidated DNS lookup ever occurs. For `https://`, sets TLS SNI and
/// system certificate hostname verification strictly to `upstreamHost` via
/// `sec_protocol_options_set_tls_server_name`. Never follows HTTP 3xx redirects,
/// enforces `maxResponseBodyBytes`, and rejects non-`identity` `Content-Encoding`.
public final class BrokerDirectIPTransport {

    public static let maxResponseHeaderBytes = 64 * 1024

    public let timeoutSeconds: TimeInterval
    public let maxResponseBodyBytes: Int

    private let queue = DispatchQueue(label: "com.agent-enclave.broker.direct-ip", qos: .userInitiated, attributes: .concurrent)
    private let lock = NSLock()
    private var activeConnections: [ObjectIdentifier: NWConnection] = [:]
    private var invalidated = false

    public init(
        timeoutSeconds: TimeInterval = 30,
        maxResponseBodyBytes: Int = CapabilityBroker.maxResponseBodyBytes
    ) {
        self.timeoutSeconds = max(1, timeoutSeconds)
        self.maxResponseBodyBytes = max(1, maxResponseBodyBytes)
    }

    deinit {
        invalidate()
    }

    public func invalidate() {
        lock.lock()
        invalidated = true
        let connections = Array(activeConnections.values)
        activeConnections.removeAll()
        lock.unlock()
        for connection in connections {
            connection.cancel()
        }
    }

    public func send(_ request: BrokerUpstreamRequest) throws -> BrokerUpstreamResponse {
        guard let scheme = request.url.scheme?.lowercased(),
              scheme == "https" || scheme == "http" else {
            throw BrokerError.io("unsupported upstream URL scheme")
        }
        guard let upstreamHost = request.url.host, !upstreamHost.isEmpty else {
            throw BrokerError.io("upstream URL is missing host")
        }
        let isHTTPS = (scheme == "https")
        let defaultPort = isHTTPS ? 443 : 80
        let rawPort = request.url.port ?? defaultPort
        guard rawPort > 0 && rawPort <= Int(UInt16.max),
              let nwPort = NWEndpoint.Port(rawValue: UInt16(rawPort)) else {
            throw BrokerError.io("invalid upstream port \(rawPort)")
        }

        let dialHost = request.resolvedIP ?? upstreamHost
        guard !dialHost.isEmpty else {
            throw BrokerError.io("missing dial host for upstream request")
        }

        let wireRequest = try buildWireRequest(
            request: request,
            upstreamHost: upstreamHost,
            port: rawPort,
            isHTTPS: isHTTPS
        )

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.connectionTimeout = max(1, Int(ceil(timeoutSeconds)))
        let parameters: NWParameters
        if isHTTPS {
            let tlsOptions = NWProtocolTLS.Options()
            upstreamHost.withCString { cHost in
                sec_protocol_options_set_tls_server_name(tlsOptions.securityProtocolOptions, cHost)
            }
            sec_protocol_options_set_min_tls_protocol_version(tlsOptions.securityProtocolOptions, .TLSv12)
            parameters = NWParameters(tls: tlsOptions, tcp: tcpOptions)
        } else {
            parameters = NWParameters(tls: nil, tcp: tcpOptions)
        }

        let connection = NWConnection(host: NWEndpoint.Host(dialHost), port: nwPort, using: parameters)
        let connId = ObjectIdentifier(connection)
        lock.lock()
        if invalidated {
            lock.unlock()
            throw BrokerError.io("upstream transport has been invalidated")
        }
        activeConnections[connId] = connection
        lock.unlock()

        let semaphore = DispatchSemaphore(value: 0)
        let finishLock = NSLock()
        var finished = false
        var outcome: Result<BrokerUpstreamResponse, Error> = .failure(BrokerError.io("upstream connection closed unexpectedly"))

        let timeoutItem = DispatchWorkItem { [weak self] in
            finishLock.lock()
            guard !finished else {
                finishLock.unlock()
                return
            }
            finished = true
            outcome = .failure(BrokerError.io("upstream request timed out"))
            finishLock.unlock()
            self?.release(connId)
            connection.cancel()
            semaphore.signal()
        }
        queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: timeoutItem)

        func finish(_ result: Result<BrokerUpstreamResponse, Error>) {
            finishLock.lock()
            guard !finished else {
                finishLock.unlock()
                return
            }
            finished = true
            outcome = result
            finishLock.unlock()
            timeoutItem.cancel()
            release(connId)
            connection.cancel()
            semaphore.signal()
        }

        let methodUpper = request.method.uppercased()
        let maxBody = self.maxResponseBodyBytes
        let sendStartedLock = NSLock()
        var sendStarted = false

        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                sendStartedLock.lock()
                if sendStarted {
                    sendStartedLock.unlock()
                    return
                }
                sendStarted = true
                sendStartedLock.unlock()

                connection.send(content: wireRequest, completion: .contentProcessed { sendErr in
                    if let sendErr {
                        finish(.failure(BrokerError.io("upstream send failed: \(sendErr.localizedDescription)")))
                        return
                    }
                    Self.readHTTPResponse(
                        connection: connection,
                        requestMethod: methodUpper,
                        maxBodyBytes: maxBody,
                        finish: finish
                    )
                })
            case let .failed(error):
                finish(.failure(BrokerError.io("upstream connection failed: \(error.localizedDescription)")))
            case .cancelled:
                finish(.failure(BrokerError.io("upstream connection cancelled")))
            default:
                break
            }
        }

        connection.start(queue: queue)
        semaphore.wait()
        return try outcome.get()
    }

    private func release(_ id: ObjectIdentifier) {
        lock.lock()
        activeConnections.removeValue(forKey: id)
        lock.unlock()
    }

    private func buildWireRequest(
        request: BrokerUpstreamRequest,
        upstreamHost: String,
        port: Int,
        isHTTPS: Bool
    ) throws -> Data {
        let components = URLComponents(url: request.url, resolvingAgainstBaseURL: false)
        let rawPath = components?.percentEncodedPath ?? ""
        let pathPart = rawPath.isEmpty ? "/" : rawPath
        let target: String
        if let encodedQuery = components?.percentEncodedQuery {
            target = "\(pathPart)?\(encodedQuery)"
        } else {
            target = pathPart
        }

        let hostHeader: String
        if (isHTTPS && port != 443) || (!isHTTPS && port != 80) {
            hostHeader = "\(upstreamHost):\(port)"
        } else {
            hostHeader = upstreamHost
        }

        let method = request.method.uppercased()
        var head = "\(method) \(target) HTTP/1.1\r\n"
        head += "Host: \(hostHeader)\r\n"
        head += "Connection: close\r\n"
        head += "Accept-Encoding: identity\r\n"

        let managed: Set<String> = ["host", "connection", "accept-encoding", "content-length", "transfer-encoding"]
        for (name, value) in request.headers {
            if managed.contains(name.lowercased()) { continue }
            guard Self.isValidHeaderName(name), Self.isValidHeaderValue(value) else {
                throw BrokerError.io("invalid upstream request header '\(name)'")
            }
            head += "\(name): \(value)\r\n"
        }
        if !request.body.isEmpty || method == "POST" || method == "PUT" || method == "PATCH" {
            head += "Content-Length: \(request.body.count)\r\n"
        }
        head += "\r\n"

        var wire = Data(head.utf8)
        if !request.body.isEmpty {
            wire.append(request.body)
        }
        return wire
    }

    private struct ParsedResponseHead {
        var statusCode: Int
        var reasonPhrase: String
        var headers: [(String, String)]
    }

    private static func readHTTPResponse(
        connection: NWConnection,
        requestMethod: String,
        maxBodyBytes: Int,
        finish: @escaping (Result<BrokerUpstreamResponse, Error>) -> Void
    ) {
        let delimiter = Data([0x0D, 0x0A, 0x0D, 0x0A])

        func pumpHeaders(_ buffer: Data, interimCount: Int) {
            var current = buffer
            var interims = interimCount
            while let headerRange = current.range(of: delimiter) {
                let headLen = current.distance(from: current.startIndex, to: headerRange.lowerBound)
                if headLen > maxResponseHeaderBytes {
                    finish(.failure(BrokerError.io("upstream response headers exceed limit")))
                    return
                }
                let headData = Data(current[..<headerRange.lowerBound])
                let leftover = Data(current[headerRange.upperBound...])
                guard let parsed = parseResponseHead(headData) else {
                    finish(.failure(BrokerError.io("malformed HTTP response from upstream")))
                    return
                }
                if parsed.statusCode >= 100 && parsed.statusCode < 200 && parsed.statusCode != 101 {
                    interims += 1
                    if interims > 5 {
                        finish(.failure(BrokerError.io("too many 1xx interim responses from upstream")))
                        return
                    }
                    current = leftover
                    continue
                }

                // Reject non-identity Content-Encoding so compressed secrets can never bypass scrubbing.
                let encodings = parsed.headers
                    .filter { $0.0.caseInsensitiveCompare("Content-Encoding") == .orderedSame }
                    .flatMap { $0.1.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces).lowercased() } }
                    .filter { !$0.isEmpty }
                if encodings.contains(where: { $0 != "identity" }) {
                    finish(.failure(BrokerError.io("upstream response used unsupported Content-Encoding")))
                    return
                }

                // Responses with no message body (HEAD, 204, 304).
                if requestMethod == "HEAD" || parsed.statusCode == 204 || parsed.statusCode == 304 {
                    finish(.success(BrokerUpstreamResponse(
                        statusCode: parsed.statusCode,
                        reasonPhrase: parsed.reasonPhrase,
                        headers: parsed.headers,
                        body: Data()
                    )))
                    return
                }

                let teValues = parsed.headers
                    .filter { $0.0.caseInsensitiveCompare("Transfer-Encoding") == .orderedSame }
                    .map(\.1)
                let clValues = parsed.headers
                    .filter { $0.0.caseInsensitiveCompare("Content-Length") == .orderedSame }
                    .map(\.1)

                if teValues.count > 1 {
                    finish(.failure(BrokerError.io("multiple Transfer-Encoding headers in upstream response")))
                    return
                }
                if !teValues.isEmpty && !clValues.isEmpty {
                    finish(.failure(BrokerError.io("conflicting Transfer-Encoding and Content-Length in upstream response")))
                    return
                }

                if let te = teValues.first {
                    guard te.trimmingCharacters(in: .whitespaces).lowercased() == "chunked" else {
                        finish(.failure(BrokerError.io("unsupported upstream Transfer-Encoding '\(te)'")))
                        return
                    }
                    readChunkedResponseBody(
                        connection: connection,
                        head: parsed,
                        initial: leftover,
                        maxBodyBytes: maxBodyBytes,
                        finish: finish
                    )
                    return
                }

                if let rawCL = clValues.first {
                    if clValues.count > 1 {
                        finish(.failure(BrokerError.io("multiple Content-Length headers in upstream response")))
                        return
                    }
                    guard !rawCL.isEmpty,
                          rawCL.allSatisfy({ $0 >= "0" && $0 <= "9" }),
                          let expectedLength = Int(rawCL) else {
                        finish(.failure(BrokerError.io("invalid Content-Length in upstream response")))
                        return
                    }
                    if expectedLength > maxBodyBytes {
                        finish(.failure(BrokerError.io("upstream response body exceeds \(maxBodyBytes) byte limit")))
                        return
                    }
                    readFixedLengthResponseBody(
                        connection: connection,
                        head: parsed,
                        initial: leftover,
                        expectedLength: expectedLength,
                        finish: finish
                    )
                    return
                }

                // Close-delimited body (Connection: close).
                readCloseDelimitedResponseBody(
                    connection: connection,
                    head: parsed,
                    initial: leftover,
                    maxBodyBytes: maxBodyBytes,
                    finish: finish
                )
                return
            }

            if current.count > maxResponseHeaderBytes {
                finish(.failure(BrokerError.io("upstream response headers exceed limit")))
                return
            }

            connection.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { content, _, isComplete, error in
                var updated = current
                if let content, !content.isEmpty {
                    updated.append(content)
                }
                if updated.range(of: delimiter) != nil {
                    pumpHeaders(updated, interimCount: interims)
                    return
                }
                if let error {
                    finish(.failure(BrokerError.io("upstream read error: \(error.localizedDescription)")))
                    return
                }
                if isComplete {
                    finish(.failure(BrokerError.io("upstream closed before completing HTTP headers")))
                    return
                }
                pumpHeaders(updated, interimCount: interims)
            }
        }

        pumpHeaders(Data(), interimCount: 0)
    }

    private static func readFixedLengthResponseBody(
        connection: NWConnection,
        head: ParsedResponseHead,
        initial: Data,
        expectedLength: Int,
        finish: @escaping (Result<BrokerUpstreamResponse, Error>) -> Void
    ) {
        if initial.count >= expectedLength {
            finish(.success(BrokerUpstreamResponse(
                statusCode: head.statusCode,
                reasonPhrase: head.reasonPhrase,
                headers: head.headers,
                body: Data(initial.prefix(expectedLength))
            )))
            return
        }

        func pump(_ accumulated: Data) {
            let remaining = expectedLength - accumulated.count
            connection.receive(minimumIncompleteLength: 1, maximumLength: min(remaining, 65_536)) { content, _, isComplete, error in
                var updated = accumulated
                if let content, !content.isEmpty {
                    updated.append(content)
                }
                if updated.count >= expectedLength {
                    finish(.success(BrokerUpstreamResponse(
                        statusCode: head.statusCode,
                        reasonPhrase: head.reasonPhrase,
                        headers: head.headers,
                        body: Data(updated.prefix(expectedLength))
                    )))
                    return
                }
                if let error {
                    finish(.failure(BrokerError.io("upstream body read error: \(error.localizedDescription)")))
                    return
                }
                if isComplete {
                    finish(.failure(BrokerError.io("truncated upstream response body")))
                    return
                }
                pump(updated)
            }
        }

        pump(initial)
    }

    private static func readChunkedResponseBody(
        connection: NWConnection,
        head: ParsedResponseHead,
        initial: Data,
        maxBodyBytes: Int,
        finish: @escaping (Result<BrokerUpstreamResponse, Error>) -> Void
    ) {
        var decoder = IncrementalChunkedDecoder(maxBodyBytes: maxBodyBytes)

        func handle(_ result: IncrementalChunkedDecoder.DecodeResult) -> Bool {
            switch result {
            case let .done(body):
                finish(.success(BrokerUpstreamResponse(
                    statusCode: head.statusCode,
                    reasonPhrase: head.reasonPhrase,
                    headers: head.headers,
                    body: body
                )))
                return true
            case .tooLarge, .budgetExceeded:
                finish(.failure(BrokerError.io("upstream chunked response exceeds \(maxBodyBytes) byte limit")))
                return true
            case let .invalid(reason):
                finish(.failure(BrokerError.io("malformed upstream chunked response: \(reason)")))
                return true
            case .needMore:
                return false
            }
        }

        if handle(decoder.append(initial)) { return }

        func pump() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { content, _, isComplete, error in
                if let content, !content.isEmpty {
                    if handle(decoder.append(content)) { return }
                }
                if let error {
                    finish(.failure(BrokerError.io("upstream chunked read error: \(error.localizedDescription)")))
                    return
                }
                if isComplete {
                    finish(.failure(BrokerError.io("incomplete chunked response from upstream")))
                    return
                }
                pump()
            }
        }

        pump()
    }

    private static func readCloseDelimitedResponseBody(
        connection: NWConnection,
        head: ParsedResponseHead,
        initial: Data,
        maxBodyBytes: Int,
        finish: @escaping (Result<BrokerUpstreamResponse, Error>) -> Void
    ) {
        if initial.count > maxBodyBytes {
            finish(.failure(BrokerError.io("upstream response body exceeds \(maxBodyBytes) byte limit")))
            return
        }

        func pump(_ accumulated: Data) {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { content, _, isComplete, error in
                var updated = accumulated
                if let content, !content.isEmpty {
                    if content.count > maxBodyBytes || updated.count > maxBodyBytes - content.count {
                        finish(.failure(BrokerError.io("upstream response body exceeds \(maxBodyBytes) byte limit")))
                        return
                    }
                    updated.append(content)
                }
                if isComplete {
                    finish(.success(BrokerUpstreamResponse(
                        statusCode: head.statusCode,
                        reasonPhrase: head.reasonPhrase,
                        headers: head.headers,
                        body: updated
                    )))
                    return
                }
                if let error {
                    finish(.failure(BrokerError.io("upstream read error: \(error.localizedDescription)")))
                    return
                }
                pump(updated)
            }
        }

        pump(initial)
    }

    private static func parseResponseHead(_ data: Data) -> ParsedResponseHead? {
        guard hasStrictCRLFAndNoNUL(data),
              let text = String(data: data, encoding: .utf8) else {
            return nil
        }
        let lines = text.components(separatedBy: "\r\n")
        guard let statusLine = lines.first, !statusLine.isEmpty else { return nil }
        let parts = statusLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count >= 2 else { return nil }
        let version = String(parts[0])
        guard version == "HTTP/1.1" || version == "HTTP/1.0" else { return nil }
        let codeStr = String(parts[1])
        guard codeStr.count == 3,
              codeStr.allSatisfy({ $0 >= "0" && $0 <= "9" }),
              let statusCode = Int(codeStr) else {
            return nil
        }
        let reason = parts.count >= 3
            ? String(parts[2])
            : HTTPURLResponse.localizedString(forStatusCode: statusCode)

        var headers: [(String, String)] = []
        for line in lines.dropFirst() {
            if line.isEmpty { continue }
            if line.hasPrefix(" ") || line.hasPrefix("\t") { return nil }
            guard let colon = line.firstIndex(of: ":") else { return nil }
            let name = String(line[..<colon])
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
            guard isValidHeaderName(name), isValidHeaderValue(value) else { return nil }
            headers.append((name, value))
        }
        return ParsedResponseHead(statusCode: statusCode, reasonPhrase: reason, headers: headers)
    }

    internal static func hasStrictCRLFAndNoNUL(_ data: Data) -> Bool {
        let bytes = Array(data)
        for index in 0..<bytes.count {
            let b = bytes[index]
            if b == 0x00 { return false }
            if b == 0x0D {
                guard index + 1 < bytes.count && bytes[index + 1] == 0x0A else { return false }
            } else if b == 0x0A {
                guard index > 0 && bytes[index - 1] == 0x0D else { return false }
            }
        }
        return true
    }

    internal static func isValidHeaderName(_ name: String) -> Bool {
        guard !name.isEmpty else { return false }
        for byte in name.utf8 {
            let isTchar =
                (byte >= 0x41 && byte <= 0x5A) // A-Z
                || (byte >= 0x61 && byte <= 0x7A) // a-z
                || (byte >= 0x30 && byte <= 0x39) // 0-9
                || byte == 0x21 || byte == 0x23 || byte == 0x24 || byte == 0x25
                || byte == 0x26 || byte == 0x27 || byte == 0x2A || byte == 0x2B
                || byte == 0x2D || byte == 0x2E || byte == 0x5E || byte == 0x5F
                || byte == 0x60 || byte == 0x7C || byte == 0x7E
            if !isTchar { return false }
        }
        return true
    }

    internal static func isValidHeaderValue(_ value: String) -> Bool {
        for scalar in value.unicodeScalars {
            if (scalar.value < 0x20 && scalar.value != 0x09) || scalar.value == 0x7F {
                return false
            }
        }
        return true
    }
}

/// Source-compatible alias pointing to the anti-DNS-rebinding direct-IP transport.
public typealias BrokerURLSessionTransport = BrokerDirectIPTransport

// MARK: - Sandbox Environment Helper

/// Generates the zero-secret environment variables injected into a sandboxed
/// child when running with `--network broker`. No real secret ever appears here.
public enum BrokerEnvironment {

    public static func variables(
        port: UInt16,
        phantomToken: String,
        routes: [CredentialRoute]
    ) -> [String: String] {
        let baseURL = "http://127.0.0.1:\(port)"
        let proxyURL = "http://enclave:\(phantomToken)@127.0.0.1:\(port)"

        var env: [String: String] = [
            "ENCLAVE_BROKER_URL": baseURL,
            "ENCLAVE_BROKER_TOKEN": phantomToken,
            "HTTP_PROXY": proxyURL,
            "HTTPS_PROXY": proxyURL,
            "ALL_PROXY": proxyURL,
            "NO_PROXY": "localhost,127.0.0.1",
        ]

        for route in routes {
            let routeBase = "\(baseURL)/u/\(route.name)"
            let normalizedName = route.name
                .uppercased()
                .replacingOccurrences(of: "-", with: "_")
            env["ENCLAVE_ROUTE_\(normalizedName)_URL"] = routeBase

            switch route.name.lowercased() {
            case "openai":
                env["OPENAI_BASE_URL"] = "\(routeBase)/v1"
                env["OPENAI_API_KEY"] = phantomToken
            case "anthropic":
                env["ANTHROPIC_BASE_URL"] = routeBase
                env["ANTHROPIC_API_KEY"] = phantomToken
            case "github":
                env["GITHUB_API_URL"] = routeBase
                env["GH_TOKEN"] = phantomToken
                env["GITHUB_TOKEN"] = phantomToken
            case "gemini", "google":
                env["GEMINI_API_BASE_URL"] = routeBase
                env["GEMINI_API_KEY"] = phantomToken
            default:
                break
            }
        }
        return env
    }
}

// MARK: - Capability Broker

/// Pure-Swift `Network.framework` loopback-only (`127.0.0.1`) Zero-Secret
/// Capability Broker supporting:
/// - **Mode A**: Reverse-proxy credential injection (`<METHOD> /u/<route>/<path>`)
/// - **Mode B**: Strict `CONNECT <host>:<port>` domain-allowlist tunnel with
///   post-DNS SSRF blocking and direct validated-IP dialing.
public final class CapabilityBroker {

    public static let maxConcurrentConnections = 32
    public static let maxHeaderBytes = 32 * 1024
    public static let maxRequestBodyBytes = 10 * 1024 * 1024
    public static let maxResponseBodyBytes = 10 * 1024 * 1024
    public static let connectionReadTimeoutSeconds: TimeInterval = 15.0
    public static let defaultTunnelIdleTimeoutSeconds: TimeInterval = 60.0

    public let policy: EnclavePolicy
    public let phantomToken: String
    public let budgetTracker: BrokerBudgetTracker
    public let requireConnectAuth: Bool
    public let allowedConnectPorts: Set<UInt16>
    public let tunnelIdleTimeoutSeconds: TimeInterval

    public private(set) var port: UInt16 = 0

    private let secretProvider: (_ profile: String, _ keyName: String) -> String?
    private let approvalHandler: (_ route: CredentialRoute, _ method: String, _ path: String) -> Bool
    private let dnsResolver: BrokerSecurity.DNSResolver
    private let upstreamTransport: BrokerUpstreamTransport
    private let ownedDirectTransport: BrokerDirectIPTransport?
    private let auditLog: AuditLog?

    private let queue = DispatchQueue(label: "com.agent-enclave.capability-broker", qos: .userInitiated, attributes: .concurrent)
    private let listenerQueue = DispatchQueue(label: "com.agent-enclave.capability-broker.listener", qos: .userInitiated)
    private let stateLock = NSLock()
    private var listener: NWListener?
    private var activeConnections: [ObjectIdentifier: NWConnection] = [:]
    private var activeUpstreamConnections: [ObjectIdentifier: NWConnection] = [:]
    private var stopped = false

    public init(
        policy: EnclavePolicy,
        phantomToken: String? = nil,
        budgetTracker: BrokerBudgetTracker? = nil,
        requireConnectAuth: Bool = true,
        allowedConnectPorts: Set<UInt16> = [443],
        tunnelIdleTimeoutSeconds: TimeInterval = CapabilityBroker.defaultTunnelIdleTimeoutSeconds,
        auditLog: AuditLog? = nil,
        secretProvider: @escaping (_ profile: String, _ keyName: String) -> String? = { _, _ in nil },
        approvalHandler: @escaping (_ route: CredentialRoute, _ method: String, _ path: String) -> Bool = { _, _, _ in false },
        dnsResolver: BrokerSecurity.DNSResolver? = nil,
        upstreamTransport: BrokerUpstreamTransport? = nil
    ) {
        self.policy = policy
        if let provided = phantomToken,
           !provided.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            self.phantomToken = provided
        } else {
            self.phantomToken = BrokerSecurity.mintPhantomToken()
        }
        self.budgetTracker = budgetTracker ?? BrokerBudgetTracker(budgets: policy.budgets)
        self.requireConnectAuth = requireConnectAuth
        self.allowedConnectPorts = allowedConnectPorts
        self.tunnelIdleTimeoutSeconds = max(1.0, tunnelIdleTimeoutSeconds)
        self.auditLog = auditLog
        self.secretProvider = secretProvider
        self.approvalHandler = approvalHandler
        self.dnsResolver = dnsResolver ?? BrokerSecurity.systemDNSResolve
        if let upstreamTransport {
            self.upstreamTransport = upstreamTransport
            self.ownedDirectTransport = nil
        } else {
            let live = BrokerDirectIPTransport()
            self.ownedDirectTransport = live
            self.upstreamTransport = { try live.send($0) }
        }
    }

    deinit {
        stop()
    }

    // MARK: - Lifecycle

    /// Starts listening strictly on IPv4 loopback (`127.0.0.1`).
    /// Pass `port: 0` for an OS-assigned ephemeral port.
    @discardableResult
    public func start(port requestedPort: UInt16 = 0) throws -> UInt16 {
        try policy.validate()

        stateLock.lock()
        if self.listener != nil {
            stateLock.unlock()
            throw BrokerError.listenerFailed("broker listener is already running")
        }
        stateLock.unlock()

        let parameters = NWParameters.tcp
        parameters.allowLocalEndpointReuse = true
        let nwPort: NWEndpoint.Port
        if requestedPort == 0 {
            nwPort = .any
        } else if let explicit = NWEndpoint.Port(rawValue: requestedPort) {
            nwPort = explicit
        } else {
            throw BrokerError.listenerFailed("invalid port \(requestedPort)")
        }
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: nwPort)

        let listener: NWListener
        do {
            listener = try NWListener(using: parameters)
        } catch {
            throw BrokerError.listenerFailed(error.localizedDescription)
        }

        let readySemaphore = DispatchSemaphore(value: 0)
        var startError: Error?
        var signaled = false
        let signalLock = NSLock()
        func signalOnce(_ error: Error?) {
            signalLock.lock()
            defer { signalLock.unlock() }
            guard !signaled else { return }
            signaled = true
            startError = error
            readySemaphore.signal()
        }

        listener.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                if let bound = listener.port?.rawValue {
                    self?.port = bound
                }
                signalOnce(nil)
            case let .failed(error):
                signalOnce(BrokerError.listenerFailed(error.localizedDescription))
            case .cancelled:
                signalOnce(BrokerError.listenerFailed("listener cancelled"))
            default:
                break
            }
        }

        listener.newConnectionHandler = { [weak self] connection in
            self?.accept(connection)
        }

        stateLock.lock()
        if self.listener != nil {
            stateLock.unlock()
            listener.cancel()
            throw BrokerError.listenerFailed("broker listener is already running")
        }
        self.stopped = false
        self.listener = listener
        stateLock.unlock()

        listener.start(queue: listenerQueue)
        if readySemaphore.wait(timeout: .now() + 5.0) == .timedOut {
            stop()
            throw BrokerError.listenerFailed("timed out waiting for loopback listener")
        }
        if let startError {
            stop()
            throw startError
        }
        guard self.port > 0 else {
            stop()
            throw BrokerError.listenerFailed("listener did not bind a valid loopback port")
        }
        return self.port
    }

    public func stop() {
        stateLock.lock()
        if stopped {
            stateLock.unlock()
            return
        }
        stopped = true
        let activeListener = listener
        listener = nil
        let connections = Array(activeConnections.values)
        activeConnections.removeAll()
        let upstreams = Array(activeUpstreamConnections.values)
        activeUpstreamConnections.removeAll()
        stateLock.unlock()

        activeListener?.cancel()
        for connection in connections {
            connection.cancel()
        }
        for upstream in upstreams {
            upstream.cancel()
        }
        ownedDirectTransport?.invalidate()
    }

    // MARK: - Connection Management

    private func accept(_ connection: NWConnection) {
        let id = ObjectIdentifier(connection)
        stateLock.lock()
        if stopped || activeConnections.count >= Self.maxConcurrentConnections {
            stateLock.unlock()
            connection.cancel()
            return
        }
        activeConnections[id] = connection
        stateLock.unlock()

        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled:
                self?.release(connection)
            default:
                break
            }
        }
        connection.start(queue: queue)
        readHTTPRequestHeaders(connection: connection, buffer: Data())
    }

    private func release(_ connection: NWConnection) {
        let id = ObjectIdentifier(connection)
        stateLock.lock()
        activeConnections.removeValue(forKey: id)
        stateLock.unlock()
    }

    private func registerUpstream(_ connection: NWConnection) -> Bool {
        let id = ObjectIdentifier(connection)
        stateLock.lock()
        defer { stateLock.unlock() }
        guard !stopped else { return false }
        activeUpstreamConnections[id] = connection
        return true
    }

    private func releaseUpstream(_ connection: NWConnection) {
        let id = ObjectIdentifier(connection)
        stateLock.lock()
        activeUpstreamConnections.removeValue(forKey: id)
        stateLock.unlock()
    }

    private func close(_ connection: NWConnection) {
        release(connection)
        connection.cancel()
    }

    // MARK: - HTTP Request Parsing

    private struct ParsedHTTPHead {
        var method: String
        var target: String
        var version: String
        var headers: [(String, String)]
        var bodyPrefix: Data

        func values(named name: String) -> [String] {
            headers.filter { $0.0.caseInsensitiveCompare(name) == .orderedSame }.map(\.1)
        }

        func firstValue(named name: String) -> String? {
            values(named: name).first
        }
    }

    private func readHTTPRequestHeaders(connection: NWConnection, buffer initialBuffer: Data) {
        let timeoutItem = DispatchWorkItem { [weak self] in
            self?.close(connection)
        }
        queue.asyncAfter(deadline: .now() + Self.connectionReadTimeoutSeconds, execute: timeoutItem)

        func pump(_ accumulated: Data) {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { [weak self] content, _, isComplete, error in
                guard let self else {
                    timeoutItem.cancel()
                    connection.cancel()
                    return
                }
                if error != nil {
                    timeoutItem.cancel()
                    self.close(connection)
                    return
                }
                var updated = accumulated
                if let content, !content.isEmpty {
                    updated.append(content)
                }

                let delimiter = Data([0x0D, 0x0A, 0x0D, 0x0A])
                if let headerRange = updated.range(of: delimiter) {
                    if headerRange.lowerBound > Self.maxHeaderBytes {
                        timeoutItem.cancel()
                        self.auditRequest(route: "-", method: "-", path: "-", status: 431, bytes: updated.count, decision: "deny", reason: "headers_too_large")
                        self.sendSimpleResponse(
                            connection,
                            status: 431,
                            reason: "Request Header Fields Too Large",
                            body: "request headers exceed limit\n"
                        )
                        return
                    }
                    let headData = Data(updated[..<headerRange.lowerBound])
                    let leftover = Data(updated[headerRange.upperBound...])
                    guard let head = self.parseHTTPHead(headData, bodyPrefix: leftover) else {
                        timeoutItem.cancel()
                        self.auditRequest(route: "-", method: "-", path: "-", status: 400, bytes: headData.count, decision: "deny", reason: "malformed_http_request")
                        self.sendSimpleResponse(connection, status: 400, reason: "Bad Request", body: "malformed HTTP request\n")
                        return
                    }
                    if head.method == "CONNECT" {
                        timeoutItem.cancel()
                        self.handleConnect(connection: connection, head: head)
                    } else {
                        self.readBodyAndHandleReverseProxy(connection: connection, head: head, timeoutItem: timeoutItem)
                    }
                    return
                }

                if updated.count > Self.maxHeaderBytes {
                    timeoutItem.cancel()
                    self.auditRequest(route: "-", method: "-", path: "-", status: 431, bytes: updated.count, decision: "deny", reason: "headers_too_large")
                    self.sendSimpleResponse(
                        connection,
                        status: 431,
                        reason: "Request Header Fields Too Large",
                        body: "request headers exceed limit\n"
                    )
                    return
                }
                if isComplete {
                    timeoutItem.cancel()
                    self.close(connection)
                    return
                }
                pump(updated)
            }
        }

        pump(initialBuffer)
    }

    private func parseHTTPHead(_ data: Data, bodyPrefix: Data) -> ParsedHTTPHead? {
        // Reject bare CR, bare LF, and NUL bytes to prevent HTTP/1.1 smuggling.
        guard BrokerDirectIPTransport.hasStrictCRLFAndNoNUL(data),
              let text = String(data: data, encoding: .utf8) else {
            return nil
        }
        let lines = text.components(separatedBy: "\r\n")
        guard let requestLine = lines.first, !requestLine.isEmpty else { return nil }
        let parts = requestLine.split(separator: " ", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return nil }
        let method = String(parts[0])
        let target = String(parts[1])
        let version = String(parts[2])
        guard !method.isEmpty,
              method.allSatisfy({ $0 >= "A" && $0 <= "Z" }),
              !target.isEmpty,
              target.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F }),
              version == "HTTP/1.1" || version == "HTTP/1.0" else {
            return nil
        }

        var headers: [(String, String)] = []
        for line in lines.dropFirst() {
            if line.isEmpty { continue }
            // Reject obs-fold (leading whitespace) to prevent header smuggling.
            if line.hasPrefix(" ") || line.hasPrefix("\t") { return nil }
            guard let colon = line.firstIndex(of: ":") else { return nil }
            let name = String(line[..<colon])
            let rawValue = String(line[line.index(after: colon)...])
            // Strict RFC 7230 tchar header name and control-free header value.
            guard BrokerDirectIPTransport.isValidHeaderName(name),
                  BrokerDirectIPTransport.isValidHeaderValue(rawValue) else {
                return nil
            }
            let value = rawValue.trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
            headers.append((name, value))
        }
        return ParsedHTTPHead(
            method: method,
            target: target,
            version: version,
            headers: headers,
            bodyPrefix: bodyPrefix
        )
    }

    // MARK: - Mode A: Reverse-Proxy Credential Injection

    private func readBodyAndHandleReverseProxy(
        connection: NWConnection,
        head: ParsedHTTPHead,
        timeoutItem: DispatchWorkItem
    ) {
        // Authenticate BEFORE buffering any request body so unauthenticated
        // callers cannot force large allocations or burn session budgets.
        guard verifyPhantomToken(in: head, allowProxyBasic: true) else {
            timeoutItem.cancel()
            auditRequest(route: "-", method: head.method, path: head.target, status: 401, bytes: 0, decision: "deny", reason: "unauthorized")
            sendSimpleResponse(connection, status: 401, reason: "Unauthorized", body: "invalid or missing enclave phantom token\n")
            return
        }

        let contentLengthValues = head.values(named: "Content-Length")
        let transferEncodings = head.values(named: "Transfer-Encoding")

        // Anti-request-smuggling: reject conflicting, duplicate, or dual CL + TE framing.
        if contentLengthValues.count > 1 {
            timeoutItem.cancel()
            auditRequest(route: "-", method: head.method, path: head.target, status: 400, bytes: 0, decision: "deny", reason: "multiple_content_length")
            sendSimpleResponse(connection, status: 400, reason: "Bad Request", body: "multiple Content-Length headers rejected\n")
            return
        }
        if transferEncodings.count > 1 {
            timeoutItem.cancel()
            auditRequest(route: "-", method: head.method, path: head.target, status: 400, bytes: 0, decision: "deny", reason: "multiple_transfer_encoding")
            sendSimpleResponse(connection, status: 400, reason: "Bad Request", body: "multiple Transfer-Encoding headers rejected\n")
            return
        }
        if !contentLengthValues.isEmpty && !transferEncodings.isEmpty {
            timeoutItem.cancel()
            auditRequest(route: "-", method: head.method, path: head.target, status: 400, bytes: 0, decision: "deny", reason: "cl_te_conflict")
            sendSimpleResponse(connection, status: 400, reason: "Bad Request", body: "Content-Length with Transfer-Encoding rejected\n")
            return
        }

        let overheadBytes = clientRequestOverheadBytes(for: head)

        if let te = transferEncodings.first {
            if te.trimmingCharacters(in: CharacterSet(charactersIn: " \t")).lowercased() != "chunked" {
                timeoutItem.cancel()
                auditRequest(route: "-", method: head.method, path: head.target, status: 501, bytes: 0, decision: "deny", reason: "unsupported_transfer_encoding")
                sendSimpleResponse(connection, status: 501, reason: "Not Implemented", body: "unsupported Transfer-Encoding\n")
                return
            }
            readChunkedBody(
                connection: connection,
                head: head,
                buffer: head.bodyPrefix,
                overheadBytes: overheadBytes,
                timeoutItem: timeoutItem
            )
            return
        }

        guard let rawCL = contentLengthValues.first else {
            timeoutItem.cancel()
            handleReverseProxy(connection: connection, head: head, body: Data())
            return
        }
        // Strict ASCII digits only (reject `+10`, `-0`, whitespace, overflow).
        guard !rawCL.isEmpty,
              rawCL.allSatisfy({ $0 >= "0" && $0 <= "9" }),
              let expectedLength = Int(rawCL) else {
            timeoutItem.cancel()
            auditRequest(route: "-", method: head.method, path: head.target, status: 400, bytes: 0, decision: "deny", reason: "invalid_content_length")
            sendSimpleResponse(connection, status: 400, reason: "Bad Request", body: "invalid Content-Length\n")
            return
        }
        if expectedLength > Self.maxRequestBodyBytes {
            timeoutItem.cancel()
            auditRequest(route: "-", method: head.method, path: head.target, status: 413, bytes: expectedLength, decision: "deny", reason: "payload_too_large")
            sendSimpleResponse(connection, status: 413, reason: "Payload Too Large", body: "request body exceeds broker limit\n")
            return
        }
        let remainingEgress = budgetTracker.remainingEgressBytes
        if overheadBytes > remainingEgress || expectedLength > remainingEgress - overheadBytes {
            timeoutItem.cancel()
            budgetTracker.trip(reason: "max egress bytes exceeded (\(policy.budgets.maxEgressBytes))")
            auditRequest(route: "-", method: head.method, path: head.target, status: 429, bytes: expectedLength + overheadBytes, decision: "deny", reason: "egress_budget_exceeded")
            sendSimpleResponse(connection, status: 429, reason: "Too Many Requests", body: "request body exceeds remaining session egress budget\n")
            return
        }

        if head.bodyPrefix.count >= expectedLength {
            timeoutItem.cancel()
            let body = Data(head.bodyPrefix.prefix(expectedLength))
            handleReverseProxy(connection: connection, head: head, body: body)
            return
        }

        func pumpBody(_ accumulated: Data) {
            let remaining = expectedLength - accumulated.count
            connection.receive(minimumIncompleteLength: 1, maximumLength: min(remaining, 65_536)) { [weak self] content, _, isComplete, error in
                guard let self else {
                    timeoutItem.cancel()
                    connection.cancel()
                    return
                }
                if error != nil {
                    timeoutItem.cancel()
                    self.close(connection)
                    return
                }
                var updated = accumulated
                if let content, !content.isEmpty {
                    updated.append(content)
                }
                if updated.count >= expectedLength {
                    timeoutItem.cancel()
                    let body = Data(updated.prefix(expectedLength))
                    self.handleReverseProxy(connection: connection, head: head, body: body)
                    return
                }
                if isComplete {
                    timeoutItem.cancel()
                    self.auditRequest(route: "-", method: head.method, path: head.target, status: 400, bytes: updated.count, decision: "deny", reason: "truncated_request_body")
                    self.sendSimpleResponse(connection, status: 400, reason: "Bad Request", body: "truncated request body\n")
                    return
                }
                pumpBody(updated)
            }
        }

        pumpBody(head.bodyPrefix)
    }

    private func readChunkedBody(
        connection: NWConnection,
        head: ParsedHTTPHead,
        buffer initial: Data,
        overheadBytes: Int,
        timeoutItem: DispatchWorkItem
    ) {
        let remainingEgress = budgetTracker.remainingEgressBytes
        if overheadBytes > remainingEgress {
            timeoutItem.cancel()
            budgetTracker.trip(reason: "max egress bytes exceeded (\(policy.budgets.maxEgressBytes))")
            auditRequest(route: "-", method: head.method, path: head.target, status: 429, bytes: overheadBytes, decision: "deny", reason: "egress_budget_exceeded")
            sendSimpleResponse(connection, status: 429, reason: "Too Many Requests", body: "request exceeds remaining session egress budget\n")
            return
        }
        var decoder = IncrementalChunkedDecoder(
            maxBodyBytes: Self.maxRequestBodyBytes,
            maxBudgetBytes: remainingEgress - overheadBytes
        )

        func handleResult(_ result: IncrementalChunkedDecoder.DecodeResult) -> Bool {
            switch result {
            case let .done(decoded):
                timeoutItem.cancel()
                handleReverseProxy(connection: connection, head: head, body: decoded)
                return true
            case .tooLarge:
                timeoutItem.cancel()
                auditRequest(route: "-", method: head.method, path: head.target, status: 413, bytes: 0, decision: "deny", reason: "chunked_payload_too_large")
                sendSimpleResponse(connection, status: 413, reason: "Payload Too Large", body: "chunked body exceeds broker limit\n")
                return true
            case .budgetExceeded:
                timeoutItem.cancel()
                budgetTracker.trip(reason: "max egress bytes exceeded (\(policy.budgets.maxEgressBytes))")
                auditRequest(route: "-", method: head.method, path: head.target, status: 429, bytes: overheadBytes, decision: "deny", reason: "egress_budget_exceeded")
                sendSimpleResponse(connection, status: 429, reason: "Too Many Requests", body: "chunked body exceeds remaining session egress budget\n")
                return true
            case let .invalid(detail):
                timeoutItem.cancel()
                auditRequest(route: "-", method: head.method, path: head.target, status: 400, bytes: 0, decision: "deny", reason: "invalid_chunked_body:\(detail)")
                sendSimpleResponse(connection, status: 400, reason: "Bad Request", body: "invalid chunked request body\n")
                return true
            case .needMore:
                return false
            }
        }

        if handleResult(decoder.append(initial)) { return }

        func pump() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [weak self] content, _, isComplete, error in
                guard let self else {
                    timeoutItem.cancel()
                    connection.cancel()
                    return
                }
                if let content, !content.isEmpty {
                    if handleResult(decoder.append(content)) { return }
                }
                if error != nil {
                    timeoutItem.cancel()
                    self.close(connection)
                    return
                }
                if isComplete {
                    timeoutItem.cancel()
                    self.auditRequest(route: "-", method: head.method, path: head.target, status: 400, bytes: 0, decision: "deny", reason: "incomplete_chunked_body")
                    self.sendSimpleResponse(connection, status: 400, reason: "Bad Request", body: "incomplete chunked body\n")
                    return
                }
                pump()
            }
        }

        pump()
    }

    private func clientForwardedHeaders(for head: ParsedHTTPHead, routeHeaderName: String?) -> [(String, String)] {
        let connectionTokens = Set(
            head.values(named: "Connection")
                .flatMap { $0.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces).lowercased() } }
        )
        var strippedNames = Self.hopByHopHeaders
            .union(connectionTokens)
            .union(["host", "authorization", "x-api-key", "content-length", "accept-encoding"])
        if let routeHeaderName {
            strippedNames.insert(routeHeaderName.lowercased())
        }
        var forwarded: [(String, String)] = []
        for (name, value) in head.headers {
            guard !strippedNames.contains(name.lowercased()) else { continue }
            forwarded.append((name, value))
        }
        return forwarded
    }

    private func serializedHeaderByteCount(_ headers: [(String, String)]) -> Int {
        var total = 0
        for (name, value) in headers {
            total += name.utf8.count + 2 + value.utf8.count + 2
        }
        return total
    }

    private func clientRequestOverheadBytes(for head: ParsedHTTPHead, routeHeaderName: String? = nil) -> Int {
        let forwarded = clientForwardedHeaders(for: head, routeHeaderName: routeHeaderName)
        return head.target.utf8.count + serializedHeaderByteCount(forwarded)
    }

    private func handleReverseProxy(connection: NWConnection, head: ParsedHTTPHead, body: Data) {
        // 1. Constant-time phantom token verification FIRST so unauthenticated
        //    callers cannot burn session budgets.
        guard verifyPhantomToken(in: head, allowProxyBasic: true) else {
            auditRequest(route: "-", method: head.method, path: head.target, status: 401, bytes: 0, decision: "deny", reason: "unauthorized")
            sendSimpleResponse(connection, status: 401, reason: "Unauthorized", body: "invalid or missing enclave phantom token\n")
            return
        }

        // 2. Parse `/u/<routeName>[/<restPath>]`.
        guard let (routeName, rawRestPath) = parseReverseProxyTarget(head.target) else {
            auditRequest(route: "-", method: head.method, path: head.target, status: 403, bytes: 0, decision: "deny", reason: "invalid_route_prefix")
            sendSimpleResponse(connection, status: 403, reason: "Forbidden", body: "broker requests must target /u/<route>/<path>\n")
            return
        }

        // 3. Look up route in signed/loaded policy.
        guard let route = policy.credentials.first(where: { $0.name == routeName }) else {
            auditRequest(route: routeName, method: head.method, path: rawRestPath, status: 403, bytes: 0, decision: "deny", reason: "unknown_route")
            sendSimpleResponse(connection, status: 403, reason: "Forbidden", body: "unknown credential route '\(routeName)'\n")
            return
        }

        // 4. Enforce allowed HTTP methods.
        let upperMethod = head.method.uppercased()
        guard route.allowedMethods.contains(where: { $0.uppercased() == upperMethod }) else {
            auditRequest(route: route.name, method: upperMethod, path: rawRestPath, status: 403, bytes: 0, decision: "deny", reason: "method_not_allowed")
            sendSimpleResponse(connection, status: 403, reason: "Forbidden", body: "method '\(upperMethod)' not allowed on route '\(route.name)'\n")
            return
        }

        // 5. Strict path normalization & prefix check (rejects .., ..;, %2e, %25, %2f, //, \, \0, @, CRLF).
        guard let normalized = BrokerSecurity.validateAndNormalizeRoutePath(rawRestPath),
              BrokerSecurity.pathMatchesPrefixes(normalized.pathOnly, allowedPrefixes: route.allowedPathPrefixes) else {
            auditRequest(route: route.name, method: upperMethod, path: rawRestPath, status: 403, bytes: 0, decision: "deny", reason: "path_not_allowed")
            sendSimpleResponse(connection, status: 403, reason: "Forbidden", body: "path not allowed on route '\(route.name)'\n")
            return
        }

        // 6. Fast-fail if circuit breaker is already tripped or session expired
        //    before prompting Touch ID.
        if case let .failure(budgetError) = budgetTracker.checkNotTrippedOrExpired() {
            auditRequest(route: route.name, method: upperMethod, path: normalized.pathOnly, status: 429, bytes: 0, decision: "deny", reason: budgetError.description)
            sendSimpleResponse(connection, status: 429, reason: "Too Many Requests", body: "\(budgetError.description)\n")
            return
        }

        // 7. Touch ID / approval check BEFORE charging egress budget (passes
        //    fullPath including query string so the human sees exact parameters).
        if route.requireTouchID {
            guard approvalHandler(route, upperMethod, normalized.fullPath) else {
                auditRequest(route: route.name, method: upperMethod, path: normalized.pathOnly, status: 403, bytes: 0, decision: "deny", reason: "touchid_denied")
                sendSimpleResponse(connection, status: 403, reason: "Forbidden", body: "Touch ID approval denied for route '\(route.name)'\n")
                return
            }
        }

        // 8. Compute client-controlled egress bytes (target + forwarded headers + body)
        //    and atomically charge session budgets.
        var forwardedHeaders = clientForwardedHeaders(for: head, routeHeaderName: route.headerName)
        let forwardedHeaderBytes = serializedHeaderByteCount(forwardedHeaders)
        let totalEgressBytes = head.target.utf8.count + forwardedHeaderBytes + body.count
        if case let .failure(budgetError) = budgetTracker.checkAndRecordCall(egressBytes: totalEgressBytes) {
            auditRequest(route: route.name, method: upperMethod, path: normalized.pathOnly, status: 429, bytes: totalEgressBytes, decision: "deny", reason: budgetError.description)
            sendSimpleResponse(connection, status: 429, reason: "Too Many Requests", body: "\(budgetError.description)\n")
            return
        }

        // 9. Resolve real secret strictly in memory (never leaves the broker).
        guard let realSecret = secretProvider(route.secretProfile, route.secretKey), !realSecret.isEmpty else {
            auditRequest(route: route.name, method: upperMethod, path: normalized.pathOnly, status: 502, bytes: 0, decision: "deny", reason: "secret_unavailable")
            sendSimpleResponse(connection, status: 502, reason: "Bad Gateway", body: "credential for route '\(route.name)' is unavailable\n")
            return
        }

        // 10. Validate upstream origin & post-DNS SSRF check.
        guard let originComponents = URLComponents(string: route.upstreamOrigin),
              originComponents.scheme?.lowercased() == "https",
              let upstreamHost = originComponents.host,
              EnclavePolicy.isValidHostname(upstreamHost) else {
            auditRequest(route: route.name, method: upperMethod, path: normalized.pathOnly, status: 403, bytes: 0, decision: "deny", reason: "invalid_upstream_origin")
            sendSimpleResponse(connection, status: 403, reason: "Forbidden", body: "invalid upstream origin\n")
            return
        }
        let upstreamPort = UInt16(originComponents.port ?? 443)
        let resolved: (ip: String, family: Int32)
        do {
            resolved = try BrokerSecurity.resolveAndValidatePublicHost(upstreamHost, port: upstreamPort, resolver: dnsResolver)
        } catch {
            auditRequest(route: route.name, method: upperMethod, path: normalized.pathOnly, status: 403, bytes: 0, decision: "deny", reason: "\(error)")
            sendSimpleResponse(connection, status: 403, reason: "Forbidden", body: "\(error)\n")
            return
        }

        let trimmedOrigin = route.upstreamOrigin.hasSuffix("/")
            ? String(route.upstreamOrigin.dropLast())
            : route.upstreamOrigin
        guard let upstreamURL = URL(string: trimmedOrigin + normalized.fullPath),
              upstreamURL.scheme?.lowercased() == "https",
              upstreamURL.host?.lowercased() == upstreamHost.lowercased() else {
            auditRequest(route: route.name, method: upperMethod, path: normalized.pathOnly, status: 403, bytes: 0, decision: "deny", reason: "upstream_url_mismatch")
            sendSimpleResponse(connection, status: 403, reason: "Forbidden", body: "constructed upstream URL failed validation\n")
            return
        }

        // 11. Inject real credential and request uncompressed identity responses.
        forwardedHeaders.append(("Accept-Encoding", "identity"))
        forwardedHeaders.append((route.headerName, route.headerPrefix + realSecret))

        let upstreamRequest = BrokerUpstreamRequest(
            method: upperMethod,
            url: upstreamURL,
            headers: forwardedHeaders,
            body: body,
            resolvedIP: resolved.ip
        )

        // 12. Forward upstream directly to validated IP (redirects disabled).
        let response: BrokerUpstreamResponse
        do {
            response = try upstreamTransport(upstreamRequest)
        } catch {
            let tripped = budgetTracker.recordError(detail: "upstream transport failure")
            if tripped {
                auditCircuitBreaker(context: "\(upperMethod) /u/\(route.name)\(normalized.pathOnly)")
            }
            auditRequest(route: route.name, method: upperMethod, path: normalized.pathOnly, status: 502, bytes: 0, decision: "deny", reason: "upstream_error")
            sendSimpleResponse(connection, status: 502, reason: "Bad Gateway", body: "upstream request failed\n")
            return
        }

        // Reject any non-identity Content-Encoding so compressed secrets can never bypass scrubbing.
        let responseEncodings = response.headers
            .filter { $0.0.caseInsensitiveCompare("Content-Encoding") == .orderedSame }
            .flatMap { $0.1.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces).lowercased() } }
            .filter { !$0.isEmpty }
        if responseEncodings.contains(where: { $0 != "identity" }) {
            let tripped = budgetTracker.recordError(detail: "unsupported upstream Content-Encoding")
            if tripped {
                auditCircuitBreaker(context: "\(upperMethod) /u/\(route.name)\(normalized.pathOnly)")
            }
            auditRequest(route: route.name, method: upperMethod, path: normalized.pathOnly, status: 502, bytes: 0, decision: "deny", reason: "unsupported_content_encoding")
            sendSimpleResponse(connection, status: 502, reason: "Bad Gateway", body: "upstream response used unsupported Content-Encoding\n")
            return
        }

        if response.body.count > Self.maxResponseBodyBytes {
            let tripped = budgetTracker.recordError(detail: "upstream response exceeded byte cap")
            if tripped {
                auditCircuitBreaker(context: "\(upperMethod) /u/\(route.name)\(normalized.pathOnly)")
            }
            auditRequest(route: route.name, method: upperMethod, path: normalized.pathOnly, status: 502, bytes: response.body.count, decision: "deny", reason: "response_too_large")
            sendSimpleResponse(connection, status: 502, reason: "Bad Gateway", body: "upstream response body exceeds broker limit\n")
            return
        }

        if response.statusCode >= 500 {
            let tripped = budgetTracker.recordError(detail: "upstream HTTP \(response.statusCode)")
            if tripped {
                auditCircuitBreaker(context: "\(upperMethod) /u/\(route.name)\(normalized.pathOnly)")
            }
        } else {
            budgetTracker.recordSuccess()
        }

        // 13. Scrub real secret AND prefixed credential (raw, JSON-escaped, URL-encoded, Base64, Base64URL).
        var secretsToScrub = [realSecret]
        if !route.headerPrefix.isEmpty {
            secretsToScrub.append(route.headerPrefix + realSecret)
        }
        let scrubbedBody = BrokerSecurity.scrubSecrets(response.body, secrets: secretsToScrub)
        let scrubbedReasonData = BrokerSecurity.scrubSecrets(Data(sanitizeHeaderLine(response.reasonPhrase).utf8), secrets: secretsToScrub)
        let scrubbedReason = String(data: scrubbedReasonData, encoding: .utf8) ?? "OK"

        var outHeaders: [(String, String)] = []
        for (name, value) in response.headers {
            let lower = name.lowercased()
            if Self.hopByHopHeaders.contains(lower) || lower == "content-length" {
                continue
            }
            let safeName = sanitizeHeaderLine(name)
            guard !safeName.isEmpty else { continue }
            let scrubbedValData = BrokerSecurity.scrubSecrets(Data(sanitizeHeaderLine(value).utf8), secrets: secretsToScrub)
            let scrubbedVal = String(data: scrubbedValData, encoding: .utf8) ?? ""
            outHeaders.append((safeName, scrubbedVal))
        }
        outHeaders.append(("Content-Length", "\(scrubbedBody.count)"))
        outHeaders.append(("Connection", "close"))

        auditRequest(
            route: route.name,
            method: upperMethod,
            path: normalized.pathOnly,
            status: response.statusCode,
            bytes: totalEgressBytes + scrubbedBody.count,
            decision: "allow",
            reason: "http:\(response.statusCode)"
        )

        sendRawResponse(
            connection,
            status: response.statusCode,
            reason: scrubbedReason,
            headers: outHeaders,
            body: scrubbedBody
        )
    }

    // MARK: - Mode B: Strict CONNECT Tunnel

    private func handleConnect(connection: NWConnection, head: ParsedHTTPHead) {
        if requireConnectAuth {
            guard verifyConnectAuth(in: head) else {
                auditConnect(host: head.target, port: 0, decision: "deny", reason: "proxy_auth_required")
                sendRawResponse(
                    connection,
                    status: 407,
                    reason: "Proxy Authentication Required",
                    headers: [
                        ("Proxy-Authenticate", "Basic realm=\"agent-enclave\""),
                        ("Content-Type", "text/plain; charset=utf-8"),
                        ("Content-Length", "30"),
                        ("Connection", "close"),
                    ],
                    body: Data("proxy authentication required\n".utf8)
                )
                return
            }
        }

        // Parse `<host>:<port>` (rejecting brackets/IPs/missing port).
        guard let (host, targetPort) = parseConnectTarget(head.target) else {
            auditConnect(host: head.target, port: 0, decision: "deny", reason: "invalid_connect_target")
            sendSimpleResponse(connection, status: 403, reason: "Forbidden", body: "invalid CONNECT target\n")
            return
        }

        guard allowedConnectPorts.contains(targetPort) else {
            auditConnect(host: host, port: targetPort, decision: "deny", reason: "port_not_allowed")
            sendSimpleResponse(connection, status: 403, reason: "Forbidden", body: "CONNECT port \(targetPort) is not allowed\n")
            return
        }

        // Bare hostname only (rejects raw IPv4/IPv6 literals, wildcards, localhost, .local).
        guard EnclavePolicy.isValidHostname(host) else {
            auditConnect(host: host, port: targetPort, decision: "deny", reason: "invalid_host")
            sendSimpleResponse(connection, status: 403, reason: "Forbidden", body: "CONNECT host '\(host)' is not a valid public hostname\n")
            return
        }

        // Exact case-insensitive allowlist match.
        guard policy.network.allowedHosts.contains(where: { $0.caseInsensitiveCompare(host) == .orderedSame }) else {
            auditConnect(host: host, port: targetPort, decision: "deny", reason: "host_not_allowed")
            sendSimpleResponse(connection, status: 403, reason: "Forbidden", body: "host '\(host)' is not in policy.network.allowedHosts\n")
            return
        }

        // Post-DNS SSRF blocking: reject if ANY resolved IP is private/reserved.
        let resolved: (ip: String, family: Int32)
        do {
            resolved = try BrokerSecurity.resolveAndValidatePublicHost(host, port: targetPort, resolver: dnsResolver)
        } catch {
            auditConnect(host: host, port: targetPort, decision: "deny", reason: "\(error)")
            sendSimpleResponse(connection, status: 403, reason: "Forbidden", body: "\(error)\n")
            return
        }

        // Session budget check.
        if case let .failure(budgetError) = budgetTracker.checkAndRecordCall(egressBytes: 0) {
            auditConnect(host: host, port: targetPort, decision: "deny", reason: budgetError.description)
            sendSimpleResponse(connection, status: 429, reason: "Too Many Requests", body: "\(budgetError.description)\n")
            return
        }

        guard let nwPort = NWEndpoint.Port(rawValue: targetPort) else {
            sendSimpleResponse(connection, status: 403, reason: "Forbidden", body: "invalid port\n")
            return
        }

        // Connect directly to the validated public IP (anti-DNS-rebinding).
        let upstream = NWConnection(host: NWEndpoint.Host(resolved.ip), port: nwPort, using: .tcp)
        guard registerUpstream(upstream) else {
            sendSimpleResponse(connection, status: 503, reason: "Service Unavailable", body: "broker is stopping\n")
            return
        }

        enum ConnectState { case pending, established, terminated }
        let establishedLock = NSLock()
        var connectState = ConnectState.pending

        let connectTimeout = DispatchWorkItem { [weak self] in
            establishedLock.lock()
            guard connectState == .pending else {
                establishedLock.unlock()
                return
            }
            connectState = .terminated
            establishedLock.unlock()

            self?.releaseUpstream(upstream)
            upstream.cancel()
            if let self {
                let tripped = self.budgetTracker.recordError(detail: "CONNECT upstream timed out")
                if tripped {
                    self.auditCircuitBreaker(context: "CONNECT \(host):\(targetPort)")
                }
                self.auditConnect(host: host, port: targetPort, decision: "deny", reason: "upstream_connect_timeout")
                self.sendSimpleResponse(connection, status: 504, reason: "Gateway Timeout", body: "upstream connect timed out\n")
            }
        }
        queue.asyncAfter(deadline: .now() + Self.connectionReadTimeoutSeconds, execute: connectTimeout)

        upstream.stateUpdateHandler = { [weak self] state in
            guard let self else {
                connectTimeout.cancel()
                upstream.cancel()
                return
            }
            switch state {
            case .ready:
                establishedLock.lock()
                guard connectState == .pending else {
                    establishedLock.unlock()
                    return
                }
                connectState = .established
                establishedLock.unlock()
                connectTimeout.cancel()

                self.auditConnect(host: host, port: targetPort, decision: "allow", reason: "ip:\(resolved.ip)")
                let response = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
                connection.send(content: response, completion: .contentProcessed { sendErr in
                    if sendErr != nil {
                        self.releaseUpstream(upstream)
                        upstream.cancel()
                        self.close(connection)
                        return
                    }
                    if !head.bodyPrefix.isEmpty {
                        guard self.budgetTracker.recordEgressBytes(head.bodyPrefix.count) else {
                            self.auditConnect(host: host, port: targetPort, decision: "deny", reason: "tunnel_egress_budget_exceeded")
                            self.releaseUpstream(upstream)
                            upstream.cancel()
                            self.close(connection)
                            return
                        }
                        upstream.send(content: head.bodyPrefix, completion: .idempotent)
                    }
                    self.bridgeTunnel(client: connection, upstream: upstream, host: host, port: targetPort)
                })

            case .failed:
                establishedLock.lock()
                let previous = connectState
                connectState = .terminated
                establishedLock.unlock()
                connectTimeout.cancel()
                self.releaseUpstream(upstream)
                upstream.cancel()
                if previous == .pending {
                    let tripped = self.budgetTracker.recordError(detail: "CONNECT upstream failed")
                    if tripped {
                        self.auditCircuitBreaker(context: "CONNECT \(host):\(targetPort)")
                    }
                    self.auditConnect(host: host, port: targetPort, decision: "deny", reason: "upstream_connect_failed")
                    self.sendSimpleResponse(connection, status: 502, reason: "Bad Gateway", body: "failed to connect to upstream\n")
                } else if previous == .established {
                    self.close(connection)
                }

            case .cancelled:
                establishedLock.lock()
                let previous = connectState
                connectState = .terminated
                establishedLock.unlock()
                connectTimeout.cancel()
                self.releaseUpstream(upstream)
                if previous != .terminated {
                    self.close(connection)
                }

            default:
                break
            }
        }
        upstream.start(queue: queue)
    }

    private func bridgeTunnel(client: NWConnection, upstream: NWConnection, host: String, port targetPort: UInt16) {
        let tunnelLock = NSLock()
        var tornDown = false
        var idleWorkItem: DispatchWorkItem?
        var sessionWorkItem: DispatchWorkItem?

        func teardown(reason: String?) {
            tunnelLock.lock()
            if tornDown {
                tunnelLock.unlock()
                return
            }
            tornDown = true
            let idle = idleWorkItem
            idleWorkItem = nil
            let sessionTimer = sessionWorkItem
            sessionWorkItem = nil
            tunnelLock.unlock()

            idle?.cancel()
            sessionTimer?.cancel()
            if let reason {
                auditConnect(host: host, port: targetPort, decision: "deny", reason: reason)
            }
            releaseUpstream(upstream)
            upstream.cancel()
            close(client)
        }

        func resetIdleTimer() {
            tunnelLock.lock()
            guard !tornDown else {
                tunnelLock.unlock()
                return
            }
            idleWorkItem?.cancel()
            let nextIdle = DispatchWorkItem {
                teardown(reason: "tunnel_idle_timeout")
            }
            idleWorkItem = nextIdle
            let timeout = tunnelIdleTimeoutSeconds
            tunnelLock.unlock()
            queue.asyncAfter(deadline: .now() + timeout, execute: nextIdle)
        }

        // Enforce remaining session duration timer on open CONNECT tunnels.
        let remainingSession = budgetTracker.remainingDurationSeconds
        if remainingSession <= 0 {
            budgetTracker.trip(reason: "session duration exceeded (\(policy.budgets.maxDurationSeconds)s)")
            teardown(reason: "tunnel_duration_expired")
            return
        }
        let sessionTimer = DispatchWorkItem { [weak self] in
            self?.budgetTracker.trip(reason: "session duration exceeded (\(self?.policy.budgets.maxDurationSeconds ?? 0)s)")
            teardown(reason: "tunnel_duration_expired")
        }
        tunnelLock.lock()
        sessionWorkItem = sessionTimer
        tunnelLock.unlock()
        queue.asyncAfter(deadline: .now() + remainingSession, execute: sessionTimer)

        resetIdleTimer()

        func pumpClientToUpstream() {
            client.receive(minimumIncompleteLength: 1, maximumLength: 32_768) { [weak self] data, _, isComplete, error in
                guard let self else {
                    teardown(reason: nil)
                    return
                }
                if case .failure = self.budgetTracker.checkNotTrippedOrExpired() {
                    teardown(reason: "tunnel_circuit_breaker")
                    return
                }
                if let data, !data.isEmpty {
                    resetIdleTimer()
                    guard self.budgetTracker.recordEgressBytes(data.count) else {
                        teardown(reason: "tunnel_egress_budget_exceeded")
                        return
                    }
                    upstream.send(content: data, completion: .contentProcessed { sendErr in
                        if sendErr != nil || isComplete || error != nil {
                            teardown(reason: nil)
                        } else {
                            pumpClientToUpstream()
                        }
                    })
                    return
                }
                if isComplete || error != nil {
                    teardown(reason: nil)
                } else {
                    pumpClientToUpstream()
                }
            }
        }

        func pumpUpstreamToClient() {
            upstream.receive(minimumIncompleteLength: 1, maximumLength: 32_768) { [weak self] data, _, isComplete, error in
                guard let self else {
                    teardown(reason: nil)
                    return
                }
                if case .failure = self.budgetTracker.checkNotTrippedOrExpired() {
                    teardown(reason: "tunnel_circuit_breaker")
                    return
                }
                if let data, !data.isEmpty {
                    resetIdleTimer()
                    client.send(content: data, completion: .contentProcessed { sendErr in
                        if sendErr != nil || isComplete || error != nil {
                            teardown(reason: nil)
                        } else {
                            pumpUpstreamToClient()
                        }
                    })
                    return
                }
                if isComplete || error != nil {
                    teardown(reason: nil)
                } else {
                    pumpUpstreamToClient()
                }
            }
        }

        pumpClientToUpstream()
        pumpUpstreamToClient()
    }

    // MARK: - Auth & Parsing Helpers

    private static let hopByHopHeaders: Set<String> = [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "proxy-connection",
    ]

    private func verifyPhantomToken(in head: ParsedHTTPHead, allowProxyBasic: Bool) -> Bool {
        for auth in head.values(named: "Authorization") {
            if let bearer = extractBearerToken(auth), BrokerSecurity.constantTimeEqual(bearer, phantomToken) {
                return true
            }
        }
        for apiKey in head.values(named: "x-api-key") {
            if BrokerSecurity.constantTimeEqual(apiKey.trimmingCharacters(in: .whitespaces), phantomToken) {
                return true
            }
        }
        for proxyAuth in head.values(named: "Proxy-Authorization") {
            if matchesProxyAuth(proxyAuth, allowBasic: allowProxyBasic) {
                return true
            }
        }
        return false
    }

    private func verifyConnectAuth(in head: ParsedHTTPHead) -> Bool {
        for proxyAuth in head.values(named: "Proxy-Authorization") {
            if matchesProxyAuth(proxyAuth, allowBasic: true) {
                return true
            }
        }
        return false
    }

    private func matchesProxyAuth(_ headerValue: String, allowBasic: Bool) -> Bool {
        if let bearer = extractBearerToken(headerValue),
           BrokerSecurity.constantTimeEqual(bearer, phantomToken) {
            return true
        }
        if allowBasic, let basic = extractBasicCredentials(headerValue) {
            if BrokerSecurity.constantTimeEqual(basic.password, phantomToken)
                || BrokerSecurity.constantTimeEqual(basic.username, phantomToken) {
                return true
            }
        }
        return false
    }

    private func extractBearerToken(_ value: String) -> String? {
        let trimmed = value.trimmingCharacters(in: .whitespaces)
        let prefix = "bearer "
        guard trimmed.count > prefix.count,
              trimmed.prefix(prefix.count).lowercased() == prefix else {
            return nil
        }
        return String(trimmed.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces)
    }

    private func extractBasicCredentials(_ value: String) -> (username: String, password: String)? {
        let trimmed = value.trimmingCharacters(in: .whitespaces)
        let prefix = "basic "
        guard trimmed.count > prefix.count,
              trimmed.prefix(prefix.count).lowercased() == prefix else {
            return nil
        }
        let encoded = String(trimmed.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces)
        guard let decoded = Data(base64Encoded: encoded),
              let text = String(data: decoded, encoding: .utf8),
              let colon = text.firstIndex(of: ":") else {
            return nil
        }
        let user = String(text[..<colon])
        let pass = String(text[text.index(after: colon)...])
        return (user, pass)
    }

    private func parseReverseProxyTarget(_ target: String) -> (routeName: String, restPath: String)? {
        guard target.hasPrefix("/u/") else { return nil }
        let afterPrefix = String(target.dropFirst(3))
        guard !afterPrefix.isEmpty else { return nil }

        let firstSlash = afterPrefix.firstIndex(of: "/")
        let firstQuery = afterPrefix.firstIndex(of: "?")
        if let query = firstQuery, firstSlash == nil || query < firstSlash! {
            let routeName = String(afterPrefix[..<query])
            let rest = "/" + String(afterPrefix[query...])
            guard EnclavePolicy.isValidCredentialRouteName(routeName) else { return nil }
            return (routeName, rest)
        }
        if let slash = firstSlash {
            let routeName = String(afterPrefix[..<slash])
            let rest = String(afterPrefix[slash...])
            guard EnclavePolicy.isValidCredentialRouteName(routeName) else { return nil }
            return (routeName, rest)
        }
        guard EnclavePolicy.isValidCredentialRouteName(afterPrefix) else { return nil }
        return (afterPrefix, "/")
    }

    private func parseConnectTarget(_ target: String) -> (host: String, port: UInt16)? {
        // Reject IPv6 bracket notation or userinfo immediately.
        guard !target.contains("["), !target.contains("]"), !target.contains("@"), !target.contains("/") else {
            return nil
        }
        let parts = target.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 2,
              !parts[0].isEmpty,
              let port = UInt16(parts[1]),
              port > 0 else {
            return nil
        }
        return (String(parts[0]), port)
    }

    private func sanitizeHeaderLine(_ text: String) -> String {
        text.replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
    }

    // MARK: - HTTP Response Writing

    private func sendSimpleResponse(_ connection: NWConnection, status: Int, reason: String, body: String) {
        let data = Data(body.utf8)
        sendRawResponse(
            connection,
            status: status,
            reason: reason,
            headers: [
                ("Content-Type", "text/plain; charset=utf-8"),
                ("Content-Length", "\(data.count)"),
                ("Connection", "close"),
            ],
            body: data
        )
    }

    private func sendRawResponse(
        _ connection: NWConnection,
        status: Int,
        reason: String,
        headers: [(String, String)],
        body: Data
    ) {
        var head = "HTTP/1.1 \(status) \(sanitizeHeaderLine(reason))\r\n"
        for (name, value) in headers {
            head += "\(sanitizeHeaderLine(name)): \(sanitizeHeaderLine(value))\r\n"
        }
        head += "\r\n"

        var payload = Data(head.utf8)
        payload.append(body)
        connection.send(content: payload, completion: .contentProcessed { [weak self] _ in
            self?.close(connection)
        })
    }

    // MARK: - Audit

    private func auditRequest(
        route: String,
        method: String,
        path: String,
        status: Int,
        bytes: Int,
        decision: String,
        reason: String
    ) {
        // Never record secrets or phantom tokens in the audit log.
        auditLog?.append(
            event: "broker_request",
            adapter: "broker",
            effectClass: decision == "allow" ? nil : "BROKER_DENY",
            command: "\(method) /u/\(route)\(path) status=\(status) bytes=\(bytes)",
            decision: decision,
            reason: reason
        )
    }

    private func auditConnect(host: String, port: UInt16, decision: String, reason: String) {
        auditLog?.append(
            event: "broker_connect",
            adapter: "broker",
            effectClass: decision == "allow" ? nil : "BROKER_DENY",
            command: "CONNECT \(host):\(port)",
            decision: decision,
            reason: reason
        )
    }

    private func auditCircuitBreaker(context: String) {
        auditLog?.append(
            event: "broker_circuit_breaker",
            adapter: "broker",
            effectClass: "BROKER_DENY",
            command: context,
            decision: "deny",
            reason: budgetTracker.tripReason ?? "consecutive_errors"
        )
    }
}
