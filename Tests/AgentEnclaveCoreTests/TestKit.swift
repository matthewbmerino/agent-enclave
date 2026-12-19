import Foundation

/// Minimal assertion harness shared by the XCTest suite and the swiftc-based
/// verification runner, so both paths exercise exactly the same assertions.
public final class TestRecorder {
    public private(set) var checks: Int = 0
    public private(set) var failures: [String] = []

    public init() {}

    public func expect(
        _ condition: Bool,
        _ message: @autoclosure () -> String,
        file: String = #fileID,
        line: Int = #line
    ) {
        checks += 1
        if !condition {
            failures.append("\(file):\(line): \(message())")
        }
    }

    public func equal<T: Equatable>(
        _ actual: T,
        _ expected: T,
        _ label: String,
        file: String = #fileID,
        line: Int = #line
    ) {
        checks += 1
        if actual != expected {
            failures.append("\(file):\(line): \(label): expected \(expected), got \(actual)")
        }
    }

    public func notEqual<T: Equatable>(
        _ actual: T,
        _ other: T,
        _ label: String,
        file: String = #fileID,
        line: Int = #line
    ) {
        checks += 1
        if actual == other {
            failures.append("\(file):\(line): \(label): expected a value different from \(other)")
        }
    }

    public func isNil<T>(_ value: T?, _ label: String, file: String = #fileID, line: Int = #line) {
        checks += 1
        if value != nil {
            failures.append("\(file):\(line): \(label): expected nil, got \(String(describing: value))")
        }
    }

    public func isNotNil<T>(_ value: T?, _ label: String, file: String = #fileID, line: Int = #line) {
        checks += 1
        if value == nil {
            failures.append("\(file):\(line): \(label): expected a value, got nil")
        }
    }

    public func contains(
        _ haystack: String,
        _ needle: String,
        _ label: String,
        file: String = #fileID,
        line: Int = #line
    ) {
        checks += 1
        if !haystack.contains(needle) {
            failures.append("\(file):\(line): \(label): '\(needle)' not found in '\(haystack)'")
        }
    }

    public func throwsError(_ body: () throws -> Void, _ label: String, file: String = #fileID, line: Int = #line) {
        checks += 1
        do {
            try body()
            failures.append("\(file):\(line): \(label): expected an error, none thrown")
        } catch {
            // expected
        }
    }
}

public struct TestCase {
    public let name: String
    public let body: (TestRecorder) throws -> Void

    public init(_ name: String, _ body: @escaping (TestRecorder) throws -> Void) {
        self.name = name
        self.body = body
    }
}
