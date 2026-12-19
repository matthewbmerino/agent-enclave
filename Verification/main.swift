import Foundation

// Hermetic verification runner for environments where SwiftPM cannot build
// manifests (Command Line Tools without Xcode). It links the same
// AgentEnclaveCore sources and runs exactly the same TestSpec as `swift test`.

let cases = TestSpec.cases
guard !cases.isEmpty else {
    FileHandle.standardError.write(Data("no test cases registered\n".utf8))
    exit(2)
}

var totalChecks = 0
var totalFailures = 0
var failedCases: [String] = []

for testCase in cases {
    let recorder = TestRecorder()
    do {
        try testCase.body(recorder)
    } catch {
        recorder.expect(false, "threw \(error)")
    }
    totalChecks += recorder.checks
    if recorder.failures.isEmpty {
        print("ok   \(testCase.name) (\(recorder.checks) checks)")
    } else {
        failedCases.append(testCase.name)
        totalFailures += recorder.failures.count
        print("FAIL \(testCase.name)")
        for failure in recorder.failures {
            print("     \(failure)")
        }
    }
}

print("")
print("Executed \(cases.count) test cases, \(totalChecks) assertions, \(totalFailures) failures")
exit(totalFailures == 0 ? 0 : 1)
