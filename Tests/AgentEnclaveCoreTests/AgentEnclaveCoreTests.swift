import XCTest
@testable import AgentEnclaveCore

/// Adapter that runs `TestSpec` (the same list the standalone verification
/// runner executes) through XCTest, so `swift test` and `./scripts/test.sh`
/// can never drift apart.
final class AgentEnclaveCoreTests: XCTestCase {

    func testAllSpecs() throws {
        setenv("AGENT_ENCLAVE_NO_SE", "1", 1)
        setenv("AGENT_ENCLAVE_NO_LUME", "1", 1)
        for testCase in TestSpec.cases {
            let recorder = TestRecorder()
            do {
                try testCase.body(recorder)
            } catch {
                XCTFail("\(testCase.name) threw \(error)")
                continue
            }
            for failure in recorder.failures {
                XCTFail("\(testCase.name): \(failure)")
            }
        }
    }
}
