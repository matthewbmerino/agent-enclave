import Foundation
import Darwin
import AgentEnclaveCore

// Keep the entry point trivial: real work lives in AgentEnclaveCore so the test
// runner can exercise it without launching a process.
let runner = Runner()
let status = runner.run(Array(CommandLine.arguments.dropFirst()))
exit(status)
