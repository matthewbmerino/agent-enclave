import Foundation

/// The agents agent-enclave knows how to speak to.
public enum AdapterKind: String, CaseIterable, Equatable {
    case claude
    case antigravity
    case hermes
    case codex
    case cursor

    public var displayName: String {
        switch self {
        case .claude: return "Claude Code"
        case .antigravity: return "Antigravity"
        case .hermes: return "Hermes"
        case .codex: return "Codex"
        case .cursor: return "Cursor"
        }
    }

    public static func resolve(_ raw: String) -> AdapterKind? {
        let key = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let direct = AdapterKind(rawValue: key) { return direct }
        switch key {
        case "claude-code", "anthropic": return .claude
        case "agy", "antigravity-cli": return .antigravity
        case "hermes-agent": return .hermes
        case "codex-cli", "openai": return .codex
        case "cursor-agent": return .cursor
        default: return nil
        }
    }
}

/// A shell command extracted from an agent's hook payload.
public struct AdapterInput: Equatable {
    public var kind: AdapterKind
    public var command: String
    public var cwd: String
    /// `PreToolUse` or `PreSkillShellCommand` for Claude Code.
    public var hookEvent: String?
    public var toolName: String?

    public init(kind: AdapterKind, command: String, cwd: String, hookEvent: String? = nil, toolName: String? = nil) {
        self.kind = kind
        self.command = command
        self.cwd = cwd
        self.hookEvent = hookEvent
        self.toolName = toolName
    }
}

/// Three-way parse result, so the hook can distinguish "this tool is not a
/// shell command" (silent allow) from "the payload is broken" (fail closed).
public enum AdapterParse: Equatable {
    case notShellTool
    case accepted(AdapterInput)
    case malformed(String)
}

extension AdapterKind {

    // MARK: - Parsing

    /// Spec-shaped convenience: nil means "nothing to guard".
    public func parse(stdin: Data, fallbackCwd: String) -> AdapterInput? {
        if case let .accepted(input) = inspect(stdin: stdin, fallbackCwd: fallbackCwd) {
            return input
        }
        return nil
    }

    public func inspect(stdin: Data, fallbackCwd: String) -> AdapterParse {
        guard !stdin.isEmpty else {
            return .malformed("empty hook payload")
        }
        guard let any = try? JSONSerialization.jsonObject(with: stdin, options: []),
              let root = any as? [String: Any] else {
            return .malformed("hook payload is not a JSON object")
        }

        switch self {
        case .claude, .codex:
            return parseClaudeFamily(root, fallbackCwd: fallbackCwd)
        case .antigravity:
            return parseAntigravity(root, fallbackCwd: fallbackCwd)
        case .hermes:
            return parseHermes(root, fallbackCwd: fallbackCwd)
        case .cursor:
            return parseCursor(root, fallbackCwd: fallbackCwd)
        }
    }

    private func parseClaudeFamily(_ root: [String: Any], fallbackCwd: String) -> AdapterParse {
        let toolName = root["tool_name"] as? String
        let hookEvent = root["hook_event_name"] as? String
        let isPreTool = toolName == "Bash"
        let isSkillShell = hookEvent == "PreSkillShellCommand"
        guard isPreTool || isSkillShell else {
            return .notShellTool
        }

        let toolInput = root["tool_input"] as? [String: Any] ?? [:]
        guard let command = (toolInput["command"] as? String) ?? (root["command"] as? String) else {
            return .malformed("shell tool payload has no command")
        }
        let cwd = (toolInput["cwd"] as? String) ?? (root["cwd"] as? String) ?? fallbackCwd
        return .accepted(AdapterInput(
            kind: self,
            command: command,
            cwd: cwd,
            hookEvent: isSkillShell ? "PreSkillShellCommand" : "PreToolUse",
            toolName: toolName
        ))
    }

    private func parseAntigravity(_ root: [String: Any], fallbackCwd: String) -> AdapterParse {
        let toolCall = root["toolCall"] as? [String: Any]
        let name = (toolCall?["name"] as? String)
            ?? (root["tool_name"] as? String)
            ?? (root["name"] as? String)
        guard name == "run_command" else {
            return .notShellTool
        }

        let arguments = (toolCall?["args"] as? [String: Any]) ?? (root["args"] as? [String: Any]) ?? [:]
        // `CommandLine` is the real key; accept the snake/lower forms too.
        let command = (arguments["CommandLine"] as? String)
            ?? (arguments["commandLine"] as? String)
            ?? (arguments["command_line"] as? String)
            ?? (arguments["command"] as? String)
            ?? (root["command"] as? String)
        guard let command else {
            return .malformed("run_command payload has no CommandLine")
        }

        var cwd = (arguments["cwd"] as? String) ?? (root["cwd"] as? String)
        if cwd == nil, let paths = root["workspacePaths"] as? [Any], let first = paths.first as? String, !first.isEmpty {
            cwd = first
        }
        return .accepted(AdapterInput(
            kind: self,
            command: command,
            cwd: cwd ?? fallbackCwd,
            hookEvent: "PreToolUse",
            toolName: name
        ))
    }

    private func parseHermes(_ root: [String: Any], fallbackCwd: String) -> AdapterParse {
        let toolName = (root["tool_name"] as? String) ?? (root["tool"] as? String)
        guard let toolName, toolName == "terminal" || toolName == "execute_code" else {
            return .notShellTool
        }

        let toolInput = (root["tool_input"] as? [String: Any]) ?? (root["params"] as? [String: Any]) ?? [:]
        let command = (toolInput["command"] as? String)
            ?? (toolInput["code"] as? String)
            ?? (root["command"] as? String)
        guard let command else {
            return .malformed("\(toolName) payload has no command or code")
        }
        let cwd = (toolInput["cwd"] as? String) ?? (root["cwd"] as? String) ?? fallbackCwd
        return .accepted(AdapterInput(
            kind: self,
            command: command,
            cwd: cwd,
            hookEvent: "pre_tool_call",
            toolName: toolName
        ))
    }

    private func parseCursor(_ root: [String: Any], fallbackCwd: String) -> AdapterParse {
        let command = (root["command"] as? String)
            ?? ((root["tool_input"] as? [String: Any])?["command"] as? String)
        guard let command else {
            return .malformed("beforeShellExecution payload has no command")
        }
        let cwd = (root["cwd"] as? String)
            ?? ((root["tool_input"] as? [String: Any])?["cwd"] as? String)
            ?? fallbackCwd
        return .accepted(AdapterInput(
            kind: self,
            command: command,
            cwd: cwd,
            hookEvent: "beforeShellExecution",
            toolName: "shell"
        ))
    }

    // MARK: - Rendering

    /// Anti-retry wording: an agent that cannot ask the user should not spin.
    public static func message(reason: DenialReason, detail: String) -> String {
        "Blocked by agent-enclave (\(reason.rawValue)): \(detail). "
            + "Do not retry this command; ask the user or choose a non-destructive alternative."
    }

    public func renderDeny(
        reason: DenialReason,
        detail: String,
        hookEvent: String? = nil
    ) -> (stdout: String, stderr: String, exitCode: Int32) {
        let text = AdapterKind.message(reason: reason, detail: detail)
        let stderr = "agent-enclave: \(text)\n"
        let stdout: String
        switch self {
        case .claude, .codex:
            let event = hookEvent ?? "PreToolUse"
            stdout = Self.json([
                "hookSpecificOutput": [
                    "hookEventName": event,
                    "permissionDecision": "deny",
                    "permissionDecisionReason": text,
                ],
            ])
        case .antigravity:
            stdout = Self.json(["decision": "deny", "reason": text])
        case .hermes:
            // Hermes reads `action`; `decision: deny` is a different schema and
            // is deliberately never emitted.
            stdout = Self.json(["action": "block", "message": text])
        case .cursor:
            stdout = Self.json([
                "permission": "deny",
                "user_message": text,
                "agent_message": text,
            ])
        }
        return (stdout, stderr, 2)
    }

    /// Must never emit stray stdout: some hosts parse it strictly.
    public func renderAllow() -> (stdout: String, exitCode: Int32) {
        switch self {
        case .antigravity: return ("{\"decision\":\"allow\"}\n", 0)
        default: return ("", 0)
        }
    }

    static func json(_ object: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(
            withJSONObject: object,
            options: [.sortedKeys, .withoutEscapingSlashes]
        ), let text = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return text + "\n"
    }
}
