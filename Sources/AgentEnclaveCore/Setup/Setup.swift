import Foundation

// MARK: - Agents

/// AI coding agents agent-enclave can wire its pre-tool-use guard into.
public enum SetupAgent: String, CaseIterable, Equatable {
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

    /// Directory that marks the agent as installed, relative to $HOME.
    public var detectionPath: String {
        switch self {
        case .claude: return ".claude"
        case .antigravity: return ".gemini/config"
        case .hermes: return ".hermes"
        case .codex: return ".codex"
        case .cursor: return ".cursor"
        }
    }

    /// Config file agent-enclave merges into, relative to $HOME.
    public var configPath: String {
        switch self {
        case .claude: return ".claude/settings.json"
        case .antigravity: return ".gemini/config/hooks.json"
        case .hermes: return ".hermes/config.yaml"
        case .codex: return ".codex/hooks.json"
        case .cursor: return ".cursor/hooks.json"
        }
    }

    /// Names users actually type. Canonical names always resolve too.
    public static let aliases: [String: SetupAgent] = [
        "agy": .antigravity,
        "antigravity-cli": .antigravity,
        "antigravity cli": .antigravity,
        "gemini": .antigravity,
        "claude-code": .claude,
        "claude code": .claude,
        "anthropic": .claude,
        "chatgpt": .codex,
        "openai": .codex,
        "codex-cli": .codex,
        "codex cli": .codex,
        "hermes-agent": .hermes,
        "hermes agent": .hermes,
        "cursor-agent": .cursor,
        "cursor agent": .cursor,
        "cursor-cli": .cursor,
    ]

    public static func resolve(_ raw: String) -> SetupAgent? {
        let key = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !key.isEmpty else { return nil }
        if let direct = SetupAgent(rawValue: key) { return direct }
        return aliases[key]
    }

    public static var names: String {
        allCases.map { $0.rawValue }.joined(separator: ", ")
    }
}

// MARK: - Results

public enum SetupStatus: String, Equatable {
    case created
    case updated
    case unchanged
    case removed
    case absent
    case skipped

    public var isWrite: Bool {
        self == .created || self == .updated || self == .removed
    }
}

public struct SetupChange: Equatable {
    public var path: String
    public var status: SetupStatus
    public var detail: String?

    public init(path: String, status: SetupStatus, detail: String? = nil) {
        self.path = path
        self.status = status
        self.detail = detail
    }
}

public struct SetupAgentOutcome: Equatable {
    public var agent: SetupAgent
    public var detected: Bool
    public var changes: [SetupChange]

    public init(agent: SetupAgent, detected: Bool, changes: [SetupChange]) {
        self.agent = agent
        self.detected = detected
        self.changes = changes
    }

    /// True when agent-enclave hooks are in place for this agent after the run.
    public var isConfigured: Bool {
        changes.contains { $0.status == .created || $0.status == .updated || $0.status == .unchanged }
    }
}

/// Outcome of editing one file, before anything is written.
public struct SetupEdit: Equatable {
    public var text: String
    public var changed: Bool
    public var skipReason: String?

    public init(text: String, changed: Bool, skipReason: String? = nil) {
        self.text = text
        self.changed = changed
        self.skipReason = skipReason
    }

    public static func noChange(_ text: String) -> SetupEdit {
        SetupEdit(text: text, changed: false)
    }

    public static func update(_ text: String) -> SetupEdit {
        SetupEdit(text: text, changed: true)
    }

    public static func skip(_ reason: String) -> SetupEdit {
        SetupEdit(text: "", changed: false, skipReason: reason)
    }
}

// MARK: - Commands

public enum SetupCommand {
    /// Leaves safe paths bare so hand-edited configs stay readable, and quotes
    /// anything with spaces so GUI-launched hooks still find the binary.
    public static func shell(_ path: String) -> String {
        let safe = !path.isEmpty && path.allSatisfy { character in
            character.isLetter || character.isNumber || "/._-+:@%".contains(character)
        }
        if safe { return path }
        return "'" + path.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// The argv every adapter understands: `<bin> hook --adapter <name>`.
    public static func hookCommand(_ binaryPath: String, adapter: SetupAgent) -> String {
        "\(shell(binaryPath)) hook --adapter \(adapter.rawValue)"
    }

    /// Whether this command line actually runs agent-enclave, decided by its
    /// `argv[0]` instead of by a substring.
    ///
    /// Substring matching claims commands the user owns — `echo "check
    /// agent-enclave status"`, `/usr/local/bin/my-agent-enclave-helper`, an
    /// `agent-lume` wrapper — and then rewrites or deletes them. Only the
    /// executable token counts; `exec` and `/usr/bin/env` prefixes are followed
    /// through to the program they eventually launch.
    public static func isOurCommandString(_ command: String) -> Bool {
        var text = command.trimmingCharacters(in: .whitespacesAndNewlines)
        if matchesOurExecutable(text) { return true }
        // Config values (and hand-edited YAML/JSON) sometimes wrap the whole
        // command line in one matching pair of quotes; unwrap and re-check so
        // both `'/Users/alice/My Apps/agent-enclave'` (single-token path with
        // spaces) and `"agent-enclave hook --adapter claude"` match cleanly.
        var unwrapped = 0
        while unwrapped < 4, let body = wholeQuotedBody(text) {
            text = body.trimmingCharacters(in: .whitespacesAndNewlines)
            if matchesOurExecutable(text) { return true }
            unwrapped += 1
        }
        return false
    }

    private static func matchesOurExecutable(_ text: String) -> Bool {
        var scanner = ShellTokenScanner(text)
        guard var token = scanner.nextToken() else { return false }
        var hops = 0
        while hops < 16 {
            guard !token.isEmpty else { return false }
            // `FOO=bar agent-enclave hook`: a leading assignment is not argv[0].
            if isEnvironmentAssignment(token) {
                guard let next = scanner.nextToken() else { return false }
                token = next
                hops += 1
                continue
            }
            let executable = URL(fileURLWithPath: token).lastPathComponent
            if executable != "exec" && executable != "env" {
                return executable == "agent-enclave"
            }
            guard let next = executedCommand(after: executable, scanner: &scanner) else { return false }
            token = next
            hops += 1
        }
        return false
    }

    /// First non-redirection, non-option, non-assignment token after an
    /// `exec`/`env` wrapper.
    private static func executedCommand(
        after wrapper: String,
        scanner: inout ShellTokenScanner
    ) -> String? {
        while let candidate = scanner.nextToken() {
            // `exec 2>/dev/null /path/agent-enclave ...` — the redirection is not
            // the program being executed.
            if isRedirection(candidate) { continue }
            if wrapper == "env" {
                if candidate.hasPrefix("-") {
                    // `env -u NAME cmd` / `env -C DIR cmd`: the option's argument
                    // belongs to the option, not to the command.
                    if environmentOptionTakesArgument(candidate) { _ = scanner.nextToken() }
                    continue
                }
                if isEnvironmentAssignment(candidate) { continue }
            }
            return candidate
        }
        return nil
    }

    private static func environmentOptionTakesArgument(_ option: String) -> Bool {
        ["-u", "--unset", "-C", "--chdir", "-P", "-S", "--split-string"].contains(option)
    }

    /// `>`, `2>`, `>>`, `2>&1`, `<>`, `&>`, `2>/dev/null`.
    private static func isRedirection(_ token: String) -> Bool {
        var index = token.startIndex
        while index < token.endIndex, token[index].isNumber {
            index = token.index(after: index)
        }
        guard index < token.endIndex else { return false }
        let rest = token[index...]
        if rest.hasPrefix("&>") { return true }
        return rest.hasPrefix(">") || rest.hasPrefix("<")
    }

    /// `KEY=VALUE` handed to `env`, as opposed to a command name.
    private static func isEnvironmentAssignment(_ token: String) -> Bool {
        guard let equals = token.firstIndex(of: "=") else { return false }
        let name = token[token.startIndex..<equals]
        guard let first = name.first, !first.isNumber else { return false }
        return name.allSatisfy { $0.isLetter || $0.isNumber || $0 == "_" }
    }

    /// The contents of `text` when the entire string is one quoted token.
    private static func wholeQuotedBody(_ text: String) -> String? {
        let characters = Array(text)
        guard characters.count >= 2, let quote = characters.first else { return nil }
        guard quote == "\"" || quote == "'" else { return nil }
        if quote == "'" {
            // Single quotes take no escapes, so a whole wrap is only a wrap when
            // the closing quote is the last character.
            guard characters.last == "'" else { return nil }
            let body = String(characters[1..<(characters.count - 1)])
            guard !body.contains("'") else { return nil }
            return body
        }
        var body = ""
        var index = 1
        var escaping = false
        while index < characters.count {
            let character = characters[index]
            if escaping {
                if character == "\"" || character == "\\" {
                    body.append(character)
                } else {
                    body.append("\\")
                    body.append(character)
                }
                escaping = false
            } else if character == "\\" {
                escaping = true
            } else if character == "\"" {
                return index == characters.count - 1 ? body : nil
            } else {
                body.append(character)
            }
            index += 1
        }
        return nil
    }

    /// Minimal shell lexer: enough to read `argv[0]` from a command line that
    /// mixes bare tokens, single quotes (including the `'\''` continuations
    /// `shell(_:)` emits) and double quotes.
    private struct ShellTokenScanner {
        private let characters: [Character]
        private var index = 0

        init(_ text: String) {
            characters = Array(text)
        }

        mutating func nextToken() -> String? {
            while index < characters.count, characters[index].isWhitespace { index += 1 }
            guard index < characters.count else { return nil }

            var token = ""
            while index < characters.count {
                let character = characters[index]
                if character.isWhitespace { break }
                if character == "'" {
                    index += 1
                    while index < characters.count, characters[index] != "'" {
                        token.append(characters[index])
                        index += 1
                    }
                    if index < characters.count { index += 1 }
                    continue
                }
                if character == "\"" {
                    index += 1
                    while index < characters.count, characters[index] != "\"" {
                        let inner = characters[index]
                        if inner == "\\", index + 1 < characters.count {
                            let escaped = characters[index + 1]
                            if escaped == "\"" || escaped == "\\" {
                                token.append(escaped)
                                index += 2
                                continue
                            }
                        }
                        token.append(inner)
                        index += 1
                    }
                    if index < characters.count { index += 1 }
                    continue
                }
                if character == "\\", index + 1 < characters.count {
                    token.append(characters[index + 1])
                    index += 2
                    continue
                }
                token.append(character)
                index += 1
            }
            return token
        }
    }
}

// MARK: - Text helpers

enum SetupText {
    static func stripBOM(_ text: String) -> String {
        guard text.hasPrefix("\u{FEFF}") else { return text }
        return String(text.dropFirst())
    }

    static func lines(_ text: String) -> [String] {
        guard !text.isEmpty else { return [] }
        var parts = text.components(separatedBy: "\n")
        if parts.last == "" { parts.removeLast() }
        return parts
    }

    static func join(_ lines: [String]) -> String {
        guard !lines.isEmpty else { return "" }
        return lines.joined(separator: "\n") + "\n"
    }

    static func indent(_ line: String) -> Int {
        var count = 0
        for character in line {
            if character == " " || character == "\t" { count += 1 } else { break }
        }
        return count
    }

    static func trimmed(_ line: String) -> String {
        line.trimmingCharacters(in: .whitespaces)
    }

    static func isBlank(_ line: String) -> Bool { trimmed(line).isEmpty }

    static func isComment(_ line: String) -> Bool { trimmed(line).hasPrefix("#") }

    static func spaces(_ count: Int) -> String {
        String(repeating: " ", count: max(count, 0))
    }

    static func isKey(_ line: String, _ key: String) -> Bool {
        let text = trimmed(line)
        guard text.hasPrefix("\(key):") else { return false }
        let rest = text.dropFirst(key.count + 1)
        guard let first = rest.first else { return true }
        return first == " " || first == "#"
    }

    /// YAML value written after `key:` (nil for a bare key or a comment-only tail).
    static func inlineValue(_ line: String, _ key: String) -> String? {
        guard isKey(line, key) else { return nil }
        let text = trimmed(line).dropFirst(key.count + 1).trimmingCharacters(in: .whitespaces)
        if text.isEmpty || text.hasPrefix("#") { return nil }
        return text
    }

    static func childIndent(_ lines: [String], after header: Int) -> Int? {
        var index = header + 1
        while index < lines.count {
            let line = lines[index]
            if isBlank(line) { index += 1; continue }
            let indent = SetupText.indent(line)
            if indent == 0 { return nil }
            if isComment(line) { index += 1; continue }
            return indent
        }
        return nil
    }

    /// Last line belonging to the block started at `header`.
    static func blockEnd(_ lines: [String], header: Int, indent headerIndent: Int) -> Int {
        var end = header
        var index = header + 1
        while index < lines.count {
            let line = lines[index]
            if isBlank(line) { index += 1; continue }
            if SetupText.indent(line) <= headerIndent { break }
            end = index
            index += 1
        }
        return end
    }

    static func collapseBlanks(_ lines: [String]) -> [String] {
        var output: [String] = []
        var blankRun = 0
        for line in lines {
            if isBlank(line) {
                blankRun += 1
                if blankRun > 1 { continue }
            } else {
                blankRun = 0
            }
            output.append(line)
        }
        while let last = output.last, isBlank(last) { output.removeLast() }
        return output
    }
}

// MARK: - JSON helpers

enum SetupJSON {
    static func object(from text: String) -> [String: Any]? {
        guard let data = text.data(using: .utf8),
              let any = try? JSONSerialization.jsonObject(with: data),
              let dict = any as? [String: Any] else { return nil }
        return dict
    }

    /// Stable compact form used to decide whether a merge actually changed anything.
    static func canonical(_ object: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(
            withJSONObject: object,
            options: [.sortedKeys, .withoutEscapingSlashes]
        ) else {
            return ""
        }
        return String(data: data, encoding: .utf8) ?? ""
    }

    static func render(_ object: [String: Any]) -> String? {
        guard let data = try? JSONSerialization.data(
            withJSONObject: object,
            options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        ), var text = String(data: data, encoding: .utf8) else { return nil }
        if !text.hasSuffix("\n") { text += "\n" }
        return text
    }

    /// An entry belongs to agent-enclave when its command names the binary.
    static func isOurCommand(_ entry: [String: Any]) -> Bool {
        guard let command = entry["command"] as? String else { return false }
        return SetupCommand.isOurCommandString(command)
    }

    static func sameValue(_ value: Any?, _ expected: Any) -> Bool {
        switch (value, expected) {
        case let (left as String, right as String): return left == right
        case let (left as Bool, right as Bool): return left == right
        default: return false
        }
    }
}

// MARK: - Matcher groups

/// Shared surgery for the `hooks: { Event: [ { matcher, hooks: [...] } ] }`
/// shape used by Claude Code, Codex and Cursor. Every foreign group and entry
/// keeps its dictionary content; only agent-enclave entries are rewritten.
enum SetupHookGroups {
    static func entry(command: String) -> [String: Any] {
        ["type": "command", "command": command, "timeout": 180]
    }

    /// Ensures exactly one agent-enclave entry lives in the array and returns
    /// the rewritten groups. `nil` means the existing value has a shape we do
    /// not understand and must not touch.
    static func merge(
        _ raw: Any?,
        command: String,
        matcher: String?,
        extras: [String: Any] = [:]
    ) -> [[String: Any]]? {
        var groups: [[String: Any]] = []
        if let raw {
            guard let array = raw as? [Any] else { return nil }
            let dicts = array.compactMap { $0 as? [String: Any] }
            guard dicts.count == array.count else { return nil }
            groups = dicts
        }

        var cleaned: [[String: Any]] = []
        var originals: [[[String: Any]]] = []
        var drained: [Bool] = []
        for group in groups {
            var entries: [[String: Any]] = []
            if let rawEntries = group["hooks"] {
                guard let array = rawEntries as? [Any] else { return nil }
                let dicts = array.compactMap { $0 as? [String: Any] }
                guard dicts.count == array.count else { return nil }
                entries = dicts
            }
            let kept = entries.filter { !SetupJSON.isOurCommand($0) }
            var updated = group
            if group["hooks"] != nil { updated["hooks"] = kept }
            cleaned.append(updated)
            originals.append(entries)
            drained.append(group["hooks"] != nil && kept.isEmpty && kept.count != entries.count)
        }

        var target: Int?
        for (index, group) in cleaned.enumerated() {
            let groupMatcher = group["matcher"] as? String
            guard groupMatcher == matcher else { continue }
            // Never graft onto a pure-foreign group: adopt only a group that
            // already carried our entry, or one whose hooks we just emptied.
            // That way foreign group-level attributes (`onFailure`, `failClosed`,
            // etc.) are never mutated on install or stripped on remove.
            guard group["hooks"] != nil else { continue }
            let remaining = (group["hooks"] as? [Any])?.count ?? 0
            let hadOurs = originals[index].contains { SetupJSON.isOurCommand($0) }
            guard remaining == 0 || hadOurs else { continue }
            target = index
            break
        }

        var result: [[String: Any]] = []
        var placed = false
        for (index, group) in cleaned.enumerated() {
            if drained[index] && index != target { continue }
            var updated = group
            if index == target {
                // Rebuild from the original entries so an existing canonical
                // entry keeps its slot instead of drifting to the end.
                var entries: [[String: Any]] = []
                var placedHere = false
                for original in originals[index] {
                    if SetupJSON.isOurCommand(original) {
                        if !placedHere {
                            entries.append(entry(command: command))
                            placedHere = true
                        }
                    } else {
                        entries.append(original)
                    }
                }
                if !placedHere { entries.append(entry(command: command)) }
                updated["hooks"] = entries
                if let matcher {
                    updated["matcher"] = matcher
                } else if updated["matcher"] is NSNull {
                    updated.removeValue(forKey: "matcher")
                }
                for (key, value) in extras { updated[key] = value }
                placed = true
            }
            result.append(updated)
        }

        if !placed {
            var group: [String: Any] = ["hooks": [entry(command: command)]]
            if let matcher { group["matcher"] = matcher }
            for (key, value) in extras { group[key] = value }
            result.append(group)
        }
        return result
    }

    /// Removes every agent-enclave entry, dropping groups that only existed
    /// for us and cleaning group-level flags we may have added.
    static func strip(
        _ raw: Any?,
        cleaning extras: [String: Any] = [:]
    ) -> [[String: Any]]? {
        guard let raw else { return [] }
        guard let array = raw as? [Any] else { return nil }
        let dicts = array.compactMap { $0 as? [String: Any] }
        guard dicts.count == array.count else { return nil }

        var result: [[String: Any]] = []
        for group in dicts {
            var entries: [[String: Any]] = []
            if let rawEntries = group["hooks"] {
                guard let inner = rawEntries as? [Any] else { return nil }
                let innerDicts = inner.compactMap { $0 as? [String: Any] }
                guard innerDicts.count == inner.count else { return nil }
                entries = innerDicts
            }
            let kept = entries.filter { !SetupJSON.isOurCommand($0) }
            if kept.count == entries.count {
                result.append(group)
                continue
            }
            if kept.isEmpty && group["hooks"] != nil { continue }
            var updated = group
            if group["hooks"] != nil { updated["hooks"] = kept }
            for (key, expected) in extras {
                if SetupJSON.sameValue(updated[key], expected) {
                    updated.removeValue(forKey: key)
                }
            }
            result.append(updated)
        }
        return result
    }
}

// MARK: - Claude Code

public enum ClaudeHooksEditor {
    public static func apply(text: String?, binaryPath: String) -> SetupEdit {
        let original = SetupText.stripBOM(text ?? "")
        var root: [String: Any]
        if original.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            root = [:]
        } else {
            guard let parsed = SetupJSON.object(from: original) else {
                return .skip("existing settings.json is not valid JSON — left untouched")
            }
            root = parsed
        }
        let before = SetupJSON.canonical(root)

        var hooks: [String: Any] = [:]
        if let existing = root["hooks"] {
            guard let dict = existing as? [String: Any] else {
                return .skip("existing hooks block is not an object — merge hooks/claude-code-hooks.json manually")
            }
            hooks = dict
        }

        let command = SetupCommand.hookCommand(binaryPath, adapter: .claude)
        guard let preToolUse = SetupHookGroups.merge(
            hooks["PreToolUse"],
            command: command,
            matcher: "Bash",
            extras: ["onFailure": "block"]
        ) else {
            return .skip("existing PreToolUse hooks are not matcher groups — merge hooks/claude-code-hooks.json manually")
        }
        guard let preSkill = SetupHookGroups.merge(
            hooks["PreSkillShellCommand"],
            command: command,
            matcher: nil,
            extras: ["onFailure": "block"]
        ) else {
            return .skip("existing PreSkillShellCommand hooks are not matcher groups — merge hooks/claude-code-hooks.json manually")
        }
        hooks["PreToolUse"] = preToolUse
        hooks["PreSkillShellCommand"] = preSkill
        root["hooks"] = hooks

        if SetupJSON.canonical(root) == before { return .noChange(original) }
        guard let rendered = SetupJSON.render(root) else {
            return .skip("could not serialise settings.json — left untouched")
        }
        return .update(rendered)
    }

    public static func remove(text: String?) -> SetupEdit {
        let original = SetupText.stripBOM(text ?? "")
        guard !original.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return .noChange("") }
        guard var root = SetupJSON.object(from: original) else {
            return .skip("existing settings.json is not valid JSON — left untouched")
        }
        let before = SetupJSON.canonical(root)
        guard var hooks = root["hooks"] as? [String: Any] else { return .noChange(original) }

        for key in ["PreToolUse", "PreSkillShellCommand"] {
            guard let raw = hooks[key] else { continue }
            guard let stripped = SetupHookGroups.strip(raw, cleaning: ["onFailure": "block"]) else {
                return .skip("existing \(key) hooks are not matcher groups — left untouched")
            }
            if stripped.isEmpty {
                hooks.removeValue(forKey: key)
            } else {
                hooks[key] = stripped
            }
        }

        if hooks.isEmpty {
            root.removeValue(forKey: "hooks")
        } else {
            root["hooks"] = hooks
        }

        if SetupJSON.canonical(root) == before { return .noChange(original) }
        guard let rendered = SetupJSON.render(root) else {
            return .skip("could not serialise settings.json — left untouched")
        }
        return .update(rendered)
    }
}

// MARK: - Antigravity

public enum AntigravityHooksEditor {
    public static func apply(text: String?, binaryPath: String) -> SetupEdit {
        let original = SetupText.stripBOM(text ?? "")
        var root: [String: Any]
        if original.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            root = [:]
        } else {
            guard let parsed = SetupJSON.object(from: original) else {
                return .skip("existing hooks.json is not valid JSON — left untouched")
            }
            root = parsed
        }
        let before = SetupJSON.canonical(root)

        let entry = SetupHookGroups.entry(command: SetupCommand.hookCommand(binaryPath, adapter: .antigravity))
        let group: [String: Any] = ["matcher": "run_command", "hooks": [entry]]
        var block: [String: Any] = [:]
        block["PreToolUse"] = [group]
        root["agent-enclave"] = block

        if SetupJSON.canonical(root) == before { return .noChange(original) }
        guard let rendered = SetupJSON.render(root) else {
            return .skip("could not serialise hooks.json — left untouched")
        }
        return .update(rendered)
    }

    public static func remove(text: String?) -> SetupEdit {
        let original = SetupText.stripBOM(text ?? "")
        guard !original.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return .noChange("") }
        guard var root = SetupJSON.object(from: original) else {
            return .skip("existing hooks.json is not valid JSON — left untouched")
        }
        let before = SetupJSON.canonical(root)
        root.removeValue(forKey: "agent-enclave")
        if SetupJSON.canonical(root) == before { return .noChange(original) }
        guard let rendered = SetupJSON.render(root) else {
            return .skip("could not serialise hooks.json — left untouched")
        }
        return .update(rendered)
    }
}

// MARK: - Hermes config.yaml

public enum HermesConfigHooksEditor {
    static let matcherPattern = "^(terminal|execute_code)$"
    static let itemKey = "pre_tool_call"

    public static func apply(text: String?, binaryPath: String) -> SetupEdit {
        let original = SetupText.stripBOM(text ?? "")
        var lines = SetupText.lines(original)
        let command = SetupCommand.hookCommand(binaryPath, adapter: .hermes)

        let ranges = ourRanges(lines)
        if let first = ranges.first {
            var result = lines
            for range in ranges.dropFirst().reversed() {
                result.removeSubrange(range)
            }
            let indent = itemIndent(result[first.lowerBound])
            result.replaceSubrange(first, with: canonicalLines(indent: indent, command: command))
            let joined = SetupText.join(result)
            if joined == original { return .noChange(original) }
            return .update(joined)
        }

        guard let hooks = topLevelKey(lines, "hooks") else {
            if !lines.isEmpty && !SetupText.isBlank(lines[lines.count - 1]) { lines.append("") }
            lines.append("hooks:")
            lines.append("  \(itemKey):")
            lines.append(contentsOf: canonicalLines(indent: 4, command: command))
            return .update(SetupText.join(lines))
        }

        if SetupText.inlineValue(lines[hooks], "hooks") != nil {
            return .skip("existing hooks: block has an inline value — merge hooks/hermes-hooks.yaml manually")
        }

        let childIndent = SetupText.childIndent(lines, after: hooks) ?? 2
        if let header = directChild(lines, after: hooks, key: itemKey, indent: childIndent) {
            if SetupText.inlineValue(lines[header], itemKey) != nil {
                return .skip("existing pre_tool_call: is not a list — merge hooks/hermes-hooks.yaml manually")
            }
            let end = SetupText.blockEnd(lines, header: header, indent: childIndent)
            if let firstChild = firstContent(lines, after: header, through: end) {
                guard SetupText.trimmed(lines[firstChild]).hasPrefix("-") else {
                    return .skip("existing pre_tool_call: is not a list — merge hooks/hermes-hooks.yaml manually")
                }
                let indent = SetupText.indent(lines[firstChild])
                lines.insert(contentsOf: canonicalLines(indent: indent, command: command), at: end + 1)
            } else {
                lines.insert(contentsOf: canonicalLines(indent: childIndent + 2, command: command), at: header + 1)
            }
            return .update(SetupText.join(lines))
        }

        let block = [SetupText.spaces(childIndent) + "\(itemKey):"]
            + canonicalLines(indent: childIndent + 2, command: command)
        lines.insert(contentsOf: block, at: hooks + 1)
        return .update(SetupText.join(lines))
    }

    public static func remove(text: String?) -> SetupEdit {
        let original = SetupText.stripBOM(text ?? "")
        var lines = SetupText.lines(original)
        let ranges = ourRanges(lines)
        guard !ranges.isEmpty else { return .noChange(original) }

        for range in ranges.reversed() {
            lines.removeSubrange(range)
        }

        if let hooks = topLevelKey(lines, "hooks") {
            let childIndent = SetupText.childIndent(lines, after: hooks) ?? 2
            if let header = directChild(lines, after: hooks, key: itemKey, indent: childIndent) {
                if SetupText.blockEnd(lines, header: header, indent: childIndent) == header {
                    lines.remove(at: header)
                }
            }
            if SetupText.blockEnd(lines, header: hooks, indent: 0) == hooks {
                lines.remove(at: hooks)
            }
        }

        return .update(SetupText.join(SetupText.collapseBlanks(lines)))
    }

    // MARK: YAML surgery

    static func isOurLine(_ line: String) -> Bool {
        let text = SetupText.trimmed(line)
        let raw: String
        if text.hasPrefix("- command:") {
            raw = String(text.dropFirst("- command:".count))
        } else if text.hasPrefix("command:") {
            raw = String(text.dropFirst("command:".count))
        } else {
            return false
        }
        let value = yamlUnquote(yamlScalar(raw.trimmingCharacters(in: .whitespaces)))
        return SetupCommand.isOurCommandString(value)
    }

    /// The YAML scalar that ends at a quoted value's closing quote, dropping any
    /// trailing `# comment`. Unquoted values are left whole: a `#` there is a
    /// legitimate argument.
    static func yamlScalar(_ value: String) -> String {
        let characters = Array(value)
        guard let quote = characters.first, quote == "\"" || quote == "'", characters.count >= 2 else {
            return value
        }
        var index = 1
        if quote == "'" {
            while index < characters.count {
                if characters[index] == "'" {
                    // `''` is an escaped apostrophe inside a single-quoted scalar.
                    if index + 1 < characters.count, characters[index + 1] == "'" {
                        index += 2
                        continue
                    }
                    return String(characters[0...index])
                }
                index += 1
            }
            return value
        }
        var escaping = false
        while index < characters.count {
            let character = characters[index]
            if escaping {
                escaping = false
            } else if character == "\\" {
                escaping = true
            } else if character == "\"" {
                return String(characters[0...index])
            }
            index += 1
        }
        return value
    }

    /// Undoes YAML's outer quoting so the predicate sees the real command:
    /// `"..."` unescapes `\"`/`\\`, `'...'` unescapes `''`.
    static func yamlUnquote(_ value: String) -> String {
        let characters = Array(value)
        guard characters.count >= 2,
              let quote = characters.first,
              characters.last == quote,
              quote == "\"" || quote == "'" else { return value }
        let body = characters[1..<(characters.count - 1)]
        if quote == "'" {
            return String(body).replacingOccurrences(of: "''", with: "'")
        }
        var output = ""
        var escaping = false
        for character in body {
            if escaping {
                if character == "\"" || character == "\\" {
                    output.append(character)
                } else {
                    output.append("\\")
                    output.append(character)
                }
                escaping = false
            } else if character == "\\" {
                escaping = true
            } else if character == "\"" {
                // A stray inner quote means the value is not one quoted scalar.
                return value
            } else {
                output.append(character)
            }
        }
        return escaping ? value : output
    }

    /// Leading indent of the list item that starts on `line`. A bare
    /// `command:` mapping key is converted into a `- command:` item two
    /// columns shallower, which keeps the surrounding list indentation.
    static func itemIndent(_ line: String) -> Int {
        let text = SetupText.trimmed(line)
        let indent = SetupText.indent(line)
        if text.hasPrefix("- ") || text == "-" { return indent }
        return max(indent - 2, 0)
    }

    /// Range of our list item: its command line plus every deeper
    /// continuation line (matcher/timeout/fail_closed or legacy siblings).
    static func itemRange(_ lines: [String], start: Int) -> Range<Int> {
        let base = itemIndent(lines[start])
        var end = start
        var index = start + 1
        while index < lines.count {
            let line = lines[index]
            if SetupText.isBlank(line) { break }
            if SetupText.indent(line) <= base { break }
            end = index
            index += 1
        }
        return start..<(end + 1)
    }

    static func ourRanges(_ lines: [String]) -> [Range<Int>] {
        var ranges: [Range<Int>] = []
        var index = 0
        while index < lines.count {
            if isOurLine(lines[index]) {
                let range = itemRange(lines, start: index)
                ranges.append(range)
                index = range.upperBound
            } else {
                index += 1
            }
        }
        return ranges
    }

    static func canonicalLines(indent: Int, command: String) -> [String] {
        [
            SetupText.spaces(indent) + "- command: " + yamlQuote(command),
            SetupText.spaces(indent + 2) + "matcher: " + yamlQuote(matcherPattern),
            SetupText.spaces(indent + 2) + "timeout: 180",
            SetupText.spaces(indent + 2) + "fail_closed: true",
        ]
    }

    static func topLevelKey(_ lines: [String], _ key: String) -> Int? {
        lines.firstIndex { SetupText.indent($0) == 0 && SetupText.isKey($0, key) }
    }

    static func directChild(_ lines: [String], after header: Int, key: String, indent: Int) -> Int? {
        var index = header + 1
        while index < lines.count {
            let line = lines[index]
            if SetupText.isBlank(line) { index += 1; continue }
            let lineIndent = SetupText.indent(line)
            if lineIndent == 0 { return nil }
            if lineIndent == indent && SetupText.isKey(line, key) { return index }
            index += 1
        }
        return nil
    }

    static func firstContent(_ lines: [String], after header: Int, through end: Int) -> Int? {
        guard end > header else { return nil }
        var index = header + 1
        while index <= end {
            if !SetupText.isBlank(lines[index]) && !SetupText.isComment(lines[index]) { return index }
            index += 1
        }
        return nil
    }

    static func yamlQuote(_ value: String) -> String {
        let escaped = value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
    }
}

// MARK: - Hermes shell-hooks-allowlist.json

public enum HermesAllowlistEditor {
    static let event = "pre_tool_call"

    public static func apply(text: String?, binaryPath: String) -> SetupEdit {
        let original = SetupText.stripBOM(text ?? "")
        var root: [String: Any]
        if original.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            root = [:]
        } else {
            guard let parsed = SetupJSON.object(from: original) else {
                return .skip("existing shell-hooks-allowlist.json is not valid JSON — left untouched")
            }
            root = parsed
        }
        let before = SetupJSON.canonical(root)

        var approvals: [[String: Any]] = []
        if let raw = root["approvals"] {
            guard let array = raw as? [Any] else {
                return .skip("existing approvals entry is not a list — add the hook to shell-hooks-allowlist.json manually")
            }
            let dicts = array.compactMap { $0 as? [String: Any] }
            guard dicts.count == array.count else {
                return .skip("existing approvals entry is not a list — add the hook to shell-hooks-allowlist.json manually")
            }
            approvals = dicts
        }

        let command = SetupCommand.hookCommand(binaryPath, adapter: .hermes)
        var merged: [[String: Any]] = []
        var placed = false
        for entry in approvals {
            guard isOurs(entry) else {
                merged.append(entry)
                continue
            }
            guard !placed else { continue }
            var updated = entry
            updated["event"] = event
            updated["command"] = command
            merged.append(updated)
            placed = true
        }
        if !placed {
            merged.append(["event": event, "command": command])
        }
        root["approvals"] = merged

        if SetupJSON.canonical(root) == before { return .noChange(original) }
        guard let rendered = SetupJSON.render(root) else {
            return .skip("could not serialise shell-hooks-allowlist.json — left untouched")
        }
        return .update(rendered)
    }

    public static func remove(text: String?) -> SetupEdit {
        let original = SetupText.stripBOM(text ?? "")
        guard !original.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return .noChange("") }
        guard var root = SetupJSON.object(from: original) else {
            return .skip("existing shell-hooks-allowlist.json is not valid JSON — left untouched")
        }
        guard let raw = root["approvals"] as? [Any] else { return .noChange(original) }
        let dicts = raw.compactMap { $0 as? [String: Any] }
        guard dicts.count == raw.count else {
            return .skip("existing approvals entry is not a list — left untouched")
        }

        let kept = dicts.filter { !isOurs($0) }
        guard kept.count != dicts.count else { return .noChange(original) }
        root["approvals"] = kept
        guard let rendered = SetupJSON.render(root) else {
            return .skip("could not serialise shell-hooks-allowlist.json — left untouched")
        }
        return .update(rendered)
    }

    static func isOurs(_ entry: [String: Any]) -> Bool {
        guard let command = entry["command"] as? String else { return false }
        return SetupCommand.isOurCommandString(command)
    }
}

// MARK: - Codex

public enum CodexHooksEditor {
    public static func apply(text: String?, binaryPath: String) -> SetupEdit {
        let original = SetupText.stripBOM(text ?? "")
        var root: [String: Any]
        if original.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            root = [:]
        } else {
            guard let parsed = SetupJSON.object(from: original) else {
                return .skip("existing hooks.json is not valid JSON — left untouched")
            }
            root = parsed
        }
        let before = SetupJSON.canonical(root)

        var hooks: [String: Any] = [:]
        if let existing = root["hooks"] {
            guard let dict = existing as? [String: Any] else {
                return .skip("existing hooks block is not an object — merge hooks/codex-hooks.json manually")
            }
            hooks = dict
        }

        let command = SetupCommand.hookCommand(binaryPath, adapter: .codex)
        guard let groups = SetupHookGroups.merge(
            hooks["PreToolUse"],
            command: command,
            matcher: "^Bash$"
        ) else {
            return .skip("existing PreToolUse hooks are not matcher groups — merge hooks/codex-hooks.json manually")
        }
        hooks["PreToolUse"] = groups
        root["hooks"] = hooks

        if SetupJSON.canonical(root) == before { return .noChange(original) }
        guard let rendered = SetupJSON.render(root) else {
            return .skip("could not serialise hooks.json — left untouched")
        }
        return .update(rendered)
    }

    public static func remove(text: String?) -> SetupEdit {
        let original = SetupText.stripBOM(text ?? "")
        guard !original.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return .noChange("") }
        guard var root = SetupJSON.object(from: original) else {
            return .skip("existing hooks.json is not valid JSON — left untouched")
        }
        let before = SetupJSON.canonical(root)
        guard var hooks = root["hooks"] as? [String: Any] else { return .noChange(original) }
        guard let raw = hooks["PreToolUse"] else { return .noChange(original) }
        guard let stripped = SetupHookGroups.strip(raw) else {
            return .skip("existing PreToolUse hooks are not matcher groups — left untouched")
        }

        if stripped.isEmpty {
            hooks.removeValue(forKey: "PreToolUse")
        } else {
            hooks["PreToolUse"] = stripped
        }
        if hooks.isEmpty {
            root.removeValue(forKey: "hooks")
        } else {
            root["hooks"] = hooks
        }

        if SetupJSON.canonical(root) == before { return .noChange(original) }
        guard let rendered = SetupJSON.render(root) else {
            return .skip("could not serialise hooks.json — left untouched")
        }
        return .update(rendered)
    }
}

// MARK: - Cursor

public enum CursorHooksEditor {
    public static func apply(text: String?, binaryPath: String) -> SetupEdit {
        let original = SetupText.stripBOM(text ?? "")
        var root: [String: Any]
        if original.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            root = [:]
        } else {
            guard let parsed = SetupJSON.object(from: original) else {
                return .skip("existing hooks.json is not valid JSON — left untouched")
            }
            root = parsed
        }
        let before = SetupJSON.canonical(root)

        if root["version"] == nil || root["version"] is NSNull {
            root["version"] = 1
        }

        var hooks: [String: Any] = [:]
        if let existing = root["hooks"] {
            guard let dict = existing as? [String: Any] else {
                return .skip("existing hooks block is not an object — merge hooks/cursor-hooks.json manually")
            }
            hooks = dict
        }

        let command = SetupCommand.hookCommand(binaryPath, adapter: .cursor)
        guard let groups = SetupHookGroups.merge(
            hooks["beforeShellExecution"],
            command: command,
            matcher: nil,
            extras: ["failClosed": true]
        ) else {
            return .skip("existing beforeShellExecution hooks are not matcher groups — merge hooks/cursor-hooks.json manually")
        }
        hooks["beforeShellExecution"] = groups
        root["hooks"] = hooks

        if SetupJSON.canonical(root) == before { return .noChange(original) }
        guard let rendered = SetupJSON.render(root) else {
            return .skip("could not serialise hooks.json — left untouched")
        }
        return .update(rendered)
    }

    public static func remove(text: String?) -> SetupEdit {
        let original = SetupText.stripBOM(text ?? "")
        guard !original.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return .noChange("") }
        guard var root = SetupJSON.object(from: original) else {
            return .skip("existing hooks.json is not valid JSON — left untouched")
        }
        let before = SetupJSON.canonical(root)
        guard var hooks = root["hooks"] as? [String: Any] else { return .noChange(original) }
        guard let raw = hooks["beforeShellExecution"] else { return .noChange(original) }
        guard let stripped = SetupHookGroups.strip(raw, cleaning: ["failClosed": true]) else {
            return .skip("existing beforeShellExecution hooks are not matcher groups — left untouched")
        }

        if stripped.isEmpty {
            hooks.removeValue(forKey: "beforeShellExecution")
        } else {
            hooks["beforeShellExecution"] = stripped
        }
        if hooks.isEmpty {
            root.removeValue(forKey: "hooks")
        } else {
            root["hooks"] = hooks
        }

        if SetupJSON.canonical(root) == before { return .noChange(original) }
        guard let rendered = SetupJSON.render(root) else {
            return .skip("could not serialise hooks.json — left untouched")
        }
        return .update(rendered)
    }
}

// MARK: - Manager

public struct SetupManager {
    public struct HermesHome: Equatable {
        public var label: String
        public var directory: URL
        public var configURL: URL
        public var allowlistURL: URL

        public init(label: String, directory: URL) {
            self.label = label
            self.directory = directory
            self.configURL = directory.appendingPathComponent("config.yaml")
            self.allowlistURL = directory.appendingPathComponent("shell-hooks-allowlist.json")
        }
    }

    public let homeDir: URL
    public let binaryPath: String
    public let dryRun: Bool
    private let fileManager: FileManager

    public init(homeDir: URL, binaryPath: String, dryRun: Bool = false, fileManager: FileManager = .default) {
        self.homeDir = homeDir
        self.binaryPath = binaryPath
        self.dryRun = dryRun
        self.fileManager = fileManager
    }

    /// Absolute path written into hooks: GUI-launched agents rarely have
    /// ~/.local/bin or /opt/homebrew/bin on PATH.
    public static func resolveBinaryPath(
        override: String? = nil,
        homeDir: URL,
        executablePath: String? = nil
    ) -> String {
        if let override, !override.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            // Expand `~` against the injected home so tests and sandboxes never
            // reach the process owner's real home directory.
            let expanded: String
            if override == "~" {
                expanded = homeDir.path
            } else if override.hasPrefix("~/") {
                expanded = homeDir.appendingPathComponent(String(override.dropFirst(2))).path
            } else {
                expanded = override
            }
            return URL(fileURLWithPath: expanded).standardizedFileURL.resolvingSymlinksInPath().path
        }
        if let executablePath, !executablePath.isEmpty {
            return URL(fileURLWithPath: executablePath).standardizedFileURL.resolvingSymlinksInPath().path
        }
        return homeDir.appendingPathComponent(".local/bin/agent-enclave").path
    }

    // MARK: detection

    public func detectedAgents() -> [SetupAgent] {
        SetupAgent.allCases.filter { agent in
            var isDirectory: ObjCBool = false
            let url = homeDir.appendingPathComponent(agent.detectionPath)
            return fileManager.fileExists(atPath: url.path, isDirectory: &isDirectory) && isDirectory.boolValue
        }
    }

    public func hermesHomes() -> [HermesHome] {
        let root = homeDir.appendingPathComponent(".hermes")
        var isDirectory: ObjCBool = false
        guard fileManager.fileExists(atPath: root.path, isDirectory: &isDirectory), isDirectory.boolValue else {
            return []
        }

        var homes = [HermesHome(label: "default", directory: root)]
        let profiles = root.appendingPathComponent("profiles")
        guard let entries = try? fileManager.contentsOfDirectory(
            at: profiles,
            includingPropertiesForKeys: [.isDirectoryKey],
            options: [.skipsHiddenFiles]
        ) else {
            return homes
        }

        for entry in entries.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) {
            let name = entry.lastPathComponent
            if name.hasPrefix(".") { continue }
            var profileIsDirectory: ObjCBool = false
            guard fileManager.fileExists(atPath: entry.path, isDirectory: &profileIsDirectory),
                  profileIsDirectory.boolValue else { continue }
            guard fileManager.fileExists(atPath: entry.appendingPathComponent("config.yaml").path) else { continue }
            homes.append(HermesHome(label: name, directory: entry))
        }
        return homes
    }

    // MARK: install / remove

    public func install(agents: [SetupAgent]) -> [SetupAgentOutcome] {
        agents.map { install(agent: $0) }
    }

    public func remove(agents: [SetupAgent]) -> [SetupAgentOutcome] {
        agents.map { remove(agent: $0) }
    }

    public func install(agent: SetupAgent) -> SetupAgentOutcome {
        let changes: [SetupChange]
        switch agent {
        case .claude:
            changes = [edit(fileURL(for: agent)) { ClaudeHooksEditor.apply(text: $0, binaryPath: binaryPath) }]
        case .antigravity:
            changes = [edit(fileURL(for: agent)) { AntigravityHooksEditor.apply(text: $0, binaryPath: binaryPath) }]
        case .hermes:
            changes = hermesChanges(install: true)
        case .codex:
            changes = [edit(fileURL(for: agent)) { CodexHooksEditor.apply(text: $0, binaryPath: binaryPath) }]
        case .cursor:
            changes = [edit(fileURL(for: agent)) { CursorHooksEditor.apply(text: $0, binaryPath: binaryPath) }]
        }
        return outcome(agent, changes)
    }

    public func remove(agent: SetupAgent) -> SetupAgentOutcome {
        let changes: [SetupChange]
        switch agent {
        case .claude:
            changes = [edit(fileURL(for: agent)) { ClaudeHooksEditor.remove(text: $0) }]
        case .antigravity:
            changes = [edit(fileURL(for: agent)) { AntigravityHooksEditor.remove(text: $0) }]
        case .hermes:
            changes = hermesChanges(install: false)
        case .codex:
            changes = [edit(fileURL(for: agent)) { CodexHooksEditor.remove(text: $0) }]
        case .cursor:
            changes = [edit(fileURL(for: agent)) { CursorHooksEditor.remove(text: $0) }]
        }
        return outcome(agent, changes)
    }

    private func fileURL(for agent: SetupAgent) -> URL {
        homeDir.appendingPathComponent(agent.configPath)
    }

    private func hermesChanges(install: Bool) -> [SetupChange] {
        let homes = hermesHomes()
        guard !homes.isEmpty else {
            return [SetupChange(
                path: homeDir.appendingPathComponent(SetupAgent.hermes.configPath).path,
                status: .absent,
                detail: "no Hermes install found"
            )]
        }

        var changes: [SetupChange] = []
        for home in homes {
            if install {
                changes.append(edit(home.configURL) {
                    HermesConfigHooksEditor.apply(text: $0, binaryPath: binaryPath)
                })
                changes.append(edit(home.allowlistURL) {
                    HermesAllowlistEditor.apply(text: $0, binaryPath: binaryPath)
                })
            } else {
                changes.append(edit(home.configURL) {
                    HermesConfigHooksEditor.remove(text: $0)
                })
                changes.append(edit(home.allowlistURL) {
                    HermesAllowlistEditor.remove(text: $0)
                })
            }
        }
        return changes
    }

    private func outcome(_ agent: SetupAgent, _ changes: [SetupChange]) -> SetupAgentOutcome {
        SetupAgentOutcome(agent: agent, detected: detectedAgents().contains(agent), changes: changes)
    }

    // MARK: file IO

    private func read(_ url: URL) -> String? {
        guard let data = fileManager.contents(atPath: url.path) else { return nil }
        return SetupText.stripBOM(String(decoding: data, as: UTF8.self))
    }

    private func edit(_ url: URL, transform: (String?) -> SetupEdit) -> SetupChange {
        let exists = fileManager.fileExists(atPath: url.path)
        var text: String?
        if exists {
            guard let loaded = read(url) else {
                return SetupChange(path: url.path, status: .skipped, detail: "could not read file — left untouched")
            }
            text = loaded
        }
        return persist(transform(text), at: url, existed: exists)
    }

    private func persist(_ edit: SetupEdit, at url: URL, existed: Bool) -> SetupChange {
        if let reason = edit.skipReason {
            return SetupChange(path: url.path, status: .skipped, detail: reason)
        }
        if !edit.changed {
            return SetupChange(path: url.path, status: existed ? .unchanged : .absent)
        }
        let status: SetupStatus = existed ? .updated : .created
        if dryRun { return SetupChange(path: url.path, status: status) }
        do {
            try write(edit.text, to: url, backup: existed)
        } catch {
            return SetupChange(path: url.path, status: .skipped, detail: "could not write: \(error.localizedDescription)")
        }
        return SetupChange(path: url.path, status: status)
    }

    private func write(_ text: String, to url: URL, backup: Bool) throws {
        try fileManager.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)

        var permissions: NSNumber?
        if backup {
            let backupURL = URL(fileURLWithPath: url.path + ".bak-agent-enclave")
            if !fileManager.fileExists(atPath: backupURL.path) {
                try fileManager.copyItem(at: url, to: backupURL)
            }
            if let attributes = try? fileManager.attributesOfItem(atPath: url.path) {
                permissions = attributes[.posixPermissions] as? NSNumber
            }
        }

        guard let data = text.data(using: .utf8) else {
            throw NSError(
                domain: "agent-enclave.setup",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "hook config is not UTF-8"]
            )
        }
        try data.write(to: url, options: .atomic)
        if let permissions {
            try? fileManager.setAttributes([.posixPermissions: permissions], ofItemAtPath: url.path)
        }
    }
}

// MARK: - Presentation

public enum SetupFormat {
    public static func shorten(_ path: String, homeDir: URL) -> String {
        for home in [homeDir.path, homeDir.standardizedFileURL.path] {
            if path == home { return "~" }
            if path.hasPrefix(home + "/") { return "~/" + String(path.dropFirst(home.count + 1)) }
        }
        return path
    }

    public static func changeLine(agent: SetupAgent, change: SetupChange, homeDir: URL) -> String {
        let name = agent.rawValue.padding(toLength: 12, withPad: " ", startingAt: 0)
        let status = change.status.rawValue.padding(toLength: 10, withPad: " ", startingAt: 0)
        var line = "  \(name)\(status)\(shorten(change.path, homeDir: homeDir))"
        if let detail = change.detail, !detail.isEmpty { line += " — \(detail)" }
        return line
    }
}
