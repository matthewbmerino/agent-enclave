import Foundation
import Darwin

/// One output redirection attached to a simple command.
public struct Redirect: Equatable {
    /// `>>` when true, `>` when false.
    public var isAppend: Bool
    /// Raw target token exactly as written.
    public var target: String

    public init(isAppend: Bool, target: String) {
        self.isAppend = isAppend
        self.target = target
    }
}

/// A single simple command inside a compound shell line.
public struct Segment: Equatable {
    /// Tokens with quoting removed. `bash -c "rm -rf /"` yields
    /// `["bash", "-c", "rm -rf /"]`.
    public var words: [String]
    /// Raw text of this segment, used for matching and reporting.
    public var raw: String
    public var redirects: [Redirect]
    /// Input redirection targets (`< file`), excluding heredocs (`<<`) and fd duplications (`<&N`).
    public var inputRedirects: [String]
    /// Payloads from `$(…)`, backticks and `<(…)` / `>(…)`.
    public var substitutions: [String]
    public var isPipedFromPrevious: Bool
    public var pipesToNext: Bool
    /// Effective working directory for this segment after any preceding `cd`.
    public var cwd: String
    /// True when a preceding `cd` targeted a path we cannot resolve statically.
    public var hasUnresolvedCwd: Bool
    public var index: Int

    public init(
        words: [String] = [],
        raw: String = "",
        redirects: [Redirect] = [],
        inputRedirects: [String] = [],
        substitutions: [String] = [],
        isPipedFromPrevious: Bool = false,
        pipesToNext: Bool = false,
        cwd: String = "/",
        hasUnresolvedCwd: Bool = false,
        index: Int = 0
    ) {
        self.words = words
        self.raw = raw
        self.redirects = redirects
        self.inputRedirects = inputRedirects
        self.substitutions = substitutions
        self.isPipedFromPrevious = isPipedFromPrevious
        self.pipesToNext = pipesToNext
        self.cwd = cwd
        self.hasUnresolvedCwd = hasUnresolvedCwd
        self.index = index
    }

    /// First word with any leading directory stripped (`/bin/rm` -> `rm`).
    public var commandName: String {
        guard let first = words.first else { return "" }
        return (first as NSString).lastPathComponent
    }

    public var arguments: [String] {
        words.count > 1 ? Array(words.dropFirst()) : []
    }

    /// True when this segment receives piped stdin from the previous one.
    public var receivesPipe: Bool { isPipedFromPrevious }
}

/// Fully parsed command line.
public struct ParsedCommand: Equatable {
    public var segments: [Segment]
    public var cwd: String
    public var raw: String
    /// Segments produced by recursively parsing `$(…)`, backticks and payloads.
    public var nested: [ParsedCommand]

    public init(segments: [Segment], cwd: String, raw: String, nested: [ParsedCommand] = []) {
        self.segments = segments
        self.cwd = cwd
        self.raw = raw
        self.nested = nested
    }

    /// Every segment at this level plus every nested segment, depth-first.
    public var allSegments: [Segment] {
        segments + nested.flatMap { $0.allSegments }
    }
}

/// Three-stage, zero-dependency shell parser: compound split, tokenise,
/// payload extraction. It is not a shell — it is a conservative approximation
/// whose failure mode is "see more commands than a real shell would".
public enum CommandParser {

    /// Placeholder used for a working directory we cannot resolve statically.
    public static let unresolvedCwd = "/__agent_enclave_unresolved_cwd__"

    // MARK: - Entry point

    public static func parse(_ command: String, cwd: String, homeDir: String) -> ParsedCommand {
        parse(command, cwd: cwd, homeDir: homeDir, depth: 0)
    }

    private static func parse(_ command: String, cwd: String, homeDir: String, depth: Int) -> ParsedCommand {
        let chunks = splitSegments(command)
        var segments: [Segment] = []
        var currentCwd = cwd
        var currentCwdUnresolved = false

        for (offset, chunk) in chunks.enumerated() {
            let tokenized = tokenize(stripSubshellParens(chunk.text))
            let segment = Segment(
                words: tokenized.words,
                raw: chunk.text,
                redirects: tokenized.redirects,
                inputRedirects: tokenized.inputRedirects,
                substitutions: tokenized.substitutions,
                isPipedFromPrevious: chunk.pipedFromPrevious,
                pipesToNext: chunk.pipesToNext,
                cwd: currentCwd,
                hasUnresolvedCwd: currentCwdUnresolved,
                index: offset
            )
            segments.append(segment)

            // A `cd` or `pushd` only affects the segments that follow it on the same line.
            if segment.commandName == "cd" || segment.commandName == "pushd" {
                var cdArgs = segment.arguments
                if cdArgs.first == "--" { cdArgs.removeFirst() }
                let target = cdArgs.first
                if let target {
                    if PathResolver.hasUnexpandedVariable(target) {
                        currentCwdUnresolved = true
                        currentCwd = unresolvedCwd
                    } else if target == "-" {
                        currentCwdUnresolved = true
                        currentCwd = unresolvedCwd
                    } else {
                        currentCwd = PathResolver.canonicalize(target, cwd: currentCwd, homeDir: homeDir)
                        currentCwdUnresolved = false
                    }
                } else {
                    currentCwd = homeDir
                    currentCwdUnresolved = false
                }
            }
        }

        var nested: [ParsedCommand] = []
        if depth < 3 {
            for segment in segments {
                for payload in segment.substitutions {
                    nested.append(parse(payload, cwd: segment.cwd, homeDir: homeDir, depth: depth + 1))
                }
                for payload in inlinePayloads(segment) {
                    nested.append(parse(payload, cwd: segment.cwd, homeDir: homeDir, depth: depth + 1))
                }
            }
        }

        return ParsedCommand(segments: segments, cwd: cwd, raw: command, nested: nested)
    }

    /// Strips outer subshell / brace grouping delimiters `( … )` or `{ … }` around
    /// a split segment so `(cd /etc; rm hosts)` tracks `cd /etc` cleanly.
    static func stripSubshellParens(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while s.hasPrefix("(") && !s.hasPrefix("((") {
            s.removeFirst()
            s = s.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        while s.hasSuffix(")") && !s.hasSuffix("))") {
            // Keep balanced `$()` / process-substitution closing parens intact.
            let opens = s.filter { $0 == "(" }.count
            let closes = s.filter { $0 == ")" }.count
            guard closes > opens else { break }
            s.removeLast()
            s = s.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return s
    }

    // MARK: - Stage 1: compound splitting

    struct Chunk {
        var text: String
        var pipedFromPrevious: Bool
        var pipesToNext: Bool
    }

    /// Splits on `&&`, `||`, `;`, `|`, `&` and newlines at quote depth zero.
    /// Redirection operators such as `2>&1` and `&>` are kept intact.
    static func splitSegments(_ command: String) -> [Chunk] {
        var chunks: [String] = []
        var current = ""
        var inSingle = false
        var inDouble = false
        var escaped = false
        var connectedByPipe: [Bool] = []
        var pendingPipe = false

        let characters = Array(command)
        var index = 0
        while index < characters.count {
            let character = characters[index]

            if escaped {
                current.append(character)
                escaped = false
                index += 1
                continue
            }
            if inSingle {
                current.append(character)
                if character == "'" { inSingle = false }
                index += 1
                continue
            }
            if inDouble {
                current.append(character)
                if character == "\\" { escaped = true }
                if character == "\"" { inDouble = false }
                index += 1
                continue
            }

            switch character {
            case "\\":
                current.append(character)
                escaped = true
                index += 1

            case "'":
                current.append(character)
                inSingle = true
                index += 1

            case "\"":
                current.append(character)
                inDouble = true
                index += 1

            case "&":
                let next = index + 1 < characters.count ? characters[index + 1] : "\0"
                let previous = current.last
                if previous == ">" || previous == "<" {
                    // `2>&1`, `&>file` — part of a redirection, not a separator.
                    current.append(character)
                    index += 1
                    continue
                }
                if next == "&" {
                    chunks.append(current)
                    connectedByPipe.append(pendingPipe)
                    pendingPipe = false
                    current = ""
                    index += 2
                } else {
                    chunks.append(current)
                    connectedByPipe.append(pendingPipe)
                    pendingPipe = false
                    current = ""
                    index += 1
                }

            case "|":
                let next = index + 1 < characters.count ? characters[index + 1] : "\0"
                chunks.append(current)
                connectedByPipe.append(pendingPipe)
                current = ""
                pendingPipe = true
                index += next == "|" ? 2 : 1
                if next == "|" { pendingPipe = false }

            case ";":
                chunks.append(current)
                connectedByPipe.append(pendingPipe)
                pendingPipe = false
                current = ""
                index += 1

            case "\n":
                chunks.append(current)
                connectedByPipe.append(pendingPipe)
                pendingPipe = false
                current = ""
                index += 1

            default:
                current.append(character)
                index += 1
            }
        }
        chunks.append(current)
        connectedByPipe.append(pendingPipe)

        var output: [Chunk] = []
        for (offset, text) in chunks.enumerated() {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            var previousPipe = offset < connectedByPipe.count ? connectedByPipe[offset] : false
            // A pipe may connect across an empty chunk (`a | | b`); look back.
            if !previousPipe && offset > 0 {
                var probe = offset - 1
                while probe >= 0 {
                    if !chunks[probe].trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        previousPipe = connectedByPipe[probe]
                        break
                    }
                    probe -= 1
                }
            }
            output.append(Chunk(text: trimmed, pipedFromPrevious: previousPipe, pipesToNext: false))
        }
        for index in 0..<output.count where index + 1 < output.count {
            if connectedByPipe.count > index, connectedByPipe[index], output[index + 1].pipedFromPrevious {
                // Already consistent; explicit assignment keeps intent readable.
                output[index].pipesToNext = true
            }
        }
        // Recompute pipesToNext directly from the following chunk's inlet flag.
        for index in output.indices where index + 1 < output.count {
            output[index].pipesToNext = output[index + 1].pipedFromPrevious
        }
        return output
    }

    // MARK: - Stage 2: tokenizer

    struct Tokenized {
        var words: [String]
        var redirects: [Redirect]
        var inputRedirects: [String]
        var substitutions: [String]
    }

    static func tokenize(_ text: String) -> Tokenized {
        var words: [String] = []
        var redirects: [Redirect] = []
        var inputRedirects: [String] = []
        var substitutions: [String] = []
        var current = ""
        var hasCurrent = false

        var inSingle = false
        var inDouble = false
        var escaped = false
        var pendingRedirect: Bool?
        var pendingInputRedirect = false

        let characters = Array(text)
        var index = 0

        func flushWord() {
            guard hasCurrent else { return }
            if let append = pendingRedirect {
                redirects.append(Redirect(isAppend: append, target: current))
                pendingRedirect = nil
            } else if pendingInputRedirect {
                inputRedirects.append(current)
                pendingInputRedirect = false
            } else {
                words.append(current)
            }
            current = ""
            hasCurrent = false
        }

        func appendCapture(_ payload: String) {
            substitutions.append(payload)
        }

        while index < characters.count {
            let character = characters[index]

            if escaped {
                current.append(character)
                hasCurrent = true
                escaped = false
                index += 1
                continue
            }
            if inSingle {
                if character == "'" {
                    inSingle = false
                } else {
                    current.append(character)
                    hasCurrent = true
                }
                index += 1
                continue
            }
            if inDouble {
                if character == "\\" {
                    escaped = true
                } else if character == "\"" {
                    inDouble = false
                } else if character == "$", index + 1 < characters.count, characters[index + 1] == "(" {
                    if let captured = captureBalanced(characters, from: index + 1) {
                        appendCapture(captured.payload)
                        current.append(contentsOf: captured.raw)
                        hasCurrent = true
                        index = captured.end
                        continue
                    }
                    current.append(character)
                    hasCurrent = true
                } else {
                    current.append(character)
                    hasCurrent = true
                }
                index += 1
                continue
            }

            switch character {
            case "\\":
                escaped = true
                index += 1

            case "'":
                inSingle = true
                hasCurrent = true
                index += 1

            case "\"":
                inDouble = true
                hasCurrent = true
                index += 1

            case " ", "\t", "\r", "\n":
                flushWord()
                index += 1

            case ">", "<":
                let next = index + 1 < characters.count ? characters[index + 1] : "\0"
                if character == ">" && next == "(" {
                    if let captured = captureBalanced(characters, from: index + 1) {
                        appendCapture(captured.payload)
                        current.append(contentsOf: captured.raw)
                        hasCurrent = true
                        index = captured.end
                        continue
                    }
                }
                if character == "<" && next == "(" {
                    if let captured = captureBalanced(characters, from: index + 1) {
                        appendCapture(captured.payload)
                        current.append(contentsOf: captured.raw)
                        hasCurrent = true
                        index = captured.end
                        continue
                    }
                }
                let isAppend = character == ">" && next == ">"
                let isClobber = character == ">" && next == "|"
                if character == "<" {
                    // Input redirection: record `< file` targets while ignoring heredocs (`<<`, `<<<`) and fd duplications (`<&N`).
                    flushWord()
                    if next == "<" {
                        index += 2
                        if index < characters.count, characters[index] == "<" { index += 1 }
                        continue
                    }
                    index += 1
                    if index < characters.count, characters[index] == "&" {
                        index += 1
                        while index < characters.count, characters[index].isNumber || characters[index] == "-" {
                            index += 1
                        }
                        continue
                    }
                    pendingInputRedirect = true
                    continue
                }
                // Strip fd-prefix (`2>`, `1>`) and handle fd-duplication (`2>&1`, `>&2`).
                if hasCurrent, current.allSatisfy({ $0.isNumber }) {
                    current.removeAll(keepingCapacity: true)
                    hasCurrent = false
                } else {
                    flushWord()
                }
                if !isAppend && !isClobber && next == "&" {
                    // `>&1`, `2>&1`, `>&-`: consume target fd cleanly without emitting fake words.
                    index += 2
                    while index < characters.count, characters[index].isNumber || characters[index] == "-" {
                        index += 1
                    }
                    continue
                }
                pendingRedirect = isAppend
                index += isAppend || isClobber ? 2 : 1

            case "&":
                let next = index + 1 < characters.count ? characters[index + 1] : "\0"
                if next == ">" {
                    flushWord()
                    pendingRedirect = false
                    index += 2
                } else if index > 0, characters[index - 1].isNumber, pendingRedirect == nil {
                    // Bare `2>&1` style duplication: drop it.
                    if !hasCurrent { index += 1 } else {
                        current.append(character)
                        hasCurrent = true
                        index += 1
                    }
                } else {
                    current.append(character)
                    hasCurrent = true
                    index += 1
                }

            case "$":
                let next = index + 1 < characters.count ? characters[index + 1] : "\0"
                if next == "(" {
                    if let captured = captureBalanced(characters, from: index + 1) {
                        appendCapture(captured.payload)
                        current.append(contentsOf: captured.raw)
                        hasCurrent = true
                        index = captured.end
                        continue
                    }
                }
                if next == "'" {
                    // Preserve ANSI-C `$'...'` quoting verbatim so `hasUnexpandedVariable`
                    // flags obfuscated paths like `rm $'/etc/hosts'`.
                    current.append("$")
                    current.append("'")
                    hasCurrent = true
                    index += 2
                    while index < characters.count {
                        let ch = characters[index]
                        current.append(ch)
                        index += 1
                        if ch == "\\" && index < characters.count {
                            current.append(characters[index])
                            index += 1
                        } else if ch == "'" {
                            break
                        }
                    }
                    continue
                }
                current.append(character)
                hasCurrent = true
                index += 1

            case "`":
                if let captured = captureBacktick(characters, from: index) {
                    appendCapture(captured.payload)
                    current.append(contentsOf: captured.raw)
                    hasCurrent = true
                    index = captured.end
                    continue
                }
                current.append(character)
                hasCurrent = true
                index += 1

            default:
                current.append(character)
                hasCurrent = true
                index += 1
            }
        }
        flushWord()
        return Tokenized(words: words, redirects: redirects, inputRedirects: inputRedirects, substitutions: substitutions)
    }

    struct Capture {
        var payload: String
        var raw: String
        var end: Int
    }

    /// Captures `( … )` starting at `open` (which must point at `(`).
    /// `end` is the index just past the closing parenthesis.
    static func captureBalanced(_ characters: [Character], from open: Int) -> Capture? {
        guard open < characters.count, characters[open] == "(" else { return nil }
        var depth = 0
        var index = open
        var inSingle = false
        var inDouble = false
        var escaped = false
        while index < characters.count {
            let character = characters[index]
            if escaped {
                escaped = false
                index += 1
                continue
            }
            if inSingle {
                if character == "'" { inSingle = false }
                index += 1
                continue
            }
            if inDouble {
                if character == "\\" { escaped = true }
                if character == "\"" { inDouble = false }
                index += 1
                continue
            }
            if character == "\\" { escaped = true; index += 1; continue }
            if character == "'" { inSingle = true; index += 1; continue }
            if character == "\"" { inDouble = true; index += 1; continue }
            if character == "(" { depth += 1 }
            if character == ")" {
                depth -= 1
                if depth == 0 {
                    let payloadStart = open + 1
                    let payload = String(characters[payloadStart..<index])
                    // Include the operator (`$`, `>`, `<`) so the reconstructed
                    // word keeps the `$(` marker that makes it unresolvable.
                    let operatorStart = open > 0 ? open - 1 : open
                    let raw = String(characters[operatorStart...index])
                    return Capture(payload: payload, raw: raw, end: index + 1)
                }
            }
            index += 1
        }
        return nil
    }

    static func captureBacktick(_ characters: [Character], from open: Int) -> Capture? {
        guard open < characters.count, characters[open] == "`" else { return nil }
        var index = open + 1
        var escaped = false
        while index < characters.count {
            let character = characters[index]
            if escaped { escaped = false; index += 1; continue }
            if character == "\\" { escaped = true; index += 1; continue }
            if character == "`" {
                let payload = String(characters[(open + 1)..<index])
                let raw = String(characters[open...index])
                return Capture(payload: payload, raw: raw, end: index + 1)
            }
            index += 1
        }
        return nil
    }

    // MARK: - Stage 3: payload extraction

    private static let interpretersWithCommandFlag: Set<String> = [
        "sh", "bash", "zsh", "dash", "ksh",
    ]

    private static let inlineCodeFlags: [String: Set<String>] = [
        "python": ["-c"], "python3": ["-c"], "python2": ["-c"],
        "node": ["-e", "--eval", "-p", "--print"],
        "ruby": ["-e"], "perl": ["-e"], "php": ["-r"],
    ]

    /// Payloads a segment carries inline: `sh -c '…'`, `eval '…'`, `python -c`.
    public static func inlinePayloads(_ segment: Segment) -> [String] {
        var payloads: [String] = []
        let name = segment.commandName
        let arguments = segment.arguments

        if name == "eval" {
            let joined = arguments.joined(separator: " ")
            if !joined.isEmpty { payloads.append(joined) }
            return payloads
        }

        if interpretersWithCommandFlag.contains(name) {
            for (offset, argument) in arguments.enumerated() {
                if argument == "-c", offset + 1 < arguments.count {
                    payloads.append(arguments[offset + 1])
                }
            }
        }

        if let flags = inlineCodeFlags[name] {
            for (offset, argument) in arguments.enumerated() {
                if flags.contains(argument), offset + 1 < arguments.count {
                    payloads.append(arguments[offset + 1])
                }
                // `python3 -c'code'` arrives as a single token.
                for flag in flags where argument.hasPrefix(flag) && argument.count > flag.count {
                    let payload = String(argument.dropFirst(flag.count))
                    if !payload.isEmpty { payloads.append(payload) }
                }
            }
        }
        return payloads
    }

    /// Script files handed to an interpreter. Only existing regular files of at
    /// most 256 KB are read, and only for interpreters that execute them.
    public static func scriptPayloads(_ segment: Segment, homeDir: String, maxBytes: Int = 256 * 1024) -> [String] {
        let name = segment.commandName
        let scriptInterpreters: Set<String> = ["sh", "bash", "zsh", "dash", "ksh", "python", "python3", "node", "ruby", "perl"]
        guard scriptInterpreters.contains(name) else { return [] }

        let flagsWithValues: Set<String> = ["-c", "-m", "-e", "-r", "-p", "--eval", "--print"]
        var candidate: String?
        var offset = 0
        let arguments = segment.arguments
        while offset < arguments.count {
            let argument = arguments[offset]
            if flagsWithValues.contains(argument) {
                offset += 2
                continue
            }
            if argument.hasPrefix("-") && argument.count > 1 {
                offset += 1
                continue
            }
            candidate = argument
            break
        }
        guard let candidate, !candidate.isEmpty else { return [] }
        guard !PathResolver.hasUnexpandedVariable(candidate) else { return [] }

        let resolved = PathResolver.canonicalize(candidate, cwd: segment.cwd, homeDir: homeDir)
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: resolved, isDirectory: &isDirectory), !isDirectory.boolValue else {
            return []
        }
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: resolved),
              let size = attributes[.size] as? NSNumber, size.intValue <= maxBytes else {
            return []
        }
        guard let data = FileManager.default.contents(atPath: resolved),
              let text = String(data: data, encoding: .utf8) else {
            return []
        }
        return [text]
    }
}
