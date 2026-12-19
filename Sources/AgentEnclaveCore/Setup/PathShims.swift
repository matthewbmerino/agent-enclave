import Foundation

/// Layer-2 shims: a tiny `PATH` directory that only gates commands launched from
/// inside an agent session.
///
/// The shims are plain POSIX `sh` scripts. A human typing `rm` never touches
/// agent-enclave — the script `exec`s the real binary immediately. Only when one
/// of the five agent environment variables is set does it ask the gate first, and
/// it runs the command only if the gate exits 0.
public enum PathShims {

    /// Tools worth wrapping: destroyers, history rewriters and infra verbs.
    public static let tools = ["rm", "git", "terraform", "kubectl"]

    /// Variables that mark a process as living inside an agent session.
    public static let agentEnvironmentVariables = [
        "ANTIGRAVITY_AGENT",
        "CLAUDECODE",
        "HERMES_SESSION_ID",
        "CODEX_THREAD_ID",
        "CURSOR_AGENT",
    ]

    public static func shimsDirectory(stateDir: URL) -> URL {
        stateDir.appendingPathComponent("shims", isDirectory: true)
    }

    public static func shimURL(stateDir: URL, tool: String) -> URL {
        shimsDirectory(stateDir: stateDir).appendingPathComponent(tool, isDirectory: false)
    }

    // MARK: Script

    /// The exact bytes installed for one tool.
    ///
    /// Every interpolated value is single-quoted, so a path containing spaces,
    /// quotes or `$(...)` can never become shell code.
    public static func renderShimScript(tool: String, binaryPath: String, shimsDir: String) -> String {
        let safeTool = sanitizedTool(tool)
        let script = """
        #!/bin/sh
        # agent-enclave shim for \(safeTool) — generated, safe to delete.
        AE_TOOL=\(quote(safeTool))
        AE_SHIM_DIR=\(quote(shimsDir))
        AE_BINARY=\(quote(binaryPath))

        # Resolve the real tool by walking PATH and skipping the shim itself
        # (handles multiple trailing slashes, symlinks like /tmp -> /private/tmp,
        # and APFS case-insensitivity via `-ef`).
        AE_REAL_BIN=''
        AE_SHIM_DIR_TRIMMED=$AE_SHIM_DIR
        while [ "${AE_SHIM_DIR_TRIMMED%/}" != "$AE_SHIM_DIR_TRIMMED" ]; do
          AE_SHIM_DIR_TRIMMED=${AE_SHIM_DIR_TRIMMED%/}
        done
        AE_OLD_IFS=$IFS
        IFS=':'
        for AE_DIR in $PATH; do
          [ -n "$AE_DIR" ] || AE_DIR='.'
          AE_DIR_TRIMMED=$AE_DIR
          while [ "${AE_DIR_TRIMMED%/}" != "$AE_DIR_TRIMMED" ]; do
            AE_DIR_TRIMMED=${AE_DIR_TRIMMED%/}
          done
          [ "$AE_DIR_TRIMMED" = "$AE_SHIM_DIR_TRIMMED" ] && continue
          AE_CANDIDATE="$AE_DIR/$AE_TOOL"
          if [ -x "$AE_CANDIDATE" ] && [ ! -d "$AE_CANDIDATE" ]; then
            [ "$AE_CANDIDATE" -ef "$0" ] && continue
            AE_REAL_BIN="$AE_CANDIDATE"
            break
          fi
        done
        IFS=$AE_OLD_IFS

        if [ -z "$AE_REAL_BIN" ]; then
          printf '%s\\n' "agent-enclave: $AE_TOOL not found on PATH" >&2
          exit 127
        fi

        # Pass straight through unless a supported agent session is detected.
        AE_AGENT=''
        if [ -n "${ANTIGRAVITY_AGENT:-}" ]; then AE_AGENT='antigravity'
        elif [ -n "${CLAUDECODE:-}" ]; then AE_AGENT='claude'
        elif [ -n "${HERMES_SESSION_ID:-}" ]; then AE_AGENT='hermes'
        elif [ -n "${CODEX_THREAD_ID:-}" ]; then AE_AGENT='codex'
        elif [ -n "${CURSOR_AGENT:-}" ]; then AE_AGENT='cursor'
        fi

        if [ -z "$AE_AGENT" ]; then
          exec "$AE_REAL_BIN" "$@"
        fi

        # Omit --cwd so the gate reads the kernel's true working directory (getcwd)
        # rather than trusting the spoofable $PWD environment variable.
        "$AE_BINARY" shims gate --agent "$AE_AGENT" -- "$AE_TOOL" "$@"
        AE_STATUS=$?
        if [ "$AE_STATUS" -ne 0 ]; then
          exit "$AE_STATUS"
        fi
        exec "$AE_REAL_BIN" "$@"
        """
        return script + "\n"
    }

    // MARK: Install / remove

    @discardableResult
    public static func install(stateDir: URL, binaryPath: String) throws -> [String] {
        let directory = shimsDirectory(stateDir: stateDir)
        do {
            try FileManager.default.createDirectory(
                at: directory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            throw failure("cannot create \(directory.path)")
        }

        var written: [String] = []
        written.reserveCapacity(tools.count)
        for tool in tools {
            let url = directory.appendingPathComponent(tool, isDirectory: false)
            let script = renderShimScript(tool: tool, binaryPath: binaryPath, shimsDir: directory.path)
            guard let data = script.data(using: .utf8) else {
                throw failure("\(tool.utf8.count) bytes of shim text could not be encoded")
            }
            do {
                try data.write(to: url, options: .atomic)
                try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
            } catch {
                throw failure("cannot write \(url.path)")
            }
            written.append(url.path)
        }
        return written
    }

    @discardableResult
    public static func remove(stateDir: URL) throws -> [String] {
        let directory = shimsDirectory(stateDir: stateDir)
        var removed: [String] = []
        for tool in tools {
            let url = directory.appendingPathComponent(tool, isDirectory: false)
            guard FileManager.default.fileExists(atPath: url.path) else { continue }
            do {
                try FileManager.default.removeItem(at: url)
            } catch {
                throw failure("cannot remove \(url.path)")
            }
            removed.append(url.path)
        }
        return removed
    }

    /// True per tool when the shim exists, is executable, and points at `binaryPath`.
    public static func status(stateDir: URL, binaryPath: String) -> [String: Bool] {
        let directory = shimsDirectory(stateDir: stateDir)
        var result: [String: Bool] = [:]
        for tool in tools {
            let url = directory.appendingPathComponent(tool, isDirectory: false)
            guard FileManager.default.isExecutableFile(atPath: url.path),
                  let text = try? String(contentsOfFile: url.path, encoding: .utf8) else {
                result[tool] = false
                continue
            }
            result[tool] = text.contains(binaryPath)
        }
        return result
    }

    // MARK: Support

    /// Keeps a tool name to characters that are safe unquoted in a path component.
    static func sanitizedTool(_ tool: String) -> String {
        if tools.contains(tool) { return tool }
        let filtered = tool.filter { character in
            character.isLetter || character.isNumber || character == "_" || character == "-"
        }
        return filtered.isEmpty ? "tool" : filtered
    }

    /// Single-quote for `sh`, escaping embedded quotes the POSIX way.
    static func quote(_ value: String) -> String {
        let escaped = value.replacingOccurrences(of: "'", with: "'\\''")
        return "'" + escaped + "'"
    }

    static func failure(_ detail: String) -> NSError {
        NSError(
            domain: "agent-enclave.shims",
            code: 1,
            userInfo: [NSLocalizedDescriptionKey: detail]
        )
    }
}
