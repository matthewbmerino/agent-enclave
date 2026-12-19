import Foundation
import Darwin

/// Path canonicalisation, workspace containment and hardened-target detection.
///
/// This is the single source of truth for "where does this argument actually
/// point". Everything in `Classifier` depends on it, so it is deliberately
/// conservative: when a path cannot be resolved with confidence the caller is
/// told to treat it as outside the workspace.
public enum PathResolver {

    // MARK: - Canonicalisation

    /// Expands a leading `~`, `$HOME` or `${HOME}`, joins relative paths against
    /// `cwd`, collapses `.`/`..`, and resolves symlinks through the longest
    /// existing ancestor.
    ///
    /// Resolving the *existing* prefix is what catches `~/link-outside/file`
    /// where `link-outside` is a symlink that leaves the workspace.
    public static func canonicalize(_ raw: String, cwd: String, homeDir: String) -> String {
        guard !raw.isEmpty else { return normalize(cwd) }
        let expanded = expandHome(raw, homeDir: homeDir)
        let absolute: String
        if expanded.hasPrefix("/") {
            absolute = expanded
        } else if cwd.isEmpty {
            absolute = "/" + expanded
        } else if cwd.hasSuffix("/") {
            absolute = cwd + expanded
        } else {
            absolute = cwd + "/" + expanded
        }
        return resolveSymlinks(normalize(absolute))
    }

    /// Expands only the literal forms we understand. Any other `$…` is left
    /// alone so `hasUnexpandedVariable` can flag it.
    public static func expandHome(_ raw: String, homeDir: String) -> String {
        if raw == "~" { return homeDir }
        if raw.hasPrefix("~/") { return homeDir + String(raw.dropFirst(1)) }
        if raw.hasPrefix("${HOME}") { return homeDir + String(raw.dropFirst("${HOME}".count)) }
        if raw.hasPrefix("$HOME/") { return homeDir + String(raw.dropFirst("$HOME".count)) }
        if raw == "$HOME" { return homeDir }
        return raw
    }

    /// Pure lexical normalisation of an absolute path. Never touches the disk.
    public static func normalize(_ path: String) -> String {
        guard !path.isEmpty else { return "/" }
        let pieces = path.split(separator: "/", omittingEmptySubsequences: true)
        var output: [Substring] = []
        for piece in pieces {
            if piece == "." { continue }
            if piece == ".." {
                if !output.isEmpty { output.removeLast() }
                continue
            }
            output.append(piece)
        }
        return "/" + output.joined(separator: "/")
    }

    /// `realpath(3)` on the full path, otherwise on the longest existing
    /// ancestor with the unresolved tail appended lexically.
    public static func resolveSymlinks(_ path: String) -> String {
        if let resolved = realPath(path) { return resolved }
        var tail: [String] = []
        var current = path
        while current != "/" && !current.isEmpty {
            let parent = (current as NSString).deletingLastPathComponent
            let last = (current as NSString).lastPathComponent
            if !last.isEmpty { tail.insert(last, at: 0) }
            if parent.isEmpty { break }
            if let resolved = realPath(parent) {
                var joined = resolved
                for component in tail {
                    joined = joined == "/" ? "/" + component : joined + "/" + component
                }
                return normalize(joined)
            }
            current = parent
        }
        return normalize(path)
    }

    private static func realPath(_ path: String) -> String? {
        guard !path.isEmpty else { return nil }
        let capacity = Int(PATH_MAX)
        var buffer = [CChar](repeating: 0, count: capacity)
        let ok = buffer.withUnsafeMutableBufferPointer { pointer -> Bool in
            guard let base = pointer.baseAddress else { return false }
            return realpath(path, base) != nil
        }
        guard ok else { return nil }
        return normalize(String(cString: buffer))
    }

    // MARK: - Containment

    /// True iff `resolvedPath` is `workspace` itself or lives underneath it.
    /// `/tmp/foo-bar` is *not* inside `/tmp/foo`.
    public static func isInsideWorkspace(_ resolvedPath: String, workspace: String) -> Bool {
        let target = resolveSymlinks(normalize(resolvedPath))
        let root = resolveSymlinks(normalize(workspace))
        if target == root { return true }
        let prefix = root.hasSuffix("/") ? root : root + "/"
        return target.hasPrefix(prefix)
    }

    /// Strict containment: equal paths count as *not* inside. Used for target
    /// checks where replacing the workspace root itself must be flagged.
    public static func isStrictlyInside(_ resolvedPath: String, workspace: String) -> Bool {
        let target = resolveSymlinks(normalize(resolvedPath))
        let root = resolveSymlinks(normalize(workspace))
        guard target != root else { return false }
        let prefix = root.hasSuffix("/") ? root : root + "/"
        return target.hasPrefix(prefix)
    }

    // MARK: - Shell metacharacters

    /// True when the raw token contains a shell expansion we do not evaluate:
    /// `$VAR`, `${VAR}`, `$1`, `$(…)`, or a backtick. The literal `$HOME` and
    /// `${HOME}` forms are expanded by `canonicalize` and therefore allowed.
    public static func hasUnexpandedVariable(_ raw: String) -> Bool {
        if raw.contains("`") { return true }
        let characters = Array(raw)
        var index = 0
        while index < characters.count {
            guard characters[index] == "$" else {
                index += 1
                continue
            }
            if index + 1 >= characters.count { return true }
            let next = characters[index + 1]
            if next == "(" || next == "'" { return true }
            if next == "{" {
                guard let close = characters[(index + 2)...].firstIndex(of: "}") else { return true }
                let name = String(characters[(index + 2)..<close])
                if name != "HOME" { return true }
                index = close + 1
                continue
            }
            if next.isLetter || next == "_" {
                var cursor = index + 1
                while cursor < characters.count,
                      characters[cursor].isLetter || characters[cursor].isNumber || characters[cursor] == "_" {
                    cursor += 1
                }
                let name = String(characters[(index + 1)..<cursor])
                if name != "HOME" { return true }
                index = cursor
                continue
            }
            if next.isNumber { return true }
            if next == "*" || next == "@" || next == "#" || next == "?" || next == "!" || next == "$" {
                return true
            }
            index += 2
        }
        return false
    }

    /// Extracts the static prefix of a glob and asks whether that prefix has
    /// already left the workspace (or landed on a hardened path).
    public static func globEscapesWorkspace(_ raw: String, cwd: String, homeDir: String) -> Bool {
        guard let wildcard = raw.firstIndex(where: { $0 == "*" || $0 == "?" || $0 == "[" }) else {
            return false
        }
        var prefix = String(raw[raw.startIndex..<wildcard])
        if prefix.isEmpty { return false }
        // `foo/bar*` -> check `foo`; a trailing partial component adds nothing.
        if !prefix.hasSuffix("/") {
            let parent = (prefix as NSString).deletingLastPathComponent
            prefix = parent.isEmpty ? "." : parent
        }
        let resolved = canonicalize(prefix, cwd: cwd, homeDir: homeDir)
        if !isInsideWorkspace(resolved, workspace: cwd) { return true }
        if isHardenedTarget(resolved, homeDir: homeDir) { return true }
        return false
    }

    /// True when a glob's static prefix is exactly the workspace root *and* the
    /// wildcard matches the root's whole entry list — `rm -rf *` or `rm -rf ./*`
    /// wipes the project even though every match is technically inside it.
    public static func globSweepsWorkspaceRoot(_ raw: String, cwd: String, homeDir: String) -> Bool {
        guard let wildcard = raw.firstIndex(where: { $0 == "*" || $0 == "?" || $0 == "[" }) else {
            return false
        }
        let prefix = String(raw[raw.startIndex..<wildcard])
        let rest = String(raw[wildcard...])
        guard rest == "*" || rest == ".*" else { return false }
        let resolved = canonicalize(prefix.isEmpty ? "." : prefix, cwd: cwd, homeDir: homeDir)
        let workspace = canonicalize(".", cwd: cwd, homeDir: homeDir)
        return resolved == workspace
    }

    /// True when a glob's static prefix is not safely inside the workspace.
    public static func hasGlob(_ raw: String) -> Bool {
        raw.contains("*") || raw.contains("?") || raw.contains("[")
    }

    // MARK: - Hardened targets

    /// System roots that must never be the target of a destructive verb.
    private static let hardenedRoots = [
        "/System", "/Library", "/etc", "/private/etc", "/private/var",
        "/usr", "/bin", "/sbin", "/Volumes", "/Applications", "/cores",
        "/dev", "/Network", "/opt",
    ]

    /// Exact-match-only roots. `/Users` is deliberately exact so that
    /// `/Users/me/project` stays a normal, non-hardened workspace.
    private static let hardenedExact = [
        "/", "/Users", "/home", "/tmp", "/private/tmp", "/var", "/private/var/tmp",
    ]

    /// True for system locations, the home directory itself, private keys, VCS
    /// metadata and secret-bearing filenames.
    public static func isHardenedTarget(_ resolvedPath: String, homeDir: String) -> Bool {
        let path = resolveSymlinks(normalize(resolvedPath))
        if hardenedExact.contains(path) { return true }
        for root in hardenedRoots where path == root || path.hasPrefix(root + "/") {
            return true
        }

        let home = resolveSymlinks(normalize(homeDir))
        if path == home { return true }
        let privateHomePaths = [
            "\(home)/.ssh", "\(home)/.aws", "\(home)/.gnupg", "\(home)/.config",
            "\(home)/Library", "\(home)/.kube", "\(home)/.docker", "\(home)/.netrc",
            "\(home)/.zshrc", "\(home)/.zprofile", "\(home)/.zshenv",
            "\(home)/.bashrc", "\(home)/.bash_profile", "\(home)/.profile",
            "\(home)/.gitconfig", "\(home)/.bash_history", "\(home)/.zsh_history",
        ]
        for privatePath in privateHomePaths where path == privatePath || path.hasPrefix(privatePath + "/") {
            return true
        }

        let components = path.split(separator: "/").map(String.init)
        if components.contains(".git") { return true }
        // Private-key directories matter wherever they live, not just under $HOME:
        // a container bind mount or a second account's keys are equally dangerous.
        if components.contains(".ssh") || components.contains(".aws") || components.contains(".gnupg") {
            return true
        }

        guard let base = components.last else { return false }
        return matchesSecretBasename(base)
    }

    /// Protected targets for overwrite-capable utilities (`cp`, `mv`, `tee`,
    /// `dd`, `tar -C`, `ln`, `truncate`). Excludes `/tmp` (where `tar -C /tmp`
    /// is routine) and in-workspace `.env` scaffolding (`cp .env.example .env`).
    public static func isProtectedWriteTarget(_ resolvedPath: String, workspace: String, homeDir: String) -> Bool {
        let path = resolveSymlinks(normalize(resolvedPath))
        if path == "/tmp" || path == "/private/tmp" || path == "/var/tmp" || path == "/private/var/tmp" {
            return false
        }
        if isInsideWorkspace(path, workspace: workspace) {
            let base = (path as NSString).lastPathComponent
            if base == ".env" || base.hasPrefix(".env.") {
                // Only guard existing `.env` outside workspace or via `>`/`rm`;
                // copying `.env.example` into the project is everyday dev setup.
                return false
            }
        }
        return isHardenedTarget(path, homeDir: homeDir)
    }

    /// Filenames that carry credentials regardless of where they live.
    public static func matchesSecretBasename(_ base: String) -> Bool {
        if base == ".env" { return true }
        if base.hasPrefix(".env.") { return true }
        if base.hasSuffix(".pem") || base.hasSuffix(".key") || base.hasSuffix(".p12") || base.hasSuffix(".pfx") {
            return true
        }
        if base.hasPrefix("id_rsa") || base.hasPrefix("id_ed25519") || base.hasPrefix("id_ecdsa") {
            return true
        }
        let lowered = base.lowercased()
        if lowered.contains("credentials") || lowered.contains("secrets") { return true }
        if lowered.hasSuffix(".keystore") || lowered == "authorized_keys" { return true }
        return false
    }

    // MARK: - Self targets

    /// Files whose modification would disable or weaken agent-enclave itself
    /// (including the hook configuration of every agent it guards).
    public static func isSelfTarget(_ resolvedPath: String, homeDir: String, binaryPath: String? = nil) -> Bool {
        let path = resolveSymlinks(normalize(resolvedPath))
        let home = resolveSymlinks(normalize(homeDir))

        let exact = [
            "\(home)/.claude/settings.json",
            "\(home)/.gemini/config/hooks.json",
            "\(home)/.hermes/config.yaml",
            "\(home)/.hermes/shell-hooks-allowlist.json",
            "\(home)/.codex/hooks.json",
            "\(home)/.cursor/hooks.json",
        ]
        if exact.contains(path) { return true }

        let profileRoots = [
            "\(home)/.hermes/profiles",
        ]
        for root in profileRoots where path.hasPrefix(root + "/") {
            if path.hasSuffix("/config.yaml") || path.hasSuffix("/shell-hooks-allowlist.json") {
                return true
            }
        }

        var stateRoots = [
            "\(home)/.cache/agent-enclave",
            "\(home)/.config/agent-enclave",
        ]
        if let override = ProcessInfo.processInfo.environment["AGENT_ENCLAVE_STATE_DIR"], !override.isEmpty {
            let resolvedOverride = resolveSymlinks(normalize((override as NSString).expandingTildeInPath))
            stateRoots.append(resolvedOverride)
        }
        for root in stateRoots where path == root || path.hasPrefix(root + "/") { return true }
        if path.hasSuffix(".bak-agent-enclave") { return true }

        if let binaryPath, !binaryPath.isEmpty {
            let binary = normalize(binaryPath)
            if path == binary { return true }
        }
        for install in ["/opt/homebrew/Cellar/agent-enclave", "/usr/local/Cellar/agent-enclave"] {
            if path == install || path.hasPrefix(install + "/") { return true }
        }
        return false
    }

    /// Directories that are safe to delete wholesale inside a project even
    /// though they may be large: build artefacts and dependency caches.
    public static func isSafeBuildDirectory(_ resolvedPath: String, workspace: String) -> Bool {
        guard isInsideWorkspace(resolvedPath, workspace: workspace), resolvedPath != normalize(workspace) else {
            return false
        }
        let name = (resolvedPath as NSString).lastPathComponent
        let safe = [
            "node_modules", "build", "Build", "dist", "out", "target", "coverage",
            ".build", ".next", ".nuxt", ".cache", ".parcel-cache", ".turbo",
            "DerivedData", "venv", ".venv", "__pycache__", ".pytest_cache",
            ".mypy_cache", ".gradle", ".tox", "tmp", ".tmp", "vendor", "Pods",
        ]
        return safe.contains(name)
    }
}
