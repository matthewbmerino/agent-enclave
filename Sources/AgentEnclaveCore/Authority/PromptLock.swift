import Foundation
import Darwin

/// Serialises Touch ID prompts across hook processes.
///
/// `flock(2)` is used because the kernel releases the lock atomically when the
/// holder dies, including on `SIGKILL` — a crashed hook can never wedge the
/// machine's approval flow.
///
/// Nested hooks (an agent whose approval runs another agent) would otherwise
/// deadlock waiting for a lock held by their own ancestor, so the ancestor chain
/// is inspected before blocking.
public final class PromptLock {

    public let lockURL: URL
    public let holderURL: URL

    private var descriptor: Int32 = -1
    private var holdsLock = false
    private var usesAncestorBypass = false

    public init(stateDir: URL) {
        self.lockURL = stateDir.appendingPathComponent("prompt.lock", isDirectory: false)
        self.holderURL = stateDir.appendingPathComponent("prompt.holder", isDirectory: false)
    }

    deinit {
        release()
    }

    /// Attempts to take the exclusive lock, retrying until `timeoutSeconds`.
    /// Returns false when another live process holds it for the whole window.
    @discardableResult
    public func acquire(timeoutSeconds: Double = 5) -> Bool {
        if holdsLock { return true }
        _ = try? StateDirectory.ensurePrivate(lockURL.deletingLastPathComponent())

        // Never wait on our own ancestor: that is a nested approval, not a race.
        if let holder = Self.readHolder(holderURL), holder != getpid(), Self.isAncestor(holder, of: getpid()) {
            usesAncestorBypass = true
            holdsLock = true
            return true
        }

        let descriptor = open(lockURL.path, O_RDWR | O_CREAT, 0o600)
        guard descriptor >= 0 else { return false }
        self.descriptor = descriptor

        let deadline = Date().addingTimeInterval(max(0, timeoutSeconds))
        while true {
            if flock(descriptor, LOCK_EX | LOCK_NB) == 0 {
                holdsLock = true
                Self.writeHolder(holderURL, pid: getpid())
                return true
            }
            if Date() >= deadline {
                close(descriptor)
                self.descriptor = -1
                return false
            }
            // Re-check the holder: it may be our ancestor, which means we should
            // proceed rather than deadlock behind our own approval.
            if let holder = Self.readHolder(holderURL), holder != getpid(),
               Self.isAncestor(holder, of: getpid()) {
                close(descriptor)
                self.descriptor = -1
                usesAncestorBypass = true
                holdsLock = true
                return true
            }
            usleep(50_000)
        }
    }

    /// Drops the lock. Safe to call more than once.
    public func release() {
        guard holdsLock else { return }
        holdsLock = false
        if usesAncestorBypass {
            usesAncestorBypass = false
            return
        }
        if descriptor >= 0 {
            _ = flock(descriptor, LOCK_UN)
            close(descriptor)
            descriptor = -1
        }
        Self.removeHolder(holderURL)
    }

    // MARK: - Holder file

    static func writeHolder(_ url: URL, pid: pid_t) {
        let text = "\(pid)\n"
        try? Data(text.utf8).write(to: url, options: .atomic)
        _ = chmod(url.path, 0o600)
    }

    static func readHolder(_ url: URL) -> pid_t? {
        guard let data = try? Data(contentsOf: url),
              let text = String(data: data, encoding: .utf8) else { return nil }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let value = Int32(trimmed) else { return nil }
        return value
    }

    static func removeHolder(_ url: URL) {
        // Only remove the file if it still names us, so a slow release cannot
        // erase the next holder's record.
        if let holder = readHolder(url), holder != getpid() { return }
        try? FileManager.default.removeItem(at: url)
    }

    // MARK: - Process ancestry

    /// Immediate parent of `pid`, via `KERN_PROC_PID`.
    public static func parentPID(of pid: pid_t) -> pid_t? {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        let result = sysctl(&mib, u_int(mib.count), &info, &size, nil, 0)
        guard result == 0, size > 0 else { return nil }
        return info.kp_eproc.e_ppid
    }

    /// True when `candidate` is an ancestor of `pid`.
    public static func isAncestor(_ candidate: pid_t, of pid: pid_t) -> Bool {
        guard candidate > 1 else { return false }
        var current = pid
        var depth = 0
        while depth < 64 {
            guard let parent = parentPID(of: current), parent > 1 else { return false }
            if parent == candidate { return true }
            current = parent
            depth += 1
        }
        return false
    }
}
