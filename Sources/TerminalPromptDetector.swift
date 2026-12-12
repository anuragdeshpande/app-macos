import AppKit
import AuthInjectionKit
import Darwin
import Foundation

struct TerminalPromptHit {
    let item: AutomationItem
    let terminalPID: pid_t
    let terminalBundleID: String
    let waitingPID: pid_t
    let ttyPath: String
    let commandSummary: String
}

/// Detects interactive CLI password prompts running inside the frontmost terminal emulator by
/// inspecting child foreground process groups whose TTY has disabled ECHO (`ICANON && !ECHO`).
struct TerminalPromptDetector {
    static let knownTerminalSigning: [String: SigningRequirement] = [
        "com.mitchellh.ghostty": .developerID(teamID: "24VZTF6M5V"),
        "dev.warp.Warp-Stable": .developerID(teamID: "2BBY89MBSN"),
        "com.googlecode.iterm2": .developerID(teamID: "H7V7XYVQ7D"),
        "com.apple.Terminal": .applePlatform,
        "com.github.wez.wezterm": .developerID(teamID: "E7245S7W5J"),
        "net.kovidgoyal.kitty": .developerID(teamID: "J6B3Q9249B"),
        "com.microsoft.VSCode": .developerID(teamID: "UBF8T346G9"),
        "com.todesktop.230313mzl4w4u92": .developerID(teamID: "VDXQ22DGB9"),
        "dev.zed.Zed": .developerID(teamID: "MQ55VZL56Q"),
    ]

    static func isTTYInPasswordMode(ttyPath: String) -> Bool {
        let fd = Darwin.open(ttyPath, O_RDONLY | O_NOCTTY | O_NONBLOCK)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }
        var t = termios()
        guard tcgetattr(fd, &t) == 0 else { return false }
        return (t.c_lflag & UInt(ICANON)) != 0 && (t.c_lflag & UInt(ECHO)) == 0
    }

    func detect(items: [AutomationItem]) -> TerminalPromptHit? {
        guard !items.isEmpty,
              let front = NSWorkspace.shared.frontmostApplication,
              let bundleID = front.bundleIdentifier else {
            return nil
        }

        let matchingItems = items.filter { $0.matches(bundleID: bundleID) }
        guard !matchingItems.isEmpty else { return nil }

        let terminalPID = front.processIdentifier
        let terminalSigned = Self.satisfiesTerminalSigning(pid: terminalPID, bundleID: bundleID, candidateItems: matchingItems)
        guard terminalSigned else { return nil }

        let procs = Self.snapshotProcesses()
        let descendants = Self.descendantPIDs(of: terminalPID, in: procs)
        var nonEchoTTYCache: [String: Bool] = [:]

        for p in procs where descendants.contains(p.pid) && p.pgid > 0 && p.pgid == p.tpgid && !p.tty.isEmpty && p.tty != "??" {
            let ttyPath = p.tty.hasPrefix("/dev/") ? p.tty : "/dev/\(p.tty)"
            let isNonEcho = nonEchoTTYCache[ttyPath] ?? {
                let val = Self.isTTYInPasswordMode(ttyPath: ttyPath)
                nonEchoTTYCache[ttyPath] = val
                return val
            }()
            guard isNonEcho else { continue }

            for item in matchingItems {
                if item.matchesTerminalCommand(executable: p.executable, arguments: p.arguments) {
                    return TerminalPromptHit(
                        item: item,
                        terminalPID: terminalPID,
                        terminalBundleID: bundleID,
                        waitingPID: p.pid,
                        ttyPath: ttyPath,
                        commandSummary: "\(URL(fileURLWithPath: p.executable).lastPathComponent) \(p.arguments)".trimmingCharacters(in: .whitespaces)
                    )
                }
            }
        }
        return nil
    }

    private static func satisfiesTerminalSigning(pid: pid_t, bundleID: String, candidateItems: [AutomationItem]) -> Bool {
        if let known = knownTerminalSigning[bundleID] {
            return InjectionWhitelist.processSatisfies(pid: pid, bundleID: bundleID, signing: known)
        }
        return candidateItems.contains { InjectionWhitelist.passesSigning(for: $0, pid: pid, bundleID: bundleID) }
    }

    private struct ProcRow {
        let pid: pid_t
        let ppid: pid_t
        let pgid: pid_t
        let tpgid: pid_t
        let tty: String
        let executable: String
        let arguments: String
    }

    private static func snapshotProcesses() -> [ProcRow] {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/ps")
        task.arguments = ["-eo", "pid=,ppid=,pgid=,tpgid=,tty=,args="]
        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = Pipe()
        guard (try? task.run()) != nil else { return [] }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        task.waitUntilExit()
        guard let text = String(data: data, encoding: .utf8) else { return [] }

        var rows: [ProcRow] = []
        for rawLine in text.split(separator: "\n") {
            let parts = rawLine.trimmingCharacters(in: .whitespaces).split(maxSplits: 5, omittingEmptySubsequences: true, whereSeparator: \.isWhitespace)
            guard parts.count >= 6,
                  let pid = pid_t(parts[0]),
                  let ppid = pid_t(parts[1]),
                  let pgid = pid_t(parts[2]),
                  let tpgid = pid_t(parts[3]) else { continue }
            let tty = String(parts[4])
            let fullCmd = String(parts[5])
            let cmdParts = fullCmd.split(maxSplits: 1, omittingEmptySubsequences: true, whereSeparator: \.isWhitespace)
            let exe = cmdParts.first.map(String.init) ?? fullCmd
            let args = cmdParts.count > 1 ? String(cmdParts[1]) : ""
            rows.append(ProcRow(pid: pid, ppid: ppid, pgid: pgid, tpgid: tpgid, tty: tty, executable: exe, arguments: args))
        }
        return rows
    }

    private static func descendantPIDs(of rootPID: pid_t, in rows: [ProcRow]) -> Set<pid_t> {
        var childrenByParent: [pid_t: [pid_t]] = [:]
        for row in rows {
            childrenByParent[row.ppid, default: []].append(row.pid)
        }
        var visited: Set<pid_t> = []
        var queue: [pid_t] = [rootPID]
        while let current = queue.popLast() {
            for child in childrenByParent[current] ?? [] where visited.insert(child).inserted {
                queue.append(child)
            }
        }
        return visited
    }
}
