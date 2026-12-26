import Foundation

final class SVPNLog {
    static let shared = SVPNLog()
    private let queue = DispatchQueue(label: "svpn.log")
    private var lines: [String] = []
    private let maxLines = 600
    private let df: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss.SSS"
        return f
    }()

    private let fileURL: URL? = {
        if let c = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.com.zaka.svpndirect") {
            return c.appendingPathComponent("svpn.log")
        }
        return nil
    }()
    private var fh: FileHandle?

    init() {
        if let u = fileURL {
            if let attrs = try? FileManager.default.attributesOfItem(atPath: u.path),
               let size = attrs[.size] as? Int, size > 200 * 1024 {
                try? Data().write(to: u)
            }
            if !FileManager.default.fileExists(atPath: u.path) {
                FileManager.default.createFile(atPath: u.path, contents: nil)
            }
            fh = try? FileHandle(forWritingTo: u)
            fh?.seekToEndOfFile()
        }
    }

    func add(_ s: String) {
        let line = df.string(from: Date()) + " " + s + "\n"
        queue.async {
            self.lines.append(line.trimmingCharacters(in: .newlines))
            if self.lines.count > self.maxLines {
                self.lines.removeFirst(self.lines.count - self.maxLines)
            }
            if let d = line.data(using: .utf8) {
                try? self.fh?.write(contentsOf: d)
            }
        }
        NSLog("SVPN %@", s)
    }

    func dump() -> String {
        if let u = fileURL, let s = try? String(contentsOf: u, encoding: .utf8), !s.isEmpty {
            let arr = s.components(separatedBy: "\n").filter { !$0.isEmpty }
            return arr.suffix(400).joined(separator: "\n")
        }
        return queue.sync { lines.joined(separator: "\n") }
    }
}

func L(_ s: String) {
    SVPNLog.shared.add(s)
}
