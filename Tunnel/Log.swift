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

    func add(_ s: String) {
        let line = df.string(from: Date()) + " " + s
        queue.async {
            self.lines.append(line)
            if self.lines.count > self.maxLines {
                self.lines.removeFirst(self.lines.count - self.maxLines)
            }
        }
        NSLog("SVPN %@", s)
    }

    func dump() -> String {
        return queue.sync { lines.joined(separator: "\n") }
    }
}

func L(_ s: String) {
    SVPNLog.shared.add(s)
}
