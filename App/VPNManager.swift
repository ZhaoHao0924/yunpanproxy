import Foundation
import NetworkExtension
import Combine

final class VPNManager: ObservableObject {
    @Published var status: NEVPNStatus = .disconnected
    @Published var lastError: String?
    @Published var logText: String = ""

    private var manager: NETunnelProviderManager?
    private var observer: Any?

    init() {
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange,
                                                          object: nil, queue: .main) { [weak self] _ in
            self?.refreshStatus()
        }
        load()
    }

    deinit {
        if let o = observer { NotificationCenter.default.removeObserver(o) }
    }

    func load() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            DispatchQueue.main.async {
                self?.manager = managers?.first
                self?.refreshStatus()
            }
        }
    }

    func refreshStatus() {
        if let m = manager {
            status = m.connection.status
        } else {
            status = .disconnected
        }
    }

    func connect(config: String) {
        lastError = nil
        let mgr = manager ?? NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = "com.zaka.svpndirect.tunnel"
        proto.serverAddress = "svpn"
        proto.providerConfiguration = ["svpn": config]
        mgr.protocolConfiguration = proto
        mgr.localizedDescription = "云盘直连"
        mgr.isEnabled = true
        mgr.saveToPreferences { [weak self] error in
            if let error = error {
                DispatchQueue.main.async { self?.lastError = error.localizedDescription }
                return
            }
            mgr.loadFromPreferences { _ in
                DispatchQueue.main.async {
                    self?.manager = mgr
                    self?.refreshStatus()
                }
                if let session = mgr.connection as? NETunnelProviderSession {
                    do {
                        let opts: [String: NSObject] = ["svpn": config as NSString]
                        try session.startVPNTunnel(options: opts)
                    } catch {
                        DispatchQueue.main.async { self?.lastError = error.localizedDescription }
                    }
                }
            }
        }
    }

    func disconnect() {
        manager?.connection.stopVPNTunnel()
    }

    func fetchLog() {
        if let c = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.com.zaka.svpndirect"),
           let s = try? String(contentsOf: c.appendingPathComponent("svpn.log"), encoding: .utf8),
           !s.isEmpty {
            let arr = s.components(separatedBy: "\n").filter { !$0.isEmpty }
            logText = arr.suffix(400).joined(separator: "\n")
            return
        }
        guard let session = manager?.connection as? NETunnelProviderSession else {
            logText = "尚未创建 VPN 会话，请先点一次连接"
            return
        }
        do {
            try session.sendProviderMessage(Data("log".utf8)) { [weak self] data in
                let s = data.flatMap { String(data: $0, encoding: .utf8) } ?? "(空)"
                DispatchQueue.main.async {
                    self?.logText = s.isEmpty ? "(日志为空)" : s
                }
            }
        } catch {
            logText = "读取日志失败: \(error.localizedDescription)"
        }
    }
}
