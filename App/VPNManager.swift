import Foundation
import NetworkExtension
import Combine

final class VPNManager: ObservableObject {
    @Published var status: NEVPNStatus = .disconnected
    @Published var lastError: String?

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
}
