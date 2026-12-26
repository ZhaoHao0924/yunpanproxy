import Foundation
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var engine: TunnelEngine?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        L("startTunnel options=\(options?.keys.joined(separator: ",") ?? "nil")")
        var json = ""
        if let s = options?["svpn"] as? String, SVPNConfig.load(s) != nil {
            json = s
            L("config from options len=\(s.count)")
        } else if let url = Bundle.main.url(forResource: "svpn", withExtension: "json"),
                  let s = try? String(contentsOf: url, encoding: .utf8) {
            json = s
            L("config from bundle len=\(s.count)")
        }
        guard let cfg = SVPNConfig.load(json) else {
            L("config invalid")
            completionHandler(NSError(domain: "svpn", code: 1,
                                      userInfo: [NSLocalizedDescriptionKey: "svpn.json 配置无效"]))
            return
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.8.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["10.8.0.2"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4
        settings.dnsSettings = NEDNSSettings(servers: [cfg.dnsServer])
        settings.mtu = 1500

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error = error {
                L("setTunnelNetworkSettings error \(error)")
                completionHandler(error)
                return
            }
            guard let self = self else {
                completionHandler(nil)
                return
            }
            L("tunnel settings applied")
            let e = TunnelEngine(flow: self.packetFlow, config: cfg)
            self.engine = e
            e.start()
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        L("stopTunnel reason=\(reason.rawValue)")
        engine?.stop()
        engine = nil
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let cmd = String(data: messageData, encoding: .utf8) ?? ""
        if cmd == "log" {
            completionHandler?(SVPNLog.shared.dump().data(using: .utf8))
        } else {
            completionHandler?(nil)
        }
    }
}
