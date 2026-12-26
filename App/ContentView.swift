import SwiftUI
import NetworkExtension

struct ContentView: View {
    @EnvironmentObject var vpn: VPNManager
    @State private var configText: String = ""
    @AppStorage("svpn_config") private var savedConfig: String = ""

    var body: some View {
        NavigationView {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    Circle().fill(statusColor).frame(width: 12, height: 12)
                    Text(statusText).font(.headline)
                }

                Text("svpn.json").font(.subheadline).foregroundColor(.secondary)
                TextEditor(text: $configText)
                    .font(.system(.footnote, design: .monospaced))
                    .frame(minHeight: 240)
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.gray.opacity(0.3)))

                HStack {
                    Button("连接") {
                        vpn.connect(config: configText)
                    }
                    .buttonStyle(.borderedProminent)

                    Button("断开") {
                        vpn.disconnect()
                    }
                    .buttonStyle(.bordered)

                    Spacer()

                    Button("恢复默认") {
                        configText = Self.defaultConfig
                    }
                    .buttonStyle(.bordered)
                }

                if let e = vpn.lastError {
                    Text("错误: \(e)").foregroundColor(.red).font(.footnote)
                }

                Text("提示：首次连接系统会询问是否允许添加 VPN 配置，请点允许。")
                    .font(.footnote).foregroundColor(.secondary)

                Spacer()
            }
            .padding()
            .navigationTitle("云盘直连")
        }
        .navigationViewStyle(.stack)
        .onAppear {
            if configText.isEmpty {
                configText = savedConfig.isEmpty ? Self.defaultConfig : savedConfig
            }
        }
        .onChange(of: configText) { value in
            savedConfig = value
        }
    }

    static var defaultConfig: String {
        if let url = Bundle.main.url(forResource: "svpn", withExtension: "json"),
           let s = try? String(contentsOf: url, encoding: .utf8) {
            return s
        }
        return "{}"
    }

    var statusText: String {
        switch vpn.status {
        case .connected: return "已连接"
        case .connecting: return "正在连接…"
        case .disconnecting: return "正在断开…"
        case .reasserting: return "正在重连…"
        case .invalid: return "无效"
        default: return "未连接"
        }
    }

    var statusColor: Color {
        switch vpn.status {
        case .connected: return .green
        case .connecting, .disconnecting, .reasserting: return .orange
        default: return .gray
        }
    }
}
