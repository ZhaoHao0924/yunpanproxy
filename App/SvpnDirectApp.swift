import SwiftUI

@main
struct SvpnDirectApp: App {
    @StateObject private var vpn = VPNManager()

    var body: some Scene {
        WindowGroup {
            ContentView().environmentObject(vpn)
        }
    }
}
