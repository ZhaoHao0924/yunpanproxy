# 云盘直连 iOS（TrollStore / iOS 15.6.1）移植版

把 Android 版「云盘直连（com.zaka.baidudirect）」的 SVPN 协议移植为 iOS 工程：

- 主 App：`SvpnDirect`（SwiftUI，编辑 svpn.json、连接/断开、状态显示）
- 隧道扩展：`TunnelExtension`（`NEPacketTunnelProvider` + 用户态 TCP/UDP 栈，全部流量走隧道）
- 协议：与 Android 版一致，读取 `svpn.json` 的 `core.http` / `core.https` 模板与 `del` 头列表

## Android → iOS 组件映射

| Android | iOS |
|---|---|
| `ProxyVpnService`（VpnService） | `PacketTunnelProvider: NEPacketTunnelProvider` |
| `ForwarderThread`（tun 读取、IP/TCP/UDP 拆包） | `TunnelEngine.readLoop` / `handle(packet:)` |
| `DnsProxy` | 不解析 DNS，`NEDNSSettings(119.29.29.29)` + UDP 透传（`UDPSession`） |
| `TCPForwardServer`（NIO + 隧道模式） | `TCPSession`（简化 TCP 状态机 + `NWConnection` 上游） |
| `Config`（svpn.json 解析） | `SVPNConfig` |
| `TCPForwardServer.write`（模板替换 `[M]/[H]/[U]/[V]`、删头） | `TCPSession.rewriteHTTPHead` / `onUpstreamReady` |
| `TCPForwardServer.connect`（CONNECT 隧道） | `TCPSession.onUpstreamReady`（`.https` 模式） |

## 数据流

1. 系统把全部 IPv4 流量写入 tun（`10.8.0.2`，默认路由）；
2. `TunnelEngine` 拆 IPv4/TCP/UDP：
   - UDP：直接 `NWConnection(.udp)` 转发（含 DNS 53 → 119.29.29.29）；
   - TCP 443：连 `core.https.ip:port`，发 `CONNECT host:port@dm.wo.com.cn HTTP/1.1` + `Host: host:port`，收到 `200` 后裸转发；
   - TCP 80：连 `core.http.ip:port`，把首个请求改写成 `GET http://host/path HTTP/1.1` + 模板头（`Host: hydownload.pan.wo.cn`），转发响应；
   - 其它端口：直连目标；
3. 上游数据按 1300 字节切片回写 TCP 段（含 IP/TCP 校验和）。

## 当前 svpn.json（随包内置，App 里可直接改）

```json
{
  "core": {
    "dns": { "id": "0", "server": "119.29.29.29" },
    "http":  { "ip": "39.98.53.164", "port": 52305,
               "del": "Host,X-Online-Host,X-T5-Auth",
               "first": "[M] http://[H][U] [V]\r\nHost: hydownload.pan.wo.cn\r\n" },
    "https": { "ip": "220.181.7.1", "port": 443, "forward": false,
               "del": "Host,X-Online-Host",
               "first": "[M] [H]@dm.wo.com.cn [V]\r\n" }
  }
}
```

## 用 GitHub Actions 编译（无需 Mac）

1. 在 GitHub 新建一个空仓库；
2. 把本 `ios/` 目录**作为仓库根目录**推上去（`.github/workflows/build.yml` 必须在仓库根）；
3. 推送后 Actions 自动运行 `build-ipa`，跑完在 Artifacts 里下载 `SvpnDirect-ipa`（内含 `SvpnDirect.ipa`）；
4. 把 IPA 传到 iPhone，用 TrollStore 打开安装（iOS 15.6.1 需 TrollStore 2）；
5. 首次连接会弹「添加 VPN 配置」，点允许。

工作流做的事：`xcodegen` 生成工程 → `xcodebuild` 无签名编译（`CODE_SIGNING_ALLOWED=NO`）→ `ldid -S<entitlements>` 伪签名主 App 和扩展 → 打成 IPA。

## 已知限制 / 注意

- 未在真机验证过；首次 Actions 编译可能有个别 Swift 编译错误，把报错日志贴出来即可修；
- TCP 栈是简化版：不做重传/乱序重组/拥塞控制（丢包时依赖客户端重传 + 重复 ACK 恢复），UDP 只做双向透传；
- 只处理 IPv4（与 Android 版一致），IPv6 不进隧道；
- TrollStore 下依赖 `com.apple.developer.networking.networkextension`  entitlement 伪签名生效（参考 Stash 等巨魔版代理 App 的做法）；
- HTTP 走自建代理 `39.98.53.164:52305`（`/opt/svpn-proxy/proxy.py`），HTTPS 走 `220.181.7.1:443`；如要 HTTPS 也走自建，改 `https.ip/port` 为 `39.98.53.164/52305` 即可。
