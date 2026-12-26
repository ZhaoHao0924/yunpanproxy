import Foundation
import Network
import NetworkExtension

final class TunnelEngine {
    struct TCPKey: Hashable {
        let clientPort: UInt16
        let remoteIP: String
        let remotePort: UInt16
    }

    struct UDPKey: Hashable {
        let clientPort: UInt16
        let remoteIP: String
        let remotePort: UInt16
    }

    let flow: NEPacketTunnelFlow
    let config: SVPNConfig
    let queue = DispatchQueue(label: "svpn.engine")
    var sessions: [TCPKey: TCPSession] = [:]
    var udpSessions: [UDPKey: UDPSession] = [:]
    var running = true
    var packetCount = 0
    var httpsBlockedUntil: Date?

    init(flow: NEPacketTunnelFlow, config: SVPNConfig) {
        self.flow = flow
        self.config = config
    }

    func start() {
        L("engine start dns=\(config.dnsServer) http=\(String(describing: config.httpTunnel)) https=\(String(describing: config.httpsTunnel))")
        readLoop()
        queue.asyncAfter(deadline: .now() + 30) { [weak self] in self?.prune() }
    }

    func stop() {
        running = false
        queue.sync {
            for (_, s) in sessions { s.closeSilently() }
            sessions.removeAll()
            for (_, u) in udpSessions { u.close() }
            udpSessions.removeAll()
        }
    }

    private func prune() {
        guard running else { return }
        let now = Date()
        for (k, s) in sessions where now.timeIntervalSince(s.lastActive) > 120 {
            s.closeSilently()
            sessions.removeValue(forKey: k)
        }
        for (k, u) in udpSessions where now.timeIntervalSince(u.lastActive) > 60 {
            u.close()
            udpSessions.removeValue(forKey: k)
        }
        queue.asyncAfter(deadline: .now() + 30) { [weak self] in self?.prune() }
    }

    private func readLoop() {
        flow.readPackets { [weak self] packets, _ in
            guard let self = self else { return }
            if !self.running { return }
            self.queue.async {
                for p in packets {
                    self.handle(packet: [UInt8](p))
                }
            }
            self.readLoop()
        }
    }

    func write(_ bytes: [UInt8]) {
        flow.writePackets([Data(bytes)], withProtocols: [NSNumber(value: AF_INET)])
    }

    func writeBatch(_ packets: [[UInt8]]) {
        if packets.isEmpty { return }
        let datas = packets.map { Data($0) }
        let protos = [NSNumber](repeating: NSNumber(value: AF_INET), count: datas.count)
        flow.writePackets(datas, withProtocols: protos)
    }

    private func handle(packet: [UInt8]) {
        guard let ip = parseIPv4(packet) else { return }
        packetCount += 1
        if packetCount == 1 {
            L("first packet proto=\(ip.proto) dst=\(ip.dst.map { String($0) }.joined(separator: ".")) len=\(packet.count)")
        }
        let remoteIP = ip.dst.map { String($0) }.joined(separator: ".")
        let localIP = ip.src
        if ip.proto == 6, let tcp = parseTCP(ip.payload) {
            let key = TCPKey(clientPort: tcp.srcPort, remoteIP: remoteIP, remotePort: tcp.dstPort)
            if let s = sessions[key] {
                s.onPacket(tcp)
            } else if (tcp.flags & 0x02) != 0 {
                let s = TCPSession(key: key, clientIP: localIP, engine: self, config: config,
                                   remoteIP: ip.dst, remotePort: tcp.dstPort, syn: tcp)
                sessions[key] = s
                s.onPacket(tcp)
            }
        } else if ip.proto == 17, let udp = parseUDP(ip.payload) {
            let key = UDPKey(clientPort: udp.srcPort, remoteIP: remoteIP, remotePort: udp.dstPort)
            if let u = udpSessions[key] {
                u.send(udp.payload)
            } else {
                let u = UDPSession(key: key, clientIP: localIP, engine: self, remoteIP: ip.dst,
                                   remotePort: udp.dstPort)
                udpSessions[key] = u
                u.send(udp.payload)
            }
        }
    }

    func remove(_ s: TCPSession) {
        sessions.removeValue(forKey: s.key)
    }
}

final class TCPSession {
    enum Mode { case https, http, direct }

    let key: TunnelEngine.TCPKey
    let clientIP: [UInt8]
    let engine: TunnelEngine
    let config: SVPNConfig
    let remoteIP: [UInt8]
    let remotePort: UInt16
    let remoteHost: String
    let mode: Mode
    let iss: UInt32
    let mss: Int
    let wscale: Int

    var sndUna: UInt32
    var sndNxt: UInt32
    var sendBuf: [UInt8] = []
    var sentOffset = 0
    var peerWindow = 65535
    var lastProgress: Date = Date()
    var lastRetransmit: Date = Date(timeIntervalSince1970: 0)
    var retransmitCount = 0
    var clientNextSeq: UInt32 = 0
    var ready = false
    var closed = false
    var started = false
    var fallbackTried = false
    var lastActive = Date()
    var conn: NWConnection?
    var pending: [Data] = []
    var httpHeadBuf = Data()
    var httpBodyRemaining: Int? = nil
    var httpRawMode = false
    var handshakeBuf = Data()
    var loggedFirstData = false
    var loggedFirstResp = false

    init(key: TunnelEngine.TCPKey, clientIP: [UInt8], engine: TunnelEngine, config: SVPNConfig,
         remoteIP: [UInt8], remotePort: UInt16, syn: ParsedTCP) {
        self.key = key
        self.clientIP = clientIP
        self.engine = engine
        self.config = config
        self.remoteIP = remoteIP
        self.remotePort = remotePort
        self.remoteHost = remoteIP.map { String($0) }.joined(separator: ".")
        if remotePort == 443, config.httpsTunnel != nil {
            self.mode = .https
        } else if remotePort == 80, config.httpTunnel != nil {
            self.mode = .http
        } else {
            self.mode = .direct
        }
        let issVal = UInt32.random(in: 1...UInt32.max / 2)
        self.iss = issVal
        self.sndUna = issVal &+ 1
        self.sndNxt = issVal &+ 1
        let clientMSS = Int(parseMSS(syn.headerBytes) ?? 536)
        self.mss = max(536, min(1460, clientMSS))
        self.wscale = min(14, parseWScale(syn.headerBytes) ?? 0)
    }

    func onPacket(_ tcp: ParsedTCP) {
        lastActive = Date()
        let flags = tcp.flags
        if (flags & 0x02) != 0 {
            clientNextSeq = tcp.seq &+ 1
            if !started {
                started = true
                L("SYN \(remoteHost):\(remotePort) mode=\(mode) mss=\(mss) ws=\(wscale)")
                sendSYNACK()
                openUpstream()
                engine.queue.asyncAfter(deadline: .now() + 12) { [weak self] in
                    guard let self = self else { return }
                    if !self.ready && !self.closed {
                        L("timeout waiting upstream \(self.remoteHost):\(self.remotePort)")
                        self.handleUpstreamFailure()
                    }
                }
                engine.queue.asyncAfter(deadline: .now() + 0.25) { [weak self] in self?.tick() }
            } else {
                sendSYNACK()
            }
            return
        }
        if (flags & 0x01) != 0 {
            clientNextSeq = clientNextSeq &+ 1
            let pkt = buildTCPPacket(src: remoteIP, dst: clientIP, srcPort: remotePort, dstPort: key.clientPort,
                                     seq: sndNxt, ack: clientNextSeq, flags: 0x11, window: 65535, payload: [])
            engine.write(pkt)
            closeSilently()
            engine.remove(self)
            return
        }
        if tcp.ack != 0 {
            handleAck(tcp)
        }
        if !tcp.payload.isEmpty {
            if !loggedFirstData {
                loggedFirstData = true
                L("C->S \(remoteHost):\(remotePort) len=\(tcp.payload.count) ready=\(ready)")
            }
            if tcp.seq == clientNextSeq {
                clientNextSeq = clientNextSeq &+ UInt32(tcp.payload.count)
                sendAck()
                deliver(Data(tcp.payload))
            } else {
                sendAck()
            }
        }
    }

    func sendAck() {
        let pkt = buildTCPPacket(src: remoteIP, dst: clientIP, srcPort: remotePort, dstPort: key.clientPort,
                                 seq: sndNxt, ack: clientNextSeq, flags: 0x10, window: 65535, payload: [])
        engine.write(pkt)
    }

    func handleAck(_ tcp: ParsedTCP) {
        let ack = tcp.ack
        let win = Int(tcp.window) << wscale
        if win > 0 {
            peerWindow = min(max(win, 1460), 262144)
        }
        if ack > sndUna && ack <= sndNxt {
            let n = Int(ack &- sndUna)
            if n > 0 {
                let drop = min(n, sendBuf.count)
                sendBuf.removeFirst(drop)
                sentOffset = max(0, sentOffset - n)
                sndUna = ack
                lastProgress = Date()
                pump()
            }
        } else if ack == sndUna && sentOffset > 0 && tcp.payload.isEmpty {
            retransmitOne()
        }
    }

    func tick() {
        if closed { return }
        if sentOffset > 0 && Date().timeIntervalSince(lastProgress) > 0.3 {
            retransmitOne()
        }
        engine.queue.asyncAfter(deadline: .now() + 0.25) { [weak self] in self?.tick() }
    }

    func retransmitOne() {
        if sentOffset <= 0 || sendBuf.isEmpty || closed { return }
        let now = Date()
        if now.timeIntervalSince(lastRetransmit) < 0.08 { return }
        lastRetransmit = now
        retransmitCount += 1
        let n = min(mss, sendBuf.count)
        let chunk = Array(sendBuf[0..<n])
        let pkt = buildTCPPacket(src: remoteIP, dst: clientIP, srcPort: remotePort, dstPort: key.clientPort,
                                 seq: sndUna, ack: clientNextSeq, flags: 0x18, window: 65535, payload: chunk)
        engine.write(pkt)
    }

    func sendSYNACK() {
        let pkt = buildTCPPacket(src: remoteIP, dst: clientIP, srcPort: remotePort, dstPort: key.clientPort,
                                 seq: iss, ack: clientNextSeq, flags: 0x12, window: 65535, payload: [],
                                 options: [2, 4, 0x05, 0xb4, 1, 3, 3, 7])
        engine.write(pkt)
    }

    func pump() {
        if closed { return }
        var packets: [[UInt8]] = []
        let limit = min(peerWindow, 131072)
        while sentOffset < sendBuf.count {
            let outstanding = sentOffset
            if outstanding >= limit { break }
            let n = min(mss, min(sendBuf.count - sentOffset, limit - outstanding))
            if n <= 0 { break }
            let chunk = Array(sendBuf[sentOffset..<(sentOffset + n)])
            let pkt = buildTCPPacket(src: remoteIP, dst: clientIP, srcPort: remotePort, dstPort: key.clientPort,
                                     seq: sndUna &+ UInt32(sentOffset), ack: clientNextSeq, flags: 0x18,
                                     window: 65535, payload: chunk)
            packets.append(pkt)
            sentOffset += n
        }
        sndNxt = sndUna &+ UInt32(sentOffset)
        if !packets.isEmpty {
            engine.writeBatch(packets)
        }
    }

    func openUpstream() {
        let target: (String, Int)
        switch mode {
        case .https:
            if let until = engine.httpsBlockedUntil, Date() < until, let fb = config.httpTunnel {
                target = fb
            } else {
                target = config.httpsTunnel ?? (remoteHost, Int(remotePort))
            }
        case .http:
            target = config.httpTunnel ?? (remoteHost, Int(remotePort))
        case .direct:
            target = (remoteHost, Int(remotePort))
        }
        startUpstream(target)
    }

    func startUpstream(_ target: (String, Int)) {
        handshakeBuf = Data()
        let host = NWEndpoint.Host(target.0)
        let port = NWEndpoint.Port(integerLiteral: UInt16(target.1))
        let c = NWConnection(host: host, port: port, using: .tcp)
        conn = c
        c.stateUpdateHandler = { [weak self] state in
            guard let self = self, self.conn === c else { return }
            switch state {
            case .ready:
                self.onUpstreamReady()
            case .failed(let err):
                L("upstream failed \(target.0):\(target.1) \(err)")
                self.handleUpstreamFailure()
            case .waiting(let err):
                L("upstream waiting \(target.0):\(target.1) \(err)")
            default:
                break
            }
        }
        c.start(queue: engine.queue)
        receiveLoop()
    }

    func receiveLoop() {
        guard let c = conn else { return }
        c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self = self, self.conn === c else { return }
            if let d = data, !d.isEmpty {
                self.onUpstreamData(d)
            }
            if isComplete || error != nil {
                self.onUpstreamClosed()
                return
            }
            if !self.closed {
                self.receiveLoop()
            }
        }
    }

    func onUpstreamReady() {
        switch mode {
        case .https:
            let tpl = config.core?.https?.first ?? "[M] [H]@dm.wo.com.cn [V]\r\n"
            var lines = tpl.components(separatedBy: "\r\n").filter { !$0.isEmpty }
            let firstLine = (lines.isEmpty ? "[M] [H]@dm.wo.com.cn [V]" : lines.removeFirst())
                .replacingOccurrences(of: "[M]", with: "CONNECT")
                .replacingOccurrences(of: "[H]", with: "\(remoteHost):\(remotePort)")
                .replacingOccurrences(of: "[V]", with: "HTTP/1.1")
            var out: [String] = [firstLine]
            out.append(contentsOf: lines)
            let httpTpl = config.core?.http?.first ?? ""
            let httpLines = httpTpl.components(separatedBy: "\r\n").filter { !$0.isEmpty }
            if httpLines.count > 1 {
                for h in httpLines.dropFirst() {
                    let key = (h.split(separator: ":").first.map(String.init) ?? "").lowercased()
                    if key.isEmpty { continue }
                    if !out.contains(where: { $0.lowercased().hasPrefix(key + ":") }) {
                        out.append(h)
                    }
                }
            }
            if !out.contains(where: { $0.lowercased().hasPrefix("host:") }) {
                out.append("Host: \(remoteHost):\(remotePort)")
            }
            let head = out.joined(separator: "\r\n") + "\r\n\r\n"
            L("https CONNECT -> \(firstLine) | hdrs=\(out.dropFirst().joined(separator: "; "))")
            sendUpstream(Data(head.utf8))
        case .http, .direct:
            ready = true
            L("upstream ready mode=\(mode) \(remoteHost):\(remotePort)")
            flushPending()
        }
    }

    func handleUpstreamFailure() {
        if mode == .https && !fallbackTried, let fb = config.httpTunnel {
            fallbackTried = true
            L("https gateway failed, fallback to \(fb.host):\(fb.port)")
            let old = conn
            conn = nil
            old?.cancel()
            ready = false
            handshakeBuf = Data()
            startUpstream(fb)
            return
        }
        sendFIN()
    }

    func flushPending() {
        let list = pending
        pending.removeAll()
        for d in list { deliver(d) }
    }

    func deliver(_ data: Data) {
        if !ready {
            pending.append(data)
            return
        }
        switch mode {
        case .http:
            feedHTTP(data)
        case .https, .direct:
            sendUpstream(data)
        }
    }

    func feedHTTP(_ data: Data) {
        var input = data
        while !input.isEmpty && !closed {
            if httpRawMode {
                sendUpstream(input)
                return
            }
            if let remaining = httpBodyRemaining {
                let n = min(remaining, input.count)
                sendUpstream(input.prefix(n))
                input = Data(input.dropFirst(n))
                let rem = remaining - n
                httpBodyRemaining = rem > 0 ? rem : nil
                continue
            }
            httpHeadBuf.append(input)
            input = Data()
            guard let range = httpHeadBuf.range(of: Data("\r\n\r\n".utf8)) else { return }
            let head = httpHeadBuf.subdata(in: 0..<range.upperBound)
            let rest = httpHeadBuf.subdata(in: range.upperBound..<httpHeadBuf.count)
            httpHeadBuf = Data()
            let cl = contentLength(of: head)
            let chunked = headLowerString(head).contains("transfer-encoding:") && headLowerString(head).contains("chunked")
            let rewritten = rewriteHTTPHead(head)
            if let firstLine = String(data: rewritten, encoding: .isoLatin1)?.components(separatedBy: "\r\n").first {
                L("http rewrite -> \(firstLine) cl=\(cl.map(String.init) ?? "-")")
            }
            sendUpstream(rewritten)
            if chunked && cl == nil {
                httpRawMode = true
            } else if let c = cl, c > 0 {
                httpBodyRemaining = c
            }
            input = rest
        }
    }

    func headLowerString(_ head: Data) -> String {
        return (String(data: head, encoding: .isoLatin1) ?? "").lowercased()
    }

    func contentLength(of head: Data) -> Int? {
        let s = String(data: head, encoding: .isoLatin1) ?? ""
        for line in s.components(separatedBy: "\r\n") {
            let low = line.lowercased()
            if low.hasPrefix("content-length:") {
                let v = line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)
                return Int(v)
            }
        }
        return nil
    }

    func rewriteHTTPHead(_ head: Data) -> Data {
        guard let s = String(data: head, encoding: .isoLatin1) else { return head }
        var lines = s.components(separatedBy: "\r\n")
        guard !lines.isEmpty else { return head }
        let first = lines.removeFirst()
        let parts = first.split(separator: " ", maxSplits: 2).map(String.init)
        guard parts.count == 3 else { return head }
        let method = parts[0]
        let target = parts[1]
        let version = parts[2]
        var host = ""
        var kept: [String] = []
        for ln in lines {
            let low = ln.lowercased()
            if low.hasPrefix("host:") {
                if host.isEmpty {
                    host = String(ln.dropFirst(5)).trimmingCharacters(in: .whitespaces)
                }
                continue
            }
            if low.hasPrefix("x-online-host:") || low.hasPrefix("x-t5-auth:") ||
                low.hasPrefix("proxy-connection:") || low.hasPrefix("connection:") {
                continue
            }
            kept.append(ln)
        }
        var path = target
        if target.hasPrefix("http://") {
            let u = String(target.dropFirst(7))
            if let idx = u.firstIndex(of: "/") {
                host = String(u[..<idx])
                path = String(u[idx...])
            } else {
                host = u
                path = "/"
            }
        }
        let tpl = config.core?.http?.first ?? "[M] http://[H][U] [V]\r\nHost: dm.wo.com.cn\r\n"
        let tplLines = tpl.components(separatedBy: "\r\n").filter { !$0.isEmpty }
        var out: [String] = []
        if let l0 = tplLines.first {
            var l = l0
            l = l.replacingOccurrences(of: "[M]", with: method)
            l = l.replacingOccurrences(of: "[H]", with: host)
            l = l.replacingOccurrences(of: "[U]", with: path)
            l = l.replacingOccurrences(of: "[V]", with: version)
            out.append(l)
        } else {
            out.append("\(method) \(target) \(version)")
        }
        out.append(contentsOf: kept)
        for l in tplLines.dropFirst() { out.append(l) }
        return Data((out.joined(separator: "\r\n") + "\r\n\r\n").utf8)
    }

    func sendUpstream(_ data: Data) {
        conn?.send(content: data, completion: .contentProcessed { _ in })
    }

    func onUpstreamData(_ data: Data) {
        if mode == .https && !ready {
            handshakeBuf.append(data)
            if let r = handshakeBuf.range(of: Data("\r\n\r\n".utf8)) {
                let head = String(data: handshakeBuf.subdata(in: 0..<r.lowerBound), encoding: .isoLatin1) ?? ""
                let firstLine = head.components(separatedBy: "\r\n").first ?? ""
                let rest = handshakeBuf.subdata(in: r.upperBound..<handshakeBuf.count)
                if firstLine.contains(" 200") {
                    ready = true
                    handshakeBuf = Data()
                    L("https tunnel established \(remoteHost):\(remotePort)")
                    flushPending()
                    if !rest.isEmpty { sendData(rest) }
                } else {
                    L("https resp not 200: \(firstLine)")
                    if firstLine.contains(" 403") {
                        engine.httpsBlockedUntil = Date().addingTimeInterval(120)
                    }
                    handleUpstreamFailure()
                }
            }
            return
        }
        if !loggedFirstResp {
            loggedFirstResp = true
            L("S->C \(remoteHost):\(remotePort) first len=\(data.count)")
        }
        sendData(data)
    }

    func sendData(_ data: Data) {
        if closed { return }
        sendBuf.append(contentsOf: data)
        pump()
    }

    func onUpstreamClosed() {
        if closed { return }
        if ready {
            sendFIN()
        } else {
            L("upstream closed before ready \(remoteHost):\(remotePort)")
            handleUpstreamFailure()
        }
    }

    func sendFIN() {
        if closed { return }
        pump()
        let finSeq = sndUna &+ UInt32(sentOffset)
        let pkt = buildTCPPacket(src: remoteIP, dst: clientIP, srcPort: remotePort, dstPort: key.clientPort,
                                 seq: finSeq, ack: clientNextSeq, flags: 0x11, window: 65535, payload: [])
        engine.write(pkt)
        if retransmitCount > 0 {
            L("session end \(remoteHost):\(remotePort) retransmits=\(retransmitCount)")
        }
        closeSilently()
        engine.remove(self)
    }

    func closeSilently() {
        if closed { return }
        closed = true
        conn?.cancel()
        conn = nil
    }
}

final class UDPSession {
    let key: TunnelEngine.UDPKey
    let clientIP: [UInt8]
    let engine: TunnelEngine
    let remoteIP: [UInt8]
    let remotePort: UInt16
    var conn: NWConnection?
    var closed = false
    var lastActive = Date()
    var logged = false

    init(key: TunnelEngine.UDPKey, clientIP: [UInt8], engine: TunnelEngine, remoteIP: [UInt8], remotePort: UInt16) {
        self.key = key
        self.clientIP = clientIP
        self.engine = engine
        self.remoteIP = remoteIP
        self.remotePort = remotePort
        let host = NWEndpoint.Host(remoteIP.map { String($0) }.joined(separator: "."))
        let port = NWEndpoint.Port(integerLiteral: remotePort)
        let c = NWConnection(host: host, port: port, using: .udp)
        conn = c
        c.stateUpdateHandler = { [weak self] state in
            guard let self = self else { return }
            if !self.logged {
                self.logged = true
                L("UDP new \(host):\(remotePort) state=\(state)")
            }
            if case .failed(let err) = state {
                L("UDP failed \(host):\(remotePort) \(err)")
            }
        }
        c.start(queue: engine.queue)
        receive()
    }

    func receive() {
        conn?.receiveMessage { [weak self] data, _, _, error in
            guard let self = self else { return }
            if let d = data, !d.isEmpty {
                self.lastActive = Date()
                let pkt = buildUDPPacket(src: self.remoteIP, dst: self.clientIP, srcPort: self.remotePort,
                                         dstPort: self.key.clientPort, payload: [UInt8](d))
                self.engine.write(pkt)
            }
            if error == nil && !self.closed {
                self.receive()
            }
        }
    }

    func send(_ payload: [UInt8]) {
        lastActive = Date()
        conn?.send(content: Data(payload), completion: .contentProcessed { _ in })
    }

    func close() {
        closed = true
        conn?.cancel()
        conn = nil
    }
}
