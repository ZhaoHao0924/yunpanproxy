import Foundation

struct ParsedIPv4 {
    let proto: UInt8
    let src: [UInt8]
    let dst: [UInt8]
    let payload: [UInt8]
}

struct ParsedTCP {
    let srcPort: UInt16
    let dstPort: UInt16
    let seq: UInt32
    let ack: UInt32
    let flags: UInt8
    let window: UInt16
    let payload: [UInt8]
    let headerBytes: [UInt8]
}

struct ParsedUDP {
    let srcPort: UInt16
    let dstPort: UInt16
    let payload: [UInt8]
}

func be16(_ b: [UInt8], _ o: Int) -> UInt16 {
    return UInt16(b[o]) << 8 | UInt16(b[o + 1])
}

func be32(_ b: [UInt8], _ o: Int) -> UInt32 {
    return UInt32(b[o]) << 24 | UInt32(b[o + 1]) << 16 | UInt32(b[o + 2]) << 8 | UInt32(b[o + 3])
}

func checksum(_ data: [UInt8]) -> UInt16 {
    var sum: UInt32 = 0
    var i = 0
    while i + 1 < data.count {
        sum += UInt32(data[i]) << 8 | UInt32(data[i + 1])
        i += 2
    }
    if i < data.count {
        sum += UInt32(data[i]) << 8
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16)
    }
    return ~UInt16(sum & 0xffff)
}

func parseIPv4(_ d: [UInt8]) -> ParsedIPv4? {
    guard d.count >= 20, (d[0] >> 4) == 4 else { return nil }
    let ihl = Int(d[0] & 0x0f) * 4
    guard ihl >= 20, d.count >= ihl else { return nil }
    let total = Int(be16(d, 2))
    let proto = d[9]
    let src = Array(d[12..<16])
    let dst = Array(d[16..<20])
    let end = min(total == 0 ? d.count : total, d.count)
    guard end >= ihl else { return nil }
    let payload = Array(d[ihl..<end])
    return ParsedIPv4(proto: proto, src: src, dst: dst, payload: payload)
}

func parseTCP(_ d: [UInt8]) -> ParsedTCP? {
    guard d.count >= 20 else { return nil }
    let srcPort = be16(d, 0)
    let dstPort = be16(d, 2)
    let seq = be32(d, 4)
    let ack = be32(d, 8)
    let dataOff = Int(d[12] >> 4) * 4
    guard dataOff >= 20, dataOff <= d.count else { return nil }
    let flags = d[13]
    let window = be16(d, 14)
    let payload = Array(d[dataOff...])
    let header = Array(d[0..<dataOff])
    return ParsedTCP(srcPort: srcPort, dstPort: dstPort, seq: seq, ack: ack, flags: flags,
                     window: window, payload: payload, headerBytes: header)
}

func parseMSS(_ tcpHeader: [UInt8]) -> UInt16? {
    guard tcpHeader.count > 20 else { return nil }
    var i = 20
    while i + 1 < tcpHeader.count {
        let kind = tcpHeader[i]
        if kind == 0 { break }
        if kind == 1 { i += 1; continue }
        let len = Int(tcpHeader[i + 1])
        if len < 2 || i + len > tcpHeader.count { break }
        if kind == 2, len == 4 {
            return UInt16(tcpHeader[i + 2]) << 8 | UInt16(tcpHeader[i + 3])
        }
        i += len
    }
    return nil
}


func parseWScale(_ tcpHeader: [UInt8]) -> Int? {
    guard tcpHeader.count > 20 else { return nil }
    var i = 20
    while i + 1 < tcpHeader.count {
        let kind = tcpHeader[i]
        if kind == 0 { break }
        if kind == 1 { i += 1; continue }
        let len = Int(tcpHeader[i + 1])
        if len < 2 || i + len > tcpHeader.count { break }
        if kind == 3, len == 3 { return Int(tcpHeader[i + 2]) }
        i += len
    }
    return nil
}

func parseUDP(_ d: [UInt8]) -> ParsedUDP? {
    guard d.count >= 8 else { return nil }
    let srcPort = be16(d, 0)
    let dstPort = be16(d, 2)
    let len = Int(be16(d, 4))
    let end = min(len == 0 ? d.count : len, d.count)
    guard end >= 8 else { return nil }
    return ParsedUDP(srcPort: srcPort, dstPort: dstPort, payload: Array(d[8..<end]))
}

func buildIPv4(proto: UInt8, src: [UInt8], dst: [UInt8], payload: [UInt8]) -> [UInt8] {
    var ip = [UInt8](repeating: 0, count: 20)
    ip[0] = 0x45
    ip[1] = 0
    let total = 20 + payload.count
    ip[2] = UInt8((total >> 8) & 0xff)
    ip[3] = UInt8(total & 0xff)
    ip[4] = 0
    ip[5] = 0
    ip[6] = 0x40
    ip[7] = 0
    ip[8] = 64
    ip[9] = proto
    ip[12] = src[0]
    ip[13] = src[1]
    ip[14] = src[2]
    ip[15] = src[3]
    ip[16] = dst[0]
    ip[17] = dst[1]
    ip[18] = dst[2]
    ip[19] = dst[3]
    let cs = checksum(ip)
    ip[10] = UInt8((cs >> 8) & 0xff)
    ip[11] = UInt8(cs & 0xff)
    return ip + payload
}

func buildTCPPacket(src: [UInt8], dst: [UInt8], srcPort: UInt16, dstPort: UInt16,
                    seq: UInt32, ack: UInt32, flags: UInt8, window: UInt16,
                    payload: [UInt8], options: [UInt8] = []) -> [UInt8] {
    var tcp = [UInt8]()
    tcp.reserveCapacity(20 + options.count + payload.count)
    tcp.append(UInt8((srcPort >> 8) & 0xff))
    tcp.append(UInt8(srcPort & 0xff))
    tcp.append(UInt8((dstPort >> 8) & 0xff))
    tcp.append(UInt8(dstPort & 0xff))
    tcp.append(UInt8((seq >> 24) & 0xff))
    tcp.append(UInt8((seq >> 16) & 0xff))
    tcp.append(UInt8((seq >> 8) & 0xff))
    tcp.append(UInt8(seq & 0xff))
    tcp.append(UInt8((ack >> 24) & 0xff))
    tcp.append(UInt8((ack >> 16) & 0xff))
    tcp.append(UInt8((ack >> 8) & 0xff))
    tcp.append(UInt8(ack & 0xff))
    let headerLen = 20 + options.count
    tcp.append(UInt8((headerLen / 4) << 4))
    tcp.append(flags)
    tcp.append(UInt8((window >> 8) & 0xff))
    tcp.append(UInt8(window & 0xff))
    tcp.append(0)
    tcp.append(0)
    tcp.append(0)
    tcp.append(0)
    tcp += options
    tcp += payload
    let tlen = UInt16(tcp.count)
    let pseudo = src + dst + [0, 6, UInt8((tlen >> 8) & 0xff), UInt8(tlen & 0xff)]
    let cs = checksum(pseudo + tcp)
    tcp[16] = UInt8((cs >> 8) & 0xff)
    tcp[17] = UInt8(cs & 0xff)
    return buildIPv4(proto: 6, src: src, dst: dst, payload: tcp)
}

func buildUDPPacket(src: [UInt8], dst: [UInt8], srcPort: UInt16, dstPort: UInt16,
                    payload: [UInt8]) -> [UInt8] {
    var udp = [UInt8]()
    udp.append(UInt8((srcPort >> 8) & 0xff))
    udp.append(UInt8(srcPort & 0xff))
    udp.append(UInt8((dstPort >> 8) & 0xff))
    udp.append(UInt8(dstPort & 0xff))
    let len = UInt16(8 + payload.count)
    udp.append(UInt8((len >> 8) & 0xff))
    udp.append(UInt8(len & 0xff))
    udp.append(0)
    udp.append(0)
    udp += payload
    let pseudo = src + dst + [0, 17, UInt8((len >> 8) & 0xff), UInt8(len & 0xff)]
    var cs = checksum(pseudo + udp)
    if cs == 0 { cs = 0xffff }
    udp[6] = UInt8((cs >> 8) & 0xff)
    udp[7] = UInt8(cs & 0xff)
    return buildIPv4(proto: 17, src: src, dst: dst, payload: udp)
}
