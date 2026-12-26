import Foundation

struct SVPNConfig: Codable {
    struct API: Codable {
        var use: Bool?
        var time: Int?
        var value: String?
        var url: String?

        enum CodingKeys: String, CodingKey { case use, time, value, url }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            use = try? c.decode(Bool.self, forKey: .use)
            time = try? c.decode(Int.self, forKey: .time)
            if let s = try? c.decode(String.self, forKey: .value) {
                value = s
            } else if let arr = try? c.decode([String].self, forKey: .value) {
                value = arr.joined(separator: ",")
            } else {
                value = nil
            }
            url = try? c.decode(String.self, forKey: .url)
        }

        func encode(to encoder: Encoder) throws {
            var c = encoder.container(keyedBy: CodingKeys.self)
            try c.encodeIfPresent(use, forKey: .use)
            try c.encodeIfPresent(time, forKey: .time)
            try c.encodeIfPresent(value, forKey: .value)
            try c.encodeIfPresent(url, forKey: .url)
        }
    }

    struct DNS: Codable {
        var id: String?
        var server: String?
    }

    struct HTTP: Codable {
        var ip: String?
        var port: Int?
        var connect: String?
        var del: String?
        var first: String?
    }

    struct HTTPS: Codable {
        var ip: String?
        var port: Int?
        var forward: Bool?
        var del: String?
        var first: String?
    }

    struct Core: Codable {
        var dns: DNS?
        var http: HTTP?
        var https: HTTPS?
    }

    var name: String?
    var note: String?
    var api: API?
    var core: Core?

    static func load(_ json: String) -> SVPNConfig? {
        guard let data = json.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(SVPNConfig.self, from: data)
    }

    var dnsServer: String {
        if let s = core?.dns?.server, !s.isEmpty { return s }
        return "119.29.29.29"
    }

    var httpTunnel: (host: String, port: Int)? {
        guard let h = core?.http, let ip = h.ip, !ip.isEmpty, ip != "null" else { return nil }
        return (ip, h.port ?? 443)
    }

    var httpsTunnel: (host: String, port: Int)? {
        guard let h = core?.https, let ip = h.ip, !ip.isEmpty, ip != "null" else { return nil }
        return (ip, h.port ?? 443)
    }
}
