import Foundation

/// Địa chỉ máy chủ của shop — lưu dạng XOR + base64, giải mã trong bộ nhớ lúc chạy.
enum ServerEndpoint {

    static let licensePort = 6060
    static let proxyPort = 9999

    static var host: String {
        decode(hostBlob)
    }

    static var licenseURL: URL {
        URL(string: "http://\(host):\(licensePort)") ?? URL(string: "http://127.0.0.1:\(licensePort)")!
    }

    static var effectiveBaseURL: URL {
        if let value = Bundle.main.object(forInfoDictionaryKey: "LicenseServerURL") as? String,
           !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           let url = URL(string: value.trimmingCharacters(in: .whitespacesAndNewlines)) {
            return url
        }
        return licenseURL
    }

    static var patchManifestURL: URL {
        normalizedBaseURL().appendingPathComponent("api/patches/manifest")
    }

    static func patchDownloadURL(key: String) -> URL {
        let safeKey = key.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? key
        return normalizedBaseURL()
            .appendingPathComponent("api/patches/download")
            .appendingPathComponent(safeKey)
    }

    static func patchPreviewURL(path: String, version: String? = nil) -> URL? {
        let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let base: URL
        if trimmed.hasPrefix("http://") || trimmed.hasPrefix("https://"),
           let direct = URL(string: trimmed) {
            base = direct
        } else {
            let clean = trimmed.hasPrefix("/") ? String(trimmed.dropFirst()) : trimmed
            base = normalizedBaseURL().appendingPathComponent(clean)
        }
        guard let version, !version.isEmpty,
              var comps = URLComponents(url: base, resolvingAgainstBaseURL: false) else {
            return base
        }
        var items = comps.queryItems ?? []
        items.append(URLQueryItem(name: "v", value: version))
        comps.queryItems = items
        return comps.url ?? base
    }

    static var proxyConfig: String {
        "http://\(host):\(proxyPort)#Proxy%20RezzV"
    }

    private static func normalizedBaseURL() -> URL {
        var url = effectiveBaseURL
        if url.path.hasSuffix("/") && url.path != "/" {
            url.deleteLastPathComponent()
        }
        return url
    }

    private static let hostBlob = "awH0vR9bhTZOd3QD9qE="

    private static let key: [UInt8] = [
        0x5A, 0x31, 0xC7, 0x93, 0x2E,
        0x6D, 0xB4, 0x18, 0x7F, 0x41
    ]

    private static func decode(_ blob: String) -> String {
        guard let data = Data(base64Encoded: blob), !key.isEmpty else { return "" }
        var bytes = [UInt8]()
        bytes.reserveCapacity(data.count)
        var index = 0
        for byte in data {
            bytes.append(byte ^ key[index % key.count])
            index += 1
        }
        return String(decoding: bytes, as: UTF8.self)
    }
}
