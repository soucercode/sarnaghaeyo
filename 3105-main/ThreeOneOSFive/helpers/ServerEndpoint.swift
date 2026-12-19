import Foundation

/// Địa chỉ máy chủ RezzV — lưu dạng XOR + base64, giải mã trong bộ nhớ lúc chạy.
enum ServerEndpoint {

    /// Cổng dịch vụ license & kho patch `/patches` (6666).
    static let licensePort = 6666

    /// Cổng proxy game (cấu hình Wi-Fi / Potatso).
    static let proxyPort = 9999

    static var host: String {
        decode(hostBlob)
    }

    /// `http://<ip>:6666`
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

    static func patchImageURL(key: String) -> URL {
        let safeKey = key.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? key
        return normalizedBaseURL()
            .appendingPathComponent("api/patches/image")
            .appendingPathComponent(safeKey)
    }

    static var proxyConfig: String {
        "http://\(host):\(proxyPort)#RezzV%20Proxy"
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
