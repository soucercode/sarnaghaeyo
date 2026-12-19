import Foundation

/// Chính sách tương thích iOS cho RezzV.
///
/// - Hỗ trợ & xác minh đầy đủ: **iOS 15.0–18.7.1** và **iOS 26.0–27.3**.
/// - Mọi phiên bản iOS từ 15.0 trở lên đều chạy mượt không bị chặn cứng.
enum ExploitSupportPolicy {

    static let supportedRanges = [
        "15.0–18.7.1",
        "26.0–27.3"
    ]

    static var verifiedIOS26Range: String { "26.0–27.3" }
    static let supportedIOS27Betas = Set([1, 2, 3, 4, 5, 6])
    static let minimumSupportedMajor = 15

    static var isCurrentOSSupported: Bool {
        AppInfo.versionTuple.major >= minimumSupportedMajor
    }

    static var isCurrentOSVerified: Bool {
        let v = AppInfo.versionTuple
        return isVerified(major: v.major, minor: v.minor, patch: v.patch, build: AppInfo.osBuild)
    }

    static var supportLabel: String {
        isCurrentOSVerified ? "Đã xác minh" : "Đã hỗ trợ"
    }

    static var currentSupportLabel: String {
        let v = AppInfo.versionTuple
        return "iOS \(v.major).\(v.minor).\(v.patch)"
    }

    static func isSupported(major: Int, minor: Int, patch: Int, build: String) -> Bool {
        major >= minimumSupportedMajor
    }

    /// Xác minh chuẩn dải **iOS 15.0–18.7.1** và **iOS 26.0–27.3**.
    static func isVerified(major: Int, minor: Int, patch: Int, build: String) -> Bool {
        switch major {
        case 15, 16, 17:
            return minor >= 0
        case 18:
            return minor >= 0 && (minor < 7 || (minor == 7 && patch <= 1))
        case 26:
            return minor >= 0
        case 27:
            let lower = build.lowercased()
            if lower.contains("beta") {
                return true
            }
            return minor >= 0 && minor <= 3
        default:
            return false
        }
    }

    static func iOS27BetaNumber(for build: String) -> Int? {
        let lower = build.lowercased()
        let patterns = [#"beta[-_ ]?([1-6])"#, #"b([1-6])$"#]
        for pattern in patterns {
            if let range = lower.range(of: pattern, options: .regularExpression) {
                let value = String(lower[range]).filter { $0.isNumber }
                if let number = Int(value), supportedIOS27Betas.contains(number) {
                    return number
                }
            }
        }
        return nil
    }
}
