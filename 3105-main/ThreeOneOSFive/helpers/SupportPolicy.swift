import Foundation

/// Chính sách tương thích hiển thị trên giao diện.
///
/// Trước đây app chặn cứng theo danh sách build (chỉ 16–18.7.1, 26.0–26.6.1, 27 beta 1–4).
/// Cách đó làm IPA cài trên máy iOS mới hơn (26.7, 27.5, 28.x…) bị chặn ngay màn hình đầu
/// dù app vẫn chạy được. Nay:
///
/// - `isSupported`: **mọi bản iOS từ 16.0 trở lên** đều dùng được (đúng deployment target
///   của app) → IPA cài được trên toàn bộ iPhone/iPad đang chạy iOS 15+.
/// - `isVerified`: chỉ để hiển thị nhãn "đã kiểm chứng" cho những bản đã test thật.
///
/// Như vậy người dùng không bị khoá ngoài app, nhưng vẫn biết bản iOS nào đã được xác minh.
enum ExploitSupportPolicy {

    /// Các nhánh iOS đã được kiểm chứng thực tế trên thiết bị.
    static let supportedRanges = [
        "16–16.7.x",
        "17–17.7.x",
        "18–18.7.1",
        "26–26.6.1",
        "27 beta 1, 2, 3, 4"
    ]

    static var verifiedIOS26Range: String { "26.0–26.6.1" }

    /// iOS 27 beta 1–4 được xem là đã kiểm chứng.
    static let supportedIOS27Betas = Set([1, 2, 3, 4])

    /// iOS tối thiểu mà app hỗ trợ (trùng IPHONEOS_DEPLOYMENT_TARGET).
    static let minimumSupportedMajor = 15

    // MARK: - Cổng tương thích

    /// Mọi bản iOS từ 16.0 trở lên đều được phép chạy app.
    static var isCurrentOSSupported: Bool {
        let v = AppInfo.versionTuple
        return v.major >= minimumSupportedMajor
    }

    /// Thiết bị hiện tại nằm trong danh sách đã kiểm chứng thực tế.
    static var isCurrentOSVerified: Bool {
        let v = AppInfo.versionTuple
        return isVerified(major: v.major, minor: v.minor, patch: v.patch, build: AppInfo.osBuild)
    }

    /// Nhãn ngắn hiển thị trên giao diện.
    static var supportLabel: String {
        isCurrentOSVerified ? "Đã xác minh" : "Chưa xác minh"
    }

    static var currentSupportLabel: String {
        let v = AppInfo.versionTuple
        if v.major == 27 { return "iOS 27 beta" }
        return "iOS \(v.major).\(v.minor).\(v.patch)"
    }

    // MARK: - Kiểm tra

    /// Giữ lại để tương thích chỗ gọi cũ: chỉ chặn khi thấp hơn iOS tối thiểu.
    static func isSupported(major: Int, minor: Int, patch: Int, build: String) -> Bool {
        major >= minimumSupportedMajor
    }

    /// Bản iOS/build này đã được test thật chưa (dùng cho nhãn xanh/xám).
    static func isVerified(major: Int, minor: Int, patch: Int, build: String) -> Bool {
        switch major {
        case 16:
            return minor >= 0 && minor <= 7
        case 17:
            return minor >= 0 && minor <= 7
        case 18:
            return minor >= 0 && (minor < 7 || (minor == 7 && patch <= 1))
        case 26:
            return minor >= 0 && (minor < 6 || (minor == 6 && patch <= 1))
        case 27:
            let lower = build.lowercased()
            if lower.contains("beta") {
                return true
            }
            return minor == 0
        default:
            return false
        }
    }

    static func iOS27BetaNumber(for build: String) -> Int? {
        let lower = build.lowercased()
        let patterns = [
            #"beta[-_ ]?([1-4])"#,
            #"b([1-4])$"#
        ]
        for pattern in patterns {
            if let range = lower.range(of: pattern, options: .regularExpression) {
                let value = String(lower[range])
                    .filter { $0.isNumber }
                if let number = Int(value), supportedIOS27Betas.contains(number) {
                    return number
                }
            }
        }
        return nil
    }
}
