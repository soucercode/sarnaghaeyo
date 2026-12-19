import Foundation

// MARK: - Đường khai thác (exploit path)

/// Cách app lấy quyền đọc/ghi vào data container của game, theo từng nhánh iOS.
///
/// Bảng này lấy đúng theo ma trận đã kiểm chứng của nguồn 3105:
/// - **iOS 17.0 – 18.7.1** → kernel exploit `kexploit_opa334` (+ sandbox escape).
/// - **iOS 26.0 – 26.6.2** và **iOS 27 beta 1 – 4** → userland MCM / `bad_query`
///   (luồng MHA-C2: mở container qua MobileHouseArrest).
/// - **iOS 15 – 16.7.x** → userland `bad_query` (bản cũ app đang dùng).
enum ExploitPath: String, CaseIterable {
    case kernelOpa334
    case userlandMCM
    case userlandLegacy
    case none

    /// Tên đầy đủ hiện trên giao diện.
    var label: String {
        switch self {
        case .kernelOpa334:
            return "Kernel Exploit (kexploit_opa334)"
        case .userlandMCM:
            return "Userland MCM / bad_query (MHA-C2)"
        case .userlandLegacy:
            return "Userland bad_query (MCM)"
        case .none:
            return "Không hỗ trợ"
        }
    }

    /// Tên ngắn dùng cho badge hẹp.
    var shortLabel: String {
        switch self {
        case .kernelOpa334:
            return "Kernel kexploit"
        case .userlandMCM:
            return "MCM bad_query"
        case .userlandLegacy:
            return "bad_query"
        case .none:
            return "Không hỗ trợ"
        }
    }

    /// Có đường khai thác hay không.
    var isAvailable: Bool {
        return self != .none
    }

    /// iOS 26 trở lên bắt buộc phải escape sandbox thì mới ghi được file ngoài app.
    var requiresSandboxEscape: Bool {
        switch self {
        case .userlandMCM:
            return true
        case .kernelOpa334, .userlandLegacy, .none:
            return false
        }
    }
}

// MARK: - Trạng thái của máy đang chạy

/// Kết luận cho thiết bị hiện tại — dùng thẳng cho badge + câu giải thích.
enum IOSCapabilityState {
    /// Nằm trong dải đã xác minh: có đường khai thác tương ứng.
    case verified(ExploitPath)
    /// App vẫn chạy nhưng bản iOS này **chưa** nằm trong dải xác minh → có thể không patch được.
    case unverified(String)
    /// Dưới mức iOS tối thiểu của app.
    case unsupported(String)

    var isVerified: Bool {
        if case .verified(_) = self { return true }
        return false
    }

    var isUnsupported: Bool {
        if case .unsupported(_) = self { return true }
        return false
    }

    var path: ExploitPath {
        if case .verified(let path) = self { return path }
        return .none
    }

    /// Dòng trạng thái ngắn.
    var badgeText: String {
        switch self {
        case .verified(let path):
            return "Hỗ trợ đầy đủ · \(path.shortLabel)"
        case .unverified:
            return "Chưa xác minh"
        case .unsupported:
            return "Không hỗ trợ"
        }
    }

    /// Câu giải thích đầy đủ.
    var detailText: String {
        switch self {
        case .verified(let path):
            return "Nằm trong dải đã xác minh — đường khai thác: \(path.label)"
        case .unverified(let reason):
            return reason
        case .unsupported(let reason):
            return reason
        }
    }
}

// MARK: - Một dòng trong bảng tương thích

struct IOSSupportRow: Identifiable {
    let id: String
    let title: String
    let range: String
    let path: ExploitPath

    var isSupported: Bool {
        return path.isAvailable
    }
}

// MARK: - Chính sách tương thích

/// Ma trận tương thích iOS của app, đồng bộ 1:1 với nguồn 3105.
///
/// Có **2 mức** tách bạch, để vừa không khoá oan máy mới, vừa không hứa sai:
/// - `isSupported(...)` = app **cài và mở được** (mọi bản từ iOS 15.0 trở lên,
///   trùng `IPHONEOS_DEPLOYMENT_TARGET`).
/// - `isVerified(...)` = bản iOS đó **nằm trong dải đã kiểm chứng**, có đường
///   khai thác đúng → patch chạy được. Ngoài dải này app vẫn mở nhưng hiện cảnh
///   báo rõ là "Chưa xác minh", không hứa 100%.
///
/// Nguồn dải đã xác minh (3105):
/// iOS 15.0–15.8.x · 16.0–16.7.x · 17.0–17.7.x · 18.0–18.7.1 ·
/// 26.0–26.6.2 · 27.0 beta 1–4 (24A5355q / 24A5370h / 24A5380h / 24A5390f).
enum ExploitSupportPolicy {

    // MARK: Dải đã xác minh

    static let verifiedIOS15Range = "15.0 – 15.8.x"
    static let verifiedIOS16Range = "16.0 – 16.7.x"
    static let verifiedIOS17Range = "17.0 – 17.7.x"
    static let verifiedIOS18Range = "18.0 – 18.7.1"
    static let verifiedIOS26Range = "26.0 – 26.6.2"
    static let verifiedIOS27Range = "27.0 beta 1 – 4"

    /// Build iOS 27 beta đã xác minh (đúng danh sách nguồn 3105).
    /// Build iOS 27 nào ngoài danh sách này = **không hỗ trợ** (không đoán bừa).
    static let verifiedIOS27Builds: [(beta: Int, publicBeta: Int?, build: String)] = [
        (1, nil, "24A5355q"),
        (2, nil, "24A5370h"),
        (3, 1, "24A5380h"),
        (4, 2, "24A5390f")
    ]

    /// iOS tối thiểu app cài được (trùng deployment target).
    static let minimumSupportedMajor = 15

    /// Câu liệt kê dải hỗ trợ, hiện thẳng trên UI.
    static let supportRangeLabel =
        "iOS 15.0–15.8.x · 16.0–16.7.x · 17.0–17.7.x · 18.0–18.7.1 · 26.0–26.6.2 · 27 beta 1–4"

    /// Câu liệt kê các dải **không** hỗ trợ.
    static let unsupportedRangeLabel =
        "Dưới 15.0 · 18.7.2–18.x · 26.6.3–26.x · 27.0 build ngoài 4 beta · 27.1 trở lên"

    /// Danh sách dải đã xác minh (giữ tên cũ để chỗ khác dùng lại).
    static let supportedRanges = [
        verifiedIOS15Range,
        verifiedIOS16Range,
        verifiedIOS17Range,
        verifiedIOS18Range,
        verifiedIOS26Range,
        verifiedIOS27Range
    ]

    /// Bảng tương thích đổ ra UI.
    static let matrix: [IOSSupportRow] = [
        IOSSupportRow(id: "ios15", title: "iOS 15", range: verifiedIOS15Range, path: .userlandLegacy),
        IOSSupportRow(id: "ios16", title: "iOS 16", range: verifiedIOS16Range, path: .userlandLegacy),
        IOSSupportRow(id: "ios17", title: "iOS 17", range: verifiedIOS17Range, path: .kernelOpa334),
        IOSSupportRow(id: "ios18", title: "iOS 18", range: verifiedIOS18Range, path: .kernelOpa334),
        IOSSupportRow(id: "ios26", title: "iOS 26", range: verifiedIOS26Range, path: .userlandMCM),
        IOSSupportRow(id: "ios27", title: "iOS 27", range: verifiedIOS27Range, path: .userlandMCM)
    ]

    // MARK: - Build iOS 27

    static func iOS27BetaNumber(for build: String) -> Int? {
        let lower = build.lowercased()
        for item in verifiedIOS27Builds where item.build.lowercased() == lower {
            return item.beta
        }
        return nil
    }

    static func iOS27PublicBetaNumber(for build: String) -> Int? {
        let lower = build.lowercased()
        for item in verifiedIOS27Builds where item.build.lowercased() == lower {
            return item.publicBeta
        }
        return nil
    }

    static func isVerifiedIOS27Build(_ build: String) -> Bool {
        return iOS27BetaNumber(for: build) != nil
    }

    // MARK: - Cổng tương thích

    /// iOS 26+ bắt buộc escape sandbox (luồng MCM), iOS 17–18 thì kernel R/W là đủ.
    static func requiresSandboxEscape(major: Int) -> Bool {
        return major >= 26
    }

    /// Kernel exploit chỉ áp cho iOS 17 và 18 (đúng như nguồn 3105).
    static func supportsKernelExploit(major: Int, minor: Int, patch: Int) -> Bool {
        guard minor >= 0, patch >= 0 else { return false }

        if major == 17 {
            return minor <= 7
        }

        if major == 18 {
            return minor < 7 || (minor == 7 && patch <= 1)
        }

        return false
    }

    /// Trả về đúng đường khai thác cho bản iOS đang xét; `.none` = ngoài dải hỗ trợ.
    static func exploitPath(major: Int, minor: Int, patch: Int, build: String) -> ExploitPath {
        guard minor >= 0, patch >= 0 else { return .none }

        switch major {
        case 15:
            return minor <= 8 ? .userlandLegacy : .none
        case 16:
            return minor <= 7 ? .userlandLegacy : .none
        case 17:
            return supportsKernelExploit(major: major, minor: minor, patch: patch) ? .kernelOpa334 : .none
        case 18:
            return supportsKernelExploit(major: major, minor: minor, patch: patch) ? .kernelOpa334 : .none
        case 26:
            return (minor < 6 || (minor == 6 && patch <= 2)) ? .userlandMCM : .none
        case 27:
            guard minor == 0, patch == 0 else { return .none }
            return isVerifiedIOS27Build(build) ? .userlandMCM : .none
        default:
            return .none
        }
    }

    /// App có cài/mở được trên bản iOS này không (mức tối thiểu iOS 15.0).
    static func isSupported(major: Int, minor: Int, patch: Int, build: String) -> Bool {
        return major >= minimumSupportedMajor
    }

    /// Bản iOS này có nằm trong dải đã xác minh (patch được) không.
    static func isVerified(major: Int, minor: Int, patch: Int, build: String) -> Bool {
        return exploitPath(major: major, minor: minor, patch: patch, build: build).isAvailable
    }

    /// Vì sao bản iOS này **chưa** được xác minh (nil = đã xác minh).
    static func unverifiedReason(major: Int, minor: Int, patch: Int, build: String) -> String? {
        if isVerified(major: major, minor: minor, patch: patch, build: build) {
            return nil
        }

        let version = "iOS \(major).\(minor).\(patch)"

        if major < minimumSupportedMajor {
            return "\(version): thấp hơn mức tối thiểu iOS \(minimumSupportedMajor).0 của app."
        }

        switch major {
        case 15:
            return "\(version): dải xác minh của iOS 15 là \(verifiedIOS15Range)."
        case 16:
            return "\(version): dải xác minh của iOS 16 là \(verifiedIOS16Range)."
        case 17:
            return "\(version): dải xác minh của iOS 17 là \(verifiedIOS17Range)."
        case 18:
            return "\(version): iOS 18 chỉ xác minh tới 18.7.1 (18.7.2 trở lên đã bị chặn)."
        case 26:
            return "\(version): iOS 26 chỉ xác minh tới 26.6.2 (26.6.3 trở lên đã bị chặn)."
        case 27:
            if minor == 0, patch == 0 {
                return "\(version) build \(build): không nằm trong 4 build beta đã xác minh "
                    + "(24A5355q · 24A5370h · 24A5380h · 24A5390f)."
            }
            return "\(version): iOS 27 chỉ xác minh các build beta 1–4, 27.1 trở lên chưa hỗ trợ."
        default:
            return "\(version): chưa có trong danh sách xác minh của app."
        }
    }

    /// Kết luận gọn cho máy đang chạy.
    static func capability(major: Int, minor: Int, patch: Int, build: String) -> IOSCapabilityState {
        let path = exploitPath(major: major, minor: minor, patch: patch, build: build)
        if path.isAvailable {
            return .verified(path)
        }
        let reason = unverifiedReason(major: major, minor: minor, patch: patch, build: build)
            ?? "Bản iOS này chưa được xác minh."
        if !isSupported(major: major, minor: minor, patch: patch, build: build) {
            return .unsupported(reason)
        }
        return .unverified(reason)
    }

    // MARK: - Máy hiện tại

    /// Máy đang chạy có mở được app (iOS >= 15.0).
    static var isCurrentOSSupported: Bool {
        let v = AppInfo.versionTuple
        return isSupported(major: v.major, minor: v.minor, patch: v.patch, build: AppInfo.osBuild)
    }

    /// Máy đang chạy có nằm trong dải đã xác minh (patch được) hay không.
    static var isCurrentOSVerified: Bool {
        let v = AppInfo.versionTuple
        return isVerified(major: v.major, minor: v.minor, patch: v.patch, build: AppInfo.osBuild)
    }

    /// Đường khai thác của máy hiện tại.
    static var currentExploitPath: ExploitPath {
        let v = AppInfo.versionTuple
        return exploitPath(major: v.major, minor: v.minor, patch: v.patch, build: AppInfo.osBuild)
    }

    /// Kết luận đầy đủ cho máy hiện tại.
    static var currentCapability: IOSCapabilityState {
        let v = AppInfo.versionTuple
        return capability(major: v.major, minor: v.minor, patch: v.patch, build: AppInfo.osBuild)
    }

    /// Dòng mô tả bản iOS hiện tại: "iOS 27.0 beta 2 (24A5370h)".
    static var currentSupportLabel: String {
        let v = AppInfo.versionTuple
        let base = "iOS \(v.major).\(v.minor).\(v.patch)"
        let build = AppInfo.osBuild
        if v.major == 27, let beta = iOS27BetaNumber(for: build), build != "Unknown" {
            return "\(base) beta \(beta) (\(build))"
        }
        return build == "Unknown" ? base : "\(base) (\(build))"
    }

    /// Nhãn dải hỗ trợ (giữ tên cũ để chỗ gọi cũ không vỡ).
    static var supportLabel: String {
        return supportRangeLabel
    }

    // MARK: - Chế độ thử nghiệm (máy ngoài dải đã xác minh)

    /// Đường khai thác "thử nghiệm" theo họ iOS, dùng khi người dùng tự bật
    /// chế độ thử nghiệm cho máy nằm ngoài dải đã xác minh.
    static func experimentalPath(forMajor major: Int) -> ExploitPath {
        switch major {
        case 15, 16: return .userlandLegacy
        case 17, 18: return .kernelOpa334
        case 26, 27: return .userlandMCM
        default: return .none
        }
    }

    /// Đường khai thác **đang có hiệu lực** cho máy này (đã tính cả chế độ thử nghiệm).
    static var effectivePath: ExploitPath {
        let path = currentExploitPath
        if path.isAvailable { return path }
        guard ExperimentalMode.isEnabled else { return .none }
        return experimentalPath(forMajor: AppInfo.versionTuple.major)
    }

    /// Có đang chạy ở chế độ thử nghiệm (máy ngoài dải) không.
    static var isExperimentalActive: Bool {
        return !currentExploitPath.isAvailable && ExperimentalMode.isEnabled
    }
}

// MARK: - Công tắc chế độ thử nghiệm

/// Bật/tắt "thử nghiệm trên bản iOS chưa xác minh". Mặc định TẮT.
/// Bật lên thì app cho bấm patch trên máy ngoài dải, nhưng vẫn ghi rõ là
/// best-effort: thành công thì báo thành công, hỏng thì báo lỗi thật — không
/// bao giờ giả vờ thành công.
enum ExperimentalMode {
    private static let key = "zaka.3105.experimental"

    static var isEnabled: Bool {
        return UserDefaults.standard.bool(forKey: key)
    }

    static func set(_ enabled: Bool) {
        UserDefaults.standard.set(enabled, forKey: key)
    }
}
