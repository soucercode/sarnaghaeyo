import CryptoKit
import Foundation

/// Đọc **chính file trong container game** để biết patch có thật sự nằm trong game hay không.
///
/// Vì sao phải có: bản cũ lấy trạng thái từ "receipt" của app. App ghi xong là báo
/// "ĐÃ BẬT", nhưng game có thể đã ghi đè lại file gốc (hoặc người dùng cài lại game),
/// nên giao diện hiện "đã bật" trong khi trong game không có patch — đúng cái "giao diện ảo".
///
/// Ở đây chỉ có 3 kết luận, tất cả đều đọc từ đĩa:
/// - `verified`: file trong game đúng **SHA-256** của nội dung patch → patch thật sự đang nằm trong game.
/// - `overwritten`: app từng ghi patch nhưng file trong game **không còn** khớp → game đã ghi đè.
/// - `notApplied`: file trong game là nội dung gốc (chưa patch).
/// - `unavailable`: không đọc được file (game chưa cài / chưa cấp quyền container / file đích không có).
enum GamePatchVerifier {

    enum State: Equatable {
        case verified(byteCount: Int, digest: String)
        case overwritten(byteCount: Int, digest: String)
        case notApplied(byteCount: Int)
        case unavailable(reason: String)

        /// Patch có đang thật sự nằm trong game hay không (đã xác minh bằng SHA-256).
        var isOn: Bool {
            if case .verified = self { return true }
            return false
        }

        var label: String {
            switch self {
            case .verified:
                return "ĐÃ XÁC MINH"
            case .overwritten:
                return "GAME ĐÃ GHI ĐÈ"
            case .notApplied:
                return "CHƯA BẬT"
            case .unavailable:
                return "KHÔNG ĐỌC ĐƯỢC"
            }
        }

        /// Dòng giải thích ngắn, hiện dưới patch để người dùng biết chính xác chuyện gì.
        var detail: String? {
            switch self {
            case .verified(let byteCount, let digest):
                return "File trong game khớp SHA-256 (\(byteCount) byte) • \(digest.prefix(12))…"
            case .overwritten(let byteCount, let digest):
                return "Game đã ghi đè (\(byteCount) byte, SHA-256 \(digest.prefix(12))…) — bật lại để ghi lại patch."
            case .notApplied:
                return nil
            case .unavailable(let reason):
                return reason
            }
        }
    }

    // MARK: - Kiểm tra

    /// Xác minh patch có thật sự nằm trong container game hay không.
    static func state(for definition: LocalPatchDefinition) -> State {
        do {
            let data = try LocalPatchEngine.packageData(for: definition)
            let password = PatchPasswordStore.load(for: definition.id)
            let package = try PatchPackageCodec
                .decode(data, password: password)
                .project
            guard let rule = package.rules.first else {
                return .unavailable(reason: "File patch không có nội dung ghi.")
            }

            let container = try GameContainerLocator.containerURL(for: definition.game.rawValue)
            let resolution = try PatchTargetResolver.resolve(
                relativePath: rule.relativePath,
                containerRoot: container
            )
            guard let target = resolution.targets.first else {
                return .unavailable(reason: "Không tìm thấy file đích trong container game.")
            }
            guard let current = VerifiedFileWriter.readData(at: target) else {
                return .unavailable(
                    reason: "Không đọc được \(target.lastPathComponent) trong container game."
                )
            }

            let currentDigest = VerifiedFileWriter.sha256Hex(current)
            let patchDigest = VerifiedFileWriter.sha256Hex(rule.replacementData)

            if currentDigest == patchDigest {
                return .verified(byteCount: current.count, digest: currentDigest)
            }
            if LocalPatchEngine.isApplied(definition) {
                return .overwritten(byteCount: current.count, digest: currentDigest)
            }
            return .notApplied(byteCount: current.count)
        } catch {
            return .unavailable(reason: readableReason(for: error))
        }
    }

    /// File đích thật trong container game (đã resolve theo đường dẫn trong file patch).
    ///
    /// Dùng để biết 2 patch có ghi vào **cùng một file** hay không — cùng file thì
    /// mỗi lúc chỉ được bật 1 patch, bật cái khác phải tự khôi phục cái đang bật.
    static func resolvedTargetURL(for definition: LocalPatchDefinition) -> URL? {
        guard let data = try? LocalPatchEngine.packageData(for: definition),
              let package = try? PatchPackageCodec
                .decode(data, password: PatchPasswordStore.load(for: definition.id))
                .project,
              let rule = package.rules.first,
              let container = try? GameContainerLocator.containerURL(
                for: definition.game.rawValue
              ),
              let resolution = try? PatchTargetResolver.resolve(
                relativePath: rule.relativePath,
                containerRoot: container
              )
        else { return nil }
        return resolution.targets.first
    }

    private static func readableReason(for error: Error) -> String {
        if let patchError = error as? PatchPackageError {
            switch patchError {
            case .invalidPasswordOrCorruptedPackage:
                return "File patch cần mật khẩu hoặc bị hỏng."
            case .unsupportedVersion:
                return "File patch dùng định dạng mới hơn app."
            case .targetAppUnavailable:
                return "Không mở được container game — kiểm tra Free Fire VN đã cài."
            default:
                return "Không xác minh được file trong game."
            }
        }
        return "Không xác minh được file trong game: \(error.localizedDescription)"
    }
}
