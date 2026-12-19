import CryptoKit
import Foundation

/// Áp patch của "Patch Project" vào đúng data container của game trên máy.
///
/// Bản 1.6 bỏ hoàn toàn đường ghi demo (Application Support/.../DemoGameData).
/// Mọi lệnh ghi đều đi vào container thật (`com.garena.ffvn`), có:
/// - mở container bằng MCM, fallback quét container + khớp metadata,
/// - xin sandbox extension cho thư mục/file đích trước khi ghi,
/// - sao lưu bản gốc vào sandbox app rồi mới ghi,
/// - đọc lại từ đĩa và so SHA-256; khớp mới coi là thành công.
enum DevicePatchService {

    private static var root: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("LocalPatch", isDirectory: true)
    }

    private static func containerURL(for bundleID: String) throws -> URL {
        try GameContainerLocator.containerURL(for: bundleID)
    }

    /// Áp toàn bộ rule của project vào container game thật.
    static func apply(project: PatchProject) throws -> PatchTransactionReceipt {
        let result = try PatchTransaction.apply(
            project: project,
            backupRoot: try PatchProjectLibrary.backupRootURL(),
            containerResolver: { try containerURL(for: $0) }
        )
        return result.receipt
    }

    static func restore(receipt: PatchTransactionReceipt) throws {
        _ = try PatchTransaction.restore(
            receipt: receipt,
            containerResolver: { try containerURL(for: $0) }
        )
    }

    static func latestReceipt(projectID: UUID) -> PatchTransactionReceipt? {
        guard let backupRoot = try? PatchProjectLibrary.backupRootURL() else { return nil }
        return PatchTransaction.latestReceipt(projectID: projectID, backupRoot: backupRoot)
    }

    /// Bật / tắt một rule: ghi thẳng nội dung replacement hoặc bản gốc vào file trong game.
    static func setRuleState(_ isOn: Bool, rule: PatchRule) throws {
        let container = try containerURL(for: rule.bundleID)
        let resolution = try PatchTargetResolver.resolve(
            relativePath: rule.relativePath,
            containerRoot: container
        )

        let data: Data
        if isOn {
            data = rule.replacementData
        } else {
            guard let original = rule.originalData else {
                throw PatchPackageError.invalidProject
            }
            data = original
        }

        for target in resolution.targets {
            _ = try VerifiedFileWriter.write(data, to: target)
        }
    }

    /// Đọc thẳng file trong game để biết đang là bản patch, bản gốc hay không rõ.
    static func currentRuleState(for rule: PatchRule) -> Bool? {
        guard let container = try? containerURL(for: rule.bundleID),
              let resolution = try? PatchTargetResolver.resolve(
                  relativePath: rule.relativePath,
                  containerRoot: container
              )
        else {
            return nil
        }

        let replacementDigest = VerifiedFileWriter.sha256Hex(rule.replacementData)
        let originalDigest = rule.originalData.map { VerifiedFileWriter.sha256Hex($0) }

        for target in resolution.targets {
            guard let digest = VerifiedFileWriter.fileDigest(at: target) else { continue }
            if digest == replacementDigest { return true }
            if let originalDigest, digest == originalDigest { return false }
        }
        return nil
    }


}
