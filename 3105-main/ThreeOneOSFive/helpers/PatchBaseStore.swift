import CryptoKit
import Foundation

/// Bản gốc dùng chung cho MỌI patch của cùng một file trong game.
///
/// Vì sao phải có: bộ patch của app đều ghi vào **cùng một file** `assetindex.*`
/// của Free Fire. Nếu mỗi patch tự sao lưu "bản gốc" riêng (như bản 1.6) thì:
///
/// 1. Bật patch A → A lưu bản gốc thật, rồi ghi đè nội dung A.
/// 2. Bật patch B → B không thấy bản gốc của mình → nó lưu **nội dung A** làm
///    "bản gốc" → bản gốc thật bị mất.
/// 3. Gỡ patch B → ghi lại nội dung A (tưởng là gốc) → game lệch SHA so với gói
///    gốc ⇒ hỏng, và app báo "Không thể khôi phục file gốc an toàn".
///
/// Bản 1.7 gom về **một kho bản gốc duy nhất, khoá theo đường dẫn file đích**:
/// - Bản gốc chỉ được ghi **một lần** và không bao giờ bị ghi đè bằng nội dung
///   của một patch khác.
/// - Nếu lúc bắt đầu đã là nội dung patch (không còn bản gốc) thì đánh dấu
///   `originalIsUnknown` và **không chặn việc bật patch**, chỉ báo đúng sự thật.
enum PatchBaseStore {

    struct Record: Codable {
        var bundleID: String
        var relativePath: String
        var targetPath: String
        var backupFilename: String?
        var originalExisted: Bool
        var originalDigest: String?
        var replacementDigest: String
        /// true = lúc bắt đầu đã là nội dung patch, không có bản gốc thật để khôi phục.
        var originalIsUnknown: Bool
        var updatedAt: Date

        var hasOriginal: Bool {
            backupFilename != nil && !originalIsUnknown
        }
    }

    private static let lock = NSLock()

    // MARK: - Thư mục

    static func directory() throws -> URL {
        let base = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        )[0]
        let directory = base
            .appendingPathComponent("LocalPatch", isDirectory: true)
            .appendingPathComponent("Base", isDirectory: true)
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true
        )
        return directory
    }

    static func key(bundleID: String, relativePath: String, targetPath: String) -> String {
        let seed = "\(bundleID)|\(relativePath)|\(targetPath)"
        return String(VerifiedFileWriter.sha256Hex(Data(seed.utf8)).prefix(40))
    }

    private static func recordURL(_ key: String) throws -> URL {
        try directory().appendingPathComponent("\(key).json")
    }

    private static func payloadURL(_ key: String) throws -> URL {
        try directory().appendingPathComponent("\(key).orig")
    }

    // MARK: - Đọc / ghi

    static func record(
        for target: URL,
        bundleID: String,
        relativePath: String
    ) -> Record? {
        let key = key(bundleID: bundleID, relativePath: relativePath, targetPath: target.path)
        lock.lock()
        defer { lock.unlock() }
        guard let url = try? recordURL(key),
              let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(Record.self, from: data)
    }

    static func save(_ record: Record) throws {
        let key = key(
            bundleID: record.bundleID,
            relativePath: record.relativePath,
            targetPath: record.targetPath
        )
        lock.lock()
        defer { lock.unlock() }
        var updated = record
        updated.updatedAt = Date()
        let data = try JSONEncoder().encode(updated)
        try data.write(to: try recordURL(key), options: .atomic)
    }

    /// Lưu bản gốc **chỉ khi chưa có**. Trả về record sau khi xử lý.
    ///
    /// - Tham số `knownReplacementDigests`: SHA của toàn bộ nội dung patch đang có
    ///   trong app. Nếu nội dung hiện tại trùng một trong số đó nghĩa là file đang
    ///   bị patch bởi bản khác ⇒ không được coi là bản gốc.
    @discardableResult
    static func captureIfNeeded(
        target: URL,
        bundleID: String,
        relativePath: String,
        current: Data?,
        replacementDigest: String,
        knownReplacementDigests: Set<String>
    ) throws -> Record {
        if var existing = record(for: target, bundleID: bundleID, relativePath: relativePath) {
            // Đã có bản gốc → không bao giờ ghi đè.
            if existing.replacementDigest != replacementDigest {
                existing.replacementDigest = replacementDigest
                try save(existing)
            }
            return existing
        }

        let key = key(bundleID: bundleID, relativePath: relativePath, targetPath: target.path)
        var record = Record(
            bundleID: bundleID,
            relativePath: relativePath,
            targetPath: target.path,
            backupFilename: nil,
            originalExisted: current != nil,
            originalDigest: nil,
            replacementDigest: replacementDigest,
            originalIsUnknown: false,
            updatedAt: Date()
        )

        guard let current else {
            // File chưa có trong game: gỡ patch = xoá file.
            try save(record)
            return record
        }

        let currentDigest = VerifiedFileWriter.sha256Hex(current)
        record.originalDigest = currentDigest

        if currentDigest == replacementDigest || knownReplacementDigests.contains(currentDigest) {
            // Nội dung hiện tại đã là bản patch ⇒ không có bản gốc thật.
            record.originalIsUnknown = true
            try save(record)
            return record
        }

        let payload = try payloadURL(key)
        try current.write(to: payload, options: .atomic)
        record.backupFilename = payload.lastPathComponent
        try save(record)
        return record
    }

    static func originalData(for record: Record) -> Data? {
        guard let filename = record.backupFilename, !record.originalIsUnknown else { return nil }
        guard let url = try? directory().appendingPathComponent(filename) else { return nil }
        return VerifiedFileWriter.readData(at: url)
    }
}
