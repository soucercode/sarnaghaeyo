import Foundation
import Security

/// Áp / gỡ patch đã nhúng sẵn trong app vào đúng container của Free Fire VN.
///
/// Nguyên tắc:
/// - Đường dích (relative path) lấy **nguyên bản từ chính file patch** (`PatchRule.relativePath`),
///   không hard-code trong app.
/// - Bundle ID được chuẩn hoá về game đang chọn (`com.garena.ffvn`) để patch cũ
///   hoặc patch ghi sai bundle ID vẫn rơi đúng vào game.
/// - Thư mục cha của đường dẫn trong patch sẽ được tạo nếu game chưa có,
///   nhờ vậy patch không bị lỗi "không tìm thấy đường dẫn".
enum LocalPatchEngine {

    struct LoadedPatch {
        let project: PatchProject
        let isPasswordProtected: Bool
    }

    // MARK: - Package

    static func packageData(for definition: LocalPatchDefinition) throws -> Data {
        guard let url = PatchAssetLoader.url(for: definition) else {
            throw PatchDefinitionError.resourceNotFound(definition.fileName)
        }
        return try Data(contentsOf: url)
    }

    static func summary(for definition: LocalPatchDefinition) throws -> PatchPackageSummary {
        try PatchPackageCodec.inspect(packageData(for: definition))
    }

    /// Đọc patch và remap bundle ID về game đang chọn.
    static func load(_ definition: LocalPatchDefinition, password: String? = nil) throws -> LoadedPatch {
        let data = try packageData(for: definition)
        let summary = try PatchPackageCodec.inspect(data)
        let decoded = try PatchPackageCodec.decode(
            data,
            password: summary.isPasswordProtected ? password : nil
        )

        var project = decoded.project
        let targetBundleID = definition.game.rawValue
        project.rules = project.rules.map { rule in
            var updated = rule
            updated.bundleID = targetBundleID
            return updated
        }
        return LoadedPatch(project: project, isPasswordProtected: summary.isPasswordProtected)
    }

    // MARK: - Container

    static func containerURL(for bundleID: String) throws -> URL {
        var error: NSString?
        guard let path = MCMActivateContainerPath(2, bundleID, false, &error) else {
            let detail = error.map { String($0) } ?? "unknown"
            throw PatchPackageError.targetAppUnavailable("\(bundleID) (MCM: \(detail))")
        }
        return URL(fileURLWithPath: path, isDirectory: true)
    }

    // MARK: - Apply / Restore

    static func isApplied(_ definition: LocalPatchDefinition) -> Bool {
        receipt(for: definition) != nil
    }

    @discardableResult
    static func apply(
        _ definition: LocalPatchDefinition,
        password: String? = nil
    ) throws -> PatchTransactionReceipt {
        // Mỗi thời điểm chỉ bật 1 patch cho 1 game: các patch cùng ghi vào một file
        // asset, bật chồng nhau sẽ làm hỏng bản gốc khi tắt.
        for other in LocalPatchDefinitions.definitions(for: definition.game)
        where other.id != definition.id && isApplied(other) {
            try? restore(other)
        }

        let loaded = try load(definition, password: password)
        let bundleID = definition.game.rawValue
        let container = try containerURL(for: bundleID)

        // Tạo sẵn các thư mục mà file patch yêu cầu (nếu game chưa tạo).
        try prepareDirectories(for: loaded.project, containerRoot: container)

        let receipt = try PatchTransaction.apply(
            project: loaded.project,
            backupRoot: try PatchProjectLibrary.backupRootURL(),
            containerResolver: { try containerURL(for: $0) }
        )
        store(receipt, for: definition)
        return receipt
    }

    static func restore(_ definition: LocalPatchDefinition) throws {
        guard let receipt = receipt(for: definition) else {
            throw PatchPackageError.restoreFailed
        }
        try PatchTransaction.restore(
            receipt: receipt,
            containerResolver: { try containerURL(for: $0) }
        )
        removeReceipt(for: definition)
    }

    // MARK: - Directories

    private static func prepareDirectories(for project: PatchProject, containerRoot: URL) throws {
        let fileManager = FileManager.default
        var created = Set<String>()

        for rule in project.rules {
            let relativePath = try PatchPathValidator.canonicalRelativePath(rule.relativePath)
            let components = relativePath.split(separator: "/").map(String.init)
            guard components.count > 1 else { continue }

            let parentPath = components.dropLast().joined(separator: "/")
            guard created.insert(parentPath).inserted else { continue }

            let parentURL = try PatchPathValidator.resolveContainedTargetURL(
                relativePath: parentPath,
                containerRoot: containerRoot
            )
            if !fileManager.fileExists(atPath: parentURL.path) {
                try fileManager.createDirectory(
                    at: parentURL,
                    withIntermediateDirectories: true
                )
            }
        }
    }

    // MARK: - Receipt persistence

    private static var cachedReceipts: [String: PatchTransactionReceipt]?

    private struct StoredReceipt: Codable {
        let definitionID: String
        let transactionID: UUID
        let projectID: UUID
        let journalPath: String
    }

    private static func storeURL() throws -> URL {
        let base = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        )[0]
        let directory = base.appendingPathComponent("LocalPatch", isDirectory: true)
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true
        )
        return directory.appendingPathComponent("receipts.plist")
    }

    private static func loadReceipts() -> [String: PatchTransactionReceipt] {
        if let cachedReceipts {
            return cachedReceipts
        }
        var result: [String: PatchTransactionReceipt] = [:]
        if let url = try? storeURL(),
           let data = try? Data(contentsOf: url),
           let stored = try? PropertyListDecoder().decode([StoredReceipt].self, from: data) {
            for item in stored {
                let journalURL = URL(fileURLWithPath: item.journalPath)
                guard FileManager.default.fileExists(atPath: journalURL.path) else { continue }
                result[item.definitionID] = PatchTransactionReceipt(
                    id: item.transactionID,
                    projectID: item.projectID,
                    journalURL: journalURL
                )
            }
        }
        cachedReceipts = result
        return result
    }

    private static func persistReceipts(_ receipts: [String: PatchTransactionReceipt]) {
        let stored: [StoredReceipt] = receipts.map { item in
            StoredReceipt(
                definitionID: item.key,
                transactionID: item.value.id,
                projectID: item.value.projectID,
                journalPath: item.value.journalURL.path
            )
        }
        guard let url = try? storeURL(),
              let data = try? PropertyListEncoder().encode(stored) else { return }
        try? data.write(to: url, options: .atomic)
    }

    private static func receipt(for definition: LocalPatchDefinition) -> PatchTransactionReceipt? {
        loadReceipts()[definition.id]
    }

    private static func store(
        _ receipt: PatchTransactionReceipt,
        for definition: LocalPatchDefinition
    ) {
        var receipts = loadReceipts()
        receipts[definition.id] = receipt
        cachedReceipts = receipts
        persistReceipts(receipts)
    }

    private static func removeReceipt(for definition: LocalPatchDefinition) {
        var receipts = loadReceipts()
        receipts.removeValue(forKey: definition.id)
        cachedReceipts = receipts
        persistReceipts(receipts)
    }
}

// MARK: - Password storage

/// Lưu mật khẩu của các patch được bảo vệ trong Keychain (không ghi plaintext ra file).
enum PatchPasswordStore {
    private static let service = "com.apple.mobile.MobileHouseArrest.patch-passwords"

    static func save(_ password: String, for definitionID: String) {
        guard !password.isEmpty else { return }
        let data = Data(password.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: definitionID
        ]
        let update: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if status == errSecSuccess { return }
        guard status == errSecItemNotFound else { return }
        var item = query
        update.forEach { item[$0.key] = $0.value }
        _ = SecItemAdd(item as CFDictionary, nil)
    }

    static func load(for definitionID: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: definitionID,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data,
              let password = String(data: data, encoding: .utf8),
              !password.isEmpty
        else { return nil }
        return password
    }

    static func delete(for definitionID: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: definitionID
        ]
        _ = SecItemDelete(query as CFDictionary)
    }
}
