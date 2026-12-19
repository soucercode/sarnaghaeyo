import CryptoKit
import Foundation
import UIKit

struct RemotePatchMeta: Codable, Equatable, Identifiable {
    var id: String { key }
    let key: String
    let name: String
    let summary: String?
    let fileName: String
    let group: String
    let tab: String?
    let size: Int64
    let sha256: String
    let updatedAt: String
    let available: Bool
    let hasImage: Bool?
    let imageURL: String?
    let imageSHA256: String?

    enum CodingKeys: String, CodingKey {
        case key, name, summary, group, tab, size, sha256, available
        case fileName = "file_name"
        case updatedAt = "updated_at"
        case hasImage = "has_image"
        case imageURL = "image_url"
        case imageSHA256 = "image_sha256"
    }
}

private struct RemotePatchManifestResponse: Decodable {
    let ok: Bool
    let patches: [RemotePatchMeta]?
    let error: String?
    let message: String?
    let shutdown: Bool?
    let status: String?
    let uidBanned: Bool?
    let uidBanMessage: String?

    enum CodingKeys: String, CodingKey {
        case ok, patches, error, message, shutdown, status
        case uidBanned = "uid_banned"
        case uidBanMessage = "uid_ban_message"
    }
}

private struct RemotePatchErrorResponse: Decodable {
    let ok: Bool?
    let error: String?
    let message: String?
    let shutdown: Bool?
    let status: String?
    let uidBanned: Bool?
    let uidBanMessage: String?

    enum CodingKeys: String, CodingKey {
        case ok, error, message, shutdown, status
        case uidBanned = "uid_banned"
        case uidBanMessage = "uid_ban_message"
    }
}

enum RemotePatchError: LocalizedError, Equatable {
    case missingKey
    case shutdown(String)
    case unauthorized(String)
    case notAvailableOnServer(String)
    case invalidFileFormat
    case checksumMismatch
    case serverError(String)
    case networkError

    var errorDescription: String? {
        switch self {
        case .missingKey:
            return "Vui lòng kích hoạt key bản quyền trước khi tải chức năng."
        case .shutdown(let message):
            return message.isEmpty ? "Hệ thống đang tạm dừng." : message
        case .unauthorized(let message):
            return message.isEmpty ? "Key bản quyền không hợp lệ hoặc đã hết hạn." : message
        case .notAvailableOnServer(let name):
            return "Chưa có file của \(name) trên máy chủ."
        case .invalidFileFormat:
            return "Dữ liệu tải về không đúng định dạng gói patch."
        case .checksumMismatch:
            return "Dữ liệu tải về bị lỗi kiểm tra SHA-256. Vui lòng thử lại."
        case .serverError(let message):
            return message.isEmpty ? "Máy chủ không phản hồi hợp lệ." : message
        case .networkError:
            return "Không kết nối được máy chủ để tải dữ liệu."
        }
    }
}

/// Quản lý tải, xác minh SHA-256, lưu manifest & ảnh preview từ server `/patches`.
enum RemotePatchStore {

    private static let magic = Data("3105PATCH".utf8)
    private static let maxDownloadBytes = 64 * 1_024 * 1_024
    private static let lock = NSLock()
    private static var cachedManifestMap: [String: RemotePatchMeta] = [:]
    private static var cachedManifestOrder: [RemotePatchMeta] = []

    private struct LocalMetaRecord: Codable {
        var sha256ByKey: [String: String]
        var updatedAtByKey: [String: String]
    }

    static func cacheDirectory() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base
            .appendingPathComponent("Patches", isDirectory: true)
            .appendingPathComponent("ServerCache", isDirectory: true)
    }

    static func imageCacheDirectory() -> URL {
        cacheDirectory().appendingPathComponent("Images", isDirectory: true)
    }

    static func cachedFileURL(forKey patchKey: String) -> URL {
        let safe = patchKey.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return cacheDirectory().appendingPathComponent("\(safe).3105")
    }

    static func cachedFileURL(for feature: LocalPatchFeature) -> URL {
        cachedFileURL(forKey: feature.importKey)
    }

    private static func localMetaURL() -> URL { cacheDirectory().appendingPathComponent("meta.json") }
    private static func savedManifestURL() -> URL { cacheDirectory().appendingPathComponent("manifest.json") }

    static func url(forKey patchKey: String) -> URL? {
        let fileURL = cachedFileURL(forKey: patchKey)
        guard FileManager.default.fileExists(atPath: fileURL.path) else { return nil }
        guard isValidPatchFile(at: fileURL) else { return nil }
        return fileURL
    }

    static func url(for feature: LocalPatchFeature) -> URL? { url(forKey: feature.importKey) }
    static func hasCached(key patchKey: String) -> Bool { url(forKey: patchKey) != nil }
    static func hasCached(_ feature: LocalPatchFeature) -> Bool { url(forKey: feature.importKey) != nil }

    static func cachedSHA256(forKey patchKey: String) -> String? {
        lock.lock()
        let record = readLocalMetaLocked()
        lock.unlock()
        if let saved = record.sha256ByKey[patchKey], !saved.isEmpty { return saved }
        guard let fileURL = url(forKey: patchKey),
              let data = try? Data(contentsOf: fileURL, options: .mappedIfSafe) else { return nil }
        let digest = sha256Hex(data)
        saveLocalDigest(digest, updatedAt: "", for: patchKey)
        return digest
    }

    static func isUpToDate(key patchKey: String, expectedSHA256: String?) -> Bool {
        guard hasCached(key: patchKey) else { return false }
        guard let expected = expectedSHA256?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !expected.isEmpty else { return true }
        guard let current = cachedSHA256(forKey: patchKey)?.lowercased() else { return false }
        return current == expected
    }

    static func isUpToDate(_ feature: LocalPatchFeature, expectedSHA256: String?) -> Bool {
        isUpToDate(key: feature.importKey, expectedSHA256: expectedSHA256)
    }

    static func latestManifestSnapshot() -> [String: RemotePatchMeta] {
        lock.lock()
        defer { lock.unlock() }
        if cachedManifestMap.isEmpty { loadSavedManifestLocked() }
        return cachedManifestMap
    }

    static func latestManifestList() -> [RemotePatchMeta] {
        lock.lock()
        defer { lock.unlock() }
        if cachedManifestOrder.isEmpty { loadSavedManifestLocked() }
        return cachedManifestOrder
    }

    static func removeCached(key patchKey: String) {
        try? FileManager.default.removeItem(at: cachedFileURL(forKey: patchKey))
        lock.lock()
        var record = readLocalMetaLocked()
        record.sha256ByKey.removeValue(forKey: patchKey)
        record.updatedAtByKey.removeValue(forKey: patchKey)
        writeLocalMetaLocked(record)
        lock.unlock()
        PatchAssetLoader.invalidateCache()
        LocalPatchEngine.invalidateInfoCache()
    }

    static func clearAllCached() {
        try? FileManager.default.removeItem(at: cacheDirectory())
        lock.lock()
        cachedManifestMap = [:]
        cachedManifestOrder = []
        lock.unlock()
        PatchAssetLoader.invalidateCache()
        LocalPatchEngine.invalidateInfoCache()
    }

    // MARK: - Preview Image Cache

    static func cachedImage(forKey patchKey: String, sha256: String?) -> UIImage? {
        let fileURL = cachedImageFileURL(forKey: patchKey, sha256: sha256)
        guard let data = try? Data(contentsOf: fileURL) else { return nil }
        return UIImage(data: data)
    }

    static func fetchImage(
        forKey patchKey: String,
        sha256: String?,
        key: String?,
        deviceID: String,
        token: String?
    ) async -> UIImage? {
        if let existing = cachedImage(forKey: patchKey, sha256: sha256) { return existing }

        var url = ServerEndpoint.patchImageURL(key: patchKey)
        if let sha256, !sha256.isEmpty {
            var comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
            comps?.queryItems = [URLQueryItem(name: "v", value: String(sha256.prefix(12)))]
            if let withQuery = comps?.url { url = withQuery }
        }

        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = 20
        if let key, !key.isEmpty {
            applyAuthHeaders(&request, key: key, deviceID: deviceID, token: token)
        }

        guard let (data, response) = try? await URLSession.shared.data(for: request),
              let http = response as? HTTPURLResponse,
              (200...299).contains(http.statusCode),
              let image = UIImage(data: data) else { return nil }

        let dir = imageCacheDirectory()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        excludeFromBackup(dir)
        let dst = cachedImageFileURL(forKey: patchKey, sha256: sha256)
        try? data.write(to: dst, options: .atomic)
        excludeFromBackup(dst)
        return image
    }

    private static func cachedImageFileURL(forKey patchKey: String, sha256: String?) -> URL {
        let safeKey = patchKey.lowercased().replacingOccurrences(of: "[^a-z0-9-]", with: "_", options: .regularExpression)
        let suffix = (sha256 ?? "latest").prefix(12)
        return imageCacheDirectory().appendingPathComponent("\(safeKey)_\(suffix).img")
    }

    // MARK: - Network API

    static func fetchManifest(
        key: String,
        deviceID: String,
        token: String?
    ) async throws -> [String: RemotePatchMeta] {
        let cleanedKey = key.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanedKey.isEmpty else { throw RemotePatchError.missingKey }

        var request = URLRequest(url: ServerEndpoint.patchManifestURL)
        request.httpMethod = "GET"
        request.timeoutInterval = 15
        request.cachePolicy = .reloadIgnoringLocalCacheData
        applyAuthHeaders(&request, key: cleanedKey, deviceID: deviceID, token: token)

        let data: Data
        let response: URLResponse
        do { (data, response) = try await URLSession.shared.data(for: request) }
        catch { throw RemotePatchError.networkError }

        guard let http = response as? HTTPURLResponse else {
            throw RemotePatchError.serverError("Phản hồi không hợp lệ từ máy chủ.")
        }
        try validateHTTPStatus(http.statusCode, data: data, featureName: "manifest")

        let decoded: RemotePatchManifestResponse
        do { decoded = try JSONDecoder().decode(RemotePatchManifestResponse.self, from: data) }
        catch { throw RemotePatchError.serverError("Không đọc được danh sách patch từ máy chủ.") }

        if decoded.shutdown == true {
            throw RemotePatchError.shutdown(decoded.error ?? decoded.message ?? "")
        }
        guard decoded.ok else {
            throw RemotePatchError.unauthorized(decoded.error ?? decoded.message ?? "")
        }

        let ordered = decoded.patches ?? []
        var map: [String: RemotePatchMeta] = [:]
        for item in ordered { map[item.key] = item }

        lock.lock()
        cachedManifestMap = map
        cachedManifestOrder = ordered
        saveManifestLocked(ordered)
        lock.unlock()
        return map
    }

    @discardableResult
    static func download(
        patchKey: String,
        displayName: String,
        expectedSHA256: String? = nil,
        updatedAt: String = "",
        key: String,
        deviceID: String,
        token: String?
    ) async throws -> URL {
        let cleanedKey = key.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanedKey.isEmpty else { throw RemotePatchError.missingKey }

        var request = URLRequest(url: ServerEndpoint.patchDownloadURL(key: patchKey))
        request.httpMethod = "GET"
        request.timeoutInterval = 45
        request.cachePolicy = .reloadIgnoringLocalCacheData
        applyAuthHeaders(&request, key: cleanedKey, deviceID: deviceID, token: token)

        let data: Data
        let response: URLResponse
        do { (data, response) = try await URLSession.shared.data(for: request) }
        catch { throw RemotePatchError.networkError }

        guard let http = response as? HTTPURLResponse else {
            throw RemotePatchError.serverError("Phản hồi không hợp lệ từ máy chủ.")
        }
        try validateHTTPStatus(http.statusCode, data: data, featureName: displayName)

        guard !data.isEmpty, data.count <= maxDownloadBytes else {
            throw RemotePatchError.invalidFileFormat
        }

        let actualSHA = sha256Hex(data).lowercased()

        if let headerSHA = http.value(forHTTPHeaderField: "X-Patch-SHA256")?
            .trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           !headerSHA.isEmpty, actualSHA != headerSHA {
            throw RemotePatchError.checksumMismatch
        }
        if let expected = expectedSHA256?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           !expected.isEmpty, actualSHA != expected {
            throw RemotePatchError.checksumMismatch
        }

        let decoded = PatchResourceObfuscator.decode(data)
        guard decoded.starts(with: magic) else { throw RemotePatchError.invalidFileFormat }

        let dir = cacheDirectory()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        excludeFromBackup(dir)

        let destination = cachedFileURL(forKey: patchKey)
        try data.write(to: destination, options: .atomic)
        excludeFromBackup(destination)

        guard let readBack = try? Data(contentsOf: destination, options: .mappedIfSafe),
              sha256Hex(readBack).lowercased() == actualSHA else {
            try? FileManager.default.removeItem(at: destination)
            throw RemotePatchError.checksumMismatch
        }

        saveLocalDigest(actualSHA, updatedAt: updatedAt, for: patchKey)
        PatchAssetLoader.invalidateCache()
        LocalPatchEngine.invalidateInfoCache()
        return destination
    }

    @discardableResult
    static func ensureAvailable(
        _ definition: LocalPatchDefinition,
        key: String,
        deviceID: String,
        token: String?,
        forceRefresh: Bool = false
    ) async throws -> URL {
        if !forceRefresh, !definition.isDynamicRemote,
           let imported = PatchImportStore.url(for: definition.feature) {
            return imported
        }

        let pKey = definition.patchKey
        var meta = latestManifestSnapshot()[pKey]
        if forceRefresh || meta == nil {
            if let fresh = try? await fetchManifest(key: key, deviceID: deviceID, token: token) {
                meta = fresh[pKey]
            }
        }

        if !forceRefresh,
           let cached = url(forKey: pKey),
           isUpToDate(key: pKey, expectedSHA256: meta?.sha256) {
            return cached
        }

        if let meta, !meta.available {
            if let cached = url(forKey: pKey) { return cached }
            throw RemotePatchError.notAvailableOnServer(definition.displayName)
        }

        do {
            return try await download(
                patchKey: pKey,
                displayName: definition.displayName,
                expectedSHA256: meta?.sha256,
                updatedAt: meta?.updatedAt ?? "",
                key: key,
                deviceID: deviceID,
                token: token
            )
        } catch let error as RemotePatchError {
            if case .networkError = error, !forceRefresh, let cached = url(forKey: pKey) { return cached }
            throw error
        }
    }

    @discardableResult
    static func downloadAll(
        for definitions: [LocalPatchDefinition],
        key: String,
        deviceID: String,
        token: String?,
        onProgress: (@MainActor (Int, Int) -> Void)? = nil
    ) async throws -> Int {
        let manifest = try await fetchManifest(key: key, deviceID: deviceID, token: token)
        let targets = definitions.filter { definition in
            guard let meta = manifest[definition.patchKey], meta.available else { return false }
            return !isUpToDate(key: definition.patchKey, expectedSHA256: meta.sha256)
        }
        guard !targets.isEmpty else { return 0 }

        var downloaded = 0
        let total = targets.count
        for (index, definition) in targets.enumerated() {
            if let onProgress { await onProgress(index + 1, total) }
            let meta = manifest[definition.patchKey]
            _ = try await download(
                patchKey: definition.patchKey,
                displayName: definition.displayName,
                expectedSHA256: meta?.sha256,
                updatedAt: meta?.updatedAt ?? "",
                key: key,
                deviceID: deviceID,
                token: token
            )
            downloaded += 1
        }
        return downloaded
    }

    private static func applyAuthHeaders(_ request: inout URLRequest, key: String, deviceID: String, token: String?) {
        request.setValue(key, forHTTPHeaderField: "X-License-Key")
        request.setValue(deviceID, forHTTPHeaderField: "X-Device-UDID")
        if let token, !token.isEmpty { request.setValue(token, forHTTPHeaderField: "X-License-Token") }
    }

    private static func validateHTTPStatus(_ statusCode: Int, data: Data, featureName: String) throws {
        guard !(200...299).contains(statusCode) else { return }
        let parsed = try? JSONDecoder().decode(RemotePatchErrorResponse.self, from: data)
        let message = parsed?.error ?? parsed?.message ?? ""
        if statusCode == 423 || parsed?.shutdown == true { throw RemotePatchError.shutdown(message) }
        if statusCode == 401 || statusCode == 403 { throw RemotePatchError.unauthorized(message) }
        if statusCode == 404 { throw RemotePatchError.notAvailableOnServer(featureName) }
        throw RemotePatchError.serverError(message)
    }

    private static func isValidPatchFile(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        let prefix: Data
        if #available(iOS 13.4, *) { prefix = (try? handle.read(upToCount: 16)) ?? Data() }
        else { prefix = handle.readData(ofLength: 16) }
        guard prefix.count >= magic.count else { return false }
        return PatchResourceObfuscator.decode(prefix).starts(with: magic)
    }

    private static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private static func excludeFromBackup(_ url: URL) {
        var mutableURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
    }

    private static func readLocalMetaLocked() -> LocalMetaRecord {
        guard let data = try? Data(contentsOf: localMetaURL()),
              let record = try? JSONDecoder().decode(LocalMetaRecord.self, from: data) else {
            return LocalMetaRecord(sha256ByKey: [:], updatedAtByKey: [:])
        }
        return record
    }

    private static func writeLocalMetaLocked(_ record: LocalMetaRecord) {
        let dir = cacheDirectory()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        if let data = try? JSONEncoder().encode(record) {
            try? data.write(to: localMetaURL(), options: .atomic)
        }
    }

    private static func saveLocalDigest(_ sha256: String, updatedAt: String, for key: String) {
        lock.lock()
        var record = readLocalMetaLocked()
        record.sha256ByKey[key] = sha256
        if !updatedAt.isEmpty { record.updatedAtByKey[key] = updatedAt }
        writeLocalMetaLocked(record)
        lock.unlock()
    }

    private static func saveManifestLocked(_ items: [RemotePatchMeta]) {
        let dir = cacheDirectory()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        if let data = try? JSONEncoder().encode(items) {
            try? data.write(to: savedManifestURL(), options: .atomic)
        }
    }

    private static func loadSavedManifestLocked() {
        guard let data = try? Data(contentsOf: savedManifestURL()),
              let items = try? JSONDecoder().decode([RemotePatchMeta].self, from: data) else { return }
        cachedManifestOrder = items
        var map: [String: RemotePatchMeta] = [:]
        for item in items { map[item.key] = item }
        cachedManifestMap = map
    }
}
