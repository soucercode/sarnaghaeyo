import CryptoKit
import Foundation

struct RemotePatchMeta: Codable, Equatable {
    let key: String
    let name: String
    let fileName: String
    let group: String
    let tab: String?
    let sortOrder: Int?
    let size: Int64
    let sha256: String
    let updatedAt: String
    let available: Bool
    /// "3105pkg" (gói chuẩn của app) | "raw" (file gốc chưa đóng gói) | nil (server cũ)
    let format: String?
    let hasPreview: Bool?
    let previewURL: String?
    let previewSHA256: String?

    enum CodingKeys: String, CodingKey {
        case key, name, group, tab, size, sha256, available, format
        case fileName = "file_name"
        case sortOrder = "sort_order"
        case updatedAt = "updated_at"
        case hasPreview = "has_preview"
        case previewURL = "preview_url"
        case previewSHA256 = "preview_sha256"
    }
}

private struct RemotePatchManifestResponse: Decodable {
    let ok: Bool
    let patches: [RemotePatchMeta]?
    let error: String?
    let message: String?
    let shutdown: Bool?
    let status: String?
}

private struct RemotePatchErrorResponse: Decodable {
    let ok: Bool?
    let error: String?
    let message: String?
    let shutdown: Bool?
    let status: String?
}

enum RemotePatchError: LocalizedError, Equatable {
    case missingKey
    case shutdown(String)
    case unauthorized(String)
    case notAvailableOnServer(String)
    case invalidFileFormat
    /// v2.7: server báo file đang là RAW (chưa đóng gói 3105PATCH) -> app không dùng được.
    case serverRawPackage(String)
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
            return "Dữ liệu tải về không đúng định dạng gói patch. Gói trên máy chủ chưa được đóng gói chuẩn — hãy đóng gói lại trong app rồi upload lại."
        case .serverRawPackage(let name):
            return "Gói \(name) trên máy chủ đang là file gốc (RAW), chưa đóng gói chuẩn nên app không dùng được. Admin hãy đóng gói lại thành .3105 chuẩn rồi upload lại lên máy chủ."
        case .checksumMismatch:
            return "Dữ liệu tải về bị lỗi kiểm tra SHA-256. Vui lòng thử lại."
        case .serverError(let message):
            return message.isEmpty ? "Máy chủ không phản hồi hợp lệ." : message
        case .networkError:
            return "Không kết nối được máy chủ để tải dữ liệu."
        }
    }
}

/// Tải, xác minh SHA-256 và lưu cục bộ các gói `.3105` từ `server-vps`.
enum RemotePatchStore {

    private static let magic = Data("3105PATCH".utf8)
    private static let maxDownloadBytes = 64 * 1_024 * 1_024
    private static let lock = NSLock()
    private static var cachedManifest: [String: RemotePatchMeta] = [:]

    private struct LocalMetaRecord: Codable {
        var sha256ByKey: [String: String]
        var updatedAtByKey: [String: String]
    }

    static func cacheDirectory() -> URL {
        let base = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        )[0]
        return base
            .appendingPathComponent("Patches", isDirectory: true)
            .appendingPathComponent("ServerCache", isDirectory: true)
    }

    static func cachedFileURL(forKey key: String) -> URL {
        cacheDirectory().appendingPathComponent("\(key).3105")
    }

    static func cachedFileURL(for feature: LocalPatchFeature) -> URL {
        cachedFileURL(forKey: feature.importKey)
    }

    private static func localMetaURL() -> URL {
        cacheDirectory().appendingPathComponent("meta.json")
    }

    static func url(forKey key: String) -> URL? {
        let fileURL = cachedFileURL(forKey: key)
        guard FileManager.default.fileExists(atPath: fileURL.path) else { return nil }
        guard isValidPatchFile(at: fileURL) else { return nil }
        return fileURL
    }

    static func url(for feature: LocalPatchFeature) -> URL? {
        url(forKey: feature.importKey)
    }

    static func hasCached(key: String) -> Bool {
        url(forKey: key) != nil
    }

    static func hasCached(_ feature: LocalPatchFeature) -> Bool {
        hasCached(key: feature.importKey)
    }

    static func cachedSHA256(forKey key: String) -> String? {
        lock.lock()
        let record = readLocalMetaLocked()
        lock.unlock()
        if let saved = record.sha256ByKey[key], !saved.isEmpty {
            return saved
        }
        guard let fileURL = url(forKey: key),
              let data = try? Data(contentsOf: fileURL, options: .mappedIfSafe) else {
            return nil
        }
        let digest = sha256Hex(data)
        saveLocalDigest(digest, updatedAt: "", for: key)
        return digest
    }

    static func cachedSHA256(for feature: LocalPatchFeature) -> String? {
        cachedSHA256(forKey: feature.importKey)
    }

    static func isUpToDate(key: String, expectedSHA256: String?) -> Bool {
        guard hasCached(key: key) else { return false }
        guard let expected = expectedSHA256?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !expected.isEmpty else {
            return true
        }
        guard let current = cachedSHA256(forKey: key)?.lowercased() else {
            return false
        }
        return current == expected
    }

    static func isUpToDate(_ feature: LocalPatchFeature, expectedSHA256: String?) -> Bool {
        isUpToDate(key: feature.importKey, expectedSHA256: expectedSHA256)
    }

    static func latestManifestSnapshot() -> [String: RemotePatchMeta] {
        lock.lock()
        defer { lock.unlock() }
        return cachedManifest
    }

    static func removeCached(key: String) {
        let fileURL = cachedFileURL(forKey: key)
        try? FileManager.default.removeItem(at: fileURL)
        lock.lock()
        var record = readLocalMetaLocked()
        record.sha256ByKey.removeValue(forKey: key)
        record.updatedAtByKey.removeValue(forKey: key)
        writeLocalMetaLocked(record)
        lock.unlock()
        PatchAssetLoader.invalidateCache()
        LocalPatchEngine.invalidateInfoCache()
    }

    static func removeCached(_ feature: LocalPatchFeature) {
        removeCached(key: feature.importKey)
    }

    static func clearAllCached() {
        try? FileManager.default.removeItem(at: cacheDirectory())
        lock.lock()
        cachedManifest = [:]
        lock.unlock()
        PatchAssetLoader.invalidateCache()
        LocalPatchEngine.invalidateInfoCache()
    }

    static func fetchManifest(
        key: String,
        deviceID: String,
        token: String?
    ) async throws -> [String: RemotePatchMeta] {
        let cleanedKey = key.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanedKey.isEmpty else {
            throw RemotePatchError.missingKey
        }

        var request = URLRequest(url: ServerEndpoint.patchManifestURL)
        request.httpMethod = "GET"
        request.timeoutInterval = 15
        request.cachePolicy = .reloadIgnoringLocalCacheData
        applyAuthHeaders(&request, key: cleanedKey, deviceID: deviceID, token: token)

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: request)
        } catch {
            throw RemotePatchError.networkError
        }

        guard let http = response as? HTTPURLResponse else {
            throw RemotePatchError.serverError("Phản hồi không hợp lệ từ máy chủ.")
        }

        try validateHTTPStatus(http.statusCode, data: data, featureName: "manifest")

        let decoded: RemotePatchManifestResponse
        do {
            decoded = try JSONDecoder().decode(RemotePatchManifestResponse.self, from: data)
        } catch {
            throw RemotePatchError.serverError("Không đọc được danh sách patch từ máy chủ.")
        }

        if decoded.shutdown == true {
            throw RemotePatchError.shutdown(decoded.error ?? decoded.message ?? "")
        }
        guard decoded.ok else {
            throw RemotePatchError.unauthorized(decoded.error ?? decoded.message ?? "")
        }

        var map: [String: RemotePatchMeta] = [:]
        for item in decoded.patches ?? [] {
            map[item.key] = item
        }

        lock.lock()
        cachedManifest = map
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
        guard !cleanedKey.isEmpty else {
            throw RemotePatchError.missingKey
        }

        var request = URLRequest(url: ServerEndpoint.patchDownloadURL(key: patchKey))
        request.httpMethod = "GET"
        request.timeoutInterval = 45
        request.cachePolicy = .reloadIgnoringLocalCacheData
        applyAuthHeaders(&request, key: cleanedKey, deviceID: deviceID, token: token)

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: request)
        } catch {
            throw RemotePatchError.networkError
        }

        guard let http = response as? HTTPURLResponse else {
            throw RemotePatchError.serverError("Phản hồi không hợp lệ từ máy chủ.")
        }

        try validateHTTPStatus(http.statusCode, data: data, featureName: displayName)

        guard !data.isEmpty, data.count <= maxDownloadBytes else {
            throw RemotePatchError.invalidFileFormat
        }

        let actualSHA = sha256Hex(data).lowercased()

        if let headerSHA = http.value(forHTTPHeaderField: "X-Patch-SHA256")?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased(),
           !headerSHA.isEmpty,
           actualSHA != headerSHA {
            throw RemotePatchError.checksumMismatch
        }

        if let expected = expectedSHA256?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased(),
           !expected.isEmpty,
           actualSHA != expected {
            throw RemotePatchError.checksumMismatch
        }

        let decoded = PatchResourceObfuscator.decode(data)
        guard decoded.starts(with: magic) else {
            throw RemotePatchError.invalidFileFormat
        }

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
    static func download(
        feature: LocalPatchFeature,
        expectedSHA256: String? = nil,
        updatedAt: String = "",
        key: String,
        deviceID: String,
        token: String?
    ) async throws -> URL {
        try await download(
            patchKey: feature.importKey,
            displayName: feature.displayName,
            expectedSHA256: expectedSHA256,
            updatedAt: updatedAt,
            key: key,
            deviceID: deviceID,
            token: token
        )
    }

    @discardableResult
    static func ensureAvailable(
        _ definition: LocalPatchDefinition,
        key: String,
        deviceID: String,
        token: String?,
        forceRefresh: Bool = false
    ) async throws -> URL {
        let storageKey = definition.storageKey
        if !forceRefresh, !definition.isDynamicRemote, let imported = PatchImportStore.url(for: definition.feature) {
            return imported
        }

        var meta = latestManifestSnapshot()[storageKey]
        if forceRefresh || meta == nil {
            if let fresh = try? await fetchManifest(key: key, deviceID: deviceID, token: token) {
                meta = fresh[storageKey]
            }
        }

        if !forceRefresh,
           let cached = url(forKey: storageKey),
           isUpToDate(key: storageKey, expectedSHA256: meta?.sha256) {
            return cached
        }

        if let meta, !meta.available {
            if let cached = url(forKey: storageKey) {
                return cached
            }
            throw RemotePatchError.notAvailableOnServer(definition.displayName)
        }

        if let meta, (meta.format ?? "").lowercased() == "raw" {
            if let cached = url(forKey: storageKey),
               isUpToDate(key: storageKey, expectedSHA256: meta.sha256) {
                return cached
            }
            throw RemotePatchError.serverRawPackage(definition.displayName)
        }

        do {
            return try await download(
                patchKey: storageKey,
                displayName: definition.displayName,
                expectedSHA256: meta?.sha256,
                updatedAt: meta?.updatedAt ?? "",
                key: key,
                deviceID: deviceID,
                token: token
            )
        } catch let error as RemotePatchError {
            if case .networkError = error, !forceRefresh, let cached = url(forKey: storageKey) {
                return cached
            }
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
            let sk = definition.storageKey
            guard let meta = manifest[sk], meta.available else {
                return false
            }
            return !isUpToDate(key: sk, expectedSHA256: meta.sha256)
        }

        guard !targets.isEmpty else { return 0 }

        var downloaded = 0
        let total = targets.count

        for (index, definition) in targets.enumerated() {
            if let onProgress {
                await onProgress(index + 1, total)
            }
            let sk = definition.storageKey
            let meta = manifest[sk]
            _ = try await download(
                patchKey: sk,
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

    private static func applyAuthHeaders(
        _ request: inout URLRequest,
        key: String,
        deviceID: String,
        token: String?
    ) {
        request.setValue(key, forHTTPHeaderField: "X-License-Key")
        request.setValue(deviceID, forHTTPHeaderField: "X-Device-UDID")
        if let token, !token.isEmpty {
            request.setValue(token, forHTTPHeaderField: "X-License-Token")
        }
    }

    private static func validateHTTPStatus(
        _ statusCode: Int,
        data: Data,
        featureName: String
    ) throws {
        guard !(200...299).contains(statusCode) else { return }

        let parsed = try? JSONDecoder().decode(RemotePatchErrorResponse.self, from: data)
        let message = parsed?.error ?? parsed?.message ?? ""

        if statusCode == 423 || parsed?.shutdown == true {
            throw RemotePatchError.shutdown(message)
        }
        if statusCode == 401 || statusCode == 403 {
            throw RemotePatchError.unauthorized(message)
        }
        if statusCode == 404 {
            throw RemotePatchError.notAvailableOnServer(featureName)
        }
        throw RemotePatchError.serverError(message)
    }

    private static func isValidPatchFile(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        let prefix: Data
        if #available(iOS 13.4, *) {
            prefix = (try? handle.read(upToCount: 16)) ?? Data()
        } else {
            prefix = handle.readData(ofLength: 16)
        }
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
        if !updatedAt.isEmpty {
            record.updatedAtByKey[key] = updatedAt
        }
        writeLocalMetaLocked(record)
        lock.unlock()
    }
}
