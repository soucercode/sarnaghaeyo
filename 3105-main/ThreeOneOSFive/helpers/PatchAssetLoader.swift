import Foundation

/// Resolves patch resources that are bundled with this app.
///
/// File name trên macOS/iOS có thể được lưu ở dạng Unicode tổ hợp (NFD), ví dụ
/// "FFVN AIMBỤNG.3106". Vì vậy loader chuẩn hoá tên trước khi so sánh, đồng thời
/// tìm ở cả bundle root và thư mục `Patches/` để patch luôn được nhận đúng.
enum PatchAssetLoader {

    private static let cacheLock = NSLock()
    private static var cachedIndex: [String: URL]?

    /// Trả về URL của file patch sẽ dùng để ghi vào game.
    ///
    /// Thứ tự: file người dùng đã nhập (`Patches/Imported`) → file nhúng trong app.
    /// Nhờ vậy 7 chức năng không có sẵn trong app vẫn dùng được ngay sau khi nhập
    /// file `.3105`, và nếu người dùng nhập bản mới cho chức năng đã có sẵn thì
    /// bản của họ được ưu tiên.
    static func url(for definition: LocalPatchDefinition, bundle: Bundle = .main) -> URL? {
        // 0) File người dùng tự nhập (chỉ áp dụng cho chức năng cố định).
        if !definition.isDynamicRemote, let imported = PatchImportStore.url(for: definition.feature) {
            return imported
        }

        // 1) File đã tải và xác minh SHA-256 từ server-vps (`/patches`).
        if let downloaded = RemotePatchStore.url(forKey: definition.storageKey) {
            return downloaded
        }

        if definition.isDynamicRemote {
            return nil
        }

        let fileName = definition.fileName

        // 1) Tra trực tiếp theo resource name + extension.
        if let direct = bundle.url(
            forResource: definition.resourceName,
            withExtension: definition.fileExtension
        ) {
            return direct
        }

        // 2) Thư mục Patches/ (trường hợp CI copy patch vào app bundle).
        if let patchesURL = bundle.url(forResource: "Patches", withExtension: nil) {
            let direct = patchesURL.appendingPathComponent(fileName)
            if FileManager.default.fileExists(atPath: direct.path) {
                return direct
            }
        }

        // 3) Quét chỉ mục có chuẩn hoá Unicode (xử lý NFD/NFC và tên có dấu).
        let idx = index(bundle: bundle)
        if let exact = idx[normalizedKey(fileName)] {
            return exact
        }

        // 4) Khớp linh hoạt theo tên đã bỏ dấu/ký tự đặc biệt phòng khi file bị đổi dấu ngoặc/gạch.
        let targetNorm = PatchImportStore.normalized(fileName)
        if !targetNorm.isEmpty {
            for candidate in idx.values {
                let ext = candidate.pathExtension.lowercased()
                guard ext == "3105" || ext == "3106" || ext == "dat" else { continue }
                if PatchImportStore.normalized(candidate.lastPathComponent) == targetNorm {
                    return candidate
                }
            }
        }
        return nil
    }

    static func exists(for definition: LocalPatchDefinition, bundle: Bundle = .main) -> Bool {
        url(for: definition, bundle: bundle) != nil
    }

    /// Xoá chỉ mục đã cache.
    ///
    /// CI copy patch vào app bundle sau khi build, hoặc người dùng thay file trong
    /// `Documents/Patches/...` — gọi hàm này trước khi đọc lại để giao diện không
    /// hiển thị danh sách cũ (trạng thái "Thiếu file" dù file đã có).
    static func invalidateCache() {
        cacheLock.lock()
        cachedIndex = nil
        cacheLock.unlock()
    }

    /// Tên các file patch đang thực sự nhìn thấy trong bundle (dùng cho log/chi tiết lỗi).
    static func bundledFileNames(bundle: Bundle = .main) -> [String] {
        index(bundle: bundle).values
            .map(\.lastPathComponent)
            .sorted()
    }

    static func availableFeatures(for game: LocalGameVariant, bundle: Bundle = .main) -> Set<LocalPatchFeature> {
        Set(LocalPatchFeature.allCases.filter { feature in
            guard let definition = LocalPatchDefinitions.definition(for: feature, game: game) else {
                return false
            }
            return exists(for: definition, bundle: bundle)
        })
    }

    // MARK: - Index

    private static func index(bundle: Bundle) -> [String: URL] {
        cacheLock.lock()
        defer { cacheLock.unlock() }

        if let cachedIndex {
            return cachedIndex
        }

        var result: [String: URL] = [:]
        let fileManager = FileManager.default

        var directories: [URL] = []
        if let resourceURL = bundle.resourceURL {
            directories.append(resourceURL)
            let patchesURL = resourceURL.appendingPathComponent("Patches", isDirectory: true)
            if fileManager.fileExists(atPath: patchesURL.path) {
                directories.append(patchesURL)
            }
        }
        if let patchesURL = bundle.url(forResource: "Patches", withExtension: nil),
           !directories.contains(patchesURL) {
            directories.append(patchesURL)
        }

        for directory in directories {
            guard let entries = try? fileManager.contentsOfDirectory(
                at: directory,
                includingPropertiesForKeys: [.isDirectoryKey],
                options: [.skipsHiddenFiles]
            ) else { continue }

            for entry in entries {
                let values = try? entry.resourceValues(forKeys: [.isDirectoryKey])
                guard values?.isDirectory != true else { continue }
                let key = normalizedKey(entry.lastPathComponent)
                if result[key] == nil {
                    result[key] = entry
                }
            }
        }

        cachedIndex = result
        return result
    }

    /// Chuẩn hoá tên file: NFC + lowercase, để "FFVN AIMBỤNG.3106" khớp với
    /// "FFVN AIMBỤNG.3106" (dạng NFD do hệ thống file trả về).
    private static func normalizedKey(_ value: String) -> String {
        value
            .precomposedStringWithCanonicalMapping
            .lowercased()
    }
}
