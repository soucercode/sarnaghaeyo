import Foundation

// MARK: - Game Variant

/// Chỉ còn Free Fire VN (com.garena.ffvn).
enum LocalGameVariant: String, CaseIterable, Identifiable {
    case freeFireVN = "com.garena.ffvn"

    var id: String {
        rawValue
    }

    var displayName: String {
        "Free Fire VN"
    }

    var iconAssetName: String {
        "FreeFire"
    }

    /// URL scheme dùng để mở game.
    var urlScheme: String {
        "freefire"
    }
}

// MARK: - Target Group

/// Nhóm file đích mà một patch ghi vào.
///
/// Quan trọng vì patch chỉ được ghi vào **đúng** file mà nó nhắm tới, và hai
/// patch cùng nhóm thì không thể bật cùng lúc (ghi đè lên nhau).
enum PatchTargetGroup: String {
    /// `assetindex.*` — nhóm Proxy / Aim (BODY / ANTENA / NECK / …).
    case assetIndex

    /// `shaders.*` — nhóm Định vị súng.
    case shader

    /// `optionalab_avatar_*` — nhóm Mod nhân vật FFVN.
    case mod

    /// Gói Antiband đa rule (hiện ở khung riêng ngoài màn hình chính).
    case antiband

    var label: String {
        switch self {
        case .assetIndex:
            return "assetindex"
        case .shader:
            return "shaders"
        case .mod:
            return "mod"
        case .antiband:
            return "antiband"
        }
    }
}

// MARK: - Patch Feature

/// Danh sách chức năng, tên hiển thị **trùng khớp 1:1** với tên file patch
/// người dùng nhận được, để khi nhập file `.3105` app tự khớp đúng ô.
///
/// Có 2 loại:
/// - **Có sẵn trong app** (`bundledResourceName != nil`): file đã mã hoá XOR,
///   đổi tên `p1.dat` … `p5.dat` nằm trong app bundle. Mở IPA không thấy tên patch.
/// - **Nhập từ máy** (7 chức năng còn lại): người dùng thả file `.3105` vào
///   `Documents/Patches` (hoặc bấm "NHẬP FILE .3105") là app lưu vào
///   `Application Support/Patches/Imported/<key>.3105` và dùng luôn.
enum LocalPatchFeature: String, CaseIterable, Identifiable {
    case dinhViThuong = "FFVN Định vị súng"
    case dinhViDo = "FFVN Định vị súng - Đỏ -"
    case dinhViMau = "FFVN Định vị màu"
    case aimDrag = "FFVN AIM DRAG"
    case body = "FFVN BODY"
    case antena = "FFVN ANTENA - AIM LOCK - Cổ -"
    case aimLockDau = "Aim Lock - Đầu -"
    case legitSmooth = "Legit Smooth - Aim -"
    case faceLock = "Face Lock - Aim -"
    case magicBullet = "FFVN Magic Bullet"
    case modAlok = "Mod Alok FFVN"
    case modIgnis = "Mod IGNIS FFVN"
    case antiband = "FFVN Antiband"

    var id: String {
        rawValue
    }

    /// Tên hiển thị trên giao diện — đúng tên file người dùng có.
    var displayName: String {
        rawValue
    }

    /// Mô tả ngắn hiển thị ngay dưới tên patch.
    var summary: String {
        switch self {
        case .dinhViThuong:
            return "Định vị súng — bản thường"
        case .dinhViDo:
            return "Định vị súng — bản đỏ"
        case .dinhViMau:
            return "Định vị súng — đổi màu ô (cyan / hồng / vàng)"
        case .aimDrag:
            return "Aim drag — kéo tâm"
        case .body:
            return "Full đỏ toàn thân"
        case .antena:
            return "Antena + khoá đầu"
        case .aimLockDau:
            return "Khoá đầu (aim lock)"
        case .legitSmooth:
            return "Aim mượt, giật nhẹ"
        case .faceLock:
            return "Khoá mặt"
        case .magicBullet:
            return "Đạn xuyên (magic bullet)"
        case .modAlok:
            return "Mod nhân vật Alok FFVN (v3)"
        case .modIgnis:
            return "Mod nhân vật Ignis FFVN"
        case .antiband:
            return "Chống khoá tài khoản FFVN — bật sau khi tắt Aim"
        }
    }

    /// SF Symbol của từng chức năng (iOS 16+).
    var iconName: String {
        switch self {
        case .dinhViThuong, .dinhViDo, .dinhViMau:
            return "scope"
        case .body:
            return "figure.stand"
        case .antena:
            return "antenna.radiowaves.left.and.right"
        case .aimDrag, .legitSmooth, .aimLockDau:
            return "target"
        case .faceLock:
            return "faceid"
        case .magicBullet:
            return "bolt.fill"
        case .modAlok, .modIgnis:
            return "person.2.fill"
        case .antiband:
            return "checkmark.shield.fill"
        }
    }

    /// Ảnh xem trước nội dung patch (asset catalog). `nil` = không có ảnh.
    var previewImageName: String? {
        switch self {
        case .dinhViThuong:
            return "PatchDinhViThuong"
        case .dinhViDo:
            return "PatchDinhViDo"
        case .dinhViMau:
            return "PatchDinhViMau"
        case .modAlok:
            return "ModAlokFFVN"
        case .modIgnis:
            return "ModIgnisFFVN"
        default:
            return nil
        }
    }

    /// Bản 1.8: **cả 12 gói patch** nằm sẵn trong app (thư mục `Patches/`), giữ
    /// nguyên tên gốc `FFVN ….3105` — không còn đổi tên `p1.dat`… nên mở app là
    /// bật được ngay, không phải nhập file. Thuộc tính này giữ lại để code cũ
    /// không phải sửa nhiều chỗ.
    var bundledResourceName: String? {
        nil
    }

    /// Khoá lưu file người dùng nhập (tên file trong `Patches/Imported`).
    var importKey: String {
        switch self {
        case .dinhViThuong:
            return "dinh-vi-sung"
        case .dinhViDo:
            return "dinh-vi-sung-do"
        case .dinhViMau:
            return "dinh-vi-mau"
        case .aimDrag:
            return "aim-drag"
        case .body:
            return "body"
        case .antena:
            return "antena-aim-lock"
        case .aimLockDau:
            return "aim-lock-dau"
        case .legitSmooth:
            return "legit-smooth-aim"
        case .faceLock:
            return "face-lock-aim"
        case .magicBullet:
            return "magic-bullet"
        case .modAlok:
            return "mod-alok-ffvn"
        case .modIgnis:
            return "mod-ignis-ffvn"
        case .antiband:
            return "antiband"
        }
    }

    /// Tên file `.3105` gốc — dùng để khớp khi người dùng thả file vào app.
    var sourceFileName: String {
        "\(rawValue).3105"
    }

    /// File đích mà patch này ghi vào (đọc từ chính file patch, đây chỉ là nhóm).
    var targetGroup: PatchTargetGroup {
        switch self {
        case .dinhViThuong, .dinhViDo, .dinhViMau:
            return .shader
        case .modAlok, .modIgnis:
            return .mod
        case .antiband:
            return .antiband
        default:
            return .assetIndex
        }
    }

    /// File patch tương ứng có đang được đặt mật khẩu hay không (chỉ là gợi ý UI).
    var isUsuallyLocked: Bool {
        false
    }
}

// MARK: - Patch Definition

struct LocalPatchDefinition: Identifiable, Hashable {
    let id: String

    /// Chức năng gốc (với gói động từ /patches sẽ dùng feature đại diện theo nhóm).
    let feature: LocalPatchFeature

    /// Game tương ứng
    let game: LocalGameVariant

    /// Tên resource trong bundle
    let resourceName: String

    /// Extension của patch trong bundle.
    let fileExtension: String

    /// Key động từ server `/patches` (nil = gói mặc định).
    let customKey: String?
    let customDisplayName: String?
    let customSummary: String?
    let customTargetGroup: PatchTargetGroup?
    let remotePreviewPath: String?
    let remotePreviewVersion: String?

    init(
        id: String,
        feature: LocalPatchFeature,
        game: LocalGameVariant,
        resourceName: String,
        fileExtension: String,
        customKey: String? = nil,
        customDisplayName: String? = nil,
        customSummary: String? = nil,
        customTargetGroup: PatchTargetGroup? = nil,
        remotePreviewPath: String? = nil,
        remotePreviewVersion: String? = nil
    ) {
        self.id = id
        self.feature = feature
        self.game = game
        self.resourceName = resourceName
        self.fileExtension = fileExtension
        self.customKey = customKey
        self.customDisplayName = customDisplayName
        self.customSummary = customSummary
        self.customTargetGroup = customTargetGroup
        self.remotePreviewPath = remotePreviewPath
        self.remotePreviewVersion = remotePreviewVersion
    }

    /// Khoá lưu & đồng bộ duy nhất với server-vps (`/patches`).
    var storageKey: String {
        customKey ?? feature.importKey
    }

    /// Gói động được admin tải thêm trực tiếp từ `/patches`.
    var isDynamicRemote: Bool {
        customKey != nil
    }

    /// Nhóm tab đích thực tế (`assetIndex` = Proxy, `shader` = Định vị, `mod` = Mod FFVN, `antiband` = Antiband).
    var effectiveTargetGroup: PatchTargetGroup {
        customTargetGroup ?? feature.targetGroup
    }

    /// Tên file hoàn chỉnh (dùng cho thông báo lỗi người dùng đọc).
    var fileName: String {
        if let customDisplayName, !customDisplayName.isEmpty {
            return "\(customDisplayName).3105"
        }
        return feature.sourceFileName
    }

    /// Tên hiển thị = tên chức năng
    var displayName: String {
        if let customDisplayName, !customDisplayName.isEmpty {
            return customDisplayName
        }
        return feature.displayName
    }

    /// Mô tả ngắn của chức năng
    var summary: String {
        if let customSummary, !customSummary.isEmpty {
            return customSummary
        }
        return feature.summary
    }

    /// Tên icon SF Symbol
    var iconName: String {
        if customKey == nil {
            return feature.iconName
        }
        switch effectiveTargetGroup {
        case .shader:
            return "scope"
        case .mod:
            return "person.2.fill"
        case .antiband:
            return "checkmark.shield.fill"
        case .assetIndex:
            return "bolt.fill"
        }
    }

    /// Ảnh xem trước trong Asset Catalog (chỉ gói mặc định có sẵn ảnh).
    var previewImageName: String? {
        customKey == nil ? feature.previewImageName : nil
    }

    /// URL ảnh xem trước động tải từ server `/patches` (nếu admin tải kèm ảnh).
    var remotePreviewURL: URL? {
        guard let remotePreviewPath, !remotePreviewPath.isEmpty else { return nil }
        return ServerEndpoint.patchPreviewURL(path: remotePreviewPath, version: remotePreviewVersion)
    }

    var isBundled: Bool {
        false
    }

    /// Thư mục lưu patch bên trong sandbox của chính app
    var localDirectoryName: String {
        "Patches/\(game.rawValue)"
    }
}

// MARK: - Local Patch Definitions

enum LocalPatchDefinitions {

    /// Extension duy nhất của bộ patch hiện tại.
    static let bundledFileExtension = "3105"

    /// Thứ tự hiển thị = thứ tự người dùng liệt kê.
    static let all: [LocalPatchDefinition] = LocalPatchFeature.allCases.map { feature in
        LocalPatchDefinition(
            id: "ffvn.\(feature.importKey)",
            feature: feature,
            game: .freeFireVN,
            // Bundle chứa đúng tên file thật (vd "FFVN BODY.3105") nên tra trực
            // tiếp được; vẫn giữ nhánh index NFD/NFC làm dự phòng.
            resourceName: feature.rawValue,
            fileExtension: bundledFileExtension
        )
    }

    // MARK: Lookup

    static func definition(
        for feature: LocalPatchFeature,
        game: LocalGameVariant
    ) -> LocalPatchDefinition? {

        all.first {
            $0.feature == feature &&
            $0.game == game
        }
    }

    static func definitions(
        for game: LocalGameVariant
    ) -> [LocalPatchDefinition] {

        all.filter {
            $0.game == game
        }
    }

    static func definitions(
        for feature: LocalPatchFeature
    ) -> [LocalPatchDefinition] {

        all.filter {
            $0.feature == feature
        }
    }

    /// Hợp nhất danh mục mặc định với các gói + ảnh tải thêm động từ `/patches` trên VPS.
    static func mergedDefinitions(
        for game: LocalGameVariant,
        manifest: [String: RemotePatchMeta]
    ) -> [LocalPatchDefinition] {
        let base = definitions(for: game)
        guard !manifest.isEmpty else { return base }

        var result: [LocalPatchDefinition] = []
        var seenKeys = Set<String>()

        for def in base {
            seenKeys.insert(def.storageKey)
            if let meta = manifest[def.storageKey] {
                let serverName = meta.name.trimmingCharacters(in: .whitespacesAndNewlines)
                let updatedName: String? = (!serverName.isEmpty && serverName != def.feature.displayName) ? serverName : nil
                let previewPath: String? = (meta.hasPreview == true && !(meta.previewURL ?? "").isEmpty) ? meta.previewURL : nil
                let updatedGroup = resolveTargetGroup(tab: meta.tab, group: meta.group, fallback: def.feature.targetGroup)
                result.append(
                    LocalPatchDefinition(
                        id: def.id,
                        feature: def.feature,
                        game: def.game,
                        resourceName: def.resourceName,
                        fileExtension: def.fileExtension,
                        customKey: nil,
                        customDisplayName: updatedName,
                        customSummary: nil,
                        customTargetGroup: updatedGroup == def.feature.targetGroup ? nil : updatedGroup,
                        remotePreviewPath: previewPath,
                        remotePreviewVersion: meta.previewSHA256
                    )
                )
            } else {
                result.append(def)
            }
        }

        let extras = manifest.values
            .filter { !seenKeys.contains($0.key) }
            .sorted {
                let lhsOrder = $0.sortOrder ?? Int.max
                let rhsOrder = $1.sortOrder ?? Int.max
                if lhsOrder != rhsOrder { return lhsOrder < rhsOrder }
                return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
            }

        for meta in extras {
            let group = resolveTargetGroup(tab: meta.tab, group: meta.group, fallback: .assetIndex)
            let fallbackFeature: LocalPatchFeature
            let summaryText: String
            switch group {
            case .mod:
                fallbackFeature = .modAlok
                summaryText = "Mod FFVN • Cập nhật từ máy chủ"
            case .shader:
                fallbackFeature = .dinhViThuong
                summaryText = "Định vị • Cập nhật từ máy chủ"
            case .antiband:
                fallbackFeature = .antiband
                summaryText = "Antiband • Cập nhật từ máy chủ"
            case .assetIndex:
                fallbackFeature = .body
                summaryText = "Proxy • Cập nhật từ máy chủ"
            }

            let cleanName = meta.name.trimmingCharacters(in: .whitespacesAndNewlines)
            let finalName = cleanName.isEmpty ? meta.key : cleanName
            let previewPath: String? = (meta.hasPreview == true && !(meta.previewURL ?? "").isEmpty) ? meta.previewURL : nil

            result.append(
                LocalPatchDefinition(
                    id: "ffvn.\(meta.key)",
                    feature: fallbackFeature,
                    game: game,
                    resourceName: finalName,
                    fileExtension: bundledFileExtension,
                    customKey: meta.key,
                    customDisplayName: finalName,
                    customSummary: summaryText,
                    customTargetGroup: group,
                    remotePreviewPath: previewPath,
                    remotePreviewVersion: meta.previewSHA256
                )
            )
        }

        return result
    }

    private static func resolveTargetGroup(
        tab: String?,
        group: String?,
        fallback: PatchTargetGroup
    ) -> PatchTargetGroup {
        let tabLower = (tab ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let grpLower = (group ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if grpLower == "mod" || tabLower.contains("mod") { return .mod }
        if grpLower == "shaders" || tabLower.contains("định vị") || tabLower.contains("dinh vi") { return .shader }
        if grpLower == "antiband" || tabLower.contains("antiband") { return .antiband }
        if grpLower == "assetindex" || tabLower.contains("proxy") { return .assetIndex }
        return fallback
    }

    // MARK: Resource Lookup

    static func resourceURL(
        for definition: LocalPatchDefinition
    ) -> URL? {

        PatchAssetLoader.url(for: definition)
    }

    // MARK: App-owned Storage

    static func appPatchDirectory(
        for game: LocalGameVariant
    ) -> URL {

        let baseDirectory =
            FileManager.default.urls(
                for: .applicationSupportDirectory,
                in: .userDomainMask
            )[0]

        let directory =
            baseDirectory
                .appendingPathComponent("Patches", isDirectory: true)
                .appendingPathComponent(game.rawValue, isDirectory: true)

        return directory
    }

    static func appPatchURL(
        for definition: LocalPatchDefinition
    ) -> URL {

        appPatchDirectory(for: definition.game)
            .appendingPathComponent(definition.fileName)
    }

    // MARK: Install Resource Into App Storage

    @discardableResult
    static func installBundledPatch(
        _ definition: LocalPatchDefinition
    ) throws -> URL {

        guard let sourceURL = resourceURL(for: definition) else {
            throw PatchDefinitionError.resourceNotFound(
                definition.fileName
            )
        }

        let destinationDirectory =
            appPatchDirectory(for: definition.game)

        try FileManager.default.createDirectory(
            at: destinationDirectory,
            withIntermediateDirectories: true
        )

        let destinationURL =
            appPatchURL(for: definition)

        if FileManager.default.fileExists(
            atPath: destinationURL.path
        ) {
            try FileManager.default.removeItem(
                at: destinationURL
            )
        }

        try FileManager.default.copyItem(
            at: sourceURL,
            to: destinationURL
        )

        return destinationURL
    }
}

// MARK: - Import Store

/// Nơi lưu các file patch **người dùng tự nhập** (`.3105`).
///
/// Vì sao cần: bộ patch đi kèm app chỉ có 5 file. Danh sách chức năng có 12, nên
/// 7 ô còn lại phải lấy file thật từ máy người dùng — nhập xong là app dùng đúng
/// file đó để ghi vào game, không có "ô ảo".
enum PatchImportStore {

    static let fileExtension = "3105"

    private static let magic = Data("3105PATCH".utf8)

    static func directory() -> URL {
        let base = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        )[0]
        return base
            .appendingPathComponent("Patches", isDirectory: true)
            .appendingPathComponent("Imported", isDirectory: true)
    }

    static func fileURL(for feature: LocalPatchFeature) -> URL {
        directory().appendingPathComponent("\(feature.importKey).\(fileExtension)")
    }

    /// File người dùng đã nhập cho chức năng này (nếu có).
    static func url(for feature: LocalPatchFeature) -> URL? {
        let url = fileURL(for: feature)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        return url
    }

    static func exists(_ feature: LocalPatchFeature) -> Bool {
        url(for: feature) != nil
    }

    @discardableResult
    static func importData(_ data: Data, for feature: LocalPatchFeature) throws -> URL {
        // File .3105 luôn bắt đầu bằng magic; file lạ thì từ chối ngay để không
        // ghi rác vào game.
        let decoded = PatchResourceObfuscator.decode(data)
        guard decoded.starts(with: magic) else {
            throw PatchImportError.notAPatchFile(feature.sourceFileName)
        }

        let dir = directory()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let destination = fileURL(for: feature)
        try data.write(to: destination, options: .atomic)

        guard let readBack = try? Data(contentsOf: destination),
              PatchResourceObfuscator.decode(readBack).starts(with: magic) else {
            throw PatchImportError.writeFailed(feature.sourceFileName)
        }
        return destination
    }

    @discardableResult
    static func importFile(at url: URL, for feature: LocalPatchFeature) throws -> URL {
        let accessing = url.startAccessingSecurityScopedResource()
        defer {
            if accessing { url.stopAccessingSecurityScopedResource() }
        }
        let data = try Data(contentsOf: url, options: .mappedIfSafe)
        return try importData(data, for: feature)
    }

    static func remove(_ feature: LocalPatchFeature) {
        let url = fileURL(for: feature)
        try? FileManager.default.removeItem(at: url)
    }

    static func importedCount() -> Int {
        LocalPatchFeature.allCases.filter { exists($0) }.count
    }

    // MARK: - Khớp tên file

    /// Khớp tên file người dùng với đúng chức năng (bỏ dấu, bỏ "-", không phân biệt hoa thường).
    static func match(fileName: String) -> LocalPatchFeature? {
        let target = normalized(fileName)
        guard !target.isEmpty else { return nil }

        for feature in LocalPatchFeature.allCases
        where normalized(feature.sourceFileName) == target {
            return feature
        }

        // Tên kiểu "FFVN BODY (1).3105" / "FFVN BODY copy.3105" vẫn nhận.
        for feature in LocalPatchFeature.allCases {
            let name = normalized(feature.sourceFileName)
            if target.hasPrefix(name + " ") || target.hasPrefix(name) {
                return feature
            }
        }
        return nil
    }

    /// Tự quét file người dùng thả vào app qua ứng dụng Files.
    ///
    /// Người dùng chỉ cần: Files → Trên iPhone của tôi → <tên app> → Patches →
    /// dán các file `.3105` rồi mở lại màn patch. Nhập tay bằng nút cũng được.
    @discardableResult
    static func scanUserFolders() -> [LocalPatchFeature] {
        let fileManager = FileManager.default
        guard let documents = fileManager.urls(
            for: .documentDirectory,
            in: .userDomainMask
        ).first else { return [] }

        let folders = [
            documents.appendingPathComponent("Patches", isDirectory: true),
            documents
        ]

        var imported: [LocalPatchFeature] = []

        for folder in folders {
            guard let entries = try? fileManager.contentsOfDirectory(
                at: folder,
                includingPropertiesForKeys: [.isRegularFileKey],
                options: [.skipsHiddenFiles, .skipsSubdirectoryDescendants]
            ) else { continue }

            for entry in entries {
                let ext = entry.pathExtension.lowercased()
                guard ext == fileExtension || ext == "dat" else { continue }
                guard let feature = match(fileName: entry.lastPathComponent) else { continue }
                guard let data = try? Data(contentsOf: entry, options: .mappedIfSafe) else { continue }
                guard (try? importData(data, for: feature)) != nil else { continue }
                if !imported.contains(feature) {
                    imported.append(feature)
                }
            }
        }

        return imported
    }

    /// Bỏ dấu tiếng Việt + bỏ ký tự trang trí để so tên file.
    static func normalized(_ value: String) -> String {
        let stripped = value
            .replacingOccurrences(of: ".\(fileExtension)", with: "", options: [.caseInsensitive])
            .replacingOccurrences(of: ".dat", with: "", options: [.caseInsensitive])
            .folding(options: [.diacriticInsensitive, .caseInsensitive], locale: Locale(identifier: "vi_VN"))
            .replacingOccurrences(of: "đ", with: "d")
            .replacingOccurrences(of: "Đ", with: "D")

        let cleaned = stripped.map { character -> Character in
            if character.isLetter || character.isNumber { return character }
            return " "
        }

        return String(cleaned)
            .split(separator: " ")
            .joined(separator: " ")
            .lowercased()
    }
}

enum PatchImportError: LocalizedError {
    case notAPatchFile(String)
    case writeFailed(String)

    var errorDescription: String? {
        switch self {
        case .notAPatchFile(let name):
            return "File \(name) không phải gói patch .3105 hợp lệ"
        case .writeFailed(let name):
            return "Không ghi được \(name) vào bộ nhớ app"
        }
    }
}

// MARK: - Obfuscation

/// Giải mã file patch đã bị mã hoá trong app bundle.
///
/// File `.dat` nhúng trong app = nội dung gói `.3105` XOR từng byte với `key`.
/// Nhờ vậy giải nén IPA ra chỉ thấy `p1.dat` … `p5.dat` vô nghĩa, không lộ tên
/// và cũng không dùng lại được nếu copy sang app khác.
enum PatchResourceObfuscator {

    /// Khoá XOR. Đổi số này thì phải mã hoá lại toàn bộ file trong `Patches/`.
    private static let key: UInt8 = 0x5A

    private static let magic = Data("3105PATCH".utf8)

    static func decode(_ data: Data) -> Data {
        // File gốc chưa mã hoá (người dùng tự thêm) thì dùng luôn.
        if data.starts(with: magic) {
            return data
        }
        var output = Data(count: data.count)
        output.withUnsafeMutableBytes { raw in
            data.withUnsafeBytes { source in
                guard let dst = raw.bindMemory(to: UInt8.self).baseAddress,
                      let src = source.bindMemory(to: UInt8.self).baseAddress else { return }
                for index in 0..<data.count {
                    dst[index] = src[index] ^ key
                }
            }
        }
        return output
    }
}

// MARK: - Errors

enum PatchDefinitionError: LocalizedError {

    case resourceNotFound(String)

    var errorDescription: String? {

        switch self {

        case .resourceNotFound(let fileName):
            return "Không tìm thấy patch: \(fileName)"
        }
    }
}
