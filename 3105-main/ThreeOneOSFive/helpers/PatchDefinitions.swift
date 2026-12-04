import Foundation

// MARK: - Game Variant

/// Chỉ còn Free Fire VN (com.garena.ffvn).
/// Free Fire Max (com.dts.freefiremax) và Free Fire TH (com.dts.freefireth) đã được bỏ.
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

// MARK: - Patch Feature

/// Tên chức năng trùng khớp 1:1 với tên file patch được nhúng trong app.
enum LocalPatchFeature: String, CaseIterable, Identifiable {
    case aimBody = "FFVN AIMBODY"
    case aimNeck = "FFVN AIMNECK"
    case aimDrag = "FFVN AIMDRAG"
    case aimBung = "FFVN AIMBỤNG"
    case headMagic = "FFVN HEAD - MAGIC"
    case magicAnten = "FFVN MAGIC - ANTEN"
    case neckAnten = "FFVN NECK - ANTEN"

    var id: String {
        rawValue
    }

    var displayName: String {
        rawValue
    }

    /// File patch tương ứng có đang được đặt mật khẩu hay không.
    /// Giá trị này chỉ là gợi ý trên giao diện; trạng thái thật vẫn đọc từ chính file patch.
    var isUsuallyLocked: Bool {
        switch self {
        case .headMagic, .magicAnten, .neckAnten:
            return true
        case .aimBody, .aimNeck, .aimDrag, .aimBung:
            return false
        }
    }
}

// MARK: - Patch Definition

struct LocalPatchDefinition: Identifiable, Hashable {
    let id: String

    /// Tên chức năng hiển thị trên giao diện
    let feature: LocalPatchFeature

    /// Game tương ứng
    let game: LocalGameVariant

    /// Tên resource, không bao gồm extension
    let resourceName: String

    /// Extension của patch
    let fileExtension: String

    /// Tên file hoàn chỉnh
    var fileName: String {
        "\(resourceName).\(fileExtension)"
    }

    /// Tên hiển thị = đúng tên file patch
    var displayName: String {
        feature.displayName
    }

    /// Thư mục lưu patch bên trong sandbox của chính app
    var localDirectoryName: String {
        "Patches/\(game.rawValue)"
    }
}

// MARK: - Local Patch Definitions

enum LocalPatchDefinitions {

    static let all: [LocalPatchDefinition] = [

        LocalPatchDefinition(
            id: "ffvn.aimbody",
            feature: .aimBody,
            game: .freeFireVN,
            resourceName: "FFVN AIMBODY",
            fileExtension: "3106"
        ),

        LocalPatchDefinition(
            id: "ffvn.aimneck",
            feature: .aimNeck,
            game: .freeFireVN,
            resourceName: "FFVN AIMNECK",
            fileExtension: "3106"
        ),

        LocalPatchDefinition(
            id: "ffvn.aimdrag",
            feature: .aimDrag,
            game: .freeFireVN,
            resourceName: "FFVN AIMDRAG",
            fileExtension: "3106"
        ),

        LocalPatchDefinition(
            id: "ffvn.aimbung",
            feature: .aimBung,
            game: .freeFireVN,
            resourceName: "FFVN AIMBỤNG",
            fileExtension: "3106"
        ),

        LocalPatchDefinition(
            id: "ffvn.headmagic",
            feature: .headMagic,
            game: .freeFireVN,
            resourceName: "FFVN HEAD - MAGIC",
            fileExtension: "3106"
        ),

        LocalPatchDefinition(
            id: "ffvn.magicanten",
            feature: .magicAnten,
            game: .freeFireVN,
            resourceName: "FFVN MAGIC - ANTEN",
            fileExtension: "3106"
        ),

        LocalPatchDefinition(
            id: "ffvn.neckanten",
            feature: .neckAnten,
            game: .freeFireVN,
            resourceName: "FFVN NECK - ANTEN",
            fileExtension: "3106"
        )
    ]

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
