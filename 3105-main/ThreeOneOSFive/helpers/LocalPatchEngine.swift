import CryptoKit
import Darwin
import Foundation
import Security

// MARK: - Lỗi ghi file (kèm errno thật, không báo chung chung)

enum PatchIOError: LocalizedError {
    case containerUnavailable(bundleID: String, detail: String)
    case targetDirectoryMissing(relativeDirectory: String, containerRoot: String)
    case targetDirectoryEmpty(relativeDirectory: String)
    case targetFileMissing(relativePath: String, entries: [String])
    case targetIsDirectory(String)
    case openFailed(path: String, code: Int32)
    case createFailed(path: String, code: Int32)
    case writeFailed(path: String, code: Int32, written: Int)
    case readBackFailed(String)
    case verificationFailed(path: String, expected: String, actual: String, written: Int, expectedBytes: Int)
    case noOriginalBackup(String)

    static func errnoText(_ code: Int32) -> String {
        let text = String(cString: strerror(code))
        return "errno \(code) (\(text))"
    }

    var errorDescription: String? {
        switch self {
        case .containerUnavailable(let bundleID, let detail):
            return "Không mở được data container của \(bundleID).\nChi tiết: \(detail)"
        case .targetDirectoryMissing(let relativeDirectory, let containerRoot):
            return "Không thấy thư mục đích trong game: \(relativeDirectory)\n(container: \(containerRoot))\nGame chưa tải asset này, hoặc đường dẫn trong gói patch không khớp bản game đang cài."
        case .targetDirectoryEmpty(let relativeDirectory):
            return "Thư mục đích đang trống: \(relativeDirectory)\nGame chưa tải asset — mở game vào phần nhân vật một lần rồi thử lại."
        case .targetFileMissing(let relativePath, let entries):
            let sample = entries.isEmpty ? "(trống)" : entries.joined(separator: ", ")
            return "Không thấy file đích: \(relativePath)\nTrong thư mục đó đang có: \(sample)"
        case .targetIsDirectory(let path):
            return "Đích là thư mục, không phải file: \(path)"
        case .openFailed(let path, let code):
            return "Không mở được file để ghi: \(path)\n\(Self.errnoText(code))"
        case .createFailed(let path, let code):
            return "Không tạo được file trong container game: \(path)\n\(Self.errnoText(code))"
        case .writeFailed(let path, let code, let written):
            return "Ghi dở dang \(written) byte vào \(path)\n\(Self.errnoText(code))"
        case .readBackFailed(let path):
            return "Đã ghi nhưng không đọc lại được \(path) để xác minh."
        case .verificationFailed(let path, let expected, let actual, let written, let expectedBytes):
            return "SHA-256 không khớp sau khi ghi \(path)\n(đọc lại \(written)/\(expectedBytes) byte: \(expected.prefix(16))… ≠ \(actual.prefix(16))…)"
        case .noOriginalBackup(let path):
            return "Không có bản gốc để khôi phục: \(path)"
        }
    }
}

// MARK: - Cấp quyền ghi vào đường dẫn ngoài sandbox (bad_query)

final class SandboxGrant {
    let path: String
    let handle: Int64
    let isGroupVariant: Bool

    init(path: String, handle: Int64, isGroupVariant: Bool) {
        self.path = path
        self.handle = handle
        self.isGroupVariant = isGroupVariant
    }

    var isActive: Bool { handle >= 0 }

    var label: String {
        "handle \(handle)\(isGroupVariant ? " (group)" : "")"
    }

    func release() {
        if handle >= 0 {
            bad_query_release(handle)
        }
    }

    /// Xin sandbox extension read-write cho đúng đường dẫn này.
    /// handle >= 0 là đã cấp quyền; < 0 là bị từ chối (giá trị âm cho biết bước nào hỏng).
    static func grant(path: String, isGroupVariant: Bool = false) -> SandboxGrant {
        let canonical = PatchPathValidator
            .canonicalFileURL(URL(fileURLWithPath: path))
            .path

        // iOS 17–18: sau sandbox_escape tiến trình đã ra khỏi sandbox nên
        // `open()/write()` ghi thẳng được — không cần (và không nên chờ) XPC
        // cấp extension. Trả handle -1 = "không cần xin", chỗ gọi bỏ qua.
        let major = ProcessInfo.processInfo.operatingSystemVersion.majorVersion
        guard ExploitSupportPolicy.requiresSandboxEscape(major: major) else {
            return SandboxGrant(path: canonical, handle: -1, isGroupVariant: isGroupVariant)
        }

        var buffer = canonical.utf8CString.map { Int8($0) }
        let handle = bad_query(&buffer, true, nil, isGroupVariant)
        return SandboxGrant(path: canonical, handle: handle, isGroupVariant: isGroupVariant)
    }

    /// Thử cả hai biến thể (thường / group) — bản iOS khác nhau nhận một trong hai.
    static func grantSet(path: String) -> [SandboxGrant] {
        [
            grant(path: path, isGroupVariant: false),
            grant(path: path, isGroupVariant: true)
        ]
    }
}

// MARK: - Tìm data container của game

enum GameContainerLocator {
    private static let lock = NSLock()
    private static var cache: [String: URL] = [:]
    private static var lastDetail: [String: String] = [:]

    static func invalidateCache() {
        lock.lock()
        cache.removeAll()
        lastDetail.removeAll()
        lock.unlock()
    }

    static func cachedDetail(for bundleID: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return lastDetail[bundleID]
    }

    private static func store(_ url: URL, detail: String, bundleID: String) {
        lock.lock()
        cache[bundleID] = url
        lastDetail[bundleID] = detail
        lock.unlock()
    }

    static func containerURL(for bundleID: String) throws -> URL {
        let identifier = try PatchPathValidator.canonicalBundleIdentifier(bundleID)

        lock.lock()
        let cached = cache[identifier]
        lock.unlock()
        if let cached, FileManager.default.fileExists(atPath: cached.path) {
            return cached
        }

        var details: [String] = []

        // 1) MCM (container manager) — đường chuẩn.
        var mcmError: NSString?
        if let path = MCMActivateContainerPath(2, identifier, false, &mcmError), !path.isEmpty {
            let canonical = PatchPathValidator.canonicalFileURL(
                URL(fileURLWithPath: path, isDirectory: true)
            )
            details.append("MCM=\(canonical.path)")
            if FileManager.default.fileExists(atPath: canonical.path) {
                store(canonical, detail: details.joined(separator: " | "), bundleID: identifier)
                return canonical
            }
            details.append("MCM trả path nhưng không tồn tại")
        } else {
            details.append("MCM lỗi: \(mcmError.map(String.init) ?? "nil")")
        }

        // 2) Quét thư mục container trên máy, đọc metadata để khớp bundle id.
        if let found = filesystemContainer(for: identifier, details: &details) {
            store(found, detail: details.joined(separator: " | "), bundleID: identifier)
            return found
        }

        throw PatchIOError.containerUnavailable(
            bundleID: identifier,
            detail: details.joined(separator: " | ")
        )
    }

    private static func filesystemContainer(
        for identifier: String,
        details: inout [String]
    ) -> URL? {
        let roots = [
            "/var/mobile/Containers/Data/Application",
            "/private/var/mobile/Containers/Data/Application"
        ]
        var seen = Set<String>()
        for root in roots {
            let canonicalRoot = PatchPathValidator
                .canonicalFileURL(URL(fileURLWithPath: root, isDirectory: true))
                .path
            guard seen.insert(canonicalRoot).inserted else { continue }
            guard FileManager.default.fileExists(atPath: canonicalRoot) else {
                details.append("không có \(canonicalRoot)")
                continue
            }

            var directories = ContainerStore.enumerateDirectoriesWithTraversalGrant(path: canonicalRoot)
            if directories.isEmpty {
                directories = ContainerStore.enumerateDirectories(path: canonicalRoot)
            }
            details.append("quét \(canonicalRoot): \(directories.count) container")

            for directory in directories.prefix(6_000) {
                let uuid = (directory as NSString).lastPathComponent
                guard UUID(uuidString: uuid) != nil else { continue }
                let metadataPath = ContainerStore.metadataPath(for: directory)
                let grant = SandboxGrant.grant(path: metadataPath)
                let metadata = ContainerStore.readContainerMetadata(containerPath: directory)
                if grant.isActive { grant.release() }
                guard let metadata, metadata.bundleID == identifier else { continue }
                details.append("khớp metadata: \(directory)")
                return PatchPathValidator.canonicalFileURL(
                    URL(fileURLWithPath: directory, isDirectory: true)
                )
            }
        }
        return nil
    }
}

// MARK: - Tìm đúng file đích trong container

struct PatchTargetResolution {
    let targets: [URL]
    let warnings: [String]
}

enum PatchTargetResolver {

    /// Bỏ hậu tố " 2", " 3", " (1)", " copy" mà hệ thống file tự thêm khi trùng tên.
    static func withoutDuplicateSuffix(_ relativePath: String) -> String? {
        var components = relativePath.split(separator: "/").map(String.init)
        guard !components.isEmpty else { return nil }
        var last = components[components.count - 1]
        let original = last

        let patterns = [
            "^(.*)\\s\\(\\d+\\)$",   // "abc (1)"
            "^(.*)\\s+cop(y|ie)(\\s\\d+)?$", // "abc copy", "abc copy 2"
            "^(.*)\\s+\\d+$"          // "abc 2"
        ]
        for pattern in patterns {
            if let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]),
               let match = regex.firstMatch(
                   in: last,
                   range: NSRange(last.startIndex..., in: last)
               ),
               match.numberOfRanges > 1,
               let range = Range(match.range(at: 1), in: last) {
                let stripped = String(last[range]).trimmingCharacters(in: .whitespaces)
                if !stripped.isEmpty {
                    last = stripped
                    break
                }
            }
        }

        guard last != original else { return nil }
        components[components.count - 1] = last
        return components.joined(separator: "/")
    }
    static func resolve(
        relativePath: String,
        containerRoot: URL,
        fileManager: FileManager = .default,
        allowCreateMissing: Bool = false
    ) throws -> PatchTargetResolution {
        let relative = try PatchPathValidator.canonicalRelativePath(relativePath)
        let root = PatchPathValidator.canonicalFileURL(containerRoot)
        let exact = try PatchPathValidator.resolveContainedTargetURL(
            relativePath: relative,
            containerRoot: root
        )

        if fileManager.fileExists(atPath: exact.path) {
            return PatchTargetResolution(targets: [exact], warnings: [])
        }

        // Tên trong gói patch có thể dính hậu tố do trình quản lý file thêm vào khi
        // tải/nhân bản: "…~3D 2", "… (1)", "… copy". Bản thân game **không** có file
        // tên như vậy, nên phải bỏ hậu tố rồi tìm lại bản chính — đây chính là lý do
        // có patch bật lên là báo lỗi dù file nằm ngay đó.
        if let cleaned = PatchTargetResolver.withoutDuplicateSuffix(relative),
           cleaned != relative,
           let candidate = try? PatchPathValidator.resolveContainedTargetURL(
               relativePath: cleaned,
               containerRoot: root
           ),
           fileManager.fileExists(atPath: candidate.path) {
            return PatchTargetResolution(
                targets: [candidate],
                warnings: ["Gói patch ghi tên file kèm hậu tố sao chép → đã ghi vào bản chính: \(candidate.lastPathComponent)"]
            )
        }

        let directory = exact.deletingLastPathComponent()
        guard fileManager.fileExists(atPath: directory.path) else {
            if allowCreateMissing {
                return PatchTargetResolution(targets: [exact], warnings: [])
            }
            let relativeDirectory = relative
                .split(separator: "/")
                .dropLast()
                .joined(separator: "/")
            throw PatchIOError.targetDirectoryMissing(
                relativeDirectory: relativeDirectory.isEmpty ? "(gốc container)" : relativeDirectory,
                containerRoot: root.path
            )
        }

        let names = (try? fileManager.contentsOfDirectory(atPath: directory.path)) ?? []
        guard !names.isEmpty else {
            if allowCreateMissing {
                return PatchTargetResolution(targets: [exact], warnings: [])
            }
            let relativeDirectory = directory.path.replacingOccurrences(
                of: root.path + "/",
                with: ""
            )
            throw PatchIOError.targetDirectoryEmpty(relativeDirectory: relativeDirectory)
        }

        let wanted = exact.lastPathComponent
        // Tên trên iOS đôi khi lưu "=" thành "~3D" hoặc "%3D".
        func normalized(_ value: String) -> String {
            value
                .replacingOccurrences(of: "%3D", with: "~3D")
                .replacingOccurrences(of: "=", with: "~3D")
        }

        var warnings: [String] = []
        var candidates: [String] = []

        if names.contains(wanted) {
            candidates = [wanted]
        } else if let near = names.first(where: { normalized($0) == normalized(wanted) }) {
            candidates = [near]
            warnings.append("Tên file trong game khác gói patch: \(wanted) → \(near)")
        } else {
            let stem = wanted.split(separator: ".").first.map(String.init) ?? wanted
            let family = names.filter { name in
                guard !name.hasPrefix("."), name.hasPrefix(stem) else { return false }
                let full = (directory.path as NSString).appendingPathComponent(name)
                var isDirectory: ObjCBool = false
                guard fileManager.fileExists(atPath: full, isDirectory: &isDirectory),
                      !isDirectory.boolValue else { return false }
                let attributes = try? fileManager.attributesOfItem(atPath: full)
                let size = (attributes?[.size] as? NSNumber)?.int64Value ?? 0
                return size > 0
            }
            candidates = family
            if !family.isEmpty {
                warnings.append("File đích đổi tên theo bản game, ghi vào: \(family.joined(separator: ", "))")
            }
        }

        guard !candidates.isEmpty else {
            if allowCreateMissing {
                return PatchTargetResolution(targets: [exact], warnings: [])
            }
            throw PatchIOError.targetFileMissing(
                relativePath: relative,
                entries: Array(names.prefix(20))
            )
        }

        let targets = candidates.map { directory.appendingPathComponent($0, isDirectory: false) }
        return PatchTargetResolution(targets: targets, warnings: warnings)
    }
}

// MARK: - Ghi file có xác minh

struct PatchWriteOutcome {
    let path: String
    let byteCount: Int
    let sha256: String
    let created: Bool
    let method: String
}

enum VerifiedFileWriter {
    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func readData(at url: URL) -> Data? {
        let descriptor = open(url.path, O_RDONLY | O_CLOEXEC)
        guard descriptor >= 0 else { return nil }
        defer { close(descriptor) }

        var result = Data()
        var buffer = [UInt8](repeating: 0, count: 256 * 1_024)
        while true {
            let read = buffer.withUnsafeMutableBytes { pointer -> Int in
                guard let base = pointer.baseAddress else { return 0 }
                return Darwin.read(descriptor, base, pointer.count)
            }
            if read < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if read == 0 { break }
            result.append(contentsOf: buffer[0..<read])
        }
        return result
    }

    static func fileDigest(at url: URL) -> String? {
        guard let data = readData(at: url) else { return nil }
        return sha256Hex(data)
    }

    static func write(_ data: Data, to target: URL) throws -> PatchWriteOutcome {
        let path = target.path
        let parentURL = target.deletingLastPathComponent()
        let parent = parentURL.path

        // Nếu thư mục cha chưa tồn tại (vd gói đa file như Antiband), tìm thư mục cha
        // gần nhất đã tồn tại để xin quyền sandbox rồi tạo thư mục trung gian.
        var ancestor = parentURL
        while !FileManager.default.fileExists(atPath: ancestor.path) {
            let next = ancestor.deletingLastPathComponent()
            if next.path == ancestor.path { break }
            ancestor = next
        }

        var grants = SandboxGrant.grantSet(path: ancestor.path)
        if !FileManager.default.fileExists(atPath: parent) {
            try? FileManager.default.createDirectory(
                at: parentURL,
                withIntermediateDirectories: true
            )
        }
        if ancestor.path != parent {
            grants.append(contentsOf: SandboxGrant.grantSet(path: parent))
        }
        grants.append(contentsOf: SandboxGrant.grantSet(path: path))
        defer {
            for grant in grants {
                if grant.isActive { grant.release() }
            }
        }

        var info = stat()
        let existed = stat(path, &info) == 0
        let fileType = info.st_mode & mode_t(S_IFMT)
        if existed, fileType == mode_t(S_IFDIR) {
            throw PatchIOError.targetIsDirectory(path)
        }
        let mode: mode_t = existed ? (info.st_mode & 0o7777) : 0o644

        var method = ""
        var created = false

        // 1) Ưu tiên ghi atomic: file tạm cùng thư mục rồi rename.
        let staging = (parent as NSString)
            .appendingPathComponent(".3105write-\(UUID().uuidString)")
        if let descriptor = createDescriptor(at: staging, mode: 0o600) {
            var succeeded = false
            defer {
                close(descriptor)
                if !succeeded { unlink(staging) }
            }
            do {
                try writeAll(descriptor, data: data, path: staging)
                if existed { _ = chmod(staging, mode) }
                if rename(staging, path) == 0 {
                    succeeded = true
                    method = "atomic-rename"
                    created = !existed
                    return try verify(target: target, data: data, created: created, method: method)
                }
            } catch {
                // rơi xuống ghi trực tiếp
            }
        }

        // 2) Ghi trực tiếp vào file đang có (chỉ cần quyền trên file, không cần quyền trên thư mục).
        if existed {
            let descriptor = open(path, O_WRONLY | O_CLOEXEC)
            guard descriptor >= 0 else {
                throw PatchIOError.openFailed(path: path, code: errno)
            }
            defer { close(descriptor) }
            try writeAll(descriptor, data: data, path: path)
            _ = ftruncate(descriptor, off_t(data.count))
            fsync(descriptor)
            return try verify(target: target, data: data, created: false, method: "direct-fd")
        }

        // 3) File chưa có: tạo mới.
        guard let descriptor = createDescriptor(at: path, mode: mode) else {
            throw PatchIOError.createFailed(path: path, code: errno)
        }
        defer { close(descriptor) }
        try writeAll(descriptor, data: data, path: path)
        fsync(descriptor)
        return try verify(target: target, data: data, created: true, method: "create-fd")
    }

    private static func verify(
        target: URL,
        data: Data,
        created: Bool,
        method: String
    ) throws -> PatchWriteOutcome {
        guard let readBack = readData(at: target) else {
            throw PatchIOError.readBackFailed(target.path)
        }
        let expected = sha256Hex(data)
        let actual = sha256Hex(readBack)
        guard actual == expected else {
            throw PatchIOError.verificationFailed(
                path: target.path,
                expected: expected,
                actual: actual,
                written: readBack.count,
                expectedBytes: data.count
            )
        }
        return PatchWriteOutcome(
            path: target.path,
            byteCount: data.count,
            sha256: expected,
            created: created,
            method: method
        )
    }

    private static func createDescriptor(at path: String, mode: mode_t) -> Int32? {
        let descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode)
        return descriptor >= 0 ? descriptor : nil
    }

    private static func writeAll(_ descriptor: Int32, data: Data, path: String) throws {
        guard !data.isEmpty else { return }
        var offset = 0
        let total = data.count
        try data.withUnsafeBytes { (pointer: UnsafeRawBufferPointer) in
            guard let base = pointer.baseAddress else { return }
            while offset < total {
                let written = Darwin.write(
                    descriptor,
                    base.advanced(by: offset),
                    total - offset
                )
                if written < 0 {
                    if errno == EINTR { continue }
                    throw PatchIOError.writeFailed(path: path, code: errno, written: offset)
                }
                if written == 0 { break }
                offset += written
            }
        }
        guard offset == total else {
            throw PatchIOError.writeFailed(path: path, code: EIO, written: offset)
        }
    }
}

// MARK: - Kết quả áp patch (để giao diện báo đúng)

struct PatchApplyReport {
    let definitionID: String
    let displayName: String
    let containerPath: String
    let outcomes: [PatchWriteOutcome]
    let warnings: [String]

    var byteCount: Int {
        outcomes.reduce(0) { $0 + $1.byteCount }
    }

    var digestShort: String {
        String((outcomes.first?.sha256 ?? "").prefix(16))
    }

    /// Dòng kết quả NGẮN: trên máy chỉ hiện 1 câu, không đổ chi tiết kỹ thuật.
    /// Muốn xem chi tiết thì bấm nút ống nghe (chẩn đoán) cạnh công tắc.
    var summaryLines: [String] {
        ["Đã ghi \(byteCount) byte • SHA-256 khớp"]
    }

    /// Chi tiết kỹ thuật (chỉ dùng cho nút "Sao chép kết quả" / log).
    var detailLines: [String] {
        var lines: [String] = []
        for outcome in outcomes {
            let name = (outcome.path as NSString).lastPathComponent
            lines.append("\(name) • \(outcome.byteCount) byte • SHA-256 \(String(outcome.sha256.prefix(16)))…")
        }
        if !warnings.isEmpty {
            lines.append(contentsOf: warnings)
        }
        return lines
    }
}

// MARK: - Engine chính

/// Áp / gỡ patch nhúng sẵn trong app vào đúng data container của Free Fire VN.
///
/// Nguyên tắc:
/// - Đường dẫn đích lấy từ chính file patch (`PatchRule.relativePath`).
/// - Mở container bằng MCM, nếu MCM bị chặn thì quét container trên máy và khớp metadata.
/// - Trước khi ghi luôn xin sandbox extension cho thư mục + file đích.
/// - Ghi xong đọc lại bằng fd mới và so SHA-256; khớp mới báo thành công.
enum LocalPatchEngine {

    struct LoadedPatch {
        let project: PatchProject
        let isPasswordProtected: Bool
    }

    /// Thông tin nhẹ của một patch, dùng cho danh sách trên giao diện.
    struct PatchInfo: Equatable {
        let fileName: String
        let displayName: String
        let summary: String
        let sizeBytes: Int64
        let ruleCount: Int
        let targetPath: String
        let bundleID: String
        let isPasswordProtected: Bool
        let isReadable: Bool
    }

    private static let infoLock = NSLock()
    private static var infoCache: [String: PatchInfo] = [:]

    static func invalidateInfoCache() {
        infoLock.lock()
        infoCache = [:]
        infoLock.unlock()
    }

    static func cachedInfo(for definition: LocalPatchDefinition) -> PatchInfo? {
        infoLock.lock()
        defer { infoLock.unlock() }
        return infoCache[definition.id]
    }

    private static func storeInfo(_ info: PatchInfo, for definition: LocalPatchDefinition) {
        infoLock.lock()
        infoCache[definition.id] = info
        infoLock.unlock()
    }

    static func info(for definition: LocalPatchDefinition) throws -> PatchInfo {
        if let cached = cachedInfo(for: definition) {
            return cached
        }

        let data = try packageData(for: definition)
        let summary = try PatchPackageCodec.inspect(data)

        var ruleCount = 0
        var targetPath = ""
        var bundleID = definition.game.rawValue
        var readable = false

        if !summary.isPasswordProtected,
           let decoded = try? PatchPackageCodec.decode(data, password: nil) {
            ruleCount = decoded.project.rules.count
            targetPath = decoded.project.rules.first?.relativePath ?? ""
            bundleID = decoded.project.rules.first?.bundleID ?? bundleID
            readable = true
        }

        let info = PatchInfo(
            fileName: definition.fileName,
            displayName: definition.displayName,
            summary: definition.summary,
            sizeBytes: Int64(data.count),
            ruleCount: ruleCount,
            targetPath: targetPath,
            bundleID: bundleID,
            isPasswordProtected: summary.isPasswordProtected,
            isReadable: readable
        )
        storeInfo(info, for: definition)
        return info
    }

    // MARK: - Package

    static func packageData(for definition: LocalPatchDefinition) throws -> Data {
        guard let url = PatchAssetLoader.url(for: definition) else {
            throw PatchDefinitionError.resourceNotFound(definition.fileName)
        }
        // File trong bundle đã bị XOR; giải mã xong mới đưa vào codec.
        return PatchResourceObfuscator.decode(try Data(contentsOf: url))
    }

    static func summary(for definition: LocalPatchDefinition) throws -> PatchPackageSummary {
        try PatchPackageCodec.inspect(packageData(for: definition))
    }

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
        try GameContainerLocator.containerURL(for: bundleID)
    }

    // MARK: - Apply / Restore

    static func isApplied(_ definition: LocalPatchDefinition) -> Bool {
        receipt(for: definition) != nil
    }

    /// Đọc trực tiếp file trong container game xem đã đúng nội dung replacement chưa.
    static func contentMatchesReplacement(_ definition: LocalPatchDefinition) -> Bool {
        guard let data = try? packageData(for: definition),
              let decoded = try? PatchPackageCodec.decode(data, password: nil),
              !decoded.project.rules.isEmpty,
              let container = try? containerURL(for: definition.game.rawValue)
        else {
            return false
        }

        for rule in decoded.project.rules {
            guard let resolution = try? PatchTargetResolver.resolve(
                relativePath: rule.relativePath,
                containerRoot: container
            ), !resolution.targets.isEmpty else {
                return false
            }
            let expected = VerifiedFileWriter.sha256Hex(rule.replacementData)
            let allMatch = resolution.targets.allSatisfy {
                VerifiedFileWriter.fileDigest(at: $0) == expected
            }
            if !allMatch {
                return false
            }
        }
        return true
    }


    /// Các file thật trong container game mà patch này sẽ ghi vào (hỗ trợ cả gói nhiều rule).
    static func resolvedTargetPaths(for definition: LocalPatchDefinition) -> Set<String> {
        guard let data = try? packageData(for: definition),
              let decoded = try? PatchPackageCodec.decode(data, password: nil),
              !decoded.project.rules.isEmpty,
              let container = try? containerURL(for: definition.game.rawValue)
        else {
            return []
        }
        let allowCreate = decoded.project.rules.count > 1
        var paths = Set<String>()
        for rule in decoded.project.rules {
            if let resolution = try? PatchTargetResolver.resolve(
                relativePath: rule.relativePath,
                containerRoot: container,
                allowCreateMissing: allowCreate
            ) {
                for target in resolution.targets {
                    paths.insert(target.path)
                }
            }
        }
        return paths
    }

    @discardableResult
    static func apply(
        _ definition: LocalPatchDefinition,
        password: String? = nil
    ) throws -> PatchApplyReport {
        // Cùng một file đích thì mỗi thời điểm chỉ bật 1 patch: bật cái khác phải
        // khôi phục cái đang bật trước đó. Khác file đích (assetindex vs shaders)
        // thì để nguyên, hai nhóm độc lập nhau.
        let myTargets = resolvedTargetPaths(for: definition)
        let activeCandidates = LocalPatchDefinitions.mergedDefinitions(
            for: definition.game,
            manifest: RemotePatchStore.latestManifestSnapshot()
        )
        for other in activeCandidates
        where other.id != definition.id && isApplied(other) {
            let otherTargets = resolvedTargetPaths(for: other)
            let overlaps = myTargets.isEmpty
                || otherTargets.isEmpty
                || !myTargets.isDisjoint(with: otherTargets)
            guard overlaps else { continue }
            _ = try? restore(other)
        }

        let loaded = try load(definition, password: password)
        let bundleID = definition.game.rawValue
        let container = try containerURL(for: bundleID)

        let result = try PatchTransaction.apply(
            project: loaded.project,
            backupRoot: try PatchProjectLibrary.backupRootURL(),
            containerResolver: { try containerURL(for: $0) },
            knownReplacementDigests: knownReplacementDigests(for: definition.game)
        )
        store(result.receipt, for: definition)

        return PatchApplyReport(
            definitionID: definition.id,
            displayName: definition.displayName,
            containerPath: container.path,
            outcomes: result.outcomes,
            warnings: result.warnings
        )
    }

    /// SHA-256 nội dung thay thế của TẤT CẢ patch cùng game.
    ///
    /// Vì cả bộ patch ghi vào **cùng một** file `assetindex.*`, khi bật patch A rồi
    /// bật patch B, file đích đang giữ nội dung của A — không phải bản gốc. Nhận biết
    /// được "đây là bản patch cũ" thì không ghi đè hỏng bản gốc và vẫn khôi phục sạch.
    static func knownReplacementDigests(for game: LocalGameVariant) -> Set<String> {
        var digests: Set<String> = []
        for candidate in LocalPatchDefinitions.mergedDefinitions(
            for: game,
            manifest: RemotePatchStore.latestManifestSnapshot()
        ) {
            guard let data = try? packageData(for: candidate),
                  let decoded = try? PatchPackageCodec.decode(
                      data,
                      password: PatchPasswordStore.load(for: candidate.id)
                  ) else { continue }
            for rule in decoded.project.rules {
                digests.insert(VerifiedFileWriter.sha256Hex(rule.replacementData))
            }
        }
        return digests
    }

    /// Tắt patch. Trả về cảnh báo (rỗng = khôi phục sạch hoàn toàn).
    @discardableResult
    static func restore(_ definition: LocalPatchDefinition) throws -> [String] {
        guard let receipt = receipt(for: definition) else {
            throw PatchPackageError.restoreFailed
        }
        let warnings = try PatchTransaction.restore(
            receipt: receipt,
            containerResolver: { try containerURL(for: $0) }
        )
        removeReceipt(for: definition)
        return warnings
    }

    // MARK: - Chẩn đoán (để nhìn đúng chỗ đang tắc)

    static func diagnostics(for definition: LocalPatchDefinition) -> String {
        var lines: [String] = []
        lines.append("CHẨN ĐOÁN PATCH — \(definition.displayName)")
        lines.append("")

        var project: PatchProject?
        var relativePath = ""

        do {
            let data = try packageData(for: definition)
            lines.append("1) File patch: \(definition.fileName) • \(data.count) byte — OK")
            _ = try PatchPackageCodec.inspect(data)
            let decoded = try PatchPackageCodec.decode(
                data,
                password: PatchPasswordStore.load(for: definition.id)
            )
            project = decoded.project
            relativePath = decoded.project.rules.first?.relativePath ?? ""
            lines.append("2) Giải mã: OK • \(decoded.project.rules.count) rule")
            lines.append("   Đích trong gói: \(relativePath)")
            if let rule = decoded.project.rules.first {
                lines.append("   SHA-256 nội dung patch: \(String(VerifiedFileWriter.sha256Hex(rule.replacementData).prefix(24)))…")
            }
        } catch {
            lines.append("1) File patch / giải mã: LỖI — \(message(for: error))")
            return lines.joined(separator: "\n")
        }

        lines.append("3) MCM khả dụng: \(MCMBridgeAvailable() ? "có" : "KHÔNG (thiếu symbol)")")

        var container: URL?
        do {
            container = try containerURL(for: definition.game.rawValue)
            lines.append("4) Container game: \(container?.path ?? "?")")
            if let detail = GameContainerLocator.cachedDetail(for: definition.game.rawValue) {
                lines.append("   Nguồn: \(detail)")
            }
        } catch {
            lines.append("4) Container game: LỖI — \(message(for: error))")
            return lines.joined(separator: "\n")
        }

        guard let container, project != nil else {
            return lines.joined(separator: "\n")
        }

        let parentRelative = relativePath.split(separator: "/").dropLast().joined(separator: "/")
        let parentPath = (container.path as NSString).appendingPathComponent(parentRelative)
        var isDirectory: ObjCBool = false
        let parentExists = FileManager.default.fileExists(
            atPath: parentPath,
            isDirectory: &isDirectory
        )
        lines.append("5) Thư mục đích tồn tại: \(parentExists ? "có" : "KHÔNG") — \(parentRelative)")
        if parentExists {
            let entries = (try? FileManager.default.contentsOfDirectory(atPath: parentPath)) ?? []
            let matches = entries.filter { $0.hasPrefix("assetindexer") }
            lines.append("   \(entries.count) mục, \(matches.count) file assetindexer")
            if !matches.isEmpty {
                lines.append("   \(matches.prefix(4).joined(separator: ", "))")
            }
        }

        // iOS 17–18 không đi qua bad_query (đã escape sandbox là ghi thẳng được),
        // nên đừng báo "BỊ CHẶN" ở đây — bước 9 mới là phép thử thật.
        let needsExplicitGrant = ExploitSupportPolicy.requiresSandboxEscape(
            major: ProcessInfo.processInfo.operatingSystemVersion.majorVersion
        )
        let directoryGrants = SandboxGrant.grantSet(path: parentPath)
        let directoryGrantOK = !needsExplicitGrant || directoryGrants.contains { $0.isActive }
        lines.append("6) Cấp quyền thư mục: \(directoryGrantOK ? "OK" : "BỊ CHẶN") [\(directoryGrants.map { $0.label }.joined(separator: ", "))]")

        var target: URL?
        do {
            let resolution = try PatchTargetResolver.resolve(
                relativePath: relativePath,
                containerRoot: container
            )
            target = resolution.targets.first
            lines.append("7) File đích: \(resolution.targets.count) bản sao")
            for item in resolution.targets {
                let attributes = try? FileManager.default.attributesOfItem(atPath: item.path)
                let size = (attributes?[.size] as? NSNumber)?.int64Value ?? 0
                let digest = VerifiedFileWriter.fileDigest(at: item)
                lines.append("   \((item.path as NSString).lastPathComponent) • \(size) byte • sha \(String((digest ?? "nil").prefix(12)))…")
            }
            for warning in resolution.warnings {
                lines.append("   ⚠︎ \(warning)")
            }
        } catch {
            lines.append("7) File đích: LỖI — \(message(for: error))")
        }

        if let target {
            let fileGrants = SandboxGrant.grantSet(path: target.path)
            let fileGrantOK = !needsExplicitGrant || fileGrants.contains { $0.isActive }
            lines.append("8) Cấp quyền file: \(fileGrantOK ? "OK" : "BỊ CHẶN") [\(fileGrants.map { $0.label }.joined(separator: ", "))]")
            let probe = (parentPath as NSString).appendingPathComponent(".3105probe-\(UUID().uuidString)")
            let probeDescriptor = open(probe, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
            if probeDescriptor >= 0 {
                close(probeDescriptor)
                unlink(probe)
                lines.append("9) Ghi thử thư mục: OK")
            } else {
                lines.append("9) Ghi thử thư mục: BỊ CHẶN — \(PatchIOError.errnoText(errno))")
            }
            let fileDescriptor = open(target.path, O_WRONLY | O_CLOEXEC)
            if fileDescriptor >= 0 {
                close(fileDescriptor)
                lines.append("10) Mở file đích để ghi: OK")
            } else {
                lines.append("10) Mở file đích để ghi: BỊ CHẶN — \(PatchIOError.errnoText(errno))")
            }
            for grant in fileGrants where grant.isActive { grant.release() }
        }
        for grant in directoryGrants where grant.isActive { grant.release() }

        lines.append("")
        lines.append("Kết luận: dòng nào báo LỖI / BỊ CHẶN là chỗ đang tắc.")
        return lines.joined(separator: "\n")
    }

    private static func message(for error: Error) -> String {
        if let localized = error as? LocalizedError, let description = localized.errorDescription {
            return description.replacingOccurrences(of: "\n", with: " ")
        }
        return String(describing: error)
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

    private static func store(_ receipt: PatchTransactionReceipt, for definition: LocalPatchDefinition) {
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
