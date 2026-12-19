import CryptoKit
import Darwin
import Foundation

struct PatchTransactionReceipt: Equatable, Identifiable {
    let id: UUID
    let projectID: UUID
    let journalURL: URL
}

struct PatchTransactionResult {
    let receipt: PatchTransactionReceipt
    let containerPath: String
    let outcomes: [PatchWriteOutcome]
    let warnings: [String]
}

/// Áp patch vào container game theo kiểu "transaction":
/// - Bản gốc lưu ở **một kho dùng chung** (`PatchBaseStore`) khoá theo file đích,
///   nên nhiều patch cùng ghi vào `assetindex.*` vẫn không làm mất bản gốc.
/// - Ghi từng file bằng `VerifiedFileWriter` (cấp quyền + đọc lại so SHA-256),
///   ghi tới **tất cả** bản sao của file trong container.
/// - Journal lưu lại danh sách file đã đụng để khôi phục đúng thứ tự.
enum PatchTransaction {

    private struct Entry: Codable {
        let ruleID: UUID
        let bundleID: String
        let relativePath: String
        let targetPath: String
        let originalExisted: Bool
        /// true = lúc bắt đầu đã là nội dung patch, không có bản gốc thật.
        let originalUnknown: Bool
        let replacementDigest: String
    }

    private struct Journal: Codable {
        let schemaVersion: Int
        let transactionID: UUID
        let projectID: UUID
        let createdAt: Date
        var status: String
        var entries: [Entry]
    }

    private static let schemaVersion = 4
    private static let journalFilename = "journal.plist"

    // MARK: - Apply

    static func apply(
        project: PatchProject,
        backupRoot: URL,
        containerResolver: (String) throws -> URL,
        knownReplacementDigests: Set<String> = []
    ) throws -> PatchTransactionResult {
        guard !project.rules.isEmpty,
              project.rules.count <= PatchPackageLimits.maximumRuleCount else {
            throw PatchPackageError.invalidProject
        }

        let fileManager = FileManager.default
        let projectDirectory = backupRoot.appendingPathComponent(
            project.id.uuidString,
            isDirectory: true
        )
        try fileManager.createDirectory(at: projectDirectory, withIntermediateDirectories: true)

        let transactionID = UUID()
        var entries: [Entry] = []
        var outcomes: [PatchWriteOutcome] = []
        var warnings: [String] = []
        var containerPath = ""

        do {
            for rule in project.rules {
                let container = try containerResolver(rule.bundleID)
                if containerPath.isEmpty {
                    containerPath = container.path
                }

                let resolution = try PatchTargetResolver.resolve(
                    relativePath: rule.relativePath,
                    containerRoot: container,
                    allowCreateMissing: project.rules.count > 1
                )
                warnings.append(contentsOf: resolution.warnings)

                let replacementDigest = VerifiedFileWriter.sha256Hex(rule.replacementData)

                for target in resolution.targets {
                    let current = VerifiedFileWriter.readData(at: target)

                    // Lưu bản gốc thật (một lần duy nhất cho mỗi file đích).
                    let base = try PatchBaseStore.captureIfNeeded(
                        target: target,
                        bundleID: rule.bundleID,
                        relativePath: rule.relativePath,
                        current: current,
                        replacementDigest: replacementDigest,
                        knownReplacementDigests: knownReplacementDigests
                    )

                    if base.originalIsUnknown {
                        warnings.append(
                            "File \(target.lastPathComponent) đang là bản patch của app từ trước — không còn bản gốc để quay về."
                        )
                    }

                    // Đã đúng nội dung thì không ghi lại (tránh mtime mới + game cache).
                    if let current,
                       VerifiedFileWriter.sha256Hex(current) == replacementDigest {
                        outcomes.append(
                            PatchWriteOutcome(
                                path: target.path,
                                byteCount: current.count,
                                sha256: replacementDigest,
                                created: false,
                                method: "already-applied"
                            )
                        )
                        continue
                    }

                    let outcome = try VerifiedFileWriter.write(rule.replacementData, to: target)
                    outcomes.append(outcome)

                    entries.append(Entry(
                        ruleID: rule.id,
                        bundleID: rule.bundleID,
                        relativePath: rule.relativePath,
                        targetPath: target.path,
                        originalExisted: base.originalExisted,
                        originalUnknown: base.originalIsUnknown,
                        replacementDigest: replacementDigest
                    ))
                }
            }
        } catch {
            rollback(entries: entries)
            throw error
        }

        let journalURL = projectDirectory.appendingPathComponent(journalFilename)
        let journal = Journal(
            schemaVersion: schemaVersion,
            transactionID: transactionID,
            projectID: project.id,
            createdAt: Date(),
            status: "applied",
            entries: entries
        )
        do {
            try writeJournal(journal, to: journalURL)
        } catch {
            rollback(entries: entries)
            throw PatchPackageError.applyFailed
        }

        return PatchTransactionResult(
            receipt: PatchTransactionReceipt(
                id: transactionID,
                projectID: project.id,
                journalURL: journalURL
            ),
            containerPath: containerPath,
            outcomes: outcomes,
            warnings: warnings
        )
    }

    // MARK: - Rollback / Restore

    /// Trả file về bản gốc đã lưu trong kho chung.
    private static func rollback(entries: [Entry]) {
        for entry in entries.reversed() {
            let target = URL(fileURLWithPath: entry.targetPath)
            let record = PatchBaseStore.record(
                for: target,
                bundleID: entry.bundleID,
                relativePath: entry.relativePath
            )
            guard let record, record.hasOriginal,
                  let data = PatchBaseStore.originalData(for: record) else { continue }
            _ = try? VerifiedFileWriter.write(data, to: target)
        }
    }

    /// Trả file trong game về bản gốc đã lưu.
    ///
    /// Trả về danh sách **cảnh báo** (không ném lỗi) khi không có bản gốc: bản 1.6
    /// ném lỗi ở đây nên bật một patch mới bị chặn luôn vì patch cũ "không khôi
    /// phục được" — đó là lỗi làm patch không vào game.
    static func restore(
        receipt: PatchTransactionReceipt,
        containerResolver: (String) throws -> URL
    ) throws -> [String] {
        var journal = try readJournal(receipt.journalURL)
        guard journal.transactionID == receipt.id,
              journal.projectID == receipt.projectID else {
            throw PatchPackageError.restoreFailed
        }

        var failures: [String] = []
        var warnings: [String] = []

        for entry in journal.entries.reversed() {
            do {
                let container = try containerResolver(entry.bundleID)
                let canonicalContainer = PatchPathValidator.canonicalFileURL(container).path
                let target = PatchPathValidator.canonicalFileURL(
                    URL(fileURLWithPath: entry.targetPath)
                )
                guard target.path.hasPrefix(canonicalContainer + "/") else {
                    throw PatchIOError.noOriginalBackup(entry.targetPath)
                }

                let record = PatchBaseStore.record(
                    for: target,
                    bundleID: entry.bundleID,
                    relativePath: entry.relativePath
                )

                if let record, record.hasOriginal, let data = PatchBaseStore.originalData(for: record) {
                    let parent = target.deletingLastPathComponent()
                    if !FileManager.default.fileExists(atPath: parent.path) {
                        try FileManager.default.createDirectory(
                            at: parent,
                            withIntermediateDirectories: true
                        )
                    }
                    _ = try VerifiedFileWriter.write(data, to: target)
                } else if entry.originalExisted {
                    // Không có bản gốc lưu sẵn (file đã là bản patch từ trước).
                    // KHÔNG ném lỗi: chỉ báo thật để người dùng biết file trong game
                    // vẫn đang là nội dung patch, mở game là game tự đồng bộ lại.
                    warnings.append(
                        "Không có bản gốc lưu sẵn cho \(target.lastPathComponent) — file trong game vẫn giữ nội dung patch, mở game để game tự tải lại."
                    )
                } else {
                    let parentPath = target.deletingLastPathComponent().path
                    let grants = SandboxGrant.grantSet(path: parentPath) + SandboxGrant.grantSet(path: target.path)
                    defer {
                        for grant in grants {
                            if grant.isActive { grant.release() }
                        }
                    }
                    unlink(target.path)
                }
            } catch {
                let detail = (error as? LocalizedError)?.errorDescription ?? String(describing: error)
                failures.append(detail)
            }
        }

        if !failures.isEmpty, failures.count == journal.entries.count {
            throw PatchPackageError.restoreFailed
        }
        warnings.append(contentsOf: failures)

        journal.status = "restored"
        try? writeJournal(journal, to: receipt.journalURL)
        return warnings
    }

    // MARK: - Journal

    static func latestReceipt(
        projectID: UUID,
        backupRoot: URL
    ) -> PatchTransactionReceipt? {
        let directory = backupRoot.appendingPathComponent(projectID.uuidString, isDirectory: true)
        let journalURL = directory.appendingPathComponent(journalFilename)
        guard let journal = try? readJournal(journalURL),
              journal.projectID == projectID,
              journal.status == "applied" else { return nil }
        return PatchTransactionReceipt(
            id: journal.transactionID,
            projectID: journal.projectID,
            journalURL: journalURL
        )
    }

    static func requiredBundleIdentifiers(for receipt: PatchTransactionReceipt) throws -> [String] {
        let journal = try readJournal(receipt.journalURL)
        var seen = Set<String>()
        var result: [String] = []
        for entry in journal.entries where !seen.contains(entry.bundleID) {
            seen.insert(entry.bundleID)
            result.append(entry.bundleID)
        }
        return result
    }

    private static func writeJournal(_ journal: Journal, to url: URL) throws {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        try encoder.encode(journal).write(to: url, options: .atomic)
    }

    private static func readJournal(_ url: URL) throws -> Journal {
        try PropertyListDecoder().decode(Journal.self, from: Data(contentsOf: url))
    }
}
