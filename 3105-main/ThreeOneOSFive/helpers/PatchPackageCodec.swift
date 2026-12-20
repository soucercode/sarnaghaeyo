import CommonCrypto
import CryptoKit
import Foundation
import Security

enum PatchPackageCodec {
    private static let magic = Data("3105PATCH\0".utf8)

    /// Phiên bản envelope mới nhất do app tạo ra.
    private static let currentSchemaVersion = 3

    /// Các phiên bản envelope có thể đọc được.
    /// v1: patch .3105 cũ, AAD "3105PATCH/v1/..."
    /// v3: patch .3106 (Free Fire VN), AAD "3105PATCH/v3/...", có keyAADVersion.
    /// v9: patch .3105 hiện tại (FFVN BODY / ANTENA / NECK) — cùng khung AES-GCM,
    ///     chỉ khác AAD "3105PATCH/v9/payload/<packageID>". Thiếu v9 ở đây thì app
    ///     báo "unsupportedVersion" và không nạp được 3 file patch mới.
    private static let supportedSchemaVersions: Set<Int> = [1, 3, 9]

    private struct Envelope: Codable {
        let schemaVersion: Int
        let keyAADVersion: Int?
        let packageID: UUID
        let isPasswordProtected: Bool
        let kdfSalt: Data?
        let kdfIterations: Int?
        let wrappedContentKey: Data?
        let publicContentKey: Data?
        let keyFingerprint: Data
        let encryptedPayload: Data
    }

    private struct Payload: Codable {
        let project: PatchProject
        let replacementDigests: [String: Data]
        /// Absent when decoding packages created before per-rule original files existed.
        let originalDigests: [String: Data]?
    }

    static func encodeNew(
        project: PatchProject,
        password: String?,
        kdfIterations: Int = PatchPackageLimits.defaultKDFIterations
    ) throws -> EncodedPatchPackage {
        try validate(project)
        let contentKey = try randomData(count: 32)
        let protected = !(password ?? "").isEmpty
        let salt: Data?
        let iterations: Int?
        let wrappedKey: Data?
        let publicKey: Data?

        if protected {
            guard let password, password.utf8.count <= PatchPackageLimits.maximumPasswordBytes,
                  kdfIterations >= PatchPackageLimits.minimumKDFIterations,
                  kdfIterations <= PatchPackageLimits.maximumKDFIterations
            else {
                throw PatchPackageError.invalidProject
            }
            salt = try randomData(count: 16)
            iterations = kdfIterations
            let wrappingKey = try deriveKey(password: password, salt: salt!, iterations: kdfIterations)
            wrappedKey = try seal(
                contentKey,
                key: wrappingKey,
                aad: keyAAD(for: project.id, version: currentSchemaVersion)
            )
            publicKey = nil
        } else {
            salt = nil
            iterations = nil
            wrappedKey = nil
            publicKey = contentKey
        }

        let envelope = try makeEnvelope(
            project: project,
            contentKey: contentKey,
            isPasswordProtected: protected,
            kdfSalt: salt,
            kdfIterations: iterations,
            wrappedContentKey: wrappedKey,
            publicContentKey: publicKey,
            schemaVersion: currentSchemaVersion,
            keyAADVersion: currentSchemaVersion
        )
        return EncodedPatchPackage(data: try serialize(envelope), contentKey: contentKey)
    }

    static func inspect(_ data: Data) throws -> PatchPackageSummary {
        let envelope = try parseEnvelope(data)
        return PatchPackageSummary(
            packageID: envelope.packageID,
            isPasswordProtected: envelope.isPasswordProtected,
            keyFingerprint: envelope.keyFingerprint
        )
    }

    static func decode(_ data: Data, password: String?) throws -> DecodedPatchPackage {
        do {
            let envelope = try parseEnvelope(data)
            let contentKey: Data
            if envelope.isPasswordProtected {
                guard let password,
                      !password.isEmpty,
                      password.utf8.count <= PatchPackageLimits.maximumPasswordBytes,
                      let salt = envelope.kdfSalt,
                      let iterations = envelope.kdfIterations,
                      let wrappedKey = envelope.wrappedContentKey
                else {
                    throw PatchPackageError.invalidPasswordOrCorruptedPackage
                }
                let wrappingKey = try deriveKey(password: password, salt: salt, iterations: iterations)
                // Một số bản patch v3 có thể dùng AAD khác nhau cho khoá.
                // Thử lần lượt các biến thể trước khi kết luận sai mật khẩu.
                let keyAADs = [
                    keyAAD(for: envelope.packageID, version: aadVersion(for: envelope)),
                    keyAAD(for: envelope.packageID, version: 3),
                    keyAAD(for: envelope.packageID, version: 1),
                    payloadAAD(for: envelope.packageID, version: 3)
                ]
                var unwrapped: Data?
                for aad in keyAADs {
                    if let candidate = try? open(wrappedKey, key: wrappingKey, aad: aad) {
                        unwrapped = candidate
                        break
                    }
                }
                guard let unwrapped else {
                    throw PatchPackageError.invalidPasswordOrCorruptedPackage
                }
                contentKey = unwrapped
            } else {
                guard let storedKey = envelope.publicContentKey else {
                    throw PatchPackageError.invalidPasswordOrCorruptedPackage
                }
                contentKey = storedKey
            }
            return try decode(envelope: envelope, contentKey: contentKey)
        } catch let error as PatchPackageError {
            switch error {
            case .unsupportedFormat, .unsupportedVersion, .sizeLimitExceeded:
                throw error
            default:
                throw PatchPackageError.invalidPasswordOrCorruptedPackage
            }
        } catch {
            throw PatchPackageError.invalidPasswordOrCorruptedPackage
        }
    }

    static func decode(_ data: Data, contentKey: Data) throws -> DecodedPatchPackage {
        do {
            let envelope = try parseEnvelope(data)
            return try decode(envelope: envelope, contentKey: contentKey)
        } catch let error as PatchPackageError {
            switch error {
            case .unsupportedFormat, .unsupportedVersion, .sizeLimitExceeded:
                throw error
            default:
                throw PatchPackageError.invalidPasswordOrCorruptedPackage
            }
        } catch {
            throw PatchPackageError.invalidPasswordOrCorruptedPackage
        }
    }

    static func update(
        _ originalData: Data,
        project: PatchProject,
        contentKey: Data
    ) throws -> Data {
        let oldEnvelope = try parseEnvelope(originalData)
        guard project.id == oldEnvelope.packageID,
              fingerprint(contentKey) == oldEnvelope.keyFingerprint
        else {
            throw PatchPackageError.invalidPasswordOrCorruptedPackage
        }
        try validate(project)
        let envelope = try makeEnvelope(
            project: project,
            contentKey: contentKey,
            isPasswordProtected: oldEnvelope.isPasswordProtected,
            kdfSalt: oldEnvelope.kdfSalt,
            kdfIterations: oldEnvelope.kdfIterations,
            wrappedContentKey: oldEnvelope.wrappedContentKey,
            publicContentKey: oldEnvelope.publicContentKey,
            schemaVersion: oldEnvelope.schemaVersion,
            keyAADVersion: oldEnvelope.keyAADVersion
        )
        return try serialize(envelope)
    }

    private static func makeEnvelope(
        project: PatchProject,
        contentKey: Data,
        isPasswordProtected: Bool,
        kdfSalt: Data?,
        kdfIterations: Int?,
        wrappedContentKey: Data?,
        publicContentKey: Data?,
        schemaVersion: Int,
        keyAADVersion: Int?
    ) throws -> Envelope {
        let digests = Dictionary(uniqueKeysWithValues: project.rules.map {
            ($0.id.uuidString, Data(SHA256.hash(data: $0.replacementData)))
        })
        let originalDigests = Dictionary(uniqueKeysWithValues: project.rules.compactMap { rule -> (String, Data)? in
            guard let originalData = rule.originalData else { return nil }
            return (rule.id.uuidString, Data(SHA256.hash(data: originalData)))
        })
        let payload = Payload(project: project, replacementDigests: digests, originalDigests: originalDigests)
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        let payloadData = try encoder.encode(payload)
        let aadVersionValue = keyAADVersion ?? schemaVersion
        let encryptedPayload = try seal(
            payloadData,
            key: contentKey,
            aad: payloadAAD(for: project.id, version: aadVersionValue)
        )

        return Envelope(
            schemaVersion: schemaVersion,
            keyAADVersion: keyAADVersion,
            packageID: project.id,
            isPasswordProtected: isPasswordProtected,
            kdfSalt: kdfSalt,
            kdfIterations: kdfIterations,
            wrappedContentKey: wrappedContentKey,
            publicContentKey: publicContentKey,
            keyFingerprint: fingerprint(contentKey),
            encryptedPayload: encryptedPayload
        )
    }

    private static func decode(envelope: Envelope, contentKey: Data) throws -> DecodedPatchPackage {
        guard contentKey.count == 32 else {
            throw PatchPackageError.invalidPasswordOrCorruptedPackage
        }
        // AES-GCM vẫn xác thực đúng khoá; kiểm tra fingerprint chỉ mang tính bổ sung
        // và được phép khác nhau giữa các phiên bản envelope.
        let contentAADs = [
            payloadAAD(for: envelope.packageID, version: aadVersion(for: envelope)),
            payloadAAD(for: envelope.packageID, version: 3),
            payloadAAD(for: envelope.packageID, version: 1)
        ]
        var decryptedPayload: Data?
        for aad in contentAADs {
            if let candidate = try? open(envelope.encryptedPayload, key: contentKey, aad: aad) {
                decryptedPayload = candidate
                break
            }
        }
        guard let payloadData = decryptedPayload else {
            throw PatchPackageError.invalidPasswordOrCorruptedPackage
        }
        let decoder = PropertyListDecoder()
        let payload = try decoder.decode(Payload.self, from: payloadData)
        guard payload.project.id == envelope.packageID else {
            throw PatchPackageError.invalidPasswordOrCorruptedPackage
        }
        try validate(payload.project)
        guard payload.replacementDigests.count == payload.project.rules.count else {
            throw PatchPackageError.invalidPasswordOrCorruptedPackage
        }
        let originalDigests = payload.originalDigests ?? [:]
        for rule in payload.project.rules {
            let actual = Data(SHA256.hash(data: rule.replacementData))
            guard payload.replacementDigests[rule.id.uuidString] == actual else {
                throw PatchPackageError.invalidPasswordOrCorruptedPackage
            }
            if let originalData = rule.originalData {
                let actualOriginal = Data(SHA256.hash(data: originalData))
                guard originalDigests[rule.id.uuidString] == actualOriginal else {
                    throw PatchPackageError.invalidPasswordOrCorruptedPackage
                }
            }
        }
        return DecodedPatchPackage(project: payload.project, contentKey: contentKey)
    }

    static func validate(_ project: PatchProject) throws {
        let name = project.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name.utf8.count <= 120, !project.rules.isEmpty else {
            throw PatchPackageError.invalidProject
        }
        guard project.rules.count <= PatchPackageLimits.maximumRuleCount else {
            throw PatchPackageError.sizeLimitExceeded
        }

        var targets = Set<String>()
        var ruleIDs = Set<UUID>()
        var totalBytes = 0
        for rule in project.rules {
            let bundleID = try PatchPathValidator.canonicalBundleIdentifier(rule.bundleID)
            let relativePath = try PatchPathValidator.canonicalRelativePath(rule.relativePath)
            guard bundleID == rule.bundleID,
                  relativePath == rule.relativePath,
                  ruleIDs.insert(rule.id).inserted,
                  !rule.replacementFilename.isEmpty,
                  rule.replacementFilename.utf8.count <= 255,
                  !rule.replacementFilename.contains("/"),
                  !rule.replacementFilename.contains("\\"),
                  !rule.replacementFilename.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
            else {
                throw PatchPackageError.invalidProject
            }
            guard rule.replacementData.count <= PatchPackageLimits.maximumReplacementBytes else {
                throw PatchPackageError.sizeLimitExceeded
            }
            if let originalData = rule.originalData {
                guard originalData.count <= PatchPackageLimits.maximumReplacementBytes else {
                    throw PatchPackageError.sizeLimitExceeded
                }
            }
            let targetKey = bundleID + "\0" + relativePath
            guard targets.insert(targetKey).inserted else {
                throw PatchPackageError.duplicateTarget
            }
            let ruleBytes = rule.replacementData.count + (rule.originalData?.count ?? 0)
            let (nextTotal, overflow) = totalBytes.addingReportingOverflow(ruleBytes)
            guard !overflow, nextTotal <= PatchPackageLimits.maximumTotalReplacementBytes else {
                throw PatchPackageError.sizeLimitExceeded
            }
            totalBytes = nextTotal
        }
    }

    private static func parseEnvelope(_ data: Data) throws -> Envelope {
        guard data.count <= PatchPackageLimits.maximumPackageBytes,
              data.count > magic.count,
              data.prefix(magic.count) == magic
        else {
            if data.count > PatchPackageLimits.maximumPackageBytes {
                throw PatchPackageError.sizeLimitExceeded
            }
            throw PatchPackageError.unsupportedFormat
        }
        let encoded = data.dropFirst(magic.count)
        let envelope: Envelope
        do {
            envelope = try PropertyListDecoder().decode(Envelope.self, from: Data(encoded))
        } catch {
            throw PatchPackageError.invalidPasswordOrCorruptedPackage
        }
        guard supportedSchemaVersions.contains(envelope.schemaVersion) else {
            throw PatchPackageError.unsupportedVersion
        }
        guard envelope.keyFingerprint.count == 32,
              envelope.encryptedPayload.count >= 28
        else {
            throw PatchPackageError.invalidPasswordOrCorruptedPackage
        }
        if envelope.isPasswordProtected {
            guard envelope.publicContentKey == nil,
                  envelope.kdfSalt?.count == 16,
                  let iterations = envelope.kdfIterations,
                  iterations >= PatchPackageLimits.minimumKDFIterations,
                  iterations <= PatchPackageLimits.maximumKDFIterations,
                  envelope.wrappedContentKey != nil
            else {
                throw PatchPackageError.invalidPasswordOrCorruptedPackage
            }
        } else {
            guard envelope.kdfSalt == nil,
                  envelope.kdfIterations == nil,
                  envelope.wrappedContentKey == nil,
                  envelope.publicContentKey?.count == 32
            else {
                throw PatchPackageError.invalidPasswordOrCorruptedPackage
            }
        }
        return envelope
    }

    private static func serialize(_ envelope: Envelope) throws -> Data {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        let body = try encoder.encode(envelope)
        var result = magic
        result.append(body)
        guard result.count <= PatchPackageLimits.maximumPackageBytes else {
            throw PatchPackageError.sizeLimitExceeded
        }
        return result
    }

    private static func seal(_ plaintext: Data, key: Data, aad: Data) throws -> Data {
        guard key.count == 32 else {
            throw PatchPackageError.invalidPasswordOrCorruptedPackage
        }
        let sealed = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key), authenticating: aad)
        guard let combined = sealed.combined else {
            throw PatchPackageError.invalidPasswordOrCorruptedPackage
        }
        return combined
    }

    private static func open(_ ciphertext: Data, key: Data, aad: Data) throws -> Data {
        guard key.count == 32 else {
            throw PatchPackageError.invalidPasswordOrCorruptedPackage
        }
        let box = try AES.GCM.SealedBox(combined: ciphertext)
        return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad)
    }

    private static func deriveKey(password: String, salt: Data, iterations: Int) throws -> Data {
        guard iterations >= PatchPackageLimits.minimumKDFIterations,
              iterations <= PatchPackageLimits.maximumKDFIterations else {
            throw PatchPackageError.invalidPasswordOrCorruptedPackage
        }
        let passwordData = Data(password.utf8)
        let derivedKeyLength = 32
        var output = Data(count: derivedKeyLength)
        let status = output.withUnsafeMutableBytes { outputBuffer in
            passwordData.withUnsafeBytes { passwordBuffer in
                salt.withUnsafeBytes { saltBuffer in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBuffer.bindMemory(to: Int8.self).baseAddress,
                        passwordData.count,
                        saltBuffer.bindMemory(to: UInt8.self).baseAddress,
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        UInt32(iterations),
                        outputBuffer.bindMemory(to: UInt8.self).baseAddress,
                        derivedKeyLength
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw PatchPackageError.invalidPasswordOrCorruptedPackage
        }
        return output
    }

    private static func randomData(count: Int) throws -> Data {
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { buffer in
            SecRandomCopyBytes(kSecRandomDefault, count, buffer.baseAddress!)
        }
        guard status == errSecSuccess else {
            throw PatchPackageError.invalidProject
        }
        return data
    }

    private static func fingerprint(_ key: Data) -> Data {
        Data(SHA256.hash(data: key))
    }

    private static func aadVersion(for envelope: Envelope) -> Int {
        envelope.keyAADVersion ?? envelope.schemaVersion
    }

    private static func keyAAD(for packageID: UUID, version: Int) -> Data {
        Data("3105PATCH/v\(version)/key/\(packageID.uuidString)".utf8)
    }

    private static func payloadAAD(for packageID: UUID, version: Int) -> Data {
        Data("3105PATCH/v\(version)/payload/\(packageID.uuidString)".utf8)
    }
}
