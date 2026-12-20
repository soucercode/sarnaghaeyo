import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Danh sách patch của Free Fire VN — 12 chức năng.
///
/// Quy tắc nghiệp vụ:
/// - 10 chức năng ghi `assetindex.*` (BODY / ANTENA / NECK / AIM DRAG / …),
///   2 bản `Định vị súng` ghi `shaders.*`.
/// - Cùng nhóm thì mỗi lúc chỉ bật 1 cái: bật cái khác thì app tự khôi phục cái
///   đang bật trước đó. Hai nhóm độc lập nhau.
/// - Đường dẫn đích lấy từ chính file patch (`relativePath`), không hard-code.
/// - 5 chức năng có sẵn file trong app; 7 chức năng còn lại nhập file `.3105`
///   từ máy (nút "NHẬP FILE .3105" hoặc thả file vào `Documents/Patches`).
/// - Bật patch = ghi thật vào container game + đọc lại so SHA-256, rồi hiện
///   bảng kết quả THÀNH CÔNG / KHÔNG THÀNH CÔNG kèm lý do cụ thể.
struct GamePatchesView: View {
    let game: RemoteGameSummary
    @ObservedObject var store: PatchProjectStore

    @State private var busyPatchID: String?
    @State private var enabled: [String: Bool] = [:]
    @State private var infos: [String: LocalPatchEngine.PatchInfo] = [:]
    @State private var isLoading = true
    /// Trạng thái đọc thẳng từ file trong container game (không lấy từ receipt của app).
    @State private var gameStates: [String: GamePatchVerifier.State] = [:]
    @State private var toast: ToastMessage?

    @State private var pendingDefinition: LocalPatchDefinition?
    @State private var pendingValue = false
    @State private var showConfirmAlert = false

    @State private var passwordDefinition: LocalPatchDefinition?
    @State private var passwordInput = ""

    /// Ô đang chờ nhập file (nil = nhập nhiều file một lúc).
    @State private var importTarget: LocalPatchFeature?
    @State private var showImporter = false
    @State private var isImporting = false
    /// Bảng kết quả sau khi ghi patch (thành công / thất bại).
    @State private var result: PatchResultInfo?
    /// Chức năng đang chờ xác nhận xoá file đã nhập.
    @State private var removeTarget: LocalPatchFeature?

    /// Nội dung chẩn đoán (xem đang tắc ở bước nào) + cờ hiện sheet.
    @State private var diagnosticsText: String?
    @State private var showDiagnostics = false

    private var localGame: LocalGameVariant? {
        LocalGameVariant(rawValue: game.bundleID)
    }

    private var patchesForGame: [LocalPatchDefinition] {
        guard let localGame else { return [] }
        return LocalPatchDefinitions.definitions(for: localGame)
    }

    private var isBusy: Bool {
        busyPatchID != nil
    }

    var body: some View {
        mainContent
            .navigationTitle(localGame?.displayName ?? game.name)
            .navigationBarTitleDisplayMode(.inline)
            .toast($toast)
            .task {
                PatchImportStore.scanUserFolders()
                await reload()
            }
            .alert("Xác nhận áp dụng patch", isPresented: $showConfirmAlert) {
                Button("Hủy", role: .cancel) { pendingDefinition = nil }
                Button(pendingValue ? "Áp dụng" : "Khôi phục") {
                    if let definition = pendingDefinition {
                        setPatch(definition, pendingValue)
                    }
                    pendingDefinition = nil
                }
            } message: {
                confirmAlertMessage
            }
            .alert("Patch có mật khẩu", isPresented: passwordAlertBinding) {
                SecureField("Mật khẩu", text: $passwordInput)
                Button("Hủy", role: .cancel) { clearPasswordPrompt() }
                Button("Áp dụng") { submitPassword() }
            } message: {
                Text("Nhập mật khẩu của \(passwordDefinition?.fileName ?? "file patch") để áp dụng.")
            }
            .fileImporter(
                isPresented: $showImporter,
                allowedContentTypes: Self.patchContentTypes,
                allowsMultipleSelection: true
            ) { importResult in
                handleImportSelection(importResult)
            }
            .sheet(item: $result) { item in
                PatchResultSheet(info: item)
            }
            .overlay {
                if isImporting {
                    importingOverlay
                }
            }
            .alert("Xoá file đã nhập?", isPresented: removeAlertBinding) {
                Button("Huỷ", role: .cancel) { removeTarget = nil }
                Button("Xoá", role: .destructive) { confirmRemove() }
            } message: {
                removeAlertMessage
            }
            .sheet(isPresented: $showDiagnostics) {
                PatchDiagnosticsSheet(text: diagnosticsText ?? "Đang thu thập…")
            }
    }

    private var mainContent: some View {
        ZStack {
            TechBackground()

            ScrollView {
                VStack(spacing: 16) {
                    header
                    rulesBanner
                    menuCard
                    footerNote
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 28)
            }
            .refreshable { await reload() }
        }
    }

    @ViewBuilder
    private var confirmAlertMessage: some View {
        if let definition = pendingDefinition {
            Text(
                pendingValue
                    ? applyConfirmText(for: definition)
                    : "Tắt \(definition.displayName) và khôi phục file gốc?"
            )
        } else {
            Text("")
        }
    }

    /// Nội dung hộp xác nhận khi BẬT patch.
    ///
    /// Thêm cảnh báo iOS nếu máy đang chạy ngoài dải đã xác minh: patch vẫn cho bật
    /// (không chặn oan), nhưng nói rõ lý do để không hứa "100%" sai sự thật.
    private func applyConfirmText(for definition: LocalPatchDefinition) -> String {
        var text = "Bật \(definition.displayName)?\nPatch sẽ được ghi vào:\n\(targetPathText(for: definition))\n\nLưu ý: mỗi lần chỉ bật được 1 patch."

        let capability = ExploitSupportPolicy.currentCapability
        if !capability.isVerified {
            text += "\n\n⚠️ \(capability.detailText)"
        }

        // iOS 17–18: chưa có kernel R/W thì ghi file sẽ hỏng bước mở container.
        // (iOS 26+ thì `isActive` kiểm tra đúng probe escape sandbox.)
        if ExploitSupportPolicy.effectivePath == .kernelOpa334,
           !KernelExploit.isActive {
            text += "\n\n⚠️ Chưa có kernel R/W: về màn hình chính bấm \"Chạy kernel exploit\" trước rồi bật patch."
        }

        return text
    }

    @ViewBuilder
    private var removeAlertMessage: some View {
        if let feature = removeTarget {
            Text("App sẽ quên file \(feature.sourceFileName) đã nhập. File trong máy bạn không bị xoá.")
        } else {
            Text("")
        }
    }

    // MARK: - Header

    private var header: some View {
        VStack(spacing: 10) {
            gameIconView
                .frame(width: 100, height: 100)
                .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
                .shadow(color: AppTheme.techGlow.opacity(0.25), radius: 18, y: 8)

            Text(localGame?.displayName ?? game.name)
                .font(.system(size: 34, weight: .bold))
                .foregroundStyle(.white)

            Text(game.bundleID)
                .font(.system(size: 12, weight: .medium, design: .monospaced))
                .foregroundStyle(.white.opacity(0.55))


        }
        .frame(maxWidth: .infinity)
        .padding(.top, 8)
    }

    @ViewBuilder
    private var gameIconView: some View {
        if let localGame {
            Image(localGame.iconAssetName)
                .resizable()
                .scaledToFit()
                .padding(2)
                .background(
                    Color.black.opacity(0.25),
                    in: RoundedRectangle(cornerRadius: 24, style: .continuous)
                )
        } else {
            Image(systemName: "gamecontroller.fill")
                .resizable()
                .scaledToFit()
                .padding(24)
                .foregroundStyle(.white)
                .background(
                    AppTheme.techCardFill,
                    in: RoundedRectangle(cornerRadius: 24, style: .continuous)
                )
        }
    }

    // MARK: - Banners

    private var rulesBanner: some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(AppTheme.rowColor(0))

            Text("10 chức năng ghi file assetindex (BODY / ANTENA / NECK / AIM DRAG / …) — cùng nhóm nên mỗi lúc chỉ bật 1 cái. 2 bản Định vị súng ghi file shaders — cũng 1 cái. Hai nhóm độc lập nhau.")
                .font(.caption)
                .foregroundStyle(.white.opacity(0.72))
                .fixedSize(horizontal: false, vertical: true)

            Spacer(minLength: 0)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(
            AppTheme.rowColor(0).opacity(0.10),
            in: RoundedRectangle(cornerRadius: 14, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(AppTheme.rowColor(0).opacity(0.28), lineWidth: 1)
        )
    }

    private var footerNote: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label("Đường dẫn đích đọc trực tiếp từ file patch", systemImage: "doc.text.magnifyingglass")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.white.opacity(0.62))

            Text("Bật patch = ghi nội dung trong file .3105 vào đúng đường dẫn đó trong container của Free Fire VN. Tắt patch sẽ khôi phục bản gốc đã sao lưu.")
                .font(.caption2)
                .foregroundStyle(.white.opacity(0.38))
                .fixedSize(horizontal: false, vertical: true)

            // Chẩn đoán: chạy đúng các bước mà lúc ghi patch sẽ chạy, in ra
            // bước nào OK / bước nào bị chặn kèm errno thật. Không đoán.
            Button {
                runDiagnostics()
            } label: {
                Label("Chẩn đoán patch", systemImage: "stethoscope")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.cyan)
            }
            .buttonStyle(.plain)
            .padding(.top, 4)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 4)
    }

    // MARK: - Patch list

    private var menuCard: some View {
        VStack(spacing: 12) {
            HStack {
                Label("Patches", systemImage: "shippingbox.fill")
                    .font(.headline.weight(.bold))
                    .foregroundStyle(AppTheme.techGlow)

                Spacer()

                if isLoading {
                    ProgressView()
                        .controlSize(.small)
                        .tint(AppTheme.techGlow)
                } else {
                    Text("\(infos.count)/\(patchesForGame.count) FILE")
                        .font(.system(size: 11, weight: .bold, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.45))
                }

                Button {
                    importTarget = nil
                    showImporter = true
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "square.and.arrow.down")
                            .font(.system(size: 11, weight: .bold))
                        Text("NHẬP .3105")
                            .font(.system(size: 10.5, weight: .bold))
                    }
                    .foregroundStyle(.white)
                    .padding(.horizontal, 9)
                    .frame(height: 30)
                    .background(
                        AppTheme.techGlow.opacity(0.18),
                        in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                    )
                }
                .buttonStyle(.plain)
                .disabled(isImporting || isBusy)

                Button {
                    Task { await reload() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 13, weight: .bold))
                        .foregroundStyle(AppTheme.techGlow)
                        .frame(width: 30, height: 30)
                        .background(
                            AppTheme.techGlow.opacity(0.12),
                            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                        )
                }
                .buttonStyle(.plain)
                .disabled(isLoading || isBusy)
            }
            .padding(.horizontal, 6)

            if patchesForGame.isEmpty {
                emptyRow
            } else {
                LazyVStack(spacing: 12) {
                    ForEach(Array(patchesForGame.enumerated()), id: \.element.id) { index, definition in
                        patchRow(definition, index: index)
                    }
                }
            }
        }
        .padding(12)
        .techCard()
    }

    private var emptyRow: some View {
        VStack(spacing: 8) {
            Image(systemName: "shippingbox")
                .font(.system(size: 26))
                .foregroundStyle(.white.opacity(0.35))
            Text("Không có file patch cho game này")
                .font(.subheadline)
                .foregroundStyle(.white.opacity(0.55))
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 26)
    }

    private func patchRow(_ definition: LocalPatchDefinition, index: Int) -> some View {
        let info = infos[definition.id]
        let available = info != nil
        let rowBusy = busyPatchID == definition.id
        let verified = gameStates[definition.id]
        let isOn = verified?.isOn ?? (enabled[definition.id] ?? false)
        let accent = AppTheme.rowColor(index)

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 13, style: .continuous)
                        .fill(accent.opacity(0.16))
                    Image(systemName: definition.iconName)
                        .font(.system(size: 19, weight: .semibold))
                        .foregroundStyle(accent)
                }
                .frame(width: 46, height: 46)

                VStack(alignment: .leading, spacing: 3) {
                    Text(definition.displayName)
                        .font(.headline)
                        .foregroundStyle(.white)

                    Text(definition.summary)
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.5))
                        .lineLimit(1)
                }

                Spacer(minLength: 8)

                if rowBusy {
                    ProgressView()
                        .controlSize(.regular)
                        .tint(accent)
                        .frame(width: 44, height: 32)
                } else if !available {
                    Button {
                        startImport(for: definition.feature)
                    } label: {
                        Text("NHẬP FILE")
                            .font(.system(size: 10.5, weight: .bold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 10)
                            .frame(height: 30)
                            .background(accent.opacity(0.22), in: Capsule())
                    }
                    .buttonStyle(.plain)
                    .disabled(isBusy || isImporting)
                } else {
                    Toggle("", isOn: Binding(
                        get: { isOn },
                        set: { newValue in requestToggle(definition, newValue) }
                    ))
                    .labelsHidden()
                    .tint(accent)
                    .disabled(isBusy)
                }
            }

            // Ảnh xem trước nội dung patch (giải mã nền + hỗ trợ ảnh động từ /patches).
            if definition.previewImageName != nil || definition.remotePreviewURL != nil {
                FastAssetPreviewImage(
                    assetName: definition.previewImageName,
                    remoteURL: definition.remotePreviewURL
                )
                .frame(maxWidth: .infinity)
                .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .strokeBorder(Color.white.opacity(0.14), lineWidth: 1)
                )
            }

            HStack(spacing: 8) {
                statusPill(
                    text: statusText(for: definition, info: info, isOn: isOn),
                    color: statusColor(for: definition, info: info, isOn: isOn)
                )

                if let info {
                    Text(sizeText(info.sizeBytes))
                        .font(.system(size: 10, weight: .medium, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.4))
                }

                Spacer(minLength: 0)

                if PatchImportStore.exists(definition.feature) {
                    Button {
                        removeTarget = definition.feature
                    } label: {
                        Image(systemName: "trash")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundStyle(.white.opacity(0.45))
                            .frame(width: 24, height: 24)
                            .background(
                                Color.white.opacity(0.06),
                                in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                            )
                    }
                    .buttonStyle(.plain)
                    .disabled(isBusy || isImporting)
                }
            }

            if let info, !info.targetPath.isEmpty {
                HStack(spacing: 5) {
                    Image(systemName: "arrow.turn.down.right")
                        .font(.system(size: 8, weight: .bold))
                        .foregroundStyle(.white.opacity(0.28))
                    Text(info.targetPath)
                        .font(.system(size: 9.5, weight: .regular, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.38))
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }

            // Dòng xác minh: nói rõ file trong game có khớp SHA-256 hay không.
            if let detail = gameStates[definition.id]?.detail {
                Text(detail)
                    .font(.system(size: 9.5, weight: .medium))
                    .foregroundStyle(
                        (gameStates[definition.id]?.isOn ?? false)
                            ? AppTheme.rowColor(4).opacity(0.95)
                            : Color.orange.opacity(0.9)
                    )
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(14)
        .background(
            (isOn ? accent.opacity(0.10) : Color.white.opacity(0.035)),
            in: RoundedRectangle(cornerRadius: 18, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .strokeBorder(
                    isOn ? accent.opacity(0.55) : Color.white.opacity(0.07),
                    lineWidth: 1
                )
        )
        .animation(.easeOut(duration: 0.18), value: isOn)
    }

    private func statusPill(text: String, color: Color) -> some View {
        Text(text)
            .font(.system(size: 10, weight: .bold))
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(color.opacity(0.16), in: Capsule())
            .foregroundStyle(color)
    }

    private func statusText(
        for definition: LocalPatchDefinition,
        info: LocalPatchEngine.PatchInfo?,
        isOn: Bool
    ) -> String {
        guard let info else {
            if isLoading { return "ĐANG ĐỌC…" }
            return definition.isBundled
                ? "THIẾU FILE .\(definition.fileExtension)"
                : "CHƯA CÓ FILE .3105 — BẤM ĐỂ NHẬP"
        }
        if !info.isReadable {
            return info.isPasswordProtected ? "CẦN MẬT KHẨU" : "FILE LỖI"
        }
        if let state = gameStates[definition.id] {
            return state.label
        }
        return isOn ? "ĐÃ BẬT" : "CHƯA BẬT"
    }

    private func statusColor(
        for definition: LocalPatchDefinition,
        info: LocalPatchEngine.PatchInfo?,
        isOn: Bool
    ) -> Color {
        guard let info else {
            return isLoading ? Color.white.opacity(0.45) : AppTheme.rowColor(0)
        }
        if !info.isReadable {
            return AppTheme.rowColor(0)
        }
        if let state = gameStates[definition.id] {
            switch state {
            case .verified:
                return AppTheme.rowColor(4)
            case .overwritten:
                return Color.orange
            case .unavailable:
                return Color.red.opacity(0.85)
            case .notApplied:
                return Color.white.opacity(0.45)
            }
        }
        return isOn ? AppTheme.rowColor(4) : Color.white.opacity(0.45)
    }

    private func sizeText(_ bytes: Int64) -> String {
        let formatter = ByteCountFormatter()
        formatter.allowedUnits = [.useKB]
        formatter.countStyle = .file
        return formatter.string(fromByteCount: bytes)
    }

    private func targetPathText(for definition: LocalPatchDefinition) -> String {
        guard let info = infos[definition.id], !info.targetPath.isEmpty else {
            return "đường dẫn lưu trong file patch"
        }
        return info.targetPath
    }

    // MARK: - Loading

    @MainActor
    private func reload() async {
        isLoading = true

        PatchAssetLoader.invalidateCache()
        LocalPatchEngine.invalidateInfoCache()

        let definitions = patchesForGame
        var loadedInfos: [String: LocalPatchEngine.PatchInfo] = [:]

        for definition in definitions {
            if let info = try? await Self.loadInfo(definition) {
                loadedInfos[definition.id] = info
            }
        }

        var states: [String: Bool] = [:]
        for definition in definitions {
            states[definition.id] = Self.isPatchActive(definition)
        }

        var verified: [String: GamePatchVerifier.State] = [:]
        for definition in definitions {
            verified[definition.id] = await Self.verifyGameState(definition)
        }

        infos = loadedInfos
        enabled = states
        gameStates = verified
        isLoading = false
    }

    nonisolated private static func loadInfo(
        _ definition: LocalPatchDefinition
    ) async throws -> LocalPatchEngine.PatchInfo {
        try await Task.detached(priority: .userInitiated) {
            try LocalPatchEngine.info(for: definition)
        }.value
    }

    nonisolated private static func applyPatch(
        _ definition: LocalPatchDefinition,
        password: String?
    ) async throws -> PatchApplyReport {
        try await Task.detached(priority: .userInitiated) {
            try LocalPatchEngine.apply(definition, password: password)
        }.value
    }

    @discardableResult
    nonisolated private static func restorePatch(
        _ definition: LocalPatchDefinition
    ) async throws -> [String] {
        try await Task.detached(priority: .userInitiated) {
            try LocalPatchEngine.restore(definition)
        }.value
    }

    // MARK: - Toggle

    private func requestToggle(_ definition: LocalPatchDefinition, _ value: Bool) {
        guard !isBusy else { return }
        guard let info = infos[definition.id] else {
            toast = ToastMessage(text: "Không tìm thấy \(definition.fileName)")
            return
        }
        guard info.isReadable || info.isPasswordProtected else {
            toast = ToastMessage(text: "File \(definition.fileName) bị lỗi hoặc sai định dạng")
            return
        }

        if value, info.isPasswordProtected,
           PatchPasswordStore.load(for: definition.id) == nil {
            passwordInput = ""
            passwordDefinition = definition
            return
        }

        pendingDefinition = definition
        pendingValue = value
        showConfirmAlert = true
    }

    private var passwordAlertBinding: Binding<Bool> {
        Binding(
            get: { passwordDefinition != nil },
            set: { isPresented in
                if !isPresented {
                    clearPasswordPrompt()
                }
            }
        )
    }

    private func submitPassword() {
        guard let definition = passwordDefinition else { return }
        let password = passwordInput.trimmingCharacters(in: .whitespacesAndNewlines)
        clearPasswordPrompt()
        guard !password.isEmpty else {
            toast = ToastMessage(text: "Mật khẩu không được để trống")
            return
        }
        PatchPasswordStore.save(password, for: definition.id)
        setPatch(definition, true)
    }

    private func clearPasswordPrompt() {
        passwordInput = ""
        passwordDefinition = nil
    }

    @MainActor
    private func setPatch(_ definition: LocalPatchDefinition, _ value: Bool) {
        guard !isBusy else { return }
        busyPatchID = definition.id

        let password = PatchPasswordStore.load(for: definition.id)

        Task {
            var message = "Không thể xử lý \(definition.fileName)"

            do {
                if value {
                    // Patch khác ghi cùng file đích -> khôi phục trước, tránh đè lẫn nhau.
                    let myTarget = GamePatchVerifier.resolvedTargetURL(for: definition)
                    for other in patchesForGame where other.id != definition.id {
                        guard Self.isPatchActive(other) else { continue }
                        let otherTarget = GamePatchVerifier.resolvedTargetURL(for: other)
                        let sameTarget = (myTarget == nil || otherTarget == nil || myTarget == otherTarget)
                        guard sameTarget else { continue }
                        _ = try? await Self.restorePatch(other)
                    }

                    _ = try await Self.applyPatch(definition, password: password)
                    message = "Áp dụng thành công"
                } else {
                    _ = try await Self.restorePatch(definition)
                    message = "Đã tắt thành công"
                }
            } catch let patchError as PatchPackageError {
                message = Self.describe(
                    patchError,
                    definition: definition,
                    bundleID: game.bundleID
                )
                if patchError == .invalidPasswordOrCorruptedPackage {
                    PatchPasswordStore.delete(for: definition.id)
                }
            } catch {
                message = "Không thể xử lý \(definition.fileName)"
            }

            refreshStates()
            busyPatchID = nil
            toast = ToastMessage(text: message)
        }
    }

    @MainActor
    private func refreshStates() {
        for definition in patchesForGame {
            enabled[definition.id] = Self.isPatchActive(definition)
        }
        Task {
            var verified: [String: GamePatchVerifier.State] = [:]
            for definition in patchesForGame {
                verified[definition.id] = await Self.verifyGameState(definition)
            }
            gameStates = verified
        }
    }

    nonisolated private static func verifyGameState(
        _ definition: LocalPatchDefinition
    ) async -> GamePatchVerifier.State {
        await Task.detached(priority: .userInitiated) {
            GamePatchVerifier.state(for: definition)
        }.value
    }

    /// Trạng thái thật của patch: có receipt (đã ghi + có backup) hoặc file trong game
    /// đang trùng đúng nội dung replacement (app từng bị cài lại nhưng patch vẫn còn).
    nonisolated private static func isPatchActive(_ definition: LocalPatchDefinition) -> Bool {
        LocalPatchEngine.isApplied(definition)
            || LocalPatchEngine.contentMatchesReplacement(definition)
    }

    private static func describe(
        _ error: PatchPackageError,
        definition: LocalPatchDefinition,
        bundleID: String
    ) -> String {
        switch error {
        case .targetAppUnavailable:
            return "Không mở được \(bundleID) — kiểm tra game đã cài"
        case .invalidPasswordOrCorruptedPackage:
            return "File \(definition.fileName) cần mật khẩu hoặc bị hỏng"
        case .unsupportedVersion:
            return "File \(definition.fileName) dùng định dạng patch mới hơn app"
        case .restoreFailed:
            return "Không có bản sao để khôi phục \(definition.displayName)"
        case .unsafeTargetPath, .symbolicLinkUnsupported:
            return "Đường dẫn trong patch không an toàn"
        case .sizeLimitExceeded:
            return "File patch vượt giới hạn kích thước"
        default:
            return "Không áp dụng được \(definition.displayName)"
        }
    }

    // MARK: - Import / Remove (.3105)

    private static var patchContentTypes: [UTType] {
        var types: [UTType] = [.data, .item]
        if let patch3105 = UTType(filenameExtension: PatchImportStore.fileExtension) {
            types.insert(patch3105, at: 0)
        }
        return types
    }

    private var importingOverlay: some View {
        ZStack {
            Color.black.opacity(0.45)
                .ignoresSafeArea()

            VStack(spacing: 12) {
                ProgressView()
                    .controlSize(.large)
                    .tint(AppTheme.techGlow)

                Text("Đang nhập file .3105…")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 20)
            .techCard()
        }
    }

    private var removeAlertBinding: Binding<Bool> {
        Binding(
            get: { removeTarget != nil },
            set: { isPresented in
                if !isPresented {
                    removeTarget = nil
                }
            }
        )
    }

    private func startImport(for feature: LocalPatchFeature) {
        guard !isBusy, !isImporting else { return }
        importTarget = feature
        showImporter = true
    }

    private func confirmRemove() {
        guard let feature = removeTarget else { return }
        removeTarget = nil
        PatchImportStore.remove(feature)
        toast = ToastMessage(text: "Đã xoá file nhập của \(feature.displayName)")
        Task { await reload() }
    }

    private func handleImportSelection(_ selection: Result<[URL], Error>) {
        let target = importTarget
        importTarget = nil

        switch selection {
        case .failure(let error):
            toast = ToastMessage(text: "Không chọn được file: \(error.localizedDescription)")
        case .success(let urls):
            guard !urls.isEmpty else { return }
            isImporting = true

            Task { @MainActor in
                let summary = await Self.importPatchFiles(urls: urls, target: target)
                isImporting = false
                await reload()

                if summary.imported > 0 && summary.failed.isEmpty {
                    toast = ToastMessage(text: "Đã nhập thành công \(summary.imported) file .3105")
                } else if summary.imported > 0 {
                    toast = ToastMessage(
                        text: "Đã nhập \(summary.imported) file, bỏ qua \(summary.failed.count) file không hợp lệ"
                    )
                } else {
                    toast = ToastMessage(text: "Không nhập được file .3105 (sai định dạng hoặc không khớp tên)")
                }
            }
        }
    }

    nonisolated private static func importPatchFiles(
        urls: [URL],
        target: LocalPatchFeature?
    ) async -> (imported: Int, failed: [String]) {
        await Task.detached(priority: .userInitiated) {
            var importedCount = 0
            var failedNames: [String] = []

            for url in urls {
                let feature: LocalPatchFeature?
                if let target, urls.count == 1 {
                    feature = target
                } else {
                    feature = PatchImportStore.match(fileName: url.lastPathComponent) ?? target
                }

                guard let matchedFeature = feature else {
                    failedNames.append(url.lastPathComponent)
                    continue
                }

                do {
                    _ = try PatchImportStore.importFile(at: url, for: matchedFeature)
                    importedCount += 1
                } catch {
                    failedNames.append(url.lastPathComponent)
                }
            }

            return (importedCount, failedNames)
        }.value
    }

    // MARK: - Chẩn đoán

    /// Chạy đúng các bước mà lúc ghi patch sẽ chạy và in ra bước nào tắc.
    ///
    /// Đây là đường "không đoán": có lỗi thì người dùng đọc được ngay bước số mấy
    /// hỏng, kèm `errno` thật, thay vì chỉ thấy một câu chung chung.
    private func runDiagnostics() {
        guard let definition = patchesForGame.first ?? pendingDefinition else {
            diagnosticsText = "Chưa có file patch nào cho \(game.name).\nNhập file .3105 trước rồi chẩn đoán."
            showDiagnostics = true
            return
        }

        diagnosticsText = nil
        showDiagnostics = true

        Task {
            let text = await Task.detached(priority: .userInitiated) {
                LocalPatchEngine.diagnostics(for: definition)
            }.value
            await MainActor.run {
                diagnosticsText = text
            }
        }
    }
}

// MARK: - Sheet chẩn đoán

/// Hiện toàn bộ kết quả chẩn đoán, chọn/copy được để gửi lại khi cần hỗ trợ.
struct PatchDiagnosticsSheet: View {
    let text: String
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        ZStack {
            ProxyBackground()

            VStack(spacing: 12) {
                HStack {
                    Label("Chẩn đoán patch", systemImage: "stethoscope")
                        .font(.headline.weight(.bold))
                        .foregroundStyle(.white)

                    Spacer(minLength: 0)

                    Button {
                        UIPasteboard.general.string = text
                    } label: {
                        Image(systemName: "doc.on.doc")
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(.cyan)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 18)
                .padding(.top, 18)

                ScrollView {
                    Text(text)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.86))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 18)
                        .padding(.bottom, 12)
                }

                Button {
                    dismiss()
                } label: {
                    Text("Đóng")
                        .font(.headline.weight(.bold))
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                        .background(
                            LinearGradient(
                                colors: [.purple, .cyan],
                                startPoint: .leading,
                                endPoint: .trailing
                            ),
                            in: RoundedRectangle(cornerRadius: 16, style: .continuous)
                        )
                }
                .buttonStyle(.plain)
                .padding(.horizontal, 18)
                .padding(.bottom, 18)
            }
        }
        .preferredColorScheme(.dark)
        .compatPresentationDetents([.large])
        .compatPresentationDragIndicatorVisible()
    }
}
