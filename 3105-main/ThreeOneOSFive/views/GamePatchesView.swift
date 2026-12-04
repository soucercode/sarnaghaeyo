import SwiftUI
import UIKit

struct GamePatchesView: View {
    let game: RemoteGameSummary
    @ObservedObject var store: PatchProjectStore

    @State private var busyPatchID: String?
    @State private var enabled: [String: Bool] = [:]
    @State private var showUnsupported = false
    @State private var toast: ToastMessage?
    @State private var activeReceipts: [String: PatchTransactionReceipt] = [:]
    @State private var pendingDefinition: LocalPatchDefinition?
    @State private var pendingValue = false
    @State private var showConfirmAlert = false

    private var localGame: LocalGameVariant? {
        LocalGameVariant(rawValue: game.bundleID)
    }

    private var patchesForGame: [LocalPatchDefinition] {
        guard let localGame else { return [] }
        return LocalPatchDefinitions.all.filter { $0.game == localGame }
    }

    var body: some View {
        ZStack {
            TechBackground()
            ScrollView {
                VStack(spacing: 18) {
                    header
                    menuCard
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 28)
            }
        }
        .navigationTitle(localGame?.displayName ?? game.name)
        .navigationBarTitleDisplayMode(.inline)
        .toast($toast)
        .task { refreshAvailability() }
        .alert("Chưa sẵn sàng", isPresented: $showUnsupported) {
            Button("OK", role: .cancel) {}
        } message: {
            Text("File patch này chưa được đóng vào app hoặc không tìm thấy trong Patches/.")
        }
        .alert("Xác nhận áp dụng patch", isPresented: $showConfirmAlert) {
            Button("Hủy", role: .cancel) { pendingDefinition = nil }
            Button("Áp dụng") {
                if let definition = pendingDefinition {
                    setPatch(definition, pendingValue)
                }
                pendingDefinition = nil
            }
        } message: {
            if let definition = pendingDefinition {
                Text("Bạn có chắc muốn \(pendingValue ? "bật" : "tắt") \(definition.fileName)?\nMỗi thời điểm chỉ bật 1 patch.")
            } else {
                Text("")
            }
        }
    }

    private var header: some View {
        VStack(spacing: 10) {
            gameIconView
                .frame(width: 104, height: 104)
                .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))

            Text(localGame?.displayName ?? game.name)
                .font(.system(size: 38, weight: .bold))
                .foregroundStyle(.white)

            Text(game.bundleID)
                .font(.system(.body, design: .monospaced))
                .foregroundStyle(.secondary)

            Button { openGame() } label: {
                Label("MỞ GAME", systemImage: "play.fill")
                    .font(.title3.weight(.bold))
                    .frame(maxWidth: .infinity)
                    .frame(height: 62)
                    .background(
                        LinearGradient(
                            colors: [.purple, .blue],
                            startPoint: .leading,
                            endPoint: .trailing
                        ),
                        in: RoundedRectangle(cornerRadius: 24)
                    )
                    .foregroundStyle(.white)
            }
            .buttonStyle(.plain)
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
                .background(Color.black.opacity(0.20), in: RoundedRectangle(cornerRadius: 24, style: .continuous))
        } else if let url = game.iconURL {
            CachedAsyncImage(url: url) {
                Image(systemName: "gamecontroller.fill")
                    .resizable()
                    .scaledToFit()
                    .padding(24)
                    .foregroundStyle(.white)
            }
        } else {
            Image(systemName: "gamecontroller.fill")
                .resizable()
                .scaledToFit()
                .padding(24)
                .foregroundStyle(.white)
        }
    }

    private var menuCard: some View {
        VStack(spacing: 10) {
            HStack {
                Label("Patches", systemImage: "shippingbox.fill")
                    .font(.title3.weight(.bold))
                    .foregroundStyle(AppTheme.techGlow)
                Spacer()
                Text("\(patchesForGame.count) FILE")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 6)

            if patchesForGame.isEmpty {
                Text("Không có file patch cho game này")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 24)
            } else {
                ForEach(patchesForGame) { definition in
                    patchRow(definition)
                }
            }
        }
        .padding(10)
        .techCard()
    }

    private func patchRow(_ definition: LocalPatchDefinition) -> some View {
        let available = PatchAssetLoader.exists(for: definition)
        let isBusy = busyPatchID == definition.id
        let isEnabled = enabled[definition.id] ?? false

        return HStack(spacing: 14) {
            Image(systemName: iconName(for: definition))
                .font(.title3)
                .frame(width: 42, height: 42)
                .background(
                    iconColor(for: definition).opacity(0.18),
                    in: RoundedRectangle(cornerRadius: 12)
                )

            VStack(alignment: .leading, spacing: 4) {
                Text(definition.resourceName)
                    .font(.body.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(2)

                HStack(spacing: 6) {
                    Circle()
                        .fill(available ? Color.green : Color.orange)
                        .frame(width: 7, height: 7)
                    Text(available ? "Đã nhúng • .\(definition.fileExtension)" : "Thiếu file .\(definition.fileExtension)")
                        .font(.caption)
                        .foregroundStyle(available ? Color.secondary : Color.orange)
                }
            }

            Spacer()

            if isBusy {
                ProgressView()
            } else {
                Toggle("", isOn: Binding(
                    get: { isEnabled },
                    set: { value in
                        guard available else {
                            showUnsupported = true
                            return
                        }
                        pendingDefinition = definition
                        pendingValue = value
                        showConfirmAlert = true
                    }
                ))
                .labelsHidden()
                .tint(AppTheme.techGlow)
                .disabled(!available)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 12)
        .background(Color.white.opacity(0.025), in: RoundedRectangle(cornerRadius: 16))
    }

    private func refreshAvailability() {
        for definition in patchesForGame {
            if !PatchAssetLoader.exists(for: definition) {
                enabled[definition.id] = false
            } else {
                enabled[definition.id] = LocalPatchEngine.isApplied(definition)
            }
        }
    }

    private func setPatch(_ definition: LocalPatchDefinition, _ value: Bool) {
        guard PatchAssetLoader.exists(for: definition) else {
            enabled[definition.id] = false
            showUnsupported = true
            return
        }

        busyPatchID = definition.id

        Task { @MainActor in
            defer { busyPatchID = nil }

            do {
                if value {
                    let password = PatchPasswordStore.load(for: definition.id)
                    if let summary = try? LocalPatchEngine.summary(for: definition),
                       summary.isPasswordProtected,
                       password == nil {
                        throw PatchPackageError.invalidPasswordOrCorruptedPackage
                    }
                    _ = try LocalPatchEngine.apply(definition, password: password)
                    enabled[definition.id] = true
                    toast = ToastMessage(text: "\(definition.displayName) • Đã áp dụng")
                } else {
                    try LocalPatchEngine.restore(definition)
                    enabled[definition.id] = false
                    toast = ToastMessage(text: "\(definition.displayName) • Đã khôi phục")
                }
            } catch {
                enabled[definition.id] = false
                let message: String
                if let patchError = error as? PatchPackageError {
                    switch patchError {
                    case .targetAppUnavailable:
                        message = "Không tìm thấy game \(game.bundleID)"
                    case .invalidPasswordOrCorruptedPackage:
                        message = "File \(definition.fileName) cần mật khẩu hoặc bị hỏng"
                    case .restoreFailed:
                        message = "Không có bản sao để khôi phục \(definition.displayName)"
                    default:
                        message = "Lỗi: \(patchError.localizationKey)"
                    }
                } else {
                    message = "Không thể xử lý \(definition.fileName)"
                }
                toast = ToastMessage(text: message)
            }
        }
    }

    // MARK: - Icon mapping
    private func iconName(for definition: LocalPatchDefinition) -> String {
        switch definition.feature {
        case .aimBody, .aimNeck, .aimDrag, .aimBung:
            return "bolt.fill"
        case .headMagic, .magicAnten, .neckAnten:
            return "sparkles"
        }
    }

    private func iconColor(for definition: LocalPatchDefinition) -> Color {
        switch definition.feature {
        case .aimBody: return .orange
        case .aimNeck: return .pink
        case .aimDrag: return .purple
        case .aimBung: return .cyan
        case .headMagic: return .green
        case .magicAnten: return .yellow
        case .neckAnten: return .blue
        }
    }

    private func openGame() {
        guard let url = URL(string: "\(game.bundleID)://") else { return }
        UIApplication.shared.open(url)
    }
}
