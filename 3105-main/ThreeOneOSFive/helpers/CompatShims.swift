import SwiftUI
import UIKit

// MARK: - Lớp tương thích iOS 15
//
// Bản 2.1: app hạ deployment target xuống **iOS 15.0** để cài được trên nhiều máy
// hơn. Toàn bộ API chỉ có trên iOS 16 (`NavigationStack`, `scrollDismissesKeyboard`,
// `presentationDetents`, `LabeledContent`, `ShareLink`, `scrollContentBackground`,
// `toolbarBackground`) được bọc ở đây: máy iOS 16+ chạy đúng API mới, máy iOS 15
// tự rơi về bản tương đương cũ. Nhờ vậy không phải sửa rải rác trong 60 file view.

// MARK: - NavigationStack

/// `NavigationStack` (iOS 16) — máy iOS 15 dùng `NavigationView` + style stack.
struct CompatNavigationStack<Content: View>: View {
    private let content: () -> Content

    init(@ViewBuilder content: @escaping () -> Content) {
        self.content = content
    }

    var body: some View {
        if #available(iOS 16.0, *) {
            NavigationStack {
                content()
            }
        } else {
            NavigationView {
                content()
            }
            .navigationViewStyle(.stack)
        }
    }
}

// MARK: - Presentation detents

/// Tập detent thay cho `PresentationDetent` của iOS 16.
enum CompatDetent: Hashable {
    case medium
    case large
    case height(CGFloat)

    @available(iOS 16.0, *)
    var detent: PresentationDetent {
        switch self {
        case .medium:
            return .medium
        case .large:
            return .large
        case .height(let value):
            return .height(value)
        }
    }
}

// MARK: - Modifier tương thích

extension View {

    /// `scrollDismissesKeyboard(.interactively)` — iOS 15 không có thì bỏ qua.
    @ViewBuilder
    func compatScrollDismissesKeyboard() -> some View {
        if #available(iOS 16.0, *) {
            self.scrollDismissesKeyboard(.interactively)
        } else {
            self
        }
    }

    /// `presentationDetents(...)` — iOS 15 không có thì sheet vẫn mở toàn màn hình.
    @ViewBuilder
    func compatPresentationDetents(_ detents: Set<CompatDetent>) -> some View {
        if #available(iOS 16.0, *) {
            self.presentationDetents(Set(detents.map { $0.detent }))
        } else {
            self
        }
    }

    /// `presentationDragIndicator(.visible)` — iOS 15 không có thì bỏ qua.
    @ViewBuilder
    func compatPresentationDragIndicatorVisible() -> some View {
        if #available(iOS 16.0, *) {
            self.presentationDragIndicator(.visible)
        } else {
            self
        }
    }

    /// `fontWeight(_:)` (iOS 16) — máy iOS 15 dùng `.font(.body.weight(_:))`.
    @ViewBuilder
    func compatFontWeight(_ weight: Font.Weight) -> some View {
        if #available(iOS 16.0, *) {
            self.fontWeight(weight)
        } else {
            self.font(.body.weight(weight))
        }
    }

    /// `scrollContentBackground(.hidden)` — iOS 15 dùng `UITableView.appearance()`.
    @ViewBuilder
    func compatScrollContentBackgroundHidden() -> some View {
        if #available(iOS 16.0, *) {
            self.scrollContentBackground(.hidden)
        } else {
            self
        }
    }

    /// `toolbarBackground(.hidden, for: .navigationBar)` — iOS 15 bỏ qua.
    @ViewBuilder
    func compatToolbarBackgroundHidden() -> some View {
        if #available(iOS 16.0, *) {
            self.toolbarBackground(.hidden, for: .navigationBar)
        } else {
            self
        }
    }
}

// MARK: - LabeledContent

/// `LabeledContent` (iOS 16) — bản tương đương bằng HStack.
struct CompatLabeledContent<Content: View>: View {
    private let title: String
    private let content: Content

    init(_ title: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }

    init(_ title: String, value: String) where Content == Text {
        self.title = title
        self.content = Text(value)
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(title)
                .foregroundStyle(.primary)
            Spacer(minLength: 12)
            content
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.trailing)
        }
        .font(.body)
    }
}

// MARK: - ShareLink

/// `ShareLink` (iOS 16) — iOS 15 dùng `UIActivityViewController`.
struct CompatShareLink<Label: View>: View {
    private let item: URL
    private let label: Label

    init(item: URL, @ViewBuilder label: () -> Label) {
        self.item = item
        self.label = label()
    }

    var body: some View {
        if #available(iOS 16.0, *) {
            ShareLink(item: item) {
                label
            }
        } else {
            Button {
                Self.present(item)
            } label: {
                label
            }
        }
    }

    private static func present(_ url: URL) {
        guard let presenter = topViewController() else { return }
        let controller = UIActivityViewController(activityItems: [url], applicationActivities: nil)
        if let popover = controller.popoverPresentationController {
            popover.sourceView = presenter.view
            popover.sourceRect = CGRect(
                x: presenter.view.bounds.midX,
                y: presenter.view.bounds.midY,
                width: 0,
                height: 0
            )
            popover.permittedArrowDirections = []
        }
        presenter.present(controller, animated: true)
    }

    private static func topViewController() -> UIViewController? {
        let scenes = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
        let window = scenes
            .flatMap { $0.windows }
            .first { $0.isKeyWindow } ?? scenes.first?.windows.first

        var current = window?.rootViewController
        while let presented = current?.presentedViewController {
            if let navigation = presented as? UINavigationController {
                current = navigation.visibleViewController ?? navigation
            } else if let tab = presented as? UITabBarController {
                current = tab.selectedViewController ?? tab
            } else {
                current = presented
            }
        }
        if let navigation = current as? UINavigationController {
            return navigation.visibleViewController ?? navigation
        }
        return current
    }
}
