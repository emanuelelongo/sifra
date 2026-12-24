import CoreText
import SwiftUI
import UIKit

enum SifraTypography: String, CaseIterable {
    case classic, mono

    var title: String { rawValue.capitalized }
}

private struct SifraTypographyKey: EnvironmentKey {
    static let defaultValue = SifraTypography.classic
}

extension EnvironmentValues {
    var sifraTypography: SifraTypography {
        get { self[SifraTypographyKey.self] }
        set { self[SifraTypographyKey.self] = newValue }
    }
}

private struct SifraFontModifier: ViewModifier {
    @Environment(\.sifraTypography) private var typography
    let size: CGFloat?
    let style: Font.TextStyle
    let emphasis: Bool
    let technical: Bool

    func body(content: Content) -> some View {
        content.font(SifraType.font(size, style: style, emphasis: emphasis,
                                    technical: technical, typography: typography))
    }
}

extension View {
    func sifraFont(_ style: Font.TextStyle, emphasis: Bool = false, technical: Bool = false) -> some View {
        modifier(SifraFontModifier(size: nil, style: style, emphasis: emphasis, technical: technical))
    }

    func sifraFont(_ size: CGFloat, relativeTo style: Font.TextStyle = .body,
                   emphasis: Bool = false, technical: Bool = false) -> some View {
        modifier(SifraFontModifier(size: size, style: style, emphasis: emphasis, technical: technical))
    }
}

enum SifraType {
    private static let regular = "IBMPlexMono"
    private static let semibold = "IBMPlexMono-SmBld"
    private static let registered: Set<String> = {
        let faces = [(regular, "IBMPlexMono-Regular"), (semibold, "IBMPlexMono-SemiBold")]
        return Set(faces.compactMap { name, file in
            guard let url = Bundle.main.url(forResource: file, withExtension: "ttf", subdirectory: "plex-mono"),
                  CTFontManagerRegisterFontsForURL(url as CFURL, .process, nil) else { return nil }
            return name
        })
    }()

    static func font(_ size: CGFloat?, style: Font.TextStyle, emphasis: Bool,
                     technical: Bool, typography: SifraTypography) -> Font {
        let emphasized = emphasis || style == .headline
        let weight: Font.Weight = emphasized ? .semibold : .regular
        if typography == .classic {
            let design: Font.Design = technical ? .monospaced : .default
            let title = style == .largeTitle || style == .title || style == .title2
            let classicWeight: Font.Weight = emphasis && title ? .bold : weight
            if let size { return .system(size: size, weight: classicWeight, design: design) }
            return .system(style, design: design, weight: classicWeight)
        }
        let name = emphasized ? semibold : regular
        if registered.contains(name) {
            return .custom(name, size: size ?? pointSize(for: style), relativeTo: style)
        }
        return .system(style, design: .monospaced, weight: weight)
    }

    private static func pointSize(for style: Font.TextStyle) -> CGFloat {
        let size: CGFloat
        switch style {
        case .largeTitle: size = 34
        case .title: size = 28
        case .title2: size = 22
        case .title3: size = 20
        case .headline, .body: size = 17
        case .callout: size = 16
        case .subheadline: size = 15
        case .footnote: size = 13
        case .caption: size = 12
        case .caption2: size = 11
        @unknown default: size = 17
        }
        return size
    }
}

enum SifraTheme {
    static let crtCyan = Color(hex: 0x33E6EB)
    static let crtRed = Color(hex: 0xFF4A53)
    static let red = Color(uiColor: UIColor { traits in
        UIColor(rgb: traits.userInterfaceStyle == .light ? 0xA32317 : 0xF26F6F)
    })
    static let dangerSoft = Color(uiColor: UIColor { traits in
        UIColor(rgb: traits.userInterfaceStyle == .light ? 0xFDEEEE : 0x2D1C21)
    })

    static let corner: CGFloat = 14
    static let smallCorner: CGFloat = 9
}

enum CRTAppearance: String, CaseIterable {
    case green, amber, paper

    var colorScheme: ColorScheme { self == .paper ? .light : .dark }

    var title: String {
        switch self {
        case .green: "Phosphor"
        case .amber: "Amber"
        case .paper: "Paper"
        }
    }

    private func tone(_ green: UInt32, _ amber: UInt32, _ paper: UInt32) -> UInt32 {
        switch self {
        case .green: green
        case .amber: amber
        case .paper: paper
        }
    }

    private var accentRGB: UInt32 { tone(0x79EE9C, 0xFFBF66, 0x24446B) }
    var accent: Color { Color(hex: accentRGB) }
    var accentDeep: Color { Color(hex: accentRGB, brightness: 0.90) }
    var accentSoft: Color { Color(hex: accentRGB, alpha: 0.16) }
    var onAccent: Color { Color(hex: tone(0x09120C, 0x170F08, 0xFFFFFF)) }
    var text: Color { Color(hex: tone(0xDFE9E1, 0xEFE6D7, 0x1C2633)) }
    var dim: Color { Color(hex: tone(0xA0B5A7, 0xC1AC92, 0x435366)) }
    var faint: Color { Color(hex: tone(0x829789, 0x9E8B74, 0x536579)) }
    var restore: Color { self == .green ? Color(hex: 0x5CD39C) : accent }
    var background: Color { Color(hex: tone(0x090D0B, 0x0F0B08, 0xF4F6F9)) }
    var surface: Color { Color(hex: tone(0x0C120F, 0x140F0A, 0xE9EEF4)) }
    var card: Color { Color(hex: tone(0x101713, 0x17120D, 0xFFFFFF)) }
    var cardHover: Color { Color(hex: tone(0x18231D, 0x231B13, 0xE1E9F3)) }
    var input: Color { Color(hex: tone(0x0C140F, 0x140F0A, 0xFFFFFF)) }
    var border: Color { Color(hex: tone(0x2A3F31, 0x433120, 0xB6C3D3)) }
    var borderSoft: Color { Color(hex: tone(0x1C2A22, 0x2C2218, 0xD9E1EB)) }
}

private struct CRTAppearanceKey: EnvironmentKey {
    static let defaultValue = CRTAppearance.green
}

private struct CRTGlitchKey: EnvironmentKey {
    static let defaultValue = true
}

extension EnvironmentValues {
    var crtAppearance: CRTAppearance {
        get { self[CRTAppearanceKey.self] }
        set { self[CRTAppearanceKey.self] = newValue }
    }

    var crtGlitch: Bool {
        get { self[CRTGlitchKey.self] }
        set { self[CRTGlitchKey.self] = newValue }
    }
}

private extension UIColor {
    convenience init(rgb: UInt32) {
        self.init(red: CGFloat((rgb >> 16) & 0xFF) / 255,
                  green: CGFloat((rgb >> 8) & 0xFF) / 255,
                  blue: CGFloat(rgb & 0xFF) / 255, alpha: 1)
    }
}

extension Color {
    init(hex: UInt32, alpha: Double = 1, brightness: Double = 1) {
        self.init(
            .sRGB,
            red: Double((hex >> 16) & 0xFF) / 255 * brightness,
            green: Double((hex >> 8) & 0xFF) / 255 * brightness,
            blue: Double(hex & 0xFF) / 255 * brightness,
            opacity: alpha
        )
    }

}

struct CRTBackground: View {
    @Environment(\.crtAppearance) private var appearance
    @Environment(\.crtGlitch) private var crtGlitch
    var usesCardSurface = false

    var body: some View {
        (usesCardSurface ? appearance.card : appearance.background)
            .overlay {
                GeometryReader { proxy in
                    RadialGradient(
                        stops: [
                            .init(color: appearance.accent.opacity(0.16), location: 0),
                            .init(color: appearance.accent.opacity(0.07), location: 0.38),
                            .init(color: .clear, location: 1)
                        ],
                        center: UnitPoint(x: 0.5, y: 0.39),
                        startRadius: 0,
                        endRadius: max(proxy.size.width, proxy.size.height) * 0.58
                    )
                }
            }
            .overlay {
                if crtGlitch {
                    ZStack {
                        CRTTexture()
                        CRTArtifacts()
                    }
                }
            }
            .allowsHitTesting(false)
            .accessibilityHidden(true)
    }
}

struct CRTSelection: View {
    @Environment(\.crtAppearance) private var appearance
    var corner: CGFloat = 9

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: corner, style: .continuous)
        shape.fill(appearance.accent.opacity(0.17))
            .overlay { CRTBorder(corner: corner) }
            .allowsHitTesting(false)
            .accessibilityHidden(true)
    }
}

struct CRTBorder: View {
    @Environment(\.crtAppearance) private var appearance
    @Environment(\.crtGlitch) private var crtGlitch
    let corner: CGFloat
    var emphasized = false

    var body: some View {
        let lineWidth: CGFloat = emphasized ? 1.5 : 1
        let shape = RoundedRectangle(cornerRadius: corner, style: .continuous).inset(by: lineWidth * 0.75)
        Group {
            if crtGlitch {
                shape.strokeBorder(SifraTheme.crtRed.opacity(emphasized ? 0.52 : 0.29), lineWidth: lineWidth)
                    .offset(x: -0.75)
                    .overlay {
                        shape.strokeBorder(SifraTheme.crtCyan.opacity(emphasized ? 0.65 : 0.37), lineWidth: lineWidth)
                            .offset(x: 0.75)
                    }
            } else {
                shape.strokeBorder(appearance.border, lineWidth: lineWidth)
            }
        }
            .allowsHitTesting(false)
            .accessibilityHidden(true)
    }
}

private struct SearchOutsideTapObserver: UIViewRepresentable {
    let dismiss: () -> Void

    func makeUIView(context: Context) -> MonitorView {
        let view = MonitorView()
        view.isUserInteractionEnabled = false
        return view
    }

    func updateUIView(_ view: MonitorView, context: Context) {
        view.dismiss = dismiss
    }

    final class MonitorView: UIView, UIGestureRecognizerDelegate {
        var dismiss: (() -> Void)?

        private lazy var tap: UITapGestureRecognizer = {
            let recognizer = UITapGestureRecognizer(target: self, action: #selector(outsideTap))
            recognizer.delegate = self
            recognizer.cancelsTouchesInView = false
            recognizer.delaysTouchesEnded = false
            return recognizer
        }()

        override func didMoveToWindow() {
            super.didMoveToWindow()
            tap.view?.removeGestureRecognizer(tap)
            window?.addGestureRecognizer(tap)
        }

        func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer, shouldReceive touch: UITouch) -> Bool {
            !bounds.contains(touch.location(in: self))
        }

        func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer,
                               shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer) -> Bool {
            true
        }

        @objc private func outsideTap() { dismiss?() }
    }
}

extension View {
    func dismissSearchOnOutsideTap(_ focus: FocusState<Bool>.Binding) -> some View {
        background {
            if focus.wrappedValue {
                SearchOutsideTapObserver { focus.wrappedValue = false }
            }
        }
    }

    func sifraKeyboardDismissal() -> some View {
        scrollDismissesKeyboard(.interactively)
            .onReceive(NotificationCenter.default.publisher(for: UITextField.textDidBeginEditingNotification),
                       perform: addKeyboardDismissButton)
            .onReceive(NotificationCenter.default.publisher(for: UITextView.textDidBeginEditingNotification),
                       perform: addKeyboardDismissButton)
    }

    @MainActor private func addKeyboardDismissButton(_ notification: Notification) {
        guard let input = notification.object as? UIResponder, input.inputAccessoryView == nil else { return }
        if let field = input as? UITextField, field.returnKeyType == .search { return }
        let toolbar = UIToolbar()
        toolbar.items = [.flexibleSpace(), UIBarButtonItem(systemItem: .done, primaryAction: UIAction { [weak input] _ in
            input?.resignFirstResponder()
        })]
        toolbar.sizeToFit()
        switch input {
        case let field as UITextField: field.inputAccessoryView = toolbar
        case let textView as UITextView: textView.inputAccessoryView = toolbar
        default: return
        }
        input.reloadInputViews()
    }

    func sifraSheet<Content: View>(
        isPresented: Binding<Bool>,
        onDismiss: (() -> Void)? = nil,
        @ViewBuilder content: @escaping () -> Content
    ) -> some View {
        sheet(isPresented: isPresented, onDismiss: onDismiss) {
            content().interactiveDismissDisabled()
        }
    }

    func sifraSheet<Item: Identifiable, Content: View>(
        item: Binding<Item?>,
        onDismiss: (() -> Void)? = nil,
        @ViewBuilder content: @escaping (Item) -> Content
    ) -> some View {
        sheet(item: item, onDismiss: onDismiss) { item in
            content(item).interactiveDismissDisabled()
        }
    }

    func panelHeader<Leading: View, Trailing: View>(
        _ title: String? = nil,
        @ViewBuilder leading: () -> Leading,
        @ViewBuilder trailing: () -> Trailing = { EmptyView() }
    ) -> some View {
        safeAreaInset(edge: .top, spacing: 0) {
            HStack(spacing: 12) {
                leading()
                if let title {
                    Text(title)
                        .sifraFont(17, relativeTo: .headline, emphasis: true)
                        .accessibilityAddTraits(.isHeader)
                        .frame(maxWidth: .infinity, alignment: .leading)
                } else {
                    Spacer(minLength: 0)
                }
                trailing()
            }
            .padding(.horizontal, 16)
            .padding(.top, 8)
        }
    }

    @ViewBuilder
    func crtSheetDetents(allowsMedium: Bool = true) -> some View {
        if allowsMedium {
            let corner: CGFloat = 32
            presentationDetents([.medium, .large])
                .presentationCornerRadius(corner)
                .overlay {
                    CRTBorder(corner: corner, emphasized: true)
                        .ignoresSafeArea()
                }
        } else {
            presentationDetents([.large])
        }
    }

    func crtPopoverSurface() -> some View {
        overlay { CRTBorder(corner: 12) }
            .presentationCompactAdaptation(.popover)
            .presentationBackground { CRTBackground(usesCardSurface: true) }
    }

    func crtSheetSurface() -> some View {
        background { CRTBackground().ignoresSafeArea() }
            .toolbarBackground(.hidden, for: .navigationBar)
    }

    func crtFormSurface() -> some View {
        scrollContentBackground(.hidden)
            .background { CRTBackground().ignoresSafeArea() }
            .toolbarBackground(.hidden, for: .navigationBar)
    }
}

struct CRTDropdown<Value: Hashable>: View {
    @Environment(\.crtAppearance) private var appearance
    let title: String
    @Binding var selection: Value
    let options: [Value]
    let label: (Value) -> String
    @State private var showing = false
    @ScaledMetric(relativeTo: .body) private var rowHeight = 44.0

    var body: some View {
        Button {
            showing = true
        } label: {
            HStack(spacing: 6) {
                Text(label(selection)).lineLimit(1)
                Image(systemName: "chevron.up.chevron.down").font(.caption.weight(.semibold))
            }
            .foregroundStyle(appearance.accent)
            .padding(.vertical, 8)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(title)
        .accessibilityValue(label(selection))
        .popover(isPresented: $showing) {
            ScrollView {
                VStack(spacing: 0) {
                    ForEach(options, id: \.self) { option in
                        Button {
                            showing = false
                            selection = option
                        } label: {
                            HStack {
                                Text(label(option)).foregroundStyle(appearance.text)
                                Spacer()
                                if selection == option {
                                    Image(systemName: "checkmark")
                                        .foregroundStyle(appearance.accent)
                                        .accessibilityHidden(true)
                                }
                            }
                            .lineLimit(1)
                            .padding(.horizontal, 12)
                            .frame(height: rowHeight)
                            .background { if selection == option { CRTSelection() } }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityAddTraits(selection == option ? .isSelected : [])
                    }
                }
                .padding(6)
            }
            .scrollBounceBehavior(.basedOnSize)
            .frame(width: 224, height: min(CGFloat(options.count) * rowHeight + 12, 326))
            .crtPopoverSurface()
        }
    }
}

private struct CRTTexture: View {
    private static let tile: UIImage = {
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        format.opaque = false
        let size = 96
        return UIGraphicsImageRenderer(size: CGSize(width: size, height: size), format: format).image { renderer in
            var random: UInt32 = 17
            for y in 0..<size {
                for x in 0..<size {
                    random = random &* 1_664_525 &+ 1_013_904_223
                    let grain = CGFloat(random >> 27) / 255
                    let scanline = y.isMultiple(of: 4)
                    let ink = scanline ? UIColor.black.withAlphaComponent(0.26 + grain)
                                       : UIColor.white.withAlphaComponent(grain)
                    renderer.cgContext.setFillColor(ink.cgColor)
                    renderer.cgContext.fill(CGRect(x: x, y: y, width: 1, height: 1))
                }
            }
        }
    }()

    var body: some View {
        Rectangle()
            .fill(ImagePaint(image: Image(uiImage: Self.tile)))
            .allowsHitTesting(false)
            .accessibilityHidden(true)
    }
}

private struct CRTArtifacts: View {
    @Environment(\.crtAppearance) private var appearance
    var progress: Double? = nil
    var intense = false

    var body: some View {
        Canvas { context, size in
            let phase = progress ?? 1
            let travel = if progress == nil { 0.0 }
                         else if phase < 0.22 { 0.36 }
                         else if phase < 0.48 { -0.42 }
                         else if phase < 0.73 { 0.18 }
                         else { phase * 0.3 }
            let strength = progress == nil ? 0.54 : 1 - phase * phase
            let lineHeight: CGFloat = intense ? 4 : (progress == nil ? 1 : 2)
            for (index, band) in [(0.08, 0.18), (0.32, 0.09), (0.67, 0.14), (0.89, 0.07)].enumerated() {
                let y = size.height * (band.0 + travel * (intense ? 0.19 : 0.12))
                let width = size.width * (band.1 + (progress == nil ? 0.08 : strength * (intense ? 0.61 : 0.38)))
                let x = index.isMultiple(of: 2) ? 0 : size.width - width
                for (start, length) in [(0.0, 0.26), (0.32, 0.08), (0.49, 0.51)] {
                    context.fill(Path(CGRect(x: x + width * start, y: y, width: width * length, height: lineHeight)),
                                 with: .color(SifraTheme.crtCyan.opacity(0.67 * strength)))
                }
                context.fill(Path(CGRect(x: x + width * 0.36, y: y + (intense ? 5 : 3),
                                         width: width * 0.47, height: lineHeight)),
                             with: .color(SifraTheme.crtRed.opacity(0.71 * strength)))
                if progress != nil {
                    let stripY = y + lineHeight * 2 + 2
                    context.fill(Path(CGRect(x: x, y: stripY, width: width * 0.86, height: 7)),
                                 with: .color(.black.opacity((intense ? 0.22 : 0.61) * strength)))
                    context.fill(Path(CGRect(x: x + width * 0.12, y: stripY + 2,
                                             width: width * (intense ? 0.44 : 0.17), height: intense ? 3 : 2)),
                                 with: .color(intense ? appearance.accent.opacity(0.61 * strength)
                                                      : SifraTheme.crtCyan.opacity(0.44 * strength)))
                }
            }
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

private struct CRTTransition<Trigger: Equatable>: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.crtGlitch) private var crtGlitch
    @State private var started: Date?
    let trigger: Trigger
    let intense: Bool

    func body(content: Content) -> some View {
        let duration = intense ? 0.40 : 0.30
        content
            .overlay {
                if crtGlitch, !reduceMotion, let started {
                    TimelineView(.animation) { frame in
                        let progress = min(1, max(0, frame.date.timeIntervalSince(started) / duration))
                        CRTArtifacts(progress: progress, intense: intense)
                    }
                    .transition(.identity)
                    .allowsHitTesting(false)
                    .task(id: started) {
                        do {
                            try await Task.sleep(for: .seconds(duration))
                            self.started = nil
                        } catch {}
                    }
                }
            }
            .onChange(of: trigger) { _, _ in
                started = crtGlitch && !reduceMotion ? .now : nil
            }
    }
}

extension View {
    func crtTransition<Trigger: Equatable>(_ trigger: Trigger, intense: Bool = false) -> some View {
        modifier(CRTTransition(trigger: trigger, intense: intense))
    }
}

struct SifraCard<Content: View>: View {
    @Environment(\.crtGlitch) private var crtGlitch
    @Environment(\.crtAppearance) private var appearance
    var padding: CGFloat = 16
    @ViewBuilder var content: Content

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: SifraTheme.corner, style: .continuous)
        content
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                appearance.card.overlay { if crtGlitch { CRTTexture().opacity(0.5) } }.clipShape(shape)
            }
            .overlay { CRTBorder(corner: SifraTheme.corner) }
    }
}

struct SifraLogo: View {
    @Environment(\.crtAppearance) private var appearance
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.crtGlitch) private var crtGlitch
    @State private var burstStart: Date?
    var size: CGFloat = 38
    var phosphor = false
    var rotation: Angle = .zero
    var idleGlitch = false

    private let glitchInterval = 4.5
    private let glitchDuration = 0.740
    private let glitchBandCount = 24

    private var animates: Bool { idleGlitch && crtGlitch && !reduceMotion && scenePhase == .active }

    private var mark: some View {
        Image("BrandIcon")
            .resizable()
            .interpolation(.high)
            .frame(width: size, height: size)
            .saturation(0)
            .colorMultiply(appearance.accent)
            .rotationEffect(rotation)
    }

    var body: some View {
        Group {
            if animates, let burstStart {
                TimelineView(.animation(minimumInterval: 1.0 / 30)) { frame in
                    let elapsed = frame.date.timeIntervalSince(burstStart)
                    if elapsed < 0 || elapsed >= glitchDuration {
                        steadyMark
                    } else {
                        burst(frame: Int(elapsed * 30))
                    }
                }
            } else {
                steadyMark
            }
        }
        .background {
            if phosphor {
                mark.blur(radius: size * 0.12).opacity(0.38)
            }
        }
        .task(id: animates) {
            burstStart = nil
            guard animates else { return }
            do {
                while !Task.isCancelled {
                    let now = Date.now.timeIntervalSince1970
                    let next = (floor(now / glitchInterval) + 1) * glitchInterval
                    try await Task.sleep(for: .seconds(next - now))
                    let elapsed = Date.now.timeIntervalSince1970 - next
                    guard elapsed >= 0, elapsed < glitchDuration else { continue }
                    burstStart = Date(timeIntervalSince1970: next)
                    try await Task.sleep(for: .seconds(glitchDuration - elapsed))
                    burstStart = nil
                }
            } catch {}
        }
        .accessibilityHidden(true)
    }

    private var steadyMark: some View {
        mark
            .background {
                if phosphor && crtGlitch {
                    SifraTheme.crtRed.mask(mark).offset(x: -size * 0.022).opacity(0.9)
                    SifraTheme.crtCyan.mask(mark).offset(x: size * 0.022).opacity(0.84)
                }
            }
            .overlay {
                if phosphor && crtGlitch {
                    CRTTexture().mask(mark)
                    glitchStrip(at: 0.34, offset: -4)
                    glitchStrip(at: 0.66, offset: 5)
                    glitchStrip(at: 0.77, offset: -3)
                }
            }
    }

    private func burst(frame: Int) -> some View {
        let signals = (0..<glitchBandCount).map { band in
            (frame * 13 + band * 7 + frame * band * 3) % 17
        }
        let threshold = frame % 7 == 0 || frame % 7 == 3 ? 10 : 5
        let thickness = size / CGFloat(glitchBandCount)
        return steadyMark
            .mask {
                VStack(spacing: 0) {
                    ForEach(signals.indices, id: \.self) { band in
                        Rectangle()
                            .fill(signals[band] >= threshold ? Color.white : Color.clear)
                            .frame(height: thickness)
                    }
                }
            }
            .overlay {
                ForEach(signals.indices, id: \.self) { band in
                    let signal = signals[band]
                    if signal > 0 && signal < threshold {
                        let step = (signal + frame * 11 + band * 3) % 19 - 9
                        let shift = size * CGFloat(step) / 80
                        ZStack {
                            mark.offset(x: shift)
                            Color(hex: 0xFF3E9B).mask(mark).offset(x: shift - size * 0.035).opacity(0.75)
                            Color(hex: 0x25CBFF).mask(mark).offset(x: shift + size * 0.04).opacity(0.75)
                        }
                        .mask(alignment: .top) {
                            Rectangle()
                                .frame(width: size * 1.32, height: thickness)
                                .offset(y: thickness * CGFloat(band))
                        }
                    }
                }
            }
    }

    private func glitchStrip(at height: CGFloat, offset: CGFloat, thickness: CGFloat = 1.5) -> some View {
        mark.offset(x: offset)
            .mask(alignment: .top) {
                Rectangle()
                    .frame(height: thickness)
                    .offset(y: size * height)
            }
    }
}

struct VaultMenuIcon: View {
    @Environment(\.crtAppearance) private var appearance

    var body: some View {
        VaultSafeIcon()
            .stroke(style: StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round))
            .foregroundStyle(appearance.dim)
            .frame(width: 21, height: 21)
            .frame(width: 44, height: 44)
            .contentShape(Rectangle())
    }
}

private struct VaultSafeIcon: Shape {
    func path(in rect: CGRect) -> Path {
        let side = min(rect.width, rect.height)
        func point(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
            CGPoint(x: rect.midX + x * side, y: rect.midY + y * side)
        }

        var path = Path()
        let body = CGRect(origin: point(-0.40, -0.34), size: CGSize(width: 0.80 * side, height: 0.68 * side))
        path.addRoundedRect(in: body, cornerSize: CGSize(width: 0.08 * side, height: 0.08 * side))
        path.addEllipse(in: CGRect(origin: point(-0.23, -0.15), size: CGSize(width: 0.30 * side, height: 0.30 * side)))
        path.move(to: point(-0.08, 0))
        path.addLine(to: point(-0.08, -0.08))
        path.move(to: point(0.22, -0.10))
        path.addLine(to: point(0.22, 0.10))
        let feet: [CGFloat] = [-0.25, 0.25]
        for x in feet {
            path.move(to: point(x, 0.34))
            path.addLine(to: point(x, 0.41))
        }
        return path
    }
}

struct EntryRowContent<Icon: View>: View {
    @Environment(\.crtAppearance) private var appearance
    let entry: Entry
    var isSelected: Bool? = nil
    var vaultName: String? = nil
    var showsChevron = true
    @ViewBuilder var icon: Icon

    var body: some View {
        HStack(spacing: 12) {
            if let isSelected {
                Image(systemName: isSelected ? "checkmark.square.fill" : "square")
                    .font(.system(size: 20))
                    .foregroundStyle(isSelected ? appearance.accent : appearance.dim)
                    .frame(width: 22)
                    .accessibilityHidden(true)
            }
            icon
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.title)
                    .sifraFont(.headline)
                    .foregroundStyle(appearance.text)
                    .lineLimit(1)
                if vaultName == nil || !entry.subtitle.isEmpty {
                    Text(entry.subtitle)
                        .sifraFont(.subheadline)
                        .foregroundStyle(appearance.dim)
                        .lineLimit(1, reservesSpace: true)
                }
                if let vaultName {
                    Text(vaultName)
                        .sifraFont(.footnote)
                        .foregroundStyle(appearance.dim)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: 6)
            if entry.favorite {
                Image(systemName: "star.fill")
                    .font(.system(size: 12))
                    .foregroundStyle(appearance.accent)
            }
            if showsChevron && isSelected == nil {
                Image(systemName: "chevron.right")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(appearance.faint.opacity(0.7))
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 11)
        .contentShape(Rectangle())
    }
}

struct Monogram: View {
    @Environment(\.crtAppearance) private var appearance
    let title: String
    let seed: String
    var size: CGFloat = 40
    private static let colors: [Color] = [
        Color(hex: 0x6070D6), Color(hex: 0x3E9E8C), Color(hex: 0xBE7060), Color(hex: 0x8C6ABE),
        Color(hex: 0x5684B4), Color(hex: 0xBA8A50), Color(hex: 0x78945E), Color(hex: 0xAC5E80),
    ]

    private var initials: String {
        let words = title.split(separator: " ").prefix(2)
        let letters = words.compactMap { $0.first }.map(String.init).joined()
        return letters.isEmpty ? "?" : letters.uppercased()
    }

    private var color: Color {
        var hash: UInt64 = 5381
        for byte in seed.utf8 { hash = (hash &* 33) &+ UInt64(byte) }
        let index = Int(hash % UInt64(Self.colors.count))
        if appearance == .amber {
            if index == 1 { return Color(hex: 0x996B53) }
            if index == 6 { return Color(hex: 0xAB784B) }
        }
        return Self.colors[index]
    }

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.27, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [color.opacity(0.95), color.opacity(0.72)],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                )
            Text(initials)
                .sifraFont(size * 0.36, emphasis: true)
                .foregroundStyle(.white.opacity(0.94))
        }
        .frame(width: size, height: size)
    }
}

struct Pill: View {
    @Environment(\.crtAppearance) private var appearance
    let text: String
    var tint: Color? = nil
    var background: Color? = nil

    var body: some View {
        HStack(spacing: 5) {
            Image(systemName: "tag.fill").font(.system(size: 9))
            Text(text).sifraFont(12, emphasis: true)
        }
        .foregroundStyle(tint ?? appearance.accent)
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .background(background ?? appearance.accentSoft, in: Capsule())
    }
}

struct VaultSheetLayout<Content: View>: View {
    var alignment: Alignment = .center
    @ViewBuilder var content: Content

    var body: some View {
        GeometryReader { geometry in
            ScrollView {
                content
                    .frame(maxWidth: 420)
                    .padding(.horizontal, 24)
                    .padding(.vertical, 24)
                    .frame(maxWidth: .infinity, minHeight: geometry.size.height, alignment: alignment)
            }
            .scrollDismissesKeyboard(.interactively)
        }
        .crtSheetSurface()
    }
}

struct VaultSheetAction: View {
    @Environment(\.crtAppearance) private var appearance
    let title: String
    let icon: String
    var detail: String? = nil
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack {
                Label(title, systemImage: icon)
                if let detail {
                    Spacer()
                    Text(detail).foregroundStyle(appearance.dim)
                }
            }
            .sifraFont(.body, emphasis: true)
            .foregroundStyle(appearance.text)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(16)
            .background(appearance.card, in: RoundedRectangle(cornerRadius: 14))
            .overlay {
                RoundedRectangle(cornerRadius: 14).strokeBorder(appearance.border)
            }
        }
        .buttonStyle(.plain)
    }
}

struct PanelHeaderButton: View {
    @Environment(\.crtAppearance) private var appearance
    @Environment(\.isEnabled) private var isEnabled
    let title: String
    let systemImage: String?
    let role: ButtonRole?
    let action: () -> Void

    init(_ title: String, systemImage: String? = nil, role: ButtonRole? = nil, action: @escaping () -> Void) {
        self.title = title
        self.systemImage = systemImage
        self.role = role
        self.action = action
    }

    var body: some View {
        let tint = role == .destructive ? SifraTheme.red : appearance.accent
        let shape = Capsule()

        Button(role: role, action: action) {
            ZStack {
                shape.fill(appearance.surface)
                shape.fill(tint.opacity(isEnabled ? 0.22 : 0.09))
                shape.strokeBorder(tint.opacity(isEnabled ? 0.65 : 0.30), lineWidth: 1)

                Group {
                    if let systemImage { Image(systemName: systemImage) }
                    else { Text(title) }
                }
                .sifraFont(.subheadline, emphasis: true)
                .foregroundStyle(isEnabled ? tint : appearance.dim)
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
                .padding(.horizontal, 12)
                .frame(minHeight: 36)
            }
            .fixedSize()
            .compositingGroup()
            .frame(minWidth: 44, minHeight: 44)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(title)
    }
}

struct PrimaryButton: View {
    @Environment(\.crtAppearance) private var appearance
    let title: String
    var icon: String? = nil
    var action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                if let icon { Image(systemName: icon).font(.system(size: 15, weight: .semibold)) }
                Text(title).sifraFont(16, emphasis: true)
            }
            .foregroundStyle(appearance.onAccent)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 13)
            .background(
                LinearGradient(colors: [appearance.accent, appearance.accentDeep], startPoint: .top, endPoint: .bottom),
                in: RoundedRectangle(cornerRadius: 12, style: .continuous)
            )
        }
        .buttonStyle(.plain)
    }
}

struct SifraTextField: View {
    @Environment(\.crtAppearance) private var appearance
    let placeholder: String
    @Binding var text: String
    var secure = false
    var monospace = false
    var apiSecret = false
    /// Master passwords and stored secrets are not login credentials. Saying so
    /// keeps iOS and password-manager extensions from offering to save them.
    var contentType: UITextContentType? = nil

    var body: some View {
        HStack(spacing: 8) {
            Group {
                if secure {
                    RevealablePasswordField(placeholder: placeholder, text: $text, apiSecret: apiSecret)
                } else {
                    TextField(placeholder, text: $text)
                }
            }
            .sifraFont(16, technical: monospace)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .textContentType(contentType)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 11)
        .background(appearance.input, in: RoundedRectangle(cornerRadius: SifraTheme.smallCorner, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: SifraTheme.smallCorner, style: .continuous)
                .strokeBorder(appearance.border, lineWidth: 1)
        )
    }
}

struct RevealablePasswordField: View {
    @Environment(\.crtAppearance) private var appearance
    let placeholder: String
    @Binding var text: String
    var apiSecret = false
    @State private var revealing = false
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        HStack(spacing: 8) {
            Group {
                if revealing {
                    TextField(placeholder, text: $text)
                } else if apiSecret {
                    MaskedAPISecretField(placeholder: placeholder, value: $text)
                } else {
                    SecureField(placeholder, text: $text)
                }
            }
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .textContentType(.oneTimeCode)

            Button {
                revealing.toggle()
            } label: {
                Image(systemName: revealing ? "eye.slash" : "eye")
                    .font(.system(size: 15))
                    .foregroundStyle(appearance.dim)
                    .frame(width: 38, height: 28)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(revealing ? "Hide password" : "Show password")
            .accessibilityHint(placeholder)
        }
        .onChange(of: text) { _, value in
            if value.isEmpty { revealing = false }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { revealing = false }
        }
    }
}

// Keep API keys out of the system password field while the value is hidden.
private struct MaskedAPISecretField: UIViewRepresentable {
    let placeholder: String
    @Binding var value: String

    func makeCoordinator() -> Coordinator { Coordinator(value: $value) }

    func makeUIView(context: Context) -> UITextField {
        let field = UITextField()
        field.delegate = context.coordinator
        field.placeholder = placeholder
        field.accessibilityLabel = placeholder
        field.font = .preferredFont(forTextStyle: .body)
        field.adjustsFontForContentSizeCategory = true
        field.keyboardType = .asciiCapable
        field.autocapitalizationType = .none
        field.autocorrectionType = .no
        field.spellCheckingType = .no
        field.setContentHuggingPriority(.defaultLow, for: .horizontal)
        return field
    }

    func updateUIView(_ field: UITextField, context: Context) {
        context.coordinator.value = $value
        let mask = String(repeating: "•", count: value.count)
        if field.text != mask { field.text = mask }
    }

    func sizeThatFits(_ proposal: ProposedViewSize, uiView field: UITextField, context: Context) -> CGSize? {
        let intrinsic = field.intrinsicContentSize
        return CGSize(width: proposal.width ?? intrinsic.width, height: intrinsic.height)
    }

    final class Coordinator: NSObject, UITextFieldDelegate {
        var value: Binding<String>

        init(value: Binding<String>) { self.value = value }

        func textField(_ field: UITextField, shouldChangeCharactersIn range: NSRange,
                       replacementString replacement: String) -> Bool {
            let current = value.wrappedValue
            guard range.location <= current.count, range.length <= current.count - range.location else { return false }
            let start = current.index(current.startIndex, offsetBy: range.location)
            let end = current.index(start, offsetBy: range.length)
            let next = current.replacingCharacters(in: start..<end, with: replacement)
            field.text = String(repeating: "•", count: next.count)
            value.wrappedValue = next
            let offset = min(range.location + replacement.count, next.count)
            if let caret = field.position(from: field.beginningOfDocument, offset: offset) {
                field.selectedTextRange = field.textRange(from: caret, to: caret)
            }
            return false
        }
    }
}

struct FieldLabel: View {
    @Environment(\.crtAppearance) private var appearance
    let text: String
    var body: some View {
        Text(text.uppercased())
            .sifraFont(11.5, emphasis: true)
            .tracking(0.7)
            .foregroundStyle(appearance.faint)
    }
}

struct SectionHeading: View {
    @Environment(\.crtAppearance) private var appearance
    let text: String
    var trailing: String? = nil

    var body: some View {
        HStack {
            Text(text.uppercased())
                .sifraFont(11.5, emphasis: true)
                .tracking(0.8)
                .foregroundStyle(appearance.faint)
            Spacer()
            if let trailing {
                Text(trailing).sifraFont(12).foregroundStyle(appearance.faint)
            }
        }
    }
}

struct IconButton: View {
    @Environment(\.crtAppearance) private var appearance
    let systemName: String
    let label: String
    var tint: Color? = nil
    var filled = false
    var hitSize: CGFloat = 38
    var action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: systemName)
                .font(.system(size: 17, weight: .medium))
                .foregroundStyle(filled ? appearance.onAccent : (tint ?? appearance.dim))
                .frame(width: 38, height: 38)
                .background(
                    filled ? AnyShapeStyle(appearance.accent) : AnyShapeStyle(Color.clear),
                    in: RoundedRectangle(cornerRadius: 9, style: .continuous)
                )
                .frame(minWidth: hitSize, minHeight: hitSize)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(label)
    }
}

