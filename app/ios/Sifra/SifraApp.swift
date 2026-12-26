import AuthenticationServices
import CloudKit
import SwiftUI
import UIKit
import UIKit.UIGestureRecognizerSubclass

@main
struct SifraApp: App {
    @UIApplicationDelegateAdaptor(ICloudAppDelegate.self) private var appDelegate
    @StateObject private var store = VaultStore()
    @Environment(\.scenePhase) private var scenePhase
    @AppStorage("crtAppearance") private var appearance = CRTAppearance.green
    @AppStorage("crtGlitch") private var crtGlitch = true
    @AppStorage("typography") private var typography = SifraTypography.classic
    @State private var changingIcon = false

    var body: some Scene {
        WindowGroup {
            RootView()
                .sifraKeyboardDismissal()
                .sifraFont(.body)
                .environment(\.sifraTypography, typography)
                .environmentObject(store)
                .preferredColorScheme(appearance.colorScheme)
                .environment(\.crtAppearance, appearance)
                .environment(\.crtGlitch, crtGlitch)
                .tint(appearance.accent)
                .onChange(of: appearance, initial: true) { _, selected in
                    if AutoFillVault.isEnabled {
                        UserDefaults(suiteName: AutoFillVault.group)?.set(selected.rawValue, forKey: "crtAppearance")
                    }
                    syncAppIcon()
                }
                .onChange(of: crtGlitch, initial: true) { _, enabled in
                    if AutoFillVault.isEnabled {
                        UserDefaults(suiteName: AutoFillVault.group)?.set(enabled, forKey: "crtGlitch")
                    }
                }
                .onChange(of: typography, initial: true) { _, selected in
                    if AutoFillVault.isEnabled {
                        UserDefaults(suiteName: AutoFillVault.group)?.set(selected.rawValue, forKey: "typography")
                    }
                }
                .background {
                    VaultActivityMonitor(onActivity: store.noteActivity)
                }
                .onReceive(NotificationCenter.default.publisher(for: UITextField.textDidChangeNotification)) { _ in
                    store.noteActivity()
                }
                .onReceive(NotificationCenter.default.publisher(for: UITextView.textDidChangeNotification)) { _ in
                    store.noteActivity()
                }
                .onChange(of: scenePhase, initial: true) { _, phase in
                    store.setSceneActive(phase == .active, enteringBackground: phase == .background)
                    if phase == .active { syncAppIcon() }
                }
        }
    }

    private var preferredAppIcon: String? {
        switch appearance {
        case .green: nil
        case .amber: "AppIcon-Amber"
        case .paper: "AppIcon-Paper"
        }
    }

    @MainActor private func syncAppIcon() {
        let application = UIApplication.shared
        let icon = preferredAppIcon
        guard scenePhase == .active, !changingIcon, application.supportsAlternateIcons,
              application.alternateIconName != icon else { return }

        changingIcon = true
        application.setAlternateIconName(icon) { error in
            Task { @MainActor in
                changingIcon = false
                if let error { NSLog("Sifra could not change the app icon: %@", error.localizedDescription) }
                if preferredAppIcon != icon { syncAppIcon() }
            }
        }
    }
}

private struct VaultActivityMonitor: UIViewRepresentable {
    var onActivity: () -> Void

    func makeUIView(context: Context) -> MonitorView {
        let view = MonitorView()
        view.isUserInteractionEnabled = false
        return view
    }

    func updateUIView(_ view: MonitorView, context: Context) {
        view.observer.onActivity = onActivity
    }

    final class MonitorView: UIView {
        let observer = TouchObserver()

        override func didMoveToWindow() {
            super.didMoveToWindow()
            observer.view?.removeGestureRecognizer(observer)
            window?.addGestureRecognizer(observer)
        }
    }

    // Observe touches across the window, including sheets, without taking over any gestures.
    final class TouchObserver: UIGestureRecognizer {
        var onActivity: (() -> Void)?

        override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent) {
            onActivity?()
        }

        override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent) {
            onActivity?()
        }

        override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent) {
            state = .failed
        }

        override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent) {
            state = .failed
        }

        override func canPrevent(_ preventedGestureRecognizer: UIGestureRecognizer) -> Bool { false }
        override func canBePrevented(by preventingGestureRecognizer: UIGestureRecognizer) -> Bool { false }
    }
}

struct RootView: View {
    @Environment(\.crtAppearance) private var appearance
    @EnvironmentObject private var store: VaultStore
    @ObservedObject private var invitation = ICloudInvitation.shared
    @State private var receivedCredentials: ReceivedCredentials?
    @State private var receivingCredentials = false
    @State private var importingFirstVault = false

    var body: some View {
        if #available(iOS 26.0, *) {
            content.onContinueUserActivity(ASCredentialExchangeActivity, perform: receiveCredentials)
        } else {
            content
        }
    }

    private var content: some View {
        ZStack {
            CRTBackground().ignoresSafeArea()
            if !store.hasVault && (store.previewScreen == "onboarding" || importingFirstVault) {
                OnboardingView(received: $receivedCredentials)
            } else if store.isLocked {
                UnlockView()
            } else {
                VaultHomeView()
            }
        }
        .crtTransition(store.isLocked, intense: !store.isLocked)
        .animation(.easeInOut(duration: 0.18), value: store.isLocked)
        .animation(.easeInOut(duration: 0.18), value: store.hasVault)
        .sifraSheet(isPresented: Binding(
            get: { receivedCredentials != nil && !importingFirstVault && !store.isLocked },
            set: { if !$0 { receivedCredentials = nil } }
        )) {
            if let receivedCredentials {
                ManagedVaultSheet(defaultName: "Imported credentials", existingURL: nil, received: receivedCredentials)
            }
        }
        .onChange(of: receivedCredentials == nil) { _, empty in
            if empty { importingFirstVault = false }
        }
        .sifraSheet(isPresented: Binding(get: { invitation.accepted && (!store.isLocked || !store.hasVault) },
                                    set: { if !$0 { invitation.accepted = false } })) {
            OpenVaultView(openingPrimary: !store.hasVault, listICloudOnAppear: true)
        }
        .onReceive(invitation.$error) { if let message = $0 { store.toast = message } }
        .restoredVaultIconPrompt(store: store, origins: $store.restoredIconOrigins, enabled: !store.isLocked)
        .alert(store.cloudConflict?.readOnly == true ? "iCloud vault is read-only" : "A different cloud vault was found",
               isPresented: Binding(
            get: { store.cloudConflict != nil && !store.cloudKeyChanged },
            set: { if !$0 && !store.cloudKeyChanged { store.cloudConflict = nil } }
        ), presenting: store.cloudConflict) { remote in
            Button("Use cloud copy", role: .destructive) {
                do { try store.useRemoteCloudCopy(remote) }
                catch { store.toast = error.localizedDescription }
            }
            if !remote.readOnly {
                Button("Keep this device and upload") {
                    Task {
                        do { try await store.keepLocalCloudCopy(insteadOf: remote) }
                        catch { store.toast = error.localizedDescription }
                    }
                }
            }
            Button("Cancel", role: .cancel) { store.cloudConflict = nil }
        } message: { remote in
            Text(remote.readOnly
                 ? "Use the cloud copy or cancel to keep your local edits."
                 : "Choose which encrypted vault to keep. The other copy is left untouched until you choose.")
        }
        .overlay(alignment: .bottom) {
            if let toast = store.toast {
                Text(toast)
                    .sifraFont(14, emphasis: true)
                    .foregroundStyle(appearance.text)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .background(appearance.card, in: Capsule())
                    .overlay(Capsule().strokeBorder(appearance.borderSoft, lineWidth: 1))
                    .shadow(color: .black.opacity(0.25), radius: 12, y: 4)
                    .padding(.bottom, 24)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                    .task(id: toast) {
                        try? await Task.sleep(for: .seconds(1.8))
                        if store.toast == toast { store.toast = nil }
                    }
            }
        }
        .animation(.easeInOut(duration: 0.18), value: store.toast)
    }

    @available(iOS 26.0, *)
    private func receiveCredentials(_ activity: NSUserActivity) {
        guard store.previewScreen == nil, !receivingCredentials, receivedCredentials == nil,
              let token = activity.userInfo?[ASCredentialImportToken] as? UUID else { return }
        receivingCredentials = true
        Task {
            defer { receivingCredentials = false }
            do {
                let data = try await ASCredentialImportManager().importCredentials(token: token)
                let received = ReceivedCredentials(data)
                guard !received.entries.isEmpty else {
                    store.toast = "The transfer contained no supported credentials."
                    return
                }
                importingFirstVault = !store.hasVault
                receivedCredentials = received
                if store.hasVault && store.isLocked {
                    store.toast = "Unlock Sifra to finish importing."
                }
            } catch {
                store.toast = "Could not receive the credentials. Start the transfer again from the source app."
            }
        }
    }
}

@MainActor private final class ICloudInvitation: ObservableObject {
    static let shared = ICloudInvitation()
    @Published var accepted = false
    @Published var error: String?

    func accept(_ metadata: CKShare.Metadata) {
        SifraCloudKitAccept(metadata) { error in
            Task { @MainActor in
                self.error = error?.localizedDescription
                if error == nil { self.accepted = true }
            }
        }
    }
}

final class ICloudAppDelegate: NSObject, UIApplicationDelegate {
    func application(_ application: UIApplication, configurationForConnecting session: UISceneSession,
                     options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        let configuration = UISceneConfiguration(name: nil, sessionRole: session.role)
        configuration.delegateClass = ICloudSceneDelegate.self
        return configuration
    }
}

final class ICloudSceneDelegate: NSObject, UIWindowSceneDelegate {
    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options: UIScene.ConnectionOptions) {
        if let metadata = options.cloudKitShareMetadata { ICloudInvitation.shared.accept(metadata) }
    }

    func windowScene(_ windowScene: UIWindowScene, userDidAcceptCloudKitShareWith metadata: CKShare.Metadata) {
        ICloudInvitation.shared.accept(metadata)
    }
}
