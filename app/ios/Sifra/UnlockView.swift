import SwiftUI
import Vision
import AVFoundation
import CoreImage.CIFilterBuiltins
import UniformTypeIdentifiers

struct UnlockView: View {
    @Environment(\.crtAppearance) private var appearance
    @EnvironmentObject private var store: VaultStore
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase
    @State private var password = ""
    private var keychainUnlock: Bool { store.usesKeychainOnly }
    private var canUnlockWithBiometrics: Bool { store.biometricUnlockEnabled && store.biometricUnlockName != nil }
    @State private var revealing = false
    @State private var error: String?
    @State private var sheet: LoginSheet?
    @State private var working = false
    @State private var biometricAttempt = 0
    @ScaledMetric(relativeTo: .body) private var startActionSize = 19.0
    @FocusState private var focused: Bool

    private static let dialStops: [Double] = [0, 5, 97, 112, 29, 25, 0, -86, -93, -110, -19, -6]
    private enum UnlockMethod { case password, deviceCredentials, biometrics }

    private enum LoginSheet: Identifiable {
        case settings, create, open, backup, local(URL)
        var id: String {
            switch self {
            case .settings: "settings"
            case .create: "create"
            case .open: "open"
            case .backup: "backup"
            case .local(let url): url.absoluteString
            }
        }
    }

    private var shouldFocusPassword: Bool {
        store.hasVault && !keychainUnlock && !canUnlockWithBiometrics
    }

    private var dialAngle: Angle {
        let stop = password.unicodeScalars.count % Self.dialStops.count
        return .degrees(Self.dialStops[stop])
    }

    var body: some View {
        loginForm
        .overlay(alignment: .top) {
            unlockToolbar
        }
        .onAppear {
            focused = shouldFocusPassword
            error = store.errorMessage
        }
        .onChange(of: scenePhase, initial: true) { _, phase in
            guard phase == .active, store.consumeAutomaticFaceIDAttempt(),
                  store.previewScreen == nil, sheet == nil,
                  canUnlockWithBiometrics, store.biometricUnlockName == "Face ID" else { return }
            unlockUsingBiometrics()
        }
        .sifraSheet(item: $sheet, onDismiss: {
            error = store.errorMessage
            focused = shouldFocusPassword
        }) { destination in
            switch destination {
            case .settings:
                LockedVaultSettingsView { sheet = .local($0) }
                    .environmentObject(store)
            case .create:
                LoginSetupSheet { OnboardingView() }
            case .backup:
                SifraBackupSheet(creating: false).environmentObject(store)
            case .open:
                OpenVaultView(openingPrimary: true) { sheet = .local($0) }
            case .local(let url):
                VaultAccessSheet(store: store, candidate: url, filename: url.lastPathComponent, asPrimary: true,
                                 allowsExisting: true, open: { access, password, useKeychain in
                    try await store.openLocalPrimaryVault(at: url, access: access, password: password, useKeychain: useKeychain)
                }, onAdded: {})
            }
        }
    }

    private var unlockToolbar: some View {
        HStack {
            Spacer()
            if store.hasVault, canUnlockWithBiometrics, let name = store.biometricUnlockName {
                Button(action: unlockUsingBiometrics) {
                    Image(systemName: name == "Face ID" ? "faceid" : "touchid")
                        .font(.system(size: 19, weight: .medium))
                        .foregroundStyle(appearance.accent)
                        .frame(width: 44, height: 44)
                        .background(appearance.card, in: Circle())
                        .overlay(Circle().strokeBorder(appearance.border, lineWidth: 1))
                        .contentShape(Circle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Unlock with \(name)")
                .disabled(working)
            }
            if store.hasLockedVaultSettings {
                Button {
                    focused = false
                    password = ""
                    revealing = false
                    sheet = .settings
                } label: {
                    Image(systemName: "gearshape")
                        .font(.system(size: 18, weight: .medium))
                        .foregroundStyle(appearance.dim)
                        .frame(width: 44, height: 44)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Settings")
                .accessibilityIdentifier("locked-settings")
                .disabled(working)
            }
        }
        .padding(.horizontal, 16)
    }

    private var loginForm: some View {
        GeometryReader { geometry in
            let gap: CGFloat = 18
            let verticalPadding: CGFloat = 16
            let halfHeight = max(0, (geometry.size.height - gap) / 2 - verticalPadding)
            ScrollView {
                VStack(spacing: gap) {
                    KeyframeAnimator(initialValue: 0.0, trigger: biometricAttempt) { offset in
                        SifraLogo(size: 160, phosphor: true,
                                 rotation: reduceMotion ? .zero : .degrees(dialAngle.degrees + offset),
                                 idleGlitch: sheet == nil && !working)
                            .animation(
                                reduceMotion ? nil : .interpolatingSpring(stiffness: 190, damping: 18),
                                value: dialAngle
                            )
                    } keyframes: { _ in
                        SpringKeyframe(92, duration: 0.42, spring: .bouncy(duration: 0.30, extraBounce: 0.08))
                        SpringKeyframe(0, duration: 0.54, spring: .bouncy(duration: 0.36, extraBounce: 0.08))
                        LinearKeyframe(0, duration: 0.04, timingCurve: .easeOut)
                    }
                    .padding(.vertical, store.hasVault ? 0 : 10)
                    .frame(minHeight: store.hasVault ? halfHeight : nil, alignment: .bottom)

                    if store.hasVault {
                        VStack(alignment: .leading, spacing: 13) {
                            if !keychainUnlock {
                                VStack(alignment: .leading, spacing: 6) {
                                    FieldLabel(text: "Master password")
                                    HStack(spacing: 6) {
                                        Group {
                                            if revealing {
                                                TextField("Your master password", text: $password)
                                            } else {
                                                SecureField("Your master password", text: $password)
                                            }
                                        }
                                        .sifraFont(17)
                                        .textInputAutocapitalization(.never)
                                        .autocorrectionDisabled()
                                        // Not a login credential: suppress the system's
                                        // "Save Password?" prompt from AutoFill.
                                        .textContentType(.oneTimeCode)
                                        .submitLabel(.go)
                                        .onSubmit(unlock)
                                        .focused($focused)
                                        .disabled(working)

                                        Button {
                                            revealing.toggle()
                                        } label: {
                                            Image(systemName: revealing ? "eye.slash" : "eye")
                                                .font(.system(size: 15))
                                                .foregroundStyle(appearance.faint)
                                                .frame(width: 30, height: 30)
                                        }
                                        .buttonStyle(.plain)
                                        .accessibilityLabel(revealing ? "Hide password" : "Show password")
                                    }
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 8)
                                    .background(
                                        appearance.input,
                                        in: RoundedRectangle(cornerRadius: SifraTheme.smallCorner, style: .continuous)
                                    )
                                    .overlay(
                                        RoundedRectangle(cornerRadius: SifraTheme.smallCorner, style: .continuous)
                                            .strokeBorder(focused ? appearance.accent.opacity(0.7) : appearance.border, lineWidth: 1)
                                    )
                                }

                            }
                            if let error {
                                Label(error, systemImage: "exclamationmark.circle.fill")
                                    .sifraFont(13)
                                    .foregroundStyle(SifraTheme.red)
                                    .fixedSize(horizontal: false, vertical: true)
                            }

                            PrimaryButton(title: "Unlock", icon: "lock.fill", action: unlock)
                                .disabled(working || (!keychainUnlock && password.isEmpty))
                                .opacity(working || (!keychainUnlock && password.isEmpty) ? 0.65 : 1)
                        }
                        .padding(20)
                        .background(appearance.card, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 18, style: .continuous)
                                .strokeBorder(appearance.borderSoft, lineWidth: 1)
                        )
                        .frame(minHeight: halfHeight, alignment: .top)
                    } else if let error {
                        Label(error, systemImage: "exclamationmark.circle.fill")
                            .sifraFont(13)
                            .foregroundStyle(SifraTheme.red)
                    }

                    if !store.hasVault {
                        VStack(alignment: .leading, spacing: 8) {
                            startAction("Create a vault", icon: "plus", destination: .create)
                            startAction("Open a vault", icon: "folder", destination: .open)
                            if store.canRestoreBackup {
                                startAction("Restore backup", icon: "externaldrive", destination: .backup)
                            }
                            BackupCloudActions()
                        }
                        .sifraFont(startActionSize, emphasis: true)
                        .frame(maxWidth: .infinity)
                        .disabled(working)
                    }
                }
                .padding(.horizontal, 22)
                .padding(.vertical, verticalPadding)
                .frame(maxWidth: .infinity, minHeight: geometry.size.height)
            }
            .scrollDismissesKeyboard(.interactively)
        }
    }

    private func startAction(_ title: String, icon: String, destination: LoginSheet) -> some View {
        Button {
            focused = false
            sheet = destination
        } label: {
            Label {
                Text(title)
            } icon: {
                Image(systemName: icon)
                    .frame(width: startActionSize * 1.25, alignment: .leading)
            }
            .frame(minHeight: 44)
        }
    }

    private func unlock() {
        guard keychainUnlock || !password.isEmpty else { return }
        performUnlock(keychainUnlock ? .deviceCredentials : .password)
    }

    private func unlockUsingBiometrics() {
        guard canUnlockWithBiometrics else { return }
        performUnlock(keychainUnlock ? .deviceCredentials : .biometrics)
    }

    private func performUnlock(_ method: UnlockMethod) {
        guard !working, store.hasVault, store.isLocked else { return }
        working = true
        focused = false
        error = nil
        if !reduceMotion, method != .password, store.biometricUnlockName == "Face ID", canUnlockWithBiometrics {
            biometricAttempt += 1
        }
        Task {
            let opened: Bool
            switch method {
            case .deviceCredentials: opened = await store.unlockWithKeychain()
            case .biometrics: opened = await store.unlockWithBiometrics()
            case .password: opened = store.unlock(password: password)
            }
            working = false
            if opened {
                password = ""
                error = nil
            } else {
                error = store.errorMessage
            }
        }
    }
}


private struct LoginSetupSheet<Content: View>: View {
    @Environment(\.dismiss) private var dismiss
    @ViewBuilder let content: () -> Content

    var body: some View {
        content()
            .crtSheetSurface()
            .panelHeader {
                PanelHeaderButton("Cancel") { dismiss() }
            }
    }
}

struct SifraPairingSheet: View {
    @Environment(\.crtAppearance) private var appearance
    @ObservedObject var store: VaultStore
    let receiving: Bool
    var candidate: URL? = nil
    var onAdded: (() -> Void)? = nil
    var needsLocalProtection: Bool? = nil
    var complete: ((SifraCore.Pairing, String, String, Bool) async throws -> Void)? = nil
    var recoveryBytes: Data? = nil
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var pair: SifraCore.Pairing?
    @State private var code = ""
    @State private var scanned = ""
    @State private var showReply = false
    @State private var loadingAccess = false
    @State private var password = ""
    @State private var confirmation = ""
    @State private var error: String?
    @State private var scanning = false
    @State private var choosingImage = false
    @State private var cameraID = ""
    @State private var defineMasterPassword = false
    @State private var working = false

    private var chooseLocalProtection: Bool { needsLocalProtection ?? (candidate == nil) }
    private var useKeychain: Bool { chooseLocalProtection && store.canChooseKeychain && !defineMasterPassword }

    private var prefix: String { receiving ? "sifra:reply:1:" : "sifra:pair:1:" }

    private var sourceButtons: some View {
        HStack {
            Button(scanning ? "Stop camera" : "Camera", systemImage: "camera") {
                if scanning { scanning = false }
                else { Task { await startCamera() } }
            }
            Button("Local file", systemImage: "folder") { choosingImage = true }
            Button("Clipboard", systemImage: "clipboard") {
                perform {
                    if let image = UIPasteboard.general.image, let data = image.pngData() {
                        try readImage(data)
                    } else if let text = UIPasteboard.general.string {
                        try accept(text.trimmingCharacters(in: .whitespacesAndNewlines))
                    } else {
                        throw SifraError("Copy a Sifra pairing QR image or code first.")
                    }
                }
            }
        }
        .buttonStyle(.bordered)
        .labelStyle(.titleOnly)
    }

    private var cameraView: some View {
        Color.black
            .aspectRatio(4.0 / 5.0, contentMode: .fit)
            .overlay {
                SifraQRScanner(cameraID: cameraID, prefix: prefix) { value in
                    perform { try accept(value) }
                } failed: { reason in
                    scanning = false
                    error = reason
                }
                .id(cameraID)
            }
            .clipShape(RoundedRectangle(cornerRadius: 16))
            .accessibilityLabel("Camera preview")
            .frame(maxWidth: 360)
    }

    private func startCamera() async {
        guard await AVCaptureDevice.requestAccess(for: .video) else {
            error = "Allow camera access to scan the other device’s QR code."
            return
        }
        guard let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back)
                ?? AVCaptureDevice.default(for: .video) else {
            error = "No camera available."
            return
        }
        cameraID = device.uniqueID
        error = nil
        scanning = true
    }

    private func accept(_ value: String) throws {
        guard value.hasPrefix(prefix), value.utf8.count <= 1800 else {
            throw SifraError("No matching Sifra pairing QR code was found.")
        }
        scanning = false
        if !receiving { code = try store.pairingReply(value) }
        scanned = value
    }

    private func readImage(_ data: Data) throws {
        guard data.count <= 20 * 1024 * 1024 else { throw SifraError("The QR image is too large.") }
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        try VNImageRequestHandler(data: data).perform([request])
        guard let value = request.results?.compactMap(\.payloadStringValue).first(where: { $0.hasPrefix(prefix) }) else {
            throw SifraError("No matching Sifra pairing QR code was found.")
        }
        try accept(value)
    }

    private var pairingIllustration: some View {
        Image(systemName: "qrcode.viewfinder")
            .font(.system(size: 38, weight: .medium))
            .foregroundStyle(appearance.accentDeep)
            .frame(width: 76, height: 76)
            .background(appearance.accentSoft, in: RoundedRectangle(cornerRadius: 22))
            .accessibilityHidden(true)
    }

    private func pairingCode(_ image: UIImage) -> some View {
        Image(uiImage: image)
            .interpolation(.none)
            .resizable()
            .scaledToFit()
            .frame(maxWidth: 260)
    }

    private var shareSteps: some View {
        VStack(alignment: .leading, spacing: 20) {
            VStack(alignment: .leading, spacing: 12) {
                Text("1. Load pairing request").sifraFont(.headline).accessibilityAddTraits(.isHeader)
                VStack(spacing: 12) {
                    if scanning { cameraView } else { pairingIllustration }
                    sourceButtons
                }
                .frame(maxWidth: .infinity)
            }
            .disabled(!scanned.isEmpty)
            .opacity(scanned.isEmpty ? 1 : 0.45)

            VStack(alignment: .leading, spacing: 12) {
                Text("2. Share vault access").sifraFont(.headline).accessibilityAddTraits(.isHeader)
                if !code.isEmpty, let image = sifraQRImage(code) {
                    pairingCode(image)
                        .blur(radius: showReply ? 0 : 20, opaque: true)
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                        .frame(maxWidth: .infinity)
                        .accessibilityLabel("Encrypted reply QR code")
                        .accessibilityHidden(!showReply)
                    Toggle("Show QR code", isOn: $showReply)
                    if showReply {
                        sharePairingCode(image, title: "Sifra vault access")
                            .frame(maxWidth: .infinity)
                    }
                }
            }
            .disabled(scanned.isEmpty)
            .opacity(scanned.isEmpty ? 0.45 : 1)
        }
    }

    @ViewBuilder private func sharePairingCode(_ image: UIImage, title: String) -> some View {
        if let png = image.pngData() {
            ShareLink(item: PairingQRShare(png: png, filename: "\(title).png"),
                      preview: SharePreview(title, image: Image(uiImage: image))) {
                Label("Share QR code", systemImage: "square.and.arrow.up")
            }
        }
    }

    private var receiveSteps: some View {
        VStack(alignment: .leading, spacing: 20) {
            VStack(alignment: .leading, spacing: 12) {
                Text("1. Share pairing request").sifraFont(.headline).accessibilityAddTraits(.isHeader)
                if !loadingAccess, let image = code.isEmpty ? nil : sifraQRImage(code) {
                    VStack(spacing: 12) {
                        pairingCode(image)
                            .clipShape(RoundedRectangle(cornerRadius: 12))
                            .accessibilityLabel("Sifra pairing QR code")
                        sharePairingCode(image, title: "Sifra pairing request")
                    }
                    .frame(maxWidth: .infinity)
                } else if loadingAccess && scanned.isEmpty {
                    Button("Show pairing request") {
                        scanning = false
                        loadingAccess = false
                        error = nil
                    }
                }
            }

            VStack(alignment: .leading, spacing: 12) {
                Text("2. Load vault access QR code").sifraFont(.headline).accessibilityAddTraits(.isHeader)
                if loadingAccess {
                    if scanned.isEmpty {
                        VStack(spacing: 12) {
                            if scanning { cameraView }
                            sourceButtons.disabled(pair == nil)
                        }
                        .frame(maxWidth: .infinity)
                    } else {
                        finishReceiving
                    }
                }
            }
            .disabled(!loadingAccess)
            .opacity(loadingAccess ? 1 : 0.45)
        }
    }

    private var finishReceiving: some View {
        VStack(alignment: .leading, spacing: 12) {
            if chooseLocalProtection && store.canChooseKeychain {
                Toggle("Define master password", isOn: $defineMasterPassword)
                    .onChange(of: defineMasterPassword) {
                        password = ""
                        confirmation = ""
                        error = nil
                    }
            }
            if chooseLocalProtection && !store.usesKeychainOnly && !useKeychain {
                RevealablePasswordField(placeholder: "Local master password", text: $password)
                if store.canChooseKeychain {
                    RevealablePasswordField(placeholder: "Confirm local master password", text: $confirmation)
                }
            }
            PrimaryButton(title: recoveryBytes == nil ? "Add vault" : "Recover vault", icon: "lock.open") {
                let deviceAuth = !chooseLocalProtection || store.usesKeychainOnly || useKeychain
                guard let pair, deviceAuth || !store.canChooseKeychain || password == confirmation else {
                    error = "The local master passwords do not match."
                    return
                }
                working = true
                Task {
                    defer { working = false }
                    do {
                        if let complete {
                            try await complete(pair, scanned, password, useKeychain)
                        } else {
                            try await store.finishPairing(pair, reply: scanned, password: password,
                                                          useKeychain: useKeychain, at: candidate)
                        }
                        onAdded?()
                        dismiss()
                    } catch BiometricError.cancelled {
                        error = nil
                    } catch {
                        self.error = error.localizedDescription
                    }
                }
            }
            .disabled(working)
            Button("Load QR code again") { scanned = ""; error = nil }.disabled(working)
        }
    }

    var body: some View {
        VaultSheetLayout(alignment: .top) {
            VStack(spacing: 18) {
                Text(receiving ? "Get access from another device" : "Share access to \(store.vaultDisplayName())")
                    .sifraFont(.title2, emphasis: true)
                    .multilineTextAlignment(.center)
                    .accessibilityAddTraits(.isHeader)
                    .frame(maxWidth: .infinity)
                    .crtTransition([loadingAccess, !scanned.isEmpty])
                if receiving {
                    receiveSteps
                } else {
                    shareSteps
                }
                if let error { Text(error).foregroundStyle(.red) }
            }
        }
        .panelHeader {
            PanelHeaderButton("Cancel") { dismiss() }
        } trailing: {
            if receiving && !loadingAccess {
                PanelHeaderButton("Continue") { loadingAccess = true }
                    .disabled(code.isEmpty)
            }
        }
        .task {
            if receiving {
                perform {
                    let started = try recoveryBytes.map { try SifraCore.Pairing(bytes: $0) } ?? store.startPairing(at: candidate)
                    pair = started
                    code = started.request
                }
            }
            try? await Task.sleep(for: .seconds(120))
            if !Task.isCancelled { dismiss() }
        }
        .fileImporter(isPresented: $choosingImage, allowedContentTypes: [.image]) { result in
            perform {
                let url = try result.get()
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                let handle = try FileHandle(forReadingFrom: url)
                defer { try? handle.close() }
                try readImage(handle.read(upToCount: 20 * 1024 * 1024 + 1) ?? Data())
            }
        }
        .onChange(of: scenePhase) { _, phase in if phase == .background { dismiss() } }
        .onChange(of: store.isLocked) { _, locked in if locked && !receiving { dismiss() } }
    }

    private func perform(_ action: () throws -> Void) {
        do { try action(); error = nil }
        catch { self.error = error.localizedDescription }
    }
}

private struct PairingQRShare: Transferable {
    let png: Data
    let filename: String

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(exportedContentType: .png) { (item: Self) in
            let directory = FileManager.default.temporaryDirectory
                .appendingPathComponent(UUID().uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
            let file = directory.appendingPathComponent(item.filename)
            try item.png.write(to: file, options: [.atomic, .completeFileProtection])
            return SentTransferredFile(file)
        }
    }
}

func sifraQRImage(_ text: String) -> UIImage? {
    let filter = CIFilter.qrCodeGenerator()
    filter.message = Data(text.utf8)
    guard let output = filter.outputImage,
          let image = CIContext().createCGImage(output, from: output.extent) else { return nil }
    let pixelsPerModule = 8
    let margin = CGFloat(4 * pixelsPerModule)
    let codeSize = CGSize(width: image.width * pixelsPerModule, height: image.height * pixelsPerModule)
    let size = CGSize(width: codeSize.width + 2 * margin, height: codeSize.height + 2 * margin)
    let format = UIGraphicsImageRendererFormat()
    format.scale = 1
    format.opaque = true
    return UIGraphicsImageRenderer(size: size, format: format).image { context in
        UIColor.white.setFill()
        context.fill(CGRect(origin: .zero, size: size))
        context.cgContext.interpolationQuality = .none
        UIImage(cgImage: image).draw(in: CGRect(origin: CGPoint(x: margin, y: margin), size: codeSize))
    }
}

struct SifraQRScanner: UIViewRepresentable {
    let cameraID: String
    let prefix: String
    let found: (String) -> Void
    let failed: (String) -> Void

    final class Preview: UIView {
        override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }

        override func layoutSubviews() {
            super.layoutSubviews()
            let preview = layer as! AVCaptureVideoPreviewLayer
            let angle: CGFloat
            switch window?.windowScene?.interfaceOrientation {
            case .landscapeLeft: angle = 0
            case .landscapeRight: angle = 180
            case .portraitUpsideDown: angle = 270
            default: angle = 90
            }
            if let connection = preview.connection, connection.isVideoRotationAngleSupported(angle) {
                connection.videoRotationAngle = angle
            }
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(owner: self) }

    func makeUIView(context: Context) -> Preview {
        let view = Preview()
        let preview = view.layer as! AVCaptureVideoPreviewLayer
        preview.videoGravity = .resizeAspectFill
        preview.session = context.coordinator.session
        context.coordinator.start(cameraID) { [weak view] in view?.setNeedsLayout() }
        return view
    }

    func updateUIView(_ view: Preview, context: Context) {}

    static func dismantleUIView(_ view: Preview, coordinator: Coordinator) {
        coordinator.stop()
    }

    final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate, @unchecked Sendable {
        let session = AVCaptureSession()
        private let queue = DispatchQueue(label: "com.sifra.pairing-camera")
        private let owner: SifraQRScanner
        private var delivered = false

        init(owner: SifraQRScanner) { self.owner = owner }

        func start(_ id: String, ready: @escaping @MainActor @Sendable () -> Void) {
            queue.async {
                let output = AVCaptureMetadataOutput()
                guard let device = AVCaptureDevice(uniqueID: id),
                      let input = try? AVCaptureDeviceInput(device: device),
                      self.session.canAddInput(input) else {
                    DispatchQueue.main.async { self.owner.failed("Camera unavailable.") }
                    return
                }
                self.session.addInput(input)
                guard self.session.canAddOutput(output) else {
                    DispatchQueue.main.async { self.owner.failed("QR scanning is unavailable.") }
                    return
                }
                self.session.addOutput(output)
                guard output.availableMetadataObjectTypes.contains(.qr) else {
                    DispatchQueue.main.async { self.owner.failed("QR scanning is unavailable.") }
                    return
                }
                output.setMetadataObjectsDelegate(self, queue: .main)
                output.metadataObjectTypes = [.qr]
                self.session.startRunning()
                DispatchQueue.main.async { ready() }
            }
        }

        func stop() {
            delivered = true
            queue.async { self.session.stopRunning() }
        }

        func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject],
                            from connection: AVCaptureConnection) {
            guard !delivered, let value = objects.compactMap({
                ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue
            }).first(where: { code in
                code.utf8.count <= 1800 && code.hasPrefix(owner.prefix)
            }) else { return }
            delivered = true
            owner.found(value)
        }
    }
}
