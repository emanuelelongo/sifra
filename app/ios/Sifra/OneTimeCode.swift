import AVFoundation
import SwiftUI
import VisionKit

private enum TotpAlgorithm: String, Codable, CaseIterable {
    case SHA1, SHA256, SHA512

    var label: String { "SHA-" + rawValue.dropFirst(3) }
}

private struct TotpConfiguration: Codable {
    var secret = ""
    var algorithm = TotpAlgorithm.SHA1
    var digits = 6
    var period: UInt32 = 30
    var epoch: UInt64 = 0

    init() {}

    init?(qrCode: String) {
        guard let url = URLComponents(string: qrCode),
              url.scheme?.lowercased() == "otpauth", url.host?.lowercased() == "totp" else {
            return nil
        }
        let names = Set(["secret", "algorithm", "digits", "period", "t0"])
        var parameters: [String: String] = [:]
        for item in url.queryItems ?? [] where names.contains(item.name.lowercased()) {
            let name = item.name.lowercased()
            guard let value = item.value, parameters[name] == nil else { return nil }
            parameters[name] = value
        }
        guard let secret = parameters["secret"],
              let algorithm = TotpAlgorithm(rawValue: (parameters["algorithm"] ?? "SHA1").uppercased()),
              let digits = Int(parameters["digits"] ?? "6"),
              let period = UInt32(parameters["period"] ?? "30"),
              let epoch = UInt64(parameters["t0"] ?? "0") else { return nil }
        self.secret = secret
        self.algorithm = algorithm
        self.digits = digits
        self.period = period
        self.epoch = epoch
    }
}

struct TotpCodeView: View {
    let value: String

    static func isConfigured(_ value: String) -> Bool {
        TotpReading.read(value, validateOnly: true) != nil
    }

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let reading = TotpReading.read(value, at: context.date)
            HStack(spacing: 8) {
                TotpDigits(reading: reading)
                if reading != nil {
                    Spacer(minLength: 4)
                    TotpCopyButton(value: value)
                }
            }
        }
    }
}

struct TotpCodeListRow: View {
    @Environment(\.crtAppearance) private var appearance
    let title: String
    let entry: Entry
    let location: VaultEntryLocation
    let value: String

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let reading = TotpReading.read(value, at: context.date)
            ZStack(alignment: .trailing) {
                NavigationLink(value: location) {
                    HStack(spacing: 12) {
                        WebsiteEntryIcon(entry: entry, size: 42)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(title)
                                .sifraFont(.headline)
                                .foregroundStyle(appearance.text)
                            TotpDigits(reading: reading)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .padding(.leading, 18)
                    .padding(.trailing, reading == nil ? 18 : 62)
                    .padding(.vertical, 10)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                if reading != nil {
                    TotpCopyButton(value: value, hitSize: 44)
                        .padding(.trailing, 9)
                }
            }
        }
    }
}

private struct TotpDigits: View {
    @Environment(\.crtAppearance) private var appearance
    let reading: TotpReading?

    var body: some View {
        if let reading {
            HStack(spacing: 8) {
                Text(reading.code)
                    .sifraFont(20, relativeTo: .title3, emphasis: true, technical: true)
                    .foregroundStyle(appearance.text)
                Text("\(reading.remaining)s")
                    .sifraFont(13, relativeTo: .footnote, technical: true)
                    .foregroundStyle(appearance.dim)
                    .accessibilityLabel("\(reading.remaining) seconds remaining")
            }
        } else {
            Text("Code unavailable")
                .sifraFont(.footnote)
                .foregroundStyle(appearance.dim)
        }
    }
}

private struct TotpCopyButton: View {
    @Environment(\.crtAppearance) private var appearance
    let value: String
    var hitSize: CGFloat = 26
    @EnvironmentObject private var store: VaultStore

    var body: some View {
        Button {
            if let current = TotpReading.read(value) {
                store.copy(current.code, label: "One-time code")
            }
        } label: {
            Image(systemName: "doc.on.doc")
                .font(.system(size: 14))
                .foregroundStyle(appearance.accent)
                .frame(width: hitSize, height: hitSize)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Copy one-time code")
    }
}

struct TotpConfigurationView: View {
    @Environment(\.crtAppearance) private var appearance
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var store: VaultStore
    @State private var config: TotpConfiguration
    @State private var periodText: String
    @State private var epochText: String
    @State private var scanning = false
    @State private var scanError: String?
    let onSave: (String) -> Void

    init(value: String, onSave: @escaping (String) -> Void) {
        let configuration = (try? SifraJSON.decoder.decode(TotpConfiguration.self, from: Data(value.utf8))) ?? TotpConfiguration()
        _config = State(initialValue: configuration)
        _periodText = State(initialValue: String(configuration.period))
        _epochText = State(initialValue: String(configuration.epoch))
        self.onSave = onSave
    }

    private var encodedConfiguration: String {
        guard let period = UInt32(periodText), let epoch = UInt64(epochText) else { return "" }
        var configuration = config
        configuration.period = period
        configuration.epoch = epoch
        return SifraJSON.string(configuration) ?? ""
    }

    var body: some View {
        let encoded = encodedConfiguration
        let valid = TotpCodeView.isConfigured(encoded)
        VaultSheetLayout(alignment: .top) {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    SifraTextField(placeholder: "Base32 key", text: $config.secret, secure: true)
                    IconButton(systemName: "doc.on.doc", label: "Copy Base32 key", tint: appearance.accent) {
                        store.copy(config.secret, label: "Base32 key")
                    }
                    .disabled(config.secret.isEmpty)
                }
                if !config.secret.isEmpty && !valid {
                    Text("Check the Base32 key and code parameters.")
                        .foregroundStyle(SifraTheme.red)
                }
                VaultSheetAction(title: "Scan QR code", icon: "qrcode.viewfinder", action: openScanner)
                LabeledContent("Algorithm") {
                    CRTDropdown(title: "Algorithm", selection: $config.algorithm,
                                options: TotpAlgorithm.allCases, label: { $0.label })
                }
                LabeledContent("Digits") {
                    CRTDropdown(title: "Digits", selection: $config.digits, options: Array(6...8), label: String.init)
                }
                LabeledContent("Period (seconds)") {
                    SifraTextField(placeholder: "30", text: $periodText)
                        .keyboardType(.numberPad)
                        .multilineTextAlignment(.trailing)
                        .frame(maxWidth: 108)
                }
                LabeledContent("Start time (Unix seconds)") {
                    SifraTextField(placeholder: "0", text: $epochText)
                        .keyboardType(.numberPad)
                        .multilineTextAlignment(.trailing)
                        .frame(maxWidth: 108)
                }
                PrimaryButton(title: "Save") {
                    onSave(encoded)
                    dismiss()
                }
                .disabled(!valid)
            }
        }
        .panelHeader("Configure one-time code") {
            PanelHeaderButton("Cancel") { dismiss() }
        }
        .sifraSheet(isPresented: $scanning) {
            TotpQRScanner(onRead: acceptQRCode, onError: { message in
                scanning = false
                scanError = message
            })
            .ignoresSafeArea(edges: .bottom)
            .crtSheetSurface()
            .panelHeader("Scan QR code") {
                PanelHeaderButton("Cancel") { scanning = false }
            }
        }
        .alert("QR scan", isPresented: Binding(
            get: { scanError != nil },
            set: { if !$0 { scanError = nil } }
        )) {
            Button("OK") { scanError = nil }
        } message: {
            Text(scanError ?? "")
        }
    }

    private func openScanner() {
        guard DataScannerViewController.isSupported else {
            scanError = "QR scanning is unavailable on this device. Enter the key manually."
            return
        }
        Task { @MainActor in
            guard await AVCaptureDevice.requestAccess(for: .video) else {
                scanError = "Allow camera access in Settings to scan a QR code."
                return
            }
            guard DataScannerViewController.isAvailable else {
                scanError = "The camera is unavailable."
                return
            }
            scanning = true
        }
    }

    private func acceptQRCode(_ text: String) {
        scanning = false
        guard let scanned = TotpConfiguration(qrCode: text),
              let encoded = SifraJSON.string(scanned), TotpCodeView.isConfigured(encoded) else {
            scanError = "This QR code does not contain a valid TOTP configuration."
            return
        }
        config = scanned
        periodText = String(scanned.period)
        epochText = String(scanned.epoch)
    }
}

private struct TotpQRScanner: UIViewControllerRepresentable {
    let onRead: (String) -> Void
    let onError: (String) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .balanced,
            recognizesMultipleItems: false,
            isHighlightingEnabled: true
        )
        scanner.delegate = context.coordinator
        do {
            try scanner.startScanning()
        } catch {
            Task { @MainActor in onError("The camera could not start.") }
        }
        return scanner
    }

    func updateUIViewController(_ controller: DataScannerViewController, context: Context) {}

    static func dismantleUIViewController(_ controller: DataScannerViewController, coordinator: Coordinator) {
        controller.stopScanning()
    }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let scanner: TotpQRScanner
        private var finished = false

        init(_ scanner: TotpQRScanner) { self.scanner = scanner }

        func dataScanner(_ controller: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            guard !finished else { return }
            for item in addedItems {
                if case .barcode(let barcode) = item, let text = barcode.payloadStringValue {
                    finished = true
                    controller.stopScanning()
                    scanner.onRead(text)
                    return
                }
            }
        }

        func dataScanner(_ controller: DataScannerViewController, becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) {
            guard !finished else { return }
            finished = true
            scanner.onError("The camera is unavailable.")
        }
    }
}
