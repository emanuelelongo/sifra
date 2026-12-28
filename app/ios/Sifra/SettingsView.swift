import CloudKit
import SwiftUI
import AVFoundation
import PDFKit
import Vision
import UniformTypeIdentifiers

private let vaultDeletionMessage = "This permanently deletes the local vault file. Any separate cloud sync copies are kept."
private let entryImportTypes = [
    UTType.json, .commaSeparatedText, .zip, UTType(filenameExtension: "1pux")
].compactMap { $0 }

private extension RecentVault {
    var settingsURL: URL? {
        (try? resolve().standardizedFileURL) ?? lastKnownPath.map { URL(fileURLWithPath: $0).standardizedFileURL }
    }

    @MainActor var settingsStorage: String? {
        settingsURL.map { url in
            let provider = CloudSyncService.shared.link(for: url).provider
            if provider != .local { return provider.title }
            return "Device only"
        }
    }
}

private struct SettingsVaultRow: View {
    @Environment(\.crtAppearance) private var appearance
    let name: String
    let storage: String?
    let status: String?
    let selected: Bool

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: status == nil ? "lock.doc" : "exclamationmark.triangle")
                .foregroundStyle(status == nil ? appearance.accent : SifraTheme.red)
                .frame(width: 22)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: name)
                    .foregroundStyle(appearance.text)
                if let storage {
                    Text(verbatim: storage)
                        .sifraFont(.caption)
                        .foregroundStyle(appearance.dim)
                }
                if let status {
                    Text(verbatim: status).sifraFont(.caption).foregroundStyle(SifraTheme.red)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Image(systemName: "checkmark")
                .foregroundStyle(appearance.accent)
                .frame(width: 20)
                .opacity(selected ? 1 : 0)
                .accessibilityHidden(true)
        }
        .frame(minHeight: 44)
        .contentShape(Rectangle())
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

struct SettingsView: View {
    @EnvironmentObject private var owner: VaultStore
    @Environment(\.crtAppearance) private var appearance
    @State private var context: VaultStore?

    var body: some View {
        VaultSettingsView(owner: owner, store: context ?? owner, selectVault: { vault in
            context = try owner.settingsContext(for: vault.id)
        })
        .modifier(CloudKeyChangeAlert(owner: owner, enabled: true))
        .environment(\.colorScheme, appearance.colorScheme)
        .preferredColorScheme(appearance.colorScheme)
        .onAppear {
            context = try? owner.settingsContext()
        }
    }
}

struct LockedVaultSettingsView: View {
    @EnvironmentObject private var store: VaultStore
    @Environment(\.dismiss) private var dismiss
    let onRelink: (URL) -> Void
    @State private var selection: Target?
    @State private var detached: [DetachedVault] = []
    @State private var confirmation: Removal?
    @State private var busy = false
    @State private var error: String?
    @State private var showingAbout = false

    private enum Target: Equatable { case linked(UUID), detached(URL) }

    private struct DetachedVault: Identifiable {
        enum Status: String {
            case unlinked = "Unlinked"
            case unsupported = "Unsupported format"
            case unavailable = "Unavailable"
        }

        let url: URL
        let status: Status
        var id: URL { url }
        var name: String { url.deletingPathExtension().lastPathComponent }
    }

    private struct Removal {
        let target: Target
        let name: String
        let deleteFile: Bool

        var title: String { deleteFile ? "Permanently delete vault?" : "Unlink vault?" }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                SifraCard {
                    VStack(alignment: .leading, spacing: 10) {
                        BackupRestoreButton(store: store)
                        Button("About", systemImage: "info.circle") { showingAbout = true }
                    }
                    .disabled(busy)
                }
                SifraCard {
                    LazyVStack(alignment: .leading, spacing: 8) {
                        Text("Vaults")
                            .sifraFont(.headline)
                            .accessibilityAddTraits(.isHeader)
                        ForEach(store.sortedVaults) { profile in
                            let available = store.vaultFileAvailable(profile)
                            vaultRow(target: .linked(profile.id), name: profile.displayName,
                                     storage: available ? profile.settingsStorage : nil,
                                     status: available ? nil : "Unavailable")
                        }
                        ForEach(detached) { file in
                            vaultRow(target: .detached(file.url), name: file.name, storage: nil,
                                     status: file.status.rawValue)
                        }
                        if store.recentVaults.isEmpty && detached.isEmpty {
                            Text("No vaults configured").foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 12)
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if selection != nil {
                VStack(alignment: .leading, spacing: 8) {
                    vaultActions
                    if let error { Text(error).foregroundStyle(SifraTheme.red) }
                }
                .padding(.horizontal, 18)
                .padding(.vertical, 8)
            }
        }
        .crtSheetSurface()
        .panelHeader("Settings") { EmptyView() } trailing: {
            PanelHeaderButton("Done") { dismiss() }
                .disabled(busy)
        }
        .sifraSheet(isPresented: $showingAbout) {
            ScrollView {
                SifraAboutContent()
                    .padding(18)
            }
            .crtSheetSurface()
            .panelHeader("About") {
                PanelHeaderButton("Done") { showingAbout = false }
            }
        }
        .alert(confirmation?.title ?? "Remove vault", isPresented: Binding(
            get: { confirmation != nil },
            set: { if !$0 { confirmation = nil } }
        ), presenting: confirmation) { removal in
            Button(removal.deleteFile ? "Delete permanently" : "Unlink", role: .destructive) {
                remove(removal)
            }
            Button("Cancel", role: .cancel) {}
        } message: { removal in
            Text(removal.deleteFile
                 ? vaultDeletionMessage
                 : "This removes \(removal.name) from this device’s settings. The vault file stays in place.")
        }
        .onAppear(perform: refreshDetachedVaults)
        .onChange(of: store.recentVaults.map(\.id)) { refreshDetachedVaults() }
    }

    @ViewBuilder
    private var vaultActions: some View {
        if case .detached(let url) = selection, let file = detached.first(where: { $0.url == url }) {
            SifraCard(padding: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    if file.status == .unlinked {
                        LockedVaultAction(title: "Relink vault", icon: "link") {
                            guard detachedStatus(at: url) == .unlinked else {
                                refreshDetachedVaults()
                                error = "The vault file is unavailable."
                                return
                            }
                            onRelink(url)
                        }
                    }
                    LockedVaultAction(title: "Permanently delete vault", icon: "trash", role: .destructive) {
                        confirmation = Removal(target: .detached(url), name: file.name, deleteFile: true)
                    }
                }
            }
            .disabled(busy)
        }
        if case .linked(let id) = selection, let profile = store.recentVaults.first(where: { $0.id == id }) {
            SifraCard(padding: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    LockedVaultAction(title: "Unlink vault", icon: "link", role: .destructive) {
                        confirmation = Removal(target: .linked(id), name: profile.displayName, deleteFile: false)
                    }
                    LockedVaultAction(title: "Permanently delete vault", icon: "trash", role: .destructive) {
                        confirmation = Removal(target: .linked(id), name: profile.displayName, deleteFile: true)
                    }
                    .disabled(!store.vaultFileAvailable(profile))
                }
            }
            .disabled(busy || store.cloudBusy)
        }
    }

    private func vaultRow(target: Target, name: String, storage: String?, status: String?) -> some View {
        Button {
            selection = target
            error = nil
        } label: {
            SettingsVaultRow(name: name, storage: storage, status: status, selected: selection == target)
        }
        .buttonStyle(.plain)
        .disabled(busy)
    }

    private func refreshDetachedVaults() {
        let registeredURLs = Set(store.recentVaults.compactMap(\.settingsURL))
        detached = store.detachedVaultFiles()
            .filter { !registeredURLs.contains($0.standardizedFileURL) }
            .map { DetachedVault(url: $0, status: detachedStatus(at: $0)) }
    }

    private func detachedStatus(at url: URL) -> DetachedVault.Status {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        do {
            return try SifraCore.readVaultIdentity(at: url) == nil ? .unsupported : .unlinked
        } catch { return .unavailable }
    }

    private func remove(_ removal: Removal) {
        busy = true
        error = nil
        Task {
            defer { busy = false }
            do {
                let removed: Bool
                switch removal.target {
                case .linked(let id):
                    removed = try await store.removeVaultWhileLocked(id, deleteFile: removal.deleteFile)
                case .detached(let url):
                    removed = try store.deleteDetachedVaultFile(url)
                }
                if removed {
                    selection = nil
                    refreshDetachedVaults()
                }
            } catch {
                self.error = error.localizedDescription
            }
        }
    }
}

private struct LockedVaultAction: View {
    @Environment(\.crtAppearance) private var appearance
    @Environment(\.isEnabled) private var isEnabled
    let title: String
    let icon: String
    var role: ButtonRole? = nil
    let action: () -> Void

    var body: some View {
        let color = role == .destructive ? SifraTheme.red : appearance.accent
        Button(role: role, action: action) {
            Label(title, systemImage: icon)
                .foregroundStyle(isEnabled ? color : appearance.dim.opacity(0.58))
                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

private struct VaultSettingsView: View {
    @Environment(\.crtAppearance) private var appearance
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @AppStorage("crtAppearance") private var selectedAppearance = CRTAppearance.green
    @AppStorage("typography") private var typography = SifraTypography.classic
    @AppStorage("crtGlitch") private var crtGlitch = true
    @ObservedObject var owner: VaultStore
    @ObservedObject var store: VaultStore
    let selectVault: (RecentVault) throws -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var error: String?
    @State private var page: SettingsPage = .app

    private enum SettingsPage: String, CaseIterable {
        case app = "App settings"
        case vault = "Vault settings"
        case about = "About"
    }

    @State private var choosingManagedFile = false
    @State private var managedForm: ManagedVaultForm?

    private enum ManagedVaultForm {
        case create
        case link(URL)
        case importFormats
        case importEntries(URL)
        case open
    }
    @State private var cloudDraft = IOSCloudLink()
    @State private var choosingDropboxFolder = false
    @State private var chosenDropboxCatalog: IOSCloudCatalog?
    @State private var preparingCloudSetup = false
    @State private var showingCloudConflict = false
    @State private var cloudRecovery: IOSCloudRemote?
    @State private var remoteToOverwrite: IOSCloudRemote?

    @State private var s3AccessKey = ""
    @State private var s3SecretKey = ""
    @State private var showingVaultExporter = false
    @State private var showingBackup = false
    @State private var fileExport: FileExport?
    @State private var showingPasswordChange = false
    @State private var showingIconDownload = false
    @State private var showingBiometricSetup = false
    @State private var showingDisconnectConfirmation = false
    @State private var renameTarget: RecentVault?
    @State private var unlinkedVaults: [UnlinkedVault] = []
    @State private var selectedUnlinkedID: String?
    @State private var showingDeletion = false

    private struct FileExport {
        let document: ExportDocument
        let contentType: UTType
        let filename: String
    }

    private var selectedUnlinked: UnlinkedVault? {
        unlinkedVaults.first { $0.id == selectedUnlinkedID }
    }

    private var selectedProfile: RecentVault? {
        owner.sortedVaults.first { $0.id == store.selectedVaultID }
    }

    private var version: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.1.0"
    }

    private func resetCloudDraft() {
        var draft = store.cloudLink
        if draft.provider == .local {
            let filename = store.vaultURL.lastPathComponent
            draft.remoteName = filename
            draft.objectKey = filename
        }
        cloudDraft = draft
    }

    var body: some View {
        settingsForms
            .sifraSheet(isPresented: $showingPasswordChange) {
                MasterPasswordSheet(store: owner, defining: owner.usesKeychainOnly)
                    .crtSheetDetents(allowsMedium: owner.usesKeychainOnly)
            }
            .sifraSheet(item: $cloudRecovery) { remote in
                CloudKeyRecoverySheet(store: store, remote: remote)
                    .crtSheetDetents(allowsMedium: false)
            }
            .alert("Choose which copy to keep", isPresented: $showingCloudConflict,
                   presenting: store.cloudConflict) { remote in
                Button("Use cloud copy", role: .destructive) {
                    do { try store.useRemoteCloudCopy(remote) }
                    catch { self.error = error.localizedDescription }
                }
                Button("Keep local copy") {
                    Task {
                        do { try await store.keepLocalCloudCopy(insteadOf: remote) }
                        catch { self.error = error.localizedDescription }
                    }
                }
                Button("Cancel", role: .cancel) {}
            }
            .alert("Something went wrong", isPresented: Binding(
                get: { error != nil },
                set: { if !$0 { error = nil } }
            )) {
                Button("OK", role: .cancel) { error = nil }
            } message: {
                Text(error ?? "")
            }
            .alert("Disconnect cloud storage?", isPresented: $showingDisconnectConfirmation) {
                Button("Disconnect", role: .destructive) {
                    do {
                        try store.disconnectCloud()
                        resetCloudDraft()
                        s3AccessKey = ""
                        s3SecretKey = ""
                    } catch { self.error = error.localizedDescription }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Sync with \(store.cloudLink.provider.title) will stop. Both copies are kept.")
            }
            .alert("Replace the cloud vault?", isPresented: Binding(
                get: { remoteToOverwrite != nil },
                set: { if !$0 { remoteToOverwrite = nil } }
            ), presenting: remoteToOverwrite) { remote in
                Button("Replace cloud copy", role: .destructive) {
                    Task {
                        do { try await store.uploadLocalCopyOverRotatedVault(remote) }
                        catch { self.error = error.localizedDescription }
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: { _ in
                Text("This uploads the vault with this device’s key and reverses the key rotation. Changes found only in the cloud copy will be overwritten.")
            }
    }

    private var settingsForms: some View {
        settingsNavigation
            .sifraSheet(isPresented: Binding(
                get: { managedForm != nil },
                set: { if !$0 { managedForm = nil } }
            ), onDismiss: refreshUnlinkedVaults) {
                if let managedForm {
                    switch managedForm {
                    case .create:
                        ManagedVaultSheet(defaultName: owner.suggestedVaultName(), existingURL: nil)
                            .environmentObject(owner)
                            .crtSheetDetents()
                    case .link(let url):
                        ManagedVaultSheet(defaultName: url.lastPathComponent, existingURL: url)
                            .environmentObject(owner)
                            .crtSheetDetents()
                    case .importFormats:
                        importFormats
                    case .importEntries(let url):
                        ManagedVaultSheet(defaultName: url.deletingPathExtension().lastPathComponent, existingURL: nil, importURL: url)
                            .environmentObject(owner)
                            .crtSheetDetents()
                    case .open:
                        OpenVaultView { self.managedForm = .link($0) }
                            .environmentObject(owner)
                    }
                }
            }
            .fileExporter(
                isPresented: $showingVaultExporter,
                document: fileExport?.document,
                contentTypes: [fileExport?.contentType ?? ExportDocument.contentType],
                defaultFilename: fileExport?.filename
            ) { result in
                defer { fileExport = nil }
                switch result {
                case .success: break
                case .failure(let exportError):
                    if (exportError as NSError).code != CocoaError.userCancelled.rawValue {
                        self.error = exportError.localizedDescription
                    }
                }
            } onCancellation: {
                fileExport = nil
            }
    }

    private var importFormats: some View {
        VaultSheetLayout(alignment: .top) {
            VStack(alignment: .leading, spacing: 16) {
                Text("Export an unencrypted file from your password manager in one of these formats. Sifra will import its entries into a new vault.")
                SifraCard {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Supported formats")
                            .sifraFont(.headline)
                            .accessibilityAddTraits(.isHeader)
                        Text("1Password (.1pux)")
                        Text("Bitwarden (JSON)")
                        Text("Apple Passwords (CSV)")
                        Text("NordPass (CSV)")
                        Text("Keeper (JSON)")
                        Text("Proton Pass (ZIP or CSV)")
                        Text("LastPass (CSV)")
                        Text("Enpass (JSON)")
                        Text("Password Safe (CSV)")
                        Text("Sifra (JSON export)")
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                PrimaryButton(title: "Choose export file", icon: "folder") { choosingManagedFile = true }
            }
        }
        .panelHeader("Import passwords") {
            PanelHeaderButton("Cancel") { managedForm = nil }
        }
        .fileImporter(isPresented: $choosingManagedFile, allowedContentTypes: entryImportTypes) { result in
            switch result {
            case .success(let url): managedForm = .importEntries(url)
            case .failure(let failure):
                managedForm = nil
                error = failure.localizedDescription
            }
        }
    }

    private var settingsNavigation: some View {
        ZStack {
            CRTBackground().ignoresSafeArea()
            VStack(spacing: 0) {
                settingsTabs
                Divider().overlay(appearance.borderSoft)
                TabView(selection: $page) {
                    settingsPage {
                        appearanceCard
                        securityCard
                        SifraCard {
                            VStack(alignment: .leading, spacing: 10) {
                                Button("Create backup", systemImage: "externaldrive.badge.plus") { showingBackup = true }
                                BackupRestoreButton(store: owner)
                                BackupCloudActions()
                            }
                        }
                        .sifraSheet(isPresented: $showingBackup) { SifraBackupSheet(creating: true).environmentObject(owner) }
                    }
                    .tag(SettingsPage.app)

                    vaultSettingsPage
                        .tag(SettingsPage.vault)

                    settingsPage { SifraAboutContent() }
                        .tag(SettingsPage.about)
                }
                .tabViewStyle(.page(indexDisplayMode: .never))
            }
        }
        .crtTransition(page)
        .onAppear(perform: refreshUnlinkedVaults)
        .onChange(of: owner.recentVaults.map(\.id)) { refreshUnlinkedVaults() }
        .sifraSheet(item: $renameTarget) { target in
            RenameVaultSheet(name: target.displayName) { name in
                try store.renameVault(target.id, to: name)
            }
            .crtSheetDetents()
        }
        .sifraSheet(isPresented: $choosingDropboxFolder, onDismiss: completeDropboxFolderChoice) {
            DropboxFolderPicker(draft: cloudDraft) { chosenDropboxCatalog = $0 }
        }
        .sifraSheet(isPresented: $showingBiometricSetup) {
            let name = owner.biometricUnlockName ?? "biometric unlock"
            BiometricSetupSheet(title: "Enable \(name)") { password in
                try owner.enableBiometricUnlock(password: password)
            }
            .crtSheetDetents()
        }
        .sifraSheet(isPresented: $showingDeletion) {
            let unlinked = selectedUnlinked
            let profile = unlinked == nil ? selectedProfile : nil
            VaultDeletionSheet(
                name: unlinked?.name ?? profile?.displayName ?? "",
                unlinked: unlinked,
                systemAuthentication: owner.usesKeychainOnly
            ) { password in
                guard try await owner.deleteSettingsVault(profile: profile, unlinked: unlinked, password: password) else { return false }
                selectedUnlinkedID = nil
                refreshUnlinkedVaults()
                if owner.isLocked {
                    dismiss()
                } else if let next = owner.sortedVaults.first(where: { owner.vaultFileAvailable($0) }) {
                    try selectVault(next)
                }
                return true
            }
            .crtSheetDetents()
        }
        .safeAreaInset(edge: .top, spacing: 0) {
            versionHeader
                .frame(maxWidth: .infinity, minHeight: 44)
                .overlay(alignment: .trailing) {
                    PanelHeaderButton("Close", systemImage: "xmark") { dismiss() }
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)
        }
        .onAppear { resetCloudDraft() }
        .onChange(of: store.vaultURL) { _, _ in
            resetCloudDraft()
            s3AccessKey = ""
            s3SecretKey = ""
        }
    }

    private var dangerCard: some View {
        return settingsCard("Danger Zone") {
            settingsAction("Delete vault", icon: "trash", role: .destructive) {
                showingDeletion = true
            }
            .disabled(owner.cloudBusy || store.cloudBusy)

        }
    }

    private var appearanceCard: some View {
        settingsCard("Appearance") {
            LabeledContent("Theme") {
                CRTDropdown(title: "Theme", selection: $selectedAppearance,
                            options: CRTAppearance.allCases, label: { $0.title })
            }
            LabeledContent("Font") {
                CRTDropdown(title: "Font", selection: $typography,
                            options: SifraTypography.allCases, label: { $0.title })
            }
            Toggle("CRT glitch", isOn: $crtGlitch)
                .tint(appearance.accent)
            Toggle(isOn: Binding(
                get: { owner.websiteIconsEnabled },
                set: { enabled in
                    owner.setWebsiteIconsEnabled(enabled)
                    showingIconDownload = enabled
                }
            )) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Download website icons")
                    Text("Try to download icons from the link provided on each entry")
                        .sifraFont(.footnote)
                        .foregroundStyle(appearance.dim)
                }
            }
            .tint(appearance.accent)
            .alert("Download all website icons?", isPresented: $showingIconDownload) {
                Button("Download") { owner.downloadAllWebsiteIcons() }
                Button("Skip", role: .cancel) {}
            } message: {
                Text("Sifra will contact the websites linked in your vaults in the background.")
            }
        }
    }

    private var managedVaultsCard: some View {
        settingsCard("Vaults") {
            ForEach(owner.sortedVaults.filter { vault in !unlinkedVaults.contains { $0.id == vault.vaultIdentity } }) { vault in
                let selected = selectedUnlinkedID == nil && vault.id == selectedProfile?.id
                Button {
                    guard !selected || store.isLocked else { return }
                    do {
                        try selectVault(vault)
                        selectedUnlinkedID = nil
                    } catch {
                        self.error = (error as? SifraError)?.message ?? error.localizedDescription
                    }
                } label: {
                    SettingsVaultRow(name: vault.displayName,
                                     storage: vault.settingsStorage,
                                     status: owner.hasCloudKeyChange(for: vault.id) ? "Remote key changed" : nil,
                                     selected: selected)
                }
                .buttonStyle(.plain)
                .disabled(preparingCloudSetup || store.cloudBusy)
            }
            ForEach(unlinkedVaults) { vault in
                let profile = owner.sortedVaults.first { $0.vaultIdentity == vault.id }
                Button {
                    selectedUnlinkedID = vault.id
                } label: {
                    SettingsVaultRow(name: profile?.displayName ?? vault.name,
                                     storage: profile?.settingsStorage, status: "Unlinked", selected: selectedUnlinkedID == vault.id)
                }
                .buttonStyle(.plain)
                .disabled(preparingCloudSetup || store.cloudBusy)
            }
            settingsAction("Create vault", icon: "plus") { managedForm = .create }
            if selectedUnlinked == nil, let selectedProfile {
                settingsAction("Rename vault", icon: "pencil") { renameTarget = selectedProfile }
                    .disabled(preparingCloudSetup || store.cloudBusy || store.cloudConflict != nil)
            }
            settingsAction("Open vault", icon: "folder") { managedForm = .open }
            settingsAction("Import from other apps", icon: "square.and.arrow.down") {
                managedForm = .importFormats
            }
        }
    }

    private var exportCard: some View {
        settingsCard("Export") {
            settingsAction("Export encrypted vault", icon: "lock.doc") {
                presentFileExport(filename: "\(store.vaultDisplayName()) - copy.vault") {
                    try store.dataForEncryptedExport()
                }
            }
            .disabled(store.isLocked || selectedUnlinked != nil)
            settingsAction("Export vault to unencrypted JSON", icon: "square.and.arrow.up") {
                presentFileExport(filename: store.vaultDisplayName(), contentType: .json) {
                    try store.dataForJSONBackup()
                }
            }
            .disabled(store.isLocked || selectedUnlinked != nil)
        }
    }

    private func presentFileExport(
        filename: String, contentType: UTType = ExportDocument.contentType,
        data: () throws -> Data
    ) {
        do {
            fileExport = FileExport(document: ExportDocument(data: try data()),
                                    contentType: contentType, filename: filename)
            showingVaultExporter = true
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func refreshUnlinkedVaults() {
        unlinkedVaults = (try? owner.unlinkedVaults()) ?? []
        if selectedUnlinked == nil { selectedUnlinkedID = nil }
        guard selectedUnlinkedID == nil else { return }
        if let profile = selectedProfile, unlinkedVaults.contains(where: { $0.id == profile.vaultIdentity }) {
            selectedUnlinkedID = profile.vaultIdentity
        } else if selectedProfile == nil,
                  let profile = owner.sortedVaults.first(where: { profile in
                      !unlinkedVaults.contains { $0.id == profile.vaultIdentity }
                  }) {
            do { try selectVault(profile) }
            catch { self.error = error.localizedDescription }
        }
    }

    private func settingsCard<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        SifraCard {
            VStack(alignment: .leading, spacing: 12) {
                Text(title)
                    .sifraFont(17, relativeTo: .headline, emphasis: true)
                    .foregroundStyle(appearance.text)
                    .accessibilityAddTraits(.isHeader)
                content()
            }
        }
    }

    private func settingsAction(_ title: String, icon: String, role: ButtonRole? = nil,
                                action: @escaping () -> Void) -> some View {
        Button(role: role, action: action) {
            HStack(spacing: 12) {
                Image(systemName: icon)
                    .frame(width: 22)
                    .accessibilityHidden(true)
                Text(title)
                    .multilineTextAlignment(.leading)
            }
            .frame(maxWidth: .infinity, minHeight: 32, alignment: .leading)
            .contentShape(Rectangle())
        }
        .tint(role == .destructive ? SifraTheme.red : appearance.accent)
    }

    private var settingsTabs: some View {
        HStack(spacing: 8) {
            ForEach(SettingsPage.allCases, id: \.self) { tab in
                Button {
                    withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.25)) {
                        page = tab
                    }
                } label: {
                    Text(tab.rawValue)
                        .sifraFont(14, relativeTo: .subheadline, emphasis: true)
                        .foregroundStyle(page == tab ? appearance.accent : appearance.dim)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 7)
                        .background(page == tab ? appearance.accentSoft : Color.clear, in: Capsule())
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(page == tab ? .isSelected : [])
            }
        }
        .padding(.horizontal, 18)
        .padding(.top, 6)
        .padding(.bottom, 4)
    }

    private var vaultSettingsPage: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 14, pinnedViews: [.sectionHeaders]) {
                managedVaultsCard
                    .padding(.horizontal, 18)
                if selectedUnlinked != nil || selectedProfile != nil {
                    Section {
                        VStack(alignment: .leading, spacing: 14) {
                            if selectedUnlinked == nil {
                                vaultSecurityCard
                                cloudCard
                                exportCard
                            }
                            dangerCard
                        }
                        .padding(.horizontal, 18)
                    } header: {
                        if let name = selectedUnlinked?.name ?? selectedProfile?.displayName {
                            Label(name, systemImage: "lock.doc")
                                .sifraFont(.subheadline, emphasis: true)
                                .foregroundStyle(appearance.text)
                                .lineLimit(1)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.horizontal, 18)
                                .padding(.vertical, 8)
                                .background(appearance.input)
                                .accessibilityLabel("Selected vault: \(name)")
                        }
                    }
                }
            }
            .padding(.top, 8)
            .padding(.bottom, 28)
        }
    }

    private func settingsPage<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14, content: content)
                .padding(.horizontal, 18)
                .padding(.top, 8)
                .padding(.bottom, 28)
        }
    }

    @State private var iCloudShare: CKShare?
    @State private var preparingICloudShare = false
    @State private var showPairDevice = false
    @State private var showVerifyRecoveryWords = false
    @State private var confirmKeychain = false
    @State private var changingKeychain = false

    @State private var changingVaultProtection = false

    private var vaultSecurityCard: some View {
        settingsCard("Vault security") {
            if let id = store.selectedVaultID {
                VStack(alignment: .leading, spacing: 4) {
                    Toggle("Check compromised passwords", isOn: Binding(
                        get: { store.checksCompromisedPasswords(id) },
                        set: { store.setCompromisedPasswordCheck($0) }
                    ))
                    .disabled(store.isLocked)
                    Text("Check whether any password appeared in a data leak. Only a short part of its hash is sent.")
                        .sifraFont(.footnote)
                        .foregroundStyle(appearance.dim)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            if AutoFillVault.isEnabled && !store.usesExternalFile {
                Toggle("Use in Password AutoFill", isOn: Binding(
                    get: { store.usesAutoFill },
                    set: { enabled in
                        do { try store.setUsesAutoFill(enabled) }
                        catch { self.error = error.localizedDescription }
                    }
                ))
                .disabled(store.isLocked)
            }
            if store.cloudKeyChanged, let remote = store.cloudConflict {
                settingsAction("Recover changed key", icon: "exclamationmark.triangle") { cloudRecovery = remote }
                    .disabled(store.cloudBusy)
            }
            settingsAction("Share vault access", icon: "qrcode") { showPairDevice = true }
                .disabled(store.isLocked)
                .sifraSheet(isPresented: $showPairDevice) { SifraPairingSheet(store: store, receiving: false) }
            if let protection = store.vaultProtection {
                settingsAction("Rotate vault key", icon: "key.horizontal") {
                    changingVaultProtection = true
                }
                .disabled(store.isLocked || store.cloudLink.iCloudReadOnly == true)
                .sifraSheet(isPresented: $changingVaultProtection) {
                    VaultProtectionSheet(store: store, recovery: protection.recovery)
                        .crtSheetDetents(allowsMedium: false)
                }
            }
            settingsAction("Test Recovery Words", icon: "checkmark.shield") { showVerifyRecoveryWords = true }
                .disabled(store.isLocked)
                .sifraSheet(isPresented: $showVerifyRecoveryWords) {
                    VerifyRecoveryWordsSheet(store: store)
                        .crtSheetDetents()
                }
        }
    }

    private var cloudCard: some View {
        let active = store.cloudLink
        let busy = preparingCloudSetup || store.cloudBusy
        let hasConflict = store.cloudConflict != nil
        let card = settingsCard("Storage & sync") {
            if active.provider != .local {
                LabeledContent("Storage", value: active.provider.title)
                if active.provider == .s3 {
                    LabeledContent("Cloud destination", value: "\(active.bucket)/\(active.fileID.isEmpty ? active.objectKey : active.fileID)")
                    LabeledContent("Region", value: active.region)
                    LabeledContent("Endpoint", value: active.endpoint)
                } else {
                    LabeledContent("Cloud destination", value: active.dropboxFolder == nil ? active.remoteName : active.dropboxPath)
                    if !active.account.isEmpty {
                        LabeledContent("Account", value: active.account)
                    }
                }
                if active.iCloudReadOnly == true { LabeledContent("Access", value: "Read-only") }
                if active.canManageICloudSharing {
                    settingsAction("Manage iCloud sharing", icon: "person.badge.plus") {
                        preparingICloudShare = true
                        SifraCloudKitShare(active.accountID, active.fileID, store.vaultDisplayName()) { share, error in
                            Task { @MainActor in
                                preparingICloudShare = false
                                if let share { iCloudShare = share }
                                else { self.error = error?.localizedDescription ?? "Could not open iCloud sharing." }
                            }
                        }
                    }
                    .disabled(busy || hasConflict || preparingICloudShare)
                    .sifraSheet(isPresented: Binding(get: { iCloudShare != nil }, set: { if !$0 { iCloudShare = nil } })) {
                        if let iCloudShare {
                            ICloudSharingView(share: iCloudShare, title: store.vaultDisplayName()) { message in
                                self.error = message
                            }
                        }
                    }
                }
                LabeledContent("Last sync", value: active.lastSync.map {
                    $0.formatted(date: .abbreviated, time: .shortened)
                } ?? "Never")
                let uploadsDisabled = !active.conditionalWrites
                if uploadsDisabled {
                    Label("Safe uploads are disabled for this connection", systemImage: "exclamationmark.triangle")
                        .sifraFont(12)
                        .foregroundStyle(SifraTheme.red)
                }
                if hasConflict && !store.cloudKeyChanged {
                    settingsAction("Review cloud conflict", icon: "exclamationmark.icloud") {
                        showingCloudConflict = true
                    }
                    .disabled(busy)
                } else {
                    settingsAction("Sync now", icon: "arrow.triangle.2.circlepath") {
                        Task {
                            do { try await store.syncCloudNow() }
                            catch { if !store.cloudKeyChanged { self.error = error.localizedDescription } }
                        }
                    }
                    .disabled(busy || hasConflict || uploadsDisabled)
                }
                if store.cloudKeyChanged, let remote = store.cloudConflict {
                    settingsAction("Remote key changed! Overwrite with current key",
                                   icon: "exclamationmark.icloud", role: .destructive) {
                        remoteToOverwrite = remote
                    }
                    .disabled(busy || uploadsDisabled || remote.readOnly || remote.revision.isEmpty)
                }
                settingsAction("Disconnect", icon: "xmark.icloud") {
                    showingDisconnectConfirmation = true
                }
                .disabled(busy)
            } else {
                Group {
                    LabeledContent("Storage") {
                        CRTDropdown(title: "Storage", selection: $cloudDraft.provider,
                                    options: IOSCloudProvider.allCases, label: { $0.title })
                    }
                    if cloudDraft.provider == .dropbox {
                        DropboxAccessField(folder: $cloudDraft.dropboxFolder)
                        SifraTextField(placeholder: "Vault file name", text: $cloudDraft.remoteName)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    if cloudDraft.provider == .s3 {
                        S3ProviderFields(endpoint: $cloudDraft.endpoint, region: $cloudDraft.region)
                            .id(store.vaultURL)
                        SifraTextField(placeholder: "Bucket", text: $cloudDraft.bucket)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        SifraTextField(placeholder: "Object key or prefix", text: $cloudDraft.objectKey)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        Toggle("Use path-style addressing", isOn: $cloudDraft.pathStyle)
                            .tint(appearance.accent)
                        SifraTextField(placeholder: "Access key ID", text: $s3AccessKey)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        SifraTextField(placeholder: "Secret access key", text: $s3SecretKey, secure: true, apiSecret: true)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    if cloudDraft.provider != .local {
                        let browse = cloudDraft.provider == .dropbox && cloudDraft.dropboxFolder != nil
                        settingsAction(browse ? "Choose Dropbox folder" : "Connect & sync", icon: "arrow.triangle.2.circlepath") {
                            if browse { choosingDropboxFolder = true }
                            else { prepareCloudSetup() }
                        }
                    }
                }
                .disabled(busy)
            }
            if preparingCloudSetup || store.cloudBusy {
                ProgressView(preparingCloudSetup ? "Checking cloud storage" : "Syncing")
                    .tint(appearance.accent)
            }
        }
        return VStack(alignment: .leading, spacing: 8) {
            card
            if active.provider == .local && cloudDraft.provider == .dropbox {
                DropboxAccessField.note
            }
        }
    }

    private func prepareCloudSetup() {
        let active = store
        var draft = cloudDraft
        if draft.provider == .icloud {
            draft.vaultIdentity = active.iCloudVaultIdentity
            draft.remoteName = active.vaultURL.lastPathComponent
        }
        preparingCloudSetup = true
        Task {
            defer { preparingCloudSetup = false }
            do {
                let catalog = try await CloudSyncService.shared.connectRecoveryCatalog(
                    draft, accessKey: s3AccessKey, secretKey: s3SecretKey
                )
                try await connectCloud(catalog, draft: draft, active: active)
            } catch {
                self.error = error.localizedDescription
            }
        }
    }

    private func completeDropboxFolderChoice() {
        guard let catalog = chosenDropboxCatalog else { return }
        chosenDropboxCatalog = nil
        let active = store
        preparingCloudSetup = true
        Task {
            defer { preparingCloudSetup = false }
            do { try await connectCloud(catalog, draft: catalog.link, active: active) }
            catch { self.error = error.localizedDescription }
        }
    }

    private func connectCloud(_ catalog: IOSCloudCatalog, draft: IOSCloudLink, active: VaultStore) async throws {
        defer { CloudSyncService.shared.discardCredential(catalog.link.credentialID) }
        try await active.connectCloud(draft, catalog: catalog)
        s3AccessKey = ""
        s3SecretKey = ""
        resetCloudDraft()
    }

    @AppStorage("hybridPairing") private var hybridPairing = false

    private var securityCard: some View {
        settingsCard("Security") {
            LabeledContent("Auto-lock after") {
                CRTDropdown(title: "Auto-lock after", selection: $owner.autoLockMinutes,
                            options: [0, 1, 2, 5, 10, 30]) { minutes in
                    minutes == 0 ? "Never" : (minutes == 1 ? "1 minute" : "\(minutes) minutes")
                }
            }
            LabeledContent("Clear clipboard after") {
                CRTDropdown(title: "Clear clipboard after", selection: $owner.clipboardClearSeconds,
                            options: [30, 180, 900, 1800, 3600, 0]) { seconds in
                    switch seconds {
                    case 0: "Never"
                    case 180, 900, 1800: "\(seconds / 60) min"
                    case 3600: "1h"
                    default: "\(seconds) sec"
                    }
                }
            }
            if sifra_pairing_supports_xwing() {
                Toggle("Use X-Wing for pairing", isOn: $hybridPairing)
                Text("Experimental. Denser QR codes may be harder to scan than with X25519 (default).")
                    .sifraFont(.footnote).foregroundStyle(appearance.dim)
            }
            if owner.usesKeychainOnly {
                settingsAction("Define master password", icon: "lock") {
                    showingPasswordChange = true
                }
                .disabled(owner.isLocked || changingKeychain)
            } else {
                settingsAction("Change master password", icon: "lock") {
                    showingPasswordChange = true
                }
                .disabled(owner.isLocked || changingKeychain)

                settingsAction("Remove master password", icon: "key") {
                    confirmKeychain = true
                }
                .disabled(owner.isLocked || changingKeychain)
                .alert("Remove master password?", isPresented: $confirmKeychain) {
                    Button("Remove master password") {
                        changingKeychain = true
                        Task {
                            defer { changingKeychain = false }
                            do { try await owner.removeMasterPassword() }
                            catch BiometricError.cancelled {}
                            catch { self.error = error.localizedDescription }
                        }
                    }
                    Button("Cancel", role: .cancel) {}
                } message: {
                    Text("All vaults linked on this device will unlock with system authentication.")
                }
            }
            if owner.biometricUnlockEnabled || owner.biometricUnlockName != nil {
                let enabled = owner.biometricUnlockEnabled
                let name = owner.biometricUnlockName ?? "biometric unlock"
                settingsAction(enabled ? "Disable \(name)" : "Enable \(name)", icon: name == "Face ID" ? "faceid" : "touchid") {
                    if owner.usesKeychainOnly {
                        changingKeychain = true
                        Task {
                            defer { changingKeychain = false }
                            do { try await owner.setKeychainBiometrics(!enabled) }
                            catch BiometricError.cancelled {}
                            catch { self.error = error.localizedDescription }
                        }
                    } else if enabled {
                        do { try owner.disableBiometricUnlock() }
                        catch { self.error = error.localizedDescription }
                    } else {
                        showingBiometricSetup = true
                    }
                }
                .disabled(changingKeychain)
            }

        }
    }

    private var versionHeader: some View {
        HStack(spacing: 8) {
            SifraLogo(size: 32)
            Text("Sifra \(version)")
                .sifraFont(.headline)
                .foregroundStyle(appearance.text)
        }
        .accessibilityElement(children: .combine)
    }

}

private struct SifraAboutContent: View {
    @Environment(\.crtAppearance) private var appearance
    private let repository = "https://github.com/emanuelelongo/sifra"

    private var version: String {
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String ?? "0.1.0"
        if let build = info?["CFBundleVersion"] as? String {
            return "Version \(version) (build \(build))"
        }
        return "Version \(version)"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SifraCard {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Sifra Password Manager")
                        .sifraFont(.headline)
                        .accessibilityAddTraits(.isHeader)
                    HStack(spacing: 4) {
                        Text("by")
                        Link("Emanuele Longo", destination: URL(string: "http://apps.0x7f.it/")!)
                    }
                    Text(version)
                    Text("Source-available")
                    Link("Sifra website", destination: URL(string: "https://sifra.0x7f.it/")!)
                    Link("Licence", destination: URL(string: "\(repository)/blob/main/LICENSE")!)
                    Link("Source code", destination: URL(string: repository)!)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            SifraCard {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Cryptography notes")
                        .sifraFont(.headline)
                        .accessibilityAddTraits(.isHeader)
                    if let algorithms = try? SifraCore.securityAlgorithms() {
                        ForEach(algorithms) { algorithm in
                            VStack(alignment: .leading, spacing: 4) {
                                Text(algorithm.title)
                                    .sifraFont(.subheadline, emphasis: true)
                                    .accessibilityAddTraits(.isHeader)
                                Text(algorithm.detail)
                                    .sifraFont(.footnote)
                                    .foregroundStyle(appearance.dim)
                            }
                        }
                    } else {
                        Text("Security information is unavailable.")
                            .foregroundStyle(appearance.dim)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }
}

private struct ExportDocument: FileDocument {
    static let contentType = UTType(filenameExtension: "vault", conformingTo: .data) ?? .data
    static var readableContentTypes: [UTType] { [contentType, .json, .pdf, UTType(filenameExtension: "sifrabackup", conformingTo: .data) ?? .data] }

    let data: Data

    init(data: Data) { self.data = data }

    init(configuration: ReadConfiguration) throws {
        guard let contents = configuration.file.regularFileContents else {
            throw CocoaError(.fileReadCorruptFile)
        }
        data = contents
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

struct NewVaultRecoveryWords: View {
    let store: VaultStore
    let words: String
    let name: String
    @Binding var saved: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Save these 24 Recovery Words to recover this vault.")
            RecoveryWordsSaveActions(store: store, words: words, details: ["Vault  " + name])
            Toggle("I saved the Recovery Words", isOn: $saved)
        }
    }
}

private extension IOSCloudLink {
    var recoveryLocation: String {
        switch provider {
        case .local: return provider.title
        case .icloud: return "iCloud"
        case .dropbox: return dropboxFolder.map { "Dropbox" + $0 } ?? "Dropbox app folder"
        case .s3:
            let prefix = objectKey.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            let path = prefix.isEmpty ? bucket : "\(bucket)/\(prefix)"
            return "S3-compatible / \(path) (\(region))"
        }
    }
}

private struct RecoveryWordsSaveActions: View {
    @Environment(\.crtAppearance) private var appearance
    @Environment(\.scenePhase) private var scenePhase
    @ScaledMetric(relativeTo: .body) private var wordColumnWidth = 128.0
    let store: VaultStore
    let words: String
    let details: [String]
    @State private var revealed = false
    @State private var pdf: ExportDocument?
    @State private var showingPDFExporter = false
    @State private var error: String?

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: SifraTheme.smallCorner)
        VStack(alignment: .leading, spacing: 8) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Text("Recovery Words")
                        .sifraFont(.subheadline, emphasis: true)
                        .foregroundStyle(appearance.text)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Button {
                        revealed.toggle()
                    } label: {
                        Image(systemName: revealed ? "eye.slash" : "eye")
                            .foregroundStyle(appearance.dim)
                            .frame(width: 44, height: 44)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(revealed ? "Hide Recovery Words" : "Show Recovery Words")
                }
                if revealed {
                    let recoveryWords = words.split(whereSeparator: \.isWhitespace)
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: wordColumnWidth), spacing: 12, alignment: .topLeading)],
                              alignment: .leading, spacing: 8) {
                        ForEach(recoveryWords.indices, id: \.self) { index in
                            Text("\(index + 1). \(recoveryWords[index])")
                                .sifraFont(.body)
                                .foregroundStyle(appearance.text)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .padding(.bottom, 12)
                }
            }
                .padding(.leading, 12)
                .padding(.trailing, 8)
                .fixedSize(horizontal: false, vertical: true)
                .background(appearance.input, in: shape)
                .overlay { shape.strokeBorder(appearance.border).allowsHitTesting(false) }
            HStack(spacing: 8) {
                VaultSheetAction(title: "Copy", icon: "doc.on.doc") {
                    store.copy(words, label: "Recovery Words")
                }
                VaultSheetAction(title: "Save PDF", icon: "doc.badge.arrow.up") {
                    error = nil
                    do {
                        pdf = ExportDocument(data: try RecoveryWordsPDF(words: words, details: details).render())
                        showingPDFExporter = true
                    } catch {
                        self.error = error.localizedDescription
                    }
                }
            }
            Text("The PDF is unencrypted. Store it somewhere safe.")
                .sifraFont(.footnote)
                .foregroundStyle(.secondary)
            if let error { Text(error).sifraFont(.footnote).foregroundStyle(SifraTheme.red) }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { revealed = false }
        }
        .fileExporter(
            isPresented: $showingPDFExporter,
            document: pdf,
            contentTypes: [.pdf],
            defaultFilename: "Sifra Recovery Words"
        ) { result in
            defer { pdf = nil }
            if case .failure(let failure) = result,
               (failure as NSError).code != CocoaError.userCancelled.rawValue {
                error = failure.localizedDescription
            }
        } onCancellation: {
            pdf = nil
        }
    }
}

private struct RecoveryWordsPDF: Transferable {
    let words: String
    let details: [String]

    static var transferRepresentation: some TransferRepresentation {
        DataRepresentation(exportedContentType: .pdf) { pdf in
            try await MainActor.run { try pdf.render() }
        }
        .suggestedFileName { _ in "Sifra Recovery Words.pdf" }
    }

    @MainActor func render() throws -> Data {
        guard let qr = sifraQRImage(recoveryWordsQRPrefix + words) else {
            throw SifraError("Could not create the Recovery Words QR code.")
        }
        let page = CGRect(x: 0, y: 0, width: 595, height: 842)
        return UIGraphicsPDFRenderer(bounds: page).pdfData { context in
            context.beginPage()
            let title: NSString = "Sifra Recovery Words"
            title.draw(at: CGPoint(x: 52, y: 38), withAttributes: [
                .font: UIFont.boldSystemFont(ofSize: 26), .foregroundColor: UIColor.black,
            ])
            let note: NSString = "The PDF is unencrypted. Store it somewhere safe."
            note.draw(at: CGPoint(x: 52, y: 79), withAttributes: [
                .font: UIFont.systemFont(ofSize: 13), .foregroundColor: UIColor.black,
            ])
            let attributes: [NSAttributedString.Key: Any] = [
                .font: UIFont.monospacedSystemFont(ofSize: 11, weight: .regular), .foregroundColor: UIColor.black,
            ]
            let options: NSStringDrawingOptions = [.usesLineFragmentOrigin, .truncatesLastVisibleLine]
            var y: CGFloat = 110
            for value in details {
                let text = value as NSString
                let size = CGSize(width: 491, height: 96)
                let height = min(96, ceil(text.boundingRect(with: size, options: options, attributes: attributes, context: nil).height))
                text.draw(with: CGRect(x: 52, y: y, width: size.width, height: height),
                          options: options, attributes: attributes, context: nil)
                y += height + 5
            }
            context.cgContext.interpolationQuality = .none
            qr.draw(in: CGRect(x: 335, y: y + 34, width: 190, height: 190))
            for (index, word) in words.split(whereSeparator: \.isWhitespace).enumerated() {
                let line = "\(index + 1). \(word)" as NSString
                line.draw(at: CGPoint(x: 52 + CGFloat(index / 12) * 135, y: y + 17 + CGFloat(index % 12) * 30), withAttributes: [
                    .font: UIFont.systemFont(ofSize: 16), .foregroundColor: UIColor.black,
                ])
            }
        }
    }
}

private struct VaultProtectionSheet: View {
    @ObservedObject var store: VaultStore
    let recovery: Bool
    @Environment(\.dismiss) private var dismiss
    @Environment(\.crtAppearance) private var appearance
    @State private var reusedWords = ""
    @State private var generatedWords: String?
    @State private var confirmed = false
    @State private var working = false
    @State private var error: String?

    private var words: String? {
        guard recovery else { return nil }
        return generatedWords ?? reusedWords.split(whereSeparator: \.isWhitespace).joined(separator: " ")
    }

    var body: some View {
        VaultSheetLayout(alignment: .top) {
            VStack(alignment: .leading, spacing: 16) {
                Text("Vault: \(store.vaultDisplayName())").sifraFont(.headline)
                Text("Rotating the key re-encrypts this vault with a new key.\nDo this if you think the current key may have been exposed. Other devices will need to recover the vault or pair again.")
                    .foregroundStyle(appearance.dim)
                if recovery {
                    if let generatedWords {
                        RecoveryWordsSaveActions(store: store, words: generatedWords,
                                                 details: ["Vault  " + store.vaultDisplayName()])
                        Toggle("I saved the new Recovery Words", isOn: $confirmed)
                    } else {
                        VStack(alignment: .leading, spacing: 6) {
                            RecoveryWordsQRButton(words: $reusedWords, fieldPlaceholder: "Current Recovery Words")
                            Text("The words you already saved will still recover the updated vault.")
                                .sifraFont(.footnote)
                                .foregroundStyle(appearance.dim)
                        }
                        HStack(spacing: 12) {
                            Rectangle().fill(appearance.border).frame(height: 1)
                            Text("or").textCase(.uppercase)
                                .sifraFont(.footnote)
                                .foregroundStyle(appearance.dim)
                            Rectangle().fill(appearance.border).frame(height: 1)
                        }
                        VStack(spacing: 4) {
                            Button {
                                do { generatedWords = try SifraCore.generateRecoveryWords() }
                                catch { self.error = error.localizedDescription }
                            } label: {
                                Text("Generate 24 new Recovery Words")
                                    .multilineTextAlignment(.center)
                                    .frame(maxWidth: .infinity, minHeight: 44)
                                    .contentShape(Rectangle())
                            }
                            Text("Save the new words. You’ll need them to recover the updated vault.")
                                .sifraFont(.footnote)
                                .foregroundStyle(appearance.dim)
                                .multilineTextAlignment(.center)
                        }
                    }
                }
                if let error { Text(error).foregroundStyle(SifraTheme.red) }
                PrimaryButton(title: "Rotate vault key") {
                    working = true
                    Task {
                        defer { working = false }
                        do {
                            try await store.changeVaultProtection(words: words, reuse: recovery && generatedWords == nil)
                            dismiss()
                        } catch { self.error = error.localizedDescription }
                    }
                }
                .disabled(recovery && (words?.isEmpty != false || (generatedWords != nil && !confirmed)))
            }
            .disabled(working)
        }
        .panelHeader("Rotate vault key") {
            PanelHeaderButton(generatedWords == nil ? "Cancel" : "Back") {
                if generatedWords == nil {
                    dismiss()
                } else {
                    generatedWords = nil
                    confirmed = false
                    error = nil
                }
            }
            .disabled(working)
        }
    }
}

private struct VerifyRecoveryWordsSheet: View {
    @ObservedObject var store: VaultStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.crtAppearance) private var appearance
    @State private var words = ""
    @State private var error: String?
    @State private var verifiedWords: String?

    private var recoveryDetails: [String] {
        var details = ["Vault  \(store.vaultDisplayName())"]
        if store.cloudLink.provider != .local {
            details.append("Cloud location  \(store.cloudLink.recoveryLocation)")
        }
        return details
    }

    var body: some View {
        VaultSheetLayout(alignment: .top) {
            VStack(alignment: .leading, spacing: 16) {
                VStack(spacing: 4) {
                    FieldLabel(text: "Vault")
                    Text(store.vaultDisplayName())
                        .sifraFont(.title2, emphasis: true)
                        .foregroundStyle(appearance.text)
                        .multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity)
                .accessibilityElement(children: .combine)
                if let verifiedWords {
                    Label("Recovery Words match this vault.", systemImage: "checkmark.circle")
                        .foregroundStyle(appearance.restore)
                        .frame(maxWidth: .infinity, alignment: .center)
                    ShareLink(item: RecoveryWordsPDF(words: verifiedWords, details: recoveryDetails),
                              preview: SharePreview("Sifra Recovery Words")) {
                        Label("Share PDF", systemImage: "square.and.arrow.up")
                            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(appearance.accent)
                    Text("The PDF is unencrypted. Store it somewhere safe.")
                        .sifraFont(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    SifraTextField(placeholder: "Recovery Words", text: $words, secure: true, contentType: .oneTimeCode)
                    RecoveryWordsQRButton(words: $words)
                    if let error {
                        Text(error)
                            .sifraFont(.footnote)
                            .foregroundStyle(SifraTheme.red)
                    }
                    PrimaryButton(title: "Test Recovery Words", icon: "checkmark.shield", action: verify)
                        .disabled(words.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        .panelHeader("Test Recovery Words") {
            PanelHeaderButton(verifiedWords == nil ? "Cancel" : "Done") { dismiss() }
        }
    }

    private func verify() {
        do {
            let phrase = words.split(whereSeparator: \.isWhitespace).joined(separator: " ")
            try SifraCore.verifyRecovery(store.dataForEncryptedExport(), words: phrase)
            verifiedWords = phrase
            words = ""
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }
}

struct CloudKeyChangeAlert: ViewModifier {
    @ObservedObject var owner: VaultStore
    let enabled: Bool
    @State private var recovery: Recovery?

    private struct Recovery: Identifiable {
        let id: URL
        let store: VaultStore
        let remote: IOSCloudRemote
    }

    func body(content: Content) -> some View {
        let pending = enabled && recovery == nil ? owner.pendingCloudKeyChange : nil
        let target = pending.flatMap { vault in
            vault.cloudConflict.map { Recovery(id: vault.vaultURL, store: vault, remote: $0) }
        }
        content
            .alert("Vault key changed", isPresented: Binding(get: { target != nil }, set: { _ in }),
                   presenting: target) { target in
                Button("Recover changed key") {
                    owner.reviewCloudKeyChange(target.remote, for: target.store)
                    recovery = target
                }
                Button("Later", role: .cancel) {
                    owner.reviewCloudKeyChange(target.remote, for: target.store)
                }
            } message: { target in
                Text("Recover access to \(target.store.vaultDisplayName()) with its Recovery Words or a device that can open the updated vault.")
            }
            .sifraSheet(item: $recovery) { target in
                CloudKeyRecoverySheet(store: target.store, remote: target.remote)
                    .crtSheetDetents(allowsMedium: false)
            }
    }
}

private struct CloudKeyRecoverySheet: View {
    @ObservedObject var store: VaultStore
    let remote: IOSCloudRemote
    @Environment(\.dismiss) private var dismiss
    @State private var words = ""
    @State private var error: String?
    @State private var pairing = false
    @State private var recovered = false

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                SifraTextField(placeholder: "Recovery Words", text: $words, secure: true, contentType: .oneTimeCode)
                RecoveryWordsQRButton(words: $words)
                if let error {
                    Text(error).sifraFont(.footnote).foregroundStyle(SifraTheme.red)
                }
                PrimaryButton(title: "Recover vault", icon: "lock.open") {
                    do {
                        try store.recoverCloudKey(remote, words: words.split(whereSeparator: \.isWhitespace).joined(separator: " "))
                        dismiss()
                    } catch { self.error = error.localizedDescription }
                }
                .disabled(words.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                Button("Pair another device", systemImage: "qrcode") { pairing = true }
            }
            .disabled(store.cloudBusy)
            .padding(24)
        }
        .panelHeader("Vault key changed") {
            PanelHeaderButton("Cancel") { dismiss() }
                .disabled(store.cloudBusy)
        }
        .sifraSheet(isPresented: $pairing, onDismiss: { if recovered { dismiss() } }) {
            SifraPairingSheet(store: store, receiving: true, needsLocalProtection: false,
                             complete: { pair, reply, _, _ in
                try store.recoverCloudKey(remote, pairing: pair, reply: reply)
                recovered = true
            }, recoveryBytes: remote.bytes)
        }
    }
}

private let recoveryWordsQRPrefix = "sifra:recovery:1:"

private struct RecoveryWordsQRButton: View {
    @Binding var words: String
    var fieldPlaceholder: String? = nil
    private enum Source { case camera, file }
    @State private var choosingSource = false
    @State private var selectedSource: Source?
    @State private var scanning = false
    @State private var choosingFile = false
    @State private var cameraID: String?
    @State private var error: String?

    var body: some View {
        Group {
            if let fieldPlaceholder {
                HStack(spacing: 8) {
                    SifraTextField(placeholder: fieldPlaceholder, text: $words, secure: true)
                    PanelHeaderButton("Load QR", systemImage: "qrcode.viewfinder") { choosingSource = true }
                }
            } else {
                Button("Load QR", systemImage: "qrcode.viewfinder") { choosingSource = true }
            }
        }
        .sifraSheet(isPresented: $choosingSource, onDismiss: openSelectedSource) {
            VaultSheetLayout(alignment: .top) {
                VStack(spacing: 12) {
                    VaultSheetAction(title: "Camera", icon: "camera") { select(.camera) }
                    VaultSheetAction(title: "Local file", icon: "folder") { select(.file) }
                }
            }
            .panelHeader("Load Recovery Words QR") {
                PanelHeaderButton("Cancel") { choosingSource = false }
            }
            .crtSheetDetents()
        }
        .sifraSheet(isPresented: $scanning) {
            Group {
                if let cameraID {
                    SifraQRScanner(cameraID: cameraID, prefix: recoveryWordsQRPrefix) { value in
                        scanning = false
                        accept(value)
                    } failed: { reason in
                        scanning = false
                        error = reason
                    }
                    .accessibilityLabel("Camera preview")
                } else {
                    ProgressView()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .crtSheetSurface()
            .panelHeader("Scan Recovery Words QR") {
                PanelHeaderButton("Cancel") { scanning = false }
            }
            .task {
                guard cameraID == nil else { return }
                guard await AVCaptureDevice.requestAccess(for: .video), !Task.isCancelled else {
                    if !Task.isCancelled {
                        scanning = false
                        error = "Allow camera access to scan the QR code."
                    }
                    return
                }
                guard let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back)
                        ?? AVCaptureDevice.default(for: .video) else {
                    scanning = false
                    error = "No camera available."
                    return
                }
                cameraID = device.uniqueID
            }
        }
        .fileImporter(isPresented: $choosingFile, allowedContentTypes: [.image, .pdf]) { result in
            do { try loadFile(result.get()) }
            catch { self.error = error.localizedDescription }
        }
        if let error { Text(error).sifraFont(.footnote).foregroundStyle(SifraTheme.red) }
    }

    private func select(_ source: Source) {
        selectedSource = source
        choosingSource = false
    }

    private func openSelectedSource() {
        defer { selectedSource = nil }
        switch selectedSource {
        case .camera:
            cameraID = nil
            scanning = true
        case .file:
            choosingFile = true
        case nil:
            break
        }
    }

    private func accept(_ code: String) {
        guard code.utf8.count <= 256, !code.utf8.contains(0),
              code.withCString({ sifra_valid_recovery_qr($0) }) else {
            error = "Invalid Sifra Recovery Words QR code."
            return
        }
        words = String(code.dropFirst(recoveryWordsQRPrefix.count))
        error = nil
    }

    private func loadFile(_ url: URL) throws {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        let data = try file.read(upToCount: 20 * 1024 * 1024 + 1) ?? Data()
        guard data.count <= 20 * 1024 * 1024 else { throw SifraError("The QR file is too large.") }

        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        if url.pathExtension.lowercased() == "pdf" {
            guard let document = PDFDocument(data: data),
                  document.pageCount > 0,
                  let page = document.page(at: 0),
                  let image = page.thumbnail(of: CGSize(width: 1200, height: 1700), for: .mediaBox).cgImage else {
                throw SifraError("Could not read the PDF.")
            }
            try VNImageRequestHandler(cgImage: image).perform([request])
        } else {
            try VNImageRequestHandler(data: data).perform([request])
        }
        guard let code = request.results?.compactMap(\.payloadStringValue)
            .first(where: { $0.hasPrefix(recoveryWordsQRPrefix) }) else {
            throw SifraError("No Sifra Recovery Words QR code was found.")
        }
        accept(code)
    }
}

private struct S3ProviderFields: View {
    @Binding var endpoint: String
    @Binding var region: String
    @State private var custom = false
    private static let regions = [
        "us-east-1", "us-east-2", "us-west-1", "us-west-2", "af-south-1", "ap-east-1", "ap-east-2",
        "ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-south-1", "ap-south-2",
        "ap-southeast-1", "ap-southeast-2", "ap-southeast-3", "ap-southeast-4", "ap-southeast-5",
        "ap-southeast-6", "ap-southeast-7", "ca-central-1", "ca-west-1", "eu-central-1",
        "eu-central-2", "eu-north-1", "eu-south-1", "eu-south-2", "eu-west-1", "eu-west-2",
        "eu-west-3", "il-central-1", "me-central-1", "me-south-1", "mx-central-1", "sa-east-1",
    ]

    private var awsEndpoint: String { "s3.\(region).amazonaws.com" }

    var body: some View {
        Group {
            LabeledContent("Provider") {
                CRTDropdown(title: "Provider", selection: Binding(
                    get: { custom },
                    set: { useCustom in
                        guard useCustom != custom else { return }
                        custom = useCustom
                        if custom { endpoint = "" }
                        else { setAWS() }
                    }
                ), options: [false, true], label: { $0 ? "Custom" : "AWS" })
            }
            if custom {
                SifraTextField(placeholder: "Endpoint", text: $endpoint)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                SifraTextField(placeholder: "Region", text: $region)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            } else {
                LabeledContent("Region") {
                    CRTDropdown(title: "Region", selection: $region, options: Self.regions, label: { $0 })
                }
            }
        }
        .onAppear {
            custom = !endpoint.isEmpty && endpoint != awsEndpoint && endpoint != "https://" + awsEndpoint
            if !custom && endpoint.isEmpty { setAWS() }
        }
        .onChange(of: region) { _, _ in
            if !custom && endpoint != "https://" + awsEndpoint { endpoint = awsEndpoint }
        }
    }

    private func setAWS() {
        if !Self.regions.contains(region) { region = "us-east-1" }
        endpoint = awsEndpoint
    }
}

private struct DropboxAccessField: View {
    @Binding var folder: String?

    static var note: some View {
        Text("\\* **App folder** limits Sifra’s access to its own Dropbox folder. **Full Dropbox** grants access to your entire Dropbox so you can choose where to sync the vault, including a shared folder.")
            .sifraFont(.subheadline)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 4)
    }

    var body: some View {
        let full = Binding(get: { folder != nil }, set: { folder = $0 ? "" : nil })
        LabeledContent("Dropbox access*") {
            CRTDropdown(title: "Dropbox access", selection: full, options: [false, true]) {
                $0 ? "Full Dropbox" : "App folder"
            }
        }
    }
}

private struct DropboxFolderPicker: View {
    let draft: IOSCloudLink
    let choose: (IOSCloudCatalog) -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(\.crtAppearance) private var appearance
    @State private var selectedPath = ""
    @State private var catalogs: [String: IOSCloudCatalog] = [:]
    @State private var expandedPaths: Set<String> = []
    @State private var loadingPath: String? = ""
    @State private var error: String?
    @State private var chosen = false

    private struct FolderRow: Identifiable {
        let id: String
        let name: String
        let depth: Int
    }

    var body: some View {
        let pathToLoad = loadingPath
        return VStack(spacing: 12) {
            selectedLocation

            ScrollView {
                SifraCard(padding: 6) {
                    LazyVStack(spacing: 0) {
                        ForEach(visibleRows()) { folder in
                            folderRow(folder)
                        }
                    }
                }
                .disabled(loadingPath != nil)
            }

            if let error {
                Text(error).sifraFont(.subheadline).foregroundStyle(SifraTheme.red)
                Button("Retry") { select(selectedPath) }.foregroundStyle(appearance.accent)
            }
            Divider()
            Button {
                guard let catalog = catalogs[selectedPath], loadingPath == nil else { return }
                chosen = true
                choose(catalog)
                dismiss()
            } label: {
                Label("Use this folder", systemImage: "checkmark")
                    .sifraFont(.body, emphasis: true)
                    .foregroundStyle(canConfirm ? appearance.accent : appearance.faint)
                    .frame(maxWidth: .infinity, minHeight: 44)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(!canConfirm)
        }
        .frame(maxWidth: 420)
        .padding(.horizontal, 24)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity)
        .panelHeader("Choose Dropbox folder") {
            PanelHeaderButton("Cancel") { dismiss() }
        }
        .crtSheetSurface()
        .task(id: pathToLoad) {
            if let pathToLoad { await load(pathToLoad) }
        }
        .onDisappear {
            if !chosen, let root = catalogs[""] {
                CloudSyncService.shared.discardCredential(root.link.credentialID)
            }
        }
    }

    private var selectedLocation: some View {
        let path = selectedPath.isEmpty ? "/" : selectedPath
        return HStack(spacing: 8) {
            Image(systemName: "folder")
                .foregroundStyle(appearance.accent)
            ScrollViewReader { scroll in
                ScrollView(.horizontal) {
                    Text(verbatim: path)
                        .sifraFont(.subheadline)
                        .foregroundStyle(appearance.text)
                        .id(path)
                }
                .onChange(of: path) { scroll.scrollTo(path, anchor: .trailing) }
            }
        }
        .padding(.vertical, 8)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Selected Dropbox path")
        .accessibilityValue(path)
    }

    private var canConfirm: Bool { loadingPath == nil && catalogs[selectedPath] != nil }

    private func visibleRows(path: String = "", name: String = "Dropbox", depth: Int = 0) -> [FolderRow] {
        let row = FolderRow(id: path, name: name, depth: depth)
        guard expandedPaths.contains(path), let catalog = catalogs[path] else { return [row] }
        let children = catalog.folders.filter { $0.id.hasPrefix(path + "/") && $0.id.count > path.count + 1 }
        return [row] + children.flatMap { visibleRows(path: $0.id, name: $0.name, depth: depth + 1) }
    }

    private func folderRow(_ folder: FolderRow) -> some View {
        let path = folder.id
        let expanded = expandedPaths.contains(path)
        let selected = selectedPath == path
        return HStack(spacing: 0) {
            if loadingPath == path {
                ProgressView().frame(width: 44)
            } else if catalogs[path]?.folders.isEmpty != true {
                Button {
                    if expanded {
                        collapse(path)
                    } else if catalogs[path] != nil {
                        expandedPaths.insert(path)
                    } else {
                        select(path)
                    }
                } label: {
                    Image(systemName: expanded ? "chevron.down" : "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(appearance.dim)
                        .frame(width: 44, height: 44)
                        .contentShape(Rectangle())
                }
                .accessibilityLabel(expanded ? "Collapse \(folder.name)" : "Expand \(folder.name)")
            } else {
                Color.clear.frame(width: 44, height: 1).accessibilityHidden(true)
            }
            Button { select(path) } label: {
                HStack(spacing: 8) {
                    Label(folder.name, systemImage: expanded && catalogs[path]?.folders.isEmpty == false ? "folder.fill" : "folder")
                        .multilineTextAlignment(.leading)
                    Spacer(minLength: 4)
                    if selected {
                        Image(systemName: "checkmark").accessibilityHidden(true)
                    }
                }
                .foregroundStyle(selected ? appearance.accent : appearance.text)
                .padding(.trailing, 10)
                .frame(minHeight: 44)
                .contentShape(Rectangle())
            }
            .accessibilityAddTraits(selected ? .isSelected : [])
        }
        .buttonStyle(.plain)
        .padding(.leading, CGFloat(min(folder.depth, 6)) * 14)
        .background { if selected { CRTSelection() } }
    }

    private func select(_ path: String) {
        selectedPath = path
        error = nil
        if catalogs[path] == nil {
            loadingPath = path
        } else {
            expandedPaths.insert(path)
        }
    }

    private func collapse(_ path: String) {
        expandedPaths.remove(path)
        if selectedPath.hasPrefix(path + "/") {
            selectedPath = path
            error = nil
        }
    }

    private func load(_ path: String) async {
        let root = catalogs[""]
        var request = root?.link ?? draft
        request.dropboxFolder = path
        defer {
            if Task.isCancelled {
                if !chosen, let root { CloudSyncService.shared.discardCredential(root.link.credentialID) }
            } else {
                loadingPath = nil
            }
        }
        do {
            let loaded = if root == nil {
                try await CloudSyncService.shared.listVaults(request, accessKey: "", secretKey: "")
            } else {
                try await CloudSyncService.shared.recoveryCatalog(request)
            }
            guard !Task.isCancelled else {
                if root == nil { CloudSyncService.shared.discardCredential(loaded.link.credentialID) }
                return
            }
            catalogs[path] = loaded
            expandedPaths.insert(path)
        } catch {
            if !Task.isCancelled { self.error = error.localizedDescription }
        }
    }
}

struct OpenVaultView: View {
    @Environment(\.crtAppearance) private var appearance
    @EnvironmentObject private var store: VaultStore
    @Environment(\.dismiss) private var dismiss
    private let openLocal: ((URL) -> Void)?
    private let pending: SifraBackupCloud?
    private let openingPrimary: Bool
    private let listICloudOnAppear: Bool
    @State private var provider: IOSCloudProvider
    @State private var catalog: IOSCloudCatalog?
    @State private var dropboxFolder: String?
    @State private var choosingDropboxFolder = false
    @State private var selection: Set<String> = []
    @State private var choosingLocalFile = false
    @State private var iCloudInvitation = ""
    @State private var showingICloudInvitation = false
    @State private var iCloudVaultToDelete: IOSCloudVaultFile?
    @State private var s3 = IOSCloudLink(provider: .s3, objectKey: "")
    @State private var accessKey = ""
    @State private var secretKey = ""
    private struct RestoreSelection: Identifiable {
        let id = UUID()
        let downloads: [VaultStore.CloudDownload]
    }

    @State private var download: RestoreSelection?
    @State private var restoringBatch = false
    @State private var restoreSheetVisible = false
    @State private var openedCloudVault = false
    @State private var restoredIconOrigins: Set<String> = []
    @State private var showRestoredIconPrompt = false
    @State private var error: String?
    @State private var working = false
    @State private var operation: Task<Void, Never>?

    init(pending: SifraBackupCloud? = nil, openingPrimary: Bool = false, listICloudOnAppear: Bool = false,
         openLocal: ((URL) -> Void)? = nil) {
        self.openLocal = openLocal
        self.pending = pending
        self.openingPrimary = openingPrimary
        self.listICloudOnAppear = listICloudOnAppear
        _provider = State(initialValue: pending?.location.provider ?? (listICloudOnAppear ? .icloud : (openLocal == nil ? .dropbox : .local)))
        if let pending, pending.location.provider == .s3 { _s3 = State(initialValue: pending.location.draft) }
    }

    private var asPrimary: Bool { pending == nil ? openingPrimary : !store.hasVault }

    private var selectedOwnedICloudVault: IOSCloudVaultFile? {
        guard let catalog, catalog.link.provider == .icloud, selection.count == 1 else { return nil }
        return catalog.files.first { selection.contains($0.id) && $0.id.hasSuffix(":") }
    }

    private var showingCloudFolder: Bool {
        guard let catalog, pending == nil else { return false }
        return catalog.link.provider == .s3 || catalog.link.provider == .icloud || catalog.link.dropboxFolder != nil
    }

    var body: some View {
        let card = SifraCard {
            VStack(alignment: .leading, spacing: 12) {
                LabeledContent("Location") {
                    CRTDropdown(title: "Location", selection: $provider,
                                options: IOSCloudProvider.allCases.filter { openLocal != nil || $0 != .local },
                                label: { $0 == .local ? "This device" : $0.title })
                }
                .disabled(working || pending != nil)
                if provider == .local {
                    sourceAction("Choose file", icon: "folder") { choosingLocalFile = true }
                }
                if provider == .s3 && catalog == nil {
                    s3Fields
                }
                if let catalog {
                    cloudFiles(catalog)
                } else if provider == .dropbox {
                    if pending == nil { DropboxAccessField(folder: $dropboxFolder).disabled(working) }
                    if !working {
                        if dropboxFolder != nil && pending == nil {
                            sourceAction("Choose Dropbox folder", icon: "folder") { choosingDropboxFolder = true }
                        } else {
                            sourceAction("List vaults", icon: "list.bullet", action: loadFiles)
                        }
                    }
                }
                if provider == .icloud && !working {
                    if catalog == nil { sourceAction("List vaults", icon: "list.bullet", action: loadFiles) }
                    if pending == nil {
                        sourceAction("Join shared vault", icon: "person.crop.circle.badge.plus") { showingICloudInvitation.toggle() }
                            .disabled(!selection.isEmpty)
                            .opacity(selection.isEmpty ? 1 : 0.45)
                        if showingICloudInvitation && selection.isEmpty {
                            SifraTextField(placeholder: "iCloud invitation link", text: $iCloudInvitation)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                            sourceAction("Accept invitation", icon: "checkmark", action: joinICloudVault)
                                .disabled(iCloudInvitation.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                        if openLocal != nil && !openingPrimary {
                            sourceAction("Delete vault", icon: "trash", role: .destructive) {
                                iCloudVaultToDelete = selectedOwnedICloudVault
                            }
                            .disabled(selectedOwnedICloudVault == nil)
                            .opacity(selectedOwnedICloudVault == nil ? 0.45 : 1)
                        }
                    }
                }
                if working { ProgressView() }
                if let error { Text(error).foregroundStyle(SifraTheme.red) }
            }
        }
        VaultSheetLayout(alignment: .top) {
            VStack(alignment: .leading, spacing: 8) {
                card
                if provider == .dropbox && catalog == nil && pending == nil {
                    DropboxAccessField.note
                }
            }
        }
        .panelHeader(openLocal == nil ? "Restore from cloud" : "Open vault") {
            PanelHeaderButton(showingCloudFolder ? "Back" : "Cancel") {
                if showingCloudFolder {
                    discardList()
                    error = nil
                } else {
                    dismiss()
                }
            }
            .disabled(store.cloudBusy || (showingCloudFolder && working))
        }
        .crtSheetDetents(allowsMedium: provider != .s3 || catalog != nil)
        .sifraSheet(isPresented: $choosingDropboxFolder) {
            DropboxFolderPicker(draft: IOSCloudLink(provider: .dropbox)) { chosen in
                discardList()
                catalog = chosen
                error = nil
            }
        }
        .onAppear { if listICloudOnAppear && catalog == nil { loadFiles() } }
        .onChange(of: provider) {
            discardList()
            showingICloudInvitation = false
            iCloudInvitation = ""
            error = nil
        }
        .fileImporter(isPresented: $choosingLocalFile, allowedContentTypes: [.data]) { result in
            switch result {
            case .success(let url): openLocal?(url)
            case .failure(let failure): error = failure.localizedDescription
            }
        }
        .alert("Delete vault from iCloud?", isPresented: Binding(
            get: { iCloudVaultToDelete != nil },
            set: { if !$0 { iCloudVaultToDelete = nil } }
        ), presenting: iCloudVaultToDelete) { file in
            Button("Delete from iCloud", role: .destructive) { deleteICloudVault(file) }
            Button("Cancel", role: .cancel) {}
        } message: { file in
            Text("“\(file.name)” will be permanently deleted from iCloud and any sharing will end. Copies on devices are kept.")
        }
        .sifraSheet(item: $download, onDismiss: {
            if openedCloudVault {
                if restoredIconOrigins.isEmpty { dismiss() }
                else { showRestoredIconPrompt = true }
            }
        }) { staged in
            if let first = staged.downloads.first {
                let count = staged.downloads.count
                VaultAccessSheet(store: store, candidate: first.local, filename: first.filename, asPrimary: asPrimary,
                                 batchCount: count, open: { access, password, useKeychain in
                    guard let access else { throw SifraError("Choose how to access this vault.") }
                    let origins: Set<String>
                    if count == 1 {
                        origins = try await store.restoreCloudVault(first, asPrimary: asPrimary, access: access,
                                                                   password: password, useKeychain: useKeychain)
                    } else if case .words(let words) = access {
                        restoringBatch = true
                        defer {
                            restoringBatch = false
                            if !restoreSheetVisible { staged.downloads.forEach { $0.discard() } }
                        }
                        origins = try await store.restoreCloudVaults(staged.downloads, asPrimary: asPrimary,
                                                                    words: words, password: password, useKeychain: useKeychain)
                    } else {
                        throw SifraError("Use Recovery Words to restore multiple vaults.")
                    }
                    if asPrimary { store.restoredIconOrigins = origins }
                    else { restoredIconOrigins = origins }
                }, onAdded: { openedCloudVault = true })
                .onAppear { restoreSheetVisible = true }
                .onDisappear {
                    restoreSheetVisible = false
                    if !restoringBatch { staged.downloads.forEach { $0.discard() } }
                }
            }
        }
        .restoredVaultIconPrompt(store: store, origins: $restoredIconOrigins, enabled: showRestoredIconPrompt) {
            dismiss()
        }
        .onDisappear {
            operation?.cancel()
            discardList()
        }
    }

    private var s3Fields: some View {
        let canList = !working && !s3.endpoint.isEmpty && !s3.bucket.isEmpty
            && !accessKey.isEmpty && !secretKey.isEmpty
        return Group {
            S3ProviderFields(endpoint: $s3.endpoint, region: $s3.region)
            SifraTextField(placeholder: "Bucket", text: $s3.bucket)
            SifraTextField(placeholder: "Folder (prefix)", text: $s3.objectKey)
            Toggle("Use path-style addressing", isOn: $s3.pathStyle)
            SifraTextField(placeholder: "Access key ID", text: $accessKey)
            SifraTextField(placeholder: "Secret access key", text: $secretKey, secure: true, apiSecret: true)
            sourceAction("List vaults", icon: "list.bullet", action: loadFiles)
                .disabled(!canList)
                .opacity(canList ? 1 : 0.45)
        }
        .disabled(working)
    }

    private func sourceAction(_ title: String, icon: String, role: ButtonRole? = nil, action: @escaping () -> Void) -> some View {
        Button(role: role, action: action) {
            Label(title, systemImage: icon)
                .foregroundStyle(role == .destructive ? SifraTheme.red : appearance.accent)
                .frame(maxWidth: .infinity, minHeight: 44)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func cloudFiles(_ catalog: IOSCloudCatalog) -> some View {
        Group {
            if catalog.files.isEmpty {
                Text("No vault files found.").foregroundStyle(appearance.dim)
            } else {
                let selectedFiles = catalog.files.filter { selection.contains($0.id) }
                VStack(spacing: 8) {
                    ForEach(catalog.files) { file in
                        let selected = selection.contains(file.id)
                        Button {
                            if selected { selection.remove(file.id) }
                            else if catalog.link.provider == .icloud { selection = [file.id] }
                            else { selection.insert(file.id) }
                            error = nil
                        } label: {
                            HStack(spacing: 12) {
                                Label(file.name, systemImage: "lock.doc")
                                    .foregroundStyle(appearance.text)
                                Spacer(minLength: 8)
                                Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                                    .foregroundStyle(selected ? appearance.accentDeep : appearance.dim)
                                    .accessibilityHidden(true)
                            }
                            .padding(12)
                            .frame(minHeight: 48)
                            .background(selected ? appearance.accentSoft : appearance.surface,
                                        in: RoundedRectangle(cornerRadius: 12))
                        }
                        .buttonStyle(.plain)
                        .accessibilityAddTraits(selected ? .isSelected : [])
                    }
                }
                PrimaryButton(title: "Download", icon: "icloud.and.arrow.down") {
                    openCloudVaults(catalog.link, files: selectedFiles)
                }
                .disabled(selectedFiles.isEmpty)
                .opacity(selectedFiles.isEmpty ? 0.45 : 1)
            }
        }
        .disabled(working)
    }

    private func discardList() {
        if let catalog { CloudSyncService.shared.discardCredential(catalog.link.credentialID) }
        catalog = nil
        selection = []
    }

    private func deleteICloudVault(_ file: IOSCloudVaultFile) {
        guard !working, let catalog, provider == .icloud,
              selectedOwnedICloudVault?.id == file.id else { return }
        var target = catalog.link
        target.fileID = file.id
        target.remoteName = file.name
        working = true
        error = nil
        operation = Task {
            defer { working = false }
            do {
                try await store.deleteICloudVault(target)
                guard !Task.isCancelled else { return }
                self.catalog = IOSCloudCatalog(link: catalog.link, files: catalog.files.filter { $0.id != file.id })
                selection.remove(file.id)
            } catch {
                if !Task.isCancelled { self.error = error.localizedDescription }
            }
        }
    }

    private func joinICloudVault() {
        let url = iCloudInvitation.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !working, !url.isEmpty else { return }
        working = true
        error = nil
        operation = Task {
            do {
                _ = try await SifraICloud.request("join", link: IOSCloudLink(provider: .icloud), url: url)
                try Task.checkCancellation()
                iCloudInvitation = ""
                showingICloudInvitation = false
                working = false
                loadFiles()
            } catch {
                working = false
                if !Task.isCancelled { self.error = error.localizedDescription }
            }
        }
    }

    private func loadFiles() {
        guard provider != .local, !working else { return }
        let draft = provider == .s3 ? s3 : (pending?.location.draft ?? IOSCloudLink(provider: provider))
        error = nil
        working = true
        operation = Task {
            defer { working = false }
            do {
                let loaded = try await CloudSyncService.shared.listVaults(draft, accessKey: accessKey, secretKey: secretKey)
                if Task.isCancelled { CloudSyncService.shared.discardCredential(loaded.link.credentialID) }
                else if let pending {
                    let matching = loaded.files.filter { file in
                        switch pending.location.provider {
                        case .dropbox: file.name.caseInsensitiveCompare(pending.location.filename ?? "") == .orderedSame
                        case .icloud: file.id == pending.location.locationID
                        case .s3: file.id == pending.location.key
                        case .local: false
                        }
                    }
                    catalog = IOSCloudCatalog(link: loaded.link, files: matching)
                    selection = Set(matching.map(\.id))
                } else { catalog = loaded }
            } catch is CancellationError {
            } catch {
                self.error = error.localizedDescription
            }
        }
    }

    private func openCloudVaults(_ link: IOSCloudLink, files: [IOSCloudVaultFile]) {
        guard !working, !files.isEmpty else { return }
        working = true
        error = nil
        operation = Task {
            defer { working = false }
            var staged: [VaultStore.CloudDownload] = []
            do {
                for file in files {
                    try Task.checkCancellation()
                    do {
                        let downloaded = try await store.downloadCloudVault(link, selectedFile: file, pending: pending)
                        staged.append(downloaded)
                    } catch is CancellationError {
                        throw CancellationError()
                    } catch {
                        throw SifraError("\(file.name): \(error.localizedDescription)")
                    }
                }
                try Task.checkCancellation()
                download = RestoreSelection(downloads: staged)
            } catch {
                staged.forEach { $0.discard() }
                if !(error is CancellationError) { self.error = error.localizedDescription }
            }
        }
    }
}

extension View {
    func restoredVaultIconPrompt(store: VaultStore, origins: Binding<Set<String>>, enabled: Bool,
                                 onFinish: @escaping () -> Void = {}) -> some View {
        alert("Download website icons?", isPresented: Binding(
            get: { enabled && !origins.wrappedValue.isEmpty },
            set: { showing in
                if !showing {
                    origins.wrappedValue = []
                    onFinish()
                }
            }
        ), presenting: origins.wrappedValue) { sites in
            Button(store.websiteIconsEnabled ? "Download" : "Enable and download") {
                store.downloadImportedWebsiteIcons(sites)
            }
            Button("Skip", role: .cancel) {}
        } message: { _ in
            Text(store.websiteIconsEnabled
                 ? "This contacts the linked websites."
                 : "This contacts the linked websites and enables website icons for future opens and saves.")
        }
    }
}

struct VaultAccessSheet: View {
    @Environment(\.crtAppearance) private var appearance
    @ObservedObject var store: VaultStore
    let candidate: URL
    let filename: String
    let asPrimary: Bool
    var allowsExisting = false
    var batchCount = 1
    let open: (VaultStore.VaultAccess?, String, Bool) async throws -> Void
    let onAdded: () -> Void
    @Environment(\.dismiss) private var dismiss
    private enum AccessForm { case existing, words }
    @State private var accessForm: AccessForm?
    @State private var pairing = false
    @State private var words = ""
    @State private var password = ""
    @State private var confirmation = ""
    @State private var defineMasterPassword = false
    @State private var working = false
    @State private var error: String?
    @State private var confirmingProtectionReset = false

    private var useKeychain: Bool { asPrimary && store.canChooseKeychain && !defineMasterPassword }
    private var needsPassword: Bool { asPrimary && !store.usesKeychainOnly && !useKeychain }
    private var hasInvalidLocalArchive: Bool {
        asPrimary && (try? SifraCore.localArchive().invalidHeader) == true
    }

    var body: some View {
        VaultSheetLayout(alignment: .top) {
            VStack(spacing: 16) {
                Image(systemName: "lock.open")
                    .font(.system(size: 32, weight: .medium))
                    .foregroundStyle(appearance.accentDeep)
                    .frame(width: 72, height: 72)
                    .background(appearance.accentSoft, in: RoundedRectangle(cornerRadius: 22))
                    .accessibilityHidden(true)
                Text(batchCount > 1 ? "Restore \(batchCount) vaults" : "Open \(filename)")
                    .sifraFont(.title2, emphasis: true)
                    .multilineTextAlignment(.center)
                    .accessibilityAddTraits(.isHeader)
                    .padding(.bottom, 8)
                if batchCount > 1 {
                    Text("Restore vaults with different Recovery Words individually.")
                        .sifraFont(.footnote).foregroundStyle(appearance.dim)
                }
                if let accessForm = batchCount > 1 ? .words : accessForm {
                    if accessForm == .words {
                        SifraTextField(placeholder: "Recovery Words", text: $words, secure: true, contentType: .oneTimeCode)
                        RecoveryWordsQRButton(words: $words)
                    }
                    if hasInvalidLocalArchive && accessForm == .words {
                        if store.recentVaults.isEmpty {
                            PrimaryButton(title: "Reset local protection") { confirmingProtectionReset = true }
                                .disabled(words.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        } else {
                            Text("Unlink the remaining vaults in Settings before resetting local protection.")
                                .foregroundStyle(SifraTheme.red)
                        }
                    } else {
                        if accessForm == .words && asPrimary && store.canChooseKeychain {
                            Toggle("Define master password", isOn: $defineMasterPassword)
                                .onChange(of: defineMasterPassword) {
                                    password = ""
                                    confirmation = ""
                                    error = nil
                                }
                        }
                        if needsPassword {
                            SifraTextField(placeholder: "Local master password", text: $password,
                                          secure: true, contentType: .oneTimeCode)
                            if store.canChooseKeychain {
                                SifraTextField(placeholder: "Confirm local master password", text: $confirmation,
                                              secure: true, contentType: .oneTimeCode)
                            }
                        }
                        PrimaryButton(title: batchCount > 1 ? "Restore vaults" : "Open vault", icon: "lock.open") {
                            openVault(accessForm == .words ? .words(words) : nil)
                        }
                        .disabled((accessForm == .words && words.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty) ||
                                  (needsPassword && (password.isEmpty || (store.canChooseKeychain && password != confirmation))))
                    }
                    if batchCount == 1 {
                        Button("Back to access options") {
                            self.accessForm = nil
                            words = ""
                            password = ""
                            confirmation = ""
                            defineMasterPassword = false
                            error = nil
                        }
                    }
                } else {
                    if allowsExisting && !store.canChooseKeychain && !hasInvalidLocalArchive {
                        VaultSheetAction(title: "Unlock on this device", icon: "lock.open") {
                            if store.usesKeychainOnly { openVault(nil) }
                            else { accessForm = .existing }
                        }
                    }
                    VaultSheetAction(title: "Use Recovery Words", icon: "key") { accessForm = .words }
                    VaultSheetAction(title: "Get access from another device", icon: "qrcode.viewfinder") { pairing = true }
                }
                if let error { Text(error).foregroundStyle(SifraTheme.red) }
                if working { ProgressView() }
            }
        }
        .disabled(working)
        .panelHeader {
            PanelHeaderButton("Cancel") { dismiss() }
                .disabled(working)
        }
        .crtSheetDetents()
        .alert("Reset local protection?", isPresented: $confirmingProtectionReset) {
            Button("Reset", role: .destructive) {
                do {
                    try store.resetLocalProtectionForRestore(at: candidate, words: words)
                    defineMasterPassword = false
                    error = nil
                } catch { self.error = error.localizedDescription }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Sifra will set aside the unreadable local key archive. Vault files will stay in place.")
        }
        .sifraSheet(isPresented: $pairing, onDismiss: {
            if addedByPairing { finish() }
        }) {
            SifraPairingSheet(store: store, receiving: true, candidate: candidate, needsLocalProtection: asPrimary,
                             complete: { pair, reply, password, useKeychain in
                try await open(.device(pair, reply: reply), password, useKeychain)
                addedByPairing = true
            })
        }
    }

    @State private var addedByPairing = false

    private func openVault(_ access: VaultStore.VaultAccess?) {
        working = true
        error = nil
        Task {
            defer { working = false }
            do {
                try await open(access, password, useKeychain)
                finish()
            } catch BiometricError.cancelled {
            } catch { self.error = error.localizedDescription }
        }
    }

    private func finish() {
        words = ""
        password = ""
        confirmation = ""
        onAdded()
        dismiss()
    }
}

struct BackupCloudActions: View {
    @EnvironmentObject private var store: VaultStore
    @State private var pending: SifraBackupCloud?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(store.pendingBackupCloud) { item in
                Button("Restore \(item.vault.name) from \(item.location.provider.title)", systemImage: "icloud.and.arrow.down") {
                    pending = item
                }
            }
        }
        .sifraSheet(item: $pending) { item in
            OpenVaultView(pending: item).environmentObject(store)
        }
    }
}

private struct BackupRestoreButton: View {
    let store: VaultStore
    @State private var showingRestore = false
    @State private var showingBlocked = false

    var body: some View {
        Button("Restore backup", systemImage: "externaldrive") {
            if store.canRestoreBackup { showingRestore = true }
            else { showingBlocked = true }
        }
        .sifraSheet(isPresented: $showingRestore) {
            SifraBackupSheet(creating: false).environmentObject(store)
        }
        .alert("Cannot restore backup", isPresented: $showingBlocked) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(VaultStore.backupRestoreBlocked)
        }
    }
}

struct SifraBackupSheet: View {
    let creating: Bool
    @EnvironmentObject private var store: VaultStore
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var confirmation = ""
    @State private var source: URL?
    @State private var document: ExportDocument?
    @State private var choosing = false
    @State private var exporting = false
    @State private var working = false
    @State private var progress = ""
    @State private var error: String?
    private static let contentType = UTType(filenameExtension: "sifrabackup", conformingTo: .data) ?? .data

    var body: some View {
        VaultSheetLayout(alignment: .top) {
            VStack(alignment: .leading, spacing: 16) {
                if !creating {
                    VaultSheetAction(title: source?.lastPathComponent ?? "Choose backup", icon: "folder") { choosing = true }
                }
                SifraTextField(placeholder: "Backup passphrase", text: $password, secure: true)
                if creating {
                    SifraTextField(placeholder: "Confirm backup passphrase", text: $confirmation, secure: true)
                    Text("Use at least 12 characters. This passphrase restores the backup and unlocks restored local vaults.")
                        .sifraFont(.footnote).foregroundStyle(.secondary)
                }
                if working { ProgressView(progress) }
                if let error { Text(error).foregroundStyle(SifraTheme.red) }
                PrimaryButton(title: creating ? "Create backup" : "Restore backup", action: submit)
                    .disabled(working || (creating ? password.count < 12 || password != confirmation : password.isEmpty || source == nil))
            }
        }
        .disabled(working)
        .panelHeader(creating ? "Create backup" : "Restore backup") {
            PanelHeaderButton("Cancel") { dismiss() }
                .disabled(working)
        }
        .crtSheetDetents()
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.data]) { result in
            do { source = try result.get(); error = nil }
            catch { self.error = error.localizedDescription }
        }
        .fileExporter(isPresented: $exporting, document: document, contentTypes: [Self.contentType],
                      defaultFilename: "Sifra Backup.sifrabackup") { result in
            defer { document = nil }
            switch result {
            case .success: dismiss()
            case .failure(let failure): error = failure.localizedDescription
            }
        } onCancellation: {
            document = nil
        }
    }

    private func submit() {
        working = true
        progress = creating ? "Preparing backup" : "Restoring backup"
        error = nil
        Task {
            defer { working = false }
            do {
                if creating {
                    let data = try await store.createBackup(password: password) { progress = $0 }
                    document = ExportDocument(data: data)
                    exporting = true
                } else if let source {
                    try await store.restoreBackup(from: source, password: password)
                    dismiss()
                }
            } catch { self.error = error.localizedDescription }
        }
    }
}

private struct VaultDeletionSheet: View {
    let name: String
    let unlinked: UnlinkedVault?
    let systemAuthentication: Bool
    let delete: (String) async throws -> Bool
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var working = false
    @State private var error: String?

    var body: some View {
        VaultSheetLayout(alignment: .top) {
            VStack(alignment: .leading, spacing: 16) {
                Text(name).textSelection(.enabled)
                if let unlinked {
                    Text(unlinked.otherDevices > 0
                         ? "This removes the local registration and the vault key on this device."
                         : "This removes the unlinked vault and any saved password.")
                } else {
                    Text(vaultDeletionMessage)
                }
                if !systemAuthentication {
                    SifraTextField(placeholder: "Local master password", text: $password, secure: true)
                        .onChange(of: password) { error = nil }
                }
                if let error { Text(error).foregroundStyle(SifraTheme.red) }
            }
        }
        .panelHeader("Delete vault") {
            PanelHeaderButton("Cancel") { dismiss() }
                .disabled(working)
        } trailing: {
            PanelHeaderButton("Delete", role: .destructive) {
                working = true
                Task {
                    defer { working = false }
                    do {
                        if try await delete(password) { dismiss() }
                    } catch {
                        self.error = error.localizedDescription
                    }
                }
            }
            .disabled(working || (!systemAuthentication && password.isEmpty))
        }
    }
}

private struct BiometricSetupSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var error: String?
    let title: String
    let enable: (String) throws -> Void

    var body: some View {
        VaultSheetLayout(alignment: .top) {
            VStack(alignment: .leading, spacing: 16) {
                SifraTextField(placeholder: "Local master password", text: $password, secure: true)
                    .onChange(of: password) { error = nil }
                if let error { Text(error).foregroundStyle(SifraTheme.red) }
                PrimaryButton(title: "OK") {
                    do {
                        try enable(password)
                        password = ""
                        dismiss()
                    } catch {
                        self.error = error.localizedDescription
                    }
                }
                .disabled(password.isEmpty)
            }
        }
        .panelHeader(title) {
            PanelHeaderButton("Cancel") { dismiss() }
        }
    }
}

private struct RenameVaultSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var error: String?
    let rename: (String) throws -> Void

    init(name: String, rename: @escaping (String) throws -> Void) {
        _name = State(initialValue: name)
        self.rename = rename
    }

    var body: some View {
        VaultSheetLayout(alignment: .top) {
            VStack(alignment: .leading, spacing: 16) {
                SifraTextField(placeholder: "Vault name", text: $name)
                    .onChange(of: name) { error = nil }
                    .onSubmit(save)
                if let error { Text(error).foregroundStyle(SifraTheme.red) }
                PrimaryButton(title: "Save", action: save)
                    .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .panelHeader("Rename vault") {
            PanelHeaderButton("Cancel") { dismiss() }
        }
    }

    private func save() {
        do {
            try rename(name)
            dismiss()
        } catch {
            self.error = error.localizedDescription
        }
    }
}

private struct MasterPasswordSheet: View {
    @ObservedObject var store: VaultStore
    let defining: Bool
    @Environment(\.dismiss) private var dismiss
    @State private var current = ""
    @State private var replacement = ""
    @State private var confirmation = ""
    @State private var error: String?
    @State private var working = false

    var body: some View {
        VaultSheetLayout(alignment: .top) {
            VStack(alignment: .leading, spacing: 16) {
                if !defining {
                    SifraTextField(placeholder: "Current password", text: $current, secure: true)
                }
                SifraTextField(placeholder: "New password", text: $replacement, secure: true)
                SifraTextField(placeholder: "Confirm new password", text: $confirmation, secure: true)
                Text("This master password unlocks all vaults linked on this device.")
                    .sifraFont(.footnote)
                    .foregroundStyle(.secondary)
                if let error {
                    Text(error).foregroundStyle(SifraTheme.red)
                }
                PrimaryButton(title: "Save", action: save)
                    .disabled(working || (!defining && current.isEmpty) || replacement.isEmpty || confirmation.isEmpty || store.cloudBusy)
            }
        }
        .panelHeader(defining ? "Define master password" : "Change master password") {
            PanelHeaderButton("Cancel") { dismiss() }
        }
        .disabled(working)
        .onChange(of: current) { error = nil }
        .onChange(of: replacement) { error = nil }
        .onChange(of: confirmation) { error = nil }
    }

    private func save() {
        guard replacement.utf8.elementsEqual(confirmation.utf8) else {
            error = "The new passwords do not match."
            return
        }
        guard replacement.count >= 8 else {
            error = "Use at least 8 characters for the master password."
            return
        }
        working = true
        error = nil
        Task {
            defer { working = false }
            do {
                if defining { try await store.defineMasterPassword(replacement) }
                else { try store.changeMasterPassword(current: current, replacement: replacement) }
                dismiss()
            } catch BiometricError.cancelled {
            } catch {
                self.error = error.localizedDescription
            }
        }
    }
}

struct ManagedVaultSheet: View {
    @Environment(\.crtAppearance) private var appearance
    @EnvironmentObject private var store: VaultStore
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var password = ""
    @State private var newWords = ""
    @State private var savedWords = false
    @State private var pairing = false
    @State private var error: String?
    @State private var imported: VaultStore.EntryImportResult?
    let existingURL: URL?
    let importURL: URL?
    let received: ReceivedCredentials?
    private var importing: Bool { importURL != nil || received != nil }

    private var canSave: Bool {
        existingURL != nil || !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    init(defaultName: String, existingURL: URL?, importURL: URL? = nil, received: ReceivedCredentials? = nil) {
        _name = State(initialValue: defaultName)
        self.existingURL = existingURL
        self.importURL = importURL
        self.received = received
    }

    var body: some View {
        VaultSheetLayout(alignment: .top) {
            VStack(alignment: .leading, spacing: 16) {
                if let received {
                    Text("Import \(received.entries.count) \(received.entries.count == 1 ? "item" : "items") into a new vault.")
                    if received.skipped > 0 { Text(received.skipMessage).foregroundStyle(appearance.dim) }
                }
                if let existingURL {
                    Text(name)
                        .sifraFont(.title2, emphasis: true)
                        .foregroundStyle(appearance.text)
                        .frame(maxWidth: .infinity, alignment: .center)
                    SifraTextField(placeholder: "Recovery Words", text: $password, secure: true,
                                  contentType: .oneTimeCode)
                    RecoveryWordsQRButton(words: $password)
                    Button("Pair via QR") { pairing = true }
                        .sifraSheet(isPresented: $pairing) {
                            SifraPairingSheet(store: store, receiving: true, candidate: existingURL,
                                             onAdded: { dismiss() })
                        }
                } else {
                    SifraTextField(placeholder: "Vault name", text: $name)
                        .onChange(of: name) { error = nil }
                        .submitLabel(.done)
                        .onSubmit { if canSave { save() } }
                }
                if !newWords.isEmpty { NewVaultRecoveryWords(store: store, words: newWords, name: name, saved: $savedWords) }
                if let error {
                    Text(error).sifraFont(.footnote).foregroundStyle(SifraTheme.red)
                }
                PrimaryButton(title: existingURL == nil && newWords.isEmpty ? "Continue" : importing ? "Import vault" : existingURL == nil ? "Create vault" : "Open",
                              icon: importing ? "square.and.arrow.down" : existingURL == nil ? "plus" : "lock.open",
                              action: save)
                    .disabled(!canSave || (!newWords.isEmpty && !savedWords))
                    .opacity(canSave ? 1 : 0.45)
            }
        }
        .panelHeader(importing ? "Import vault" : existingURL == nil ? "Create vault" : "Open vault") {
            PanelHeaderButton("Cancel") { dismiss() }
        }
        .onChange(of: password) { error = nil }
        .sifraSheet(isPresented: Binding(
            get: { imported != nil },
            set: { if !$0 { imported = nil } }
        ), onDismiss: { dismiss() }) {
            if let result = imported {
                VaultSheetLayout(alignment: .top) {
                    VStack(alignment: .leading, spacing: 16) {
                        Text("Import complete")
                            .sifraFont(.title2, emphasis: true)
                            .accessibilityAddTraits(.isHeader)
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(result.report.indices, id: \.self) { index in
                                HStack(alignment: .firstTextBaseline, spacing: 8) {
                                    Text("•").accessibilityHidden(true)
                                    Text(result.report[index])
                                }
                            }
                        }
                        .foregroundStyle(appearance.dim)

                        if result.websiteOrigins.isEmpty {
                            Button("OK") { imported = nil }
                                .buttonStyle(.borderedProminent)
                        } else {
                            Divider()
                            let question = "Download website icons for the imported entries in the background? This contacts the linked websites."
                            let setting = store.websiteIconsEnabled ? "" : " This also enables website icons for future opens and saves."
                            Text(question + setting)
                            HStack {
                                Button(store.websiteIconsEnabled ? "Download" : "Enable and download") {
                                    store.downloadImportedWebsiteIcons(result.websiteOrigins)
                                    imported = nil
                                }
                                .buttonStyle(.borderedProminent)
                                Button("Skip") { imported = nil }
                                    .buttonStyle(.bordered)
                            }
                        }
                    }
                }
                .crtSheetDetents()
            }
        }
    }

    private func save() {
        do {
            if existingURL == nil {
                if newWords.isEmpty {
                    newWords = try SifraCore.generateRecoveryWords()
                    return
                }
                guard savedWords else { return }
            }
            if let result = try store.registerVault(name: name, existingURL: existingURL, importURL: importURL,
                                                  received: received, password: password, words: newWords) {
                imported = result
            } else {
                dismiss()
            }
        } catch {
            self.error = (error as? SifraError)?.message ?? error.localizedDescription
        }
    }
}

private struct ICloudSharingView: UIViewControllerRepresentable {
    let share: CKShare
    let title: String
    let onError: (String) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(title: title, onError: onError) }

    func makeUIViewController(context: Context) -> UICloudSharingController {
        let controller = UICloudSharingController(share: share, container: CKContainer(identifier: SifraCloudKitContainerID))
        controller.availablePermissions = [.allowPrivate, .allowReadOnly, .allowReadWrite]
        controller.delegate = context.coordinator
        return controller
    }

    func updateUIViewController(_ controller: UICloudSharingController, context: Context) {}

    final class Coordinator: NSObject, UICloudSharingControllerDelegate {
        let title: String
        let onError: (String) -> Void

        init(title: String, onError: @escaping (String) -> Void) {
            self.title = title
            self.onError = onError
        }

        func itemTitle(for csc: UICloudSharingController) -> String? { title }
        func cloudSharingController(_ csc: UICloudSharingController, failedToSaveShareWithError error: Error) {
            onError(error.localizedDescription)
        }
    }
}
