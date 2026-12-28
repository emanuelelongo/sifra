import CryptoKit
import Foundation
import UIKit

struct RecentVault: Codable, Identifiable {
    let id: UUID
    let vaultIdentity: String
    let name: String
    var customName: String? = nil
    let lastKnownPath: String?
    let localFilename: String?
    let bookmark: Data?
    let sharedFilename: String?

    var displayName: String { customName ?? (name as NSString).deletingPathExtension }

    func resolve() throws -> URL {
        if let sharedFilename {
            guard let directory = AutoFillVault.directory else { throw CocoaError(.fileNoSuchFile) }
            return directory.appendingPathComponent(sharedFilename)
        }
        if let localFilename {
            return VaultStore.documentsURL.appendingPathComponent(localFilename)
        }
        guard let bookmark else { throw CocoaError(.fileNoSuchFile) }
        var stale = false
        return try URL(
            resolvingBookmarkData: bookmark,
            options: [],
            relativeTo: nil,
            bookmarkDataIsStale: &stale
        )
    }
}

struct UnlinkedVault: Identifiable {
    let id: String
    let name: String
    let otherDevices: Int
}

struct VaultEntryLocation: Hashable {
    let vaultID: UUID?
    let entryID: String
}

struct VaultEntryRow: Identifiable {
    let vaultID: UUID?
    let entry: Entry

    var id: VaultEntryLocation { VaultEntryLocation(vaultID: vaultID, entryID: entry.id) }
}

@MainActor
final class VaultStore: ObservableObject {
    @Published private(set) var entries: [Entry] = [] {
        didSet {
            if session != nil, let id = selectedVaultID { owner?.recordEntries(entries, for: id) }
        }
    }
    @Published private(set) var showsAllVaults = false
    private(set) var settingsVaultID: UUID?
    @Published private var otherEntries: [UUID: [Entry]] = [:]
    private var vaultContexts: [UUID: VaultStore] = [:]
    private weak var owner: VaultStore?

    @Published private(set) var isLocked = true
    @Published private(set) var hasVault = false
    @Published private(set) var vaultURL: URL
    @Published private(set) var recentVaults: [RecentVault] = []
    @Published private(set) var biometricUnlockEnabled = false
    @Published private(set) var selectedVaultID: UUID?
    @Published var errorMessage: String?
    @Published var toast: String?
    @Published var cloudLink = IOSCloudLink()
    @Published var cloudBusy = false
    var iCloudVaultIdentity: String? { session.flatMap { SifraCore.identity($0) } }
    @Published private(set) var pendingBackupCloud: [SifraBackupCloud] = {
        guard let data = UserDefaults.standard.data(forKey: "pendingBackupCloud") else { return [] }
        return (try? JSONDecoder().decode([SifraBackupCloud].self, from: data)) ?? []
    }() {
        didSet {
            if let data = try? JSONEncoder().encode(pendingBackupCloud) {
                UserDefaults.standard.set(data, forKey: "pendingBackupCloud")
            }
        }
    }

    @Published var cloudConflict: IOSCloudRemote? {
        didSet { owner?.objectWillChange.send() }
    }
    @Published private var reviewedKeyChanges: [URL: String] = [:]
    @Published var autoLockMinutes = UserDefaults.standard.object(forKey: "autoLockMinutes") as? Int ?? 2 {
        didSet {
            UserDefaults.standard.set(autoLockMinutes, forKey: "autoLockMinutes")
            noteActivity()
            scheduleAutoLock()
        }
    }
    @Published var clipboardClearSeconds = UserDefaults.standard.object(forKey: "clipboardClearSeconds") as? Int ?? 30 {
        didSet { UserDefaults.standard.set(clipboardClearSeconds, forKey: "clipboardClearSeconds") }
    }

    @Published private(set) var websiteIconsEnabled = UserDefaults.standard.bool(forKey: "websiteIcons")
    @Published var restoredIconOrigins: Set<String> = []
    @Published private var websiteIcons: [String: UIImage] = [:]
    private enum IconRequest: Sendable {
        case cached, opened, saved, imported
    }
    private enum IconResult: Sendable {
        case uncached, missing, image(Data)
    }
    private var iconJobs: [(origin: String, request: IconRequest)] = []
    private var activeIconJob: (origin: String, request: IconRequest)?
    private var iconTask: Task<Void, Never>?
    private var checkedIconCache: Set<String> = []
    private var missingWebsiteIcons: Set<String> = []

    @Published private var compromisedChecks = UserDefaults.standard.dictionary(forKey: "compromisedChecks") as? [String: Bool] ?? [:]
    private var auditRescans: Set<UUID> = []
    @Published private(set) var auditReport = SifraCore.AuditReport()
    @Published private(set) var auditError = false

    func checksCompromisedPasswords(_ id: UUID) -> Bool {
        (owner ?? self).compromisedChecks[id.uuidString] == true
    }

    func setCompromisedPasswordCheck(_ enabled: Bool) {
        guard let id = selectedVaultID else { return }
        let root = owner ?? self
        if enabled {
            root.auditRescans.insert(id)
        } else {
            root.auditRescans.remove(id)
        }
        root.compromisedChecks[id.uuidString] = enabled ? true : nil
        UserDefaults.standard.set(root.compromisedChecks, forKey: "compromisedChecks")
        root.refreshPasswordAudit()
    }

    var auditProfiles: [RecentVault] {
        sortedVaults.filter { showsAllVaults || $0.id == selectedVaultID }
    }

    func refreshPasswordAudit() {
        guard owner == nil, !isLocked, previewScreen == nil, let archiveKey else { return }
        let sources = sortedVaults.compactMap { profile -> SifraCore.AuditSource? in
            let enabled = checksCompromisedPasswords(profile.id)
            if profile.id != selectedVaultID, otherEntries[profile.id] == nil,
               let context = try? context(for: profile.id) {
                otherEntries[profile.id] = context.entries
            }
            let items = profile.id == selectedVaultID ? entries : otherEntries[profile.id]
            // Disabled vaults still reach the core so an active check can be stopped.
            if enabled && items == nil { return nil }
            return .init(id: profile.id.uuidString, enabled: enabled, rescan: auditRescans.contains(profile.id), entries: items ?? [])
        }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        do {
            try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
            let path = base.appendingPathComponent("password-audit").path
            let report: SifraCore.AuditReport
            do {
                report = try SifraCore.passwordAudit(sources, path: path, key: archiveKey)
                auditRescans.subtract(sources.compactMap { $0.rescan ? UUID(uuidString: $0.id) : nil })
                if auditError { auditError = false }
            } catch {
                if !auditError { auditError = true }
                let offline = sources.map { SifraCore.AuditSource(id: $0.id, enabled: false, entries: $0.entries) }
                report = try SifraCore.passwordAudit(offline, path: path + ".offline", key: archiveKey)
            }
            if auditReport != report { auditReport = report }
        } catch {
            if !auditError { auditError = true }
        }
    }

    private var session: SifraCore.Session?
    private var archiveKey: Data?
    private let clock = ContinuousClock()
    private var lastActivity = ContinuousClock.now
    private var autoLockTask: Task<Void, Never>?
    private var backgroundRefreshTask: Task<Void, Never>?
    private var sceneActive = false
    private var creatingOrRestoringProtection = false
    private var automaticFaceIDPending = true
    private var cloudSyncPending = false
    private let recentVaultsKey = "recentVaults"
    private let vaultSelectionKey = "vaultBrowserSelection"
    @Published private var autoFillChoices = UserDefaults.standard.dictionary(forKey: "autoFillVaultChoices") as? [String: Bool] ?? [:]
    private var autoFillSessions: [AutoFillVault.Location: SifraCore.Session] = [:]

    /// Preview routes used by the picture-taking script. A normal launch never
    /// sets this, so the app opens on the lock screen or the list as usual.
    let previewScreen: String?

    init() {
        let environment = ProcessInfo.processInfo.environment
        #if DEBUG
        let screen = environment["SIFRA_IOS_SCREEN"]
        #else
        let screen: String? = nil
        #endif
        previewScreen = screen
        vaultURL = Self.defaultURL()
        cloudLink = CloudSyncService.shared.link(for: vaultURL)

        if let screen, !screen.isEmpty {
            preparePreview(screen: screen, environment: environment)
            return
        }
        if let data = UserDefaults.standard.data(forKey: recentVaultsKey) {
            recentVaults = (try? JSONDecoder().decode([RecentVault].self, from: data)) ?? []
        }
        hasVault = !recentVaults.isEmpty
        if AutoFillVault.isEnabled {
            configureAutoFill()
        } else if AutoFillVault.directory != nil {
            AutoFillVault.configure(nil)
        }
        resetLocalProtectionIfEmpty()
        refreshBiometricUnlockState()
    }

    private init(profile: RecentVault, url: URL, session: SifraCore.Session, owner: VaultStore) {
        vaultURL = url
        previewScreen = nil
        self.owner = owner
        selectedVaultID = profile.id
        recentVaults = owner.recentVaults
        self.session = session
        hasVault = true
        isLocked = false
        cloudLink = CloudSyncService.shared.link(for: url)
        refresh(from: session)
    }

    var sortedVaults: [RecentVault] {
        recentVaults.sorted {
            return $0.displayName.localizedStandardCompare($1.displayName) == .orderedAscending
        }
    }

    var browsingRows: [VaultEntryRow] {
        if showsAllVaults { return allVaultRows }
        return entries.map { VaultEntryRow(vaultID: selectedVaultID, entry: $0) }
    }

    var allVaultRows: [VaultEntryRow] {
        sortedVaults.flatMap { vault in
            let items = vault.id == selectedVaultID ? entries : otherEntries[vault.id] ?? []
            return items.map { VaultEntryRow(vaultID: vault.id, entry: $0) }
        }.sorted { $0.entry.updated_at > $1.entry.updated_at }
    }

    private func recordEntries(_ entries: [Entry], for id: UUID) {
        otherEntries[id] = entries
        prepareWebsiteIcons(for: entries)
    }

    func context(for id: UUID?) throws -> VaultStore {
        guard let id, id != selectedVaultID else { return self }
        guard !isLocked, let profile = recentVaults.first(where: { $0.id == id }) else {
            throw SifraError("The vault is unavailable.")
        }
        if let context = vaultContexts[id], !context.isLocked { return context }
        let (url, opened) = try openManagedVault(profile)
        let context = VaultStore(profile: profile, url: url, session: opened, owner: self)
        vaultContexts[id] = context
        return context
    }

    func settingsContext(for id: UUID? = nil) throws -> VaultStore {
        let target = id ?? [settingsVaultID, selectedVaultID, sortedVaults.first?.id].compactMap { $0 }.first { target in
            recentVaults.contains { $0.id == target }
        }
        let context = try self.context(for: target)
        settingsVaultID = target
        return context
    }

    func browseVault(_ profile: RecentVault) throws {
        try showVault(profile)
        if previewScreen == nil {
            UserDefaults.standard.set(profile.id.uuidString, forKey: vaultSelectionKey)
        }
    }

    func browseAllVaults() throws {
        try showAllVaults()
        if previewScreen == nil {
            UserDefaults.standard.set("all", forKey: vaultSelectionKey)
        }
    }

    private func showVault(_ profile: RecentVault) throws {
        try switchVault(profile)
        showsAllVaults = false
    }

    private func showAllVaults() throws {
        showsAllVaults = true
        var unavailable: [String] = []
        for profile in sortedVaults where profile.id != selectedVaultID {
            do {
                let vault = try context(for: profile.id)
                vault.reloadBrowseEntries()
            } catch {
                otherEntries.removeValue(forKey: profile.id)
                unavailable.append(profile.displayName)
            }
        }
        if !unavailable.isEmpty {
            toast = "Could not open " + unavailable.joined(separator: ", ")
        }
    }

    private func reloadBrowseEntries() {
        guard let session else { return }
        if let list = try? Self.accessVaultFile(vaultURL, coordinated: usesExternalFile, { _ in
            try SifraCore.refresh(session).get()
        }) { entries = list }
    }

    private func preparePreview(screen: String, environment: [String: String]) {
        vaultURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("sifra-preview-\(UUID().uuidString).vault")
        hasVault = false
        if screen == "onboarding" { return }
        let password = environment["SIFRA_IOS_PASSWORD"] ?? "sifra-demo-password"
        if !hasVault {
            if let error = SifraCore.create(path: vaultURL.path, password: password, preview: true) {
                errorMessage = error
                return
            }
            hasVault = true
        }
        if let profile = profile(for: vaultURL) {
            recentVaults = [profile]
        }
        if screen != "unlock" && screen != "onboarding" { _ = unlock(password: password) }
    }

    // MARK: - Location

    nonisolated static var documentsURL: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    }

    static func defaultURL() -> URL {
        documentsURL.appendingPathComponent("sifra.vault")
    }

    private static func isVault(at url: URL) -> Bool {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        return SifraCore.exists(path: url.path)
    }

    private func profile(for url: URL, id: UUID? = nil) -> RecentVault? {
        let path = url.standardizedFileURL.path
        let previousAtPath = recentVaults.first { (try? $0.resolve().standardizedFileURL.path) == path }
        let previous = id.flatMap { id in recentVaults.first { $0.id == id } } ?? previousAtPath
        let local = url.deletingLastPathComponent().standardizedFileURL.path == Self.documentsURL.standardizedFileURL.path
        let shared = AutoFillVault.contains(url)
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let bookmark = local || shared ? nil : (try? url.bookmarkData()) ?? previousAtPath?.bookmark
        guard local || shared || bookmark != nil else {
            toast = "Could not remember this vault."
            return nil
        }
        guard let identity = try? Self.accessVaultFile(url, coordinated: Self.isExternalFile(url), {
            SifraCore.vaultIdentity(at: $0)
        }) else { return nil }
        return RecentVault(
            id: id ?? (previous?.vaultIdentity == identity ? previous?.id : nil) ?? UUID(),
            vaultIdentity: identity,
            name: url.lastPathComponent,
            customName: previous?.vaultIdentity == identity ? previous?.customName : nil,
            lastKnownPath: path,
            localFilename: local ? url.lastPathComponent : nil,
            bookmark: bookmark,
            sharedFilename: shared ? url.lastPathComponent : nil
        )
    }

    @discardableResult
    private func rememberVault(at url: URL, select: Bool = true) -> RecentVault? {
        guard previewScreen == nil, let item = profile(for: url) else { return nil }
        saveProfile(item, select: select)
        return item
    }

    private func saveProfile(_ item: RecentVault, select: Bool = true) {
        if let index = recentVaults.firstIndex(where: { $0.id == item.id }) {
            recentVaults[index] = item
        } else {
            recentVaults.append(item)
        }
        if select { selectedVaultID = item.id }
        if let owner {
            owner.saveProfile(item, select: false)
            return
        }
        for context in vaultContexts.values { context.recentVaults = recentVaults }
        if let encoded = try? JSONEncoder().encode(recentVaults) {
            UserDefaults.standard.set(encoded, forKey: recentVaultsKey)
        }
        configureAutoFill()
    }

    private func useVault(at url: URL) throws {
        guard let profile = profile(for: url) else { throw SifraError("Could not save access to this vault.") }
        guard !recentVaults.contains(where: { $0.vaultIdentity == profile.vaultIdentity && $0.id != profile.id }) else {
            throw SifraError("This vault is already linked on this device.")
        }
        vaultURL = url
        cloudLink = CloudSyncService.shared.link(for: url)
        saveProfile(profile)
        detachedProfiles.removeAll { (try? $0.resolve().standardizedFileURL) == url.standardizedFileURL }
        hasVault = true
    }

    func suggestedVaultName() -> String {
        var number = 1
        while true {
            let name = number == 1 ? "sifra" : "sifra-\(number)"
            let filename = "\(name).vault"
            if !FileManager.default.fileExists(atPath: Self.documentsURL.appendingPathComponent(filename).path),
               AutoFillVault.directory.map({ !FileManager.default.fileExists(atPath: $0.appendingPathComponent(filename).path) }) ?? true,
               !recentVaults.contains(where: { $0.name.caseInsensitiveCompare(filename) == .orderedSame }) {
                return name
            }
            number += 1
        }
    }

    func vaultDisplayName() -> String {
        recentVaults.first { $0.id == selectedVaultID }?.displayName
            ?? vaultURL.deletingPathExtension().lastPathComponent
    }

    func renameVault(_ id: UUID, to requestedName: String) throws {
        guard !isLocked, let profile = recentVaults.first(where: { $0.id == id }), vaultFileAvailable(profile) else {
            throw SifraError("The selected vault is unavailable.")
        }
        guard !cloudBusy else {
            throw IOSCloudError.message("Wait for the current cloud update to finish.")
        }
        let name = try Self.vaultFileStem(requestedName)
        let oldURL = try profile.resolve()
        let newURL = oldURL.deletingLastPathComponent().appendingPathComponent("\(name).vault")
        guard newURL.standardizedFileURL.path != oldURL.standardizedFileURL.path else {
            var unchanged = profile
            unchanged.customName = nil
            saveProfile(unchanged, select: false)
            return
        }
        let newPath = newURL.standardizedFileURL.path
        guard !recentVaults.contains(where: {
            $0.id != id && (try? $0.resolve().standardizedFileURL.path) == newPath
        }) else {
            throw SifraError("A vault with that name already exists.")
        }
        let oldScoped = oldURL.startAccessingSecurityScopedResource()
        let newScoped = newURL.startAccessingSecurityScopedResource()
        defer {
            if newScoped { newURL.stopAccessingSecurityScopedResource() }
            if oldScoped { oldURL.stopAccessingSecurityScopedResource() }
        }
        if FileManager.default.fileExists(atPath: newURL.path), !Self.sameFile(oldURL, newURL) {
            throw SifraError("A vault file with that name already exists.")
        }
        do {
            try FileManager.default.moveItem(at: oldURL, to: newURL)
        } catch {
            throw SifraError("Could not rename the vault file: \(error.localizedDescription)")
        }
        do {
            try finishRenamingVault(to: newURL)
        } catch {
            try? FileManager.default.moveItem(at: newURL, to: oldURL)
            throw error
        }
        if var renamed = recentVaults.first(where: { $0.id == id }) {
            renamed.customName = nil
            saveProfile(renamed, select: false)
        }
        toast = "Vault renamed"
    }

    var usesAutoFill: Bool {
        guard AutoFillVault.isEnabled, let id = selectedVaultID else { return false }
        let root = owner ?? self
        return AutoFillVault.contains(vaultURL) && root.autoFillPreference(for: id)
    }

    private func autoFillPreference(for id: UUID) -> Bool {
        autoFillChoices[id.uuidString] ?? true
    }

    private func configureAutoFill() {
        guard AutoFillVault.isEnabled, owner == nil, previewScreen == nil, AutoFillVault.directory != nil else { return }
        let locations = sortedVaults.compactMap { item -> AutoFillVault.Location? in
            guard let filename = item.sharedFilename else { return nil }
            var location = AutoFillVault.Location(id: item.id, vaultIdentity: item.vaultIdentity, filename: filename)
            if let url = location.url, CloudSyncService.shared.link(for: url).iCloudReadOnly == true {
                location.readOnly = true
            }
            return location
        }
        guard !locations.isEmpty else {
            AutoFillVault.configure(nil)
            return
        }
        let enabled = locations.filter { autoFillPreference(for: $0.id) }
        let configuration = AutoFillVault.Configuration(vaults: enabled)
        let previous = AutoFillVault.configuration
        AutoFillVault.configure(configuration)
        if previous?.vaults != enabled && isLocked {
            AutoFillVault.updateSuggestions(from: [])
        }
    }

    func setUsesAutoFill(_ enabled: Bool) throws {
        let root = owner ?? self
        guard let id = selectedVaultID, !isLocked, !root.isLocked else {
            throw SifraError("Unlock the vault first.")
        }
        guard AutoFillVault.isEnabled else { throw SifraError("AutoFill storage is unavailable.") }
        if enabled && !AutoFillVault.contains(vaultURL) {
            try moveVaultToAutoFillStorage()
        }
        root.autoFillChoices[id.uuidString] = enabled
        UserDefaults.standard.set(root.autoFillChoices, forKey: "autoFillVaultChoices")
        root.configureAutoFill()
        root.publishAutoFillIndex()
    }

    private func moveVaultToAutoFillStorage() throws {
        guard !cloudBusy, cloudConflict == nil, let directory = AutoFillVault.directory else {
            throw SifraError("Finish vault sync before enabling AutoFill.")
        }
        guard !usesExternalFile else {
            throw SifraError("AutoFill is available for vaults stored by Sifra on this device.")
        }
        let files = FileManager.default
        let source = vaultURL
        try files.createDirectory(at: directory, withIntermediateDirectories: true)
        let destination = directory.appendingPathComponent(source.lastPathComponent)
        try files.moveItem(at: source, to: destination)
        do {
            try finishRenamingVault(to: destination)
        } catch {
            try files.moveItem(at: destination, to: source)
            throw error
        }
    }

    func publishAutoFill() {
        let root = owner ?? self
        guard usesAutoFill else { return }
        root.publishAutoFillIndex()
    }

    private func publishAutoFillIndex() {
        guard previewScreen == nil, !isLocked else { return }
        guard let configuration = AutoFillVault.configuration else {
            autoFillSessions.removeAll()
            return
        }
        autoFillSessions = autoFillSessions.filter { configuration.vaults.contains($0.key) }
        let snapshots = configuration.vaults.compactMap { location -> (AutoFillVault.Location, [Entry])? in
            let loaded = location.id == selectedVaultID ? session : vaultContexts[location.id]?.session
            if let open = loaded ?? autoFillSessions[location],
               let entries = try? SifraCore.refresh(open).get() {
                return (location, entries)
            }
            autoFillSessions.removeValue(forKey: location)
            guard let profile = recentVaults.first(where: { $0.id == location.id }),
                  let (_, opened) = try? openManagedVault(profile),
                  let entries = try? SifraCore.entries(opened).get() else { return nil }
            autoFillSessions[location] = opened
            return (location, entries)
        }
        AutoFillVault.updateSuggestions(from: snapshots)
    }

    private func finishRenamingVault(to destination: URL) throws {
        guard !cloudBusy else { throw IOSCloudError.message("Wait for the current cloud update to finish.") }
        guard let session, !isLocked else { throw IOSCloudError.message("Unlock the vault before renaming it.") }
        let oldURL = vaultURL
        guard destination.isFileURL else { throw IOSCloudError.message("The selected destination is not a local file location.") }
        guard destination.standardizedFileURL != oldURL.standardizedFileURL else { return }
        let scopedSource = oldURL.startAccessingSecurityScopedResource()
        let scopedDestination = destination.startAccessingSecurityScopedResource()
        defer {
            if scopedDestination { destination.stopAccessingSecurityScopedResource() }
            if scopedSource { oldURL.stopAccessingSecurityScopedResource() }
        }
        if recentVaults.contains(where: {
            $0.id != selectedVaultID && (try? $0.resolve().standardizedFileURL) == destination.standardizedFileURL
        }) {
            throw SifraError("Another vault already uses this location.")
        }
        guard let movedProfile = profile(for: destination, id: selectedVaultID) else {
            throw SifraError("Could not save access to the renamed vault.")
        }
        let priorBaseline = CloudSyncService.shared.baseline(for: oldURL)
        let destinationBaseline = CloudSyncService.shared.baseline(for: destination)
        if let priorBaseline { try CloudSyncService.shared.saveBaseline(priorBaseline, for: destination) }
        do {
            try Self.accessVaultFile(destination, coordinated: Self.isExternalFile(destination)) { location in
                if let message = SifraCore.retarget(session, to: location.path) { throw SifraError(message) }
            }
        } catch {
            if let destinationBaseline { try? CloudSyncService.shared.saveBaseline(destinationBaseline, for: destination) }
            else { CloudSyncService.shared.removeBaseline(for: destination) }
            throw error
        }
        let root = owner ?? self
        root.retargetSessions(from: oldURL, to: destination)
        refresh(from: session)
        vaultURL = destination
        let oldLink = cloudLink
        CloudSyncService.shared.save(oldLink, for: destination)
        CloudSyncService.shared.forgetLink(for: oldURL)
        if priorBaseline != nil { CloudSyncService.shared.removeBaseline(for: oldURL) }
        saveProfile(movedProfile)
        try? BiometricVaultAccess.remove(for: oldURL)
        root.refreshBiometricUnlockState()
        root.publishAutoFillIndex()
    }

    private func retargetSessions(from oldURL: URL, to newURL: URL) {
        let oldPath = oldURL.standardizedFileURL.path
        let newPath = newURL.standardizedFileURL.path
        func retarget(_ session: SifraCore.Session?, at url: URL?) {
            guard let session, url?.standardizedFileURL.path == oldPath else { return }
            _ = SifraCore.retarget(session, to: newPath)
        }
        retarget(session, at: vaultURL)
        for context in vaultContexts.values {
            retarget(context.session, at: context.vaultURL)
        }
    }

    var usesExternalFile: Bool { Self.isExternalFile(vaultURL) }

    private static func isExternalFile(_ url: URL) -> Bool {
        let parent = url.deletingLastPathComponent().resolvingSymlinksInPath().path
        let documents = documentsURL.resolvingSymlinksInPath().path
        let temporary = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().path
        return parent != documents && parent != temporary && !AutoFillVault.contains(url)
    }

    private nonisolated static func accessVaultFile<T>(
        _ url: URL, coordinated: Bool, writing: Bool = false, _ action: (URL) throws -> T
    ) throws -> T {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        guard coordinated else { return try action(url) }

        let coordinator = NSFileCoordinator()
        var coordinationError: NSError?
        var result: Result<T, Error>?
        let accessor: (URL) -> Void = { coordinatedURL in
            result = Result {
                guard coordinatedURL.resolvingSymlinksInPath() == url.resolvingSymlinksInPath() else {
                    throw SifraError("The vault moved. Open it again from Files.")
                }
                return try action(coordinatedURL)
            }
        }
        if writing {
            coordinator.coordinate(writingItemAt: url, options: .forReplacing,
                                   error: &coordinationError, byAccessor: accessor)
        } else {
            coordinator.coordinate(readingItemAt: url, options: [],
                                   error: &coordinationError, byAccessor: accessor)
        }
        if let result { return try result.get() }
        if let coordinationError { throw coordinationError }
        throw SifraError("Files could not provide access to this vault.")
    }

    // MARK: - Locking

    private static func validatedVaultName(_ value: String) throws -> String {
        let name = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name != ".", name != "..",
              name.rangeOfCharacter(from: CharacterSet(charactersIn: "/\\").union(.controlCharacters)) == nil else {
            throw SifraError("Enter a vault name without folders.")
        }
        return name
    }

    private static func vaultFileStem(_ value: String) throws -> String {
        var name = try validatedVaultName(value)
        while name.lowercased().hasSuffix(".vault") {
            name.removeLast(6)
            name = try validatedVaultName(name)
        }
        return name
    }

    private static func sameFile(_ first: URL, _ second: URL) -> Bool {
        func identifier(_ url: URL) -> Any? {
            try? url.resourceValues(forKeys: [.fileResourceIdentifierKey]).fileResourceIdentifier
        }
        guard let firstID = identifier(first), let secondID = identifier(second) else { return false }
        return (firstID as AnyObject).isEqual(secondID)
    }

    private func newVaultURL(name: String) throws -> URL {
        let name = try Self.vaultFileStem(name)
        return try availableVaultURL(filename: "\(name).vault")
    }

    private func availableVaultURL(filename: String) throws -> URL {
        let directory = (AutoFillVault.isEnabled ? AutoFillVault.directory : nil) ?? Self.documentsURL
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let url = directory.appendingPathComponent(filename)
        guard !FileManager.default.fileExists(atPath: url.path),
              !recentVaults.contains(where: { $0.name.caseInsensitiveCompare(filename) == .orderedSame }) else {
            throw SifraError("A vault with this name already exists.")
        }
        return url
    }

    var usesKeychainOnly: Bool { (try? SifraCore.localArchive().deviceID) != nil }
    var canChooseKeychain: Bool { (try? SifraCore.localArchive().exists) == false }
    var canDefineMasterPasswordOnCreate: Bool { canChooseKeychain || usesKeychainOnly }

    func resetLocalProtectionForRestore(at url: URL, words: String) throws {
        guard isLocked, owner == nil, !cloudBusy, recentVaults.isEmpty else {
            throw SifraError("Unlink the remaining vaults in Settings before resetting local protection.")
        }
        try Self.accessVaultFile(url, coordinated: Self.isExternalFile(url)) { location in
            guard SifraCore.checkRecovery(try Data(contentsOf: location), words: words) else {
                throw SifraError("The Recovery Words do not open this vault.")
            }
        }
        try resetLocalProtection(onlyInvalid: true)
    }

    func resetLocalProtectionIfEmpty() {
        guard owner == nil, previewScreen == nil, !cloudBusy, !creatingOrRestoringProtection,
              recentVaults.isEmpty, pendingBackupCloud.isEmpty else { return }
        do {
            guard try SifraCore.localArchive().exists else { return }
            let inventory = scanDetachedVaultFiles()
            guard inventory.complete, inventory.files.isEmpty else { return }
            try resetLocalProtection(onlyInvalid: false)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func resetLocalProtection(onlyInvalid: Bool) throws {
        guard try SifraCore.setAsideArchive(onlyInvalid: onlyInvalid) else { return }
        try? disableBiometricUnlock()
        let defaults = UserDefaults.standard
        defaults.removeObject(forKey: Self.keychainBiometricsPreference)
        defaults.set(false, forKey: Self.passwordBiometricsPreference)
        defaults.set(false, forKey: Self.biometricNeedsRefresh)
        biometricUnlockEnabled = false
        lock()
        errorMessage = nil
    }

    private func keychainKey(current: Data? = nil, biometrics: Bool? = nil) async throws -> Data {
        let state = try SifraCore.localArchive()
        if let id = state.deviceID, current == nil {
            let allowBiometrics = UserDefaults.standard.object(forKey: Self.keychainBiometricsPreference) as? Bool ?? true
            return try await Task.detached {
                try BiometricVaultAccess.readAndShareDeviceKey(id: id, biometrics: allowBiometrics)
            }.value
        }
        guard !state.exists || current != nil else {
            throw SifraError("Unlock Sifra before changing protection.")
        }
        let id = UUID().uuidString.lowercased().replacingOccurrences(of: "-", with: "")
        let allowBiometrics = biometrics ?? true
        try BiometricVaultAccess.createDeviceKey(id: id, biometrics: allowBiometrics)
        do {
            let key = try await Task.detached { try BiometricVaultAccess.readDeviceKey(id: id) }.value
            try Task.checkCancellation()
            if let current, isLocked || archiveKey != current { throw SifraError("Unlock Sifra before changing protection.") }
            _ = try SifraCore.rewrapArchive(id: id, key: key, current: current)
            if let previous = state.deviceID { BiometricVaultAccess.deleteDeviceKey(id: previous) }
            UserDefaults.standard.set(allowBiometrics, forKey: Self.keychainBiometricsPreference)
            return key
        } catch {
            BiometricVaultAccess.deleteDeviceKey(id: id)
            throw error
        }
    }

    func removeMasterPassword() async throws {
        let root = owner ?? self
        guard !root.isLocked, let authority = root.archiveKey, !root.usesKeychainOnly else {
            throw SifraError("Unlock Sifra before changing protection.")
        }
        root.archiveKey = try await root.keychainKey(current: authority, biometrics: root.biometricUnlockEnabled)
        root.refreshBiometricUnlockState()
        root.objectWillChange.send()
        root.toast = "Sifra now uses device authentication."
    }

    func defineMasterPassword(_ password: String) async throws {
        let root = owner ?? self
        guard !root.isLocked, let authority = root.archiveKey,
              let id = try SifraCore.localArchive().deviceID else {
            throw SifraError("Unlock Sifra before changing protection.")
        }
        guard !password.utf8.contains(0) else { throw SifraError("A password cannot contain a zero byte.") }
        let key = try await root.keychainKey()
        try Task.checkCancellation()
        guard !root.isLocked, root.archiveKey == authority, try SifraCore.localArchive().deviceID == id else {
            throw SifraError("Unlock Sifra before changing protection.")
        }
        try root.installMasterPassword(password, replacing: key, itemID: id)
        root.toast = "Local master password defined."
    }

    private func installMasterPassword(_ password: String, replacing key: Data, itemID: String) throws {
        guard !password.utf8.contains(0) else { throw SifraError("A password cannot contain a zero byte.") }
        guard try SifraCore.localArchive().deviceID == itemID else {
            throw SifraError("The device protection changed. Try again.")
        }
        let encoded = try SifraCore.rewrapArchive(current: key, password: password)
        guard let replacement = Data(base64Encoded: encoded), replacement.count == 32 else {
            throw SifraError("Invalid archive key.")
        }
        let retainBiometrics = biometricUnlockEnabled
        archiveKey = replacement
        BiometricVaultAccess.deleteDeviceKey(id: itemID)
        UserDefaults.standard.set(retainBiometrics, forKey: Self.passwordBiometricsPreference)
        refreshBiometricUnlockState()
        refreshBiometricKey()
        objectWillChange.send()
    }

    func create(name: String, password: String, words: String, useKeychain: Bool = false,
                received: ReceivedCredentials? = nil) async -> Bool {
        guard !creatingOrRestoringProtection else { return false }
        creatingOrRestoringProtection = true
        defer { creatingOrRestoringProtection = false }
        do {
            guard isLocked else { throw SifraError("Sifra is already unlocked.") }
            let url = try newVaultURL(name: name)
            let deviceID = try SifraCore.localArchive().deviceID
            if useKeychain || deviceID != nil {
                let key = try await keychainKey()
                try Task.checkCancellation()
                guard isLocked else { throw SifraError("Sifra is already unlocked.") }
                func createWithKey() throws {
                    if let received {
                        try SifraCore.createFromEntries(path: url.path, words: words, entries: received.entries, key: key)
                    } else {
                        try SifraCore.create(path: url.path, deviceKey: key, words: words)
                    }
                }
                if let deviceID, !useKeychain {
                    guard password.count >= 8, !password.utf8.contains(0) else {
                        throw SifraError("Use at least 8 characters for the master password.")
                    }
                    try createWithKey()
                    do {
                        try installMasterPassword(password, replacing: key, itemID: deviceID)
                    } catch {
                        if let identity = SifraCore.vaultIdentity(at: url) {
                            try? SifraCore.forgetRegistration(key, id: identity)
                        }
                        try? FileManager.default.removeItem(at: url)
                        throw error
                    }
                    try finishOpeningVault(at: url, access: nil, key: archiveKey, password: password)
                } else {
                    try createWithKey()
                    try finishOpeningVault(at: url, access: nil, key: key, password: "")
                }
                return true
            }
            if let received {
                guard !password.utf8.contains(0) else { throw SifraError("Enter a valid master password.") }
                try SifraCore.createFromEntries(path: url.path, words: words, entries: received.entries, password: password)
            } else if let error = SifraCore.create(path: url.path, password: password, words: words) {
                throw SifraError(error)
            }
            try finishOpeningVault(at: url, access: nil, key: nil, password: password)
            return true
        } catch BiometricError.cancelled {
            errorMessage = nil
            return false
        } catch {
            errorMessage = error.localizedDescription
            return false
        }
    }

    struct EntryImportResult {
        let report: [String]
        let websiteOrigins: Set<String>
    }

    func registerVault(name: String, existingURL: URL?, importURL: URL? = nil, received: ReceivedCredentials? = nil,
                       password: String, words: String = "",
                       onOpened: ((SifraCore.Session) -> Void)? = nil) throws -> EntryImportResult? {
        guard let archiveKey, !isLocked else { throw SifraError("Unlock Sifra before linking another vault.") }
        guard !password.utf8.contains(0) else { throw SifraError("Enter a valid vault password.") }
        let url = try existingURL ?? newVaultURL(name: name)
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let creating = existingURL == nil
        var importReport: [String]?
        if let received, creating {
            try SifraCore.createFromEntries(path: url.path, words: words, entries: received.entries, key: archiveKey)
            importReport = received.report
        } else if creating {
            let sourceScoped = importURL?.startAccessingSecurityScopedResource() ?? false
            defer { if sourceScoped { importURL?.stopAccessingSecurityScopedResource() } }
            let report = try SifraCore.createRegistered(path: url.path, using: archiveKey, importPath: importURL?.path, words: words)
            if importURL != nil { importReport = report }
        }
        let imported: EntryImportResult?
        do {
            guard let profile = profile(for: url) else {
                throw SifraError("Could not save access to this vault.")
            }
            guard !recentVaults.contains(where: { $0.vaultIdentity == profile.vaultIdentity && $0.id != profile.id }) else {
                throw SifraError("This vault is already linked on this device.")
            }
            let opened = try openLinkedVault(at: url, identity: profile.vaultIdentity, password: creating ? "" : password, key: archiveKey).0
            if let importReport {
                let entries = try SifraCore.entries(opened).get()
                imported = EntryImportResult(report: importReport, websiteOrigins: Set(entries.compactMap(Self.websiteOrigin)))
            } else {
                imported = nil
            }
            saveProfile(profile, select: false)
            onOpened?(opened)
            hasVault = true
            if session == nil {
                vaultURL = url
                selectedVaultID = profile.id
                cloudLink = CloudSyncService.shared.link(for: url)
                finishUnlock(opened)
            }
        } catch {
            if creating { try? FileManager.default.removeItem(at: url) }
            throw error
        }
        if showsAllVaults { try? showAllVaults() }
        return imported
    }

    func switchVault(_ recent: RecentVault) throws {
        guard recent.id != selectedVaultID else { return }
        guard !cloudBusy, cloudConflict == nil else {
            throw SifraError("Finish the current cloud operation before switching vaults.")
        }
        if vaultContexts[recent.id]?.cloudBusy == true || vaultContexts[recent.id]?.cloudConflict != nil {
            throw SifraError("Finish the current cloud operation for this vault first.")
        }
        let (url, opened) = try openManagedVault(recent)
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        if let current = selectedVaultID {
            otherEntries[current] = entries
        }
        vaultContexts.removeValue(forKey: recent.id)?.invalidateContext()
        backgroundRefreshTask?.cancel()
        vaultURL = url
        selectedVaultID = recent.id
        cloudLink = CloudSyncService.shared.link(for: url)
        finishUnlock(opened)
        scheduleCloudSync()
    }

    private func openLinkedVault(at url: URL, identity: String, password: String = "", key: Data) throws -> (SifraCore.Session, String) {
        try Self.accessVaultFile(url, coordinated: Self.isExternalFile(url)) { location in
            guard SifraCore.vaultIdentity(at: location) == identity else {
                throw SifraError("The file is missing or belongs to a different vault.")
            }
            let opened = try SifraCore.unlock(path: location.path, deviceKey: key, words: password).get()
            guard SifraCore.identity(opened) == identity else { throw SifraError("The vault file changed.") }
            return (opened, "")
        }
    }

    private func openManagedVault(_ recent: RecentVault) throws -> (URL, SifraCore.Session) {
        guard let archiveKey, !isLocked else { throw SifraError("Unlock Sifra first.") }
        let url = try recent.resolve()
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        return (url, try openLinkedVault(at: url, identity: recent.vaultIdentity, key: archiveKey).0)
    }

    private func invalidateContext() {
        session = nil
        entries = []
        cloudConflict = nil
        isLocked = true
    }

    func unlinkedVaults() throws -> [UnlinkedVault] {
        guard !isLocked else { throw SifraError("Unlock Sifra first.") }
        let missing = recentVaults.filter { !vaultFileAvailable($0) }
        let missingIDs = Set(missing.map(\.id))
        let available = Set(recentVaults.filter { !missingIDs.contains($0.id) }.map(\.vaultIdentity))
        let result = Dictionary(missing.filter { !available.contains($0.vaultIdentity) }.map {
            ($0.vaultIdentity, UnlinkedVault(id: $0.vaultIdentity, name: $0.displayName, otherDevices: 0))
        }, uniquingKeysWith: { first, _ in first })
        return result.values.sorted { ($0.name, $0.id) < ($1.name, $1.id) }
    }

    func vaultFileAvailable(_ profile: RecentVault) -> Bool {
        guard let file = try? profile.resolve() else { return false }
        let scoped = file.startAccessingSecurityScopedResource()
        defer { if scoped { file.stopAccessingSecurityScopedResource() } }
        return SifraCore.vaultIdentity(at: file) == profile.vaultIdentity
    }

    var hasLockedVaultSettings: Bool { isLocked }

    private var detachedProfiles: [RecentVault] {
        get {
            guard let data = UserDefaults.standard.data(forKey: "detachedVaults") else { return [] }
            return (try? JSONDecoder().decode([RecentVault].self, from: data)) ?? []
        }
        set {
            if let data = try? JSONEncoder().encode(newValue) {
                UserDefaults.standard.set(data, forKey: "detachedVaults")
            }
        }
    }

    func detachedVaultFiles() -> [URL] {
        scanDetachedVaultFiles().files
    }

    private func scanDetachedVaultFiles() -> (files: [URL], complete: Bool) {
        var complete = true
        let linked = Set(recentVaults.filter { vaultFileAvailable($0) }
            .compactMap { try? $0.resolve().standardizedFileURL })
        let directories = [Self.documentsURL, AutoFillVault.directory].compactMap { $0 }
        func recordScanError(_ error: Error) {
            let code = (error as? CocoaError)?.code
            if code != .fileNoSuchFile && code != .fileReadNoSuchFile { complete = false }
        }
        let scanned = directories.flatMap { directory -> [URL] in
            do {
                return try FileManager.default.contentsOfDirectory(
                    at: directory, includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
                    options: [.skipsHiddenFiles]
                )
            } catch {
                recordScanError(error)
                return []
            }
        }
        let remembered = detachedProfiles.compactMap { profile -> URL? in
            do { return try profile.resolve() }
            catch {
                recordScanError(error)
                return nil
            }
        }
        let candidates = Dictionary((remembered + scanned).map { ($0.standardizedFileURL, $0) },
                                    uniquingKeysWith: { first, _ in first })
        let files = candidates.values.filter { url in
            guard url.pathExtension.lowercased() == "vault", !linked.contains(url.standardizedFileURL) else { return false }
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            do {
                let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
                return values.isRegularFile == true && values.isSymbolicLink != true
            } catch {
                recordScanError(error)
                return false
            }
        }.sorted { $0.lastPathComponent.localizedStandardCompare($1.lastPathComponent) == .orderedAscending }
        return (files, complete)
    }

    func deleteDetachedVaultFile(_ url: URL) throws -> Bool {
        guard isLocked, detachedVaultFiles().contains(url) else { throw SifraError("The selected file is unavailable.") }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let identity = SifraCore.vaultIdentity(at: url)
        try FileManager.default.removeItem(at: url)
        if let identity, !recentVaults.contains(where: { $0.vaultIdentity == identity }) {
            SifraCore.clearTrash(vaultID: identity)
        }
        detachedProfiles.removeAll { (try? $0.resolve().standardizedFileURL) == url.standardizedFileURL }
        resetLocalProtectionIfEmpty()
        return true
    }

    func removeVaultWhileLocked(_ id: UUID, deleteFile: Bool) async throws -> Bool {
        guard isLocked, owner == nil, !cloudBusy else {
            throw SifraError("The selected vault is unavailable.")
        }
        let profile = recentVaults.first(where: { $0.id == id })
        guard let profile else { throw SifraError("The selected vault is unavailable.") }
        try checkLockedVaultRemoval(profile, deleteFile: deleteFile)
        guard BiometricVaultAccess.canConfirmDeletion else {
            throw SifraError("System authentication is unavailable.")
        }
        let reason = deleteFile ? "Permanently delete this vault" : "Unlink this vault from the device"
        guard try await BiometricVaultAccess.confirmVaultManagement(reason: reason) else { return false }
        let current = recentVaults.first(where: { $0.id == id })
        guard isLocked, !cloudBusy, current?.vaultIdentity == profile.vaultIdentity else {
            throw SifraError("The selected vault changed. Reopen Settings.")
        }
        guard let current else { throw SifraError("The selected vault changed.") }
        try checkLockedVaultRemoval(current, deleteFile: deleteFile)
        let resolved = try? current.resolve()
        if deleteFile {
            guard let resolved else { throw SifraError("The vault file is unavailable.") }
            let scoped = resolved.startAccessingSecurityScopedResource()
            defer { if scoped { resolved.stopAccessingSecurityScopedResource() } }
            guard SifraCore.vaultIdentity(at: resolved) == current.vaultIdentity else {
                throw SifraError("The selected file changed or is unavailable.")
            }
            try FileManager.default.removeItem(at: resolved)
            SifraCore.clearTrash(vaultID: current.vaultIdentity)
        }
        if let url = resolved ?? current.lastKnownPath.map({ URL(fileURLWithPath: $0) }) {
            let reused = recentVaults.contains {
                $0.id != id && (try? $0.resolve().standardizedFileURL) == url.standardizedFileURL
            }
            if !reused { clearVaultServices(at: url) }
        }
        if !deleteFile, !detachedProfiles.contains(where: { $0.id == current.id }) {
            detachedProfiles.append(current)
        }
        removeVaultProfile(current)
        resetLocalProtectionIfEmpty()
        return true
    }

    private func checkLockedVaultRemoval(_ profile: RecentVault, deleteFile: Bool) throws {
        guard deleteFile else { return }
        guard vaultFileAvailable(profile) else {
            throw SifraError("The vault file is unavailable. You can unlink it from this device.")
        }
    }

    func deleteSettingsVault(profile: RecentVault?, unlinked: UnlinkedVault?, password: String) async throws -> Bool {
        guard !isLocked, let key = archiveKey else { throw SifraError("Unlock Sifra first.") }
        if usesKeychainOnly {
            do { _ = try await keychainKey() }
            catch BiometricError.cancelled { return false }
        } else {
            guard !password.utf8.contains(0), try SifraCore.deviceUnlockKey(password: password) == key else {
                throw SifraError("The local master password is incorrect.")
            }
        }
        guard !isLocked, archiveKey == key, !cloudBusy, vaultContexts.values.allSatisfy({ !$0.cloudBusy }) else {
            throw SifraError("Unlock the vault and wait for cloud sync to finish.")
        }
        if let unlinked {
            guard try unlinkedVaults().contains(where: { $0.id == unlinked.id }) else {
                throw SifraError("This vault is linked again. Select it before deleting.")
            }
            try SifraCore.forgetRegistration(key, id: unlinked.id)
            SifraCore.clearTrash(vaultID: unlinked.id)
            for item in recentVaults.filter({ $0.vaultIdentity == unlinked.id }) { removeVaultProfile(item) }
            resetLocalProtectionIfEmpty()
            return true
        }
        guard let profile, recentVaults.contains(where: { $0.id == profile.id && $0.vaultIdentity == profile.vaultIdentity }) else {
            throw SifraError("The selected vault changed.")
        }
        let url = try profile.resolve()
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        guard SifraCore.vaultIdentity(at: url) == profile.vaultIdentity else {
            throw SifraError("The selected file changed. Reopen Settings before deleting.")
        }
        try FileManager.default.removeItem(at: url)
        SifraCore.clearTrash(vaultID: profile.vaultIdentity)
        clearVaultServices(at: url)
        removeVaultProfile(profile)
        try? SifraCore.forgetRegistration(key, id: profile.vaultIdentity)
        resetLocalProtectionIfEmpty()
        return true
    }

    private func clearVaultServices(at url: URL) {
        CloudSyncService.shared.disconnect(for: url)
        CloudSyncService.shared.removeBaseline(for: url)
        try? BiometricVaultAccess.remove(for: url)
    }

    private func removeVaultProfile(_ profile: RecentVault) {
        vaultContexts.removeValue(forKey: profile.id)?.invalidateContext()
        autoFillSessions.removeAll()
        otherEntries.removeValue(forKey: profile.id)
        recentVaults.removeAll { $0.id == profile.id }
        hasVault = !recentVaults.isEmpty
        if selectedVaultID == profile.id {
            selectedVaultID = nil
            session = nil
            entries = []
            vaultURL = Self.defaultURL()
            cloudLink = IOSCloudLink()
            if !isLocked {
                for candidate in sortedVaults {
                    if (try? switchVault(candidate)) != nil { break }
                }
            }
        }
        if settingsVaultID == profile.id { settingsVaultID = nil }
        if UserDefaults.standard.string(forKey: vaultSelectionKey) == profile.id.uuidString {
            UserDefaults.standard.removeObject(forKey: vaultSelectionKey)
        }
        autoFillChoices.removeValue(forKey: profile.id.uuidString)
        for context in vaultContexts.values { context.recentVaults = recentVaults }
        if let encoded = try? JSONEncoder().encode(recentVaults) {
            UserDefaults.standard.set(encoded, forKey: recentVaultsKey)
        }
        configureAutoFill()
        publishAutoFillIndex()
    }

    @discardableResult
    func unlock(password: String) -> Bool {
        do {
            guard !password.utf8.contains(0) else { throw SifraError("Enter a valid local master password.") }
            try unlockArchive(SifraCore.deviceUnlockKey(password: password))
            if UserDefaults.standard.bool(forKey: Self.biometricNeedsRefresh)
                || (AutoFillVault.isEnabled && !BiometricVaultAccess.hasSharedDeviceUnlock) {
                refreshBiometricKey()
            }
            return true
        } catch { errorMessage = error.localizedDescription; return false }
    }

    private func unlockArchive(_ key: Data) throws {
        guard SifraCore.verifyDeviceKey(key) else { throw SifraError("The device key could not unlock Sifra.") }
        archiveKey = key
        isLocked = false
        errorMessage = nil
        let saved = UserDefaults.standard.string(forKey: vaultSelectionKey)
        let preferred = saved.flatMap(UUID.init(uuidString:))
        let profiles = sortedVaults.sorted { ($0.id == preferred ? 0 : 1) < ($1.id == preferred ? 0 : 1) }
        for profile in profiles {
            if (try? switchVault(profile)) != nil { break }
        }
        if saved == "all" { try? showAllVaults() }
        if selectedVaultID == nil && !recentVaults.isEmpty { toast = "No linked vault could be opened. Check Vaults in Settings." }
        noteActivity()
        scheduleAutoLock()
        if sceneActive { scheduleBackgroundRefresh() }
    }

    func startPairing(at candidate: URL? = nil) throws -> SifraCore.Pairing {
        let url = candidate ?? vaultURL
        return try Self.accessVaultFile(url, coordinated: Self.isExternalFile(url)) { location in
            try SifraCore.Pairing(path: location.path)
        }
    }

    func finishPairing(_ pairing: SifraCore.Pairing, reply: String, password: String, useKeychain: Bool = false,
                       at candidate: URL? = nil) async throws {
        guard let candidate, !isLocked, let archiveKey else { throw SifraError("Unlock Sifra first.") }
        _ = try Self.accessVaultFile(candidate, coordinated: Self.isExternalFile(candidate)) { location in
            try pairing.accept(path: location.path, reply: reply, deviceKey: archiveKey)
        }
        _ = try registerVault(name: "", existingURL: candidate, password: "")
    }

    func unlockWithKeychain() async -> Bool {
        guard isLocked else { return false }
        do {
            let key = try await keychainKey()
            guard isLocked else { return false }
            try unlockArchive(key)
            return true
        } catch BiometricError.cancelled {
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
        return false
    }

    func pairingReply(_ request: String) throws -> String {
        guard !isLocked, let session else { throw SifraError("Unlock Sifra first.") }
        let scoped = vaultURL.startAccessingSecurityScopedResource()
        defer { if scoped { vaultURL.stopAccessingSecurityScopedResource() } }
        return try SifraCore.makePairingReply(session, request: request)
    }

    private func finishUnlock(_ opened: SifraCore.Session) {
        session = opened
        refresh(from: opened)
        isLocked = false
        rememberVault(at: vaultURL)
        publishAutoFill()
        noteActivity()
        scheduleAutoLock()
        if sceneActive {
            refreshPasswordAudit()
            scheduleBackgroundRefresh()
        }
        errorMessage = nil
    }

    private static let biometricScope = BiometricVaultAccess.deviceUnlockScope
    private static let keychainBiometricsPreference = "keychainBiometrics"
    private static let passwordBiometricsPreference = "passwordBiometrics"
    private static let biometricNeedsRefresh = "biometricKeyNeedsRefresh"

    var biometricUnlockName: String? { BiometricVaultAccess.biometryName }

    private func refreshBiometricUnlockState() {
        let defaults = UserDefaults.standard
        if let deviceID = (try? SifraCore.localArchive())?.deviceID {
            biometricUnlockEnabled = defaults.object(forKey: Self.keychainBiometricsPreference) as? Bool ?? true
            BiometricVaultAccess.automaticDeviceUnlockID = biometricUnlockEnabled ? deviceID : nil
        } else {
            BiometricVaultAccess.automaticDeviceUnlockID = nil
            biometricUnlockEnabled = defaults.object(forKey: Self.passwordBiometricsPreference) as? Bool
                ?? BiometricVaultAccess.hasCredential(for: Self.biometricScope)
        }
    }

    private func refreshBiometricKey() {
        guard biometricUnlockEnabled, !usesKeychainOnly, let archiveKey else { return }
        do {
            try BiometricVaultAccess.store(key: archiveKey, for: Self.biometricScope)
            UserDefaults.standard.set(false, forKey: Self.biometricNeedsRefresh)
        } catch {
            UserDefaults.standard.set(true, forKey: Self.biometricNeedsRefresh)
            toast = "Biometric unlock needs to refresh its key. Unlock with the master password to retry."
        }
    }

    func setKeychainBiometrics(_ enabled: Bool) async throws {
        guard !isLocked, usesKeychainOnly, let archiveKey else {
            throw SifraError("Unlock Sifra before changing protection.")
        }
        self.archiveKey = try await keychainKey(current: archiveKey, biometrics: enabled)
        refreshBiometricUnlockState()
    }

    func enableBiometricUnlock(password: String) throws {
        guard !isLocked, let archiveKey, !password.utf8.contains(0),
              try SifraCore.deviceUnlockKey(password: password) == archiveKey else {
            throw SifraError("The local master password is incorrect.")
        }
        defer { refreshBiometricUnlockState() }
        try BiometricVaultAccess.store(key: archiveKey, for: Self.biometricScope)
        UserDefaults.standard.set(true, forKey: Self.passwordBiometricsPreference)
        UserDefaults.standard.set(false, forKey: Self.biometricNeedsRefresh)
    }

    func disableBiometricUnlock() throws {
        try BiometricVaultAccess.remove(for: Self.biometricScope)
        UserDefaults.standard.set(false, forKey: Self.passwordBiometricsPreference)
        UserDefaults.standard.set(false, forKey: Self.biometricNeedsRefresh)
        biometricUnlockEnabled = false
    }

    func unlockWithBiometrics() async -> Bool {
        guard isLocked else { return false }
        do {
            guard let key = try await BiometricVaultAccess.key(for: Self.biometricScope), isLocked else { return false }
            try unlockArchive(key)
            if AutoFillVault.isEnabled && !BiometricVaultAccess.hasSharedDeviceUnlock {
                refreshBiometricKey()
            }
            return true
        } catch BiometricError.cancelled {
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
        return false
    }

    func changeMasterPassword(current: String, replacement: String) throws {
        let root = owner ?? self
        guard !root.isLocked, root.archiveKey != nil else {
            throw SifraError("Unlock Sifra first.")
        }
        guard !current.utf8.contains(0), !replacement.utf8.contains(0) else {
            throw SifraError("A password cannot contain a zero byte.")
        }
        let retainBiometrics = root.biometricUnlockEnabled
        root.archiveKey = try SifraCore.changePassword(current: current, replacement: replacement)
        UserDefaults.standard.set(retainBiometrics, forKey: Self.passwordBiometricsPreference)
        root.toast = "Local master password changed."
        root.refreshBiometricKey()
        root.objectWillChange.send()
    }

    func lock() {
        if owner == nil, let archiveKey { SifraCore.pausePasswordAudit(key: archiveKey) }
        auditReport = .init()
        auditError = false
        for context in vaultContexts.values { context.invalidateContext() }
        vaultContexts.removeAll()
        otherEntries.removeAll()
        autoFillSessions.removeAll()
        showsAllVaults = false
        settingsVaultID = nil
        autoLockTask?.cancel()
        autoLockTask = nil
        backgroundRefreshTask?.cancel()
        backgroundRefreshTask = nil
        session = nil
        if let count = archiveKey?.count { archiveKey?.resetBytes(in: 0..<count) }
        archiveKey = nil
        entries = []
        cloudConflict = nil
        restoredIconOrigins = []
        cloudSyncPending = false
        selectedVaultID = nil
        vaultURL = Self.defaultURL()
        cloudLink = IOSCloudLink()
        isLocked = true
    }

    // MARK: - Cloud sync

    func connectCloud(_ draft: IOSCloudLink, catalog: IOSCloudCatalog) async throws {
        guard !cloudBusy, !isLocked, let activeSession = session else {
            throw SifraError("Unlock the vault and wait for cloud sync.")
        }
        guard cloudLink.provider == .local else {
            throw SifraError("Disconnect the current cloud storage before connecting again.")
        }
        guard vaultProtection?.recovery == true else {
            throw SifraError("This vault needs Recovery Words before it can sync.")
        }
        cloudBusy = true
        defer { finishCloudOperation() }
        let activeURL = vaultURL
        let service = CloudSyncService.shared
        var requested = draft
        requested.credentialID = catalog.link.credentialID
        if requested.provider == .icloud {
            requested.accountID = catalog.link.accountID
            requested.vaultIdentity = SifraCore.identity(activeSession)
        }
        let (linked, remote) = try await service.connect(requested, to: activeURL, requireSameVault: true, saveLink: false)
        try Task.checkCancellation()
        guard session === activeSession, vaultURL == activeURL else { throw SifraError("Unlock the vault and try again.") }

        let scoped = activeURL.startAccessingSecurityScopedResource()
        defer { if scoped { activeURL.stopAccessingSecurityScopedResource() } }
        let local = try Data(contentsOf: activeURL)
        if let remote {
            let keyChanged = try SifraCore.remoteKeyChanged(activeSession, bytes: remote.bytes)
            cloudLink = linked
            service.save(linked, for: activeURL)
            if !keyChanged && local == remote.bytes {
                recordCloudRevision(remote)
                toast = "Vault already in sync"
            } else {
                service.removeBaseline(for: activeURL)
                cloudConflict = remote
            }
        } else {
            let synced = try await service.sync(linked, vaultURL: activeURL, initialBytes: local)
            guard session === activeSession, vaultURL == activeURL else { throw SifraError("Unlock the vault and try again.") }
            cloudLink = synced.link
            service.save(synced.link, for: activeURL)
            try? service.saveBaseline(synced.bytes, for: activeURL)
            toast = "Cloud sync connected"
        }
    }

    var canRestoreBackup: Bool {
        recentVaults.isEmpty && detachedVaultFiles().isEmpty && pendingBackupCloud.isEmpty
    }

    static let backupRestoreBlocked = "You can restore a backup only when this device has no vaults in Sifra."

    func createBackup(password: String, progress: (String) -> Void) async throws -> Data {
        guard let authority = archiveKey, !isLocked else { throw SifraError("Unlock Sifra first.") }
        let profiles = recentVaults
        var local: [SifraCore.BackupSource] = []
        var cloud = pendingBackupCloud
        var total = 0

        func readLocalVault(_ url: URL) throws -> Data {
            let bytes = try Self.accessVaultFile(url, coordinated: Self.isExternalFile(url)) { location in
                let file = try FileHandle(forReadingFrom: location)
                defer { try? file.close() }
                return try file.read(upToCount: SifraCore.backupLimit - total + 1) ?? Data()
            }
            total += bytes.count
            guard total <= SifraCore.backupLimit else { throw SifraError("The backup exceeds 64 MiB.") }
            return bytes
        }

        for profile in profiles {
            try Task.checkCancellation()
            guard !isLocked, archiveKey == authority else { throw SifraError("Sifra locked during the backup.") }
            do {
                let url = try profile.resolve()
                let link = CloudSyncService.shared.link(for: url)
                let info = SifraBackupVault(id: profile.vaultIdentity, name: profile.displayName,
                                           filename: url.lastPathComponent)
                if link.provider == .local {
                    local.append(.init(vault: info, bytes: try readLocalVault(url)))
                } else {
                    progress("Syncing \(profile.displayName)")
                    let context = try self.context(for: profile.id)
                    while context.cloudBusy {
                        try await Task.sleep(for: .milliseconds(150))
                        guard !isLocked, archiveKey == authority else { throw SifraError("Sifra locked during the backup.") }
                    }
                    if let conflict = context.cloudConflict { throw IOSCloudError.remoteConflict(conflict) }
                    try await context.syncCloudNow(announceSuccess: false)
                    if let conflict = context.cloudConflict { throw IOSCloudError.remoteConflict(conflict) }
                    guard !isLocked, archiveKey == authority, !context.isLocked, context.session != nil,
                          context.cloudLink.provider == link.provider, !context.cloudLink.revision.isEmpty else {
                        throw SifraError("The vault changed during sync.")
                    }
                    cloud.append(SifraBackupCloud(vault: info, location: .init(context.cloudLink)))
                }
            } catch {
                throw SifraError("\(profile.displayName): \(error.localizedDescription)")
            }
        }
        for url in detachedVaultFiles() {
            let name = url.lastPathComponent
            do {
                let bytes = try readLocalVault(url)
                guard let identity = SifraCore.vaultIdentity(bytes) else { throw SifraError("Invalid vault file.") }
                let info = SifraBackupVault(id: identity, name: url.deletingPathExtension().lastPathComponent, filename: name)
                local.append(.init(vault: info, bytes: bytes))
            } catch {
                throw SifraError("\(name): \(error.localizedDescription)")
            }
        }
        progress("Encrypting backup")
        let localFiles = local
        let cloudLocations = cloud
        let data = try await Task.detached {
            try SifraCore.createBackup(local: localFiles, cloud: cloudLocations, archiveKey: authority, password: password)
        }.value
        try Task.checkCancellation()
        guard !isLocked, archiveKey == authority else { throw SifraError("Sifra locked during the backup.") }
        return data
    }

    func restoreBackup(from url: URL, password: String) async throws {
        guard !creatingOrRestoringProtection, canRestoreBackup else { throw SifraError(Self.backupRestoreBlocked) }
        creatingOrRestoringProtection = true
        defer { creatingOrRestoringProtection = false }
        let directory = (AutoFillVault.isEnabled ? AutoFillVault.directory : nil) ?? Self.documentsURL
        let restored = try await Task.detached {
            try Self.accessVaultFile(url, coordinated: true) { location in
                let file = try FileHandle(forReadingFrom: location)
                defer { try? file.close() }
                let data = try file.read(upToCount: SifraCore.backupLimit + 1) ?? Data()
                return try SifraCore.restoreBackup(data, password: password, directory: directory)
            }
        }.value
        pendingBackupCloud = restored.cloud
        for entry in restored.local {
            let path = directory.appendingPathComponent(entry.filename)
            let local = directory == Self.documentsURL
            let profile = RecentVault(id: UUID(), vaultIdentity: entry.id, name: entry.filename, customName: entry.name,
                                      lastKnownPath: path.path, localFilename: local ? entry.filename : nil,
                                      bookmark: nil, sharedFilename: local ? nil : entry.filename)
            saveProfile(profile, select: false)
        }
        hasVault = !recentVaults.isEmpty
        if hasVault {
            try? disableBiometricUnlock()
            UserDefaults.standard.set(false, forKey: Self.passwordBiometricsPreference)
            UserDefaults.standard.set(false, forKey: Self.biometricNeedsRefresh)
            do { try unlockArchive(SifraCore.deviceUnlockKey(password: password)) }
            catch { errorMessage = error.localizedDescription }
        }
        refreshBiometricUnlockState()
    }

    func syncBrowsedVaults() async {
        let selected = selectedVaultID
        let allVaults = showsAllVaults
        let otherVaults = allVaults ? sortedVaults.compactMap { vaultContexts[$0.id] } : []
        var failures: [String] = []
        for vault in [self] + otherVaults where !vault.isLocked {
            guard !Task.isCancelled, !isLocked, selectedVaultID == selected, showsAllVaults == allVaults else { return }
            if vault.cloudLink.provider == .local {
                await vault.refreshAutoFillVault()
                continue
            }
            do {
                if vault.cloudConflict == nil {
                    try await vault.syncCloudNow(announceSuccess: false)
                }
                if let conflict = vault.cloudConflict { throw IOSCloudError.remoteConflict(conflict) }
            } catch {
                if !vault.cloudKeyChanged {
                    failures.append("\(vault.vaultDisplayName()): \(error.localizedDescription)")
                }
            }
        }
        if !isLocked && !Task.isCancelled && !failures.isEmpty { toast = failures.joined(separator: "\n") }
    }

    var vaultProtection: SifraCore.VaultProtection? {
        session.flatMap(SifraCore.protection)
    }

    func changeVaultProtection(words: String?, reuse: Bool) async throws {
        guard let session, let archiveKey = (owner ?? self).archiveKey, !cloudBusy, cloudConflict == nil,
              cloudLink.iCloudReadOnly != true else {
            throw SifraError("Unlock the vault and finish syncing before changing its protection.")
        }
        let url = vaultURL
        let connected = cloudLink.provider != .local
        if connected { try await syncCloudNow(announceSuccess: false) }
        guard self.session === session, vaultURL == url, !cloudBusy,
              cloudConflict == nil, cloudLink.iCloudReadOnly != true else {
            throw SifraError("The vault changed. Try again.")
        }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        try SifraCore.changeProtection(session, words: words, reuse: reuse, key: archiveKey)
        entries = try SifraCore.entries(session).get()
        publishAutoFill()
        if connected { scheduleCloudSync() }
        toast = "Vault key rotated"
    }

    func syncCloudNow(resolveConflicts: Bool = true, announceSuccess: Bool = true) async throws {
        guard !cloudBusy else { return }
        cloudBusy = true
        defer { finishCloudOperation() }
        do {
            try await syncCurrentVault(announceSuccess: announceSuccess)
        } catch IOSCloudError.remoteConflict(let remote) where resolveConflicts {
            if let error = await resolveCloudConflict(remote) { throw error }
        }
    }

    private func syncCurrentVault(announceSuccess: Bool) async throws {
        guard cloudLink.provider != .local, let activeSession = session else { return }
        let activeURL = vaultURL
        do {
            let synced = try await CloudSyncService.shared.sync(cloudLink, vaultURL: activeURL)
            guard session === activeSession, vaultURL == activeURL else { return }
            let accessChanged = cloudLink.iCloudReadOnly != synced.link.iCloudReadOnly
            cloudLink = synced.link
            if accessChanged { (owner ?? self).configureAutoFill() }
            try CloudSyncService.shared.saveBaseline(synced.bytes, for: activeURL)
            if announceSuccess || !synced.link.conditionalWrites {
                toast = synced.link.conditionalWrites ? "Vault synced" : "Vault uploaded; safe updates are unavailable"
            }
        } catch {
            guard session === activeSession, vaultURL == activeURL else { return }
            let link = CloudSyncService.shared.link(for: activeURL)
            let accessChanged = cloudLink.iCloudReadOnly != link.iCloudReadOnly
            cloudLink = link
            if accessChanged { (owner ?? self).configureAutoFill() }
            throw error
        }
    }

    var cloudKeyChanged: Bool {
        guard let session, let cloudConflict else { return false }
        return (try? SifraCore.remoteKeyChanged(session, bytes: cloudConflict.bytes)) == true
    }

    func hasCloudKeyChange(for id: UUID) -> Bool {
        id == selectedVaultID ? cloudKeyChanged : vaultContexts[id]?.cloudKeyChanged == true
    }

    var pendingCloudKeyChange: VaultStore? {
        ([self] + sortedVaults.compactMap { vaultContexts[$0.id] }).first { vault in
            guard let remote = vault.cloudConflict, reviewedKeyChanges[vault.vaultURL] != remote.revision else {
                return false
            }
            return vault.cloudKeyChanged
        }
    }

    func reviewCloudKeyChange(_ remote: IOSCloudRemote, for vault: VaultStore) {
        reviewedKeyChanges[vault.vaultURL] = remote.revision
    }

    func disconnectCloud() throws {
        guard !cloudBusy else { throw SifraError("Wait for the current cloud operation to finish.") }
        let service = CloudSyncService.shared
        service.disconnect(for: vaultURL)
        service.removeBaseline(for: vaultURL)
        (owner ?? self).reviewedKeyChanges.removeValue(forKey: vaultURL)
        cloudLink = IOSCloudLink()
        cloudConflict = nil
        (owner ?? self).configureAutoFill()
    }

    func deleteICloudVault(_ target: IOSCloudLink) async throws {
        let root = owner ?? self
        guard !root.isLocked, target.canManageICloudSharing, !target.accountID.isEmpty else {
            throw SifraError("Unlock Sifra and select an iCloud vault you own.")
        }
        let contexts = [root] + Array(root.vaultContexts.values)
        guard contexts.allSatisfy({ !$0.cloudBusy }) else {
            throw SifraError("Wait for the current cloud operation to finish.")
        }
        let matches: (VaultStore) -> Bool = { vault in
            vault.cloudLink.provider == .icloud && vault.cloudLink.fileID == target.fileID
                && vault.cloudLink.accountID == target.accountID
        }
        let blocked = contexts.filter { $0 === root || matches($0) }
        blocked.forEach { $0.cloudBusy = true }
        defer { blocked.forEach { $0.finishCloudOperation() } }
        _ = try await SifraICloud.request("delete", link: target)
        CloudSyncService.shared.disconnectDeletedICloudVault(target)
        for vault in ([root] + Array(root.vaultContexts.values)) where matches(vault) {
            root.reviewedKeyChanges.removeValue(forKey: vault.vaultURL)
            vault.cloudLink = IOSCloudLink()
            vault.cloudConflict = nil
        }
        if !root.isLocked { root.configureAutoFill() }
    }

    func recoverCloudKey(_ remote: IOSCloudRemote, words: String = "",
                         pairing: SifraCore.Pairing? = nil, reply: String = "") throws {
        guard let session, let archiveKey = (owner ?? self).archiveKey, !cloudBusy, !isLocked,
              cloudConflict?.revision == remote.revision, cloudConflict?.bytes == remote.bytes else {
            throw SifraError("Open the vault and check for cloud changes again.")
        }
        let scoped = vaultURL.startAccessingSecurityScopedResource()
        defer { if scoped { vaultURL.stopAccessingSecurityScopedResource() } }
        let baseline = CloudSyncService.shared.baseline(for: vaultURL)
        entries = try SifraCore.adoptRotated(session, baseline: baseline, remote: remote.bytes, key: archiveKey,
                                            readOnly: remote.readOnly, words: words, pairing: pairing, reply: reply)
        recordCloudRevision(remote)
        cloudConflict = nil
        prepareWebsiteIcons(for: entries)
        publishAutoFill()
        scheduleCloudSync()
    }

    func keepLocalCloudCopy(insteadOf remote: IOSCloudRemote) async throws {
        guard !cloudBusy, !isLocked else {
            throw IOSCloudError.message("The vault is locked or another cloud operation is running.")
        }
        guard !remote.readOnly else { throw SifraError("This iCloud vault is read-only.") }
        try chooseCloudCopy(remote, useRemote: false)
        try await syncCloudNow(resolveConflicts: false)
    }

    func uploadLocalCopyOverRotatedVault(_ remote: IOSCloudRemote) async throws {
        guard let session, !isLocked, !cloudBusy, cloudKeyChanged,
              cloudConflict?.fileID == remote.fileID, cloudConflict?.revision == remote.revision,
              cloudLink.provider != .local, cloudLink.conditionalWrites,
              !remote.readOnly, !remote.revision.isEmpty else {
            throw SifraError("Reopen the vault and review the current cloud revision before uploading.")
        }
        let url = vaultURL
        let bytes = try dataForEncryptedExport()
        var link = cloudLink
        link.revision = remote.revision
        link.fileID = remote.fileID
        cloudBusy = true
        defer { finishCloudOperation() }
        let service = CloudSyncService.shared
        let synced: (link: IOSCloudLink, bytes: Data)
        do {
            synced = try await service.sync(link, vaultURL: url, initialBytes: bytes)
        } catch IOSCloudError.remoteConflict(let latest) {
            if self.session === session, vaultURL == url { cloudConflict = latest }
            throw SifraError("The cloud copy changed. Close this screen and review the new conflict.")
        }
        guard self.session === session, vaultURL == url else { return }
        cloudLink = synced.link
        service.save(synced.link, for: url)
        cloudConflict = nil
        do { try service.saveBaseline(synced.bytes, for: url) }
        catch { throw SifraError("Uploaded this device’s copy. Could not save the sync baseline: \(error.localizedDescription)") }
        if let latest = try? dataForEncryptedExport(), latest != bytes {
            cloudSyncPending = true
        }
        toast = synced.link.conditionalWrites
            ? "This device’s copy was uploaded."
            : "Vault uploaded; safe updates are unavailable"
    }

    func useRemoteCloudCopy(_ remote: IOSCloudRemote) throws {
        try chooseCloudCopy(remote, useRemote: true)
        scheduleCloudSync()
    }

    private func chooseCloudCopy(_ remote: IOSCloudRemote, useRemote: Bool) throws {
        guard let session, !cloudBusy else { throw SifraError("Unlock the vault and wait for cloud sync.") }
        let scoped = vaultURL.startAccessingSecurityScopedResource()
        defer { if scoped { vaultURL.stopAccessingSecurityScopedResource() } }
        entries = try SifraCore.chooseCloudCopy(session, remote: remote.bytes, useRemote: useRemote)
        recordCloudRevision(remote)
        cloudConflict = nil
        prepareWebsiteIcons(for: entries)
        publishAutoFill()
    }

    private func recordCloudRevision(_ remote: IOSCloudRemote) {
        cloudLink.revision = remote.revision
        cloudLink.fileID = remote.fileID
        if cloudLink.provider == .icloud { cloudLink.iCloudReadOnly = remote.readOnly }
        CloudSyncService.shared.save(cloudLink, for: vaultURL)
        try? CloudSyncService.shared.saveBaseline(remote.bytes, for: vaultURL)
    }




    struct CloudDownload: Identifiable {
        let local: URL
        let filename: String
        let link: IOSCloudLink
        let identity: String
        var id: URL { local }

        @MainActor func discard() {
            try? FileManager.default.removeItem(at: local)
            CloudSyncService.shared.discardCredential(link.credentialID)
        }
    }

    enum VaultAccess {
        case words(String)
        case device(SifraCore.Pairing, reply: String)
    }

    func downloadCloudVault(_ catalog: IOSCloudLink, selectedFile: IOSCloudVaultFile, pending: SifraBackupCloud? = nil) async throws -> CloudDownload {
        guard !cloudBusy else { throw SifraError("Wait for the current cloud operation.") }
        let remoteName = selectedFile.name
        guard (remoteName as NSString).pathExtension.lowercased() == "vault", !remoteName.hasPrefix("."),
              remoteName.rangeOfCharacter(from: CharacterSet(charactersIn: "/\\").union(.controlCharacters)) == nil else {
            throw SifraError("The selected cloud file has an invalid vault filename.")
        }
        let filename = if let pending, (try? availableVaultURL(filename: remoteName)) == nil {
            "\(pending.id).vault"
        } else {
            remoteName
        }
        let destination = try availableVaultURL(filename: filename)
        cloudBusy = true
        defer { finishCloudOperation() }
        let service = CloudSyncService.shared
        let (link, remote) = try await service.connectListedVault(catalog, file: selectedFile, destination: destination)
        do {
            try Task.checkCancellation()
            guard let remote, let identity = SifraCore.vaultIdentity(remote.bytes) else {
                throw SifraError("The selected cloud file is unavailable or invalid.")
            }
            if let pending, pending.id != identity {
                throw SifraError("The cloud file belongs to a different vault.")
            }
            guard !recentVaults.contains(where: { $0.vaultIdentity == identity }) else {
                throw SifraError("This vault is already linked on this device.")
            }
            let temporary = FileManager.default.temporaryDirectory
                .appendingPathComponent(".sifra-downloaded-\(UUID().uuidString).vault")
            try remote.bytes.write(to: temporary, options: [.atomic, .completeFileProtection])
            return CloudDownload(local: temporary, filename: filename, link: link, identity: identity)
        } catch {
            service.discardCredential(link.credentialID)
            throw error
        }
    }

    func restoreCloudVaults(_ downloads: [CloudDownload], asPrimary: Bool,
                            words: String, password: String, useKeychain: Bool) async throws -> Set<String> {
        var names: Set<String> = []
        var identities: Set<String> = []
        for download in downloads {
            try Task.checkCancellation()
            let bytes = try Data(contentsOf: download.local)
            guard SifraCore.vaultIdentity(bytes) == download.identity,
                  SifraCore.checkRecovery(bytes, words: words) else {
                throw SifraError("The Recovery Words do not open \(download.filename).")
            }
            guard names.insert(download.filename.lowercased()).inserted,
                  identities.insert(download.identity).inserted,
                  !recentVaults.contains(where: { $0.vaultIdentity == download.identity }) else {
                throw SifraError("Duplicate or already linked vault: \(download.filename).")
            }
            _ = try availableVaultURL(filename: download.filename)
        }

        var websiteOrigins: Set<String> = []
        for (index, download) in downloads.enumerated() {
            do {
                let origins = try await restoreCloudVault(download, asPrimary: asPrimary && index == 0,
                                                          access: .words(words), password: password, useKeychain: useKeychain)
                websiteOrigins.formUnion(origins)
            } catch BiometricError.cancelled {
                throw BiometricError.cancelled
            } catch {
                let message = "Restored \(index) of \(downloads.count) vaults. \(download.filename): \(error.localizedDescription)"
                if index > 0 { toast = message }
                throw SifraError(message)
            }
        }
        toast = "Restored \(downloads.count) cloud vaults."
        return websiteOrigins
    }

    func restoreCloudVault(_ download: CloudDownload, asPrimary: Bool, access: VaultAccess,
                           password: String = "", useKeychain: Bool = false) async throws -> Set<String> {
        guard !cloudBusy else { throw SifraError("Wait for the current cloud operation.") }
        let previousKey = archiveKey
        if asPrimary {
            guard isLocked else { throw SifraError("Use Open vault in Settings to add another vault.") }
            if !usesKeychainOnly && !useKeychain {
                guard password.count >= 8, !password.utf8.contains(0) else {
                    throw SifraError("Use at least 8 characters for the local master password.")
                }
            }
        } else {
            guard !isLocked, previousKey != nil else { throw SifraError("Unlock Sifra first.") }
        }
        let service = CloudSyncService.shared
        let bytes = try Data(contentsOf: download.local)
        guard SifraCore.vaultIdentity(bytes) == download.identity,
              !recentVaults.contains(where: { $0.vaultIdentity == download.identity }) else {
            throw SifraError("The cloud vault changed or is already linked.")
        }
        if case .words(let words) = access, !SifraCore.checkRecovery(bytes, words: words) {
            throw SifraError("The Recovery Words do not open this vault.")
        }
        cloudBusy = true
        defer { finishCloudOperation() }
        let key = asPrimary && (useKeychain || usesKeychainOnly) ? try await keychainKey() : nil
        try Task.checkCancellation()
        guard asPrimary ? isLocked : (!isLocked && archiveKey == previousKey) else {
            throw SifraError("The Sifra session changed. Try again.")
        }
        let destination = try availableVaultURL(filename: download.filename)
        let previousLink = service.link(for: destination)
        let previousBaseline = service.baseline(for: destination)
        try FileManager.default.moveItem(at: download.local, to: destination)
        do {
            try service.saveBaseline(bytes, for: destination)
            var link = download.link
            link.lastSync = Date()
            service.save(link, for: destination)
            let websiteOrigins: Set<String>
            if let previousKey, !asPrimary {
                var registeredOrigins: Set<String> = []
                let collectOrigins: (SifraCore.Session) -> Void = { opened in
                    let entries = (try? SifraCore.entries(opened).get()) ?? []
                    registeredOrigins = Set(entries.compactMap(Self.websiteOrigin))
                }
                switch access {
                case .words(let words):
                    _ = try registerVault(name: "", existingURL: destination, password: words, onOpened: collectOrigins)
                case .device(let pairing, let reply):
                    _ = try pairing.accept(path: destination.path, reply: reply, deviceKey: previousKey)
                    _ = try registerVault(name: "", existingURL: destination, password: "", onOpened: collectOrigins)
                }
                websiteOrigins = registeredOrigins
            } else {
                try finishOpeningVault(at: destination, access: access, key: key, password: password)
                websiteOrigins = Set(entries.compactMap(Self.websiteOrigin))
            }
            if let saved = pendingBackupCloud.first(where: { $0.id == download.identity }),
               var profile = recentVaults.first(where: { $0.vaultIdentity == download.identity }) {
                profile.customName = saved.vault.name
                saveProfile(profile, select: false)
                pendingBackupCloud.removeAll { $0.id == download.identity }
            }
            toast = "Cloud vault opened."
            service.removeMissingLinks(to: link, keeping: destination)
            if previousLink.credentialID != link.credentialID { service.discardCredential(previousLink.credentialID) }
            return websiteOrigins
        } catch {
            if (try? FileManager.default.moveItem(at: destination, to: download.local)) == nil {
                try? FileManager.default.removeItem(at: destination)
            }
            if let previousBaseline {
                try? service.saveBaseline(previousBaseline, for: destination)
            } else {
                service.removeBaseline(for: destination)
            }
            if previousLink.provider == .local { service.forgetLink(for: destination) }
            else { service.save(previousLink, for: destination) }
            throw error
        }
    }

    func openLocalPrimaryVault(at url: URL, access: VaultAccess?, password: String, useKeychain: Bool) async throws {
        guard isLocked, !cloudBusy else { throw SifraError("Unlock Sifra or wait for the current operation.") }
        guard !password.utf8.contains(0) else { throw SifraError("A password cannot contain a zero byte.") }
        cloudBusy = true
        defer { finishCloudOperation() }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        if case .words(let words) = access {
            try Self.accessVaultFile(url, coordinated: Self.isExternalFile(url)) { location in
                guard SifraCore.checkRecovery(try Data(contentsOf: location), words: words) else {
                    throw SifraError("The Recovery Words do not open this vault.")
                }
            }
        }
        let key = useKeychain || usesKeychainOnly ? try await keychainKey() : nil
        try Task.checkCancellation()
        guard isLocked else { throw SifraError("Sifra is already unlocked.") }
        try finishOpeningVault(at: url, access: access, key: key, password: password)
    }

    private func finishOpeningVault(at url: URL, access: VaultAccess?, key: Data?, password: String) throws {
        let opened = try Self.accessVaultFile(url, coordinated: Self.isExternalFile(url)) { location in
            if case .device(let pairing, let reply) = access {
                if let key { return try pairing.accept(path: location.path, reply: reply, deviceKey: key) }
                else { return try pairing.accept(path: location.path, reply: reply, password: password) }
            } else {
                let words: String
                if case .words(let phrase) = access { words = phrase }
                else { words = "" }
                if let key { return try SifraCore.unlock(path: location.path, deviceKey: key, words: words).get() }
                else { return try SifraCore.unlock(path: location.path, password: password, words: words).get() }
            }
        }
        let localKey = try key ?? SifraCore.deviceUnlockKey(password: password)
        try useVault(at: url)
        archiveKey = localKey
        refreshBiometricUnlockState()
        finishUnlock(opened)
    }

    func dataForJSONBackup() throws -> Data {
        guard !isLocked, let session else { throw SifraError("Unlock the selected vault first.") }
        let scoped = vaultURL.startAccessingSecurityScopedResource()
        defer { if scoped { vaultURL.stopAccessingSecurityScopedResource() } }
        return try SifraCore.exportJSON(session)
    }

    func dataForEncryptedExport() throws -> Data {
        guard !isLocked, let session, let identity = SifraCore.identity(session) else {
            throw SifraError("Unlock the selected vault first.")
        }
        let scoped = vaultURL.startAccessingSecurityScopedResource()
        defer { if scoped { vaultURL.stopAccessingSecurityScopedResource() } }
        let data = try Data(contentsOf: vaultURL)
        guard SifraCore.vaultIdentity(data) == identity else {
            throw SifraError("The selected vault file changed. Reopen the vault before exporting.")
        }
        return data
    }

    private func finishCloudOperation() {
        cloudBusy = false
        if cloudSyncPending {
            cloudSyncPending = false
            scheduleCloudSync()
        }
    }

    private func scheduleCloudSync() {
        guard cloudConflict == nil, cloudLink.provider != .local, let activeSession = session else { return }
        if cloudBusy {
            cloudSyncPending = true
            return
        }
        cloudBusy = true
        let activeURL = vaultURL
        let link = cloudLink
        Task { [weak self] in
            guard let self else { return }
            defer { self.finishCloudOperation() }
            do {
                let synced = try await CloudSyncService.shared.sync(link, vaultURL: activeURL)
                guard self.session === activeSession, self.vaultURL == activeURL else { return }
                let accessChanged = self.cloudLink.iCloudReadOnly != synced.link.iCloudReadOnly
                self.cloudLink = synced.link
                if accessChanged { (self.owner ?? self).configureAutoFill() }
                try CloudSyncService.shared.saveBaseline(synced.bytes, for: activeURL)
                if !self.cloudLink.conditionalWrites {
                    self.toast = "Uploaded once; safe updates are unavailable"
                }
            } catch {
                guard self.session === activeSession, self.vaultURL == activeURL else { return }
                let link = CloudSyncService.shared.link(for: activeURL)
                let accessChanged = self.cloudLink.iCloudReadOnly != link.iCloudReadOnly
                self.cloudLink = link
                if accessChanged { (self.owner ?? self).configureAutoFill() }
                if let cloudError = error as? IOSCloudError,
                   case let .remoteConflict(remote) = cloudError {
                    _ = await self.resolveCloudConflict(remote)
                } else {
                    self.toast = "Saved on this device. Sync failed: \(error.localizedDescription)"
                }
            }
        }
    }

    private func resolveCloudConflict(_ remote: IOSCloudRemote, attempt: Int = 0) async -> Error? {
        let sessionChanged = SifraError("The vault changed during sync.")
        guard let session else { return sessionChanged }
        do {
            if try SifraCore.remoteKeyChanged(session, bytes: remote.bytes) {
                cloudConflict = remote
                return SifraError("The vault key changed. Recover it in Vault security.")
            }
        } catch {
            toast = error.localizedDescription
            return error
        }
        guard let baseline = CloudSyncService.shared.baseline(for: vaultURL) else {
            cloudConflict = remote
            return IOSCloudError.remoteConflict(remote)
        }
        let activeURL = vaultURL
        let scoped = activeURL.startAccessingSecurityScopedResource()
        defer { if scoped { activeURL.stopAccessingSecurityScopedResource() } }
        if remote.readOnly {
            do {
                guard try Data(contentsOf: activeURL) == baseline else {
                    cloudConflict = remote
                    return IOSCloudError.remoteConflict(remote)
                }
                // A download can replace the baseline safely when there are no local edits.
                entries = try SifraCore.chooseCloudCopy(session, remote: remote.bytes, useRemote: true)
                recordCloudRevision(remote)
                cloudConflict = nil
                prepareWebsiteIcons(for: entries)
                publishAutoFill()
                return nil
            } catch { return error }
        }
        switch SifraCore.mergeRemote(session, baseline: baseline, remote: remote.bytes) {
        case .failure(let message):
            toast = "Cloud conflict could not be merged: \(message.message)"
            cloudConflict = remote
            return message
        case .success(let merged):
            entries = merged
            prepareWebsiteIcons(for: merged)
            publishAutoFill()
            do { try CloudSyncService.shared.saveBaseline(remote.bytes, for: vaultURL) }
            catch {
                toast = "Merged on this device. Could not save the sync baseline: \(error.localizedDescription)"
                cloudConflict = remote
                return error
            }
            cloudLink.revision = remote.revision
            cloudLink.fileID = remote.fileID
            CloudSyncService.shared.save(cloudLink, for: vaultURL)
            do {
                let synced = try await CloudSyncService.shared.sync(cloudLink, vaultURL: activeURL)
                guard self.session === session, vaultURL == activeURL else { return sessionChanged }
                cloudLink = synced.link
                try CloudSyncService.shared.saveBaseline(synced.bytes, for: activeURL)
                return nil
            } catch {
                guard self.session === session, vaultURL == activeURL else { return sessionChanged }
                if let syncError = error as? IOSCloudError,
                   case let .remoteConflict(newer) = syncError {
                    if attempt < 2 {
                        return await resolveCloudConflict(newer, attempt: attempt + 1)
                    }
                    cloudConflict = newer
                } else {
                    toast = "Merged on this device. Cloud sync will retry: \(error.localizedDescription)"
                }
                return error
            }
        }
    }

    func noteActivity() {
        guard !isLocked else { return }
        lastActivity = clock.now
    }

    func consumeAutomaticFaceIDAttempt() -> Bool {
        let pending = automaticFaceIDPending
        automaticFaceIDPending = false
        return pending
    }

    func setSceneActive(_ active: Bool, enteringBackground: Bool) {
        sceneActive = active
        if active { resetLocalProtectionIfEmpty() }
        if enteringBackground { automaticFaceIDPending = true }
        if active && (!isLocked || !hasVault) { automaticFaceIDPending = false }
        if active && !isLocked { publishAutoFillIndex() }
        scheduleAutoLock()
        if active && !isLocked {
            scheduleCloudSync()
            refreshPasswordAudit()
            scheduleBackgroundRefresh()
        } else {
            backgroundRefreshTask?.cancel()
            backgroundRefreshTask = nil
            if owner == nil, let archiveKey { SifraCore.pausePasswordAudit(key: archiveKey) }
        }
    }

    private func scheduleBackgroundRefresh() {
        backgroundRefreshTask?.cancel()
        backgroundRefreshTask = Task { [weak self] in
            var pass = 0
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard let self, !Task.isCancelled, self.sceneActive, !self.isLocked else { return }
                self.refreshPasswordAudit()
                pass += 1
                guard pass.isMultiple(of: 5) else { continue }
                await self.refreshAutoFillVault()
                if self.showsAllVaults {
                    for context in Array(self.vaultContexts.values) where !context.isLocked {
                        guard !Task.isCancelled, !self.isLocked, self.showsAllVaults else { break }
                        await context.refreshAutoFillVault()
                    }
                }
                if pass.isMultiple(of: 30) { self.scheduleCloudSync() }
            }
        }
    }

    private func refreshAutoFillVault() async {
        guard AutoFillVault.contains(vaultURL), let session else { return }
        let activeURL = vaultURL
        let previous = entries
        let refreshed = await Task.detached(priority: .background) {
            (try? SifraCore.refresh(session).get()) != nil
        }.value
        guard refreshed, self.session === session, vaultURL == activeURL else { return }
        switch SifraCore.entries(session) {
        case .success(let current):
            guard current != previous else { return }
            entries = current
            prepareWebsiteIcons(for: current)
            publishAutoFill()
            scheduleCloudSync()
        case .failure:
            break
        }
    }

    private func scheduleAutoLock() {
        autoLockTask?.cancel()
        autoLockTask = nil
        guard sceneActive, !isLocked, autoLockMinutes > 0 else { return }
        let deadline = lastActivity.advanced(by: .seconds(autoLockMinutes * 60))
        if clock.now >= deadline {
            lock()
            return
        }
        autoLockTask = Task { [weak self, clock] in
            do {
                try await clock.sleep(until: deadline)
            } catch {
                return
            }
            self?.scheduleAutoLock()
        }
    }

    // MARK: - Website icons

    func setWebsiteIconsEnabled(_ enabled: Bool) {
        websiteIconsEnabled = enabled
        UserDefaults.standard.set(enabled, forKey: "websiteIcons")
        if enabled {
            prepareWebsiteIcons(for: entries)
            for entries in otherEntries.values {
                prepareWebsiteIcons(for: entries)
            }
        } else {
            iconJobs.removeAll()
        }
    }

    var websiteIconStore: VaultStore { owner ?? self }

    func websiteIcon(for entry: Entry) -> UIImage? {
        guard websiteIconsEnabled, let origin = Self.websiteOrigin(for: entry) else { return nil }
        return websiteIcons[origin]
    }

    private nonisolated static func websiteOrigin(for entry: Entry) -> String? {
        guard let website = entry.mainWebsite else { return nil }
        let raw = website.withCString { sifra_website_origin($0) }
        defer { sifra_string_free(raw) }
        return raw.flatMap { String(validatingUTF8: $0) }
    }

    func requestWebsiteIcon(for entry: Entry) {
        if let origin = Self.websiteOrigin(for: entry) {
            enqueueWebsiteIcons([origin], request: .opened)
        }
    }

    func downloadImportedWebsiteIcons(_ origins: Set<String>) {
        if let owner {
            owner.downloadImportedWebsiteIcons(origins)
            return
        }
        if !websiteIconsEnabled { setWebsiteIconsEnabled(true) }
        enqueueWebsiteIcons(origins.sorted(), request: .imported)
    }

    func downloadAllWebsiteIcons() {
        guard websiteIconsEnabled, !isLocked, previewScreen == nil else { return }
        var origins = Set(entries.compactMap(Self.websiteOrigin))
        for profile in recentVaults where profile.id != selectedVaultID {
            if let (_, session) = try? openManagedVault(profile),
               let entries = try? SifraCore.entries(session).get() {
                origins.formUnion(entries.compactMap(Self.websiteOrigin))
            }
        }
        downloadImportedWebsiteIcons(origins)
    }

    private func prepareWebsiteIcons(for entries: [Entry]) {
        enqueueWebsiteIcons(entries.compactMap(Self.websiteOrigin), request: .cached)
    }

    private func enqueueWebsiteIcons(_ origins: [String], request: IconRequest) {
        if let owner {
            owner.enqueueWebsiteIcons(origins, request: request)
            return
        }
        guard websiteIconsEnabled, previewScreen == nil else { return }
        for origin in origins {
            if request != .saved, websiteIcons[origin] != nil { continue }
            if request == .cached, checkedIconCache.contains(origin) { continue }
            if request == .opened, missingWebsiteIcons.contains(origin) { continue }
            if let active = activeIconJob, active.origin == origin {
                if request == .cached || active.request == request || active.request == .saved
                    || (active.request == .imported && request != .saved) {
                    continue
                }
            }
            let prioritized = request == .opened || request == .saved
            if let index = iconJobs.firstIndex(where: { $0.origin == origin }) {
                let existing = iconJobs[index].request
                if request == .cached || existing == .saved || existing == request { continue }
                let next = existing == .imported && request == .opened ? existing : request
                iconJobs.remove(at: index)
                iconJobs.insert((origin, next), at: prioritized ? 0 : iconJobs.count)
            } else {
                iconJobs.insert((origin, request), at: prioritized ? 0 : iconJobs.count)
            }
        }
        guard iconTask == nil, !iconJobs.isEmpty else { return }
        iconTask = Task { [weak self] in
            guard let self else { return }
            defer { self.iconTask = nil }
            while self.websiteIconsEnabled, !self.iconJobs.isEmpty {
                let job = self.iconJobs.removeFirst()
                self.activeIconJob = job
                let lookup = await Task.detached(priority: .utility) {
                    Self.readWebsiteIcon(origin: job.origin, request: job.request)
                }.value
                self.activeIconJob = nil
                self.checkedIconCache.insert(job.origin)
                // A save or import may have queued this site while its cache was being checked.
                if lookup.requested { self.iconJobs.removeAll { $0.origin == job.origin } }
                switch lookup.result {
                case .image(let data):
                    if let image = UIImage(data: data) {
                        self.websiteIcons[job.origin] = image
                        self.missingWebsiteIcons.remove(job.origin)
                    }
                case .missing:
                    self.missingWebsiteIcons.insert(job.origin)
                case .uncached:
                    break
                }
            }
        }
    }

    private nonisolated static func readWebsiteIcon(
        origin: String, request: IconRequest
    ) -> (result: IconResult, requested: Bool) {
        let directory = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("website-icons", isDirectory: true)
        let name = SHA256.hash(data: Data(origin.utf8)).map { String(format: "%02x", $0) }.joined()
        let url = directory.appendingPathComponent(name + ".png")
        var cached: IconResult = .uncached
        if let size = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size <= 64 * 1024 {
            // An empty cache file records an unsuccessful lookup.
            if size == 0 {
                cached = .missing
            } else if let data = try? Data(contentsOf: url), UIImage(data: data) != nil {
                cached = .image(data)
            }
        }
        if request == .cached { return (cached, false) }
        if request != .saved, case .image = cached { return (cached, false) }
        if request == .opened, case .missing = cached { return (cached, false) }

        let raw = origin.withCString { sifra_website_icon($0) }
        defer { sifra_string_free(raw) }
        let data = raw.flatMap { String(validatingUTF8: $0) }.flatMap { Data(base64Encoded: $0) }
        if data == nil, case .image = cached { return (cached, true) }
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try? (data ?? Data()).write(to: url, options: .atomic)
        return (data.map(IconResult.image) ?? .missing, true)
    }

    // MARK: - Entries

    private func refresh(from opened: SifraCore.Session? = nil) {
        let active = opened ?? session
        guard let active else { return }
        switch SifraCore.entries(active) {
        case .success(let list):
            entries = list
            prepareWebsiteIcons(for: list)
            publishAutoFill()
        case .failure(let message):
            errorMessage = message.message
        }
    }

    func refresh() {
        let scoped = vaultURL.startAccessingSecurityScopedResource()
        defer { if scoped { vaultURL.stopAccessingSecurityScopedResource() } }
        refresh(from: session)
    }

    @discardableResult
    func save(_ entry: Entry) -> Bool {
        guard let session else { return false }
        if cloudLink.iCloudReadOnly == true {
            errorMessage = "This iCloud vault is read-only."
            return false
        }
        do {
            let saved = try Self.accessVaultFile(vaultURL, coordinated: usesExternalFile, writing: true) { _ in
                try SifraCore.save(entry, in: session).get()
            }
            refresh(from: session)
            if let origin = Self.websiteOrigin(for: saved) {
                enqueueWebsiteIcons([origin], request: .saved)
            }
            vibrate(.success)
            scheduleCloudSync()
            return true
        } catch {
            errorMessage = error.localizedDescription
            vibrate(.error)
            return false
        }
    }

    func delete(_ entry: Entry) -> Bool {
        do {
            try trashEntries(ids: [entry.id])
        } catch {
            errorMessage = error.localizedDescription
            return false
        }
        toast = "Moved to Trash"
        vibrate(.success)
        scheduleCloudSync()
        return true
    }

    private func trashEntries(ids: [String]) throws {
        guard cloudLink.iCloudReadOnly != true else { throw SifraError("This iCloud vault is read-only.") }
        guard let session, !isLocked else { throw SifraError("Unlock the vault first.") }
        try Self.accessVaultFile(vaultURL, coordinated: usesExternalFile, writing: true) { _ in
            try SifraCore.delete(ids: ids, in: session)
        }
        refresh(from: session)
    }

    func trashItems() throws -> SifraCore.TrashContents {
        guard let session, !isLocked else { throw SifraError("Unlock the vault first.") }
        return try SifraCore.trashItems(in: session)
    }

    func emptyTrash(readable: Int, unreadable: Int) throws {
        guard cloudLink.iCloudReadOnly != true else { throw SifraError("This iCloud vault is read-only.") }
        guard let session, !isLocked else { throw SifraError("Unlock the vault first.") }
        try Self.accessVaultFile(vaultURL, coordinated: usesExternalFile, writing: false) { _ in
            try SifraCore.emptyTrash(in: session, readable: readable, unreadable: unreadable)
        }
    }

    func updateTrash(id: String, restore: Bool) async throws -> String? {
        guard cloudLink.iCloudReadOnly != true else { throw SifraError("This iCloud vault is read-only.") }
        guard let session, !isLocked else { throw SifraError("Unlock the vault first.") }
        if restore {
            let deadline = clock.now.advanced(by: .seconds(8))
            while cloudBusy {
                guard clock.now < deadline else {
                    throw SifraError("The vault is still syncing. Try restoring the entry again shortly.")
                }
                try await Task.sleep(for: .milliseconds(150))
                guard self.session === session, !isLocked else { throw SifraError("Unlock the vault first.") }
            }
            guard cloudConflict == nil else {
                throw SifraError("Resolve the vault’s sync conflict before restoring this entry.")
            }
        }
        try Task.checkCancellation()
        let warning = try Self.accessVaultFile(vaultURL, coordinated: usesExternalFile, writing: restore) { _ in
            try SifraCore.updateTrash(id: id, in: session, restore: restore)
        }
        if restore {
            refresh(from: session)
            scheduleCloudSync()
        }
        return warning
    }

    func toggleFavorite(_ entry: Entry) {
        var copy = entry
        copy.favorite.toggle()
        copy.updated_at = Int64(Date().timeIntervalSince1970)
        save(copy)
    }

    var entryMoveVaults: [RecentVault] { (owner ?? self).sortedVaults }

    func moveEntry(id: String, to destinationID: UUID) throws {
        let root = owner ?? self
        let target = try root.context(for: destinationID)
        try moveEntries(ids: [id], to: target)
        target.scheduleCloudSync()
        scheduleCloudSync()
        vibrate(.success)
    }

    func updateEntries(_ locations: Set<VaultEntryLocation>, moveTo destinationID: UUID? = nil)
        -> (completed: Set<VaultEntryLocation>, error: String?) {
        var completed: Set<VaultEntryLocation> = []
        let groups = Dictionary(grouping: locations, by: \.vaultID)
        do {
            guard !isLocked else { throw SifraError("Unlock Sifra first.") }
            let target = try destinationID.map { try context(for: $0) }
            let previousDestinationEntries = target?.entries
            defer {
                if !completed.isEmpty || target?.entries != previousDestinationEntries { target?.scheduleCloudSync() }
            }
            let sources = try groups.keys.sorted { ($0?.uuidString ?? "") < ($1?.uuidString ?? "") }.map { id in
                (store: try context(for: id), locations: groups[id, default: []])
            }
            guard target?.cloudBusy != true, target?.cloudConflict == nil,
                  sources.allSatisfy({ !$0.store.cloudBusy && $0.store.cloudConflict == nil }) else {
                throw SifraError("Finish syncing the vaults before changing the selected items.")
            }
            if let target, sources.contains(where: { $0.store === target }) {
                throw SifraError("Choose a vault outside the selection’s sources.")
            }
            for source in sources {
                let ids = source.locations.map(\.entryID).sorted()
                if let target { try source.store.moveEntries(ids: ids, to: target) }
                else { try source.store.trashEntries(ids: ids) }
                completed.formUnion(source.locations)
                source.store.scheduleCloudSync()
            }
        } catch {
            return (completed, error.localizedDescription)
        }
        if !completed.isEmpty {
            toast = destinationID == nil ? "Moved to Trash" : "Items moved"
            vibrate(.success)
        }
        return (completed, nil)
    }

    private func moveEntries(ids: [String], to target: VaultStore) throws {
        guard cloudLink.iCloudReadOnly != true, target.cloudLink.iCloudReadOnly != true else {
            throw SifraError("One of the selected iCloud vaults is read-only.")
        }
        let root = owner ?? self
        guard target !== self, target.selectedVaultID != selectedVaultID, !root.isLocked, let source = session else {
            throw SifraError("Open two different vaults first.")
        }
        guard let destination = target.session,
              !cloudBusy, !target.cloudBusy, cloudConflict == nil, target.cloudConflict == nil else {
            throw SifraError("Finish syncing both vaults before moving the selection.")
        }

        let sourceURL = vaultURL
        let destinationURL = target.vaultURL
        let sourceScoped = sourceURL.startAccessingSecurityScopedResource()
        let destinationScoped = destinationURL.startAccessingSecurityScopedResource()
        defer {
            if sourceScoped { sourceURL.stopAccessingSecurityScopedResource() }
            if destinationScoped { destinationURL.stopAccessingSecurityScopedResource() }
            refresh(from: source)
            target.refresh(from: destination)
        }

        if usesExternalFile || target.usesExternalFile {
            var error: NSError?
            var result: Result<Void, Error>?
            NSFileCoordinator().coordinate(
                writingItemAt: sourceURL, options: .forReplacing,
                writingItemAt: destinationURL, options: .forReplacing, error: &error
            ) { coordinatedSource, coordinatedDestination in
                result = Result {
                    guard coordinatedSource.resolvingSymlinksInPath() == sourceURL.resolvingSymlinksInPath(),
                          coordinatedDestination.resolvingSymlinksInPath() == destinationURL.resolvingSymlinksInPath() else {
                        throw SifraError("A vault moved. Open it again from Files.")
                    }
                    try SifraCore.move(ids: ids, from: source, to: destination)
                }
            }
            if let result { try result.get() }
            else if let error { throw error }
            else { throw SifraError("Files could not provide access to both vaults.") }
        } else {
            try SifraCore.move(ids: ids, from: source, to: destination)
        }
    }

    func duplicate(_ entry: Entry, includeValues: Bool) -> Entry? {
        switch SifraCore.duplicate(entry, includeValues: includeValues) {
        case .success(let copy):
            return save(copy) ? copy : nil
        case .failure(let error):
            errorMessage = error.message
            return nil
        }
    }

    func blankEntry(tag: String? = nil) -> Entry {
        var entry = SifraCore.blankEntry() ?? Entry(
            id: "e-\(UUID().uuidString.lowercased())",
            title: "",
            tags: [],
            favorite: false,
            sections: [SifraSection(id: "s-\(UUID().uuidString.lowercased())", title: "", fields: [
                .new(label: "Username"),
                .new(label: "Password", kind: .Password)
            ])],
            created_at: Int64(Date().timeIntervalSince1970),
            updated_at: Int64(Date().timeIntervalSince1970),
            last_used: Int64(Date().timeIntervalSince1970)
        )
        entry.sections[0].fields.removeAll { $0.label != "Username" && $0.label != "Password" }
        if let tag { entry.tags = [tag] }
        return entry
    }

    func touch(_ entry: Entry) {
        var copy = entry
        copy.last_used = Int64(Date().timeIntervalSince1970)
        guard let index = entries.firstIndex(where: { $0.id == entry.id }) else { return }
        entries[index] = copy
    }

    // MARK: - Clipboard

    func copy(_ value: String, label: String) {
        if let owner {
            owner.copy(value, label: label)
            return
        }
        var options: [UIPasteboard.OptionsKey: Any] = [:]
        if clipboardClearSeconds > 0 {
            options[.expirationDate] = Date().addingTimeInterval(TimeInterval(clipboardClearSeconds))
        }
        if options.isEmpty { UIPasteboard.general.string = value }
        else { UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: value]], options: options) }
        toast = "\(label) copied"
        vibrate(.light)
    }

    private func vibrate(_ style: UINotificationFeedbackGenerator.FeedbackType) {
        let generator = UINotificationFeedbackGenerator()
        generator.notificationOccurred(style)
    }

    private func vibrate(_ style: UIImpactFeedbackGenerator.FeedbackStyle) {
        UIImpactFeedbackGenerator(style: style).impactOccurred()
    }
}

struct SifraBackupVault: Codable {
    let id: String
    let name: String
    let filename: String
}

struct SifraBackupCloud: Codable, Identifiable {
    struct Location: Codable {
        let provider: IOSCloudProvider
        var filename: String?
        var dropboxFolder: String?
        var endpoint: String?
        var region: String?
        var bucket: String?
        var key: String?
        var pathStyle: Bool?
        var locationID: String?

        enum CodingKeys: String, CodingKey {
            case provider, filename, endpoint, region, bucket, key
            case pathStyle = "path_style"
            case dropboxFolder = "dropbox_folder"
            case locationID = "location_id"
        }

        init(_ link: IOSCloudLink) {
            provider = link.provider
            switch provider {
            case .local: break
            case .icloud:
                filename = link.remoteName
                locationID = link.fileID
            case .dropbox:
                filename = link.remoteName
                dropboxFolder = link.dropboxFolder
            case .s3:
                endpoint = link.endpoint
                region = link.region
                bucket = link.bucket
                key = CloudSyncService.s3ObjectKey(link)
                pathStyle = link.pathStyle
            }
        }

        var draft: IOSCloudLink {
            var link = IOSCloudLink(provider: provider)
            link.dropboxFolder = dropboxFolder
            if let filename { link.remoteName = filename }
            if let endpoint { link.endpoint = endpoint }
            if let region { link.region = region }
            if let bucket { link.bucket = bucket }
            if let pathStyle { link.pathStyle = pathStyle }
            if let key { link.objectKey = key.lastIndex(of: "/").map { String(key[..<$0]) } ?? "" }
            return link
        }
    }

    var id: String { vault.id }
    let vault: SifraBackupVault
    let location: Location
}

extension SifraCore {
    struct BackupSource: Encodable {
        let vault: SifraBackupVault
        let bytes: Data
    }

    struct BackupContents: Decodable {
        let local: [SifraBackupVault]
        let cloud: [SifraBackupCloud]
    }

    nonisolated static func createBackup(local: [BackupSource], cloud: [SifraBackupCloud],
                                         archiveKey: Data, password: String) throws -> Data {
        struct Sources: Encodable {
            let local: [BackupSource]
            let cloud: [SifraBackupCloud]
        }
        let json = try JSONEncoder().encode(Sources(local: local, cloud: cloud))
        return try createBackup(json, archiveKey: archiveKey, password: password)
    }

    nonisolated static func restoreBackup(_ data: Data, password: String, directory: URL) throws -> BackupContents {
        try restoreBackup(data, password: password, directory: directory, as: BackupContents.self)
    }
}
