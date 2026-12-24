import AuthenticationServices
import SwiftUI

@MainActor
final class CredentialProvider: ASCredentialProviderViewController {
    private enum Request {
        case passwords([ASCredentialServiceIdentifier])
        case oneTimeCodes([ASCredentialServiceIdentifier])
        case credential(any ASCredentialRequest)
        case assertion(ASPasskeyCredentialRequestParameters, [ASCredentialServiceIdentifier])
        case register(ASPasskeyCredentialRequest)
    }

    private struct OpenVault {
        let location: AutoFillVault.Location
        let session: SifraCore.Session
        let entries: [Entry]

        func requireEnabled() throws {
            guard AutoFillVault.configuration?.vaults.contains(location) == true else {
                throw SifraError("This vault is no longer enabled for AutoFill.")
            }
        }
    }

    private var host: UIHostingController<ProviderScreen>?
    private var openVaults: [OpenVault] = []
    private var biometricUnlockInProgress = false
    private var hasAppeared = false
    private var pendingAutomaticUnlock: (() async -> Void)?
    private var unlockID: UUID?

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        hasAppeared = true
        startAutomaticUnlock()
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        hasAppeared = false
    }

    private func startAutomaticUnlock() {
        guard hasAppeared, let unlock = pendingAutomaticUnlock else { return }
        pendingAutomaticUnlock = nil
        Task { await unlock() }
    }

    override func prepareInterfaceForExtensionConfiguration() {
        let message: String?
        if !AutoFillVault.isEnabled {
            message = "AutoFill is unavailable in this build."
        } else if AutoFillVault.configuration?.vaults.isEmpty != false {
            message = "In Sifra, open Settings → Vault settings, select a vault, and turn on Use in Password AutoFill."
        } else {
            message = nil
        }
        show(title: "Sifra AutoFill", message: message, choices: [], completeConfiguration: { [weak self] in
            self?.extensionContext.completeExtensionConfigurationRequest()
        })
    }

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        cancel(.userInteractionRequired)
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        prompt(for: .credential(credentialRequest))
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        prompt(for: .passwords(serviceIdentifiers))
    }

    @available(iOS 18.0, *)
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        prompt(for: .oneTimeCodes(serviceIdentifiers))
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        prompt(for: .assertion(requestParameters, serviceIdentifiers))
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest else {
            cancel(.failed)
            return
        }
        prompt(for: .register(request))
    }

    private func prompt(for request: Request) {
        unlock(title: "Unlock Sifra") { [weak self] in
            try self?.present(request)
        }
    }

    private func unlock(title: String, message: String? = nil, attemptAutomatically: Bool = true,
                        onUnlock: @escaping () throws -> Void) {
        guard AutoFillVault.isEnabled else {
            show(title: "Sifra AutoFill", message: "AutoFill is unavailable in this build.", choices: [])
            return
        }
        guard let configuration = AutoFillVault.configuration, !configuration.vaults.isEmpty else {
            show(title: "Sifra AutoFill", message: "Enable AutoFill for a vault in Sifra Settings.", choices: [])
            return
        }
        let requestID = UUID()
        unlockID = requestID
        func presentVaults(_ provider: CredentialProvider, key: Data) throws {
            guard provider.unlockID == requestID else { return }
            guard SifraCore.verifyDeviceKey(key) else { throw SifraError("The device key could not unlock Sifra.") }
            guard let current = AutoFillVault.configuration, configuration == current else {
                throw SifraError("AutoFill settings changed. Open Sifra AutoFill again.")
            }
            let vaults: [OpenVault] = current.vaults.compactMap { location in
                guard let url = location.url, SifraCore.vaultIdentity(at: url) == location.vaultIdentity,
                      let session = try? SifraCore.unlock(path: url.path, deviceKey: key).get(),
                      SifraCore.identity(session) == location.vaultIdentity else { return nil }
                guard let entries = try? SifraCore.entries(session).get() else { return nil }
                return OpenVault(location: location, session: session, entries: entries)
            }
            guard !vaults.isEmpty else { throw SifraError("The vaults enabled for AutoFill could not be opened.") }
            provider.openVaults = vaults
            try onUnlock()
            provider.unlockID = nil
        }
        if let deviceID = (try? SifraCore.localArchive())?.deviceID {
            let biometry = BiometricVaultAccess.automaticDeviceUnlockID == deviceID ? BiometricVaultAccess.biometryName : nil
            let authenticate: () async -> Void = { [weak self] in
                guard let self, self.unlockID == requestID, !self.biometricUnlockInProgress else { return }
                self.biometricUnlockInProgress = true
                defer { self.biometricUnlockInProgress = false }
                do {
                    let key = try await Task.detached { try BiometricVaultAccess.readDeviceKey(id: deviceID) }.value
                    try presentVaults(self, key: key)
                } catch BiometricError.cancelled {
                } catch {
                    guard self.unlockID == requestID else { return }
                    self.unlock(title: title, message: error.localizedDescription, attemptAutomatically: false, onUnlock: onUnlock)
                }
            }
            let label = biometry.map { "Unlock with \($0)" } ?? "Unlock with device authentication"
            let icon = biometry == "Face ID" ? "faceid" : biometry == "Touch ID" ? "touchid" : "lock.fill"
            show(title: title, message: message, choices: [Choice(title: label, icon: icon) {
                Task { await authenticate() }
            }], isUnlock: true, automaticUnlock: attemptAutomatically && biometry != nil ? authenticate : nil)
            return
        }

        let passwordUnlock: (String) throws -> Void = { [weak self] password in
            guard let self else { return }
            try presentVaults(self, key: SifraCore.deviceUnlockKey(password: password))
        }
        guard BiometricVaultAccess.hasSharedDeviceUnlock, let biometry = BiometricVaultAccess.biometryName else {
            show(title: title, message: message, choices: [], isUnlock: true, unlock: passwordUnlock)
            return
        }

        let biometricUnlock: () async -> Void = { [weak self] in
            guard let self, self.unlockID == requestID, !self.biometricUnlockInProgress else { return }
            self.biometricUnlockInProgress = true
            defer { self.biometricUnlockInProgress = false }
            do {
                let key = try await BiometricVaultAccess.key(for: BiometricVaultAccess.deviceUnlockScope, sharedOnly: true)
                guard self.unlockID == requestID, BiometricVaultAccess.hasSharedDeviceUnlock else { return }
                guard let key else { throw BiometricError.invalidCredential }
                try presentVaults(self, key: key)
            } catch BiometricError.cancelled {
            } catch {
                guard self.unlockID == requestID else { return }
                self.unlock(title: title, message: error.localizedDescription, attemptAutomatically: false, onUnlock: onUnlock)
            }
        }
        show(title: title, message: message, choices: [Choice(title: "Unlock with \(biometry)",
                                                            icon: biometry == "Face ID" ? "faceid" : "touchid") {
            Task { await biometricUnlock() }
        }], isUnlock: true, unlock: passwordUnlock, automaticUnlock: attemptAutomatically ? biometricUnlock : nil)
    }

    private var logins: [(OpenVault, AutoFillVault.Login)] {
        openVaults.flatMap { vault in AutoFillVault.passwords(in: vault.entries).map { (vault, $0) } }
    }

    private typealias PasskeyMatch = (vault: OpenVault, entry: Entry, passkey: VaultPasskey)

    private var passkeys: [PasskeyMatch] {
        openVaults.flatMap { vault in AutoFillVault.passkeys(in: vault.entries).map { (vault, $0.entry, $0.passkey) } }
    }

    private var oneTimeCodes: [(OpenVault, AutoFillVault.OneTimeCode)] {
        openVaults.flatMap { vault in AutoFillVault.oneTimeCodes(in: vault.entries).map { (vault, $0) } }
    }

    private func present(_ request: Request) throws {
        switch request {
        case .passwords(let services):
            showCredentialPicker(title: "Choose a password", services: services)
        case .oneTimeCodes(let services):
            if #available(iOS 18.0, *) {
                showOneTimeCodePicker(services: services)
            } else {
                cancel(.failed)
            }
        case .credential(let request):
            if let identity = request.credentialIdentity as? ASPasswordCredentialIdentity,
               let (vault, login) = logins.first(where: { vault, login in
                   AutoFillVault.recordID(vault: vault.location, id: login.id) == identity.recordIdentifier
                       && login.user == identity.user
                       && AutoFillVault.matches(domain: login.domain, services: [identity.serviceIdentifier])
               }) {
                try fill(login, vault: vault)
            } else if let request = request as? ASPasskeyCredentialRequest,
                      let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity,
                      let (vault, entry, passkey) = passkeys.first(where: { vault, _, passkey in
                          AutoFillVault.recordID(vault: vault.location, id: passkey.id.base64EncodedString()) == identity.recordIdentifier
                              && passkey.id == identity.credentialID
                              && passkey.relying_party == identity.relyingPartyIdentifier
                              && passkey.user_handle == identity.userHandle
                      }) {
                let choice = Choice(title: "Use passkey", subtitle: passkeyAccount(passkey, vault: vault), icon: "key.fill") { [weak self] in
                    try self?.usePasskey(passkey, vault: vault, hash: request.clientDataHash)
                }
                show(title: "Sign in with a passkey", message: passkey.relying_party, choices: [choice], signInEntry: entry)
            } else if #available(iOS 18.0, *),
                      let identity = request.credentialIdentity as? ASOneTimeCodeCredentialIdentity,
                      let (vault, code) = oneTimeCodes.first(where: { vault, code in
                          guard let domain = code.domain else { return false }
                          return AutoFillVault.recordID(vault: vault.location, id: code.field.id) == identity.recordIdentifier
                              && AutoFillVault.matches(domain: domain, services: [identity.serviceIdentifier])
                      }) {
                try fillOneTimeCode(code, vault: vault)
            } else {
                cancel(.credentialIdentityNotFound)
            }
        case .assertion(let request, let services):
            let candidates = passkeys.filter { _, _, passkey in
                passkey.relying_party == request.relyingPartyIdentifier &&
                    (request.allowedCredentials.isEmpty || request.allowedCredentials.contains(passkey.id))
            }
            showCredentialPicker(title: "Choose a credential", services: services,
                                 preferred: assertionChoices(candidates, hash: request.clientDataHash))
        case .register(let request):
            try showRegistration(request)
        }
    }

    @available(iOS 18.0, *)
    private func showOneTimeCodePicker(services: [ASCredentialServiceIdentifier]) {
        let destination = services.lazy.compactMap { AutoFillVault.domain($0.identifier) }.first
        var matches: [Choice] = []
        var others: [Choice] = []
        for (vault, code) in oneTimeCodes {
            let matching = code.domain.map { AutoFillVault.matches(domain: $0, services: services) } ?? false
            let confirmation: String? = services.isEmpty || matching ? nil
                : "Fill this code in \(destination ?? "the requesting app")?"
            let choice = Choice(title: code.title, subtitle: [code.field.label, code.domain ?? "", vault.location.name]
                .filter { !$0.isEmpty }.joined(separator: " · "), confirmation: confirmation) { [weak self] in
                    try self?.fillOneTimeCode(code, vault: vault)
                }
            if confirmation == nil {
                matches.append(choice)
            } else {
                others.append(choice)
            }
        }
        show(title: "Choose a one-time code",
             message: matches.isEmpty ? "No one-time codes match this site." : nil,
             choices: matches, searchOnlyChoices: others)
    }

    @available(iOS 18.0, *)
    private func fillOneTimeCode(_ code: AutoFillVault.OneTimeCode, vault: OpenVault) throws {
        try vault.requireEnabled()
        guard let reading = TotpReading.read(code.field.value) else { throw SifraError("Could not generate a one-time code.") }
        openVaults.removeAll()
        extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: reading.code), completionHandler: nil)
    }

    private func showCredentialPicker(title: String, services: [ASCredentialServiceIdentifier], preferred: [Choice] = []) {
        let destination = services.lazy.compactMap { AutoFillVault.domain($0.identifier) }.first
        var choices = preferred
        var otherPasswords: [Choice] = []
        for (vault, login) in logins {
            if services.isEmpty || AutoFillVault.matches(domain: login.domain, services: services) {
                choices.append(passwordChoice(login, vault: vault))
            } else {
                let message = destination.map { "This password is saved for \(login.domain). Fill it on \($0)?" }
                    ?? "This password is saved for \(login.domain). Fill it in the requesting app?"
                otherPasswords.append(passwordChoice(login, vault: vault, confirmation: message))
            }
        }
        show(title: title, message: choices.isEmpty ? "No credentials match this site." : nil,
             choices: choices, searchOnlyChoices: otherPasswords)
    }

    private func passwordChoice(_ login: AutoFillVault.Login, vault: OpenVault, confirmation: String? = nil) -> Choice {
        Choice(title: login.entry.title, subtitle: [login.user, login.domain, vault.location.name]
            .filter { !$0.isEmpty }.joined(separator: " · "), confirmation: confirmation) { [weak self] in
                try self?.fill(login, vault: vault)
            }
    }

    private func assertionChoices(_ candidates: [PasskeyMatch], hash: Data) -> [Choice] {
        candidates.map { vault, _, passkey in
            Choice(title: "Passkey · " + passkey.relying_party, subtitle: passkeyAccount(passkey, vault: vault),
                   icon: "key.fill") { [weak self] in
                try self?.usePasskey(passkey, vault: vault, hash: hash)
            }
        }
    }

    private func passkeyAccount(_ passkey: VaultPasskey, vault: OpenVault) -> String {
        [passkey.user_name, vault.location.name].filter { !$0.isEmpty }.joined(separator: " · ")
    }

    private func usePasskey(_ passkey: VaultPasskey, vault: OpenVault, hash: Data) throws {
        try vault.requireEnabled()
        let assertion = try PasskeyCeremony.assertion(for: passkey, hash: hash)
        openVaults.removeAll()
        extensionContext.completeAssertionRequest(using: assertion, completionHandler: nil)
    }

    private func newEntryChoices(_ save: @escaping (OpenVault) throws -> Void) -> [Choice] {
        openVaults.filter { $0.location.readOnly != true }.map { vault in
            Choice(title: "Create in " + vault.location.name) {
                try save(vault)
            }
        }
    }

    private func showRegistration(_ request: ASPasskeyCredentialRequest) throws {
        guard let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity,
              AutoFillVault.domain(identity.relyingPartyIdentifier) == identity.relyingPartyIdentifier,
              !identity.userHandle.isEmpty, identity.userHandle.count <= 64,
              request.clientDataHash.count == 32,
              request.supportedAlgorithms.contains(.ES256) else {
            throw SifraError("This site requested an unsupported passkey configuration.")
        }
        let domain = identity.relyingPartyIdentifier
        if #available(iOS 18.0, *), let excluded = request.excludedCredentials,
           passkeys.contains(where: { _, _, passkey in
               passkey.relying_party == domain && excluded.contains { $0.credentialID == passkey.id }
           }) {
            cancel(.failed)
            return
        }

        let destinations = openVaults.filter { $0.location.readOnly != true }.map { vault in
            var matches: [Entry] = []
            var others: [Entry] = []
            for entry in vault.entries {
                let matchesAccount = entry.passkeys.contains { $0.relying_party == domain && $0.user_name == identity.userName } ||
                    AutoFillVault.passwords(in: [entry]).contains { $0.domain == domain && $0.user == identity.userName }
                if matchesAccount { matches.append(entry) }
                else { others.append(entry) }
            }
            return PasskeyVault(id: vault.location.id, name: vault.location.name, entries: matches + others) { [weak self] in
                guard let self, var entry = SifraCore.blankEntry() else { throw SifraError("Could not create an entry.") }
                entry.title = domain
                if let section = entry.sections.indices.first {
                    if let website = entry.sections[section].fields.firstIndex(where: { $0.kind == .Url }) {
                        entry.sections[section].fields[website].value = "https://" + domain
                    }
                    if let user = entry.sections[section].fields.firstIndex(where: { $0.label == "Username" }) {
                        entry.sections[section].fields[user].value = identity.userName
                    }
                }
                try self.register(request, identity: identity, entry: entry, vault: vault)
            } add: { [weak self] entryID in
                guard let self else { return }
                try vault.requireEnabled()
                guard let entry = try SifraCore.refresh(vault.session).get().first(where: { $0.id == entryID }) else {
                    throw SifraError("This entry is no longer available. Choose another entry.")
                }
                try self.register(request, identity: identity, entry: entry, vault: vault)
            }
        }
        show(title: "Save passkey", message: [domain, identity.userName].filter { !$0.isEmpty }.joined(separator: " · "),
             choices: [], passkeyVaults: destinations)
    }

    private func register(_ request: ASPasskeyCredentialRequest, identity: ASPasskeyCredentialIdentity, entry: Entry, vault: OpenVault) throws {
        try vault.requireEnabled()
        guard vault.location.readOnly != true else { throw SifraError("This iCloud vault is read-only.") }
        let (record, registration) = try PasskeyCeremony.register(request, identity: identity)
        var entry = entry
        entry.passkeys.append(record)
        _ = try SifraCore.save(entry, in: vault.session).get()
        refreshSuggestions()
        openVaults.removeAll()
        extensionContext.completeRegistrationRequest(using: registration, completionHandler: nil)
    }

    private func fill(_ login: AutoFillVault.Login, vault: OpenVault) throws {
        try vault.requireEnabled()
        openVaults.removeAll()
        extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: login.user, password: login.password),
                                         completionHandler: nil)
    }

    @available(iOS 26.2, *)
    override func performWithoutUserInteractionIfPossible(savePasswordRequest: ASSavePasswordRequest) {
        cancel(.userInteractionRequired)
    }

    @available(iOS 26.2, *)
    override func prepareInterface(for request: ASSavePasswordRequest) {
        guard let domain = AutoFillVault.domain(request.serviceIdentifier.identifier) else {
            cancel(.failed)
            return
        }
        unlock(title: "Unlock Sifra to save password") { [weak self] in
            guard let self else { return }
            let credential = request.credential
            let updates = self.logins.filter { vault, login in
                vault.location.readOnly != true && login.domain == domain && login.user == credential.user
            }.map { vault, login in
                Choice(title: "Update \(login.entry.title)", subtitle: vault.location.name) { [weak self] in
                    var entry = login.entry
                    for section in entry.sections.indices {
                        if let field = entry.sections[section].fields.firstIndex(where: { $0.id == login.id }) {
                            entry.sections[section].fields[field].value = credential.password
                        }
                    }
                    try self?.finishPasswordSave(entry, vault: vault)
                }
            }
            let choices = self.newEntryChoices { [weak self] vault in
                guard var entry = SifraCore.blankEntry() else { throw SifraError("Could not create an entry.") }
                entry.title = request.title ?? domain
                entry.sections = [SifraSection.new(title: "")]
                entry.sections[0].fields = [
                    .new(label: "Username", value: credential.user),
                    .new(label: "Password", value: credential.password, kind: .Password),
                    .new(label: "Website", value: "https://" + domain, kind: .Url)
                ]
                try self?.finishPasswordSave(entry, vault: vault)
            } + updates
            self.show(title: "Save password", message: domain, choices: choices)
        }
    }

    @available(iOS 26.2, *)
    private func finishPasswordSave(_ entry: Entry, vault: OpenVault) throws {
        try vault.requireEnabled()
        guard vault.location.readOnly != true else { throw SifraError("This iCloud vault is read-only.") }
        _ = try SifraCore.save(entry, in: vault.session).get()
        refreshSuggestions()
        openVaults.removeAll()
        extensionContext.completeSavePasswordRequest(completionHandler: nil)
    }

    private func refreshSuggestions() {
        let entries = openVaults.compactMap { vault -> (AutoFillVault.Location, [Entry])? in
            guard (try? vault.requireEnabled()) != nil,
                  let entries = try? SifraCore.entries(vault.session).get() else { return nil }
            return (vault.location, entries)
        }
        if entries.map({ $0.0 }) == AutoFillVault.configuration?.vaults {
            AutoFillVault.updateSuggestions(from: entries)
        }
    }

    private func cancel(_ code: ASExtensionError.Code) {
        hasAppeared = false
        pendingAutomaticUnlock = nil
        unlockID = nil
        openVaults.removeAll()
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    private func show(title: String, message: String? = nil, choices: [Choice],
                      searchOnlyChoices: [Choice]? = nil,
                      passkeyVaults: [PasskeyVault]? = nil, isUnlock: Bool = false, signInEntry: Entry? = nil,
                      unlock: ((String) throws -> Void)? = nil, automaticUnlock: (() async -> Void)? = nil,
                      completeConfiguration: (() -> Void)? = nil) {
        pendingAutomaticUnlock = automaticUnlock
        let paper = UserDefaults(suiteName: AutoFillVault.group)?.string(forKey: "crtAppearance") == CRTAppearance.paper.rawValue
        let usesTheme = searchOnlyChoices != nil || passkeyVaults != nil || isUnlock || signInEntry != nil
        let style: UIUserInterfaceStyle = usesTheme ? (paper ? .light : .dark) : .unspecified
        let screen = ProviderScreen(title: title, message: message, choices: choices,
                                    searchOnlyChoices: searchOnlyChoices, passkeyVaults: passkeyVaults,
                                    isUnlock: isUnlock, signInEntry: signInEntry, unlock: unlock,
                                    completeConfiguration: completeConfiguration) { [weak self] in
            self?.cancel(.userCanceled)
        }
        loadViewIfNeeded()
        if let host {
            host.overrideUserInterfaceStyle = style
            host.rootView = screen
            startAutomaticUnlock()
            return
        }
        let child = UIHostingController(rootView: screen)
        child.overrideUserInterfaceStyle = style
        addChild(child)
        view.addSubview(child.view)
        child.view.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            child.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            child.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            child.view.topAnchor.constraint(equalTo: view.topAnchor),
            child.view.bottomAnchor.constraint(equalTo: view.bottomAnchor)
        ])
        child.didMove(toParent: self)
        host = child
        startAutomaticUnlock()
    }
}

private struct Choice {
    let title: String
    var subtitle = ""
    var confirmation: String? = nil
    var icon: String? = nil
    let action: () throws -> Void
}

private struct PasskeyVault: Identifiable {
    let id: UUID
    let name: String
    let entries: [Entry]
    let create: () throws -> Void
    let add: (String) throws -> Void
}

private struct PasskeyDestination: Identifiable {
    struct ID: Hashable {
        let vaultID: UUID
        let entryID: String
    }

    let vault: PasskeyVault
    let entry: Entry

    var id: ID { ID(vaultID: vault.id, entryID: entry.id) }
}

private struct ProviderScreen: View {
    @AppStorage("crtAppearance", store: UserDefaults(suiteName: AutoFillVault.group))
    private var appearance = CRTAppearance.green
    @AppStorage("crtGlitch", store: UserDefaults(suiteName: AutoFillVault.group))
    private var crtGlitch = true
    @AppStorage("typography", store: UserDefaults(suiteName: AutoFillVault.group))
    private var typography = SifraTypography.classic
    let title: String
    let message: String?
    let choices: [Choice]
    let searchOnlyChoices: [Choice]?
    let passkeyVaults: [PasskeyVault]?
    let isUnlock: Bool
    let signInEntry: Entry?
    let unlock: ((String) throws -> Void)?
    let completeConfiguration: (() -> Void)?
    let cancel: () -> Void
    @State private var password = ""
    @State private var error: String?
    @State private var search = ""
    @State private var pendingChoice: Choice?
    @State private var createVaultID: UUID?
    @State private var existingVaultID: UUID?
    @State private var selectedEntryID: PasskeyDestination.ID?
    @State private var entrySearch = ""
    @State private var showingExistingEntries = false
    @FocusState private var searchFocused: Bool

    private var query: String { search.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var usesTheme: Bool { isUnlock || signInEntry != nil || passkeyVaults != nil || searchOnlyChoices != nil }

    private var visibleChoices: [Choice] {
        let query = self.query
        guard let searchOnlyChoices, !query.isEmpty else { return choices }
        return (choices + searchOnlyChoices).filter {
            $0.title.localizedStandardContains(query) || $0.subtitle.localizedStandardContains(query)
        }
    }

    var body: some View {
        NavigationStack {
            Group {
                if completeConfiguration != nil { configurationPanel }
                else if isUnlock || signInEntry != nil { actionPanel }
                else if let passkeyVaults { passkeySavePanel(passkeyVaults) }
                else if searchOnlyChoices == nil { standardForm }
                else { credentialPicker }
            }
            .navigationTitle(usesTheme ? "" : title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if let completeConfiguration {
                    ToolbarItem(placement: .confirmationAction) {
                        Button(action: completeConfiguration) {
                            Label("Done", systemImage: "checkmark")
                                .labelStyle(.iconOnly)
                        }
                    }
                } else {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel", action: cancel)
                            .tint(usesTheme ? appearance.dim : nil)
                    }
                }
            }
            .alert("Fill password?", isPresented: Binding(
                get: { pendingChoice != nil },
                set: { if !$0 { pendingChoice = nil } }
            ), presenting: pendingChoice) { choice in
                Button("Cancel", role: .cancel) {}
                Button("Fill password") { run(choice.action) }
            } message: { choice in
                Text(choice.confirmation ?? "")
            }
            .navigationDestination(isPresented: $showingExistingEntries) {
                if let passkeyVaults { existingEntryPanel(passkeyVaults) }
            }
        }
        .sifraKeyboardDismissal()
        .environment(\.sifraTypography, typography)
        .environment(\.crtAppearance, appearance)
        .environment(\.crtGlitch, crtGlitch)
        .onChange(of: isUnlock) { _, unlocking in
            if unlocking { createVaultID = nil }
            else { password = "" }
        }
        .onChange(of: showingExistingEntries) { _, _ in error = nil }
    }

    private var configurationPanel: some View {
        VStack(spacing: 20) {
            SifraLogo(size: 108)
                .accessibilityHidden(true)
            if let message {
                Text(message)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 420)
            } else {
                VStack(spacing: 8) {
                    Label("AutoFill Activated", systemImage: "checkmark.circle.fill")
                        .font(.title2.weight(.semibold))
                        .labelStyle(.titleAndIcon)
                        .symbolRenderingMode(.monochrome)
                        .foregroundStyle(appearance.accent)
                        .accessibilityAddTraits(.isHeader)
                    Text("Fill passwords, passkeys, and codes in apps and on websites.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 320)
                }
            }
        }
        .padding(24)
        .padding(.bottom, 48)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(uiColor: .secondarySystemGroupedBackground).ignoresSafeArea())
    }

    private var standardForm: some View {
        Form {
            if let message { Text(message) }
            ForEach(choices.indices, id: \.self) { index in
                let choice = choices[index]
                Button { run(choice.action) } label: {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(choice.title)
                        if !choice.subtitle.isEmpty {
                            Text(choice.subtitle).sifraFont(.footnote).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            if let error { Text(error).foregroundStyle(.red) }
        }
    }

    private var actionPanel: some View {
        ScrollView {
            VStack(spacing: 20) {
                panelHeader(logoSize: 84)
                if let signInEntry {
                    SifraCard(padding: 0) {
                        EntryRowContent(entry: signInEntry, showsChevron: false) {
                            Monogram(title: signInEntry.title, seed: signInEntry.id, size: 42)
                        }
                    }
                }
                SifraCard {
                    VStack(alignment: .leading, spacing: 12) {
                        if signInEntry != nil, let message {
                            Text(message)
                                .sifraFont(.headline, emphasis: true)
                        }
                        if let unlock {
                            FieldLabel(text: "Master password")
                            SifraTextField(placeholder: "Your master password", text: $password,
                                           secure: true, contentType: .oneTimeCode)
                                .submitLabel(.go)
                                .onSubmit { submit(unlock) }
                            PrimaryButton(title: "Unlock", icon: "lock.fill") { submit(unlock) }
                                .disabled(password.isEmpty)
                                .opacity(password.isEmpty ? 0.6 : 1)
                        }
                        ForEach(choices.indices, id: \.self) { index in
                            let choice = choices[index]
                            if !choice.subtitle.isEmpty {
                                Text(choice.subtitle)
                                    .sifraFont(.subheadline)
                                    .foregroundStyle(appearance.dim)
                            }
                            if unlock == nil {
                                PrimaryButton(title: choice.title, icon: choice.icon) { run(choice.action) }
                            } else {
                                Button { run(choice.action) } label: {
                                    Label(choice.title, systemImage: choice.icon ?? "lock.fill")
                                        .sifraFont(.subheadline, emphasis: true)
                                        .frame(maxWidth: .infinity, minHeight: 44)
                                }
                                .buttonStyle(.plain)
                                .foregroundStyle(appearance.accent)
                            }
                        }
                        if let error = error ?? (isUnlock ? message : nil) { errorLabel(error) }
                    }
                }
            }
            .frame(maxWidth: 420)
            .padding(.horizontal, 20)
            .padding(.vertical, 24)
            .frame(maxWidth: .infinity)
        }
        .scrollDismissesKeyboard(.interactively)
        .foregroundStyle(appearance.text)
        .tint(appearance.accentDeep)
        .background(CRTBackground().ignoresSafeArea())
        .sifraFont(.body)
    }

    private func panelHeader(logoSize: CGFloat) -> some View {
        VStack(spacing: 8) {
            SifraLogo(size: logoSize)
                .accessibilityHidden(true)
            Text(title)
                .sifraFont(.title2, emphasis: true)
                .multilineTextAlignment(.center)
                .accessibilityAddTraits(.isHeader)
        }
    }

    private func errorLabel(_ error: String) -> some View {
        Label(error, systemImage: "exclamationmark.circle.fill")
            .sifraFont(.footnote)
            .foregroundStyle(SifraTheme.red)
            .fixedSize(horizontal: false, vertical: true)
    }

    private var credentialPicker: some View {
        pickerLayout {
            panelHeader(logoSize: 48).padding(.bottom, 8)
            searchField("Search credentials", text: $search)
            let results = visibleChoices
            if results.isEmpty, let status = query.isEmpty ? message : "No results" {
                Text(status)
                    .sifraFont(.subheadline)
                    .foregroundStyle(appearance.dim)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 8)
            }
            ForEach(results.indices, id: \.self) { index in credentialRow(results[index]) }
            if let error { errorLabel(error) }
        }
    }

    private func passkeySavePanel(_ vaults: [PasskeyVault]) -> some View {
        pickerLayout {
            panelHeader(logoSize: 48)
            if let message {
                Text(message)
                    .sifraFont(.subheadline)
                    .foregroundStyle(appearance.dim)
                    .multilineTextAlignment(.center)
                    .padding(.bottom, 8)
            }
            if let vault = vaults.first(where: { $0.id == createVaultID }) ?? vaults.first {
                vaultPicker(vaults, current: vault, selection: $createVaultID)
                    .padding(.bottom, 6)
                PrimaryButton(title: "Create entry", icon: "plus") { run(vault.create) }

                HStack(spacing: 12) {
                    Rectangle().fill(appearance.border).frame(height: 1)
                    FieldLabel(text: "Or")
                    Rectangle().fill(appearance.border).frame(height: 1)
                }
                    .padding(.vertical, 6)
                    .accessibilityHidden(true)
                VaultSheetAction(title: "Add to existing entry", icon: "list.bullet") {
                    existingVaultID = nil
                    selectedEntryID = nil
                    entrySearch = ""
                    showingExistingEntries = true
                }
            } else {
                Text("Enable a writable vault for AutoFill in Sifra Settings.")
                    .sifraFont(.subheadline)
                    .foregroundStyle(appearance.dim)
            }
            if let error { errorLabel(error) }
        }
    }

    private func existingEntryPanel(_ vaults: [PasskeyVault]) -> some View {
        let currentVault = vaults.first { $0.id == existingVaultID }
        let visibleVaults = currentVault.map { [$0] } ?? vaults
        let query = entrySearch.trimmingCharacters(in: .whitespacesAndNewlines)
        let entries = visibleVaults.flatMap { vault in
            vault.entries.filter {
                query.isEmpty || $0.title.localizedStandardContains(query) || $0.subtitle.localizedStandardContains(query)
            }.map { PasskeyDestination(vault: vault, entry: $0) }
        }
        let selection = entries.first { $0.id == selectedEntryID }

        return VStack(spacing: 0) {
            searchField("Search entries", text: $entrySearch)
                .padding(.horizontal, 18)
                .padding(.bottom, 8)

            ScrollView {
                LazyVStack(spacing: 0) {
                    if entries.isEmpty {
                        Text(query.isEmpty ? "No entries to show." : "No entries match this search.")
                            .sifraFont(.subheadline)
                            .foregroundStyle(appearance.dim)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 24)
                    }
                    ForEach(entries) { destination in
                        let entry = destination.entry
                        let selected = destination.id == selectedEntryID
                        Button {
                            searchFocused = false
                            selectedEntryID = destination.id
                        } label: {
                            EntryRowContent(entry: entry, isSelected: selected,
                                            vaultName: currentVault == nil ? destination.vault.name : nil) {
                                Monogram(title: entry.title, seed: entry.id, size: 42)
                            }
                            .background { if selected { CRTSelection() } }
                        }
                        .buttonStyle(.plain)
                        .accessibilityAddTraits(selected ? .isSelected : [])
                        Divider().overlay(appearance.borderSoft).padding(.leading, 74)
                    }
                }
            }
            .scrollDismissesKeyboard(.interactively)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                VStack(alignment: .leading, spacing: 8) {
                    if let error { errorLabel(error) }
                    PrimaryButton(title: "Save passkey", icon: "key.fill") {
                        guard let selection else { return }
                        run { try selection.vault.add(selection.entry.id) }
                    }
                    .disabled(selection == nil)
                    .opacity(selection == nil ? 0.6 : 1)
                }
                .padding(.horizontal, 18)
                .padding(.vertical, 10)
                .background(appearance.background)
            }
        }
        .navigationTitle("Add to existing entry")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    Picker("Vault", selection: $existingVaultID) {
                        Label("All vaults", systemImage: "square.stack").tag(nil as UUID?)
                        ForEach(vaults) { vault in
                            Label(vault.name, systemImage: "lock.doc").tag(Optional(vault.id))
                        }
                    }
                    .pickerStyle(.inline)
                } label: {
                    VaultMenuIcon()
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Choose vault")
                .accessibilityValue(currentVault?.name ?? "All vaults")
            }
        }
        .background(CRTBackground().ignoresSafeArea())
        .tint(appearance.accentDeep)
        .onChange(of: existingVaultID) { _, _ in
            selectedEntryID = nil
            error = nil
        }
    }

    private func vaultPicker(_ vaults: [PasskeyVault], current: PasskeyVault, selection: Binding<UUID?>) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            FieldLabel(text: "Vault")
                .accessibilityHidden(true)
            Menu {
                Picker("Vault", selection: Binding(get: { current.id }, set: { selection.wrappedValue = $0 })) {
                    ForEach(vaults) { vault in
                        Text(vault.name).tag(vault.id)
                    }
                }
                .pickerStyle(.inline)
            } label: {
                HStack {
                    Text(current.name).sifraFont(.body, emphasis: true)
                    Spacer()
                    Image(systemName: "chevron.up.chevron.down")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(appearance.dim)
                        .accessibilityHidden(true)
                }
                .padding(.horizontal, 12)
                .frame(minHeight: 44)
                .background(appearance.input, in: RoundedRectangle(cornerRadius: SifraTheme.smallCorner))
                .overlay {
                    RoundedRectangle(cornerRadius: SifraTheme.smallCorner).strokeBorder(appearance.border)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Vault")
            .accessibilityValue(current.name)
        }
    }

    private func pickerLayout<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        ScrollView {
            LazyVStack(spacing: 10, content: content)
                .frame(maxWidth: 480)
                .padding(.horizontal, 20)
                .padding(.vertical, 12)
                .frame(maxWidth: .infinity)
        }
        .scrollDismissesKeyboard(.interactively)
        .foregroundStyle(appearance.text)
        .tint(appearance.accentDeep)
        .background(CRTBackground().ignoresSafeArea())
        .sifraFont(.body)
    }

    private func searchField(_ placeholder: String, text: Binding<String>) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(appearance.faint)
                .accessibilityHidden(true)
            TextField(placeholder, text: text)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .focused($searchFocused)
                .submitLabel(.search)
                .onSubmit { searchFocused = false }
            if !text.wrappedValue.isEmpty {
                Button { text.wrappedValue = "" } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(appearance.dim)
                        .padding(.vertical, 6)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Clear search")
            }
        }
        .padding(.horizontal, 12)
        .frame(minHeight: 46)
        .background(appearance.input, in: RoundedRectangle(cornerRadius: SifraTheme.smallCorner))
        .overlay {
            RoundedRectangle(cornerRadius: SifraTheme.smallCorner)
                .strokeBorder(appearance.border)
        }
        .dismissSearchOnOutsideTap($searchFocused)
    }

    private func credentialRow(_ choice: Choice) -> some View {
        Button {
            searchFocused = false
            if choice.confirmation != nil { pendingChoice = choice }
            else { run(choice.action) }
        } label: {
            SifraCard(padding: 12) {
                HStack(spacing: 12) {
                    if let icon = choice.icon {
                        Image(systemName: icon)
                            .font(.system(size: 18, weight: .semibold))
                            .foregroundStyle(appearance.accent)
                            .frame(width: 40, height: 40)
                            .background(appearance.input, in: RoundedRectangle(cornerRadius: 10))
                            .accessibilityHidden(true)
                    } else {
                        Monogram(title: choice.title, seed: choice.title + choice.subtitle)
                            .accessibilityHidden(true)
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        Text(choice.title).sifraFont(.body, emphasis: true)
                        if !choice.subtitle.isEmpty {
                            Text(choice.subtitle)
                                .sifraFont(.subheadline)
                                .foregroundStyle(appearance.dim)
                        }
                    }
                    Spacer(minLength: 4)
                    Image(systemName: "chevron.right")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(appearance.faint)
                        .accessibilityHidden(true)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func submit(_ unlock: (String) throws -> Void) {
        let entered = password
        password = ""
        guard !entered.isEmpty else { return }
        run { try unlock(entered) }
    }

    private func run(_ action: () throws -> Void) {
        do { error = nil; try action() }
        catch { self.error = (error as? SifraError)?.message ?? error.localizedDescription }
    }
}
