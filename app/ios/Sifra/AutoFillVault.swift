import AuthenticationServices
import Foundation

enum AutoFillVault {
    static let group = "group.com.sifra.vault"
    static let isEnabled: Bool = {
        let bundle = Bundle.main
        let extensionInstalled = bundle.bundleURL.pathExtension == "appex"
            || bundle.builtInPlugInsURL
                .map { FileManager.default.fileExists(atPath: $0.appendingPathComponent("SifraAutoFill.appex").path) } == true
        return extensionInstalled && SifraCore.sharesKeyArchive
    }()
    private static let configurationKey = "autoFillVaultConfiguration"

    struct Location: Codable, Hashable, Identifiable {
        let id: UUID
        let vaultIdentity: String
        let filename: String
        var readOnly: Bool? = nil

        var name: String { (filename as NSString).deletingPathExtension }

        var url: URL? {
            guard let directory = AutoFillVault.directory,
                  filename == (filename as NSString).lastPathComponent,
                  filename.lowercased().hasSuffix(".vault") else { return nil }
            return directory.appendingPathComponent(filename)
        }
    }

    struct Configuration: Codable, Equatable {
        let vaults: [Location]
    }

    static var directory: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)?
            .appendingPathComponent("AutoFillVaults", isDirectory: true)
    }

    static func contains(_ url: URL) -> Bool {
        guard let directory else { return false }
        return directory.standardizedFileURL.path == url.deletingLastPathComponent().standardizedFileURL.path
    }

    static var configuration: Configuration? {
        guard isEnabled, let data = UserDefaults(suiteName: group)?.data(forKey: configurationKey) else { return nil }
        return try? JSONDecoder().decode(Configuration.self, from: data)
    }

    static func configure(_ configuration: Configuration?) {
        guard let defaults = UserDefaults(suiteName: group) else { return }
        if let configuration, let data = try? JSONEncoder().encode(configuration) {
            defaults.set(data, forKey: configurationKey)
        } else {
            defaults.removeObject(forKey: configurationKey)
            updateSuggestions(from: [])
        }
    }

    static func recordID(vault: Location, id: String) -> String {
        vault.id.uuidString + ":" + id
    }

    static func domain(_ value: String) -> String? {
        let value = value.trimmingCharacters(in: .whitespacesAndNewlines)
        let formed = value.contains("://") ? value : "https://" + value
        guard let url = URLComponents(string: formed),
              ["https", "http"].contains(url.scheme?.lowercased() ?? ""),
              url.user == nil, url.password == nil,
              let host = url.host?.lowercased(), !host.isEmpty else { return nil }
        return host.hasSuffix(".") ? String(host.dropLast()) : host
    }

    static func matches(domain: String, services: [ASCredentialServiceIdentifier]) -> Bool {
        services.contains { service in
            guard let requested = Self.domain(service.identifier) else { return false }
            return requested == domain
        }
    }

    static func updateSuggestions(from vaults: [(Location, [Entry])]) {
        var identities: [any ASCredentialIdentity] = []
        for (vault, entries) in vaults {
            identities.append(contentsOf: passwords(in: entries).map { login in
                ASPasswordCredentialIdentity(
                    serviceIdentifier: ASCredentialServiceIdentifier(identifier: login.domain, type: .domain),
                    user: login.user,
                    recordIdentifier: recordID(vault: vault, id: login.id)
                )
            })
            identities.append(contentsOf: passkeys(in: entries).map { _, passkey in
                ASPasskeyCredentialIdentity(
                    relyingPartyIdentifier: passkey.relying_party,
                    userName: passkey.user_name,
                    credentialID: passkey.id,
                    userHandle: passkey.user_handle,
                    recordIdentifier: recordID(vault: vault, id: passkey.id.base64EncodedString())
                )
            })
            if #available(iOS 18.0, *) {
                let codes: [ASOneTimeCodeCredentialIdentity] = oneTimeCodes(in: entries).compactMap { code in
                    guard let domain = code.domain else { return nil }
                    return ASOneTimeCodeCredentialIdentity(
                        serviceIdentifier: ASCredentialServiceIdentifier(identifier: domain, type: .domain),
                        label: code.title,
                        recordIdentifier: recordID(vault: vault, id: code.field.id)
                    )
                }
                identities.append(contentsOf: codes)
            }
        }
        ASCredentialIdentityStore.shared.replaceCredentialIdentities(identities, completion: nil)
    }

    static func passkeys(in entries: [Entry]) -> [(entry: Entry, passkey: VaultPasskey)] {
        var seen = Set<Data>()
        return entries.flatMap { entry in
            entry.passkeys.filter { seen.insert($0.id).inserted }.map { (entry, $0) }
        }
    }

    struct OneTimeCode {
        let title: String
        let field: SifraField
        let domain: String?
    }

    static func oneTimeCodes(in entries: [Entry]) -> [OneTimeCode] {
        entries.flatMap { entry -> [OneTimeCode] in
            let entryDomains = Set(entry.sections.flatMap(\.fields).compactMap {
                $0.kind == .Url ? domain($0.value) : nil
            })
            return entry.sections.flatMap { section in
                let domains = Set(section.fields.compactMap { $0.kind == .Url ? domain($0.value) : nil })
                let codeDomains = domains.isEmpty ? entryDomains : domains
                let codeDomain = codeDomains.count == 1 ? codeDomains.first : nil
                return section.fields.compactMap { field -> OneTimeCode? in
                    guard field.kind == .OneTimeCode, TotpReading.read(field.value, validateOnly: true) != nil else { return nil }
                    return OneTimeCode(title: entry.title, field: field, domain: codeDomain)
                }
            }
        }
    }

    struct Login {
        let entry: Entry
        let id: String
        let user: String
        let password: String
        let domain: String

    }

    static func passwords(in entries: [Entry]) -> [Login] {
        entries.flatMap { entry in
            entry.sections.compactMap { section -> Login? in
                guard let website = section.fields.first(where: { $0.kind == .Url && !$0.value.isEmpty }),
                      let domain = domain(website.value),
                      let password = section.fields.first(where: {
                          $0.kind == .Password && !$0.value.isEmpty &&
                              ["password", "passphrase", "pwd"].contains($0.label.lowercased())
                      }) else {
                    return nil
                }
                let user = section.fields.first {
                    ($0.kind == .Text || $0.kind == .Email) &&
                        ["username", "user", "email", "login", "account", "user name"].contains($0.label.lowercased())
                }?.value ?? section.fields.first { $0.kind == .Email }?.value ?? ""
                return Login(entry: entry, id: password.id, user: user, password: password.value, domain: domain)
            }
        }
    }
}
