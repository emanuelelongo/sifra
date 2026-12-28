import AuthenticationServices
import CryptoKit
import Foundation
import Security
import UIKit

enum IOSCloudProvider: String, CaseIterable, Codable, Identifiable {
    case local
    case dropbox
    case icloud
    case s3

    init(from decoder: Decoder) throws {
        self = Self(rawValue: try decoder.singleValueContainer().decode(String.self)) ?? .local
    }

    var id: String { rawValue }
    var title: String {
        switch self {
        case .local: "This device only"
        case .dropbox: "Dropbox"
        case .icloud: "iCloud"
        case .s3: "S3-compatible storage"
        }
    }
}

struct IOSCloudLink: Codable, Equatable {
    var provider: IOSCloudProvider = .local
    var remoteName = "sifra.vault"
    var dropboxFolder: String? = nil
    var dropboxPath: String { "\(dropboxFolder ?? "")/\(remoteName)" }
    var account = ""
    var accountID = ""
    var fileID = ""
    var revision = ""
    var conditionalWrites = true
    var endpoint = ""
    var region = "us-east-1"
    var bucket = ""
    var objectKey = "sifra.vault"
    var pathStyle = false
    var credentialID = ""
    var lastSync: Date? = nil
    var vaultIdentity: String? = nil
    var iCloudReadOnly: Bool? = nil

    var canManageICloudSharing: Bool { provider == .icloud && fileID.hasSuffix(":") }
}

enum IOSVaultLocation {
    static func key(for url: URL, documents: URL, shared: URL?) -> String {
        let path = url.standardizedFileURL
        let parent = path.deletingLastPathComponent().resolvingSymlinksInPath().path
        if parent == documents.resolvingSymlinksInPath().path {
            return "documents/" + path.lastPathComponent
        }
        if let shared, parent == shared.resolvingSymlinksInPath().path {
            return "autofill/" + path.lastPathComponent
        }
        return path.path
    }

    static func url(for key: String, documents: URL, shared: URL?) -> URL? {
        if key.hasPrefix("/") { return URL(fileURLWithPath: key) }
        let parts = key.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[1].isEmpty, parts[1] != ".", parts[1] != ".." else { return nil }
        switch parts[0] {
        case "documents": return documents.appendingPathComponent(String(parts[1]))
        case "autofill": return shared?.appendingPathComponent(String(parts[1]))
        default: return nil
        }
    }
}

struct IOSCloudCatalog {
    let link: IOSCloudLink
    let files: [IOSCloudVaultFile]
    var folders: [IOSCloudVaultFile] = []
}

struct IOSCloudRemote: Identifiable {
    var bytes: Data
    var revision: String
    var fileID: String
    var readOnly = false
    var id: String { revision }
}

enum IOSCloudError: LocalizedError {
    case message(String)
    case missingBucket
    case uploadConflict
    case remoteConflict(IOSCloudRemote)
    var errorDescription: String? {
        switch self {
        case let .message(text): text
        case .missingBucket: "The S3 bucket does not exist."
        case .uploadConflict: "The cloud vault changed during upload. Nothing was overwritten."
        case .remoteConflict: "A newer cloud vault was found. Choose which copy to keep."
        }
    }
}

/// Native iOS provider access. Only encrypted vault bytes are sent to a provider.
@MainActor
final class CloudSyncService: NSObject, ObservableObject, ASWebAuthenticationPresentationContextProviding {
    static let shared = CloudSyncService()
    private let defaultsKey = "cloudLinksByVault"
    private let dropboxAppKey = "pk3h5f6gl7liqhz"
    private var webSession: ASWebAuthenticationSession?

    private override init() { super.init() }

    private func key(for vaultURL: URL) -> String {
        IOSVaultLocation.key(for: vaultURL, documents: VaultStore.documentsURL, shared: AutoFillVault.directory)
    }

    private func url(for key: String) -> URL? {
        IOSVaultLocation.url(for: key, documents: VaultStore.documentsURL, shared: AutoFillVault.directory)
    }

    private func vaultIdentity(at url: URL) -> String? {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        return SifraCore.vaultIdentity(at: url)
    }

    func link(for vaultURL: URL) -> IOSCloudLink {
        guard let link = links()[key(for: vaultURL)], let identity = link.vaultIdentity,
              vaultIdentity(at: vaultURL) == identity else { return IOSCloudLink() }
        return link
    }

    func save(_ link: IOSCloudLink, for vaultURL: URL) {
        let location = key(for: vaultURL)
        var all = links()
        if link.provider == .local {
            all.removeValue(forKey: location)
        } else {
            guard let identity = vaultIdentity(at: vaultURL),
                  link.vaultIdentity == nil || link.vaultIdentity == identity else { return }
            var bound = link
            bound.vaultIdentity = identity
            all[location] = bound
        }
        if let data = try? JSONEncoder().encode(all) {
            UserDefaults.standard.set(data, forKey: defaultsKey)
        }
    }

    func disconnect(for vaultURL: URL) {
        var all = links()
        if let old = all.removeValue(forKey: key(for: vaultURL)),
           !old.credentialID.isEmpty,
           !all.values.contains(where: { $0.credentialID == old.credentialID }) {
            KeychainSecret.delete(old.credentialID)
        }
        if let data = try? JSONEncoder().encode(all) {
            UserDefaults.standard.set(data, forKey: defaultsKey)
        }
    }

    func forgetLink(for vaultURL: URL) {
        var all = links()
        all.removeValue(forKey: key(for: vaultURL))
        if let data = try? JSONEncoder().encode(all) {
            UserDefaults.standard.set(data, forKey: defaultsKey)
        }
    }

    func baseline(for vaultURL: URL) -> Data? {
        try? Data(contentsOf: baselineURL(for: vaultURL))
    }

    func saveBaseline(_ bytes: Data, for vaultURL: URL) throws {
        let url = baselineURL(for: vaultURL)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try bytes.write(to: url, options: .atomic)
    }

    func removeBaseline(for vaultURL: URL) {
        try? FileManager.default.removeItem(at: baselineURL(for: vaultURL))
    }

    private func baselineURL(for vaultURL: URL) -> URL {
        let digest = SHA256.hash(data: Data(key(for: vaultURL).utf8))
            .map { String(format: "%02x", $0) }.joined()
        let folder = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Sifra/SyncBases", isDirectory: true)
        return folder.appendingPathComponent("\(digest).vault")
    }

    func discardCredential(_ id: String) {
        if !id.isEmpty, !links().values.contains(where: { $0.credentialID == id }) {
            KeychainSecret.delete(id)
        }
    }

    private func links() -> [String: IOSCloudLink] {
        guard let data = UserDefaults.standard.data(forKey: defaultsKey),
              let result = try? JSONDecoder().decode([String: IOSCloudLink].self, from: data) else { return [:] }
        return result
    }

    private func sharesDestination(_ existing: IOSCloudLink, _ candidate: IOSCloudLink) -> Bool {
        guard existing.provider == candidate.provider else { return false }
        switch candidate.provider {
        case .local:
            return false
        case .icloud:
            return !existing.fileID.isEmpty && existing.fileID == candidate.fileID && existing.accountID == candidate.accountID
        case .dropbox:
            let sameAccount = existing.accountID.isEmpty || candidate.accountID.isEmpty || existing.accountID == candidate.accountID
            return sameAccount && (existing.dropboxFolder == nil) == (candidate.dropboxFolder == nil)
                && existing.dropboxPath.caseInsensitiveCompare(candidate.dropboxPath) == .orderedSame
        case .s3:
            return Self.s3EndpointKey(existing) == Self.s3EndpointKey(candidate)
                && existing.bucket.caseInsensitiveCompare(candidate.bucket) == .orderedSame
                && Self.s3ObjectKey(existing) == Self.s3ObjectKey(candidate)
        }
    }

    private func isMissingLocalFile(at path: String) -> Bool {
        do {
            _ = try FileManager.default.attributesOfItem(atPath: path)
            return false
        } catch let error as CocoaError {
            return error.code == .fileNoSuchFile || error.code == .fileReadNoSuchFile
        } catch {
            return false
        }
    }

    private func ensureUniqueDestination(_ candidate: IOSCloudLink, for vaultURL: URL) throws {
        let currentURL = vaultURL.resolvingSymlinksInPath().standardizedFileURL
        for (location, existing) in links() where sharesDestination(existing, candidate) {
            guard let url = url(for: location) else { continue }
            guard url.resolvingSymlinksInPath().standardizedFileURL != currentURL,
                  !isMissingLocalFile(at: url.path) else { continue }
            throw IOSCloudError.message("This cloud vault is already linked on this device (\(url.lastPathComponent)).")
        }
    }

    func removeMissingLinks(to candidate: IOSCloudLink, keeping vaultURL: URL) {
        let currentURL = vaultURL.resolvingSymlinksInPath().standardizedFileURL
        for (location, existing) in links() where sharesDestination(existing, candidate) {
            guard let url = url(for: location) else { continue }
            guard url.resolvingSymlinksInPath().standardizedFileURL != currentURL,
                  isMissingLocalFile(at: url.path) else { continue }
            disconnect(for: url)
            removeBaseline(for: url)
        }
    }

    func disconnectDeletedICloudVault(_ target: IOSCloudLink) {
        for (location, existing) in links() where sharesDestination(existing, target) {
            guard let url = url(for: location) else { continue }
            disconnect(for: url)
            removeBaseline(for: url)
        }
    }

    func connect(_ draft: IOSCloudLink, to vaultURL: URL, s3AccessKey: String = "", s3SecretKey: String = "",
                 requireSameVault: Bool = false, expectedFileID: String = "", saveLink: Bool = true) async throws -> (IOSCloudLink, IOSCloudRemote?) {
        var link = draft
        guard link.provider != .local else {
            disconnect(for: vaultURL)
            return (IOSCloudLink(), nil)
        }
        if link.provider == .icloud {
            if link.fileID.isEmpty {
                guard let identity = link.vaultIdentity else {
                    throw IOSCloudError.message("The vault identity is missing.")
                }
                link.fileID = "vault-\(identity):"
            }
            if link.accountID.isEmpty {
                let (info, _) = try await SifraICloud.request("account", link: link)
                guard let account = info["account"] as? String, !account.isEmpty else {
                    throw IOSCloudError.message("The iCloud account is unavailable.")
                }
                link.accountID = account
            }
            let remote = try await SifraICloud.download(link)
            if !expectedFileID.isEmpty && remote == nil {
                throw IOSCloudError.message("The iCloud vault is unavailable. Reload the vault list.")
            }
            link.iCloudReadOnly = remote?.readOnly
            link.revision = remote?.revision ?? ""
            try ensureUniqueDestination(link, for: vaultURL)
            if requireSameVault, let remote {
                let local = try Data(contentsOf: vaultURL)
                guard let identity = SifraCore.vaultIdentity(local), SifraCore.vaultIdentity(remote.bytes) == identity else {
                    throw IOSCloudError.message("The iCloud file belongs to a different vault.")
                }
                if local != remote.bytes { link.revision = "" }
            }
            if saveLink { save(link, for: vaultURL) }
            return (link, remote)
        }
        let createdCredential = link.credentialID.isEmpty
        if createdCredential { link.credentialID = UUID().uuidString }
        if link.provider == .dropbox {
            let name = link.remoteName.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty, name.lowercased().hasSuffix(".vault"),
                  name.rangeOfCharacter(from: CharacterSet(charactersIn: "/\\").union(.controlCharacters)) == nil else {
                throw IOSCloudError.message("Enter a file name ending in .vault, without folders.")
            }
            link.remoteName = name
        }
        var keepCredential = false
        let originalCredential = createdCredential ? nil : KeychainSecret.load(link.credentialID)
        defer {
            if !keepCredential {
                if createdCredential { KeychainSecret.delete(link.credentialID) }
                else if let originalCredential { try? KeychainSecret.store(originalCredential, key: link.credentialID) }
                else { KeychainSecret.delete(link.credentialID) }
            }
        }

        var remote: IOSCloudRemote?
        switch link.provider {
        case .local, .icloud: break
        case .dropbox:
            let token = try await authorizeCloudAccount(link)
            let account = try await dropboxAccount(token: token)
            link.account = account.email
            link.accountID = account.id
            remote = try await dropboxDownload(link: link, token: token, expectedID: expectedFileID)
        case .s3:
            try storeS3Credentials(link, accessKey: s3AccessKey, secretKey: s3SecretKey)
            remote = try await s3Download(link, createBucket: expectedFileID.isEmpty && link.fileID.isEmpty)
            link.account = "\(link.bucket) / \(link.region)"
            link.conditionalWrites = try await verifyS3ConditionalWrites(link) && (remote == nil || !(remote?.revision.isEmpty ?? true))
            if !link.conditionalWrites {
                throw IOSCloudError.message("This S3 service does not enforce safe conditional writes. Sifra left sync disconnected.")
            }
        }
        if link.provider != .s3 {
            link.conditionalWrites = remote == nil || !(remote?.revision.isEmpty ?? true)
            if !link.conditionalWrites {
                throw IOSCloudError.message("The provider did not return a revision. Sifra cannot safely sync this vault.")
            }
        }
        link.revision = remote?.revision ?? ""
        link.fileID = remote?.fileID ?? ""
        try ensureUniqueDestination(link, for: vaultURL)
        if requireSameVault, let remote {
            let scoped = vaultURL.startAccessingSecurityScopedResource()
            defer { if scoped { vaultURL.stopAccessingSecurityScopedResource() } }
            let local = try Data(contentsOf: vaultURL)
            guard let identity = SifraCore.vaultIdentity(local), SifraCore.vaultIdentity(remote.bytes) == identity else {
                throw IOSCloudError.message("A different vault occupies this cloud destination. Choose a different file.")
            }
            if local != remote.bytes { link.revision = "" }
        }
        if saveLink { save(link, for: vaultURL) }
        keepCredential = true
        return (link, remote)
    }

    func listVaults(_ draft: IOSCloudLink, accessKey: String, secretKey: String,
                    allowMissingBucket: Bool = false) async throws -> IOSCloudCatalog {
        var link = draft
        if link.provider == .icloud { return try await recoveryCatalog(link) }
        link.credentialID = UUID().uuidString
        let credentialID = link.credentialID
        var ready = false
        defer { if !ready { discardCredential(credentialID) } }
        if link.provider == .s3 {
            try storeS3Credentials(link, accessKey: accessKey, secretKey: secretKey)
        }
        let catalog = try await recoveryCatalog(link, allowMissingBucket: allowMissingBucket)
        try Task.checkCancellation()
        ready = true
        return catalog
    }

    func recoveryCatalog(_ draft: IOSCloudLink, allowMissingBucket: Bool = false) async throws -> IOSCloudCatalog {
        var link = draft
        let files: [IOSCloudVaultFile]
        var folders: [IOSCloudVaultFile] = []
        switch link.provider {
        case .local:
            throw IOSCloudError.message("Choose a cloud provider.")
        case .dropbox:
            let token = try await authorizeCloudAccount(link)
            (files, folders) = try await dropboxList(token: token, folder: link.dropboxFolder)
        case .icloud:
            let (info, _) = try await SifraICloud.request("list", link: link)
            guard let account = info["account"] as? String, !account.isEmpty,
                  let results = info["files"] as? [[String: Any]] else {
                throw IOSCloudError.message("Could not read the iCloud vault list.")
            }
            link.accountID = account
            files = results.compactMap { file in
                guard let id = file["id"] as? String, let name = file["name"] as? String else { return nil }
                return IOSCloudVaultFile(id: id, name: name)
            }
        case .s3:
            files = try await s3ListVaults(link, allowMissingBucket: allowMissingBucket)
        }
        return IOSCloudCatalog(link: link, files: files.sorted {
            ($0.name, $0.id) < ($1.name, $1.id)
        }, folders: folders.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending })
    }

    func connectRecoveryCatalog(_ draft: IOSCloudLink, accessKey: String, secretKey: String) async throws -> IOSCloudCatalog {
        var location = draft
        if location.provider == .icloud {
            let (info, _) = try await SifraICloud.request("account", link: location)
            guard let account = info["account"] as? String, !account.isEmpty else {
                throw IOSCloudError.message("The iCloud account is unavailable.")
            }
            location.accountID = account
            guard let identity = location.vaultIdentity, !identity.isEmpty else {
                throw IOSCloudError.message("Unlock the vault and try again.")
            }
            location.fileID = "vault-\(identity):"
            let exists = try await SifraICloud.download(location) != nil
            let files = exists ? [IOSCloudVaultFile(id: location.fileID, name: location.remoteName)] : []
            return IOSCloudCatalog(link: location, files: files)
        }
        if location.provider == .s3 {
            let key = Self.s3ObjectKey(location)
            location.objectKey = key.lastIndex(of: "/").map { String(key[..<$0]) } ?? ""
        }
        return try await listVaults(location, accessKey: accessKey, secretKey: secretKey, allowMissingBucket: true)
    }

    func downloadListedVault(_ catalog: IOSCloudLink, file: IOSCloudVaultFile) async throws -> IOSCloudRemote {
        var link = catalog
        link.remoteName = file.name
        let result: IOSCloudRemote?
        switch link.provider {
        case .local: result = nil
        case .icloud:
            link.fileID = file.id
            result = try await SifraICloud.download(link)
        case .dropbox:
            let token = try await currentAccessToken(link)
            result = try await dropboxDownload(link: link, token: token, expectedID: file.id)
        case .s3:
            link.objectKey = file.id
            guard Self.s3ObjectKey(link) == file.id else { throw IOSCloudError.message("Invalid S3 vault key.") }
            result = try await s3Download(link)
        }
        guard let result else { throw IOSCloudError.message("The cloud vault is missing. Reload the vault list.") }
        return result
    }

    func connectListedVault(_ catalog: IOSCloudLink, file: IOSCloudVaultFile, destination: URL) async throws -> (IOSCloudLink, IOSCloudRemote?) {
        var link = catalog
        if link.provider == .icloud {
            link.fileID = file.id
            link.remoteName = file.name
            return try await connect(link, to: destination, expectedFileID: file.id, saveLink: false)
        }
        guard let secret = KeychainSecret.load(catalog.credentialID) else {
            throw IOSCloudError.message("Reload the cloud vault list.")
        }
        link.credentialID = UUID().uuidString
        link.remoteName = file.name
        if link.provider == .s3 {
            link.objectKey = file.id
            guard Self.s3ObjectKey(link) == file.id else { throw IOSCloudError.message("This S3 object key cannot be linked.") }
        }
        try KeychainSecret.store(secret, key: link.credentialID)
        do {
            return try await connect(link, to: destination, expectedFileID: file.id, saveLink: false)
        } catch {
            discardCredential(link.credentialID)
            throw error
        }
    }

    private func dropboxClientID(_ link: IOSCloudLink) throws -> String {
        guard link.dropboxFolder != nil else { return dropboxAppKey }
        guard let key = Bundle.main.object(forInfoDictionaryKey: "SifraDropboxFullAppKey") as? String,
              !key.isEmpty else {
            throw IOSCloudError.message("Full Dropbox access is not configured in this build.")
        }
        return key
    }

    private func authorizeCloudAccount(_ link: IOSCloudLink) async throws -> String {
        if KeychainSecret.load(link.credentialID) != nil { return try await currentAccessToken(link) }
        let appKey = try dropboxClientID(link)
        let callback = "db-\(appKey)://2/token"
        let tokens = try await performOAuth(
            clientID: appKey, callbackURI: callback, callbackScheme: "db-\(appKey)",
            authURL: "https://www.dropbox.com/oauth2/authorize",
            tokenURL: "https://api.dropboxapi.com/oauth2/token",
            scope: "account_info.read files.content.read files.content.write files.metadata.read",
            extra: [("token_access_type", "offline")], link: link
        )
        try KeychainSecret.store(try JSONEncoder().encode(tokens), key: link.credentialID)
        return tokens.accessToken
    }

    private func storeS3Credentials(_ link: IOSCloudLink, accessKey: String, secretKey: String) throws {
        let access = accessKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let secret = secretKey.trimmingCharacters(in: .whitespacesAndNewlines)
        if !access.isEmpty && !secret.isEmpty {
            try KeychainSecret.store(Data("\(access)\n\(secret)".utf8), key: link.credentialID)
        } else if !access.isEmpty || !secret.isEmpty || KeychainSecret.load(link.credentialID) == nil {
            throw IOSCloudError.message("Enter the S3 access key and secret key.")
        }
    }

    func sync(_ storedLink: IOSCloudLink, vaultURL: URL, initialBytes: Data? = nil) async throws -> (link: IOSCloudLink, bytes: Data) {
        var link = storedLink
        guard link.provider != .local else { return (link, Data()) }
        guard link.conditionalWrites else {
            throw IOSCloudError.message("This cloud service cannot guarantee safe updates. Sync is disabled.")
        }
        let scoped = vaultURL.startAccessingSecurityScopedResource()
        defer { if scoped { vaultURL.stopAccessingSecurityScopedResource() } }
        let data = try initialBytes ?? Data(contentsOf: vaultURL)
        let remote = try await downloadCurrent(link)
        if let remote {
            if link.provider == .icloud {
                link.iCloudReadOnly = remote.readOnly
                if initialBytes == nil { save(link, for: vaultURL) }
            }
            try SifraCore.validateVaultHeader(remote.bytes)
            guard let identity = SifraCore.vaultIdentity(data), SifraCore.vaultIdentity(remote.bytes) == identity else {
                throw IOSCloudError.message("The cloud file belongs to a different vault.")
            }
            if remote.revision.isEmpty {
                var disabled = link
                disabled.conditionalWrites = false
                if initialBytes == nil { save(disabled, for: vaultURL) }
                throw IOSCloudError.message("The provider did not return a revision. Sifra disabled uploads to protect the cloud copy.")
            }
            if remote.bytes == data {
                link.revision = remote.revision
                link.fileID = remote.fileID
                link.lastSync = Date()
                if initialBytes == nil { save(link, for: vaultURL) }
                return (link, data)
            }
            if remote.revision != link.revision || remote.readOnly {
                throw IOSCloudError.remoteConflict(remote)
            }
        } else if !link.revision.isEmpty || (link.provider == .icloud && initialBytes == nil) {
            throw IOSCloudError.message("The linked cloud vault is missing. Sifra did not recreate it automatically.")
        }
        let result: (String, String)
        do {
            result = try await uploadCurrent(link, bytes: data)
        } catch IOSCloudError.uploadConflict {
            guard let latest = try await downloadCurrent(link), !latest.revision.isEmpty else {
                throw IOSCloudError.uploadConflict
            }
            try SifraCore.validateVaultHeader(latest.bytes)
            guard let identity = SifraCore.vaultIdentity(data), SifraCore.vaultIdentity(latest.bytes) == identity else {
                throw IOSCloudError.message("The cloud file belongs to a different vault.")
            }
            if latest.bytes == data {
                result = (latest.revision, latest.fileID)
            } else if latest.revision != link.revision || latest.readOnly {
                if latest.readOnly, initialBytes == nil {
                    link.iCloudReadOnly = true
                    save(link, for: vaultURL)
                }
                throw IOSCloudError.remoteConflict(latest)
            } else {
                result = try await uploadCurrent(link, bytes: data)
            }
        }
        link.revision = result.0
        link.fileID = result.1
        if result.0.isEmpty { link.conditionalWrites = false }
        link.lastSync = Date()
        if initialBytes == nil { save(link, for: vaultURL) }
        return (link, data)
    }

    private func downloadCurrent(_ link: IOSCloudLink) async throws -> IOSCloudRemote? {
        switch link.provider {
        case .local: return nil
        case .dropbox:
            let token = try await currentAccessToken(link)
            return try await dropboxDownload(link: link, token: token)
        case .s3: return try await s3Download(link)
        case .icloud: return try await SifraICloud.download(link)
        }
    }

    private func uploadCurrent(_ link: IOSCloudLink, bytes: Data) async throws -> (String, String) {
        switch link.provider {
        case .local: throw IOSCloudError.message("No cloud provider is connected.")
        case .dropbox:
            let token = try await currentAccessToken(link)
            return try await dropboxUpload(link, token: token, bytes: bytes)
        case .s3: return try await s3Upload(link, bytes: bytes)
        case .icloud:
            let (result, _) = try await SifraICloud.request("put", link: link, data: bytes)
            guard let revision = result["revision"] as? String, !revision.isEmpty else {
                throw IOSCloudError.message("iCloud did not confirm the vault revision.")
            }
            return (revision, link.fileID)
        }
    }

    fileprivate struct OAuthTokens: Codable {
        var accessToken: String
        var refreshToken: String
        var expiresAt: Date
    }

    private func performOAuth(clientID: String, callbackURI: String, callbackScheme: String, authURL: String,
                              tokenURL: String, scope: String, extra: [(String, String)], link: IOSCloudLink) async throws -> OAuthTokens {
        let verifier = randomURLSafe(64)
        let challenge = Data(SHA256.hash(data: Data(verifier.utf8))).base64URLEncodedString()
        let state = randomURLSafe(32)
        var components = URLComponents(string: authURL)!
        var query = [URLQueryItem(name: "client_id", value: clientID),
                     URLQueryItem(name: "redirect_uri", value: callbackURI),
                     URLQueryItem(name: "response_type", value: "code"),
                     URLQueryItem(name: "scope", value: scope),
                     URLQueryItem(name: "state", value: state),
                     URLQueryItem(name: "code_challenge", value: challenge),
                     URLQueryItem(name: "code_challenge_method", value: "S256")]
        query += extra.map { URLQueryItem(name: $0.0, value: $0.1) }
        components.queryItems = query
        guard let url = components.url else { throw IOSCloudError.message("Could not prepare sign-in.") }
        let callback = try await authenticate(url: url, scheme: callbackScheme)
        guard let callbackComponents = URLComponents(url: callback, resolvingAgainstBaseURL: false),
              let values = callbackComponents.queryItems else { throw IOSCloudError.message("The sign-in response was incomplete.") }
        guard values.first(where: { $0.name == "state" })?.value == state else {
            throw IOSCloudError.message("The sign-in response did not match this request. Try again.")
        }
        if let failure = values.first(where: { $0.name == "error" })?.value {
            throw IOSCloudError.message("Sign-in was not completed: \(failure)")
        }
        guard let code = values.first(where: { $0.name == "code" })?.value else {
            throw IOSCloudError.message("The sign-in response did not include an authorization code.")
        }
        var request = URLRequest(url: URL(string: tokenURL)!)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        var form = ["client_id": clientID, "code": code, "code_verifier": verifier,
                    "grant_type": "authorization_code", "redirect_uri": callbackURI]
        if link.provider == .dropbox { form["token_access_type"] = "offline" }
        request.httpBody = form.formEncoded
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw Self.responseError(data, response: response, provider: "Sign-in")
        }
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
        guard let access = json["access_token"] as? String else { throw IOSCloudError.message("The provider did not return an access token.") }
        return OAuthTokens(accessToken: access, refreshToken: json["refresh_token"] as? String ?? "",
                           expiresAt: Date().addingTimeInterval((json["expires_in"] as? Double ?? 3600) - 60))
    }

    private func authenticate(url: URL, scheme: String) async throws -> URL {
        try await withCheckedThrowingContinuation { continuation in
            let session = ASWebAuthenticationSession(url: url, callbackURLScheme: scheme) { callback, error in
                if let callback { continuation.resume(returning: callback) }
                else { continuation.resume(throwing: error ?? IOSCloudError.message("Sign-in was cancelled.")) }
            }
            session.presentationContextProvider = self
            session.prefersEphemeralWebBrowserSession = false
            self.webSession = session
            if !session.start() { continuation.resume(throwing: IOSCloudError.message("Could not open the sign-in page.")) }
        }
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        UIApplication.shared.connectedScenes.compactMap { ($0 as? UIWindowScene)?.keyWindow }.first ?? ASPresentationAnchor()
    }

    private func currentAccessToken(_ link: IOSCloudLink) async throws -> String {
        guard let data = KeychainSecret.load(link.credentialID),
              var tokens = try? JSONDecoder().decode(OAuthTokens.self, from: data) else {
            throw IOSCloudError.message("Connect the cloud account again.")
        }
        if tokens.expiresAt > Date() { return tokens.accessToken }
        guard !tokens.refreshToken.isEmpty else { throw IOSCloudError.message("Connect the cloud account again.") }
        var request = URLRequest(url: URL(string: "https://api.dropboxapi.com/oauth2/token")!)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = ["client_id": try dropboxClientID(link), "refresh_token": tokens.refreshToken, "grant_type": "refresh_token"].formEncoded
        let (responseData, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw Self.responseError(responseData, response: response, provider: link.provider.title)
        }
        let json = try JSONSerialization.jsonObject(with: responseData) as? [String: Any] ?? [:]
        guard let access = json["access_token"] as? String else { throw IOSCloudError.message("The provider did not refresh sign-in.") }
        tokens.accessToken = access
        tokens.expiresAt = Date().addingTimeInterval((json["expires_in"] as? Double ?? 3600) - 60)
        try KeychainSecret.store(try JSONEncoder().encode(tokens), key: link.credentialID)
        return access
    }

    // MARK: Dropbox

    private func dropboxAccount(token: String) async throws -> (id: String, email: String) {
        var request = URLRequest(url: URL(string: "https://api.dropboxapi.com/2/users/get_current_account")!)
        request.httpMethod = "POST"
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data("null".utf8)
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw Self.responseError(data, response: response, provider: "Dropbox")
        }
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
        return (json["account_id"] as? String ?? "", json["email"] as? String ?? "Dropbox account")
    }

    private func dropboxList(token: String, folder: String?) async throws -> ([IOSCloudVaultFile], [IOSCloudVaultFile]) {
        var files: [IOSCloudVaultFile] = []
        var folders: [IOSCloudVaultFile] = []
        var cursor: String?
        while true {
            let route = cursor == nil ? "list_folder" : "list_folder/continue"
            var request = URLRequest(url: URL(string: "https://api.dropboxapi.com/2/files/\(route)")!)
            request.httpMethod = "POST"
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: cursor.map { ["cursor": $0] } ?? ["path": folder ?? ""])
            let (data, response) = try await URLSession.shared.data(for: request)
            guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
                throw Self.responseError(data, response: response, provider: "Dropbox")
            }
            guard let page = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let entries = page["entries"] as? [[String: Any]], let more = page["has_more"] as? Bool else {
                throw IOSCloudError.message("Dropbox returned an invalid folder list.")
            }
            files += entries.compactMap { entry in
                guard entry[".tag"] as? String == "file", let id = entry["id"] as? String, let name = entry["name"] as? String,
                      name.lowercased().hasSuffix(".vault") else { return nil }
                return IOSCloudVaultFile(id: id, name: name)
            }
            if folder != nil {
                folders += entries.compactMap { entry in
                    guard entry[".tag"] as? String == "folder", let path = entry["path_display"] as? String,
                          path.hasPrefix("/"), let name = entry["name"] as? String else { return nil }
                    return IOSCloudVaultFile(id: path, name: name)
                }
            }
            if !more { return (files, folders) }
            guard let next = page["cursor"] as? String, !next.isEmpty, next != cursor else {
                throw IOSCloudError.message("Dropbox did not return the next folder page.")
            }
            cursor = next
        }
    }

    private func dropboxHeader(_ value: [String: Any]) throws -> String {
        let data = try JSONSerialization.data(withJSONObject: value)
        return String(decoding: data, as: UTF8.self).utf16.map { unit in
            unit < 128 ? String(UnicodeScalar(UInt8(unit))) : String(format: "\\u%04x", unit)
        }.joined()
    }

    private func dropboxDownload(link: IOSCloudLink, token: String, expectedID: String = "") async throws -> IOSCloudRemote? {
        var request = URLRequest(url: URL(string: "https://content.dropboxapi.com/2/files/download")!)
        request.httpMethod = "POST"
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        request.setValue(try dropboxHeader(["path": link.dropboxPath]), forHTTPHeaderField: "Dropbox-API-Arg")
        let (bytes, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw IOSCloudError.message("Dropbox returned an invalid response.") }
        if http.statusCode == 409 {
            let json = (try? JSONSerialization.jsonObject(with: bytes)) as? [String: Any] ?? [:]
            let summary = json["error_summary"] as? String ?? ""
            if summary.hasPrefix("path/not_found") { return nil }
            throw Self.responseError(bytes, response: response, provider: "Dropbox")
        }
        guard (200..<300).contains(http.statusCode) else { throw Self.responseError(bytes, response: response, provider: "Dropbox") }
        let metadata = http.value(forHTTPHeaderField: "Dropbox-API-Result")?.data(using: .utf8)
        let json = metadata.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:]
        if !expectedID.isEmpty && (json["id"] as? String) != expectedID {
            throw IOSCloudError.message("The Dropbox file changed. Reload the vault list.")
        }
        let revision = json["rev"] as? String ?? ""
        return IOSCloudRemote(bytes: bytes, revision: revision, fileID: link.dropboxPath)
    }

    private func dropboxUpload(_ link: IOSCloudLink, token: String, bytes: Data) async throws -> (String, String) {
        let mode: [String: Any] = link.revision.isEmpty ? [".tag": "add"] : [".tag": "update", "update": link.revision]
        let arg: [String: Any] = ["path": link.dropboxPath, "mode": mode, "autorename": false, "strict_conflict": true, "mute": true]
        var request = URLRequest(url: URL(string: "https://content.dropboxapi.com/2/files/upload")!)
        request.httpMethod = "POST"
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        request.setValue(try dropboxHeader(arg), forHTTPHeaderField: "Dropbox-API-Arg")
        request.httpBody = bytes
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            if (response as? HTTPURLResponse)?.statusCode == 409 {
                let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                if (json?["error_summary"] as? String)?.hasPrefix("path/conflict/") == true {
                    throw IOSCloudError.uploadConflict
                }
                throw IOSCloudError.message("Dropbox refused the upload. Check the destination and account storage.")
            }
            throw Self.responseError(data, response: response, provider: "Dropbox")
        }
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
        guard let revision = json["rev"] as? String else { throw IOSCloudError.message("Dropbox did not confirm the saved file.") }
        return (revision, link.dropboxPath)
    }

    // MARK: S3 compatible

    private func s3Credentials(_ link: IOSCloudLink) throws -> (String, String) {
        guard let data = KeychainSecret.load(link.credentialID), let text = String(data: data, encoding: .utf8) else { throw IOSCloudError.message("Reconnect the S3 bucket.") }
        let parts = text.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2 else { throw IOSCloudError.message("Reconnect the S3 bucket.") }
        return (String(parts[0]), String(parts[1]))
    }

    private func s3Download(_ link: IOSCloudLink, createBucket: Bool = false) async throws -> IOSCloudRemote? {
        let (key, secret) = try s3Credentials(link)
        let request = try s3Request("GET", link: link, accessKey: key, secretKey: secret, bytes: Data(), headers: [:])
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw IOSCloudError.message("The S3 service returned an invalid response.") }
        if http.statusCode == 404 {
            if String(decoding: data, as: UTF8.self).contains("<Code>NoSuchBucket</Code>") {
                guard createBucket else { throw IOSCloudError.missingBucket }
                try await s3CreateBucket(link, accessKey: key, secretKey: secret)
                // Allow the new bucket to become visible to object requests.
                for delay in [0, 250, 500, 1_000, 2_000, 4_000, 8_000, 15_000, 15_000, 15_000] {
                    try await Task.sleep(for: .milliseconds(delay))
                    do { return try await s3Download(link) }
                    catch IOSCloudError.missingBucket { continue }
                }
                throw IOSCloudError.message("S3 created \(link.bucket), but object requests still cannot reach it. Retry to finish connecting.")
            }
            return nil
        }
        guard (200..<300).contains(http.statusCode) else { throw Self.responseError(data, response: response, provider: "S3") }
        let revision = http.value(forHTTPHeaderField: "ETag") ?? ""
        return IOSCloudRemote(bytes: data, revision: revision, fileID: Self.s3ObjectKey(link))
    }

    private func s3CreateBucket(_ link: IOSCloudLink, accessKey: String, secretKey: String) async throws {
        guard link.region.range(of: #"^[a-zA-Z0-9-]+$"#, options: .regularExpression) != nil else {
            throw IOSCloudError.message("Enter a valid S3 region.")
        }
        let bytes = link.region == "us-east-1" ? Data() : Data("""
            <CreateBucketConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><LocationConstraint>\(link.region)</LocationConstraint></CreateBucketConfiguration>
            """.utf8)
        let request = try s3Request("PUT", link: link, accessKey: accessKey, secretKey: secretKey,
                                    bytes: bytes, headers: ["Content-Type": "application/xml"], bucketLevel: true)
        let (data, response) = try await URLSession.shared.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        if status == 409 {
            let body = String(decoding: data, as: UTF8.self)
            if body.contains("<Code>BucketAlreadyOwnedByYou</Code>") { return }
            if body.contains("<Code>BucketAlreadyExists</Code>") {
                throw IOSCloudError.message("The S3 bucket name \(link.bucket) is already in use. Choose another name.")
            }
            if body.contains("<Code>OperationAborted</Code>") {
                throw IOSCloudError.message("S3 is still processing an operation on \(link.bucket). Try again later or choose another name.")
            }
            throw IOSCloudError.message("S3 could not create \(link.bucket) because of a conflict (HTTP 409).")
        }
        guard (200..<300).contains(status) else {
            throw Self.responseError(data, response: response, provider: "S3 bucket creation")
        }
    }

    private func s3ListVaults(_ link: IOSCloudLink, allowMissingBucket: Bool) async throws -> [IOSCloudVaultFile] {
        let (access, secret) = try s3Credentials(link)
        let folder = link.objectKey.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let prefix = folder.isEmpty ? "" : folder + "/"
        var cursor: String?
        var files: [IOSCloudVaultFile] = []
        while true {
            var parameters = ["list-type": "2", "prefix": prefix, "delimiter": "/", "encoding-type": "url"]
            if let cursor { parameters["continuation-token"] = cursor }
            let query = parameters.sorted { $0.key < $1.key }.map { "\($0.key.awsEncoded)=\($0.value.awsEncoded)" }.joined(separator: "&")
            let request = try s3Request("GET", link: link, accessKey: access, secretKey: secret, bytes: Data(),
                                        headers: [:], listQuery: query)
            let (data, response) = try await URLSession.shared.data(for: request)
            if allowMissingBucket, cursor == nil, (response as? HTTPURLResponse)?.statusCode == 404,
               String(decoding: data, as: UTF8.self).contains("<Code>NoSuchBucket</Code>") {
                return []
            }
            guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
                throw Self.responseError(data, response: response, provider: "S3")
            }
            let page = S3VaultPage()
            let parser = XMLParser(data: data)
            parser.delegate = page
            parser.shouldResolveExternalEntities = false
            guard parser.parse(), let truncated = page.truncated else {
                throw IOSCloudError.message("The S3 service returned an invalid folder list.")
            }
            files += page.keys.compactMap { value -> IOSCloudVaultFile? in
                guard let key = page.urlEncoded ? value.removingPercentEncoding : value,
                      key.hasPrefix(prefix) else { return nil }
                let name = String(key.dropFirst(prefix.count))
                guard !name.contains("/"), name.lowercased().hasSuffix(".vault") else { return nil }
                return IOSCloudVaultFile(id: key, name: name)
            }
            if !truncated { return files }
            guard let next = page.nextToken, !next.isEmpty, next != cursor else {
                throw IOSCloudError.message("The S3 service did not return the next folder page.")
            }
            cursor = next
        }
    }

    private func s3Upload(_ link: IOSCloudLink, bytes: Data) async throws -> (String, String) {
        let (key, secret) = try s3Credentials(link)
        var headers = ["Content-Type": "application/octet-stream"]
        if link.revision.isEmpty { headers["If-None-Match"] = "*" }
        else { headers["If-Match"] = link.revision }
        let request = try s3Request("PUT", link: link, accessKey: key, secretKey: secret, bytes: bytes, headers: headers)
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            if [409, 412].contains((response as? HTTPURLResponse)?.statusCode ?? 0) { throw IOSCloudError.uploadConflict }
            throw Self.responseError(data, response: response, provider: "S3")
        }
        return (http.value(forHTTPHeaderField: "ETag") ?? "", Self.s3ObjectKey(link))
    }

    private func verifyS3ConditionalWrites(_ link: IOSCloudLink) async throws -> Bool {
        // Only claim sync safety when the endpoint accepts create-only and rejects a stale revision.
        let probe = ".sifra-write-check-\(UUID().uuidString.lowercased())"
        var test = link
        let key = Self.s3ObjectKey(link)
        test.objectKey = key.lastIndex(of: "/").map { String(key[...$0]) + probe } ?? probe
        let (access, secret) = try s3Credentials(link)
        let first = try s3Request("PUT", link: test, accessKey: access, secretKey: secret, bytes: Data("sifra".utf8), headers: ["If-None-Match": "*"])
        let (_, firstResponse) = try await URLSession.shared.data(for: first)
        guard let firstHTTP = firstResponse as? HTTPURLResponse, (200..<300).contains(firstHTTP.statusCode) else { return false }
        guard firstHTTP.value(forHTTPHeaderField: "ETag") != nil else {
            let cleanup = try s3Request("DELETE", link: test, accessKey: access, secretKey: secret, bytes: Data(), headers: [:])
            _ = try? await URLSession.shared.data(for: cleanup)
            return false
        }
        let duplicate = try s3Request("PUT", link: test, accessKey: access, secretKey: secret, bytes: Data("duplicate".utf8), headers: ["If-None-Match": "*"])
        let (_, duplicateResponse) = try await URLSession.shared.data(for: duplicate)
        guard [409, 412].contains((duplicateResponse as? HTTPURLResponse)?.statusCode ?? 0) else {
            let cleanup = try s3Request("DELETE", link: test, accessKey: access, secretKey: secret, bytes: Data(), headers: [:])
            _ = try? await URLSession.shared.data(for: cleanup)
            return false
        }
        let stale = try s3Request("PUT", link: test, accessKey: access, secretKey: secret, bytes: Data("sifra".utf8), headers: ["If-Match": "\"known-wrong-etag\""])
        let (_, staleResponse) = try await URLSession.shared.data(for: stale)
        let delete = try s3Request("DELETE", link: test, accessKey: access, secretKey: secret, bytes: Data(), headers: [:])
        _ = try? await URLSession.shared.data(for: delete)
        return [409, 412].contains((staleResponse as? HTTPURLResponse)?.statusCode ?? 0)
    }

    private func s3Request(_ method: String, link: IOSCloudLink, accessKey: String, secretKey: String,
                           bytes: Data, headers extra: [String: String], listQuery: String? = nil, bucketLevel: Bool = false) throws -> URLRequest {
        guard var base = URLComponents(string: link.endpoint.contains("://") ? link.endpoint : "https://\(link.endpoint)"),
              base.scheme == "https", base.user == nil, base.password == nil, base.query == nil,
              base.fragment == nil, let host = base.host, !link.bucket.isEmpty, !link.region.isEmpty else {
            throw IOSCloudError.message("Enter a valid S3 endpoint, region and bucket.")
        }
        let portSuffix = base.port.map { ":\($0)" } ?? ""
        var urlHost = host
        var path = base.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let object = listQuery == nil && !bucketLevel ? Self.s3ObjectKey(link) : ""
        if link.pathStyle { path = [path, link.bucket, object].filter { !$0.isEmpty }.joined(separator: "/") }
        else { urlHost = "\(link.bucket).\(host)"; path = [path, object].filter { !$0.isEmpty }.joined(separator: "/") }
        let hostHeader = urlHost + portSuffix
        if listQuery != nil && !path.isEmpty { path += "/" }
        let encodedPath = "/" + path.split(separator: "/", omittingEmptySubsequences: false).map { String($0).awsEncoded }.joined(separator: "/")
        let now = Date()
        let stamp = now.awsTimestamp
        let date = String(stamp.prefix(8))
        let payloadHash = Data(SHA256.hash(data: bytes)).map { String(format: "%02x", $0) }.joined()
        let region = link.region
        let signedHeaders = "host;x-amz-content-sha256;x-amz-date"
        let canonicalHeaders = "host:\(hostHeader)\nx-amz-content-sha256:\(payloadHash)\nx-amz-date:\(stamp)\n"
        let canonicalRequest = "\(method)\n\(encodedPath)\n\(listQuery ?? "")\n\(canonicalHeaders)\n\(signedHeaders)\n\(payloadHash)"
        let scope = "\(date)/\(region)/s3/aws4_request"
        let stringToSign = "AWS4-HMAC-SHA256\n\(stamp)\n\(scope)\n\(Data(SHA256.hash(data: Data(canonicalRequest.utf8))).map { String(format: "%02x", $0) }.joined())"
        let kDate = Data("AWS4\(secretKey)".utf8).hmac(date)
        let kRegion = kDate.hmac(region)
        let kService = kRegion.hmac("s3")
        let kSigning = kService.hmac("aws4_request")
        let signature = kSigning.hmac(stringToSign).map { String(format: "%02x", $0) }.joined()
        base.host = urlHost
        base.percentEncodedPath = encodedPath
        base.percentEncodedQuery = listQuery
        guard let url = base.url else { throw IOSCloudError.message("The S3 address is invalid.") }
        // A cached missing-bucket response can outlive a successful CreateBucket.
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
        if method == "GET" { request.setValue("no-cache", forHTTPHeaderField: "Cache-Control") }
        request.httpMethod = method
        request.httpBody = bytes.isEmpty ? nil : bytes
        request.setValue(hostHeader, forHTTPHeaderField: "Host")
        request.setValue(payloadHash, forHTTPHeaderField: "x-amz-content-sha256")
        request.setValue(stamp, forHTTPHeaderField: "x-amz-date")
        request.setValue("AWS4-HMAC-SHA256 Credential=\(accessKey)/\(scope), SignedHeaders=\(signedHeaders), Signature=\(signature)", forHTTPHeaderField: "Authorization")
        for (name, value) in extra { request.setValue(value, forHTTPHeaderField: name) }
        return request
    }

    private static func responseError(_ data: Data, response: URLResponse?, provider: String) -> Error {
        let http = response as? HTTPURLResponse
        let status = http?.statusCode ?? 0
        if provider.hasPrefix("S3"), status == 301 || status == 307,
           let region = http?.value(forHTTPHeaderField: "x-amz-bucket-region"), !region.isEmpty {
            return IOSCloudError.message("The S3 bucket is in \(region). Select that region and try again.")
        }
        if status == 401 || status == 403 { return IOSCloudError.message("\(provider) refused access. Check the account and permissions.") }
        if status == 409 || status == 412 { return IOSCloudError.message("\(provider) changed since Sifra last read the vault. Nothing was overwritten.") }
        if status == 429 { return IOSCloudError.message("\(provider) is rate-limiting requests. Try again shortly.") }
        return IOSCloudError.message("\(provider) returned an unexpected response (HTTP \(status)). Check the provider settings and try again.")
    }

    nonisolated static func s3ObjectKey(_ link: IOSCloudLink) -> String {
        let key = link.objectKey.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if key.isEmpty { return "sifra.vault" }
        return key.lowercased().hasSuffix(".vault") ? key : "\(key)/sifra.vault"
    }

    private static func s3EndpointKey(_ link: IOSCloudLink) -> String {
        let value = link.endpoint.contains("://") ? link.endpoint : "https://\(link.endpoint)"
        guard let components = URLComponents(string: value), let host = components.host?.lowercased() else { return value.lowercased() }
        if host == "s3.amazonaws.com" || (host.hasPrefix("s3.") && host.hasSuffix(".amazonaws.com"))
            || (host.hasPrefix("s3-") && host.hasSuffix(".amazonaws.com")) {
            return "aws-s3"
        }
        let port = components.port.map { ":\($0)" } ?? ""
        return "\(components.scheme?.lowercased() ?? "https")://\(host)\(port)\(components.path.trimmingCharacters(in: CharacterSet(charactersIn: "/")))"
    }
}

private final class S3VaultPage: NSObject, XMLParserDelegate {
    var keys: [String] = []
    var truncated: Bool?
    var nextToken: String?
    var urlEncoded = false
    private var elements: [String] = []
    private var value = ""

    func parser(_ parser: XMLParser, didStartElement elementName: String, namespaceURI: String?,
                qualifiedName qName: String?, attributes attributeDict: [String: String]) {
        elements.append(elementName)
        value = ""
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) {
        value += string
    }

    func parser(_ parser: XMLParser, didEndElement elementName: String, namespaceURI: String?, qualifiedName qName: String?) {
        switch elements {
        case ["ListBucketResult", "Contents", "Key"]: keys.append(value)
        case ["ListBucketResult", "IsTruncated"]: truncated = Bool(value.trimmingCharacters(in: .whitespacesAndNewlines))
        case ["ListBucketResult", "NextContinuationToken"]: nextToken = value
        case ["ListBucketResult", "EncodingType"]: urlEncoded = value == "url"
        default: break
        }
        _ = elements.popLast()
    }
}

private enum KeychainSecret {
    static func store(_ data: Data, key: String) throws {
        delete(key)
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: "Sifra Cloud",
                                    kSecAttrAccount as String: key,
                                    kSecValueData as String: data,
                                    kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw IOSCloudError.message("iOS could not save the cloud credentials in Keychain (\(status)).")
        }
    }
    static func load(_ key: String) -> Data? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: "Sifra Cloud",
                                    kSecAttrAccount as String: key,
                                    kSecReturnData as String: true,
                                    kSecMatchLimit as String: kSecMatchLimitOne]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
    }
    static func delete(_ key: String) {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword,
                       kSecAttrService as String: "Sifra Cloud",
                       kSecAttrAccount as String: key] as CFDictionary)
    }
}

private extension Data {
    func base64URLEncodedString() -> String { base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") }
    func hmac(_ text: String) -> Data { Data(HMAC<SHA256>.authenticationCode(for: Data(text.utf8), using: SymmetricKey(data: self))) }
}

private extension String {
    var percentEncoded: String { addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? self }
    var awsEncoded: String {
        addingPercentEncoding(withAllowedCharacters:
            CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~")) ?? self
    }
}

private extension Dictionary where Key == String, Value == String {
    var formEncoded: Data {
        var components = URLComponents()
        components.queryItems = map { URLQueryItem(name: $0.key, value: $0.value) }
        return Data((components.percentEncodedQuery ?? "").utf8)
    }
}

private extension Date {
    var awsTimestamp: String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyyyMMdd'T'HHmmss'Z'"
        return formatter.string(from: self)
    }
}

private func randomURLSafe(_ count: Int) -> String {
    var bytes = [UInt8](repeating: 0, count: count)
    _ = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
    return Data(bytes).base64URLEncodedString()
}

enum SifraICloud {
    static func request(_ action: String, link: IOSCloudLink, data: Data? = nil,
                        url: String? = nil) async throws -> ([String: Any], Data?) {
        var request = ["action": action, "account": link.accountID, "id": link.fileID,
                       "name": link.remoteName, "revision": link.revision]
        request["url"] = url
        return try await withCheckedThrowingContinuation { continuation in
            SifraCloudKitRequest(request, data) { result, bytes, error in
                if let error = error as NSError? {
                    if error.domain == SifraCloudKitErrorDomain && error.code == 1 {
                        continuation.resume(throwing: IOSCloudError.uploadConflict)
                    } else {
                        continuation.resume(throwing: error)
                    }
                } else {
                    continuation.resume(returning: (result ?? [:], bytes))
                }
            }
        }
    }

    static func download(_ link: IOSCloudLink) async throws -> IOSCloudRemote? {
        let (info, bytes) = try await request("get", link: link)
        guard let bytes else { return nil }
        guard let identity = SifraCore.vaultIdentity(bytes),
              link.fileID.hasPrefix("vault-\(identity):") else {
            throw IOSCloudError.message("The iCloud file belongs to a different vault.")
        }
        guard let revision = info["revision"] as? String, !revision.isEmpty else {
            throw IOSCloudError.message("iCloud did not return a vault revision.")
        }
        return IOSCloudRemote(bytes: bytes, revision: revision, fileID: link.fileID,
                              readOnly: info["read_only"] as? Bool ?? false)
    }
}
