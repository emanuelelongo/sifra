import AuthenticationServices
import CryptoKit
import Foundation

struct ReceivedCredentials {
    let entries: [Entry]
    let skipped: Int

    var report: [String] {
        var lines = ["Imported \(entries.count) \(entries.count == 1 ? "item" : "items")."]
        if skipped > 0 { lines.append(skipMessage) }
        return lines
    }

    var skipMessage: String {
        "\(skipped) \(skipped == 1 ? "credential skipped" : "credentials skipped") (unsupported, invalid, or duplicate)."
    }

    @available(iOS 26.0, *)
    init(_ data: ASExportedCredentialData) {
        let now = Int64(Date().timeIntervalSince1970)
        var passkeyIDs: [String: Set<Data>] = [:]
        var skipped = 0
        let entries = data.accounts.flatMap(\.items).compactMap { item -> Entry? in
            var fields: [SifraField] = []
            var codes: [SifraField] = []
            var passkeys: [VaultPasskey] = []
            func add(_ label: String, _ value: String?, _ kind: FieldKind) {
                guard let value, !value.isEmpty else { return }
                fields.append(.new(label: label, value: value, kind: kind))
            }

            for credential in item.credentials {
                switch credential {
                case .basicAuthentication(let login):
                    add("Username", login.userName?.value, .Text)
                    add("Password", login.password?.value, .Password)
                case .note(let note):
                    add("Notes", note.content.value, .Multiline)
                case .totp(let code):
                    if let field = Self.oneTimeCode(code) { codes.append(field) }
                    else { skipped += 1 }
                case .passkey(let passkey):
                    if let key = Self.vaultPasskey(passkey),
                       passkeyIDs[key.relying_party, default: []].insert(key.credential_id).inserted {
                        passkeys.append(key)
                    } else {
                        skipped += 1
                    }
                default:
                    skipped += 1
                }
            }

            guard !fields.isEmpty || !codes.isEmpty || !passkeys.isEmpty else { return nil }
            if !fields.contains(where: { $0.label == "Username" }) {
                add("Username", passkeys.first?.user_name, .Text)
            }
            for url in item.scope?.urls ?? [] {
                let isWebsite = ["https", "http"].contains(url.scheme?.lowercased() ?? "")
                add(isWebsite ? "Website" : "URL", url.absoluteString, isWebsite ? .Url : .Text)
            }
            if !fields.contains(where: { $0.kind == .Url }), let passkey = passkeys.first {
                add("Website", "https://" + passkey.relying_party, .Url)
            }
            var main = SifraSection.new(title: "")
            main.fields = fields + codes.prefix(1)
            let extraSections = codes.dropFirst().map { code in
                var section = SifraSection.new(title: code.label)
                section.fields = [code]
                return section
            }
            let title = item.title.trimmingCharacters(in: .whitespacesAndNewlines)
            let created = Self.timestamp(item.created) ?? now
            return Entry(id: UUID().uuidString.lowercased(), title: title.isEmpty ? "Untitled" : title,
                         tags: item.tags, favorite: item.favorite, sections: [main] + extraSections,
                         passkeys: passkeys, created_at: created, updated_at: Self.timestamp(item.lastModified) ?? created,
                         last_used: 0)
        }
        self.entries = entries
        self.skipped = skipped
    }

    private static func timestamp(_ date: Date?) -> Int64? {
        date.flatMap { Int64(exactly: $0.timeIntervalSince1970.rounded(.towardZero)) }.flatMap { $0 >= 0 ? $0 : nil }
    }

    @available(iOS 26.0, *)
    private static func oneTimeCode(_ code: ASImportableCredential.TOTP) -> SifraField? {
        guard !code.secret.isEmpty, (6...8).contains(code.digits), code.period > 0,
              let algorithm = TotpAlgorithm(rawValue: code.algorithm.rawValue.uppercased()) else { return nil }
        var config = TotpConfiguration()
        config.secret = base32(code.secret)
        config.algorithm = algorithm
        config.digits = Int(code.digits)
        config.period = UInt32(code.period)
        guard let value = SifraJSON.string(config) else { return nil }
        let label = [code.issuer, code.userName].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
        return .new(label: label.isEmpty ? "One-time code" : label, value: value, kind: .OneTimeCode)
    }

    private static func base32(_ data: Data) -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)
        var output: [UInt8] = []
        var bits = 0
        var buffer: UInt16 = 0
        for byte in data {
            buffer = (buffer << 8) | UInt16(byte)
            bits += 8
            while bits >= 5 {
                bits -= 5
                output.append(alphabet[Int((buffer >> bits) & 31)])
            }
        }
        if bits > 0 { output.append(alphabet[Int((buffer << (5 - bits)) & 31)]) }
        return String(decoding: output, as: UTF8.self)
    }

    @available(iOS 26.0, *)
    private static func vaultPasskey(_ passkey: ASImportableCredential.Passkey) -> VaultPasskey? {
        if #available(iOS 26.4, *), let extensions = passkey.fido2Extensions,
           extensions.hmacCredentials != nil || extensions.largeBlob != nil { return nil }
        let rp = passkey.relyingPartyIdentifier
        guard !rp.isEmpty, URL(string: "https://" + rp)?.host == rp,
              !passkey.credentialID.isEmpty, (1...64).contains(passkey.userHandle.count),
              let signingKey = try? P256.Signing.PrivateKey(derRepresentation: passkey.key) else { return nil }
        return VaultPasskey(credential_id: passkey.credentialID, relying_party: rp, user_name: passkey.userName,
                            user_handle: passkey.userHandle, private_key: signingKey.rawRepresentation)
    }
}
