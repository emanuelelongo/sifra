import Foundation

/// A readable failure from the shared vault engine.
struct SifraError: LocalizedError, ExpressibleByStringLiteral, CustomStringConvertible {
    let message: String
    init(stringLiteral value: String) { message = value }
    init(_ value: String) { message = value }
    var description: String { message }
    var errorDescription: String? { message }
}

struct IOSCloudVaultFile: Decodable, Identifiable, Sendable {
    let id: String
    let name: String
}

/// The encrypted vault engine, shared with the desktop app.
final class SifraCore {
    struct Envelope<T: Decodable>: Decodable {
        let ok: Bool
        let data: T?
        let error: String?
    }

    struct AuditSource: Encodable {
        let id: String
        let enabled: Bool
        var rescan = false
        let entries: [Entry]
    }

    struct AuditReport: Decodable, Equatable {
        struct Location: Decodable, Equatable {
            let vault: UUID
            let entry: String
            let fields: [String]
        }
        var weak: [Location] = []
        var reused_groups: [[Location]] = []
        var compromised: [Location] = []
        var pending: [UUID] = []
        var failed: [UUID] = []
    }

    static func passwordAudit(_ sources: [AuditSource], path: String, key: Data) throws -> AuditReport {
        let json = String(decoding: try SifraJSON.encoder.encode(sources), as: UTF8.self)
        let raw = key.withUnsafeBytes { bytes in
            sifra_password_audit(path, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, json)
        }
        guard let raw else { throw SifraError("The password audit is unavailable.") }
        defer { sifra_string_free(raw) }
        return try decode(raw, as: AuditReport.self).get()
    }

    static func pausePasswordAudit(key: Data) {
        key.withUnsafeBytes { bytes in
            sifra_password_audit_pause(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
        }
    }

    static func exportJSON(_ session: Session) throws -> Data {
        try session.withLock { pointer in
            guard let raw = sifra_export_json(pointer) else { throw SifraError("Could not export the vault.") }
            defer { sifra_string_free(raw) }
            return try decode(raw, as: Data.self).get()
        }
    }

    final class Session: @unchecked Sendable {
        let pointer: OpaquePointer
        private let lock = NSRecursiveLock()
        init(_ pointer: OpaquePointer) { self.pointer = pointer }
        func withLock<T>(_ body: (OpaquePointer) throws -> T) rethrows -> T {
            lock.lock()
            defer { lock.unlock() }
            return try body(pointer)
        }
        deinit { sifra_session_free(pointer) }
    }

    static func deviceUnlockKey(password: String) throws -> Data {
        _ = localKeys
        guard let raw = password.withCString(sifra_device_unlock_key) else {
            throw SifraError("Could not verify the local master password.")
        }
        defer { sifra_string_free(raw) }
        return try decode(raw, as: Data.self).get()
    }

    struct LocalArchive: Decodable {
        let exists: Bool
        let deviceID: String?
        let invalidHeader: Bool
    }

    static func localArchive() throws -> LocalArchive {
        _ = localKeys
        guard let raw = sifra_archive_state() else { throw SifraError("Local key storage is unavailable.") }
        defer { sifra_string_free(raw) }
        return try decode(raw, as: LocalArchive.self).get()
    }

    static func setAsideArchive(onlyInvalid: Bool) throws -> Bool {
        _ = localKeys
        guard let raw = sifra_set_aside_archive(onlyInvalid) else {
            throw SifraError("Local key storage is unavailable.")
        }
        defer { sifra_string_free(raw) }
        return try decode(raw, as: Bool.self).get()
    }

    static func verifyDeviceKey(_ key: Data) -> Bool {
        _ = localKeys
        return key.withUnsafeBytes { sifra_verify_device_key($0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
    }

    static func rewrapArchive(id: String? = nil, key: Data = Data(), current: Data? = nil, password: String = "") throws -> String {
        _ = localKeys
        func rewrap(_ id: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
            key.withUnsafeBytes { next in
                (current ?? Data()).withUnsafeBytes { previous in
                    password.withCString {
                        sifra_rewrap_archive(id, next.bindMemory(to: UInt8.self).baseAddress, next.count,
                                            previous.bindMemory(to: UInt8.self).baseAddress, previous.count, $0)
                    }
                }
            }
        }
        let raw = id.map { $0.withCString(rewrap) } ?? rewrap(nil)
        guard let raw else { throw SifraError("Could not change device protection.") }
        defer { sifra_string_free(raw) }
        return try decode(raw, as: String.self).get()
    }

    static func create(path: String, deviceKey: Data, words: String) throws {
        _ = localKeys
        let raw = path.withCString { path in
            deviceKey.withUnsafeBytes { bytes in
                words.withCString { sifra_create_with_device_key(path, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, $0) }
            }
        }
        guard let raw else { throw SifraError("Could not create the vault.") }
        defer { sifra_string_free(raw) }
        _ = try decode(raw, as: Bool.self).get()
    }

    static func unlock(path: String, deviceKey: Data, words: String = "") -> Result<Session, SifraError> {
        _ = localKeys
        let pointer = path.withCString { path in
            words.withCString { words in
                deviceKey.withUnsafeBytes { bytes in
                    sifra_unlock_with_device_key(path, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, words)
                }
            }
        }
        return sessionResult(pointer)
    }

    static func passwordStrength(_ password: String) -> UInt8 {
        var password = password
        return password.withUTF8 { sifra_password_strength($0.baseAddress, $0.count) }
    }

    static let defaultPasswordSymbols: String = {
        guard let raw = sifra_default_password_symbols() else { return "" }
        defer { sifra_string_free(raw) }
        return String(cString: raw)
    }()

    struct GeneratedPassword: Decodable {
        let value: String
        let strengthLevel: UInt8
    }

    static func generatePassword(
        length: Int, uppercase: Bool, lowercase: Bool, digits: Bool, symbols: String?, pronounceable: Bool
    ) throws -> GeneratedPassword {
        func generate(_ symbols: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
            sifra_generate_password(length, uppercase, lowercase, digits, symbols, pronounceable)
        }
        let response: UnsafeMutablePointer<CChar>?
        if let symbols {
            guard !symbols.utf8.contains(0) else { throw SifraError("Symbols must be ASCII punctuation.") }
            response = symbols.withCString(generate)
        } else {
            response = generate(nil)
        }
        guard let raw = response else {
            throw SifraError("Could not generate a password.")
        }
        defer { sifra_string_free(raw) }
        return try decode(raw, as: GeneratedPassword.self).get()
    }

    struct SecurityAlgorithm: Decodable, Identifiable {
        let title: String
        let detail: String
        var id: String { title }
    }

    static func securityAlgorithms() throws -> [SecurityAlgorithm] {
        guard let raw = sifra_about_algorithms() else { throw SifraError("Could not load security information.") }
        defer { sifra_string_free(raw) }
        return try decode(raw, as: [SecurityAlgorithm].self).get()
    }

    static func generateRecoveryWords() throws -> String {
        guard let raw = sifra_generate_recovery_words() else { throw SifraError("Could not generate Recovery Words.") }
        defer { sifra_string_free(raw) }
        return try decode(raw, as: String.self).get()
    }

    static func checkRecovery(_ bytes: Data, words: String) -> Bool {
        guard !words.utf8.contains(0) else { return false }
        return bytes.withUnsafeBytes { bytes in
            words.withCString { sifra_check_recovery(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, $0) }
        }
    }

    static func verifyRecovery(_ bytes: Data, words: String) throws {
        guard !words.utf8.contains(0) else { throw SifraError("Invalid Recovery Words.") }
        let raw = bytes.withUnsafeBytes { bytes in
            words.withCString { sifra_verify_recovery(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, $0) }
        }
        guard let raw else { throw SifraError("Could not verify the Recovery Words.") }
        defer { sifra_string_free(raw) }
        _ = try decode(raw, as: Bool.self).get()
    }

    static func forgetRegistration(_ key: Data, id: String) throws {
        let raw = key.withUnsafeBytes { bytes in
            id.withCString { sifra_forget_device_registration(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, $0) }
        }
        guard let raw else { throw SifraError("Could not remove the vault key.") }
        defer { sifra_string_free(raw) }
        _ = try decode(raw, as: Bool.self).get()
    }

    static func makePairingReply(_ session: Session, request: String) throws -> String {
        try session.withLock { pointer in
            guard let raw = request.withCString({ sifra_pairing_reply(pointer, $0) }) else {
                throw SifraError("Could not make a pairing reply.")
            }
            defer { sifra_string_free(raw) }
            return try decode(raw, as: String.self).get()
        }
    }

    final class Pairing {
        fileprivate let pointer: OpaquePointer
        fileprivate static var now: UInt64 { UInt64(ProcessInfo.processInfo.systemUptime * 1000) }

        init(path: String) throws {
            _ = SifraCore.localKeys
            guard let pointer = path.withCString({ sifra_pairing_start($0, Self.now, UserDefaults.standard.bool(forKey: "hybridPairing")) }) else {
                throw SifraError(sifra_last_error().map { String(cString: $0) } ?? "Could not start pairing.")
            }
            self.pointer = pointer
        }

        init(bytes: Data) throws {
            guard let pointer = bytes.withUnsafeBytes({
                sifra_pairing_start_bytes($0.bindMemory(to: UInt8.self).baseAddress, $0.count,
                    Self.now, UserDefaults.standard.bool(forKey: "hybridPairing"))
            }) else {
                throw SifraError(sifra_last_error().map { String(cString: $0) } ?? "Could not start pairing.")
            }
            self.pointer = pointer
        }

        deinit { sifra_pairing_free(pointer) }

        var request: String {
            guard let raw = sifra_pairing_request(pointer) else { return "" }
            defer { sifra_string_free(raw) }
            return String(cString: raw)
        }

        func accept(path: String, reply: String, deviceKey: Data) throws -> Session {
            let opened = path.withCString { path in
                reply.withCString { reply in
                    deviceKey.withUnsafeBytes {
                        sifra_pairing_accept_with_device_key(pointer, path, reply,
                            $0.bindMemory(to: UInt8.self).baseAddress, $0.count, Self.now)
                    }
                }
            }
            return try SifraCore.sessionResult(opened).get()
        }

        func accept(path: String, reply: String, password: String) throws -> Session {
            let opened = path.withCString { path in
                reply.withCString { reply in
                    password.withCString { sifra_pairing_accept(pointer, path, reply, $0, Self.now) }
                }
            }
            return try SifraCore.sessionResult(opened).get()
        }
    }

    static var sharesKeyArchive: Bool { localKeys }

    private static let localKeys: Bool = {
        let manager = FileManager.default
        let support = manager.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let group = manager.containerURL(forSecurityApplicationGroupIdentifier: AutoFillVault.group)
        let directoryName = "SifraLocalKeys"
        func archive(in folder: URL) throws -> URL {
            var directory = folder.appendingPathComponent(directoryName, isDirectory: true)
            try manager.createDirectory(at: directory, withIntermediateDirectories: true)
            var properties = URLResourceValues()
            properties.isExcludedFromBackup = true
            try directory.setResourceValues(properties)
            return directory.appendingPathComponent("vault-keys")
        }
        let original = support.appendingPathComponent(directoryName).appendingPathComponent("vault-keys")
        if let group {
            do {
                let shared = try archive(in: group)
                // Move the existing archive so a later password change leaves no stale private copy.
                if manager.fileExists(atPath: original.path), !manager.fileExists(atPath: shared.path) {
                    try manager.moveItem(at: original, to: shared)
                }
                shared.path.withCString(sifra_configure_key_file)
                return true
            } catch {
                // Keep using the private archive until shared storage can be prepared.
            }
        }
        let privateArchive = (try? archive(in: support)) ?? original
        privateArchive.path.withCString(sifra_configure_key_file)
        return false
    }()

    static func exists(path: String) -> Bool {
        path.withCString { sifra_vault_exists($0) }
    }

    static func looksLikeVault(_ data: Data) -> Bool {
        data.withUnsafeBytes { bytes in
            guard let base = bytes.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
            return sifra_bytes_look_like_vault(base, UInt(data.count))
        }
    }

    /// Returns an error message, or nil on success.
    static func create(path: String, password: String, words: String = "", preview: Bool = false) -> String? {
        _ = localKeys
        let raw = path.withCString { pathPointer in
            password.withCString { passwordPointer in
                words.withCString { sifra_vault_create(pathPointer, passwordPointer, preview, $0) }
            }
        }
        defer { sifra_string_free(raw) }
        guard let raw, let text = String(validatingUTF8: raw) else {
            return "The vault could not be created."
        }
        let envelope = try? SifraJSON.decoder.decode(Envelope<Empty>.self, from: Data(text.utf8))
        if envelope?.ok == true { return nil }
        return envelope?.error ?? "The vault could not be created."
    }

    static func unlock(path: String, password: String, words: String = "") -> Result<Session, SifraError> {
        _ = localKeys
        let pointer = path.withCString { pathPointer in
            password.withCString { passwordPointer in
                if words.isEmpty {
                    return sifra_vault_unlock(pathPointer, passwordPointer)
                }
                return words.withCString { sifra_vault_recover(pathPointer, passwordPointer, $0) }
            }
        }
        return sessionResult(pointer)
    }

    static func createFromEntries(path: String, words: String, entries: [Entry], key: Data? = nil,
                                  password: String = "") throws {
        _ = localKeys
        let json = try SifraJSON.encoder.encode(entries)
        func create(keyBytes: UnsafeRawBufferPointer?) -> UnsafeMutablePointer<CChar>? {
            path.withCString { path in
                words.withCString { words in
                    password.withCString { password in
                        json.withUnsafeBytes { bytes in
                            sifra_create_from_entries(path, words, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count,
                                                      keyBytes?.bindMemory(to: UInt8.self).baseAddress, keyBytes?.count ?? 0,
                                                      password)
                        }
                    }
                }
            }
        }
        let raw: UnsafeMutablePointer<CChar>?
        if let key { raw = key.withUnsafeBytes { create(keyBytes: $0) } }
        else { raw = create(keyBytes: nil) }
        guard let raw else { throw SifraError("Could not import the transferred credentials.") }
        defer { sifra_string_free(raw) }
        _ = try decode(raw, as: Bool.self).get()
    }

    static func createRegistered(path: String, using key: Data, importPath: String?, words: String) throws -> [String] {
        _ = localKeys
        let raw = key.withUnsafeBytes { bytes in
            path.withCString { path in
                let base = bytes.bindMemory(to: UInt8.self).baseAddress
                return words.withCString { phrase in
                    if let importPath {
                        return importPath.withCString { sifra_create_registered(base, bytes.count, path, $0, phrase) }
                    }
                    return sifra_create_registered(base, bytes.count, path, nil, phrase)
                }
            }
        }
        guard let raw else { throw SifraError("Could not create the vault.") }
        defer { sifra_string_free(raw) }
        return try decode(raw, as: [String].self).get()
    }

    private static func sessionResult(_ pointer: OpaquePointer?) -> Result<Session, SifraError> {
        guard let pointer else {
            let message = sifra_last_error().map { String(cString: $0) } ?? "Could not open the vault."
            return .failure(SifraError(message.isEmpty ? "Could not open the vault." : message))
        }
        return .success(Session(pointer))
    }

    static func entries(_ session: Session) -> Result<[Entry], SifraError> {
        session.withLock { pointer in
            guard let raw = sifra_vault_json(pointer) else { return .failure("The vault could not be read.") }
            defer { sifra_string_free(raw) }
            guard let text = String(validatingUTF8: raw),
                  let envelope = try? SifraJSON.decoder.decode(Envelope<Vault>.self, from: Data(text.utf8))
            else { return .failure("The vault contents could not be read.") }
            if envelope.ok, let vault = envelope.data { return .success(vault.entries) }
            return .failure(SifraError(envelope.error ?? "The vault contents could not be read."))
        }
    }

    static func vaultIdentity(_ bytes: Data) -> String? {
        let raw = bytes.withUnsafeBytes { sifra_vault_identity($0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
        defer { sifra_string_free(raw) }
        return raw.flatMap { String(validatingUTF8: $0) }
    }

    static func vaultIdentity(at url: URL) -> String? {
        try? readVaultIdentity(at: url)
    }

    static func readVaultIdentity(at url: URL) throws -> String? {
        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        guard let bytes = try input.read(upToCount: Int(sifra_vault_identity_prefix_size())) else { return nil }
        return vaultIdentity(bytes)
    }

    static func identity(_ session: Session) -> String? {
        session.withLock { pointer in
            let raw = sifra_session_identity(pointer)
            defer { sifra_string_free(raw) }
            return raw.flatMap { String(validatingUTF8: $0) }
        }
    }



    static func chooseCloudCopy(_ session: Session, remote: Data, useRemote: Bool) throws -> [Entry] {
        try session.withLock { pointer in
            let raw = remote.withUnsafeBytes {
                sifra_vault_choose_copy(pointer, $0.bindMemory(to: UInt8.self).baseAddress, $0.count, useRemote)
            }
            guard let raw else { throw SifraError("Could not save the cloud copy.") }
            defer { sifra_string_free(raw) }
            return try decode(raw, as: Vault.self).get().entries
        }
    }



    static func changePassword(current: String, replacement: String) throws -> Data {
        _ = localKeys
        let raw = current.withCString { current in
            replacement.withCString { sifra_change_archive_password(current, $0) }
        }
        guard let raw else { throw SifraError("Could not change the local master password.") }
        defer { sifra_string_free(raw) }
        let encoded = try decode(raw, as: String.self).get()
        guard let key = Data(base64Encoded: encoded), key.count == 32 else { throw SifraError("Invalid archive key.") }
        return key
    }

    static func retarget(_ session: Session, to path: String) -> String? {
        session.withLock { pointer in
            let raw = path.withCString { sifra_vault_retarget(pointer, $0) }
            defer { sifra_string_free(raw) }
            let envelope = raw.flatMap { String(validatingUTF8: $0) }
                .flatMap { try? SifraJSON.decoder.decode(Envelope<Empty>.self, from: Data($0.utf8)) }
            return envelope?.ok == true ? nil : (envelope?.error ?? "The exported vault could not be opened at its new location.")
        }
    }

    struct VaultProtection: Decodable {
        let recovery: Bool
    }

    static func protection(_ session: Session) -> VaultProtection? {
        session.withLock { pointer in
            guard let raw = sifra_vault_protection(pointer) else { return nil }
            defer { sifra_string_free(raw) }
            return try? decode(raw, as: VaultProtection.self).get()
        }
    }

    static func changeProtection(_ session: Session, words: String?, reuse: Bool, key: Data) throws {
        try session.withLock { pointer in
            try key.withUnsafeBytes { bytes in
                func call(_ phrase: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
                    sifra_vault_change_protection(pointer, phrase, reuse,
                        bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
                }
                let response = if let words { words.withCString { call($0) } } else { call(nil) }
                guard let response else { throw SifraError("Could not change vault protection.") }
                defer { sifra_string_free(response) }
                _ = try decode(response, as: Bool.self).get()
            }
        }
    }

    static func validateVaultHeader(_ bytes: Data) throws {
        let raw = bytes.withUnsafeBytes {
            sifra_vault_header_status($0.bindMemory(to: UInt8.self).baseAddress, $0.count)
        }
        guard let raw else { throw SifraError("Could not check the cloud vault.") }
        defer { sifra_string_free(raw) }
        _ = try decode(raw, as: Bool.self).get()
    }

    static func remoteKeyChanged(_ session: Session, bytes: Data) throws -> Bool {
        try session.withLock { pointer in
            let raw = bytes.withUnsafeBytes {
                sifra_vault_remote_key_changed(pointer, $0.bindMemory(to: UInt8.self).baseAddress, $0.count)
            }
            guard let raw else { throw SifraError("Could not check the cloud vault.") }
            defer { sifra_string_free(raw) }
            return try decode(raw, as: Bool.self).get()
        }
    }

    static func adoptRotated(_ session: Session, baseline: Data?, remote: Data, key: Data, readOnly: Bool,
                             words: String, pairing: Pairing?, reply: String) throws -> [Entry] {
        try session.withLock { pointer in
            let raw = (baseline ?? Data()).withUnsafeBytes { base in
                remote.withUnsafeBytes { cloud in
                    key.withUnsafeBytes { archive in
                        words.withCString { phrase in
                            reply.withCString { response in
                                sifra_vault_adopt_rotated(pointer, base.bindMemory(to: UInt8.self).baseAddress, base.count,
                                    cloud.bindMemory(to: UInt8.self).baseAddress, cloud.count,
                                    archive.bindMemory(to: UInt8.self).baseAddress, archive.count,
                                    readOnly, phrase, pairing?.pointer, response, Pairing.now)
                            }
                        }
                    }
                }
            }
            guard let raw else { throw SifraError("Could not recover the vault.") }
            defer { sifra_string_free(raw) }
            return try decode(raw, as: Vault.self).get().entries
        }
    }

    static func refresh(_ session: Session) -> Result<[Entry], SifraError> {
        session.withLock { pointer in
            let raw = sifra_vault_refresh(pointer)
            defer { sifra_string_free(raw) }
            guard let raw, let text = String(validatingUTF8: raw),
                  let envelope = try? SifraJSON.decoder.decode(Envelope<Vault>.self, from: Data(text.utf8))
            else { return .failure("The vault could not be refreshed.") }
            if envelope.ok, let vault = envelope.data { return .success(vault.entries) }
            return .failure(SifraError(envelope.error ?? "The vault could not be refreshed."))
        }
    }

    static func mergeRemote(_ session: Session, baseline: Data, remote: Data) -> Result<[Entry], SifraError> {
        session.withLock { pointer in
            let raw = baseline.withUnsafeBytes { base in
                remote.withUnsafeBytes { cloud in
                    sifra_vault_merge_remote(
                        pointer,
                        base.baseAddress?.assumingMemoryBound(to: UInt8.self), base.count,
                        cloud.baseAddress?.assumingMemoryBound(to: UInt8.self), cloud.count
                    )
                }
            }
            defer { sifra_string_free(raw) }
            guard let raw, let text = String(validatingUTF8: raw),
                  let envelope = try? SifraJSON.decoder.decode(Envelope<Vault>.self, from: Data(text.utf8))
            else { return .failure("The cloud copies could not be merged.") }
            if envelope.ok, let vault = envelope.data { return .success(vault.entries) }
            return .failure(SifraError(envelope.error ?? "The cloud copies could not be merged."))
        }
    }

    static func blankEntry() -> Entry? {
        guard let raw = sifra_entry_blank() else { return nil }
        defer { sifra_string_free(raw) }
        guard let text = String(validatingUTF8: raw),
              let envelope = try? SifraJSON.decoder.decode(Envelope<Entry>.self, from: Data(text.utf8)),
              let entry = envelope.data
        else { return nil }
        return entry
    }

    static func duplicate(_ entry: Entry, includeValues: Bool) -> Result<Entry, SifraError> {
        guard let json = SifraJSON.string(entry),
              let raw = json.withCString({ sifra_entry_duplicate($0, includeValues) }) else {
            return .failure("That entry could not be duplicated.")
        }
        defer { sifra_string_free(raw) }
        return decode(raw, as: Entry.self)
    }

    static func save(_ entry: Entry, in session: Session) -> Result<Entry, SifraError> {
        guard let json = SifraJSON.string(entry) else {
            return .failure("That entry could not be prepared.")
        }
        return session.withLock { pointer in
            let raw = json.withCString { sifra_entry_save(pointer, $0) }
            guard let raw else { return .failure("That entry could not be saved.") }
            defer { sifra_string_free(raw) }
            return decode(raw, as: Entry.self)
        }
    }

    static func move(ids: [String], from source: Session, to destination: Session) throws {
        guard let selection = SifraJSON.string(ids) else { throw SifraError("Invalid entry selection.") }
        try source.withLock { sourcePointer in
            try destination.withLock { destinationPointer in
                let raw = selection.withCString { sifra_entries_move(sourcePointer, destinationPointer, $0) }
                guard let raw else { throw SifraError("The selected entries could not be moved.") }
                defer { sifra_string_free(raw) }
                _ = try decode(raw, as: Empty.self).get()
            }
        }
    }

    static func delete(ids: [String], in session: Session) throws {
        guard let selection = SifraJSON.string(ids) else { throw SifraError("Invalid entry selection.") }
        try session.withLock { pointer in
            let raw = selection.withCString { sifra_entries_delete(pointer, $0) }
            guard let raw else { throw SifraError("The selected entries could not be moved to Trash.") }
            defer { sifra_string_free(raw) }
            _ = try decode(raw, as: Empty.self).get()
        }
    }

    struct TrashItem: Decodable, Identifiable {
        let id: String
        let title: String
    }

    struct TrashContents: Decodable {
        let items: [TrashItem]
        let unreadable: Int
    }

    static func trashItems(in session: Session) throws -> TrashContents {
        try session.withLock { pointer in
            guard let raw = sifra_trash_entries(pointer) else { throw SifraError("Could not read Trash.") }
            defer { sifra_string_free(raw) }
            return try decode(raw, as: TrashContents.self).get()
        }
    }

    static func updateTrash(id: String, in session: Session, restore: Bool) throws -> String? {
        struct Outcome: Decodable { let warning: String? }
        return try session.withLock { pointer in
            guard let raw = id.withCString({ sifra_trash_update(pointer, $0, restore) }) else {
                throw SifraError("Could not update Trash.")
            }
            defer { sifra_string_free(raw) }
            return try decode(raw, as: Outcome.self).get().warning
        }
    }

    static func emptyTrash(in session: Session, readable: Int, unreadable: Int) throws {
        try session.withLock { pointer in
            guard let raw = sifra_trash_empty(pointer, readable, unreadable) else {
                throw SifraError("Could not empty Trash.")
            }
            defer { sifra_string_free(raw) }
            _ = try decode(raw, as: Bool.self).get()
        }
    }

    static func clearTrash(vaultID: String) {
        _ = vaultID.withCString { sifra_trash_clear($0) }
    }

    static func nerdText(for entry: Entry) -> Result<String, SifraError> {
        guard let json = SifraJSON.string(entry) else {
            return .failure("That entry could not be prepared.")
        }
        let raw = json.withCString { sifra_nerd_format($0) }
        guard let raw else { return .failure("The text could not be prepared.") }
        defer { sifra_string_free(raw) }
        return decode(raw, as: String.self)
    }

    static func entry(fromNerd text: String, previous: Entry) -> Result<Entry, SifraError> {
        guard let json = SifraJSON.string(previous) else {
            return .failure("That entry could not be prepared.")
        }
        let raw = text.withCString { textPointer in
            json.withCString { previousPointer in
                sifra_nerd_parse(textPointer, previousPointer)
            }
        }
        guard let raw else { return .failure("The text could not be read.") }
        defer { sifra_string_free(raw) }
        return decode(raw, as: Entry.self)
    }

    private static func decode<T: Decodable>(_ raw: UnsafeMutablePointer<CChar>, as type: T.Type) -> Result<T, SifraError> {
        guard let text = String(validatingUTF8: raw) else {
            return .failure("The answer could not be read.")
        }
        guard let envelope = try? SifraJSON.decoder.decode(Envelope<T>.self, from: Data(text.utf8)) else {
            return .failure("The answer could not be read.")
        }
        if envelope.ok, let data = envelope.data { return .success(data) }
        return .failure(SifraError(envelope.error ?? "Something went wrong."))
    }

    struct Empty: Codable {}
}

extension SifraCore {
    static let backupLimit = 64 * 1024 * 1024

    nonisolated static func createBackup(_ json: Data, archiveKey: Data, password: String) throws -> Data {
        guard !password.utf8.contains(0) else { throw SifraError("Invalid backup passphrase.") }
        let raw = json.withUnsafeBytes { json in
            archiveKey.withUnsafeBytes { key in
                password.withCString {
                    sifra_create_backup(json.bindMemory(to: UInt8.self).baseAddress, json.count,
                                       key.bindMemory(to: UInt8.self).baseAddress, key.count, $0)
                }
            }
        }
        guard let raw else { throw SifraError("Could not create the backup.") }
        defer { sifra_string_free(raw) }
        return try decode(raw, as: Data.self).get()
    }

    nonisolated static func restoreBackup<T: Decodable>(_ data: Data, password: String, directory: URL,
                                                        as type: T.Type) throws -> T {
        _ = localKeys
        guard !password.utf8.contains(0) else { throw SifraError("Invalid backup passphrase.") }
        let raw = data.withUnsafeBytes { bytes in
            password.withCString { password in
                directory.path.withCString {
                    sifra_restore_backup(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, password, $0)
                }
            }
        }
        guard let raw else { throw SifraError("Could not restore the backup.") }
        defer { sifra_string_free(raw) }
        return try decode(raw, as: type).get()
    }
}

struct TotpReading: Decodable {
    let code: String
    let remaining: UInt64

    static func read(_ value: String, at date: Date = .now, validateOnly: Bool = false) -> Self? {
        let now = UInt64(max(0, date.timeIntervalSince1970))
        let raw = value.withCString { sifra_totp($0, now, validateOnly) }
        defer { sifra_string_free(raw) }
        guard let raw, let json = String(validatingUTF8: raw),
              let envelope = try? SifraJSON.decoder.decode(SifraCore.Envelope<Self>.self, from: Data(json.utf8)),
              envelope.ok else { return nil }
        return envelope.data
    }
}
