import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum BiometricVaultAccess {
    private static let service = "com.sifra.vault.unlock-key"
    static let deviceUnlockScope = URL(fileURLWithPath: "/Sifra/DeviceUnlock")

    static var hasSharedDeviceUnlock: Bool {
        sharedDefaults?.bool(forKey: enabledMarker(for: deviceUnlockScope)) == true
    }

    static var automaticDeviceUnlockID: String? {
        get { sharedDefaults?.string(forKey: "automaticDeviceUnlockID") }
        set { sharedDefaults?.set(newValue, forKey: "automaticDeviceUnlockID") }
    }

    private static var sharedDefaults: UserDefaults? {
        SifraCore.sharesKeyArchive ? UserDefaults(suiteName: AutoFillVault.group) : nil
    }

    private static func deviceQuery(id: String, shared: Bool = SifraCore.sharesKeyArchive) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.sifra.vault.keychain-only",
            kSecAttrAccount as String: id,
        ]
        if shared {
            query[kSecAttrAccessGroup as String] = AutoFillVault.group
        }
        return query
    }

    static func createDeviceKey(id: String, biometrics: Bool) throws {
        var key = Data(count: 32)
        let random = key.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!) }
        guard random == errSecSuccess else { throw BiometricError.keychain(random) }
        try storeDeviceKey(key, id: id, biometrics: biometrics)
    }

    private static func storeDeviceKey(_ key: Data, id: String, biometrics: Bool) throws {
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                           biometrics ? .userPresence : .devicePasscode, nil) else { throw BiometricError.unavailable }
        var item = deviceQuery(id: id)
        item[kSecValueData as String] = key
        item[kSecAttrAccessControl as String] = access
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw BiometricError.keychain(status) }
    }

    static func readDeviceKey(id: String) throws -> Data {
        try readDeviceKey(query: deviceQuery(id: id))
    }

    static func readAndShareDeviceKey(id: String, biometrics: Bool) throws -> Data {
        do {
            return try readDeviceKey(id: id)
        } catch BiometricError.keychain(let status) where status == errSecItemNotFound && SifraCore.sharesKeyArchive {
            let key = try readDeviceKey(query: deviceQuery(id: id, shared: false))
            guard SifraCore.verifyDeviceKey(key) else { throw BiometricError.invalidCredential }
            do { try storeDeviceKey(key, id: id, biometrics: biometrics) }
            catch BiometricError.keychain(let status) where status == errSecDuplicateItem { }
            return key
        }
    }

    private static func readDeviceKey(query base: [String: Any]) throws -> Data {
        let context = LAContext()
        context.localizedReason = "Unlock Sifra on this device"
        defer { context.invalidate() }
        var query = base
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = context
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecUserCanceled { throw BiometricError.cancelled }
        guard status == errSecSuccess else { throw BiometricError.keychain(status) }
        guard let key = item as? Data, key.count == 32 else { throw BiometricError.invalidCredential }
        return key
    }

    static func deleteDeviceKey(id: String) {
        SecItemDelete(deviceQuery(id: id) as CFDictionary)
    }

    static var canConfirmDeletion: Bool {
        deletionAccessControl() != nil && LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
    }

    static func confirmVaultManagement(reason: String) async throws -> Bool {
        guard let access = deletionAccessControl() else { throw BiometricError.unavailable }
        do {
            return try await LAContext().evaluateAccessControl(access, operation: .useItem,
                                                               localizedReason: reason)
        } catch let error as LAError where [.userCancel, .appCancel, .systemCancel].contains(error.code) {
            return false
        }
    }

    private static func deletionAccessControl() -> SecAccessControl? {
        SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .devicePasscode, nil)
    }

    static var biometryName: String? {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            return nil
        }
        switch context.biometryType {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        default: return nil
        }
    }

    static func hasCredential(for vaultURL: URL) -> Bool {
        let marker = enabledMarker(for: vaultURL)
        if UserDefaults.standard.bool(forKey: marker) { return true }

        var query = baseQuery(for: vaultURL)
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUISkip
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        // Items protected by biometry may refuse an unauthenticated attributes
        // query even though the item is present. In that case keep the unlock
        // option visible; the real read will request Face ID or Touch ID.
        let found = status == errSecSuccess || status == errSecInteractionNotAllowed
        if found { UserDefaults.standard.set(true, forKey: marker) }
        return found
    }

    static func store(key: Data, for vaultURL: URL) throws {
        let context = LAContext()
        var authError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError) else {
            throw authError ?? BiometricError.unavailable
        }
        let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            .biometryCurrentSet,
            nil
        )
        guard let access else { throw BiometricError.unavailable }

        let defaults = vaultURL == deviceUnlockScope ? sharedDefaults : nil
        let query = baseQuery(for: vaultURL, shared: defaults != nil)
        let deleteStatus = SecItemDelete(query as CFDictionary)
        guard deleteStatus == errSecSuccess || deleteStatus == errSecItemNotFound else {
            throw BiometricError.keychain(deleteStatus)
        }
        defaults?.removeObject(forKey: enabledMarker(for: vaultURL))
        var item = query
        item[kSecValueData as String] = key
        item[kSecAttrAccessControl as String] = access
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw BiometricError.keychain(status) }
        UserDefaults.standard.set(true, forKey: enabledMarker(for: vaultURL))
        defaults?.set(true, forKey: enabledMarker(for: vaultURL))
    }

    static func key(for vaultURL: URL, sharedOnly: Bool = false) async throws -> Data? {
        guard biometryName != nil else { throw BiometricError.unavailable }
        let context = LAContext()
        context.localizedReason = "Unlock your Sifra vault"
        context.localizedFallbackTitle = ""
        do {
            guard try await context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics,
                localizedReason: "Unlock your Sifra vault"
            ) else { throw BiometricError.cancelled }
        } catch let error as LAError where [.userCancel, .appCancel, .systemCancel, .userFallback].contains(error.code) {
            throw BiometricError.cancelled
        }
        if vaultURL == deviceUnlockScope, sharedDefaults != nil,
           let key = try readBiometricKey(for: vaultURL, shared: true, context: context) {
            return key
        }
        guard !sharedOnly else { return nil }
        return try readBiometricKey(for: vaultURL, shared: false, context: context)
    }

    private static func readBiometricKey(for vaultURL: URL, shared: Bool, context: LAContext) throws -> Data? {
        var query = baseQuery(for: vaultURL, shared: shared)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = context
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw BiometricError.keychain(status) }
        guard let data = result as? Data, data.count == 32 else {
            throw BiometricError.invalidCredential
        }
        return data
    }

    static func remove(for vaultURL: URL) throws {
        if vaultURL == deviceUnlockScope, let defaults = sharedDefaults {
            let status = SecItemDelete(baseQuery(for: vaultURL, shared: true) as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw BiometricError.keychain(status)
            }
            defaults.removeObject(forKey: enabledMarker(for: vaultURL))
        }
        let status = SecItemDelete(baseQuery(for: vaultURL) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw BiometricError.keychain(status)
        }
        UserDefaults.standard.removeObject(forKey: enabledMarker(for: vaultURL))
    }

    private static func enabledMarker(for vaultURL: URL) -> String {
        "com.sifra.vault.biometric-key-enabled.\(vaultAccount(for: vaultURL))"
    }

    private static func vaultAccount(for vaultURL: URL) -> String {
        let path = vaultURL.standardizedFileURL.path
        return SHA256.hash(data: Data(path.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private static func baseQuery(for vaultURL: URL, shared: Bool = false) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: vaultAccount(for: vaultURL),
        ]
        if shared { query[kSecAttrAccessGroup as String] = AutoFillVault.group }
        return query
    }
}

enum BiometricError: LocalizedError {
    case unavailable
    case invalidCredential
    case cancelled
    case keychain(OSStatus)

    var errorDescription: String? {
        switch self {
        case .unavailable: return "System authentication is unavailable."
        case .invalidCredential: return "The saved vault credential could not be read."
        case .cancelled: return nil
        case .keychain(let status): return "Could not access the biometric credential (Keychain error \(status))."
        }
    }
}
