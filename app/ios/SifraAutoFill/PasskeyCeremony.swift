import AuthenticationServices
import CryptoKit
import Foundation

/// WebAuthn ES256 with no attestation statement or signature counter.
enum PasskeyCeremony {
    // AuthenticationServices requires both backup flags for passkeys in portable vaults.
    private static let verifiedVaultFlags: UInt8 = 0x01 | 0x04 | 0x08 | 0x10 // UP, UV, BE, BS

    static func register(
        _ request: ASPasskeyCredentialRequest,
        identity: ASPasskeyCredentialIdentity
    ) throws -> (VaultPasskey, ASPasskeyRegistrationCredential) {
        let key = P256.Signing.PrivateKey()
        var id = Data(count: 32)
        let status = id.withUnsafeMutableBytes { buffer in
            SecRandomCopyBytes(kSecRandomDefault, buffer.count, buffer.baseAddress!)
        }
        guard status == errSecSuccess else { throw SifraError("Could not create a passkey identifier.") }
        let record = VaultPasskey(
            credential_id: id,
            relying_party: identity.relyingPartyIdentifier,
            user_name: identity.userName,
            user_handle: identity.userHandle,
            private_key: key.rawRepresentation
        )
        let point = key.publicKey.x963Representation
        // COSE map {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}.
        var cose = Data([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 32])
        cose.append(point[1..<33])
        cose.append(contentsOf: [0x22, 0x58, 32])
        cose.append(point[33..<65])

        var authData = authenticatorData(domain: record.relying_party, flags: verifiedVaultFlags | 0x40)
        authData.append(Data(repeating: 0, count: 16)) // AAGUID for none attestation.
        authData.append(contentsOf: [0, UInt8(id.count)])
        authData.append(id)
        authData.append(cose)

        var attestation = Data([0xa3])
        attestation.append(cborText("fmt"))
        attestation.append(cborText("none"))
        attestation.append(cborText("attStmt"))
        attestation.append(0xa0)
        attestation.append(cborText("authData"))
        attestation.append(contentsOf: [0x58, UInt8(authData.count)])
        attestation.append(authData)

        return (record, ASPasskeyRegistrationCredential(
            relyingParty: record.relying_party, clientDataHash: request.clientDataHash,
            credentialID: id, attestationObject: attestation
        ))
    }

    static func assertion(for passkey: VaultPasskey, hash: Data) throws -> ASPasskeyAssertionCredential {
        guard hash.count == 32 else { throw SifraError("Invalid sign-in request.") }
        let key = try P256.Signing.PrivateKey(rawRepresentation: passkey.private_key)
        let authData = authenticatorData(domain: passkey.relying_party, flags: verifiedVaultFlags)
        let signature = try key.signature(for: authData + hash)
        return ASPasskeyAssertionCredential(
            userHandle: passkey.user_handle, relyingParty: passkey.relying_party,
            signature: signature.derRepresentation, clientDataHash: hash,
            authenticatorData: authData, credentialID: passkey.id
        )
    }

    private static func authenticatorData(domain: String, flags: UInt8) -> Data {
        Data(SHA256.hash(data: Data(domain.utf8))) + Data([flags, 0, 0, 0, 0])
    }

    private static func cborText(_ text: String) -> Data {
        Data([0x60 + UInt8(text.utf8.count)]) + Data(text.utf8)
    }
}
