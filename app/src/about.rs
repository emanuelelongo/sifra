#[derive(serde::Serialize)]
pub(crate) struct Algorithm {
    pub title: &'static str,
    pub detail: &'static str,
}

pub(crate) const ALGORITHMS: &[Algorithm] = &[
    Algorithm {
        title: "Vaults and local data",
        detail: "AES-256-GCM encrypts vaults, the local key archive, encrypted backups, trash, and audit progress. Vault encryption uses a fresh 96-bit nonce and a 128-bit authentication tag.",
    },
    Algorithm {
        title: "Master password and backup password",
        detail: "Argon2id v1.3 derives a 256-bit key using a random 128-bit salt, 64 MiB of memory, three passes, and one lane.",
    },
    Algorithm {
        title: "Recovery Words",
        detail: "BIP-39 encodes 256 bits of random entropy as 24 words. HKDF-SHA-256 derives a wrapping key for each vault, and AES-256-GCM wraps the vault key.",
    },
    Algorithm {
        title: "Device pairing",
        detail: if crate::pairing::XWING_AVAILABLE {
            "HPKE uses X25519 by default, with HKDF-SHA-256 and AES-256-GCM. The experimental X-Wing option combines X25519 with ML-KEM-768."
        } else {
            "HPKE uses X25519 with HKDF-SHA-256 and AES-256-GCM."
        },
    },
    Algorithm {
        title: "Passkeys",
        detail: "iOS and Android passkeys use WebAuthn ES256 (ECDSA on P-256 with SHA-256).",
    },
    Algorithm {
        title: "One-time codes",
        detail: "TOTP supports HMAC-SHA-1, HMAC-SHA-256, and HMAC-SHA-512.",
    },
    Algorithm {
        title: "Password generator and audit",
        detail: "The generator uses ChaCha12 seeded by the operating system. Strength estimates and reuse checks run locally. The optional Pwned Passwords check sends the first five hexadecimal characters of the SHA-1 hash and checks the rest locally.",
    },
    Algorithm {
        title: "Cloud authentication",
        detail: "Dropbox OAuth uses PKCE with SHA-256 (S256). S3-compatible requests use AWS Signature Version 4 with HMAC-SHA-256.",
    },
    Algorithm {
        title: "Android device protection",
        detail: "AES-256-GCM keys in Android Keystore protect the biometric unlock key and stored cloud credentials.",
    },
    Algorithm {
        title: "iOS device protection",
        detail: "Sifra stores unlock keys and cloud credentials in the iOS Keychain on this device. Unlock keys require a device passcode to be set. With a master password, biometric unlock uses the enrolled Face ID or Touch ID. Without a master password, Sifra uses the device passcode and can also allow Face ID or Touch ID. Cloud credentials become available after the first device unlock following a restart.",
    },
    Algorithm {
        title: "Browser integration",
        detail: "SHA-256 derives the Chromium extension identifier and checks that login fields match the captured form before saving.",
    },
];
