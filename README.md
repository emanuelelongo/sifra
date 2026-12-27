# Sifra

**Own your own passwords.**

Sifra is a source-available password manager for **macOS**, **Windows**, **Linux**, **iOS**, and **Android** (see [development status](#development-status)).

It can work offline or sync across multiple devices through **Dropbox**, **S3-compatible** storage, or **iCloud**.

There is **no proprietary cloud** involved and **no subscription** to pay for pro features.  
The iPhone and iPad app is a one-time purchase. A one-time purchase is also planned for the official Android store build. You can build Sifra and its browser extensions from this repository for free.

**Passwords**, **One-Time Codes (TOTP)** and **Passkeys** are fully supported and synchronized across devices.  
You can organize them into **multiple vaults** with different settings and **safely share vaults** with others through your chosen cloud provider.

Sifra’s default theme has a **retro** look inspired by CRT monitors. You can switch themes in Settings.

![The same demo vault in Sifra on macOS and iPhone.](docs/screenshots/vault-overview.png)

## Features

- **Encrypted vaults** with independent [sync and sharing](#sync-and-sharing) settings
- **[Modern cryptography](#encryption-and-recovery)** with AES-256-GCM for vault encryption and Argon2id for key derivation from the master password
- **Custom fields and sections** for organizing entries, with optional text editing in *Nerd mode*
- **AutoFill** for both passwords and one-time codes
- **Passkeys** for signing in to apps and websites
- **Biometric unlock**
- **Password generator and audit** with strength estimates and optional breach checks
- **Import** from 1Password, Bitwarden, Apple Passwords, NordPass, Keeper, Proton Pass, LastPass, Enpass, and Password Safe
- **Export** to JSON or an encrypted backup

<img src="docs/screenshots/ios-entry.png" width="330" alt="The entry editor with custom fields grouped into sections.">

## Password Audit

Sifra checks saved passwords locally for **weak** and **reused** values.  
If you enable **Check compromised passwords** in a vault's security settings, Sifra periodically checks saved passwords against **known data breaches**.

**Your passwords always stay on your device during the check.** To search known breach data, Sifra computes each password's SHA-1 hash locally and sends only the first five hexadecimal characters to [Have I Been Pwned][pwned-passwords] over HTTPS. It then checks the returned matches against the rest of the hash **on your device**.

<img src="docs/screenshots/ios-password-audit.png" width="330" alt="Password Audit with sample entries flagged for compromised, weak and reused passwords.">

## Sync and sharing

Each vault syncs directly with the storage account you choose.

See the [privacy policy](docs/privacy.md) for what Sifra shares with storage providers and how to disconnect access.

### Supported cloud providers

- **Dropbox** — Choose **App folder** to limit Sifra’s access to its own folder, or **Full Dropbox** if you want to select any folder, for example a shared one.
- **Amazon S3 and S3-compatible services** — Choose a bucket and an AWS region or specify a custom endpoint to use an S3-compatible service.
- **iCloud** — Available on Apple devices.

### Sharing a vault

Sharing a vault with someone takes two steps. First, share access to the cloud location containing the vault. Then share the vault's decryption key.

#### 1. Share the encrypted file

- **Dropbox** — Save the vault in a shared folder. Each participant selects **Full Dropbox** in Sifra and opens the vault from that folder.
- **Amazon S3 and compatible services** — Store the vault in a bucket accessible to all participants. Each person opens the same vault file in Sifra.
- **iCloud** — In **Storage & sync**, invite the recipient’s Apple Account and choose read-only or edit access. The recipient opens the invitation link to add the vault to Sifra. They can also paste it under **Open vault → iCloud → Join shared vault**.

#### 2. Unlock the vault on each new device

Sifra generates a unique key for each vault. A new device can obtain that key in either of two ways.

- **Device pairing** — An authorized device transfers the vault key to the new device through an encrypted exchange using two QR codes. The Recovery Words stay private.
- **Recovery Words** — The recipient enters the vault’s Recovery Words. Sifra uses them to decrypt a protected copy of the vault key stored inside the file.

Sifra stores the key on the recipient’s device. Each person can then unlock Sifra with their own master password or biometrics. [Encryption and recovery](#encryption-and-recovery)

**New device** · Show the pairing request QR code under **Get access from another device**.

<img src="docs/screenshots/pairing-request.png" width="330" alt="Sifra on iPhone displaying the pairing request QR code.">

**Authorized device** · Load the request and show the reply QR code under **Share vault access**.

![Sifra on macOS displaying the encrypted vault access QR code for a demo vault.](docs/screenshots/pairing-reply.png)

### Supporting other cloud providers

More cloud providers could be supported in the future but only only providers whose APIs support safe concurrent edits to the same file can be considered. A provider must identify the current version of the vault and accept an upload only if that version is still current. Dropbox and iCloud use _revisions_ for this. On S3-compatible services, Sifra uses conditional writes.

There is also a plan to build a lightweight server you can host yourself to sync encrypted vaults across your devices and share them with others.

## Encryption and recovery

**Vault encryption.** The desktop and mobile apps share the same Rust vault implementation. Sifra encrypts each vault on the device with AES-256-GCM and a randomly generated 256-bit key. Storage providers can see file metadata such as size and access times.

**Device unlock.** Each device stores its vault keys in a local archive. When a master password is configured, Sifra uses Argon2id to derive the archive key. Changing the master password affects only that device. iPhone, iPad, Android 11 or later and [Mac builds with Keychain access](app/chrome/README.md#macos-keychain-signing) can also use device authentication.

**Recovery Words.** Sifra generates 24 Recovery Words for each new vault. Anyone with the words and a copy of the encrypted vault can open it. Store the words separately and keep a backup of the vault file. Recovery with the words requires a copy of the encrypted vault file.

**Device pairing.** Open a copy of the encrypted vault on the new device and select **Get access from another device**. On the authorized device, select **Share vault access** for the same vault. The two devices exchange QR codes to transfer the vault key offline. Each device retains its own unlock settings.

**Encrypted backups.** A backup includes local-only vaults and their keys. For cloud vaults, Sifra syncs changes before saving connection settings without credentials. Restore the backup on an empty installation using the backup passphrase. To reopen cloud vaults, reconnect the storage accounts and use Recovery Words or device pairing.

## Crypto agility

### Evolving standards

The vault header identifies the encryption suite and recovery profile used by that vault. This lets Sifra add support for new algorithms as standards evolve.

### Key rotation

In **Vault settings → Vault security**, **Rotate vault key** re-encrypts the vault with a fresh random key. If recovery is enabled, you can keep your current Recovery Words or generate a new set of 24.

After the updated vault syncs, use the current Recovery Words or pair with a device that can open the vault to regain access on other devices. When a last synchronized copy is available, Sifra can merge local edits during recovery. Copies saved before rotation still open with the key or Recovery Words that originally protected them.

### Post-quantum cryptography

Device pairing uses X25519, the established standard for key agreement, by default. It is already known that a sufficiently powerful quantum computer will break this form of key exchange one day. For this reason, Sifra already implements the alternative [X-Wing][x-wing] option, which combines X25519 and [ML-KEM-768][ml-kem].
X-Wing is experimental and currently disabled in iPhone and iPad builds prepared for TestFlight or the App Store. These builds use X25519 for pairing. GitHub builds retain the experimental option.

## Development status

Sifra is actively developed on **macOS** and **iOS**. Mac and iPhone are the reference devices for development and receive the most thorough testing.

- **Linux** is tested regularly once changes are stable on macOS.
- **iPad** is tested after the initial testing on iPhone.
- **Windows** shares nearly all its code with macOS and Linux. Testing on Windows is still limited.
- **Android** is in early development.

Both built-in Dropbox registrations accept additional users in development mode. Production approval is pending.

**iCloud** sync is supported on iPhone, iPad and Mac. On macOS, it requires a signed build with a provisioning profile that grants CloudKit access to Sifra’s container. See [iCloud on macOS](#icloud-on-macos).

**S3** sync supports Amazon S3 and compatible services using your own bucket and credentials. Sifra checks that the endpoint enforces conditional writes before enabling automatic uploads.

## Downloads

Get Sifra for iPhone and iPad on the [App Store](https://apps.apple.com/app/id6846268804). Find packaged builds and checksums in [GitHub Releases](https://github.com/emanuelelongo/sifra/releases). See the [download and installation notes](docs/downloads.md) for platform and signing requirements.

## Build from source

Install Rust and [Task](https://taskfile.dev/). Run the following commands from the repository root.

| Command | Description |
| --- | --- |
| `task desktop:run` | Run the desktop app. |
| `task test` | Run the desktop and iOS Rust core tests. |

### iCloud on macOS

For iCloud sync on macOS, use `task package:macos` with a provisioning profile that grants CloudKit access to `iCloud.com.sifra.vault`. The [macOS signing instructions](app/chrome/README.md#macos-keychain-signing) explain how to configure the signing identity and profile.

### iPhone and iPad

Use `task ios:sim:build` with Xcode on an Apple silicon Mac to build for the simulator. For a physical device with Password AutoFill, select the **Sifra-AutoFill** scheme in [the Xcode project](app/ios/Sifra.xcodeproj) and choose your signing team. You can also use `task ios:device:install DEVICE="Your iPhone Name"`. On the device, enable Sifra in **Settings → General → AutoFill & Passwords**, then turn on **Use in Password AutoFill** for each vault you want to use.

For TestFlight or App Store distribution, sign in to Xcode with the release team's account and run `app/ios/tools/upload-testflight.sh BUILD_NUMBER` with a build number higher than the last one uploaded. The script builds the app and its AutoFill extension with `SIFRA_XWING=NO` and verifies that both binaries exclude experimental X-Wing code. Add `--export-only` to prepare a signed package locally. See the [App Store submission notes](app/ios/APP_STORE.md) for the store listing and review instructions.

In App Store Connect, declare standard encryption implemented outside Apple's operating system. For the current distribution plan, answer **No** when asked whether Sifra will be distributed in France. Review [Apple's encryption documentation requirements](https://developer.apple.com/help/app-store-connect/reference/app-information/export-compliance-documentation-for-encryption/) if the distribution plan or the app's cryptography changes.

### Android

Install JDK 17, Android SDK Platform 36, Build Tools 35.0.0, NDK 28.2.13676358 and Platform Tools. Then run the following commands.

```sh
rustup target add aarch64-linux-android
task android:build
```

The debug APK is written to `app/android/build/sifra-debug.apk`. You can install it manually on ARM64 devices running Android 9 or later, or run `task android:device:install` with the phone connected and USB debugging enabled.

See the [Taskfile](Taskfile.yml) for the other build targets and the [login test site](tools/sifra-login-test/README.md) for testing AutoFill with demo credentials.

## Future development

Features under consideration include the following.

- An optional self-hosted server for syncing encrypted vaults.
- Sync with Google Drive, OneDrive and WebDAV services such as Nextcloud.
- Decoy unlock using a separate password and a vault with dummy credentials, with an optional alert to a trusted contact.
- Passkey creation and sign-in through the desktop browser extensions.

## License

Sifra’s full source code is available under the [Apache License 2.0 with Commons Clause v1.0](LICENSE). You can use, build, modify, and share Sifra for free under those terms. Companies can also use and distribute it internally to their employees.

The Commons Clause restricts third parties from charging for products or services whose value derives entirely or substantially from Sifra’s functionality. This applies to rebranded or redesigned copies that meet the same test. The rights holder may sell official builds through app stores.

Third-party components retain their own licenses and notices, including [Inter](app/assets/Inter-LICENSE.txt), [IBM Plex Mono](app/assets/plex-mono/LICENSE.txt), and [ZXing](app/android/assets/licenses/ZXing.txt).

[pwned-passwords]: https://haveibeenpwned.com/API/v3#SearchingPwnedPasswordsByRange
[x-wing]: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
[ml-kem]: https://csrc.nist.gov/pubs/fips/203/final
