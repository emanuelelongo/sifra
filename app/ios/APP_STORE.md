# Sifra on the App Store

## English listing

| Field | Value |
| --- | --- |
| Name | Sifra Password Manager |
| Subtitle | Passwords, passkeys & codes |
| Primary category | Productivity |
| Version | 0.1.0 |
| Keywords | password manager,autofill,authenticator,2fa,totp,vault,offline,backup |
| Support URL | https://sifra.0x7f.it/support/ |
| Privacy policy URL | https://sifra.0x7f.it/privacy/ |
| Marketing URL | https://sifra.0x7f.it/ |

### Description

Sifra keeps your passwords, passkeys and one-time codes together in encrypted vaults. Start with a vault on your iPhone or iPad. You can use Sifra without creating an account and choose whether to sync a vault with your own storage.

- Use Password AutoFill in apps and websites. Save and use passkeys and fill one-time codes.
- Browse one-time codes in one place. Use Password Audit to find weak and reused passwords, with an optional check for compromised passwords.
- Organize entries with tags and custom fields. Use Nerd Mode to edit an entry as text.
- Keep separate vaults for personal use, work or sharing. Sync with Dropbox, iCloud or an S3-compatible service, or keep a vault on the device.
- Make encrypted backups, recover a vault with 24 Recovery Words, or share access with another device through QR pairing.

The source code and user guide are available on the Sifra website.

## App Review notes

Sifra has no sign-in of its own. In a fresh installation, create a local vault and complete the protection setup. Create an entry with a username, password and a website.

To try AutoFill, enable Sifra in **Settings → General → AutoFill & Passwords** on iOS. In Sifra, open **Vault settings**, select the vault and enable **Use in Password AutoFill**. For a live test, open [Sifra Login Test](https://test-sifra-login.0x7f.it/?flow=passkey) in Safari and create a disposable test account. Use the same username and password in the Sifra entry. While signed in on the test site, tap **Register passkey** and choose Sifra in the system prompt. Sign out and use **Use passkey** to verify sign-in. Registration and sign-in can be tested on one iPhone or iPad. Cloud sync is optional and requires a separate account with the selected provider.

## Release preparation

- Export with `app/ios/tools/upload-testflight.sh BUILD_NUMBER --export-only` from the repository root. The script verifies that the iOS app and the AutoFill extension use the requested build number and exclude experimental X-Wing code. Apple distribution builds use X25519 for pairing.
- Use screenshots from the actual app for iPhone with Dynamic Island (medium display) and iPad 13-inch. Capture the vault list, entry detail and Nerd Mode with sample data. [Apple screenshot specifications](https://developer.apple.com/help/app-store-connect/reference/app-information/screenshot-specifications/)
- Complete the age-rating questionnaire, select availability and pricing, and enter the reviewer contact details in App Store Connect. Keep these decisions with the account holder.
- Review App Privacy answers against the exact submitted build. Sifra has no account requirement. Optional sync sends encrypted vaults and sync metadata to the user's chosen storage service. Compromised-password checks and website icon downloads have separate network behavior documented in the privacy policy. [Apple App Privacy guidance](https://developer.apple.com/help/app-store-connect/reference/app-information/app-privacy)
- Complete the export compliance questions for the actual build and distribution territories. The current distribution plan excludes France. [Apple encryption documentation](https://developer.apple.com/help/app-store-connect/reference/app-information/export-compliance-documentation-for-encryption/)
