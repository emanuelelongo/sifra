### Downloads

| Platform | Download | Installation |
| --- | --- | --- |
| macOS | `Sifra-macos-arm64.zip` or `Sifra-macos-x64.zip` | Extract the app for Apple silicon or Intel. Stable GitHub release builds starting with v0.1.1 are signed with Developer ID and notarized by Apple. Keychain unlock is supported starting with v0.1.2. iCloud requires a separately provisioned build. |
| Windows | `Sifra-windows-x64.zip` | Extract the archive and run `sifra.exe`. The executable is unsigned. |
| Linux | `Sifra-linux-x64.tar.gz` | Extract the archive and run `./sifra`. The binary is built on Ubuntu 24.04 and uses system graphics libraries. On Wayland, hiding the window in the tray uses XWayland and `libxkbcommon-x11` (`libxkbcommon-x11-0` on Ubuntu). |
| Android | `Sifra-Android-arm64-debug.apk` | Install the debug-signed APK on an ARM64 device. The build runner generates a debug key, so APKs from different runs may require different signing keys and cannot be installed as updates to each other. |
| iPhone and iPad | [Download on the App Store](https://apps.apple.com/app/id6846268804) · `Sifra-iOS-simulator-arm64.zip` or `Sifra-iOS-device-unsigned.zip` | Use the simulator build with an Apple silicon Mac. The device build includes the Password AutoFill extension and requires Apple signing and provisioning before it can run on a physical device. |
| Chrome and Brave | `Sifra-Chrome-Extension.zip` | Extract the archive and choose **Load unpacked** on the browser’s extensions page with developer mode enabled. |
| Firefox | `Sifra-Firefox-Extension.zip` | Use **Load Temporary Add-on** in `about:debugging`. Permanent installation requires Mozilla signing. |

Use `SHA256SUMS.txt` to verify the downloads. The browser extensions require the Sifra desktop app. See the [browser extension setup guide](https://github.com/emanuelelongo/sifra/tree/main/app/chrome#readme).

### Building a release

Run **Release builds** manually in GitHub Actions to produce downloadable workflow artifacts. Push a version tag such as `v0.1.0` to publish a GitHub Release after all packages build. A tag with a prerelease suffix, such as `v0.1.0-rc.1`, publishes a prerelease.

Configure these GitHub Actions repository secrets before publishing a tag:

- `MACOS_CERTIFICATE_P12` contains a base64-encoded password-protected PKCS#12 export of the Developer ID Application certificate and its private key.
- `MACOS_CERTIFICATE_PASSWORD` contains the PKCS#12 export password.
- `MACOS_PROVISION_PROFILE` contains the base64-encoded Developer ID provisioning profile for `com.sifra.desktop` and the same signing certificate.
- `APPLE_ACCOUNT` and `APPLE_TEAM_ID` identify the Apple developer account and team.
- `APPLE_NOTARY_PASSWORD` contains an Apple Account app-specific password for notarization.

The tag workflow requires Apple to accept both macOS builds before publishing. The manual workflow produces ad hoc-signed macOS artifacts for testing.
