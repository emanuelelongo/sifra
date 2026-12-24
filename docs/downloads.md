### Downloads

| Platform | Download | Installation |
| --- | --- | --- |
| macOS | `Sifra-macos-arm64.zip` or `Sifra-macos-x64.zip` | Extract the app for Apple silicon or Intel. These builds are ad hoc signed, without notarization or the provisioning required for iCloud and Keychain integration. |
| Windows | `Sifra-windows-x64.zip` | Extract the archive and run `sifra.exe`. The executable is unsigned. |
| Linux | `Sifra-linux-x64.tar.gz` | Extract the archive and run `./sifra`. The binary is built on Ubuntu 24.04 and uses system graphics libraries. |
| Android | `Sifra-Android-arm64-debug.apk` | Install the debug-signed APK on an ARM64 device. The build runner generates a debug key, so APKs from different runs may require different signing keys and cannot be installed as updates to each other. |
| iPhone and iPad | [Join the TestFlight beta](https://testflight.apple.com/join/2zebeyUk) · `Sifra-iOS-simulator-arm64.zip` or `Sifra-iOS-device-unsigned.zip` | Use the simulator build with an Apple silicon Mac. The device build includes the Password AutoFill extension and requires Apple signing and provisioning before it can run on a physical device. |
| Chrome and Brave | `Sifra-Chrome-Extension.zip` | Extract the archive and choose **Load unpacked** on the browser’s extensions page with developer mode enabled. |
| Firefox | `Sifra-Firefox-Extension.zip` | Use **Load Temporary Add-on** in `about:debugging`. Permanent installation requires Mozilla signing. |

Use `SHA256SUMS.txt` to verify the downloads. The browser extensions require the Sifra desktop app. See the [browser extension setup guide](https://github.com/emanuelelongo/sifra/tree/main/app/chrome#readme).

### Building a release

Run **Release builds** manually in GitHub Actions to produce downloadable workflow artifacts. Push a version tag such as `v0.1.0` to publish a GitHub Release after all packages build. A tag with a prerelease suffix, such as `v0.1.0-rc.1`, publishes a prerelease.
