# Vault format before release

Read and write vaults in the V2 format. Recovery Words use 24-word phrases. Preserve the wire format and cryptographic parameters of current vaults when changing the implementation.

# Release terminology

- **Rilasciare** means starting the GitHub release workflow with a prerelease tag, such as `v0.1.3-rc.1`. Build the downloadable packages, verify macOS notarization, and write release notes for the changes. Publish the result on GitHub as a prerelease and leave it there.
- **Promuovere** means changing the existing GitHub prerelease to a stable release. Keep its packages, tag, and release notes.
- **Pubblicazione** means preparing and uploading a new iOS build to App Store Connect and submitting it to App Review. Releasing the approved build to customers requires a separate instruction.

# TestFlight builds

Use `app/ios/tools/upload-testflight.sh` for TestFlight uploads so the archive excludes X-Wing. See the iPhone and iPad build instructions in `README.md`.

# Interface copy

Use the action label to explain what a button does. Add copy only when users need it to make a decision, complete the current step, or understand an error. Mention Recovery Words in the flows where users set up or use them.
