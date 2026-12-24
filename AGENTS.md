# Vault format before release

Read and write vaults in the V2 format. Recovery Words use 24-word phrases. Preserve the wire format and cryptographic parameters of current vaults when changing the implementation.

# TestFlight builds

Use `app/ios/tools/upload-testflight.sh` for TestFlight uploads so the archive excludes X-Wing. See the iPhone and iPad build instructions in `README.md`.

# Interface copy

Use the action label to explain what a button does. Add copy only when users need it to make a decision, complete the current step, or understand an error. Mention Recovery Words in the flows where users set up or use them.
