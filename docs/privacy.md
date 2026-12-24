# Sifra Privacy Policy

Effective December 25, 2026.

Sifra is a password manager maintained by Emanuele Longo. It does not require a Sifra account. Sifra stores vault contents and encryption keys on your devices and can sync encrypted vault files with a storage provider you choose. Sync goes directly between the app and that provider.

## Dropbox sync

Dropbox sync starts when you connect a Dropbox account and select a vault to sync. Dropbox handles sign-in and consent. Sifra stores the resulting authorization on your device so it can sync while the connection is active.

- **App folder** limits the Dropbox authorization to Sifra’s dedicated folder. Sifra reads and writes encrypted vault files there.
- **Full Dropbox** grants the app the file permissions needed to work in a folder you choose, including a Dropbox shared folder. Sifra uses these permissions to work with its encrypted vault files in the chosen location. The Dropbox authorization itself covers the whole account.

Sifra reads file metadata, including Dropbox revision identifiers, to detect changes and avoid overwriting concurrent edits. Vault contents are encrypted before upload. Dropbox can see file and folder names, file sizes, timestamps, and other metadata needed to provide its service. Sifra does not upload your master password, Recovery Words, or plaintext vault keys to Dropbox. [Dropbox Privacy Policy](https://www.dropbox.com/privacy)

To stop sync for a vault, disconnect its Dropbox connection in Sifra. You can also revoke Sifra’s access under [Connected apps in Dropbox](https://www.dropbox.com/account/connected_apps). Revoking access leaves the files in Dropbox. To delete a cloud copy, remove it in Dropbox. To remove a local copy, remove the vault from that device.

## Other optional network access

- When you use iCloud or an S3-compatible service, Sifra sends the encrypted vault and the metadata needed to sync to the storage service you configure. That provider’s privacy terms also apply.
- If you enable compromised-password checks, Sifra sends the first five hexadecimal characters of each password’s SHA-1 hash to Have I Been Pwned over HTTPS. It compares the result on your device. [Have I Been Pwned Privacy Policy](https://haveibeenpwned.com/Privacy)
- If you enable website icon downloads, Sifra contacts the websites linked in your entries to retrieve icons. Those sites can see connection information such as your IP address.

## Contact

For privacy questions, contact the maintainer through the [Sifra repository](https://github.com/emanuelelongo/sifra/issues). Public issues should omit vault files, passwords, Recovery Words, and authorization tokens.
