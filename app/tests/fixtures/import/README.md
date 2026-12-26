# Password manager import fixtures

These samples use fictitious credentials and reserved `example.test` websites. Keep live exports in a separate location and check every record before adding a sample here.

| Sample | Format |
| --- | --- |
| `01-1password.1pux` | [1Password ZIP export](https://support.1password.com/1pux-format/) |
| `02-bitwarden.json` | [Unencrypted Bitwarden JSON](https://bitwarden.com/help/export-your-data/) |
| `03-apple-passwords.csv` | [Apple Passwords CSV](https://support.apple.com/en-gb/guide/passwords/mchl35b12625/mac) |
| `04-nordpass.csv` | [NordPass CSV](https://support.nordpass.com/hc/en-us/articles/360007646477-How-to-export-passwords-from-NordPass) |
| `05-keeper.json` | [Keeper JSON](https://docs.keeper.io/user-guides/web-vault) |
| `06-proton-pass.zip` | [Proton Pass ZIP with plaintext JSON](https://proton.me/support/pass-export) |
| `06-proton-pass.csv` | Proton Pass CSV including a credit-card record |
| `07-lastpass.csv` | [LastPass CSV](https://community.lastpass.com/kb/articles/40-export-vault-data-from-lastpass-as-a-generic-csv-file%EF%BB%BF) |
| `08-enpass.json` | [Enpass JSON](https://help.enpass.io/personal/latest/all/importing-from-enpass) |
| `08-enpass-native.json` | JSON exported by Enpass Desktop 6.11.17 on macOS from a local demo vault |

The synthetic samples were constructed from documentation and public format references. They cover quoting, multiline notes, Unicode, custom fields and one-time codes where the format supports them. The native Enpass sample has a normalized demo password and preserves the export structure. The 1Password sample includes a dummy attachment to verify that it is skipped. The shared import tests use every file in this directory.
