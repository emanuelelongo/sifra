# Browser integration

The Sifra extensions work with Chrome, Brave, and Firefox on macOS, and with
system-installed Chrome and Brave on Linux with systemd-logind. Sifra Desktop
handles unlocking, the active vault, and cloud sync. The extensions fill and
save logins and fill one-time codes.

## Connect Sifra Desktop

1. Open Sifra Desktop and unlock a vault.
2. In **App settings → Browser integration**, choose **Enable browser integration**.
   If integration is already enabled for some browsers, choose **Enable all supported browsers**.

The Sifra executable also accepts `--install-browser-integration` for development.

The popup filters logins for the current site. In **Extension settings**, use
**Vault for website logins** to choose its vault scope. **Search all entries**
looks across unlocked vaults independently of the current site. Open a result to
fill the username, password, or both on the displayed HTTPS site, even when the
entry has a different website or none. Use **Save current website** or **Update
website** to associate the current site's address with that login.

## Sign in with a passkey on macOS

In the Chrome or Brave extension settings, turn on **Offer to save and use passkeys**
and reload any open sign-in pages. Open the vault containing your passkey in
Sifra Desktop. Start passkey sign-in on the website, choose the entry in the
extension popup, and approve with macOS authentication. If the popup does not
open automatically, click the Sifra extension icon with the alert badge.

When the vault is locked, the popup offers to unlock before using a passkey
or reviewing a login to save. The browser authorization lasts two minutes
and leaves the desktop window locked. Sign-in still requires macOS confirmation.
Logins saved while the desktop is locked are written to the encrypted vault
on this device and sync when the vault is next unlocked in Sifra Desktop.

## Save a passkey on macOS

Start passkey registration on a website in Chrome or Brave. In the Sifra popup,
select a vault and choose **Create entry**, or choose **Add to existing entry**
to find an entry by name or vault. Approve with macOS authentication. If Sifra is locked, you
can unlock the extension without opening the desktop window. The vault is
updated locally and syncs when the desktop vault is unlocked.

The extension handles standard ES256 registrations without attestation for the
exact HTTPS hostname. Requests outside this scope open the browser's passkey
picker.

## Automatic save prompts

**Ask to save logins** is on by default and can be turned off in the extension
settings. The browser may ask you to grant access to HTTPS sites when you
install or update Sifra. Reload sign-in pages that were already open.
With Sifra Desktop unlocked, the extension offers to save a new login or
update an existing one when it detects successful sign-in on the same origin.
Sites without a recognizable signed-in state still support manual capture.

Sifra compares the submitted login with accessible vaults on the desktop.
It shows the destination vault and masks the password in the preview. It saves
only after confirmation. The browser may show a badge on the Sifra icon when
it cannot open the popup automatically.

## Chrome and Brave

Open `chrome://extensions` or `brave://extensions`, enable **Developer mode**,
and choose **Load unpacked**. Run `task browser:chrome` and select
`app/chrome/build/extension`. The task also creates
`app/chrome/build/Sifra-Chrome-Extension.zip`.

After rebuilding an unpacked extension, click **Reload** in its card on the
extensions page, then reload any open sign-in pages.

## Firefox

1. Use Firefox 153 or later and run `task browser:firefox` from the repository root.
2. Open `about:debugging#/runtime/this-firefox`, choose **Load Temporary Add-on**,
   and select `app/firefox/build/extension/manifest.json`.

The temporary add-on lasts until Firefox restarts. The task also creates
`app/firefox/build/Sifra-Firefox-Extension.zip` for signing and distribution.

## macOS Keychain signing

Keychain-only unlock on macOS requires Sifra.app signed with a matching identity
and provisioning profile for `com.sifra.desktop`. Configure
`SIFRA_MAC_SIGN_IDENTITY` and `SIFRA_MAC_PROVISION_PROFILE` in the repository
`.env`, then run `task package:macos` from the repository root.
The signed app is built at `app/build/macos/Sifra.app`.
