---
layout: site
title: AutoFill, one-time codes and passkeys · Sifra
description: Use Sifra to fill logins, generate authentication codes, and save and use passkeys.
permalink: /guide/sign-in/
guide_chapter: true
---
# AutoFill, one-time codes and passkeys

## Set up Password AutoFill on iPhone or iPad

1. In iOS Settings, go to **General → AutoFill & Passwords** and enable Sifra.
2. In Sifra, open **Vault settings**, select the vault and enable **Use in Password AutoFill** under **Vault security**.
3. Go to a sign-in screen and choose the matching Sifra entry. Unlock Sifra when prompted.

On Android, open Sifra’s app settings to set up **AutoFill**. On Android 14 or later, use **Set up passkeys** to open the system credential provider settings.

## Add a one-time code

When a service offers an authenticator app as a second factor, open its setup screen. In Sifra, edit the matching login and add a **One-time code** field. Choose **Scan QR code** or enter the setup key, then save the code and the entry. Check the code in the service before closing the setup screen and keep the service’s recovery codes separately.

<figure class="phone">
  <img src="{{ '/screenshots/guide-code-setup.webp' | relative_url }}" alt="Sifra’s Configure one-time code sheet with a Base32 key field, Scan QR code, and code parameters" width="482" height="990" loading="lazy">
  <figcaption>Scan the service’s QR code or enter its Base32 setup key.</figcaption>
</figure>

Open the Sifra entry to copy the current code. Where supported, AutoFill and the desktop browser extension can fill it in. If the service rejects a newly generated code, check that the device clock is set automatically.

## Find all your one-time codes

Open **One-time codes** in the main view to see your configured codes and when they refresh. Select **All vaults** to see codes across vaults, or choose one vault to narrow the list. Copy the current code directly from this view.

<figure class="phone">
  <img src="{{ '/screenshots/one-time-codes.webp' | relative_url }}" alt="The One-time codes view shows four sample codes, a refresh countdown, and a copy button for each entry" width="482" height="990" loading="lazy">
  <figcaption>Use the copy button beside the code you need.</figcaption>
</figure>

## Passkeys

1. On the site or app, open its security settings and choose to add a passkey.
2. Select Sifra in the system credential picker and unlock it if prompted.
3. Choose a vault and create a new entry or add the passkey to an existing one. On iOS, the save screen offers **Create entry** and **Add to existing entry**.
4. To sign in later, select the passkey through the site’s sign-in flow and approve the system prompt.

If you sync the vault, the passkey travels with the entry. On another device, open the synced vault and enable the appropriate credential provider before signing in. Check that you can still access the account before removing its passkey from Sifra.

## Browser extensions

The extensions use Sifra Desktop to fill and save logins and fill one-time codes.

<ul class="browser-downloads">
  <li><a class="browser-label" href="https://github.com/emanuelelongo/sifra/releases/latest/download/Sifra-Chrome-Extension.zip"><img src="{{ '/assets/browsers/chrome.png' | relative_url }}" width="22" height="22" alt=""><img src="{{ '/assets/browsers/brave.png' | relative_url }}" width="22" height="22" alt=""> Download the Chrome and Brave extension</a></li>
  <li><a class="browser-label" href="https://github.com/emanuelelongo/sifra/releases/latest/download/Sifra-Firefox-Extension.zip"><img src="{{ '/assets/browsers/firefox.png' | relative_url }}" width="22" height="22" alt=""> Download the Firefox extension</a></li>
</ul>

1. Install the Sifra extension for **Chrome**, **Brave** or **Firefox** on a supported platform.
2. Open and unlock Sifra Desktop. In **App settings → Browser integration**, choose **Enable browser integration**.
3. Open the extension on a site to find matching logins. Its settings let you choose the vault scope, and **Search all entries** looks beyond the current site.
4. To save a new login or update an existing one, review the extension’s prompt before confirming. You can turn off **Ask to save logins** in the extension settings.

Use the installation instructions for your browser and platform. Firefox’s unpacked build is a temporary add-on. [Browser extension guide](https://github.com/emanuelelongo/sifra/tree/main/app/chrome#readme)

On **macOS with Chrome or Brave**, enable **Offer to save and use passkeys** in the extension settings and reload open sign-in pages. For sign-in, choose the entry in the Sifra popup and approve with macOS authentication. To save a new passkey, start registration on the site, choose a vault or an existing entry in Sifra, and select **Save passkey**. If the popup stays closed, click the Sifra extension icon. [Desktop passkey requirements](https://github.com/emanuelelongo/sifra/tree/main/app/chrome#save-a-passkey-on-macos)
