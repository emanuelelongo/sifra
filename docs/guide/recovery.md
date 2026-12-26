---
layout: site
title: Recovery, backups and security settings · Sifra
description: Test Recovery Words, back up Sifra, rotate vault keys, and check saved passwords.
permalink: /guide/recovery/
guide_chapter: true
---
# Recovery, backups and security settings

## Lock and unlock Sifra

Use **App settings → Security** to configure your local unlock options, **Auto-lock after** and **Clear clipboard after**. Where available, you can enable biometric unlock. Your master password unlocks Sifra on that device. The Recovery Words belong to a particular vault and let you reopen its encrypted file.

<figure class="phone">
  <img src="{{ '/screenshots/guide-app-settings.webp' | relative_url }}" alt="App settings on iPhone showing Appearance and Security controls" loading="lazy">
  <figcaption>Appearance and local security controls are in App settings.</figcaption>
</figure>

Under **Appearance**, you can change the theme, pick a font and turn the CRT effect off where available. **Download website icons** lets Sifra fetch icons from websites linked in your entries.

## Store and test Recovery Words

Keep all 24 words in order, separate from the encrypted vault file. If you save a Recovery Words PDF, protect the PDF and its QR code as you would the words themselves. To verify a copy, select the vault under **Vault settings → Vault security → Test Recovery Words**, then enter the words or load the QR code where available.

Recovery requires the words and the encrypted vault file. To get access without disclosing the words, use [device pairing]({{ '/guide/sync/' | relative_url }}#open-the-vault-on-another-device).

## Create and restore an encrypted backup

In **App settings**, choose **Create backup**, set a backup passphrase and save the file. Sifra backs up local-only vaults and their keys. For cloud vaults it first syncs changes, then saves connection settings without credentials.

Choose **Restore backup** on an empty installation and enter its passphrase. For cloud vaults, reconnect the storage account and use the current Recovery Words or a device that opens the vault.

To keep a separate encrypted copy of one vault, use **Export encrypted vault** in Vault settings where available. Keep the matching Recovery Words separately so you can open that copy later.

## Import and export entries

On iOS 26 or later, start a transfer from **Passwords** and select **Sifra** as the destination. Sifra can receive passwords, notes, verification codes and compatible passkeys into a new vault. Unlock Sifra or set it up if prompted, then save the new vault’s Recovery Words and confirm the import.

Choose **Import vault** in Vault settings to bring in a supported export, such as Sifra or Enpass JSON or Password Safe CSV. Review the imported entries and any skipped items before deleting the original copy. Use **Export vault to unencrypted JSON** when you need a readable copy for transfer. Store it privately, since it can contain readable secrets. For routine backups, use **Create backup**.

## Rotate a vault key

Select the vault and choose **Vault settings → Vault security → Rotate vault key**. Follow the prompts to keep the current Recovery Words or generate new ones. If you generate new words, save them before confirming. Sync the updated vault and recover access on each linked device using the current words or device pairing.

Previously saved copies still use the key that originally protected them. Keep that in mind when rotating a shared vault’s key because someone may have kept a copy.

## Review saved passwords

Open **Password Audit** to find weak or reused passwords and open the affected entries. For breach checks, enable **Check compromised passwords** in the vault’s security settings. Sifra sends the first five hexadecimal characters of each password’s SHA‑1 hash to Have I Been Pwned and checks returned matches on the device. Change an affected password at the service, then save the replacement in Sifra. [Privacy policy]({{ '/privacy/' | relative_url }})

<div class="guide-compare">
  <figure class="phone">
    <img src="{{ '/screenshots/ios-password-audit.png' | relative_url }}" alt="Sifra Password Audit showing compromised, weak and reused sample passwords" width="482" height="990" loading="lazy">
    <figcaption>Tap an entry in the audit to review its fields.</figcaption>
  </figure>
  <figure class="phone">
    <img src="{{ '/screenshots/guide-audit-detail.webp' | relative_url }}" alt="A sample entry opened from Password Audit with its password field marked" width="482" height="990" loading="lazy">
    <figcaption>Sifra marks the affected password field in the entry.</figcaption>
  </figure>
</div>
