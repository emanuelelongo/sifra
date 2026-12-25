---
layout: site
title: Sync and share vaults · Sifra
description: Connect cloud storage, open vaults on other devices, and share encrypted vaults.
permalink: /guide/sync/
guide_chapter: true
---
# Sync and share vaults

## Choose where each vault lives

In **Vault settings**, select a vault and look under **Storage & sync**. Each vault can use a separate storage location.

- **Device only** keeps the vault local. Keep a separate encrypted backup.
- **Dropbox App folder** gives Sifra access to its dedicated folder. Use it for personal sync.
- **Full Dropbox** lets you select an existing folder, including a shared folder. The Dropbox authorization covers the whole account, while Sifra uses the vault location you choose.
- **iCloud** works on Apple devices. iCloud sync on macOS requires a signed build with the appropriate provisioning. [macOS iCloud setup](https://github.com/emanuelelongo/sifra#icloud-on-macos)
- **S3-compatible storage** uses your own bucket and credentials. Use the region and endpoint requested by your provider. Sifra checks that the endpoint supports conditional writes before it enables automatic uploads.

## Connect and check sync

In **Storage & sync**, choose a provider and follow the sign-in or connection prompts. If a cloud vault already exists, use **Open vault** and choose that copy. Check **Last sync** after edits, or use **Sync now** to check immediately. On desktop, **Sync** is also available from the system tray menu.

**Disconnect** stops sync for the selected vault. To delete a cloud copy, remove it separately at the provider. See [Privacy]({{ '/privacy/' | relative_url }}).

<figure class="phone">
  <img src="{{ '/screenshots/guide-vault-settings.webp' | relative_url }}" alt="Vault settings on iPhone showing Vault security, Storage and sync, and Export" loading="lazy">
  <figcaption>Storage and sync settings belong to the selected vault.</figcaption>
</figure>

## Open the vault on another device

Choose **Open vault** on the new device. Connect to the same storage location or load a copy of the encrypted vault file. Choose **Use Recovery Words** or **Get access from another device**.

1. On the new device, choose **Get access from another device** and show or share its pairing request QR code.
2. On the device that already opens the vault, select it in **Vault settings → Vault security → Share vault access** and load the request.
3. Load the vault access QR code back on the new device to finish. Each device keeps its own unlock settings.

<figure>
  <img src="{{ '/screenshots/pairing-reply.png' | relative_url }}" alt="Sifra on macOS showing an example vault access QR code after loading a pairing request" loading="lazy">
  <figcaption>The device with access produces a reply for the new device.</figcaption>
</figure>

## Share a vault with another person

Share access to the encrypted file through your provider first. On Dropbox, use **Full Dropbox** and put the vault in an existing shared folder. For S3, use a bucket location the other person can access. On iCloud, use the sharing controls under **Storage & sync** to invite their Apple Account and choose permission.

Once they can access the file, pair their device as above or give them the vault’s Recovery Words through a private channel. Removing their cloud access stops future sync through that account. If they already obtained the key, see [Rotate a vault key]({{ '/guide/recovery/' | relative_url }}#rotate-a-vault-key).

## Resolve a sync conflict

If Sifra reports a changed remote vault key, choose **Recover changed key** and use the current Recovery Words or a device that opens the updated vault. Choosing **Later** leaves a warning in Vault settings. Select the affected vault and use **Recover changed key** under **Vault security** when ready. Sync stays paused for that vault until the conflict is resolved.

An option to overwrite the remote vault with your current copy can replace changes made on other devices. Use it only when that local copy is the one you intend to keep.
