---
layout: site
title: Get started and manage entries · Sifra
description: Create a Sifra vault, organize logins, and edit entries in the standard editor or Nerd mode.
permalink: /guide/entries/
guide_chapter: true
---
# Get started and manage entries

## Install Sifra

Use the [public TestFlight beta](https://testflight.apple.com/join/2zebeyUk) on iPhone and iPad. For macOS, Windows, Linux and Android, download the build for your device and follow its installation notes. [GitHub Releases](https://github.com/emanuelelongo/sifra/releases/latest)

## Create or open a vault

On the welcome screen or under **Vault settings**, choose **Create vault**. Name the vault, choose where to store it, and follow the setup prompts. If Sifra shows 24 Recovery Words, store them somewhere private and separate from the vault file. See [Recovery and backups]({{ '/guide/recovery/' | relative_url }}).

Choose **Open vault** if you already have a vault file or a cloud copy. Use your Recovery Words or get access from another device that opens it. See [Sync and sharing]({{ '/guide/sync/' | relative_url }}).

<figure class="phone">
  <img src="{{ '/screenshots/guide-first-launch.webp' | relative_url }}" alt="Sifra’s welcome screen on iPhone with vault setup actions" loading="lazy">
  <figcaption>Choose a name and unlock settings for your first vault.</figcaption>
</figure>

## Add and edit entries

Use the **+** button to create an entry. Give it a name, choose a vault if prompted, and add fields for the information you need. **Add field** lets you choose a type such as password, link, email, one-time code or notes. Group related fields into sections and use **Add tag** to make entries easier to find.

Open an entry to copy a field, follow its website link, mark it as a favorite or edit it. In a password field, use **Generate password** to create a new password. If you are changing an existing account, also replace the old password on the website.

<figure class="phone">
  <img src="{{ '/screenshots/ios-entry.png' | relative_url }}" alt="Sifra entry editor showing sections and typed fields" loading="lazy">
  <figcaption>Use sections to keep login details separate from other information.</figcaption>
</figure>

## Find, move and delete entries

Choose a vault or **All vaults**, then search by name or switch to **Search all fields**. Use **Favorites** and tag filters to narrow the list. An entry’s actions include **Duplicate entry** and **Move to vault** where supported.

**Move to Trash** keeps the entry recoverable in **Trash**. Restore an entry if you need it again, or use **Empty Trash** to delete the contents permanently. iOS and desktop also let you select multiple items in Trash.

## Use Nerd mode

In the iOS or desktop entry editor, select **Nerd mode** to edit the same entry as text. The guide under the editor shows the supported field suffixes and examples. The first heading names the entry, and the next line can contain tags.

```text
# Example account
#work #cloud

Username: alex
Password!: example-password
Website>: https://example.com
Notes#:
  Keep the recovery instructions here.
```

Password and secret values are visible in this editor. An existing passkey can appear on a `Passkey^` line. To create a usable passkey, start registration on the website or app and save it through Sifra. See [Passkeys]({{ '/guide/sign-in/' | relative_url }}#passkeys).

<div class="guide-compare">
  <figure class="phone">
    <img src="{{ '/screenshots/guide-normal-editor.webp' | relative_url }}" alt="The standard entry editor showing the title, tags, and form fields for Lumen Cloud" width="482" height="990" loading="lazy">
    <figcaption>The standard editor organizes fields into a form.</figcaption>
  </figure>
  <figure class="phone">
    <img src="{{ '/screenshots/guide-nerd.webp' | relative_url }}" alt="Nerd mode with the same Lumen Cloud entry shown as text and a guide to field suffixes" width="482" height="990" loading="lazy">
    <figcaption>Use the code icon to switch to Nerd mode, where you can edit the same entry as text.</figcaption>
  </figure>
</div>
