#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p build/extension/plex-mono
cp -R extension/. build/extension/
cp ../../LICENSE build/extension/LICENSE
cp ../assets/plex-mono/*.ttf ../assets/plex-mono/LICENSE.txt build/extension/plex-mono/
archive=build/Sifra-Chrome-Extension.zip
rm -f "$archive"
(cd build/extension && zip -q -r "../$(basename "$archive")" LICENSE manifest.json popup.html popup.css popup-grain.png popup.js worker.js page.js auto-save.js passkey-page.js passkey-bridge.js icons plex-mono)
