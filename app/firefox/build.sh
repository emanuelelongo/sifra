#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p build/extension/plex-mono
cp ../assets/plex-mono/*.ttf ../assets/plex-mono/LICENSE.txt build/extension/plex-mono/
cp manifest.json build/extension/
cp ../../LICENSE build/extension/LICENSE
cp -R ../chrome/extension/popup.html ../chrome/extension/popup.css ../chrome/extension/popup-grain.png ../chrome/extension/popup.js \
  ../chrome/extension/worker.js ../chrome/extension/page.js ../chrome/extension/auto-save.js ../chrome/extension/icons build/extension/
archive=build/Sifra-Firefox-Extension.zip
rm -f "$archive"
(cd build/extension && zip -q -r "../$(basename "$archive")" LICENSE manifest.json popup.html popup.css popup-grain.png popup.js worker.js page.js auto-save.js icons plex-mono)
