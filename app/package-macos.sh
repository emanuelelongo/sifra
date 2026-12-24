#!/bin/sh
set -eu
profile=${SIFRA_MAC_PROVISION_PROFILE:-}
identity=${SIFRA_MAC_SIGN_IDENTITY:-}
case "$profile" in
  ""|/*) ;;
  *) profile="$PWD/$profile" ;;
esac
if [ -n "$profile" ] && [ -z "$identity" ] || [ -z "$profile" ] && [ -n "$identity" ]; then
  echo "Set both SIFRA_MAC_SIGN_IDENTITY and SIFRA_MAC_PROVISION_PROFILE for Keychain support." >&2
  exit 1
fi
cd "$(dirname "$0")"
if [ "$(uname -s)" != Darwin ]; then
  echo "Sifra.app packaging requires macOS." >&2
  exit 1
fi
cargo build --release --locked
target_dir=${CARGO_TARGET_DIR:-target}
if [ -n "${CARGO_BUILD_TARGET:-}" ]; then
  target_dir="$target_dir/$CARGO_BUILD_TARGET"
fi
app=build/macos/Sifra.app
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$target_dir/release/sifra" "$app/Contents/MacOS/sifra"
cp macos-info.plist "$app/Contents/Info.plist"
cp -R assets/plex-mono "$app/Contents/Resources/"

iconset="$(mktemp -d)/Sifra.iconset"
mkdir -p "$iconset"
for size in 16 32 128 256 512; do
  sips -z "$size" "$size" assets/SifraMacIcon-1024.png --out "$iconset/icon_${size}x${size}.png" >/dev/null
  double=$((size * 2))
  sips -z "$double" "$double" assets/SifraMacIcon-1024.png --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/Sifra.icns"
rm "$iconset"/*.png
rmdir "$iconset" "$(dirname "$iconset")"
profile_destination="$app/Contents/embedded.provisionprofile"
if [ -n "$profile" ]; then
  signing_dir=$(mktemp -d)
  trap 'rm -rf "$signing_dir"' EXIT
  security cms -D -i "$profile" -o "$signing_dir/profile.plist"
  app_id=$(/usr/libexec/PlistBuddy -c "Print :Entitlements:com.apple.application-identifier" "$signing_dir/profile.plist")
  bundle_id=$(plutil -extract CFBundleIdentifier raw -o - "$app/Contents/Info.plist")
  team_id=${app_id%%.*}
  if [ "$app_id" != "$team_id.$bundle_id" ]; then
    echo "The macOS provisioning profile must be for $bundle_id." >&2
    exit 1
  fi
  plutil -create xml1 "$signing_dir/entitlements.plist"
  /usr/libexec/PlistBuddy -c "Add :com.apple.application-identifier string $app_id" \
    -c "Add :com.apple.developer.team-identifier string $team_id" "$signing_dir/entitlements.plist"
  if /usr/libexec/PlistBuddy -c 'Print :Entitlements:com.apple.developer.icloud-container-identifiers' "$signing_dir/profile.plist" 2>/dev/null |
      grep -Eq '^[[:space:]]*iCloud[.]com[.]sifra[.]vault[[:space:]]*$'; then
    /usr/libexec/PlistBuddy \
      -c 'Add :com.apple.developer.icloud-container-identifiers array' \
      -c 'Add :com.apple.developer.icloud-container-identifiers:0 string iCloud.com.sifra.vault' \
      -c 'Add :com.apple.developer.icloud-services array' \
      -c 'Add :com.apple.developer.icloud-services:0 string CloudKit' "$signing_dir/entitlements.plist"
    environment=$(/usr/libexec/PlistBuddy -c 'Print :Entitlements:com.apple.developer.icloud-container-environment' "$signing_dir/profile.plist" 2>/dev/null || :)
    if [ "$environment" != Development ] && [ "$environment" != Production ]; then
      case "$identity" in
        Apple\ Development*|Mac\ Developer*) environment=Development ;;
        *) environment=Production ;;
      esac
    fi
    /usr/libexec/PlistBuddy -c "Add :com.apple.developer.icloud-container-environment string $environment" "$signing_dir/entitlements.plist"
  fi
  cp "$profile" "$profile_destination"
  codesign --force --sign "$identity" --entitlements "$signing_dir/entitlements.plist" "$app"
else
  rm -f "$profile_destination"
  codesign --force --sign - "$app"
fi
codesign --verify --strict "$app"
