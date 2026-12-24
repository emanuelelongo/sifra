#!/bin/bash
set -euo pipefail

if [[ $# != 1 || ! "$1" =~ ^[1-9][0-9]*$ ]]; then
    echo "Usage: $0 BUILD_NUMBER" >&2
    exit 2
fi

build_number=$1
cd "$(dirname "$0")/.."
output="$PWD/build/testflight/build-$build_number"
archive="$output/Sifra.xcarchive"
mkdir -p "$output"

xcodebuild -project Sifra.xcodeproj -scheme Sifra-AutoFill -configuration Release \
    -destination 'generic/platform=iOS' -derivedDataPath build/testflight/DerivedData \
    -archivePath "$archive" -allowProvisioningUpdates \
    ARCHS=arm64 CURRENT_PROJECT_VERSION="$build_number" SIFRA_XWING=NO \
    SIFRA_CARGO="$(rustup which cargo)" RUSTC="$(rustup which rustc)" archive

app="$archive/Products/Applications/Sifra.app"
for bundle in "$app" "$app/PlugIns/SifraAutoFill.appex"; do
    actual_build=$(plutil -extract CFBundleVersion raw -o - "$bundle/Info.plist")
    if [[ "$actual_build" != "$build_number" ]]; then
        echo "Unexpected build number $actual_build in $bundle" >&2
        exit 1
    fi
done

# Check the archived binary's symbols before uploading to App Store Connect.
nm -a "$archive/dSYMs/Sifra.app.dSYM/Contents/Resources/DWARF/Sifra" > "$output/symbols.txt"
if ! grep -q 'sifra_core' "$output/symbols.txt"; then
    echo "Could not verify the Rust core symbols in the TestFlight archive." >&2
    exit 1
fi
if grep -q '3kem5xwing5XWing' "$output/symbols.txt"; then
    echo "The TestFlight archive contains X-Wing." >&2
    exit 1
fi

options="$output/ExportOptions.plist"
cat > "$options" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key><string>app-store-connect</string>
    <key>destination</key><string>upload</string>
    <key>signingStyle</key><string>automatic</string>
    <key>manageAppVersionAndBuildNumber</key><false/>
</dict>
</plist>
PLIST

xcodebuild -exportArchive -archivePath "$archive" -exportOptionsPlist "$options" \
    -exportPath "$output/export" -allowProvisioningUpdates
